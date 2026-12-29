// The Security view's Sites table as plain data: one row per site block, one
// cell per policy, and each hostname's CrowdSec sensitivity. DOM-free, so node
// can test it.
import { ENFORCES, pluginSiteActions, siteActions, siteStatus } from './security-model.js';

const BAN_COLUMNS = [{ key: 'crowdsec', label: 'CrowdSec bans' }, { key: 'manual', label: 'Manual bans' }];
const COUNTRY_COLUMN = { key: 'country', label: 'Country policy' };

export const SITE_FILTERS = [
  { id: 'all', label: 'All' },
  { id: 'gap', label: 'Not fully enforced' },
  { id: 'tuned', label: 'Relaxed or off' },
];

const enforces = (policy) => ENFORCES.includes(policy?.status);
const absent = (policy) => !policy || policy.status === 'not_imported';

// One button per cell. "Copy" is for a site the console cannot edit; every import line is also listed below the table.
const actionOf = (source, acts) => (acts.length ? { kind: acts.includes('insert') ? 'insert' : 'copy', source } : null);

function policyCell(site, source, plugin) {
  const policy = site.policies[source];
  const { label, tone, note, detail } = siteStatus(policy, source);
  const acts = source === 'plugin' ? pluginSiteActions(policy, site, plugin) : siteActions({ ...policy, source: site.source });
  return { label, tone, note, detail, enforced: enforces(policy), action: actionOf(source, acts) };
}

// CrowdSec decisions reach a site by file sync, by the plugin, or both: one cell says which.
// The API reports a file status even while file sync is off; it counts only if the site really imports it.
function crowdsecCell(site, plugin, sources) {
  const plug = site.policies.plugin;
  const file = sources.crowdsec || !absent(site.policies.crowdsec) ? site.policies.crowdsec : null;
  if (!plug) return file ? policyCell(site, 'crowdsec', plugin) : null;
  if (!file || plug.status === 'plugin_unprotected') return policyCell(site, 'plugin', plugin);
  if (enforces(file) && enforces(plug)) {
    const text = 'File sync and the plugin both enforce. One of them is unnecessary.';
    return { label: 'Enforced twice', tone: 'warn', note: text, detail: text, enforced: true, action: null };
  }
  if (enforces(file) || enforces(plug)) {
    const source = enforces(file) ? 'crowdsec' : 'plugin';
    const cell = policyCell(site, source, plugin);
    const by = source === 'plugin' ? 'By the plugin' : 'By file sync';
    return { ...cell, note: cell.note ? `${by}. ${cell.note}` : by };
  }
  if (!absent(file) || !absent(plug)) return policyCell(site, absent(plug) ? 'crowdsec' : 'plugin', plugin);
  const cell = policyCell(site, 'plugin', plugin);
  return cell.action ? cell : policyCell(site, 'crowdsec', plugin);
}

// The level is written to the access log by the CrowdSec import, so without one it does nothing.
function levelApplies(site) {
  return ['crowdsec', 'plugin'].some(name => {
    const p = site.policies[name];
    if (absent(p) || p.status === 'plugin_unprotected') return false;
    return enforces(p) || p.import?.present !== false;
  });
}

function hostRows(site, levels, isConsole) {
  const hosts = site.hosts?.length ? site.hosts : [];
  if (!hosts.length) return [{ host: site.label, level: 'standard', kind: 'none' }];
  const applies = levelApplies(site);
  return hosts.map(host => ({
    host, level: levels[host] || 'standard',
    kind: isConsole ? 'none' : host.includes('*') ? 'wildcard' : applies ? 'select' : 'needs',
  }));
}

/** { columns, rows }. `sensitivity` is false when CrowdSec is off: no levels then. */
export function siteTable(sites, { sources = {}, levels, plugin = null, sensitivity = false } = {}) {
  // Caddy reports routes in its own matching order; the Caddyfile's order is the one people know.
  const list = (sites || []).map(s => ({ ...s, policies: s.policies || { manual: s } }))
    .sort((a, b) => (a.line || Infinity) === (b.line || Infinity) ? 0 : (a.line || Infinity) - (b.line || Infinity));
  const crowdsec = ['crowdsec', 'plugin'].some(n => sources[n] || list.some(s => !absent(s.policies[n])));
  const columns = BAN_COLUMNS.filter(c => c.key !== 'crowdsec' || crowdsec);
  if (list.some(s => s.policies.country)) columns.push(COUNTRY_COLUMN);
  const stored = levels || {};
  const rows = list.map((s, i) => {
    const isConsole = String(s.status || '').startsWith('management');
    const cells = columns.map(c => (c.key === 'crowdsec' ? crowdsecCell(s, plugin, sources) : s.policies[c.key] ? policyCell(s, c.key, plugin) : null));
    const safe = isConsole && Object.values(s.policies).every(p => p.status === 'management');
    return {
      key: `${s.label}:${s.line || i}`, line: s.line || null, cells, console: safe, gone: false,
      crit: cells.some(c => c?.tone === 'crit'),
      incomplete: !isConsole && cells.some((c, n) => columns[n] !== COUNTRY_COLUMN && !c?.enforced),
      hosts: hostRows(s, stored, isConsole),
    };
  });
  const live = new Set(list.flatMap(s => s.hosts || []));
  const gone = sensitivity ? Object.keys(stored).filter(h => !live.has(h)).sort() : [];
  return {
    columns,
    rows: [...rows, ...gone.map(host => ({
      key: `gone:${host}`, line: null, cells: [], console: false, gone: true, crit: false, incomplete: false,
      hosts: [{ host, level: stored[host], kind: 'gone' }],
    }))],
  };
}

const MATCH = {
  all: () => true,
  gap: (r) => r.incomplete,
  tuned: (r) => r.hosts.some(h => h.level !== 'standard'),
};

export const siteFilterCounts = (rows) => Object.fromEntries(SITE_FILTERS.map(f => [f.id, rows.filter(MATCH[f.id]).length]));

export function filterSites(rows, filter, query) {
  const q = String(query || '').trim().toLowerCase();
  return rows.filter(MATCH[filter] || MATCH.all).filter(r => !q || r.hosts.some(h => h.host.toLowerCase().includes(q)));
}
