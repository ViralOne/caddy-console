// The Security view's Sites table: one row per site block, one cell per policy,
// and each hostname's CrowdSec sensitivity.
import assert from 'node:assert/strict';
import * as M from '../src/static/js/app/security-sites-model.js';

let passed = 0;
const check = (name, fn) => { fn(); passed++; console.log(`  ok  ${name}`); };

const SRC = { crowdsec: {}, manual: {} };
const PLUG = { enabled: true, refused: false, module: true, app: {}, definition: { imported: true, current: true } };
const NOT = { status: 'not_imported', import: { present: false } };
const site = (host, crowdsec, manual, extra = {}) => ({
  label: host, hosts: [host], source: 'main', line: 5, status: manual.status || manual,
  policies: { crowdsec: crowdsec.status ? crowdsec : { status: crowdsec }, manual: manual.status ? manual : { status: manual } }, ...extra,
});
const table = (sites, o = {}) => M.siteTable(sites, { sources: SRC, levels: {}, sensitivity: true, ...o });
const one = (s, o) => table([s], o).rows[0];

check('each site is one row with a cell per policy', () => {
  const t = table([site('a.com', 'enforced', 'imported_empty')]);
  assert.deepEqual(t.columns.map(c => c.label), ['CrowdSec bans', 'Manual bans']);
  assert.deepEqual(t.rows[0].cells.map(c => [c.label, c.tone, c.note, c.action]), [['Enforced', 'ok', '', null], ['Enforced', 'ok', '', null]]);
  assert.equal(t.rows[0].cells[1].detail, 'Imported. No bans are active right now.');
});
check('a missing import offers one action: insert, or copy for a site outside the Caddyfile', () => {
  const r = one(site('a.com', NOT, 'enforced'));
  assert.deepEqual([r.cells[0].label, r.cells[0].action], ['Not enforced', { kind: 'insert', source: 'crowdsec' }]);
  assert.deepEqual(one(site('a.com', NOT, 'enforced', { source: 'external' })).cells[0].action, { kind: 'copy', source: 'crowdsec' });
});
check('a pre-handler is named, and what it may do is visible text', () => {
  const c = one(site('a.com', { status: 'enforced_pre_handler', pre_handlers: ['redir', 'basic_auth'] }, 'enforced')).cells[0];
  assert.deepEqual([c.label, c.tone], ['Enforced after redir, basic_auth', 'warn']);
  assert.match(c.note, /redirect or ask for sign-in/);
});
check('problems keep their full explanation in the row', () => {
  assert.match(one(site('a.com', { status: 'unknown', detail: 'invoke runs first' }, 'enforced')).cells[0].note, /invoke runs first/);
  assert.match(one(site('a.com', 'not_loaded', 'not_loaded')).cells[0].note, /Save & Reload/);
  assert.equal(one(site('a.com', 'caddy_unreachable', 'caddy_unreachable')).cells[0].label, 'Unknown while Caddy is unreachable');
});
check('the console site is one sentence, unless it imports a ban list', () => {
  const safe = one(site('c.com', 'management', 'management'));
  assert.equal(safe.console, true);
  const risk = one(site('c.com', 'management', { status: 'management_imported', import: { present: true } }));
  assert.equal(risk.console, false);
  assert.equal(risk.crit, true);
  assert.match(risk.cells[1].note, /Remove the import line/);
  assert.deepEqual(risk.hosts.map(h => h.kind), ['none']);
});
check('file sync and the plugin share the CrowdSec cell', () => {
  const o = { sources: { ...SRC, plugin: {} }, plugin: PLUG };
  const cell = (file, plugin) => {
    const s = site('a.com', file, 'enforced');
    s.policies.plugin = plugin.status ? plugin : { status: plugin };
    const t = table([s], o);
    assert.equal(t.columns.length, 2);
    return t.rows[0].cells[0];
  };
  assert.deepEqual([cell('enforced', NOT).label, cell('enforced', NOT).note], ['Enforced', 'By file sync']);
  assert.deepEqual([cell(NOT, 'enforced').label, cell(NOT, 'enforced').note], ['Enforced', 'By the plugin']);
  assert.deepEqual([cell('imported_empty', 'enforced').tone, cell('imported_empty', 'enforced').label], ['warn', 'Enforced twice']);
  assert.equal(cell('enforced', 'plugin_unprotected').tone, 'crit');
  assert.deepEqual(cell(NOT, NOT).action, { kind: 'insert', source: 'plugin' });
  assert.equal(cell({ status: 'unknown', detail: 'x' }, NOT).tone, 'warn', 'a problem is not hidden behind "Not enforced"');
  const s = site('a.com', NOT, 'enforced'); s.policies.plugin = NOT;
  assert.deepEqual(table([s], { ...o, plugin: { ...PLUG, app: null } }).rows[0].cells[0].action, { kind: 'insert', source: 'crowdsec' }, 'the plugin is not ready');
});
check('with CrowdSec off there is no CrowdSec column, even though the API still reports a status', () => {
  const t = table([site('a.com', NOT, 'enforced')], { sources: { manual: {} }, sensitivity: false });
  assert.deepEqual(t.columns.map(c => c.key), ['manual']);
  assert.equal(t.rows[0].incomplete, false);
});
check('plugin mode without file sync never offers the file import', () => {
  const s = site('a.com', NOT, 'enforced'); s.policies.plugin = NOT;
  const cell = table([s], { sources: { manual: {}, plugin: {} }, plugin: { ...PLUG, app: null } }).rows[0].cells[0];
  assert.deepEqual([cell.label, cell.action], ['Not enforced', null]);
});
check('a plugin handler in Caddy stays visible while plugin mode is off', () => {
  const s = site('a.com', NOT, 'enforced'); s.policies.plugin = { status: 'plugin_unprotected' };
  assert.equal(table([s], { sources: { manual: {} } }).rows[0].cells[0].tone, 'crit');
});
check('the country policy has its own column only where a site reports it', () => {
  const s = site('a.com', 'enforced', 'enforced');
  s.policies.country = NOT;
  const t = table([s, site('b.com', 'enforced', 'enforced')]);
  assert.equal(t.columns[2].label, 'Country policy');
  assert.equal(t.rows[0].cells[2].action.source, 'country');
  assert.equal(t.rows[1].cells[2], null);
  assert.equal(t.rows[0].incomplete, false, 'a site without a country policy is not missing a ban list');
});
check('every hostname has its own level, set only where it has an effect', () => {
  const r = one(site('a.com', 'enforced', 'enforced', { hosts: ['a.com', 'b.com'] }), { levels: { 'a.com': 'off' } });
  assert.deepEqual(r.hosts, [{ host: 'a.com', level: 'off', kind: 'select' }, { host: 'b.com', level: 'standard', kind: 'select' }]);
  const kind = (s) => one(s).hosts[0].kind;
  assert.equal(kind(site('a.com', NOT, 'enforced')), 'needs');
  assert.equal(kind(site('*.a.com', 'enforced', 'enforced')), 'wildcard');
  assert.equal(kind(site('a.com', 'enforced_pre_handler', 'enforced')), 'select');
  assert.equal(kind(site('a.com', { status: 'caddy_unreachable', import: { present: true } }, 'enforced')), 'select');
  assert.equal(kind(site('a.com', { status: 'caddy_unreachable', import: { present: false } }, 'enforced')), 'needs');
  const plug = site('a.com', NOT, 'enforced'); plug.policies.plugin = { status: 'enforced' };
  assert.equal(kind(plug), 'select');
  plug.policies.plugin = { status: 'plugin_unprotected' };
  assert.equal(kind(plug), 'needs');
});
check('a site without a hostname is listed by its address and has no level', () => {
  assert.deepEqual(one(site(':8080', 'enforced', 'enforced', { hosts: [] })).hosts, [{ host: ':8080', level: 'standard', kind: 'none' }]);
});
check('a stored level for a host that left Caddy stays, so it can be removed', () => {
  const t = table([site('a.com', 'enforced', 'enforced')], { levels: { 'old.com': 'relaxed' } });
  assert.deepEqual([t.rows[1].gone, t.rows[1].hosts], [true, [{ host: 'old.com', level: 'relaxed', kind: 'gone' }]]);
  assert.equal(table([site('a.com', 'enforced', 'enforced')], { levels: { 'old.com': 'relaxed' }, sensitivity: false }).rows.length, 1);
});
check('sites follow the Caddyfile, then the ones outside it, then hosts that are gone', () => {
  const at = (h, line) => site(h, 'enforced', 'enforced', { line });
  const t = table([at('c.com', 30), at('ext.com', null), at('a.com', 5), at('b.com', 12)], { levels: { 'old.com': 'off' } });
  assert.deepEqual(t.rows.map(r => r.hosts[0].host), ['a.com', 'b.com', 'c.com', 'ext.com', 'old.com']);
});
check('filters and search narrow the rows, and the counts match them', () => {
  const { rows } = table([site('a.com', 'enforced', 'enforced'), site('b.com', NOT, 'enforced'), site('c.com', 'management', 'management')], { levels: { 'a.com': 'relaxed' } });
  assert.deepEqual(M.siteFilterCounts(rows), { all: 3, gap: 1, tuned: 1 });
  assert.deepEqual(M.filterSites(rows, 'gap', '').map(r => r.hosts[0].host), ['b.com']);
  assert.deepEqual(M.filterSites(rows, 'tuned', '').map(r => r.hosts[0].host), ['a.com']);
  assert.deepEqual(M.filterSites(rows, 'all', ' B.C ').map(r => r.hosts[0].host), ['b.com']);
});
console.log(`\n${passed} passed`);
