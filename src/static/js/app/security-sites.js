// "Sites" in the Security view: one table with what every site enforces and how
// strict CrowdSec is with its visitors. Rows come from security-sites-model.js.
import { h, htm, useState } from '../explore-vendor.js';
import { Icon } from './icons.js';
import { toast } from './ui/toast.js';
import { requestJson as call } from './security-api.js';
import { CodeLine, Empty, Mark, SectionHead, Select } from './security-ui.js';
import { SENSITIVITY, SOURCE_LABELS, count, errorMessage, saveNotice } from './security-model.js';
import { SITE_FILTERS, filterSites, siteFilterCounts, siteTable } from './security-sites-model.js';

const html = htm.bind(h);

function insertImport(line, source) {
  document.dispatchEvent(new CustomEvent('app:insert-ban-import', { detail: { line, source } }));
}

function Disclose({ title, hint, children }) {
  return html`
    <details class="disclose">
      <summary><${Icon} name="chevron-right" size=${14} /><span class="disclose-t">${title}</span><span class="disclose-s">${hint}</span></summary>
      <div class="disclose-b">${children}</div>
    </details>`;
}

const Levels = () => html`
  <${Disclose} title="What the sensitivity levels allow" hint="Standard 40 pages, Relaxed 200, Off no limit">
    <table class="tbl sst-levels">
      <thead><tr><th scope="col">One visitor is banned after</th><th scope="col">Standard</th><th scope="col">Relaxed</th><th scope="col">Off</th></tr></thead>
      <tbody>
        <tr><th scope="row">Different pages, faster than 2 per second</th><td>40</td><td>200</td><td>Never</td></tr>
        <tr><th scope="row">Different 400, 403 or 404 errors, faster than 1 every 10 seconds</th><td>10</td><td>50</td><td>Never</td></tr>
      </tbody>
    </table>
    <p class="sec-p sec-detail">Password guessing, exploit and scanner rules stay on at every level. CrowdSec needs the rule files of this release (docs/security.md).</p>
  </${Disclose}>`;

function PolicyCell({ cell, label, row, span, sources, onCopy }) {
  if (!cell) return html`<td class="sst-pol" data-label=${label} rowspan=${span}><span class="muted">—</span></td>`;
  const act = cell.action;
  const target = `${SOURCE_LABELS[act?.source] || ''} import for ${row.hosts[0].host}`;
  return html`
    <td class="sst-pol" data-label=${label} rowspan=${span}>
      <div class="sst-cell" title=${cell.detail || null}>
        <${Mark} tone=${cell.tone} label=${cell.label} />
        ${act?.kind === 'insert' && html`<button class="btn sm" type="button" aria-label=${`Add ${target}`} onClick=${() => insertImport(row.line, act.source)}>Add import</button>`}
        ${act?.kind === 'copy' && html`<button class="btn sm btn-quiet" type="button" aria-label=${`Copy ${target}`} onClick=${() => onCopy(sources[act.source].import_line, 'Import line')}><${Icon} name="copy" size=${14} />Copy import</button>`}
      </div>
      ${cell.note && html`<span class="sst-note">${cell.note}</span>`}
    </td>`;
}

function LevelCell({ h: host, disabled, onSave }) {
  const label = SENSITIVITY.find(o => o.id === host.level)?.label || host.level;
  const body = {
    select: () => html`<label><span class="sr">CrowdSec sensitivity for ${host.host}</span>
      <${Select} value=${host.level} options=${SENSITIVITY} disabled=${disabled} onChange=${e => onSave(host.host, e.currentTarget.value)} /></label>`,
    needs: () => html`<span class="muted">Needs CrowdSec bans${host.level !== 'standard' && ` (set to ${label})`}</span>`,
    wildcard: () => html`<span class="muted">Standard</span><span class="sst-note">Fixed for wildcards: it would also apply to sites with their own name.</span>`,
    gone: () => html`<div class="sst-cell"><span>${label}</span><button class="btn sm" type="button" disabled=${disabled} aria-label=${`Remove the level of ${host.host}`} onClick=${() => onSave(host.host, 'standard')}>Remove</button></div>`,
    none: () => html`<span class="muted">—</span>`,
  }[host.kind];
  return html`<td class="sst-lvl" data-label="CrowdSec sensitivity">${body()}</td>`;
}

// A site block is one row per hostname; its policies span them, because one block enforces for all of them.
function SiteRows({ row, columns, sensitivity, ...rest }) {
  const n = row.hosts.length;
  const wide = columns.length + (sensitivity ? 1 : 0);
  return row.hosts.map((host, i) => html`
    <tr key=${host.host} class=${(i < n - 1 ? 'sst-join' : '') + (row.crit ? ' is-crit' : '')}>
      <td class="sst-host"><span class="mono">${host.host}</span>${i === n - 1 && row.line && html`<span class="sst-note">line ${row.line}${n > 1 && ', same site block'}</span>`}</td>
      ${row.console
        ? i === 0 && html`<td class="sst-wide muted" colspan=${wide} rowspan=${n}>This console. Never blocked, so a ban cannot lock you out.</td>`
        : html`
          ${row.gone && html`<td class="sst-wide muted" colspan=${columns.length}>No longer in Caddy. Its level is still stored.</td>`}
          ${!row.gone && i === 0 && columns.map((c, k) => html`<${PolicyCell} key=${c.key} cell=${row.cells[k]} label=${c.label} row=${row} span=${n} sources=${rest.sources} onCopy=${rest.onCopy} />`)}
          ${sensitivity && html`<${LevelCell} h=${host} disabled=${rest.disabled} onSave=${rest.onSave} />`}`}
    </tr>`);
}

export function SitesSection({ sites, sources, plugin, levels, sensitivity, writable, onDone, onCopy }) {
  const [filter, setFilter] = useState('all');
  const [query, setQuery] = useState('');
  const [busy, setBusy] = useState(false);
  const { columns, rows } = siteTable(sites, { sources, levels, plugin, sensitivity });
  const counts = siteFilterCounts(rows);
  const shown = filterSites(rows, filter, query);
  const save = async (host, level) => {
    setBusy(true);
    const r = await call('/api/security/detection', 'PUT', { host, level });
    const n = r.ok ? saveNotice(`Sensitivity for ${host}`, r.body) : { kind: 'error', text: errorMessage(r.body, r.status) };
    toast(n.text, { kind: n.kind });
    await onDone();
    setBusy(false);
  };
  return html`
    <section class="sec-s" aria-labelledby="sec-sites-h">
      <${SectionHead} id="sec-sites-h" title="Sites" desc=${sensitivity
        ? "What each site enforces, proven from Caddy's running configuration, and how strict CrowdSec is with its visitors."
        : "What each site enforces, proven from Caddy's running configuration."} />
      ${!rows.length ? html`<${Empty}>No sites in the running configuration.</${Empty}>` : html`
        <div class="sst-bar">
          <div class="seg" role="radiogroup" aria-label="Filter sites">${SITE_FILTERS.filter(f => sensitivity || f.id !== 'tuned').map(f => html`
            <button key=${f.id} type="button" role="radio" aria-checked=${filter === f.id ? 'true' : 'false'} onClick=${() => setFilter(f.id)}>${f.label}<span class="chip-n">${count(counts[f.id])}</span></button>`)}
          </div>
          <span class="inp-icon sst-find"><${Icon} name="filter" size=${14} /><input class="inp" type="search" placeholder="Find a site" aria-label="Find a site" value=${query} onInput=${e => setQuery(e.currentTarget.value)} /></span>
        </div>
        ${sensitivity && html`<${Levels} />`}
        ${!shown.length ? html`<${Empty}>No site matches. Clear the search or choose All.</${Empty}>` : html`
        <table class="tbl sst">
          <thead><tr><th scope="col" class="sst-h">Site</th>${columns.map(c => html`<th scope="col" key=${c.key}>${c.label}</th>`)}${sensitivity && html`<th scope="col" class="sst-l">CrowdSec sensitivity</th>`}</tr></thead>
          ${shown.map(r => html`<tbody key=${r.key}><${SiteRows} row=${r} columns=${columns} sensitivity=${sensitivity} sources=${sources} disabled=${!writable || busy} onSave=${save} onCopy=${onCopy} /></tbody>`)}
        </table>`}`}
      <${Disclose} title="Import lines" hint="For Caddyfiles you edit outside the console">
        <div class="codelines">${Object.entries(sources).map(([n, s]) => html`<${CodeLine} key=${n} label=${SOURCE_LABELS[n] || n} code=${s.import_line} onCopy=${onCopy} />`)}</div>
      </${Disclose}>
    </section>`;
}
