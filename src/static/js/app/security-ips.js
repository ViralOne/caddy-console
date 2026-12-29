// "IP addresses" in the Security view: one form and one list for bans and the
// never-ban list. Every value from the API is a text child.
import { h, htm, useState } from '../explore-vendor.js';
import { Icon } from './icons.js';
import { unbanRecords } from './ban-dialog.js';
import { confirmDialog } from './ui/dialog.js';
import { toast } from './ui/toast.js';
import { requestJson as call } from './security-api.js';
import { Alert, Empty, Field, KV, Mark, SectionHead, Select } from './security-ui.js';
import {
  ALLOWLIST_NOTE_MAX, CROWDSEC_WRITE_HINT, IP_ACTIONS, IP_FILTERS, count, createdCell, crowdsecRowAction, errorMessage, evidenceUrl, expiryLabel,
  filterCounts, filterRows, ipHeader, ipRequest, ipRows, neverBanText, outcomeText, protectedLabel, protectedTagText, ruleText, serverIpText,
} from './security-model.js';

const html = htm.bind(h);
const EMPTY = {
  all: 'No addresses yet. Add one above, or from an IP in Explore.',
  manual: 'No manual bans. Ban an address above, or from an IP in Explore.',
  crowdsec: 'No CrowdSec bans right now.',
  never: 'No never-ban addresses added. The built-in ranges below are always protected.',
};

// The action comes first: it decides the durations, and the button repeats it, so the two cannot be mixed up.
function IpForm({ actions, onDone }) {
  const [chosen, setChosen] = useState('ban');
  const action = actions.find(a => a.id === chosen) || actions[0];
  const [durations, setDurations] = useState({});
  const duration = durations[action.id] || action.duration;
  const [value, setValue] = useState('');
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const submit = async (e) => {
    e.preventDefault();
    let req;
    try { req = ipRequest(action.id, { value, duration, text }); } catch (err) { setError(err.message); return; }
    setBusy(true); setError('');
    const r = await call(req.url, 'POST', req.body);
    setBusy(false);
    if (!r.ok) { setError(errorMessage(r.body, r.status)); return; }
    const t = action.id === 'ban' ? outcomeText(r.body, 'ban') : { kind: 'ok', text: neverBanText(r.body.entry?.value || req.body.value, duration) };
    toast(t.text, { kind: t.kind });
    setValue(''); setText('');
    onDone();
  };
  return html`
    <form class="sec-form" onSubmit=${submit} aria-label="Ban or never ban an address">
      ${actions.length > 1 && html`
        <div class="field ip-act"><span class="field-l" id="ip-act-l">Action</span>
          <div class="seg" role="radiogroup" aria-labelledby="ip-act-l">${actions.map(a => html`
            <button key=${a.id} type="button" role="radio" aria-checked=${a.id === action.id ? 'true' : 'false'} onClick=${() => { setChosen(a.id); setError(''); }}>${a.label}</button>`)}
          </div></div>`}
      <${Field} label="IP address or CIDR range">
        <input class="inp mono" type="text" spellcheck="false" autocomplete="off" placeholder="203.0.113.7"
               value=${value} onInput=${e => setValue(e.currentTarget.value)} /></${Field}>
      <${Field} label="Duration" narrow>
        <${Select} key=${action.id} value=${duration} options=${action.durations} onChange=${e => setDurations({ ...durations, [action.id]: e.currentTarget.value })} /></${Field}>
      <${Field} label=${action.textLabel} grow>
        <input class="inp" type="text" maxlength=${action.id === 'never' ? ALLOWLIST_NOTE_MAX : null} value=${text} onInput=${e => setText(e.currentTarget.value)} /></${Field}>
      <button class="btn btn-primary ip-go" type="submit" disabled=${busy}><${Icon} name=${action.id === 'never' ? 'check' : 'shield'} size=${16} />${action.label}</button>
      ${error && html`<p class="form-error" role="alert">${error}</p>`}
    </form>`;
}

/** "ignored, protected" on an address that the policy will never render. */
const ProtectedTag = ({ category }) => html`
  <span class="tag tag-warn" title=${'Protected: ' + protectedLabel(category)}><${Icon} name="warning" size=${12} />${protectedTagText(category)}</span>`;

// Every address in one list; a never-ban entry carries the shield, a ban its source.
function IpList({ rows, cs, stateVersion, canEditNever, onDone, onCopy }) {
  const [filter, setFilter] = useState('all');
  const counts = filterCounts(rows);
  const shown = filterRows(rows, filter);
  const unban = async (r) => { if (await unbanRecords([r.id], r.value)) onDone(); };
  const unbanCrowdsec = async (r) => {
    const ok = await confirmDialog({ title: `Unban ${r.value}?`, body: 'The decision is deleted in CrowdSec and Caddy reloads without it.', confirmLabel: 'Unban', danger: true });
    if (!ok) return;
    const res = await call(`/api/security/crowdsec/decisions/${encodeURIComponent(r.source_id)}`, 'DELETE');
    toast(res.ok ? (res.body?.message || `${r.value} unbanned in CrowdSec.`) : errorMessage(res.body, res.status), { kind: res.ok ? 'ok' : 'error' });
    onDone();
  };
  const removeNever = async (r) => {
    const ok = await confirmDialog({ title: `Remove ${r.value} from the never-ban list?`, body: 'Bans covering it are enforced again and Caddy reloads.', confirmLabel: 'Remove', danger: true });
    if (!ok) return;
    const res = await call(`/api/security/allowlist/${encodeURIComponent(r.entry_id)}`, 'DELETE');
    toast(res.ok ? `${r.value} removed from the never-ban list.` : errorMessage(res.body, res.status), { kind: res.ok ? 'ok' : 'error' });
    onDone();
  };
  const stale = rows.filter(r => r.notSyncing);
  const resetCrowdsec = async () => {
    const ok = await confirmDialog({ title: 'Delete every stored CrowdSec decision?', body: 'CrowdSec is not syncing, so they never expire on their own. Caddy reloads without them.', confirmLabel: 'Reset CrowdSec decisions', danger: true });
    if (!ok) return;
    const res = await call('/api/security/reset', 'POST', { source: 'crowdsec', version: stateVersion, confirm: true });
    toast(res.ok ? 'CrowdSec decisions reset.' : errorMessage(res.body, res.status), { kind: res.ok ? 'ok' : 'error' });
    onDone();
  };
  const needsHint = rows.some(r => crowdsecRowAction(r, cs)?.kind === 'copy');
  return html`
    ${stale.length > 0 && html`
      <${Alert} tone="warn">${count(stale.length)} stored CrowdSec ${stale.length === 1 ? 'decision is' : 'decisions are'} still enforced, but CrowdSec is not syncing.
        <div class="acts"><button class="btn btn-danger sm" type="button" onClick=${resetCrowdsec}>Reset CrowdSec decisions</button></div></${Alert}>`}
    ${rows.length > 0 && html`
      <div class="seg sec-filter" role="radiogroup" aria-label="Filter addresses">${IP_FILTERS.map(f => html`
        <button key=${f.id} type="button" role="radio" aria-checked=${filter === f.id ? 'true' : 'false'} onClick=${() => setFilter(f.id)}>${f.label}<span class="chip-n">${count(counts[f.id])}</span></button>`)}
      </div>`}
    ${!shown.length ? html`<${Empty}>${EMPTY[filter]}</${Empty}>` : html`
    <div class="tbl-wrap">
      <table class="tbl sec-tbl ip-tbl">
        <thead><tr><th>Address</th><th>List</th><th>Reason, rule or note</th><th>By</th><th>Created</th><th>Expiry</th><th class="c-act"><span class="sr">Actions</span></th></tr></thead>
        <tbody>${shown.map(r => {
          const created = createdCell(r.created_at);
          const geo = r.geo ? [r.geo.country_code, r.geo.asn_org].filter(Boolean).join(' · ') : '';
          const act = crowdsecRowAction(r, cs);
          const rule = r.source === 'crowdsec' ? ruleText(r.scenario) : '';
          const evidence = r.source === 'never' ? '' : evidenceUrl(r);
          return html`
            <tr key=${r.id} class=${r.expired ? 'is-expired' : ''}>
              <td class="c-addr"><span class="mono">${r.value}</span>${r.protected && html` <${ProtectedTag} category=${r.protected} />`}${geo && html`<span class="c-geo muted">${geo}</span>`}</td>
              <td data-label="List">${r.source === 'never' ? html`<span class="mk mk-ok"><${Icon} name="shield" size=${13} />${r.sourceLabel}</span>` : r.notSyncing ? html`<${Mark} tone="warn" label=${r.sourceLabel} size=${13} />` : r.sourceLabel}</td>
              <td class=${'c-reason' + (r.detail ? '' : ' is-empty')} data-label="Reason">${r.detail || html`<span class="muted">—</span>`}${rule && html`<span class="c-geo muted">${rule}</span>`}</td>
              <td data-label="By">${r.by}</td>
              <td data-label="Created"><time title=${created.title}>${created.text}</time></td>
              <td data-label="Expiry">${r.expired ? html`<${Mark} tone="none" label="Expired, removed at the next cleanup" />` : expiryLabel(r.expires_at)}</td>
              <td class="c-act">${evidence && html`<a class="btn sm btn-quiet" href=${evidence} title="Its requests in the hour before the ban" aria-label=${'Show requests from ' + r.value}>Show requests</a> `}${r.source === 'never'
                ? canEditNever ? html`<button class="btn sm" type="button" onClick=${() => removeNever(r)} aria-label=${'Remove ' + r.value + ' from the never-ban list'}>Remove</button>` : html`<span class="muted">—</span>`
                : r.source === 'manual'
                ? html`<button class="btn sm" type="button" onClick=${() => unban(r)} aria-label=${'Unban ' + r.value}>Unban</button>`
                : act.kind === 'unban'
                  ? html`<button class="btn sm" type="button" onClick=${() => unbanCrowdsec(r)} aria-label=${'Unban ' + r.value}>Unban</button>`
                  : act.kind === 'copy'
                    ? html`<button class="btn sm btn-quiet" type="button" title=${act.cmd} onClick=${() => onCopy(act.cmd, 'cscli command')}><${Icon} name="copy" size=${14} />Copy cscli command</button>`
                    : html`<span class="muted">—</span>`}</td>
            </tr>`;
        })}</tbody>
      </table>
    </div>`}
    ${needsHint && html`<p class="sec-p sec-detail">${CROWDSEC_WRITE_HINT}</p>`}`;
}

// Long and rarely needed: a one-line summary that opens into the full list.
function Protected({ groups }) {
  if (!groups.length) return null;
  const ranges = groups.reduce((n, g) => n + g.values.length, 0);
  return html`
    <details class="disclose sec-never">
      <summary>
        <${Icon} name="chevron-right" size=${14} />
        <span class="disclose-t">Always protected: ${ranges} built-in ${ranges === 1 ? 'range' : 'ranges'}</span>
        <span class="disclose-s">${groups.map(g => g.label).join(', ')}</span>
      </summary>
      <${KV} label="Never banned" rows=${groups.map(g => ({ k: g.label, v: g.values.join('  '), mono: true }))} />
    </details>`;
}

export function IpSection({ records, error, cs, allowlist, serverIp, limits, builtin, stateVersion, writable, onDone, onCopy }) {
  const rows = ipRows(records, cs, allowlist?.entries);
  const server = serverIpText(serverIp);
  const canEditNever = writable && !!allowlist && !allowlist.corrupt;
  const serverNote = server && html`<${Alert} tone=${server.tone}>${server.text}</${Alert}>`;
  return html`
    <section class="sec-s" aria-labelledby="sec-bans-h">
      <${SectionHead} id="sec-bans-h" title="IP addresses" desc=${ipHeader(rows, limits)} />
      ${server?.tone === 'warn' && serverNote}
      ${allowlist?.corrupt && html`<${Alert} tone="crit">${allowlist.corrupt}.</${Alert}>`}
      ${writable
        ? html`<${IpForm} actions=${IP_ACTIONS.filter(a => a.id !== 'never' || canEditNever)} onDone=${onDone} />`
        : html`<${Alert} tone="warn">Changes are paused until the problem above is resolved.</${Alert}>`}
      ${error && html`<${Alert} tone="crit">${error}</${Alert}>`}
      ${(!error || rows.length > 0) && html`<${IpList} rows=${rows} cs=${cs} stateVersion=${stateVersion} canEditNever=${canEditNever} onDone=${onDone} onCopy=${onCopy} />`}
      <${Protected} groups=${builtin} />
      ${server && server.tone !== 'warn' && serverNote}
      <p class="sec-p sec-detail">Never ban wins: a new ban on such an address is refused, and a ban that already covers it stops being enforced.</p>
    </section>`;
}
