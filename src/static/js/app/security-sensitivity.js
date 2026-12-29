// "CrowdSec sensitivity" in the Security view: per site, how much the two rules
// that also ban ordinary visitors tolerate. Wording lives in security-model.js.
import { h, htm, useState } from '../explore-vendor.js';
import { toast } from './ui/toast.js';
import { requestJson as call } from './security-api.js';
import { Empty, KV, SectionHead, Select } from './security-ui.js';
import { SENSITIVITY, SENSITIVITY_ROWS, errorMessage, saveNotice, sensitivityRows } from './security-model.js';

const html = htm.bind(h);

export function SensitivitySection({ sites, levels, writable, onDone }) {
  const [busy, setBusy] = useState(null);
  const rows = sensitivityRows(sites, levels);
  const save = async (host, level) => {
    setBusy(host);
    const r = await call('/api/security/detection', 'PUT', { host, level });
    const n = r.ok ? saveNotice(`Sensitivity for ${host}`, r.body) : { kind: 'error', text: errorMessage(r.body, r.status) };
    toast(n.text, { kind: n.kind });
    await onDone();
    setBusy(null);
  };
  return html`
    <section class="sec-s" aria-labelledby="sec-sens-h">
      <${SectionHead} id="sec-sens-h" title="CrowdSec sensitivity" desc="Relax the two rules that can ban ordinary visitors of a busy app. Password guessing, exploit and scanner rules always stay on." />
      <${KV} label="Sensitivity levels" rows=${SENSITIVITY_ROWS} />
      ${!rows.length ? html`<${Empty}>No sites with a hostname in the running configuration.</${Empty}>` : html`
      <div class="tbl-wrap">
        <table class="tbl sec-tbl">
          <thead><tr><th>Site</th><th>Sensitivity</th></tr></thead>
          <tbody>${rows.map(r => html`
            <tr key=${r.host}>
              <td class="c-addr"><span class="mono">${r.host}</span>${r.note && html`<span class="c-geo muted">${r.note}</span>`}</td>
              <td data-label="Sensitivity"><label><span class="sr">Sensitivity for ${r.host}</span>
                <${Select} value=${r.level} options=${SENSITIVITY} disabled=${r.wildcard || !writable || busy !== null} onChange=${e => save(r.host, e.currentTarget.value)} /></label></td>
            </tr>`)}</tbody>
        </table>
      </div>`}
      <p class="sec-p sec-detail">A site needs the CrowdSec ban import, and CrowdSec needs the rule files of this release (docs/security.md).</p>
    </section>`;
}
