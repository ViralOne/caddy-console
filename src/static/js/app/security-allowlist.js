// "Never ban this IP" in the Explore IP popover. The Security view's own form is in security-ips.js.
import { formDialog } from './ui/dialog.js';
import { toast } from './ui/toast.js';
import { requestJson as call } from './security-api.js';
import { ALLOW_DURATIONS, allowlistPayload, errorMessage, neverBanText } from './security-model.js';

/** Ask how long, then POST one entry; true when it was stored. */
export async function neverBan(ip) {
  const values = await formDialog({
    title: `Never ban ${ip}`,
    body: 'New bans are refused and existing bans covering it stop being enforced. Caddy reloads.',
    confirmLabel: 'Never ban',
    fields: [
      { name: 'duration', label: 'Duration', type: 'select', value: '24h', options: ALLOW_DURATIONS.map(d => ({ value: d.id, label: d.label })) },
      { name: 'note', label: 'Note (optional)', type: 'text', value: '' },
    ],
    validate: (v) => { try { allowlistPayload({ ...v, value: ip }); return null; } catch (e) { return e.message; } },
  });
  if (!values) return false;
  const payload = allowlistPayload({ ...values, value: ip });
  const r = await call('/api/security/allowlist', 'POST', payload);
  toast(r.ok ? neverBanText(payload.value, payload.duration) : errorMessage(r.body, r.status), { kind: r.ok ? 'ok' : 'error' });
  return r.ok;
}
