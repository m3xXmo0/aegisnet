import { useState } from 'react';
import { Dialog } from './Dialog';
import type { Dashboard } from '../dashboard';
import type { Protocol, RuleAction } from '../types/ipc';
import { target, validAddress } from '../api/rules';
import { aegisApi as api } from '../api/client';
const types = ['Application', 'Domain', 'IP / CIDR', 'Port'];
export function CreateRuleModal({ d, path }: { d: Dashboard; path: string }) {
  const [kind, choose] = useState(path ? 'Domain' : 'Application');
  const [error, setError] = useState('');
  const close = () => d.setCustom(undefined);
  async function save(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const read = (key: string) => String(form.get(key) ?? '').trim();
    const value = read('value');
    if (!read('name')) return setError('Enter a rule name.');
    const t = target({ exePath: path || null, protocol: (read('protocol') || null) as Protocol | null });
    if (kind === 'Application') {
      if (!/^(?:[a-z]:\\|\\\\)[^*?"<>|]+\.exe$/i.test(value))
        return setError('Use a full Windows path ending in .exe.');
      t.exePath = value;
    } else if (kind === 'Domain') {
      if (
        value.length > 253 ||
        !value.includes('.') ||
        validAddress(value) ||
        value.split('.').some((s) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(s))
      )
        return setError('Enter a domain such as api.github.com without a protocol or path.');
      t.domain = value.toLowerCase();
    } else if (kind === 'IP / CIDR') {
      if (!validAddress(value)) return setError('Enter a valid IPv4 or IPv6 address or CIDR range.');
      if (value.includes('/')) t.remoteCidr = value;
      else t.remoteIp = value;
    } else {
      if (!/^\d+$/.test(value) || +value < 1 || +value > 65535)
        return setError('Port must be an integer from 1 to 65535.');
      t.remotePort = Number(value);
    }
    if (
      await d.perform(
        () =>
          api.createFirewallRule({
            name: read('name'),
            target: t,
            action: read('action') as RuleAction,
            priority: Number(read('priority')),
          }),
        'Rule created',
      )
    )
      close();
  }
  return (
    <Dialog title="New outbound rule" close={close} toast={d.toast}>
      <form onSubmit={save} className="form">
        <label>
          Rule name
          <input required name="name" maxLength={100} placeholder="e.g. Block diagnostics" />
        </label>
        {path && <code>{path}</code>}
        <div className="fields">
          <label>
            Action
            <select name="action">
              <option value="block">Block</option>
              <option value="allow">Allow</option>
              <option value="ask">Ask</option>
            </select>
          </label>
          <label>
            Target type
            <select
              value={kind}
              onChange={(e) => {
                choose(e.target.value);
                setError('');
              }}
            >
              {types.map((t) => (
                <option key={t}>{t}</option>
              ))}
            </select>
          </label>
        </div>
        <label>
          {kind === 'Application' ? 'Executable path' : kind}
          <input
            required
            key={kind}
            name="value"
            defaultValue={kind === 'Application' ? path : ''}
            readOnly={!!path && kind === 'Application'}
            placeholder={
              ['C:\\Program Files\\App\\App.exe', 'api.github.com', '192.0.2.0/24', '443'][
                types.indexOf(kind)
              ]
            }
          />
        </label>
        <div className="fields">
          <label>
            Protocol
            <select name="protocol">
              <option value="">Any</option>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
              {kind !== 'Port' && <option value="icmp">ICMP</option>}
            </select>
          </label>
          <label>
            Priority
            <input type="number" min="0" max="65535" required name="priority" defaultValue="100" />
          </label>
        </div>
        {error && (
          <p role="alert" className="danger">
            {error}
          </p>
        )}
        <div className="submit">
          <button type="button" className="button" onClick={close}>
            Cancel
          </button>
          <button className="button primary">Create rule</button>
        </div>
      </form>
    </Dialog>
  );
}
