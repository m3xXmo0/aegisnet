import { useState } from 'react';
import { Dialog } from './Dialog';
import type { Dashboard } from '../dashboard';
import type { Protocol, RuleAction } from '../types/ipc';
import { criticalProcess, target, validAddress, validDomain } from '../api/rules';
import { hasControls, integerInRange, validExecutable } from '../utils/validation';
import { aegisApi as api } from '../api/client';
const types = ['Application', 'Domain', 'IP / CIDR', 'Port'];
export function CreateRuleModal({ d, path }: { d: Dashboard; path: string }) {
  const [kind, choose] = useState(path ? 'Domain' : 'Application');
  const [error, setError] = useState('');
  const close = () => d.setCustom(undefined);
  async function save(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const read = (key: string) => String(form.get(key) ?? '');
    if (hasControls(path) || [...form.values()].some((field) => hasControls(String(field))))
      return setError('Remove control characters from the rule.');
    const value = read('value').trim();
    const name = read('name').trim();
    const priority = read('priority');
    const action = read('action');
    const protocol = read('protocol');
    if (!name || name.length > 100) return setError('Enter a rule name of up to 100 characters.');
    if (!integerInRange(priority, 0, 65535))
      return setError('Priority must be an integer from 0 to 65535.');
    if (
      !['block', 'allow', 'ask'].includes(action) ||
      !['', 'tcp', 'udp', 'icmp'].includes(protocol) ||
      (kind === 'Port' && protocol === 'icmp')
    )
      return setError('Select a valid action and protocol.');
    const t = target({ exePath: path || null, protocol: (protocol || null) as Protocol | null });
    if (kind === 'Application') {
      if (!validExecutable(value)) return setError('Use a full Windows path ending in .exe.');
      t.exePath = value;
    } else if (kind === 'Domain') {
      if (!validDomain(value))
        return setError('Enter a domain such as api.github.com without a protocol or path.');
      t.domain = value.toLowerCase();
    } else if (kind === 'IP / CIDR') {
      if (!validAddress(value)) return setError('Enter a valid IPv4 or IPv6 address or CIDR range.');
      if (value.includes('/')) t.remoteCidr = value;
      else t.remoteIp = value;
    } else {
      if (!integerInRange(value, 1, 65535)) return setError('Port must be an integer from 1 to 65535.');
      t.remotePort = Number(value);
    }
    setError('');
    if (
      await d.perform(
        () =>
          api.createFirewallRule({
            name,
            target: t,
            action: action as RuleAction,
            priority: Number(priority),
          }),
        'Rule created',
        action === 'block' ? criticalProcess(t.exePath) : undefined,
      )
    )
      close();
  }
  return (
    <Dialog title="New outbound rule" close={close} toast={d.toast}>
      <form onSubmit={save} className="form" noValidate>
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
