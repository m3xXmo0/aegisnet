import { useState } from 'react';
import { ShieldCheck, ShieldBan } from 'lucide-react';
import type { Dashboard } from '../dashboard';
import type { AskToConnectPrompt, AskToConnectDecision } from '../types/ipc';
import { aegisApi as api } from '../api/client';
import { criticalProcess } from '../api/rules';
import { endpoint, flag } from '../utils/format';
import { AppIcon } from './Common';
import { Dialog } from './Dialog';
export function AskToConnectModal({ d, prompt: p }: { d: Dashboard; prompt: AskToConnectPrompt }) {
  const [scope, setScope] = useState<AskToConnectDecision['scope']>('endpoint');
  const [remember, setRemember] = useState(false);
  const settle = () => d.setQueue((queue) => queue.filter((item) => item.promptId !== p.promptId));
  const decide = (action: 'allow' | 'block') =>
    d.perform(
      () =>
        api.respondAskToConnect({ promptId: p.promptId, action, remember, scope }).then(settle, (e) => {
          // Settled elsewhere. It must not keep the others waiting.
          if (e?.code === 'PROMPT_NOT_FOUND') settle();
          throw e;
        }),
      action === 'allow' ? 'Decision recorded · Allow' : 'Decision recorded · Block',
      action === 'block' ? criticalProcess(p.process.exePath, p.process.name) : undefined,
    );
  return (
    <Dialog
      title={'Ask-to-Connect · ' + d.queue.length + ' pending'}
      close={() => d.setAsking(false)}
      toast={d.toast}
    >
      <div className="form">
        <h3>
          <AppIcon app={p.process} />
          {p.process.name}
          <span className={'pill ' + (p.process.isSigned ? 'allow' : 'warn')}>
            {p.process.isSigned ? 'Signed' : 'Unsigned'}
          </span>
        </h3>
        <code className="muted">{p.process.exePath}</code>
        <section className="panel destination">
          <strong>{p.domain ?? 'Unresolved destination'}</strong>
          <code>
            {p.protocol.toUpperCase()} · {endpoint(p.remoteIp, p.remotePort)}
          </code>
          {p.geo && (
            <p>
              {flag(p.geo.countryCode)}{' '}
              {[p.geo.city, p.geo.countryName, p.geo.org].filter(Boolean).join(' · ')}
            </p>
          )}
        </section>
        <div className="segments">
          {(['endpoint', 'app'] as const).map((s) => (
            <button key={s} aria-pressed={scope === s} onClick={() => setScope(s)}>
              {s === 'endpoint' ? 'This endpoint only' : 'Entire app'}
            </button>
          ))}
        </div>
        <label className="checkbox">
          <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} />
          Remember permanently
        </label>
        <div className="fields">
          <button className="button deny" onClick={() => decide('block')}>
            <ShieldBan />
            Block
          </button>
          <button className="button accept" onClick={() => decide('allow')}>
            <ShieldCheck />
            Allow
          </button>
        </div>
      </div>
    </Dialog>
  );
}
