import { useState } from 'react';
import { Trash2, Plus } from 'lucide-react';
import type { Dashboard } from './dashboard';
import { protection, Switch } from './components/Common';
import { Dialog } from './components/Dialog';
import { aegisApi as api } from './api/client';
import { matches, absolute } from './utils/format';
import { criticalProcess, expired } from './api/rules';
export function FirewallPage({ d }: { d: Dashboard }) {
  const s = d.data.settings;
  const { label, tone, note, Icon, skipped } = protection(d.data);
  const [deletingId, remove] = useState<string>();
  const deleting = d.data.rules.find((rule) => rule.id === deletingId);
  const rules = d.data.rules.filter((r) =>
    matches(d.search, r.name, r.action, r.notes, ...Object.values(r.target)),
  );
  return (
    <>
      <section className="panel securityBar">
        <div>
          <h2 className={tone}>
            <Icon />
            {label}
          </h2>
          <p>{note}</p>
        </div>
        <div>
          Default outbound{' '}
          <span className={'pill ' + s.defaultOutboundAction}>{s.defaultOutboundAction}</span>
        </div>
        <div className="inline">
          Ask-to-Connect
          <Switch
            label="Ask for new connections"
            on={s.askToConnectEnabled}
            change={(askToConnectEnabled) => d.update({ askToConnectEnabled })}
          />
        </div>
      </section>
      {!!skipped.length && (
        <div className="banner warn skipped">
          <strong>Windows does not enforce these rules</strong>
          <ul>
            {skipped.map((rule) => (
              <li key={rule.id}>
                {rule.name}: {rule.reason}
              </li>
            ))}
          </ul>
        </div>
      )}
      {!!d.queue.length && (
        <div className="banner warn">
          <button onClick={() => d.setAsking(true)}>
            Review {d.queue.length} pending connection requests
          </button>
        </div>
      )}
      <div className="panelTitle">
        <h2>
          Firewall rules <span className="count">{rules.length}</span>
        </h2>
        <button className="button primary" onClick={() => d.setCustom('')}>
          <Plus />
          New rule
        </button>
      </div>
      <div className="panel gridTable">
        <table>
          <thead>
            <tr>
              {['Enabled', 'Rule', 'Action', 'Target', 'Protocol', 'Priority', 'Hits', ''].map((c) => (
                <th key={c}>{c}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rules.map((r) => {
              const t = r.target;
              const summary = [
                t.exePath?.split('\\').at(-1),
                t.domain,
                t.remoteIp,
                t.remoteCidr,
                t.remotePort && 'Port ' + t.remotePort,
              ]
                .filter(Boolean)
                .join(' · ');
              return (
                <tr key={r.id} className={expired(r) ? 'expired' : undefined}>
                  <td>
                    <Switch
                      label={r.name}
                      on={r.enabled}
                      change={(on) =>
                        d.perform(
                          () => api.toggleFirewallRule(r.id, on),
                          on ? 'Rule enabled' : 'Rule disabled',
                          on && r.action === 'block' ? criticalProcess(t.exePath) : undefined,
                        )
                      }
                    />
                  </td>
                  <td title={r.notes ?? undefined}>
                    {r.name}{' '}
                    {expired(r) && (
                      <span className="pill warn" title={'Since ' + absolute(r.expiresAtMs!)}>
                        Expired
                      </span>
                    )}
                    <small>{absolute(r.createdAtMs)}</small>
                  </td>
                  <td>
                    <span className={'pill ' + r.action}>{r.action.toUpperCase()}</span>
                  </td>
                  <td title={t.exePath ?? undefined}>
                    {summary || 'Any destination'}
                    <small>{t.direction ?? 'Both directions'}</small>
                  </td>
                  <td>{t.protocol?.toUpperCase() ?? 'Any'}</td>
                  <td>{r.priority}</td>
                  <td>{r.hitCount.toLocaleString()}</td>
                  <td>
                    <button
                      className="icon blockAction"
                      title={'Delete ' + r.name}
                      onClick={() => remove(r.id)}
                    >
                      <Trash2 />
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {!rules.length && <div className="empty">No matching rules. Clear search or create a rule.</div>}
      </div>
      {deleting && (
        <Dialog
          title={deleting.enabled ? 'Delete enabled rule?' : 'Delete rule?'}
          close={() => remove(undefined)}
          toast={d.toast}
        >
          <p>This permanently removes “{deleting.name}” from the firewall.</p>
          {deleting.enabled && (
            <p className="warn" role="alert">
              This {deleting.action} rule is enabled. Deleting it can immediately change which
              connections are allowed.
            </p>
          )}
          <div className="submit">
            <button className="button" onClick={() => remove(undefined)}>
              Cancel
            </button>
            <button
              className="button danger"
              onClick={async () => {
                if (await d.perform(() => api.deleteFirewallRule(deleting.id), 'Rule deleted'))
                  remove(undefined);
              }}
            >
              Delete rule
            </button>
          </div>
        </Dialog>
      )}
    </>
  );
}
