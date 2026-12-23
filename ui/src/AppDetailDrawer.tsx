import { useState } from 'react';
import { Copy, ShieldBan, ShieldCheck, Plus } from 'lucide-react';
import type { AppTrafficSummary } from './types/ipc';
import type { Dashboard } from './dashboard';
import { Dialog } from './components/Dialog';
import { absolute, endpoint, formatBytes, total } from './utils/format';
export function AppDetailDrawer({
  app,
  d,
  close,
}: {
  app: AppTrafficSummary;
  d: Dashboard;
  close: () => void;
}) {
  const [tab, setTab] = useState('Contacted domains');
  const rows = d.data.rows.filter((r) => r.process.exePath === app.exePath);
  const groups = new Map<string, number>();
  for (const row of rows) {
    const key = tab === 'Countries' ? (row.geo?.countryName ?? 'Unknown') : (row.domain ?? row.remoteIp);
    groups.set(key, (groups.get(key) ?? 0) + total(row));
  }
  return (
    <Dialog title={app.name} close={close} drawer toast={d.toast}>
      <div className="inline">
        <span className={'pill ' + (app.isSigned ? 'allow' : 'warn')}>
          {app.isSigned ? 'Signed' : 'Unsigned'}
        </span>
        {app.publisher ?? 'Unknown publisher'}
        <span className={'pill ' + app.firewallStatus}>{app.firewallStatus}</span>
      </div>
      <div className="path">
        <code>{app.exePath}</code>
        <button className="icon" title="Copy path" onClick={() => d.copy(app.exePath)}>
          <Copy />
        </button>
      </div>
      <div className="actions">
        <button className="button danger" onClick={() => d.quickRule(app.exePath)}>
          <ShieldBan />
          Block all outbound
        </button>
        <button className="button allow" onClick={() => d.quickRule(app.exePath, true)}>
          <ShieldCheck />
          Allow all
        </button>
        <button className="button" onClick={() => d.setCustom(app.exePath)}>
          <Plus />
          Create custom rule
        </button>
      </div>
      <div className="segments">
        {['Contacted domains', 'Connections', 'Countries'].map((name) => (
          <button key={name} aria-pressed={tab === name} onClick={() => setTab(name)}>
            {name}
          </button>
        ))}
      </div>
      {tab === 'Connections' ? (
        <>
          <div className="toolbar">
            <span>Active & historical</span>
            <button
              className="link"
              onClick={() => d.navigate('Connections', '', { exePath: app.exePath })}
            >
              Explore log
            </button>
          </div>
          {rows.map((r) => (
            <div key={r.id} className="detailRow">
              <div>
                {r.domain ?? r.remoteIp}
                <small>
                  {endpoint(r.remoteIp, r.remotePort)} · {absolute(r.lastSeenMs)}
                </small>
              </div>
              <span className={r.isActive ? 'allow' : r.action === 'block' ? 'danger' : 'muted'}>
                {r.isActive ? 'Active' : r.action === 'block' ? 'Blocked' : 'Closed'}
              </span>
            </div>
          ))}
        </>
      ) : (
        [...groups]
          .sort((a, b) => b[1] - a[1])
          .map(([name, value]) => (
            <div className="detailRow" key={name}>
              {name}
              <span>{formatBytes(value)}</span>
            </div>
          ))
      )}
      {!rows.length && <div className="empty">No connections in this range.</div>}
    </Dialog>
  );
}
