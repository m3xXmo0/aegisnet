import { useState } from 'react';
import { ArrowUpDown, ArrowUp, ArrowDown } from 'lucide-react';
import { AppIcon, AppAction } from './components/Common';
import { AppDetailDrawer } from './AppDetailDrawer';
import type { Dashboard } from './dashboard';
import { formatBytes, formatSpeed, total, matches } from './utils/format';
import './styles/explorers.css';

const columns = {
  name: 'Application',
  publisher: 'Publisher',
  bytesReceived: 'Download',
  bytesSent: 'Upload',
  total: 'Total',
  speed: 'Live speed',
  activeConnections: 'Active',
  uniqueDomains: 'Domains',
  uniqueCountries: 'Countries',
  firewallStatus: 'Firewall',
};
type Sort = keyof typeof columns;
export function AppsPage({ d }: { d: Dashboard }) {
  const selected = d.filter.exePath;
  const select = (exePath: string) => d.setFilter(exePath ? { exePath } : {});
  const [sort, setSort] = useState<Sort>('total');
  const [ascending, setAscending] = useState(false);
  const apps = d.data.apps
    .filter((a) =>
      matches(
        d.search,
        a.name,
        a.publisher,
        a.exePath,
        a.isSigned ? 'signed' : 'unsigned',
        a.firewallStatus,
      ),
    )
    .map((a) => ({ ...a, total: total(a), speed: a.currentDownloadBps + a.currentUploadBps }))
    .sort(
      (a, b) =>
        String(a[sort]).localeCompare(String(b[sort]), 'en', { numeric: true }) * (ascending ? 1 : -1),
    );
  const current = apps.find((a) => a.exePath === selected);
  return (
    <>
      <div className="toolbar">
        <span>{apps.length} applications</span>
        <span className="muted">Select an application to inspect traffic</span>
      </div>
      <div className="panel gridTable">
        <table>
          <thead>
            <tr>
              {(Object.keys(columns) as Sort[]).map((key) => {
                const Icon = sort === key ? (ascending ? ArrowUp : ArrowDown) : ArrowUpDown;
                return (
                  <th
                    key={key}
                    aria-sort={sort !== key ? 'none' : ascending ? 'ascending' : 'descending'}
                  >
                    <button
                      onClick={() => {
                        setSort(key);
                        setAscending(sort === key ? !ascending : key === 'name');
                      }}
                    >
                      {columns[key]}
                      <Icon />
                    </button>
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {apps.map((a) => (
              <tr key={a.exePath} className="selectable" onClick={() => select(a.exePath)}>
                <td>
                  <button className="appName">
                    <AppIcon app={a} />
                    {a.name}
                  </button>
                  <small className={a.isSigned ? 'allow' : 'warn'}>
                    {a.isSigned ? 'Signed' : 'Unsigned'}
                  </small>
                </td>
                <td className="publisher">{a.publisher ?? 'Unknown'}</td>
                <td className="down">{formatBytes(a.bytesReceived)}</td>
                <td className="up">{formatBytes(a.bytesSent)}</td>
                <td>{formatBytes(a.total)}</td>
                <td>{formatSpeed(a.speed)}</td>
                <td>{a.activeConnections}</td>
                <td>{a.uniqueDomains}</td>
                <td>{a.uniqueCountries}</td>
                <td>
                  <div className="inline">
                    <span className={'pill ' + a.firewallStatus}>{a.firewallStatus}</span>
                    <AppAction app={a} d={d} />
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!apps.length && <div className="empty">No applications match this search and time range.</div>}
      </div>
      {current && <AppDetailDrawer app={current} d={d} close={() => select('')} />}
    </>
  );
}
