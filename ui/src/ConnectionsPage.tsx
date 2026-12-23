import { useState } from 'react';
import { Ban, ShieldBan, X } from 'lucide-react';
import { AppIcon } from './components/Common';
import { connectionBatch, type Dashboard } from './dashboard';
import { absolute, endpoint, formatBytes, flag, matches, time } from './utils/format';

export function ConnectionsPage({ d }: { d: Dashboard }) {
  const [protocol, setProtocol] = useState('');
  const [limit, show] = useState(100);
  const q = d.filter;
  const fetched = q.limit ?? connectionBatch;
  const moreAvailable = d.data.rows.length >= fetched;
  const countries = new Map(d.data.nodes.map((n) => [n.countryCode, n.countryName]));
  const rows = d.data.rows.filter(
    (r) =>
      (!protocol || r.protocol === protocol) &&
      matches(
        d.search,
        r.process.name,
        r.process.exePath,
        r.process.pid,
        r.domain,
        r.remoteIp,
        endpoint(r.remoteIp, r.remotePort),
        r.geo?.city,
        r.geo?.countryName,
        r.protocol,
        r.localIp,
        r.action,
      ),
  );
  const selected = q.activeOnly
    ? 'Active only'
    : q.action === 'block'
      ? 'Blocked'
      : q.action === 'allow'
        ? 'Allowed'
        : 'All';
  return (
    <>
      <div className="toolbar">
        <div className="segments">
          {['All', 'Active only', 'Blocked', 'Allowed'].map((label) => (
            <button
              key={label}
              aria-pressed={selected === label}
              onClick={() =>
                d.setFilter({
                  ...q,
                  activeOnly: label === 'Active only',
                  action: label === 'Allowed' ? 'allow' : label === 'Blocked' ? 'block' : undefined,
                })
              }
            >
              {label}
            </button>
          ))}
        </div>
        <select
          aria-label="Country"
          value={q.countryCode ?? ''}
          onChange={(e) => d.setFilter({ ...q, countryCode: e.target.value || undefined })}
        >
          <option value="">All countries</option>
          {[...countries]
            .sort((a, b) => a[1].localeCompare(b[1]))
            .map(([code, name]) => (
              <option key={code} value={code}>
                {name}
              </option>
            ))}
        </select>
        <select aria-label="Protocol" value={protocol} onChange={(e) => setProtocol(e.target.value)}>
          <option value="">All protocols</option>
          {['tcp', 'udp', 'icmp', 'other'].map((p) => (
            <option key={p} value={p}>
              {p.toUpperCase()}
            </option>
          ))}
        </select>
        {q.exePath && (
          <button className="button" onClick={() => d.setFilter({ ...q, exePath: undefined })}>
            {q.exePath.split('\\').at(-1)}
            <X />
          </button>
        )}
        <span className="muted">
          {rows.length} {moreAvailable ? 'matching records loaded' : 'records'}
        </span>
      </div>
      <div className="panel gridTable">
        <table>
          <thead>
            <tr>
              {[
                'Last seen',
                'Process',
                'Destination',
                'Country',
                'Protocol',
                'Received',
                'Sent',
                'Action',
                'Block',
              ].map((label) => (
                <th key={label}>{label}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, limit).map((r) => (
              <tr key={r.id}>
                <td title={absolute(r.lastSeenMs)}>
                  {time(r.lastSeenMs)}
                  <small className={r.isActive ? 'allow' : 'muted'}>
                    {r.isActive ? 'Active' : 'Closed'}
                  </small>
                </td>
                <td title={r.process.exePath}>
                  <button className="appName" onClick={() => d.navigate('Applications', r.process.name)}>
                    <AppIcon app={r.process} />
                    {r.process.name}
                  </button>
                  <small>PID {r.process.pid}</small>
                </td>
                <td>
                  <strong>{r.domain ?? 'Unresolved'}</strong>
                  <small>
                    <code>{endpoint(r.remoteIp, r.remotePort)}</code>
                  </small>
                </td>
                <td title={r.geo?.countryName}>
                  <span className="country">
                    {r.geo ? flag(r.geo.countryCode) + ' ' + r.geo.countryCode : '—'}
                  </span>
                  <small>{r.geo?.city}</small>
                </td>
                <td title={endpoint(r.localIp, r.localPort)}>
                  {r.protocol.toUpperCase()}
                  <small>{r.direction}</small>
                </td>
                <td className="down">{formatBytes(r.bytesReceived)}</td>
                <td className="up">{formatBytes(r.bytesSent)}</td>
                <td>
                  <span className={'pill ' + r.action}>{r.action}</span>
                </td>
                <td>
                  <button
                    className="icon blockAction"
                    title={'Block IP · ' + r.remoteIp}
                    onClick={() => d.quickRule(null, false, r.remoteIp)}
                  >
                    <Ban />
                  </button>
                  <button
                    className="icon blockAction"
                    title={'Block app · ' + r.process.name}
                    onClick={() => d.quickRule(r.process.exePath)}
                  >
                    <ShieldBan />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!rows.length && (
          <div className="empty">No matching connections. Try another range or clear filters.</div>
        )}
        {limit < rows.length && (
          <button className="button more" onClick={() => show((n) => n + 100)}>
            Show more
          </button>
        )}
        {limit >= rows.length && moreAvailable && (
          <button
            className="button more"
            onClick={() => {
              show((n) => n + 100);
              d.setFilter({ ...q, limit: fetched + connectionBatch });
            }}
          >
            Load older records
          </button>
        )}
      </div>
    </>
  );
}
