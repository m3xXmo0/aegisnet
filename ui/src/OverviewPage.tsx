import {
  ArrowDown,
  ArrowUp,
  ArrowUpRight,
  ArrowDownLeft,
  ShieldBan,
  Activity,
  ChartNoAxesColumn,
  ChevronRight,
  TriangleAlert,
  Network,
  Layers3,
  Radio,
} from 'lucide-react';
import type { Dashboard } from './dashboard';
import { formatBytes, formatSpeed, relative, absolute, total } from './utils/format';
import { ThroughputChart } from './components/ThroughputChart';
import { AppIcon, AppAction } from './components/Common';
function Metric({ speed, points, up = false }: { speed: number; points: number[]; up?: boolean }) {
  const max = points.reduce((a, b) => Math.max(a, b), 0);
  const Icon = up ? ArrowUpRight : ArrowDownLeft;
  const [value, unit] = formatSpeed(speed).split(' ');
  const recent = points.slice(-45);
  return (
    <section className={'panel metric ' + (up ? 'up' : 'down')}>
      <div>
        <Icon />
        {up ? 'Upload' : 'Download'}
      </div>
      <strong>
        {value} <small>{unit}</small>
      </strong>
      <span>Peak {formatSpeed(max)}</span>
      <svg className="spark" viewBox="0 0 90 40" preserveAspectRatio="none" aria-hidden>
        <polyline
          stroke="currentColor"
          strokeWidth="1.7"
          fill="none"
          strokeLinejoin="round"
          points={recent.map((n, i) => [i * 2, 39 - (36 * n) / (max || 1)].join(',')).join(' ')}
        />
      </svg>
    </section>
  );
}
export function OverviewPage({ d }: { d: Dashboard }) {
  const { overview: o, rows, alerts } = d.data;
  const top = o.topApps.slice(0, 6);
  const feed = [
    ...rows.map((r) => ({
      id: r.id,
      at: r.firstSeenMs,
      name: r.process.name,
      info: r.domain ?? r.remoteIp,
      action: r.action,
      direction: r.direction,
      app: r.process,
    })),
    ...alerts.map((a) => ({
      id: a.id,
      at: a.timestampMs,
      name: a.appName,
      info: a.title,
      action: 'alert',
      direction: null,
      app: null,
    })),
  ]
    .sort((a, b) => b.at - a.at)
    .slice(0, 6);
  return (
    <div className="overview">
      <div className="metrics">
        <Metric speed={o.currentDownloadBps} points={o.series.map((s) => s.downloadBps)} />
        <Metric speed={o.currentUploadBps} points={o.series.map((s) => s.uploadBps)} up />
        <section className="panel metric">
          <div>
            <Layers3 />
            Total bandwidth
          </div>
          <strong>{formatBytes(o.totalBytesSent + o.totalBytesReceived)}</strong>
          <span>
            <Network />
            {o.activeConnections} active · {o.uniqueApps} apps
          </span>
        </section>
        <section className="panel metric">
          <div>
            <ShieldBan className="danger" />
            Blocked requests
          </div>
          <strong>{o.blockedConnections}</strong>
          <button className="warn" onClick={() => d.navigate('Anomalies')}>
            <TriangleAlert />
            {o.unreadAnomalies} unread anomalies
          </button>
        </section>
      </div>
      <section className="panel hero">
        <div className="panelTitle">
          <h2>
            <Activity />
            Network throughput
          </h2>
          <div className="legend">
            <span>
              <i className="down" />
              Download
            </span>
            <span>
              <i className="up" />
              Upload
            </span>
          </div>
        </div>
        <ThroughputChart series={o.series} />
      </section>
      <div className="split">
        <section className="panel">
          <div className="panelTitle">
            <h2>
              <ChartNoAxesColumn />
              Top talkers
            </h2>
            <button className="link" onClick={() => d.navigate('Applications')}>
              View all <ChevronRight />
            </button>
          </div>
          {top.map((app) => (
            <div className="talker" key={app.exePath}>
              <button onClick={() => d.navigate('Applications', app.name)}>
                <AppIcon app={app} />
                <span className="truncate">{app.name}</span>
              </button>
              <div
                className="bar"
                title={'↓ ' + formatBytes(app.bytesReceived) + '  ↑ ' + formatBytes(app.bytesSent)}
              >
                <i style={{ width: (100 * app.bytesReceived) / (total(top[0]) || 1) + '%' }} />
                <i style={{ width: (100 * app.bytesSent) / (total(top[0]) || 1) + '%' }} />
              </div>
              <span>{formatBytes(total(app))}</span>
              <AppAction d={d} app={app} />
            </div>
          ))}
          {!top.length && <div className="empty">No application traffic in this range.</div>}
        </section>
        <section className="panel">
          <div className="panelTitle">
            <h2>
              <Radio />
              Live activity
            </h2>
            <button className="link" onClick={() => d.navigate('Connections')}>
              View all <ChevronRight />
            </button>
          </div>
          {feed.map((item) => (
            <button
              key={item.id}
              className="event"
              title={absolute(item.at) + ' · ' + item.info}
              onClick={() =>
                item.app ? d.navigate('Connections', item.info) : d.navigate('Anomalies', item.name)
              }
            >
              {item.app ? <AppIcon app={item.app} /> : <TriangleAlert className="warn" />}
              <span className="truncate">{item.name}</span>
              {item.action === 'block' ? (
                <ShieldBan className="danger" />
              ) : item.action === 'alert' ? (
                <Activity className="warn" />
              ) : item.direction === 'outbound' ? (
                <ArrowUp />
              ) : (
                <ArrowDown />
              )}
              <span
                className={
                  'truncate ' +
                  (item.action === 'block' ? 'danger' : item.action === 'alert' ? 'warn' : 'muted')
                }
              >
                {item.info}
              </span>
              <time>{relative(item.at, o.series.at(-1)?.timestampMs)}</time>
            </button>
          ))}
          {!feed.length && <div className="empty">Waiting for network activity…</div>}
        </section>
      </div>
    </div>
  );
}
