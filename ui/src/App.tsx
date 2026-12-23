import { useEffect, useRef, useState } from 'react';
import {
  LayoutDashboard,
  Blocks,
  Network,
  Earth,
  ShieldCheck,
  ShieldOff,
  TriangleAlert,
  Settings,
  PanelLeft,
  Search,
  Pause,
  Play,
  ArrowDown,
  ArrowUp,
  FlaskConical,
  KeyRound,
  Clock3,
} from 'lucide-react';
import { useDashboard, pages, type Dashboard } from './dashboard';
import { Switch } from './components/Common';
import { absolute, formatSpeed } from './utils/format';
import { OverviewPage } from './OverviewPage';
import { FirewallPage } from './FirewallPage';
import { AnomaliesPage } from './AnomaliesPage';
import { SettingsPage } from './SettingsPage';
import { WorldMapPage } from './WorldMapPage';
import { AppsPage } from './AppsPage';
import { ConnectionsPage } from './ConnectionsPage';
import './styles/dashboard.css';
import { CreateRuleModal } from './components/CreateRuleModal';
import { AskToConnectModal } from './components/AskToConnectModal';
import { BlockConfirmation } from './components/BlockConfirmation';
import { ErrorBoundary } from './components/ErrorBoundary';
import './styles/security.css';

const icons = [LayoutDashboard, Blocks, Network, Earth, ShieldCheck, TriangleAlert, Settings];
function Sidebar({ d }: { d: Dashboard }) {
  const { overview: o, settings: s } = d.data;
  const Status = s.firewallEnabled ? ShieldCheck : ShieldOff;
  const counters = [0, o.uniqueApps, o.activeConnections, 0, d.queue.length, o.unreadAnomalies, 0];
  return (
    <aside>
      <div className="brand">
        <svg viewBox="0 0 34 38" width="32" aria-hidden>
          <path
            fill="var(--cyan)"
            d="m17 1 15 6v10q0 12-15 20Q2 29 2 17V7Zm0 4L6 10v7q0 9 11 16 11-7 11-16v-7Z"
            fillRule="evenodd"
          />
          <path fill="var(--cyan)" d="m9 23 8-14 8 14-8-4Z" />
        </svg>
        <strong>AegisNet</strong>
      </div>
      <nav>
        {pages.map((page, i) => {
          const Icon = icons[i];
          return (
            <button
              key={page}
              className={d.page === page ? 'selected' : ''}
              aria-current={d.page === page ? 'page' : undefined}
              title={page + (i < 6 ? ' (' + (i + 1) + ')' : '')}
              onClick={() => d.navigate(page)}
            >
              <Icon />
              <span>{page}</span>
              {!!counters[i] && <b className={'count ' + (i === 5 ? 'danger' : '')}>{counters[i]}</b>}
            </button>
          );
        })}
      </nav>
      <div className="controls">
        <div
          className={'protection ' + (s.firewallEnabled ? 'allow' : 'warn')}
          title={s.firewallEnabled ? 'Firewall active' : 'Firewall paused'}
        >
          <Status />
          <span>Firewall {s.firewallEnabled ? 'active' : 'paused'}</span>
        </div>
        <div>
          <span>Firewall</span>
          <Switch
            label="Firewall"
            on={s.firewallEnabled}
            change={(firewallEnabled) => d.update({ firewallEnabled })}
          />
        </div>
        <div>
          <span>Ask-to-Connect</span>
          <Switch
            label="Ask-to-Connect"
            on={s.askToConnectEnabled}
            change={(askToConnectEnabled) => d.update({ askToConnectEnabled })}
          />
        </div>
      </div>
      <footer>
        <div title={o.isElevated ? 'Elevated' : 'Standard Mode'}>
          <KeyRound />
          <span>{o.isElevated ? 'Elevated' : 'Standard Mode'}</span>
        </div>
        {o.isMockMode && (
          <button className="mock" title="Simulation controls" onClick={() => d.navigate('Settings')}>
            <FlaskConical />
            <span>Mock Mode</span>
          </button>
        )}
      </footer>
    </aside>
  );
}
function Shell({ d }: { d: Dashboard }) {
  const o = d.data.overview;
  const [small, collapse] = useState(false);
  const search = useRef<HTMLInputElement>(null);
  const main = useRef<HTMLElement>(null);
  useEffect(() => {
    main.current?.scrollTo(0, 0);
  }, [d.page]);
  useEffect(() => {
    function key(e: KeyboardEvent) {
      if (document.querySelector('dialog[open]')) return;
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        search.current?.select();
        return;
      }
      if (
        e.target instanceof HTMLInputElement ||
        e.target instanceof HTMLSelectElement ||
        e.ctrlKey ||
        e.altKey ||
        e.metaKey
      )
        return;
      if (e.key === '/') {
        e.preventDefault();
        search.current?.focus();
      }
      if (/^[1-6]$/.test(e.key)) d.navigate(pages[Number(e.key) - 1]);
    }
    window.addEventListener('keydown', key);
    return () => window.removeEventListener('keydown', key);
  });
  const last = o.series.at(-1)?.timestampMs;
  return (
    <div className={'shell ' + (small ? 'compact' : '')}>
      <Sidebar d={d} />
      <div className="workspace">
        <header>
          <button className="icon" title="Toggle sidebar" onClick={() => collapse(!small)}>
            <PanelLeft />
          </button>
          <label className="search">
            <Search />
            <input
              ref={search}
              type="search"
              aria-label="Search"
              placeholder="Search apps, domains, IPs…"
              value={d.search}
              onKeyDown={(e) => {
                if (e.key === 'Escape') {
                  d.setSearch('');
                  search.current?.blur();
                }
                if (e.key === 'Enter' && d.search) d.navigate('Connections', d.search);
              }}
              onChange={(e) => {
                const value = e.target.value;
                if (['Overview', 'Settings'].includes(d.page)) d.navigate('Connections', value);
                else d.setSearch(value);
              }}
            />
            <kbd>Ctrl K</kbd>
          </label>
          <div className="ticker">
            <span className="down">
              <ArrowDown />
              {formatSpeed(o.currentDownloadBps)}
            </span>
            <span className="up">
              <ArrowUp />
              {formatSpeed(o.currentUploadBps)}
            </span>
          </div>
          <div className="segments ranges">
            {(['15m', '1h', '24h', '7d', '30d', 'all'] as const).map((range) => (
              <button key={range} aria-pressed={d.range === range} onClick={() => d.setRange(range)}>
                {range === 'all' ? 'All' : range}
              </button>
            ))}
          </div>
          <button
            className="button icon"
            title={d.paused ? 'Resume live updates' : 'Pause live updates'}
            onClick={() => d.setPaused(!d.paused)}
          >
            {d.paused ? <Play /> : <Pause />}
          </button>
        </header>
        <main ref={main}>
          {!o.isElevated && (
            <div className="banner warn">
              Standard Mode · Restart AegisNet as administrator for WFP blocking and byte-exact ETW
              capture. Standard Mode uses read-only polling.
            </div>
          )}
          {d.error && (
            <div className="banner danger">
              {d.error} <button onClick={d.refresh}>Retry</button>
            </div>
          )}
          <div className="pageTitle">
            <h1>{d.page}</h1>
            <span className={'live ' + (d.paused ? 'warn' : 'allow')}>
              <i />
              {d.paused ? 'Paused' : 'Live'}
            </span>
            {d.queue.length > 0 && (
              <button className="button warn" onClick={() => d.setAsking(true)}>
                {d.queue.length} pending
              </button>
            )}
            {last && (
              <span className="stamp">
                <Clock3 />
                {absolute(last)}
              </span>
            )}
          </div>
          {d.page === 'Overview' && <OverviewPage d={d} />}
          {d.page === 'Firewall' && <FirewallPage d={d} />}
          {d.page === 'Anomalies' && <AnomaliesPage d={d} />}
          {d.page === 'Settings' && <SettingsPage d={d} />}
          {d.page === 'World Map' && <WorldMapPage d={d} />}
          {d.page === 'Applications' && <AppsPage d={d} />}
          {d.page === 'Connections' && <ConnectionsPage d={d} />}
        </main>
        {d.custom !== undefined && <CreateRuleModal d={d} path={d.custom} />}
        {d.asking && d.queue.length > 0 && (
          <AskToConnectModal key={d.queue[0].promptId} d={d} prompt={d.queue[0]} />
        )}
        {d.confirmation && <BlockConfirmation {...d.confirmation} />}
      </div>
      {d.toast && (
        <div className="toast" role="status">
          {d.toast}
        </div>
      )}
    </div>
  );
}
function DashboardView() {
  const d = useDashboard();
  if (!d.data)
    return (
      <div className="empty">
        {d.error ? (
          <>
            {d.error}
            <button className="button" onClick={d.refresh}>
              Retry
            </button>
          </>
        ) : (
          'Connecting to AegisNet…'
        )}
      </div>
    );
  return <Shell d={{ ...d, data: d.data }} />;
}

export function App() {
  return (
    <ErrorBoundary>
      <DashboardView />
    </ErrorBoundary>
  );
}
