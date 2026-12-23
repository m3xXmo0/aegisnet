import { useMemo, useState } from 'react';
import {
  Ban,
  Check,
  Box,
  Cloud,
  Settings,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  TriangleAlert,
  Bot,
  Gamepad2,
} from 'lucide-react';
import { pngSource } from '../utils/icon';
import type { AppTrafficSummary } from '../types/ipc';
import type { Dashboard } from '../dashboard';
const protections = {
  active: ['Active', 'allow', ShieldCheck],
  disabled: ['Disabled', 'warn', ShieldOff],
  not_elevated: ['Monitor Only — Not Elevated', 'warn', ShieldAlert],
  unavailable: ['WFP Unavailable', 'danger', ShieldAlert],
} as const;
/** What Windows really enforces, which can be less than the switch promises. */
export function protection({ overview: o, settings: s }: Dashboard['data']) {
  const state = s.firewallEnabled ? o.enforcementStatus : 'disabled';
  const [label, tone, Icon] = protections[state];
  const skipped = state === 'active' ? o.skippedRules : [];
  const n = skipped.length;
  const notes = {
    active: [
      o.isMockMode ? 'Simulated' : 'Windows Filtering Platform',
      ...(n ? [n + (n === 1 ? ' rule' : ' rules') + ' not enforced'] : []),
    ].join(' · '),
    disabled: 'Nothing is blocked',
    not_elevated: 'Rules are not enforced',
    unavailable: o.enforcementError ?? 'Rules are not enforced',
  };
  return {
    label,
    tone: n ? 'warn' : tone,
    Icon: n ? ShieldAlert : Icon,
    note: notes[state],
    skipped,
  };
}
export function Switch({
  label,
  on,
  change,
  disabled = false,
}: {
  label: string;
  on: boolean;
  change: (on: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      className="switch"
      disabled={disabled}
      role="switch"
      aria-label={label}
      aria-checked={on}
      title={label}
      onClick={() => change(!on)}
    />
  );
}
export function AppIcon({ app }: { app: Pick<AppTrafficSummary, 'iconBase64' | 'name'> }) {
  const src = useMemo(() => pngSource(app.iconBase64), [app.iconBase64]);
  const [failed, setFailed] = useState<string>();
  if (src && src !== failed)
    return <img className="appIcon" alt="" src={src} onError={() => setFailed(src)} />;
  const name = app.name.toLowerCase().split('.')[0];
  const icons: Record<string, React.ReactNode> = {
    chrome: <i className="chrome" />,
    code: (
      <svg viewBox="0 0 24 24" fill="#24abf5">
        <path
          d="M17 1 23 4V20L17 23 6 13 2 17 0 15 4 11 0 7 2 5 6 8ZM17 7 10 11 17 16Z"
          fillRule="evenodd"
        />
        <path fill="#007aca" d="M17 1 23 4V20L17 23Z" />
      </svg>
    ),
    discord: <Gamepad2 color="#8894ff" size={21} />,
    spotify: (
      <svg viewBox="0 0 24 24">
        <circle cx="12" cy="12" r="11.5" fill="#1ed760" />
        <path
          d="M5 8Q12 6 19 10M6 12Q12 10 18 13.5M7 16Q12 14.5 16 17"
          stroke="black"
          strokeWidth="2"
          fill="none"
          strokeLinecap="round"
        />
      </svg>
    ),
    steam: (
      <svg viewBox="0 0 24 24">
        <circle cx="12" cy="12" r="12" fill="#18547b" />
        <g stroke="white" fill="none" strokeWidth="2">
          <circle cx="16" cy="8" r="4.3" />
          <circle cx="8" cy="16" r="3" />
          <path d="m1 13 7 3m1-3 3-5m-1 8 5-4" />
        </g>
      </svg>
    ),
    onedrive: <Cloud color="#24aaff" fill="#137dd7" />,
    svchost: <Settings />,
    ollama: <Bot />,
    'suspicious-updater': <TriangleAlert color="orange" />,
  };
  return (
    <span className="appIcon" aria-hidden>
      {Object.hasOwn(icons, name) ? icons[name] : <Box />}
    </span>
  );
}
export function AppAction({ app, d }: { app: AppTrafficSummary; d: Dashboard }) {
  const blocked = app.firewallStatus === 'block';
  const title = (blocked ? 'Allow ' : 'Block ') + app.name;
  return (
    <button
      className={'icon ' + (blocked ? 'allow' : 'blockAction')}
      title={title}
      aria-label={title}
      onClick={(e) => {
        e.stopPropagation();
        void d.quickRule(app.exePath, blocked);
      }}
    >
      {blocked ? <Check /> : <Ban />}
    </button>
  );
}
