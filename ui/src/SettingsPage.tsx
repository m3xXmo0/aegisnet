import { useState } from 'react';
import { Copy, Server, SlidersHorizontal, FlaskConical } from 'lucide-react';
import type { Dashboard } from './dashboard';
import type { AegisSettings, AegisSettingsPatch } from './types/ipc';
import { aegisApi as api } from './api/client';
import { Switch } from './components/Common';
import { hasControls, integerInRange } from './utils/validation';

export const mcpConfig = JSON.stringify(
  { mcpServers: { aegisnet: { command: 'aegis-mcp.exe', args: [] } } },
  null,
  2,
);
/** Saving anything else could undo a change from the tray. */
function onlyChanges(values: AegisSettingsPatch, saved: AegisSettings): AegisSettingsPatch {
  return Object.fromEntries(
    Object.entries(values).filter(([key, value]) => value !== saved[key as keyof AegisSettings]),
  );
}
export function SettingsPage({ d }: { d: Dashboard }) {
  const { settings: s, overview: o } = d.data;
  const [edits, set] = useState<AegisSettingsPatch>({});
  const [error, setError] = useState('');
  const draft = { ...s, ...edits };
  function edit(patch: AegisSettingsPatch) {
    set((old) => onlyChanges({ ...old, ...patch }, s));
  }
  return (
    <div className="settingsLayout">
      <form
        className="panel form"
        noValidate
        onSubmit={async (e) => {
          e.preventDefault();
          const values = new FormData(e.currentTarget);
          const days = String(values.get('days') ?? '');
          const threshold = String(values.get('threshold') ?? '');
          const path = String(values.get('geoip') ?? '');
          const geoipDbPath = path.trim() || null;
          if (!integerInRange(days, 1, 3650))
            return setError('Retention must be a whole number from 1 to 3650 days.');
          if (!integerInRange(threshold, 1, 100000))
            return setError('Upload spike must be a whole number from 1 to 100000 MB/min.');
          if (
            hasControls(path) ||
            (geoipDbPath &&
              (!/[^\\/]\.mmdb$/i.test(geoipDbPath) ||
                geoipDbPath.split(/[\\/]/).some((part) => part.trim() === '..')))
          )
            return setError(
              'Choose a .mmdb file without parent directories (..) or control characters.',
            );
          setError('');
          if (
            await d.update(
              onlyChanges(
                {
                  ...edits,
                  historyRetentionDays: Number(days),
                  uploadSpikeThresholdMbPerMin: Number(threshold),
                  geoipDbPath,
                },
                s,
              ),
            )
          )
            set({});
        }}
      >
        <h2>
          <SlidersHorizontal />
          Monitoring & protection
        </h2>
        <label>
          Default outbound policy
          <select
            value={draft.defaultOutboundAction}
            onChange={(e) =>
              edit({ defaultOutboundAction: e.target.value as AegisSettings['defaultOutboundAction'] })
            }
          >
            <option value="allow">Allow</option>
            <option value="block">Block</option>
            <option value="ask">Ask</option>
          </select>
        </label>
        <div className="fields">
          <label>
            Retention (days)
            <input
              name="days"
              type="number"
              defaultValue={s.historyRetentionDays}
              min="1"
              max="3650"
              required
            />
          </label>
          <label>
            Upload spike (MB/min)
            <input
              name="threshold"
              type="number"
              defaultValue={s.uploadSpikeThresholdMbPerMin}
              min="1"
              max="100000"
              required
            />
          </label>
        </div>
        <label>
          Offline GeoIP database
          <input
            name="geoip"
            defaultValue={s.geoipDbPath ?? ''}
            placeholder="Path to a local .mmdb file"
            title="Choose a file ending in .mmdb"
          />
        </label>
        {(
          [
            ['firewallEnabled', 'Firewall'],
            ['askToConnectEnabled', 'Ask-to-Connect'],
            ['alertOnNewApp', 'Alert on new applications'],
            ['alertOnNewCountry', 'Alert on new countries'],
            ['mcpServerEnabled', 'Enable MCP server'],
          ] as const
        ).map(([field, label]) => (
          <div key={field} className="setting">
            {label}
            <Switch label={label} on={draft[field]} change={(value) => edit({ [field]: value })} />
          </div>
        ))}
        {error && (
          <p role="alert" className="danger">
            {error}
          </p>
        )}
        <div className="submit">
          <button className="button primary">Save changes</button>
        </div>
      </form>
      <div className="form">
        {o.isMockMode && (
          <section className="panel form">
            <h2>
              <FlaskConical />
              Live simulation
            </h2>
            <p>Changes apply to this preview session only. Your Windows firewall is unchanged.</p>
            <div className="actions">
              <button className="button" onClick={() => api.simulateAsk()}>
                Simulate Ask-to-Connect
              </button>
              <button
                className="button"
                onClick={() =>
                  d.perform(() => api.simulateAnomaly(), 'Simulated alert added to Anomalies')
                }
              >
                Simulate anomaly
              </button>
            </div>
          </section>
        )}
        <section className="panel form">
          <h2>
            <Server />
            MCP server setup
          </h2>
          <p>
            Add this configuration to Gemini or Antigravity for read-only access to local network
            history. Put aegis-mcp.exe on PATH or replace the command with its absolute path.
          </p>
          <pre>{mcpConfig}</pre>
          <button className="button" onClick={() => d.copy(mcpConfig)}>
            <Copy />
            Copy configuration
          </button>
        </section>
      </div>
    </div>
  );
}
