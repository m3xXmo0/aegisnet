import { invoke as tauriInvoke } from '@tauri-apps/api/core';
import { MockEngine } from './mockEngine';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import {
  AEGIS_EVENTS,
  type AegisSettings,
  type AegisSettingsPatch,
  type AnomalyAlert,
  type AppTrafficSummary,
  type AskToConnectDecision,
  type AskToConnectPrompt,
  type ConnectionQuery,
  type ConnectionRecord,
  type CreateFirewallRuleRequest,
  type FirewallRule,
  type GeoMapNode,
  type IpcError,
  type OverviewSnapshot,
  type QuickRuleRequest,
  type ThroughputSample,
  type TimeRange,
} from '../types/ipc';

/** Turns the `IpcError` of a rejected command into an `Error` that still carries its `code`. */
async function invoke<T>(...args: Parameters<typeof tauriInvoke>): Promise<T> {
  try {
    return await tauriInvoke<T>(...args);
  } catch (e) {
    const { code, message } = (e ?? {}) as Partial<IpcError>;
    throw code ? Object.assign(new Error(message), { code }) : e;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

let mode: Promise<MockEngine | null> | undefined;
async function detect() {
  if (!isTauriRuntime()) return new MockEngine();
  // The initial scaffold uses _range, the live bridge uses range.
  const snapshot = await invoke<OverviewSnapshot>('get_overview', { range: '15m', _range: '15m' });
  return snapshot.isMockMode ? new MockEngine(snapshot.isElevated) : null;
}
function backend() {
  return (mode ??= detect().catch((error) => {
    mode = undefined;
    throw error;
  }));
}
let timer: ReturnType<typeof setInterval> | undefined;
let subscribers = 0;
export const aegisApi = {
  async simulateAsk() {
    (await backend())?.simulateAsk();
  },
  async simulateAnomaly() {
    (await backend())?.simulateAnomaly();
  },
  async getOverview(range: TimeRange): Promise<OverviewSnapshot> {
    const mock = await backend();
    if (mock) return mock.getOverview(range);

    return invoke<OverviewSnapshot>('get_overview', { range, _range: range });
  },

  async getConnections(query: ConnectionQuery): Promise<ConnectionRecord[]> {
    const mock = await backend();
    if (mock) return mock.getConnections(query);

    return invoke<ConnectionRecord[]>('get_connections', { query, _query: query });
  },

  async getAppSummaries(range: TimeRange): Promise<AppTrafficSummary[]> {
    const mock = await backend();
    if (mock) return mock.getAppSummaries(range);

    return invoke<AppTrafficSummary[]>('get_app_summaries', { range, _range: range });
  },

  async getGeoNodes(range: TimeRange): Promise<GeoMapNode[]> {
    const mock = await backend();
    if (mock) return mock.getGeoNodes(range);

    return invoke<GeoMapNode[]>('get_geo_nodes', { range, _range: range });
  },

  async listFirewallRules(): Promise<FirewallRule[]> {
    const mock = await backend();
    if (mock) return mock.listFirewallRules();

    return invoke<FirewallRule[]>('list_firewall_rules');
  },

  async createFirewallRule(request: CreateFirewallRuleRequest): Promise<FirewallRule> {
    const mock = await backend();
    if (mock) return mock.createFirewallRule(request);
    return invoke<FirewallRule>('create_firewall_rule', { request });
  },

  async toggleFirewallRule(ruleId: string, enabled: boolean): Promise<FirewallRule> {
    const mock = await backend();
    if (mock) return mock.toggleFirewallRule(ruleId, enabled);
    return invoke<FirewallRule>('toggle_firewall_rule', { ruleId, enabled });
  },

  async deleteFirewallRule(ruleId: string): Promise<void> {
    const mock = await backend();
    if (mock) return mock.deleteFirewallRule(ruleId);
    return invoke<void>('delete_firewall_rule', { ruleId });
  },

  async applyQuickRule(request: QuickRuleRequest): Promise<FirewallRule> {
    const mock = await backend();
    if (mock) return mock.applyQuickRule(request);
    return invoke<FirewallRule>('apply_quick_rule', { request });
  },

  async listAnomalies(
    limit?: number,
    offset?: number,
    unacknowledgedOnly?: boolean,
  ): Promise<AnomalyAlert[]> {
    const mock = await backend();
    if (mock) return mock.listAnomalies(limit, offset, unacknowledgedOnly);

    return invoke<AnomalyAlert[]>('list_anomalies', { limit, offset, unacknowledgedOnly });
  },

  async acknowledgeAnomaly(alertId: string): Promise<void> {
    const mock = await backend();
    if (mock) return mock.acknowledgeAnomaly(alertId);
    return invoke<void>('acknowledge_anomaly', { alertId });
  },

  async listPendingPrompts(): Promise<AskToConnectPrompt[]> {
    const mock = await backend();
    if (mock) return mock.listPendingPrompts();
    return invoke<AskToConnectPrompt[]>('list_pending_prompts');
  },

  async respondAskToConnect(decision: AskToConnectDecision): Promise<FirewallRule | null> {
    const mock = await backend();
    if (mock) return mock.respondAskToConnect(decision);
    return invoke<FirewallRule | null>('respond_ask_to_connect', { decision });
  },

  async getSettings(): Promise<AegisSettings> {
    const mock = await backend();
    if (mock) return mock.getSettings();
    return invoke<AegisSettings>('get_settings');
  },

  async patchSettings(patch: AegisSettingsPatch, expectedVersion: number): Promise<AegisSettings> {
    const mock = await backend();
    if (mock) return mock.patchSettings(patch, expectedVersion);
    return invoke<AegisSettings>('patch_settings', { patch, expectedVersion });
  },

  async onThroughputTick(cb: (sample: ThroughputSample) => void): Promise<UnlistenFn> {
    const mock = await backend();
    if (mock) {
      const unsubscribe = mock.ticks.subscribe(cb);
      if (!subscribers++) timer = setInterval(() => mock.tick(), 1000);
      return () => {
        unsubscribe();
        if (!--subscribers) clearInterval(timer);
      };
    }

    return listen<ThroughputSample>(AEGIS_EVENTS.THROUGHPUT_TICK, (e) => cb(e.payload));
  },

  async onConnectionUpsert(cb: (record: ConnectionRecord) => void): Promise<UnlistenFn> {
    const mock = await backend();
    if (mock) return mock.connections.subscribe(cb);

    return listen<ConnectionRecord>(AEGIS_EVENTS.CONNECTION_UPSERT, (e) => cb(e.payload));
  },

  async onAnomalyAlert(cb: (alert: AnomalyAlert) => void): Promise<UnlistenFn> {
    const mock = await backend();
    if (mock) return mock.anomalies.subscribe(cb);

    return listen<AnomalyAlert>(AEGIS_EVENTS.ANOMALY_ALERT, (e) => cb(e.payload));
  },

  async onAskToConnect(cb: (prompt: AskToConnectPrompt) => void): Promise<UnlistenFn> {
    const mock = await backend();
    if (mock) return mock.prompts.subscribe(cb);

    return listen<AskToConnectPrompt>(AEGIS_EVENTS.ASK_TO_CONNECT, (e) => cb(e.payload));
  },

  async onSettingsChanged(cb: (settings: AegisSettings) => void): Promise<UnlistenFn> {
    const mock = await backend();
    if (mock) return mock.settingsChanges.subscribe(cb);

    return listen<AegisSettings>(AEGIS_EVENTS.SETTINGS_CHANGED, (e) => cb(e.payload));
  },
};
