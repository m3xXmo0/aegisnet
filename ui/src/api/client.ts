/**
 * Tauri IPC client wrapper with automatic detection of Tauri runtime vs. browser preview.
 * Codex: plug your rich mock engine into the fallback branch so `pnpm dev` in the browser
 * renders realistic live telemetry, world map arcs, firewall rules, and Ask-to-Connect popups!
 */

import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import {
  AEGIS_EVENTS,
  type AegisSettings,
  type AnomalyAlert,
  type AppTrafficSummary,
  type AskToConnectDecision,
  type AskToConnectPrompt,
  type ConnectionQuery,
  type ConnectionRecord,
  type CreateFirewallRuleRequest,
  type FirewallRule,
  type GeoMapNode,
  type OverviewSnapshot,
  type ThroughputSample,
  type TimeRange,
} from '../types/ipc';

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export const aegisApi = {
  async getOverview(range: TimeRange): Promise<OverviewSnapshot> {
    if (!isTauriRuntime()) {
      return {
        totalBytesSent: 0,
        totalBytesReceived: 0,
        currentUploadBps: 0,
        currentDownloadBps: 0,
        activeConnections: 0,
        uniqueApps: 0,
        blockedConnections: 0,
        unreadAnomalies: 0,
        firewallEnabled: true,
        askToConnectEnabled: false,
        isElevated: false,
        isMockMode: true,
        series: [],
        topApps: [],
      };
    }
    return invoke<OverviewSnapshot>('get_overview', { range });
  },

  async getConnections(query: ConnectionQuery): Promise<ConnectionRecord[]> {
    if (!isTauriRuntime()) return [];
    return invoke<ConnectionRecord[]>('get_connections', { query });
  },

  async getAppSummaries(range: TimeRange): Promise<AppTrafficSummary[]> {
    if (!isTauriRuntime()) return [];
    return invoke<AppTrafficSummary[]>('get_app_summaries', { range });
  },

  async getGeoNodes(range: TimeRange): Promise<GeoMapNode[]> {
    if (!isTauriRuntime()) return [];
    return invoke<GeoMapNode[]>('get_geo_nodes', { range });
  },

  async listFirewallRules(): Promise<FirewallRule[]> {
    if (!isTauriRuntime()) return [];
    return invoke<FirewallRule[]>('list_firewall_rules');
  },

  async createFirewallRule(request: CreateFirewallRuleRequest): Promise<FirewallRule> {
    return invoke<FirewallRule>('create_firewall_rule', { request });
  },

  async toggleFirewallRule(ruleId: string, enabled: boolean): Promise<FirewallRule> {
    return invoke<FirewallRule>('toggle_firewall_rule', { ruleId, enabled });
  },

  async deleteFirewallRule(ruleId: string): Promise<void> {
    return invoke<void>('delete_firewall_rule', { ruleId });
  },

  async listAnomalies(limit?: number): Promise<AnomalyAlert[]> {
    if (!isTauriRuntime()) return [];
    return invoke<AnomalyAlert[]>('list_anomalies', { limit });
  },

  async acknowledgeAnomaly(alertId: string): Promise<void> {
    return invoke<void>('acknowledge_anomaly', { alertId });
  },

  async respondAskToConnect(decision: AskToConnectDecision): Promise<FirewallRule | null> {
    return invoke<FirewallRule | null>('respond_ask_to_connect', { decision });
  },

  async getSettings(): Promise<AegisSettings> {
    return invoke<AegisSettings>('get_settings');
  },

  async updateSettings(settings: AegisSettings): Promise<AegisSettings> {
    return invoke<AegisSettings>('update_settings', { settings });
  },

  async onThroughputTick(cb: (sample: ThroughputSample) => void): Promise<UnlistenFn> {
    if (!isTauriRuntime()) return () => {};
    return listen<ThroughputSample>(AEGIS_EVENTS.THROUGHPUT_TICK, (e) => cb(e.payload));
  },

  async onConnectionUpsert(cb: (record: ConnectionRecord) => void): Promise<UnlistenFn> {
    if (!isTauriRuntime()) return () => {};
    return listen<ConnectionRecord>(AEGIS_EVENTS.CONNECTION_UPSERT, (e) => cb(e.payload));
  },

  async onAnomalyAlert(cb: (alert: AnomalyAlert) => void): Promise<UnlistenFn> {
    if (!isTauriRuntime()) return () => {};
    return listen<AnomalyAlert>(AEGIS_EVENTS.ANOMALY_ALERT, (e) => cb(e.payload));
  },

  async onAskToConnect(cb: (prompt: AskToConnectPrompt) => void): Promise<UnlistenFn> {
    if (!isTauriRuntime()) return () => {};
    return listen<AskToConnectPrompt>(AEGIS_EVENTS.ASK_TO_CONNECT, (e) => cb(e.payload));
  },
};
