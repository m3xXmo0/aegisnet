/**
 * Exact 1:1 TypeScript contract mirroring `crates/aegis-types/src/lib.rs`.
 * Do NOT diverge from these shapes without updating both sides.
 */

export type Protocol = 'tcp' | 'udp' | 'icmp' | 'other';
export type Direction = 'outbound' | 'inbound';
export type RuleAction = 'allow' | 'block' | 'ask';
export type TimeRange = '15m' | '1h' | '24h' | '7d' | '30d' | 'all';

export interface GeoInfo {
  countryCode: string;
  countryName: string;
  city: string | null;
  latitude: number;
  longitude: number;
  asn: number | null;
  org: string | null;
}

export interface ProcessInfo {
  pid: number;
  name: string;
  exePath: string;
  publisher: string | null;
  isSigned: boolean;
  iconBase64: string | null;
}

export interface ConnectionRecord {
  id: string;
  process: ProcessInfo;
  protocol: Protocol;
  direction: Direction;
  localIp: string;
  localPort: number;
  remoteIp: string;
  remotePort: number;
  domain: string | null;
  geo: GeoInfo | null;
  bytesSent: number;
  bytesReceived: number;
  uploadBps: number;
  downloadBps: number;
  action: RuleAction;
  firstSeenMs: number;
  lastSeenMs: number;
  isActive: boolean;
}

export interface ThroughputSample {
  timestampMs: number;
  uploadBps: number;
  downloadBps: number;
  activeConnections: number;
  blockedCount: number;
}

export interface AppTrafficSummary {
  exePath: string;
  name: string;
  publisher: string | null;
  isSigned: boolean;
  iconBase64: string | null;
  bytesSent: number;
  bytesReceived: number;
  currentUploadBps: number;
  currentDownloadBps: number;
  activeConnections: number;
  uniqueDomains: number;
  uniqueCountries: number;
  firewallStatus: RuleAction;
  lastSeenMs: number;
}

export interface GeoMapNode {
  countryCode: string;
  countryName: string;
  city: string | null;
  latitude: number;
  longitude: number;
  bytesSent: number;
  bytesReceived: number;
  connectionCount: number;
  blockedCount: number;
  topDomains: string[];
  topApps: string[];
}

export type EnforcementState = 'active' | 'disabled' | 'not_elevated' | 'unavailable';

export interface SkippedFirewallRule {
  id: string;
  name: string;
  reason: string;
}

export interface OverviewSnapshot {
  totalBytesSent: number;
  totalBytesReceived: number;
  currentUploadBps: number;
  currentDownloadBps: number;
  activeConnections: number;
  uniqueApps: number;
  blockedConnections: number;
  unreadAnomalies: number;
  firewallEnabled: boolean;
  askToConnectEnabled: boolean;
  isElevated: boolean;
  isMockMode: boolean;
  enforcementStatus: EnforcementState;
  /** Set if `enforcementStatus` is `unavailable`. */
  enforcementError: string | null;
  skippedRules: SkippedFirewallRule[];
  series: ThroughputSample[];
  topApps: AppTrafficSummary[];
}

export interface FirewallRuleTarget {
  exePath: string | null;
  remoteIp: string | null;
  remoteCidr: string | null;
  domain: string | null;
  remotePort: number | null;
  protocol: Protocol | null;
  direction: Direction | null;
}

export interface FirewallRule {
  id: string;
  name: string;
  enabled: boolean;
  action: RuleAction;
  target: FirewallRuleTarget;
  priority: number;
  notes: string | null;
  hitCount: number;
  createdAtMs: number;
  expiresAtMs: number | null;
}

export interface CreateFirewallRuleRequest {
  name: string;
  action: RuleAction;
  target: FirewallRuleTarget;
  priority?: number;
  notes?: string | null;
  expiresAtMs?: number | null;
}

/** At least one of `exePath` and `remoteIp` is required. */
export interface QuickRuleRequest {
  action: 'allow' | 'block';
  exePath: string | null;
  remoteIp: string | null;
}

export interface AskToConnectPrompt {
  promptId: string;
  process: ProcessInfo;
  protocol: Protocol;
  remoteIp: string;
  remotePort: number;
  domain: string | null;
  geo: GeoInfo | null;
  createdAtMs: number;
}

export interface AskToConnectDecision {
  promptId: string;
  action: RuleAction;
  remember: boolean;
  scope: 'app' | 'endpoint';
}

export type AlertSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export type AnomalyKind =
  | 'new_app_first_seen'
  | 'new_country_contacted'
  | 'upload_spike'
  | 'unsigned_app_network'
  | 'suspicious_port'
  | 'high_dns_volume';

export interface AnomalyAlert {
  id: string;
  kind: AnomalyKind;
  severity: AlertSeverity;
  title: string;
  description: string;
  appName: string;
  exePath: string;
  remoteIp: string | null;
  domain: string | null;
  countryCode: string | null;
  timestampMs: number;
  acknowledged: boolean;
}

export interface ConnectionQuery {
  range?: TimeRange;
  search?: string;
  exePath?: string;
  countryCode?: string;
  action?: RuleAction;
  activeOnly?: boolean;
  limit?: number;
  offset?: number;
}

export interface AegisSettings {
  /** Counts the changes. Pass it as `expectedVersion` to `patch_settings`. */
  settingsVersion: number;
  firewallEnabled: boolean;
  askToConnectEnabled: boolean;
  defaultOutboundAction: RuleAction;
  historyRetentionDays: number;
  uploadSpikeThresholdMbPerMin: number;
  alertOnNewApp: boolean;
  alertOnNewCountry: boolean;
  mcpServerEnabled: boolean;
  geoipDbPath: string | null;
}

/** Settings left out keep their value; `geoipDbPath: null` clears the path. */
export type AegisSettingsPatch = Partial<Omit<AegisSettings, 'settingsVersion'>>;

export type IpcErrorCode = 'PROMPT_NOT_FOUND' | 'SETTINGS_CONFLICT' | 'INTERNAL';

/** The rejection of every Tauri command. */
export interface IpcError {
  code: IpcErrorCode;
  message: string;
}

export const AEGIS_EVENTS = {
  THROUGHPUT_TICK: 'aegis://throughput-tick',
  CONNECTION_UPSERT: 'aegis://connection-upsert',
  ANOMALY_ALERT: 'aegis://anomaly-alert',
  ASK_TO_CONNECT: 'aegis://ask-to-connect',
  /** Carries the new `AegisSettings`. */
  SETTINGS_CHANGED: 'aegis://settings-changed',
} as const;
