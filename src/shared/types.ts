export type ProtocolProfile = "all" | "w365" | "citrix";

export type PluginCheckId = "zoom" | "teams" | "webex" | "remotedx";

export const ALL_PLUGIN_CHECKS: readonly PluginCheckId[] = [
  "zoom",
  "teams",
  "webex",
  "remotedx",
] as const;

export const DEFAULT_ENABLED_PLUGINS: readonly PluginCheckId[] = [
  "zoom",
  "teams",
] as const;

export interface PluginDetectionInfo {
  enabled: boolean;
  installed: boolean;
  version?: string | null;
  registrations?: string[];
  stagingReady?: boolean | null;
  hostReady?: boolean | null;
  detail?: string;
}

export type CheckOrigin = "browser" | "local_script" | "host_script" | "imported";

export type CheckCategory =
  | "local_network"
  | "w365_native"
  | "citrix_gateway"
  | "citrix_hdx_direct"
  | "citrix_custom"
  | "client_host";

export type CheckStatus = "pass" | "warn" | "fail" | "info" | "skipped";

export type TlsInspectionStatus =
  | "direct"
  | "inspected"
  | "unverified"
  | "not_applicable";

export type NatType =
  | "endpoint_independent"
  | "symmetric"
  | "host_only"
  | "blocked"
  | "unknown";

export interface DiagnosticCheck {
  id: string;
  origin: CheckOrigin;
  category: CheckCategory;
  name: string;
  target: string;
  protocol: string;
  status: CheckStatus;
  latencyMs: number | null;
  tlsInspection: TlsInspectionStatus;
  tlsIssuer?: string | null;
  summary: string;
  detail?: string;
  remediation?: string;
  docUrl?: string;
  /** True when failure degrades performance/fallback rather than breaking login outright */
  softCheck?: boolean;
  /** True when check applies strictly to Cloud PC / VDA host side (-HostMode) */
  hostOnly?: boolean;
  meta?: Record<string, string | number | boolean | null>;
}

export interface EdgeInfo {
  ip: string;
  asn: number | null;
  asOrganization: string | null;
  colo: string | null;
  city: string | null;
  region: string | null;
  country: string | null;
  tlsVersion: string | null;
  httpProtocol: string | null;
}

export interface SpeedTelemetry {
  downloadMbps: number | null;
  edgeRttMs: number | null;
  jitterMs: number | null;
  samplesMs: number[];
  periodicSpikesDetected: boolean;
  maxSpikeMs: number | null;
}

export interface WebRtcNatTelemetry {
  natType: NatType;
  reflexiveIps: string[];
  hasIpv4: boolean;
  hasIpv6: boolean;
  stunResults: Array<{
    server: string;
    reachable: boolean;
    rttMs: number | null;
    mappedAddress?: string | null;
    note?: string;
  }>;
}

export interface LocalClientTelemetry {
  osName?: string;
  osBuild?: string;
  deviceHostname?: string;
  wifiBand?: string | null;
  wifiChannel?: number | null;
  wifiSignalPct?: number | null;
  wifiLinkMbps?: number | null;
  gatewayRttMs?: number | null;
  pathMtu?: number | null;
  vpnOrSwgDetected?: string[];
  proxyConfigured?: boolean;
  proxyPacUrl?: string | null;
  dnsServers?: string[];
  windowsAppVersion?: string | null;
  citrixWorkspaceVersion?: string | null;
  teamsOptimizationReady?: boolean | null;
  plugins?: Partial<Record<PluginCheckId, PluginDetectionInfo>>;
  hostMode?: boolean;
  vdaVersion?: string | null;
  rendezvousV2Enabled?: boolean | null;
  hdxDirectFirewallReady?: boolean | null;
}

export interface ScanContext {
  profile: ProtocolProfile;
  enabledPlugins?: PluginCheckId[];
  workspaceFqdn?: string;
  netscalerFqdn?: string;
  startedAt: string;
  completedAt: string;
  browserUserAgent?: string;
  screenInfo?: string;
  sources: CheckOrigin[];
}

export interface ScanReport {
  schemaVersion: "1.0";
  context: ScanContext;
  edge: EdgeInfo | null;
  speed: SpeedTelemetry | null;
  webrtc: WebRtcNatTelemetry | null;
  localClient: LocalClientTelemetry | null;
  checks: DiagnosticCheck[];
}

export interface PriorityAction {
  id: string;
  severity: "fail" | "warn" | "info";
  title: string;
  plainEnglish: string;
  itRemediation: string;
  docUrl?: string;
  relatedCheckIds: string[];
}

export interface ProtocolVerdict {
  status: "ready" | "degraded" | "blocked" | "not_tested";
  headline: string;
  transportLabel: string;
  detail: string;
}

export interface AnalysisResult {
  overallScore: number;
  overallVerdict: "ready" | "degraded" | "blocked";
  headline: string;
  subheadline: string;
  w365Verdict: ProtocolVerdict;
  citrixVerdict: ProtocolVerdict;
  customNetScalerVerdict: ProtocolVerdict | null;
  priorityActions: PriorityAction[];
  counts: {
    pass: number;
    warn: number;
    fail: number;
    info: number;
  };
  tlsInspectionDetected: boolean;
  isSatelliteOrAviation: boolean;
}

export type AiMode = "summary" | "qa" | "ticket";

export interface AiAnalyzeRequest {
  mode: AiMode;
  scanSummary: string;
  question?: string;
  turnstileToken: string;
}

export interface AiAnalyzeResponse {
  ok: boolean;
  model?: string;
  content?: string;
  neuronsEstimated?: number;
  budgetRemainingPct?: number;
  reason?:
    | "daily_budget_exhausted"
    | "rate_limited"
    | "turnstile_failed"
    | "invalid_request"
    | "ai_unavailable";
  message?: string;
  fallbackPrompt?: string;
}

export interface SessionCreateResponse {
  sessionId: string;
  writeToken: string;
  expiresAt: string;
}

export interface SessionGetResponse {
  status: "pending" | "ready";
  expiresAt: string;
  payload?: unknown;
}

export interface HealthResponse {
  ok: true;
  turnstileSiteKey: string;
  dailyNeuronCap: number;
  scriptHashes: {
    ps1: string;
    sh: string;
  };
}
