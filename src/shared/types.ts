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
  latitude?: number | null;
  longitude?: number | null;
  continent?: string | null;
  timezone?: string | null;
  tlsVersion: string | null;
  httpProtocol: string | null;
}

export type PopProvider =
  | "azure_afd"
  | "azure_w365"
  | "citrix_gateway"
  | "cloudflare"
  | "cloud_pc_host";

export type PopConfidence =
  | "device_verified"
  | "doh_resolved"
  | "edge_estimated"
  | "inferred";

export interface PopLocation {
  provider: PopProvider;
  code: string;
  label: string;
  cloudVendor?: "Azure" | "AWS" | "Cloudflare" | "Custom" | null;
  region?: string | null;
  city?: string | null;
  country?: string | null;
  latitude: number | null;
  longitude: number | null;
  cnameChain?: string[];
  resolvedIp?: string | null;
  latencyMs?: number | null;
  distanceKm?: number | null;
  fiberFloorMs?: number | null;
  confidence: PopConfidence;
  sourceHost?: string | null;
}

export interface PopUserLocation {
  city: string | null;
  region: string | null;
  country: string | null;
  latitude: number | null;
  longitude: number | null;
  isp: string | null;
  colo: string | null;
}

export interface PopRoutingTelemetry {
  userLocation: PopUserLocation | null;
  cloudflareEdge?: PopLocation | null;
  azureAfdEdge?: PopLocation | null;
  azureW365Gateway?: PopLocation | null;
  citrixPrimaryPop?: PopLocation | null;
  citrixContinuityPop?: PopLocation | null;
  hostCloudRegion?: PopLocation | null;
}

export interface PopHintResponse {
  ok: true;
  colo: string | null;
  afdEdgeIata: string | null;
  w365GatewayRegion: string | null;
  rdwebRegion: string | null;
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

export type HostEnvironmentType = "w365_cloud_pc" | "avd" | "citrix_vda" | "windows_host";

export interface HostClientTelemetry {
  osName?: string;
  osBuild?: string;
  deviceHostname?: string;
  hostType?: HostEnvironmentType;
  pathMtu?: number | null;
  vpnOrSwgDetected?: string[];
  proxyConfigured?: boolean;
  proxyPacUrl?: string | null;
  dnsServers?: string[];
  vdaVersion?: string | null;
  vdaServiceStatus?: string | null;
  rendezvousV2Enabled?: boolean | null;
  hdxDirectFirewallReady?: boolean | null;
  rdpShortpathConfigured?: boolean | null;
  avdAgentStatus?: string | null;
  hostRegion?: string | null;
  plugins?: Partial<Record<PluginCheckId, PluginDetectionInfo>>;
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
  hostClient?: HostClientTelemetry | null;
  popRouting?: PopRoutingTelemetry | null;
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

export interface AiScanCheckSnapshot {
  id: string;
  category: CheckCategory;
  status: CheckStatus;
  protocol: string;
  tlsInspection: TlsInspectionStatus;
  latencyMs: number | null;
  target: string;
  summary?: string;
  hostOnly?: boolean;
}

export interface AiScanSnapshot {
  profile: ProtocolProfile;
  overallScore: number;
  overallVerdict: "ready" | "degraded" | "blocked";
  w365Status: ProtocolVerdict["status"];
  w365Transport: string;
  citrixStatus: ProtocolVerdict["status"];
  citrixTransport: string;
  customTargetStatus?: ProtocolVerdict["status"] | null;
  tlsInspectionDetected: boolean;
  isSatelliteOrAviation: boolean;
  sources: CheckOrigin[];
  edge?: {
    asn: number | null;
    asOrganization: string | null;
    colo: string | null;
    country: string | null;
    tlsVersion: string | null;
    httpProtocol: string | null;
  } | null;
  speed?: {
    downloadMbps: number | null;
    edgeRttMs: number | null;
    jitterMs: number | null;
    periodicSpikesDetected: boolean;
    maxSpikeMs: number | null;
  } | null;
  natType?: NatType | null;
  localClient?: {
    osName?: string | null;
    gatewayRttMs?: number | null;
    pathMtu?: number | null;
    vpnOrSwgDetected?: string[];
    proxyConfigured?: boolean;
    windowsAppVersion?: string | null;
    citrixWorkspaceVersion?: string | null;
    hostMode?: boolean;
  } | null;
  hostClient?: {
    osName?: string | null;
    hostType?: HostEnvironmentType | null;
    pathMtu?: number | null;
    vpnOrSwgDetected?: string[];
    proxyConfigured?: boolean;
    vdaVersion?: string | null;
    vdaServiceStatus?: string | null;
    rendezvousV2Enabled?: boolean | null;
    hdxDirectFirewallReady?: boolean | null;
    rdpShortpathConfigured?: boolean | null;
    avdAgentStatus?: string | null;
  } | null;
  pops?: {
    azureAfdColo?: string | null;
    w365GatewayRegion?: string | null;
    citrixPrimaryPop?: string | null;
    hostCloudRegion?: string | null;
  } | null;
  checks: AiScanCheckSnapshot[];
}

export interface AiAnalyzeRequest {
  mode: AiMode;
  snapshot: AiScanSnapshot;
  question?: string;
  turnstileToken: string;
}

export interface AiAnalyzeResponse {
  ok: boolean;
  model?: string;
  content?: string;
  neuronsEstimated?: number;
  budgetRemainingPct?: number;
  cached?: boolean;
  reason?:
    | "daily_budget_exhausted"
    | "hourly_budget_exhausted"
    | "rate_limited"
    | "cooldown_active"
    | "turnstile_failed"
    | "off_topic_or_blocked"
    | "origin_forbidden"
    | "invalid_request"
    | "ai_unavailable";
  message?: string;
  fallbackPrompt?: string;
}

export type FeedbackCategory = "bug" | "feature";

export type OsFamily = "windows" | "macos" | "linux" | "ios" | "android" | "other";
export type BrowserFamily = "edge" | "chrome" | "safari" | "firefox" | "other";

export interface FeedbackClientMeta {
  osFamily?: OsFamily;
  browserFamily?: BrowserFamily;
  profile?: ProtocolProfile;
  verdict?: "ready" | "degraded" | "blocked";
  overallScore?: number;
}

export interface FeedbackRequest {
  category: FeedbackCategory;
  title: string;
  description: string;
  contact?: string;
  attachDiagnostics?: boolean;
  attachedSummary?: string;
  clientMeta?: FeedbackClientMeta;
  website?: string; // Honeypot field (must remain empty)
  turnstileToken: string;
}

export interface FeedbackResponse {
  ok: boolean;
  issueNumber?: number;
  issueUrl?: string;
  fallbackUrl?: string;
  duplicate?: boolean;
  reason?:
    | "invalid_request"
    | "honeypot_triggered"
    | "origin_forbidden"
    | "turnstile_failed"
    | "rate_limited"
    | "github_unconfigured"
    | "github_error";
  message?: string;
}

export type TelemetryEventType =
  | "scan_complete"
  | "script_merged"
  | "script_session_created"
  | "ai_request"
  | "feedback_submit"
  | "client_error"
  | "export_action";

export type UdpProbeState = "pass" | "warn" | "fail" | "untested";

export interface TelemetryCheckSample {
  id: string;
  status: CheckStatus;
  tlsInspected?: boolean;
  latencyMs?: number | null;
}

export interface TelemetryEventRequest {
  eventType: Extract<TelemetryEventType, "scan_complete" | "script_merged" | "export_action" | "client_error">;
  profile?: ProtocolProfile;
  verdict?: "ready" | "degraded" | "blocked";
  scoreBucket?: "90-100" | "80-89" | "60-79" | "40-59" | "0-39";
  osFamily?: OsFamily;
  browserFamily?: BrowserFamily;
  tlsInspected?: boolean;
  udpW365State?: UdpProbeState;
  udpCitrixState?: UdpProbeState;
  usedScript?: boolean;
  usedCustomTarget?: boolean;
  outcome?: string;
  errorCode?: string;
  durationMs?: number | null;
  checks?: TelemetryCheckSample[];
}

export interface StatsSummaryResponse {
  ok: true;
  windowDays: number;
  generatedAt: string;
  totals: {
    scans: number;
    scriptSessions: number;
    scriptMerges: number;
    aiRequests: number;
    aiSuccess: number;
    aiCacheHits: number;
    aiBlocked: number;
    feedbackSubmitted: number;
    clientErrors: number;
    exports: number;
  };
  rates: {
    scriptMergeRatePct: number;
    tlsInspectedPct: number;
    w365UdpPassPct: number;
    citrixEdtPassPct: number;
    aiCacheHitPct: number;
  };
  dailyTrend: Array<{
    dayUtc: string;
    scans: number;
    scriptMerges: number;
    aiOk: number;
    aiBlocked: number;
    clientErrors: number;
  }>;
  verdictBreakdown: Record<string, number>;
  profileBreakdown: Record<string, number>;
  osBreakdown: Record<string, number>;
  browserBreakdown: Record<string, number>;
  topCountries: Array<{ key: string; count: number }>;
  topColos: Array<{ key: string; count: number }>;
  checkHealth: Array<{
    checkId: string;
    total: number;
    passCount: number;
    warnCount: number;
    failCount: number;
    tlsInspectedCount: number;
    issueRatePct: number;
    avgLatencyMs: number | null;
  }>;
  aiHealth: {
    todayNeuronsUsed: number;
    dailyNeuronCap: number;
    currentHourNeuronsUsed: number;
    hourlyNeuronCap: number;
    outcomes: Record<string, number>;
  };
  recentErrors: Array<{
    errorCode: string;
    count: number;
    lastSeenAt: string;
  }>;
  recentFeedback: Array<{
    id: number;
    createdAt: string;
    category: FeedbackCategory;
    githubIssueNumber: number | null;
    githubIssueUrl: string | null;
    webhookStatus: string;
  }>;
}

export interface SessionCreateResponse {
  sessionId: string;
  writeToken: string;
  expiresAt: string;
}

export type SessionSlotStatus = "pending" | "ready" | "consumed";

export interface SessionGetResponse {
  status: "pending" | "ready";
  clientStatus: SessionSlotStatus;
  hostStatus: SessionSlotStatus;
  expiresAt: string;
  payload?: unknown;
  hostPayload?: unknown;
  clientSnapshot?: unknown;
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
