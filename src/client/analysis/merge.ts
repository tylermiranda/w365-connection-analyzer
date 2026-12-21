import type {
  AnalysisResult,
  CheckCategory,
  CheckOrigin,
  CheckStatus,
  DiagnosticCheck,
  ScanReport,
  TlsInspectionStatus,
} from "../../shared/types";
import { sanitizeReportForExport } from "./redact";

/**
 * Merges an incoming report (e.g. from the static local PS1/Bash script or imported JSON)
 * into an existing browser report, preserving provenance (`B-*` / `L-*` / `C-*`) cleanly.
 */
export function mergeReports(base: ScanReport | null, incoming: ScanReport): ScanReport {
  if (!base) return incoming;

  const byId = new Map<string, DiagnosticCheck>();
  for (const c of base.checks) {
    byId.set(c.id, c);
  }
  for (const c of incoming.checks) {
    byId.set(c.id, c);
  }

  const sources = Array.from(
    new Set<CheckOrigin>([...base.context.sources, ...incoming.context.sources]),
  );

  return {
    schemaVersion: "1.0",
    context: {
      ...base.context,
      ...incoming.context,
      profile: base.context.profile,
      enabledPlugins: incoming.context.enabledPlugins ?? base.context.enabledPlugins,
      workspaceFqdn: incoming.context.workspaceFqdn || base.context.workspaceFqdn,
      netscalerFqdn: incoming.context.netscalerFqdn || base.context.netscalerFqdn,
      completedAt: incoming.context.completedAt || new Date().toISOString(),
      sources,
    },
    edge: incoming.edge ?? base.edge,
    speed: incoming.speed ?? base.speed,
    webrtc: incoming.webrtc ?? base.webrtc,
    localClient: incoming.localClient
      ? {
          ...(base.localClient ?? {}),
          ...incoming.localClient,
          plugins:
            base.localClient?.plugins || incoming.localClient.plugins
              ? {
                  ...(base.localClient?.plugins ?? {}),
                  ...(incoming.localClient.plugins ?? {}),
                }
              : undefined,
        }
      : base.localClient,
    checks: Array.from(byId.values()),
  };
}

function mapLegacyStatus(raw: unknown): CheckStatus {
  const s = String(raw ?? "").toLowerCase();
  if (s === "pass" || s === "ok" || s === "success" || s === "healthy") return "pass";
  if (s === "warn" || s === "warning" || s === "degraded") return "warn";
  if (s === "fail" || s === "failed" || s === "error" || s === "blocked") return "fail";
  if (s === "skipped") return "skipped";
  return "info";
}

function inferCategoryFromTarget(id: string, target: string): CheckCategory {
  const lower = `${id} ${target}`.toLowerCase();
  if (lower.includes("nssvc") || lower.includes("citrix") || lower.includes("cloud.com") || lower.includes("xendesktop")) {
    return "citrix_gateway";
  }
  if (lower.includes("stun")) return "citrix_hdx_direct";
  if (lower.includes("wvd") || lower.includes("avd") || lower.includes("microsoft") || lower.includes("w365")) {
    return "w365_native";
  }
  if (lower.includes("vda") || lower.includes("imds") || lower.includes("app")) {
    return "client_host";
  }
  return "local_network";
}

/**
 * Accepts either native `w365check` ScanReport JSON OR Paul Collinge's `W365ScanResults.json`
 * format and normalizes it cleanly into a ScanReport.
 */
export function parseImportedScanJson(raw: unknown): ScanReport {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Expected a JSON object.");
  }

  const obj = raw as Record<string, unknown>;

  // Native w365check v1.0 schema
  if (obj.schemaVersion === "1.0" && Array.isArray(obj.checks) && obj.context) {
    return sanitizeReportForExport(obj as unknown as ScanReport, false);
  }

  // Paul Collinge W365ScanResults.json compatibility mapper
  const legacyItems = (obj.results ?? obj.tests ?? obj.checks ?? obj.Tests ?? obj.Results) as
    | Array<Record<string, unknown>>
    | undefined;

  if (!Array.isArray(legacyItems)) {
    throw new Error("Unrecognized scan JSON format. Expected w365check or W365ScanResults.json.");
  }

  const checks: DiagnosticCheck[] = legacyItems.map((item, idx) => {
    const id = String(item.id ?? item.Id ?? `L-IMPORT-${idx + 1}`);
    const name = String(item.name ?? item.Name ?? item.title ?? id);
    const target = String(item.target ?? item.Target ?? item.endpoint ?? item.Endpoint ?? "Local");
    const protocol = String(item.protocol ?? item.Protocol ?? "TCP 443");
    const rawLatency = item.latencyMs ?? item.LatencyMs ?? item.rttMs ?? item.ms;
    const latencyMs =
      typeof rawLatency === "number" && Number.isFinite(rawLatency) ? rawLatency : null;
    const inspected = Boolean(item.tlsInspected ?? item.sslInspection ?? false);
    const tlsInspection: TlsInspectionStatus = inspected
      ? "inspected"
      : item.tlsIssuer
        ? "direct"
        : "unverified";

    return {
      id,
      origin: "imported",
      category: inferCategoryFromTarget(id, target),
      name,
      target,
      protocol,
      status: mapLegacyStatus(item.status ?? item.Status ?? item.result),
      latencyMs,
      tlsInspection,
      tlsIssuer: typeof item.tlsIssuer === "string" ? item.tlsIssuer : null,
      summary: String(item.summary ?? item.Summary ?? item.message ?? item.detail ?? "Imported check result."),
      remediation: typeof item.remediation === "string" ? item.remediation : undefined,
    };
  });

  const now = new Date().toISOString();
  return {
    schemaVersion: "1.0",
    context: {
      profile: "all",
      startedAt: typeof obj.timestamp === "string" ? obj.timestamp : now,
      completedAt: typeof obj.timestamp === "string" ? obj.timestamp : now,
      sources: ["imported"],
    },
    edge: null,
    speed: null,
    webrtc: null,
    localClient: null,
    checks,
  };
}

export interface ComparisonDiffRow {
  id: string;
  name: string;
  beforeStatus: CheckStatus | "missing";
  afterStatus: CheckStatus | "missing";
  beforeMs: number | null;
  afterMs: number | null;
  deltaMs: number | null;
  change: "improved" | "regressed" | "unchanged";
}

const STATUS_RANK: Record<CheckStatus | "missing", number> = {
  fail: 0,
  warn: 1,
  info: 2,
  skipped: 2,
  missing: 2,
  pass: 3,
};

export function compareReports(baseline: ScanReport, current: ScanReport): ComparisonDiffRow[] {
  const baseMap = new Map(baseline.checks.map((c) => [c.id, c]));
  const currMap = new Map(current.checks.map((c) => [c.id, c]));
  const allIds = Array.from(new Set([...baseMap.keys(), ...currMap.keys()]));

  return allIds.map((id) => {
    const b = baseMap.get(id);
    const c = currMap.get(id);
    const beforeStatus = b?.status ?? "missing";
    const afterStatus = c?.status ?? "missing";
    const beforeMs = b?.latencyMs ?? null;
    const afterMs = c?.latencyMs ?? null;
    const deltaMs =
      beforeMs !== null && afterMs !== null ? Math.round((afterMs - beforeMs) * 10) / 10 : null;

    let change: ComparisonDiffRow["change"] = "unchanged";
    if (STATUS_RANK[afterStatus] > STATUS_RANK[beforeStatus]) {
      change = "improved";
    } else if (STATUS_RANK[afterStatus] < STATUS_RANK[beforeStatus]) {
      change = "regressed";
    } else if (deltaMs !== null && deltaMs <= -15) {
      change = "improved";
    } else if (deltaMs !== null && deltaMs >= 20) {
      change = "regressed";
    }

    return {
      id,
      name: c?.name ?? b?.name ?? id,
      beforeStatus,
      afterStatus,
      beforeMs,
      afterMs,
      deltaMs,
      change,
    };
  });
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(b64url: string): Uint8Array {
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64url.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function streamTransform(
  input: Uint8Array,
  stream: { writable: WritableStream<BufferSource>; readable: ReadableStream<Uint8Array> },
): Promise<Uint8Array> {
  const writer = stream.writable.getWriter();
  const writePromise = writer.write(input as BufferSource).then(() => writer.close());
  const reader = stream.readable.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.byteLength;
  }
  await writePromise;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export async function encodeZResults(report: ScanReport, redact: boolean): Promise<string> {
  const safe = sanitizeReportForExport(report, redact);
  const rawBytes = new TextEncoder().encode(JSON.stringify(safe));
  if (typeof CompressionStream !== "undefined") {
    const compressed = await streamTransform(rawBytes, new CompressionStream("deflate-raw"));
    return `z1.${bytesToBase64Url(compressed)}`;
  }
  return `p1.${bytesToBase64Url(rawBytes)}`;
}

export async function decodeZResults(fragmentValue: string): Promise<ScanReport> {
  const trimmed = fragmentValue.trim();
  if (!trimmed) throw new Error("Empty share payload.");

  let jsonStr: string;
  if (trimmed.startsWith("z1.")) {
    if (typeof DecompressionStream === "undefined") {
      throw new Error("Browser does not support DecompressionStream.");
    }
    const bytes = base64UrlToBytes(trimmed.slice(3));
    const decompressed = await streamTransform(bytes, new DecompressionStream("deflate-raw"));
    jsonStr = new TextDecoder().decode(decompressed);
  } else if (trimmed.startsWith("p1.")) {
    const bytes = base64UrlToBytes(trimmed.slice(3));
    jsonStr = new TextDecoder().decode(bytes);
  } else {
    // Support plain deflate-raw base64url from companion scripts
    const bytes = base64UrlToBytes(trimmed);
    if (typeof DecompressionStream !== "undefined") {
      const decompressed = await streamTransform(bytes, new DecompressionStream("deflate-raw"));
      jsonStr = new TextDecoder().decode(decompressed);
    } else {
      jsonStr = new TextDecoder().decode(bytes);
    }
  }

  return parseImportedScanJson(JSON.parse(jsonStr));
}

export function buildItMarkdownSummary(
  report: ScanReport,
  analysis: AnalysisResult,
  redact: boolean,
): string {
  const safe = sanitizeReportForExport(report, redact);
  const lines: string[] = [
    `# W365 & Citrix Connection Diagnostic Summary`,
    `- **Verdict**: ${analysis.headline} (${analysis.overallScore}/100)`,
    `- **Windows 365 Native**: ${analysis.w365Verdict.headline} (${analysis.w365Verdict.transportLabel})`,
    `- **Citrix Gateway & HDX**: ${analysis.citrixVerdict.headline} (${analysis.citrixVerdict.transportLabel})`,
  ];

  if (analysis.customNetScalerVerdict) {
    lines.push(
      `- **Custom Citrix Target**: ${analysis.customNetScalerVerdict.headline} (${analysis.customNetScalerVerdict.transportLabel})`,
    );
  }

  lines.push(
    `- **Sources**: ${safe.context.sources.join(", ")} | **Completed**: ${safe.context.completedAt}`,
  );

  if (safe.edge) {
    lines.push(
      `- **Network Edge**: ${safe.edge.ip} | ${safe.edge.asOrganization ?? "Unknown ISP"} (AS${safe.edge.asn ?? "?"}) | CF PoP ${safe.edge.colo ?? "?"}`,
    );
  }
  if (safe.speed) {
    lines.push(
      `- **Performance**: ${safe.speed.edgeRttMs ?? "?"} ms RTT | ${safe.speed.jitterMs ?? "?"} ms jitter | ${safe.speed.downloadMbps ?? "?"} Mbps down`,
    );
  }
  if (safe.webrtc) {
    lines.push(`- **NAT Classification**: ${safe.webrtc.natType}`);
  }
  if (safe.localClient) {
    const lc = safe.localClient;
    lines.push(
      `- **Local Environment**: ${lc.osName ?? "Unknown OS"} | Gateway RTT ${lc.gatewayRttMs ?? "?"} ms | MTU ${lc.pathMtu ?? "?"} | VPN/SWG: ${lc.vpnOrSwgDetected?.join(", ") || "None detected"}`,
    );
    if (lc.windowsAppVersion || lc.citrixWorkspaceVersion) {
      lines.push(
        `- **Installed Clients**: Windows App ${lc.windowsAppVersion ?? "Not found"} | Citrix Workspace ${lc.citrixWorkspaceVersion ?? "Not found"}`,
      );
    }
    if (lc.plugins && Object.keys(lc.plugins).length > 0) {
      const pluginSummary = Object.entries(lc.plugins)
        .map(([key, info]) => {
          if (!info) return null;
          const label =
            key === "zoom"
              ? "Zoom VDI"
              : key === "teams"
                ? "Teams SlimCore"
                : key === "webex"
                  ? "Webex VDI"
                  : key === "remotedx"
                    ? "RemoteDX"
                    : key;
          const stateText = info.installed
            ? info.version
              ? `v${info.version}`
              : "Installed"
            : info.stagingReady
              ? "Ready (on-demand MSIX)"
              : "Not found";
          return `${label}: ${stateText}`;
        })
        .filter(Boolean)
        .join(" | ");
      if (pluginSummary) {
        lines.push(`- **VDI Plugins**: ${pluginSummary}`);
      }
    }
  }

  if (analysis.priorityActions.length > 0) {
    lines.push("", "## Priority Findings");
    for (const act of analysis.priorityActions) {
      lines.push(`- **[${act.severity.toUpperCase()}] ${act.title}**: ${act.itRemediation}`);
    }
  }

  lines.push("", "## Endpoint Checks", "| Check | Target | Protocol | TLS | Status | Latency |", "|---|---|---|---|---|---|");
  for (const c of safe.checks) {
    lines.push(
      `| ${c.name} | \`${c.target}\` | ${c.protocol} | ${c.tlsInspection} | ${c.status.toUpperCase()} | ${c.latencyMs !== null ? `${c.latencyMs} ms` : "n/a"} |`,
    );
  }

  return lines.join("\n");
}

export function buildChecksCsv(report: ScanReport, redact: boolean): string {
  const safe = sanitizeReportForExport(report, redact);
  const esc = (v: unknown) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const rows = [
    ["id", "origin", "category", "name", "target", "protocol", "tlsInspection", "status", "latencyMs", "summary"].map(esc).join(","),
    ...safe.checks.map((c) =>
      [c.id, c.origin, c.category, c.name, c.target, c.protocol, c.tlsInspection, c.status, c.latencyMs ?? "", c.summary]
        .map(esc)
        .join(","),
    ),
  ];
  return rows.join("\n");
}
