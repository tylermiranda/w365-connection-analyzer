import type {
  AnalysisResult,
  DiagnosticCheck,
  PriorityAction,
  ProtocolVerdict,
  ScanReport,
} from "../../shared/types";
import { DOC_LINKS, SATELLITE_ISP_PATTERNS, THRESHOLDS } from "../config";

function parseYearMonthVersion(ver: string | null | undefined): number | null {
  if (!ver) return null;
  const trimmed = ver.trim();
  const dotted = trimmed.match(/^v?(\d{2})\.(\d{1,2})(?:[.\s-]|$)/i);
  if (dotted) {
    const year = Number.parseInt(dotted[1], 10);
    const month = Number.parseInt(dotted[2], 10);
    if (year >= 19 && year <= 99 && month >= 1 && month <= 12) {
      return year * 100 + month;
    }
    return null;
  }
  const compact = trimmed.match(/^v?(\d{4})(?:[.\s-]|$)/i);
  if (compact) {
    const value = Number.parseInt(compact[1], 10);
    const year = Math.floor(value / 100);
    const month = value % 100;
    if (year >= 19 && year <= 99 && month >= 1 && month <= 12) {
      return value;
    }
  }
  return null;
}

function summarizeProtocol(
  checks: DiagnosticCheck[],
  enabled: boolean,
  readyHeadline: string,
  readyTransport: string,
  degradedHeadline: string,
  degradedTransport: string,
  blockedHeadline: string,
): ProtocolVerdict {
  if (!enabled || checks.length === 0) {
    return {
      status: "not_tested",
      headline: "Not included in current profile",
      transportLabel: "Skipped",
      detail: "Switch protocol mode to include these checks.",
    };
  }

  const hardFails = checks.filter((c) => c.status === "fail" && !c.softCheck);
  const warns = checks.filter((c) => c.status === "warn" || (c.status === "fail" && c.softCheck));
  const inspected = checks.some((c) => c.tlsInspection === "inspected");

  if (hardFails.length > 0) {
    return {
      status: "blocked",
      headline: blockedHeadline,
      transportLabel: "Blocked",
      detail: `${hardFails.length} required endpoint(s) failed: ${hardFails.map((c) => c.name).join(", ")}.`,
    };
  }

  if (inspected || warns.length > 0) {
    return {
      status: "degraded",
      headline: degradedHeadline,
      transportLabel: inspected ? "TLS Inspected" : degradedTransport,
      detail: inspected
        ? "TLS/SSL inspection detected on transport endpoints; bypass is required to prevent drops."
        : `${warns.length} warning(s) affecting optimal UDP transport or latency.`,
    };
  }

  return {
    status: "ready",
    headline: readyHeadline,
    transportLabel: readyTransport,
    detail: `All ${checks.length} checked endpoints passed cleanly.`,
  };
}

export function analyzeScanReport(report: ScanReport): AnalysisResult {
  const { profile } = report.context;
  // Strictly exclude Cloud PC / VDA -HostMode checks from penalizing laptop readiness scores
  const clientChecks = report.checks.filter((c) => !c.hostOnly);
  const hostChecks = report.checks.filter((c) => c.hostOnly);

  const counts = {
    pass: clientChecks.filter((c) => c.status === "pass").length,
    warn: clientChecks.filter((c) => c.status === "warn").length,
    fail: clientChecks.filter((c) => c.status === "fail").length,
    info: clientChecks.filter((c) => c.status === "info").length,
  };

  const ctxEdtChecks = clientChecks.filter(
    (c) => c.id === "L-CTX-EDT-UDP443" || c.id === "L-CTX-EDT-SC-UDP443",
  );
  const ctxEdtPassed = ctxEdtChecks.some((c) => c.status === "pass");

  let score = 100;
  let softWarnPenalty = 0;
  for (const c of clientChecks) {
    if (
      ctxEdtPassed &&
      (c.id === "L-CTX-EDT-UDP443" || c.id === "L-CTX-EDT-SC-UDP443") &&
      c.status === "warn"
    ) {
      continue;
    }
    if (c.status === "fail") {
      score -= c.softCheck ? 8 : 22;
    } else if (c.status === "warn") {
      // Cap cumulative soft/latency/plugin warnings so optional items do not over-penalize
      const add = c.id.startsWith("L-PLUGIN-")
        ? 4
        : c.origin === "browser" && c.protocol === "TCP 443"
          ? 3
          : 6;
      softWarnPenalty = Math.min(18, softWarnPenalty + add);
    }
    if (c.tlsInspection === "inspected") {
      score -= 14;
    }
  }
  score -= softWarnPenalty;

  if (report.speed?.periodicSpikesDetected) {
    score -= 6;
  }

  if (report.localClient?.pathMtu && report.localClient.pathMtu < THRESHOLDS.minEdtMtu) {
    score -= 8;
  }

  const ispOrg = report.edge?.asOrganization ?? "";
  const isSatelliteOrAviation = SATELLITE_ISP_PATTERNS.some((p) => p.test(ispOrg));
  if (isSatelliteOrAviation) {
    score -= 5;
  }

  const overallScore = Math.max(0, Math.min(100, Math.round(score)));
  const tlsInspectionDetected = report.checks.some((c) => c.tlsInspection === "inspected");

  const w365Checks = clientChecks.filter((c) => c.category === "w365_native");
  const citrixChecks = clientChecks.filter(
    (c) => c.category === "citrix_gateway" || c.category === "citrix_hdx_direct",
  );
  const customNetScalerChecks = clientChecks.filter((c) => c.category === "citrix_custom");

  const w365ShortpathCheck = w365Checks.find((c) => c.id === "L-W365-SHORTPATH-UDP");
  const w365Transport =
    w365ShortpathCheck?.status === "pass"
      ? "Direct UDP 3478"
      : w365ShortpathCheck?.status === "warn" || w365ShortpathCheck?.status === "fail"
        ? "TCP 443 Fallback"
        : "TCP 443 Verified";

  const w365DegradedTransport =
    w365ShortpathCheck && w365ShortpathCheck.status !== "pass"
      ? "TCP 443 Fallback"
      : "TCP 443 Verified";

  const w365Verdict = summarizeProtocol(
    w365Checks,
    profile === "all" || profile === "w365",
    "Windows 365 Native Ready",
    w365Transport,
    "Windows 365 Usable (Degraded)",
    w365DegradedTransport,
    "Windows 365 Blocked",
  );

  const ctxEdtTested = ctxEdtChecks.length > 0;
  const ctxEdtBlocked = ctxEdtTested && !ctxEdtPassed;
  const ctxStunCheck = citrixChecks.find(
    (c) => c.id === "L-CTX-HDX-STUN" || c.id === "B-CTX-HDX-STUN",
  );
  const citrixTransport = ctxEdtPassed
    ? "EDT UDP 443 + HDX"
    : ctxEdtBlocked
      ? "TCP 443 Fallback"
      : ctxStunCheck?.status === "pass"
        ? "TCP 443 + STUN Ready"
        : "TCP 443 Verified";

  const citrixDegradedTransport = ctxEdtBlocked
    ? "TCP 443 Fallback"
    : ctxEdtPassed
      ? "EDT UDP 443 + HDX"
      : ctxStunCheck?.status === "pass"
        ? "TCP 443 + STUN Ready"
        : "TCP 443 Verified";

  const citrixVerdictChecks = ctxEdtPassed
    ? citrixChecks.filter(
        (c) =>
          !((c.id === "L-CTX-EDT-UDP443" || c.id === "L-CTX-EDT-SC-UDP443") && c.status === "warn"),
      )
    : citrixChecks;

  const citrixVerdict = summarizeProtocol(
    citrixVerdictChecks,
    profile === "all" || profile === "citrix",
    "Citrix Rendezvous & HDX Ready",
    citrixTransport,
    "Citrix Usable (Degraded)",
    citrixDegradedTransport,
    "Citrix Gateway Blocked",
  );

  const customNetScalerVerdict =
    customNetScalerChecks.length > 0
      ? summarizeProtocol(
          customNetScalerChecks,
          true,
          "Custom Citrix Target Ready",
          customNetScalerChecks.some((c) => c.id === "L-CTX-CUSTOM-NETSCALER-UDP" && c.status === "pass")
            ? "EDT UDP 443"
            : "TCP 443 Verified",
          "Custom Citrix Target Degraded",
          "TCP Fallback",
          "Custom Citrix Target Blocked",
        )
      : null;

  // Build prioritized, non-duplicate action items
  const priorityActions: PriorityAction[] = [];

  if (tlsInspectionDetected) {
    const inspectedChecks = report.checks.filter((c) => c.tlsInspection === "inspected");
    priorityActions.push({
      id: "ACT-TLS-INSPECTION",
      severity: "fail",
      title: "TLS/SSL inspection detected on Cloud PC transport",
      plainEnglish:
        "A security proxy is decrypting and re-signing your Cloud PC connection. Both Microsoft Windows 365 and Citrix Rendezvous require direct, uninspected TLS to avoid session freezes and disconnects.",
      itRemediation:
        "Add SSL inspection bypass rules in Zscaler / Netskope / GSA / SWG for *.wvd.microsoft.com, *.nssvc.net (*.g.nssvc.net, *.c.nssvc.net), and any custom NetScaler Gateway FQDN. Also allow *.akadns.net for Citrix Gateway PoP DNS resolution.",
      docUrl: DOC_LINKS.w365Network,
      relatedCheckIds: inspectedChecks.map((c) => c.id),
    });
  }

  for (const failed of clientChecks.filter((c) => c.status === "fail" && !c.softCheck)) {
    priorityActions.push({
      id: `ACT-${failed.id}`,
      severity: "fail",
      title: `${failed.name} unreachable (${failed.target})`,
      plainEnglish: failed.summary,
      itRemediation:
        failed.remediation ??
        `Verify firewall and DNS access to ${failed.target} on ${failed.protocol}.`,
      docUrl: failed.docUrl,
      relatedCheckIds: [failed.id],
    });
  }

  if (w365ShortpathCheck && w365ShortpathCheck.status !== "pass") {
    priorityActions.push({
      id: "ACT-W365-UDP3478",
      severity: "warn",
      title: "Windows 365 RDP Shortpath UDP 3478 unavailable",
      plainEnglish:
        "Your Cloud PC will still connect over TCP 443, but audio, video, and mouse responsiveness are noticeably smoother when UDP Shortpath is open.",
      itRemediation:
        "Allow outbound UDP 3478 to Microsoft's TURN relay range 51.5.0.0/16 (world.relay.avd.microsoft.com) and split-tunnel it around corporate VPN/SWG.",
      docUrl: DOC_LINKS.w365Shortpath,
      relatedCheckIds: [w365ShortpathCheck.id],
    });
  }

  if (ctxEdtBlocked) {
    priorityActions.push({
      id: "ACT-CTX-EDT-UDP443",
      severity: "warn",
      title: "Citrix EDT (UDP 443) blocked or timed out",
      plainEnglish:
        "Citrix sessions will fall back to TCP 443. Interactive graphics and Teams audio perform much better over UDP 443 EDT.",
      itRemediation:
        "Permit outbound UDP 443 (DTLS 1.2) to *.g.nssvc.net (global.g.nssvc.net, global-s.g.nssvc.net) and any custom NetScaler Gateway VIP, and disable UDP inspection/throttling.",
      docUrl: DOC_LINKS.citrixRendezvous,
      relatedCheckIds: ctxEdtChecks.map((c) => c.id),
    });
  }

  if (report.localClient?.pathMtu && report.localClient.pathMtu < THRESHOLDS.minEdtMtu) {
    priorityActions.push({
      id: "ACT-MTU-LOW",
      severity: "warn",
      title: `Low Path MTU detected (${report.localClient.pathMtu} bytes)`,
      plainEnglish:
        "Your VPN or router trims packet sizes below 1400 bytes, which can cause Citrix EDT and RDP Shortpath UDP packets to fragment or stall.",
      itRemediation:
        "Verify EDT MTU Discovery is enabled in Citrix Policy and check VPN tunnel MTU clamping (aim for >= 1400 bytes unfragmented).",
      docUrl: DOC_LINKS.citrixRendezvous,
      relatedCheckIds: ["L-LOCAL-MTU"],
    });
  }

  if (report.speed?.periodicSpikesDetected) {
    priorityActions.push({
      id: "ACT-LATENCY-SPIKES",
      severity: "warn",
      title: `Periodic latency spikes detected (up to ${report.speed.maxSpikeMs} ms)`,
      plainEnglish:
        "Your connection is fast on average, but short bursts of delay will feel like brief cursor freezes or robotic call audio.",
      itRemediation:
        "Common on congested Wi-Fi channels, background Wi-Fi roaming scans, or shared uplinks. Test wired Ethernet or 5/6 GHz Wi-Fi.",
      relatedCheckIds: ["B-LOCAL-EDGE-RTT"],
    });
  }

  if (profile !== "w365" && report.localClient?.citrixWorkspaceVersion) {
    const parsedCwa = parseYearMonthVersion(report.localClient.citrixWorkspaceVersion);
    const isMac = /mac|darwin/i.test(report.localClient.osName ?? "");
    const minReq = isMac ? 2411 : 2409;
    if (parsedCwa !== null && parsedCwa < minReq) {
      priorityActions.push({
        id: "ACT-CWA-VERSION",
        severity: "warn",
        title: `Citrix Workspace app (${report.localClient.citrixWorkspaceVersion}) is below HDX Direct minimum`,
        plainEnglish: `HDX Direct requires Citrix Workspace app ${minReq} or newer on ${isMac ? "macOS" : "Windows"}.`,
        itRemediation: `Upgrade Citrix Workspace app to ${minReq}+ (or latest Current Release / LTSR) to enable external HDX Direct.`,
        docUrl: DOC_LINKS.citrixHdxDirect,
        relatedCheckIds: ["L-CLIENT-CWA"],
      });
    }
  }

  if (isSatelliteOrAviation) {
    priorityActions.push({
      id: "ACT-SATELLITE-ISP",
      severity: "info",
      title: `Satellite or aviation link detected (${ispOrg})`,
      plainEnglish:
        "Satellite handoffs naturally introduce periodic 50 to 150 ms latency swings. UDP transport (W365 Shortpath / Citrix EDT) handles these far better than TCP.",
      itRemediation:
        "Ensure UDP 3478 (W365) and UDP 443 (Citrix EDT) remain unblocked so adaptive transport absorbs handoff jitter.",
      relatedCheckIds: ["B-LOCAL-EDGE-RTT"],
    });
  }

  for (const pc of clientChecks.filter(
    (c) => c.id.startsWith("L-PLUGIN-") && c.status === "warn",
  )) {
    const defaultDoc = pc.id.includes("ZOOM")
      ? DOC_LINKS.zoomVdi
      : pc.id.includes("TEAMS")
        ? DOC_LINKS.teamsSlimCore
        : pc.id.includes("WEBEX")
          ? DOC_LINKS.webexVdi
          : pc.id.includes("REMOTEDX")
            ? DOC_LINKS.controlUpRemoteDx
            : undefined;
    priorityActions.push({
      id: `ACT-${pc.id}`,
      severity: "warn",
      title: `${pc.name} needs attention`,
      plainEnglish: pc.summary,
      itRemediation:
        pc.remediation ??
        `Verify ${pc.name} installation, minimum version, and VDI virtual-channel registration.`,
      docUrl: pc.docUrl ?? defaultDoc,
      relatedCheckIds: [pc.id],
    });
  }

  for (const hc of hostChecks.filter((c) => c.status === "fail" || c.status === "warn")) {
    const hostDoc = hc.id.includes("ZOOM")
      ? DOC_LINKS.zoomVdi
      : hc.id.includes("TEAMS")
        ? DOC_LINKS.teamsSlimCore
        : hc.id.includes("WEBEX")
          ? DOC_LINKS.webexVdi
          : hc.id.includes("REMOTEDX")
            ? DOC_LINKS.controlUpRemoteDx
            : hc.id.includes("W365-SHORTPATH") || hc.id.includes("W365-HOST")
              ? DOC_LINKS.w365Shortpath
              : hc.id.includes("W365-")
                ? DOC_LINKS.w365Network
                : hc.id.includes("CTX-EDT") || hc.id.includes("CTX-VDA")
                  ? DOC_LINKS.citrixRendezvous
                  : DOC_LINKS.citrixHdxPlusW365;
    priorityActions.push({
      id: `ACT-${hc.id}`,
      severity: hc.status === "fail" ? "fail" : "warn",
      title: `[Cloud PC / VDA Host] ${hc.name}`,
      plainEnglish: hc.summary,
      itRemediation:
        hc.remediation ?? "Verify Cloud PC / VDA outbound firewall rules and Citrix HDX Plus agent registration.",
      docUrl: hc.docUrl ?? hostDoc,
      relatedCheckIds: [hc.id],
    });
  }

  const anyBlocked =
    w365Verdict.status === "blocked" ||
    citrixVerdict.status === "blocked" ||
    customNetScalerVerdict?.status === "blocked";

  const overallVerdict: AnalysisResult["overallVerdict"] = anyBlocked
    ? "blocked"
    : overallScore >= THRESHOLDS.scoreReady && priorityActions.every((a) => a.severity !== "fail")
      ? "ready"
      : "degraded";

  const headline =
    overallVerdict === "ready"
      ? profile === "w365"
        ? "Ready for Windows 365 Cloud PC"
        : profile === "citrix"
          ? "Ready for Citrix Gateway & HDX"
          : "Ready for Windows 365 & Citrix EDT"
      : overallVerdict === "blocked"
        ? "Required Cloud PC endpoints are blocked"
        : "Connected with optimization warnings";

  const subheadline =
    overallVerdict === "ready"
      ? profile === "citrix"
        ? "Low-latency path verified to Citrix Cloud Gateway PoPs with no blocking errors."
        : profile === "w365"
          ? "Low-latency path verified to Microsoft Azure / Windows 365 PoPs with no blocking errors."
          : "Low-latency path verified to Microsoft Azure and Citrix Cloud PoPs with no blocking errors."
      : overallVerdict === "blocked"
        ? "One or more mandatory endpoints failed reachability checks. Review priority fixes below."
        : "You can sign in, though fixing the warnings below will improve audio, video, and cursor smoothness.";

  return {
    overallScore,
    overallVerdict,
    headline,
    subheadline,
    w365Verdict,
    citrixVerdict,
    customNetScalerVerdict,
    priorityActions,
    counts,
    tlsInspectionDetected,
    isSatelliteOrAviation,
  };
}
