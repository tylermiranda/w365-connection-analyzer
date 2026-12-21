import { jsPDF } from "jspdf";
import { kmToMiles, type FiberEfficiencyResult } from "../../shared/pops";
import type { DiagnosticCheck, ProtocolProfile } from "../../shared/types";
import { PLUGIN_CHECK_META, THRESHOLDS } from "../config";
import type { AgentDiagnosticBundle, GlobeSnapshotAsset } from "./agent-bundle";

type Rgb = readonly [number, number, number];
type Tone = "pass" | "warn" | "fail" | "info" | "neutral";

const PAGE_W = 612; // US Letter width in pt
const PAGE_H = 792; // US Letter height in pt
const MARGIN_X = 36;
const CONTENT_W = PAGE_W - MARGIN_X * 2; // 540 pt
const TOP_Y = 46;
const BOTTOM_MARGIN = 42;
const MAX_Y = PAGE_H - BOTTOM_MARGIN;

const C = {
  ink: [15, 23, 42] as Rgb,
  muted: [71, 85, 105] as Rgb,
  quiet: [100, 116, 139] as Rgb,
  white: [255, 255, 255] as Rgb,
  surface: [248, 250, 252] as Rgb,
  surfaceAlt: [241, 245, 249] as Rgb,
  border: [226, 232, 240] as Rgb,
  borderStrong: [203, 213, 225] as Rgb,
  masthead: [15, 23, 42] as Rgb,
  mastheadSub: [148, 163, 184] as Rgb,
  pass: [4, 120, 87] as Rgb,
  passSoft: [236, 253, 245] as Rgb,
  passBorder: [167, 243, 208] as Rgb,
  warn: [180, 83, 9] as Rgb,
  warnSoft: [255, 251, 235] as Rgb,
  warnBorder: [253, 230, 138] as Rgb,
  fail: [185, 28, 28] as Rgb,
  failSoft: [254, 242, 242] as Rgb,
  failBorder: [254, 202, 202] as Rgb,
  info: [3, 105, 161] as Rgb,
  infoSoft: [240, 249, 255] as Rgb,
  infoBorder: [186, 230, 253] as Rgb,
  citrix: [2, 132, 199] as Rgb,
  w365: [16, 185, 129] as Rgb,
  host: [217, 119, 6] as Rgb,
  stun: [124, 58, 237] as Rgb,
} as const;

function toneColors(tone: Tone): { fg: Rgb; bg: Rgb; border: Rgb } {
  if (tone === "pass") return { fg: C.pass, bg: C.passSoft, border: C.passBorder };
  if (tone === "warn") return { fg: C.warn, bg: C.warnSoft, border: C.warnBorder };
  if (tone === "fail") return { fg: C.fail, bg: C.failSoft, border: C.failBorder };
  if (tone === "info") return { fg: C.info, bg: C.infoSoft, border: C.infoBorder };
  return { fg: C.muted, bg: C.surfaceAlt, border: C.borderStrong };
}

function verdictToTone(status: string): Tone {
  if (status === "ready" || status === "pass" || status === "crisp" || status === "optimal") return "pass";
  if (status === "degraded" || status === "warn" || status === "fair" || status === "detour") return "warn";
  if (status === "blocked" || status === "fail") return "fail";
  if (status === "smooth" || status === "normal" || status === "info") return "info";
  return "neutral";
}

/**
 * Normalizes Unicode glyphs outside standard WinAnsiEncoding so built-in Helvetica/Courier
 * PDF fonts always render crisply with zero garbled glyphs.
 */
export function pdfSafe(raw: unknown): string {
  const s = String(raw ?? "");
  return s
    .replace(/\u2192/g, "->")
    .replace(/\u2190/g, "<-")
    .replace(/\u2194/g, "<->")
    .replace(/\u2014/g, " -- ")
    .replace(/\u2013/g, "-")
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201c\u201d]/g, '"')
    .replace(/\u2026/g, "...")
    .replace(/\u2265/g, ">=")
    .replace(/\u2264/g, "<=")
    .replace(/[\u2713\u2714]/g, "OK")
    .replace(/[\u2717\u2718]/g, "X")
    .replace(/\u00a0/g, " ")
    .replace(/[^\x20-\x7e\x0a\x0d\u00b0\u00b7\u00a9]/g, "")
    .replace(/[ \t]+/g, " ")
    .trim();
}

function formatDateShort(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return pdfSafe(iso).slice(0, 19);
  return `${d.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

function formatDistanceShort(km: number | null | undefined): string {
  if (typeof km !== "number" || !Number.isFinite(km)) return "--";
  return `${km.toLocaleString()} km (${kmToMiles(km).toLocaleString()} mi)`;
}

function formatNatShort(nat: string | undefined): string {
  if (nat === "endpoint_independent") return "Full Cone / UDP";
  if (nat === "symmetric") return "Symmetric NAT";
  if (nat === "blocked") return "UDP Blocked";
  if (nat === "host_only") return "Host-Only";
  return "Pending";
}

function extractIssuerShort(raw: string): string {
  const cnMatch = raw.match(/CN=([^,]+)/i);
  const candidate = cnMatch ? cnMatch[1].trim() : raw.trim();
  const clean = pdfSafe(candidate);
  return clean.length > 36 ? `${clean.slice(0, 33)}...` : clean;
}

class ReportPdfBuilder {
  private doc: jsPDF;
  private y: number = TOP_Y;
  private bundle: AgentDiagnosticBundle;

  constructor(bundle: AgentDiagnosticBundle) {
    this.bundle = bundle;
    this.doc = new jsPDF({
      orientation: "portrait",
      unit: "pt",
      format: "letter",
      compress: true,
    });
    this.doc.setProperties({
      title: `W365 & Citrix Connection Analyzer Report (${bundle.executiveSummary.overallScore}/100)`,
      subject: `${bundle.executiveSummary.profileLabel} — ${bundle.executiveSummary.headline}`,
      author: "W365 & Citrix Connection Analyzer (w365check.tylermiranda.com)",
      creator: "W365 Connection Analyzer",
    });
  }

  private setFill(c: Rgb) {
    this.doc.setFillColor(c[0], c[1], c[2]);
  }

  private setDraw(c: Rgb) {
    this.doc.setDrawColor(c[0], c[1], c[2]);
  }

  private setText(c: Rgb) {
    this.doc.setTextColor(c[0], c[1], c[2]);
  }

  private truncateText(raw: unknown, maxWidth: number): string {
    const text = pdfSafe(raw);
    if (!text || this.doc.getTextWidth(text) <= maxWidth) return text;
    const ell = "...";
    const ellW = this.doc.getTextWidth(ell);
    if (ellW >= maxWidth) return "";
    let lo = 0;
    let hi = text.length;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      if (this.doc.getTextWidth(text.slice(0, mid)) + ellW <= maxWidth) {
        lo = mid;
      } else {
        hi = mid - 1;
      }
    }
    return `${text.slice(0, lo).trimEnd()}${ell}`;
  }

  private newPage(): void {
    this.doc.addPage("letter", "portrait");
    // Subtle running header on pages 2+
    this.setFill(C.surface);
    this.doc.rect(0, 0, PAGE_W, 28, "F");
    this.setDraw(C.border);
    this.doc.setLineWidth(0.6);
    this.doc.line(0, 28, PAGE_W, 28);

    this.doc.setFont("helvetica", "bold");
    this.doc.setFontSize(8);
    this.setText(C.ink);
    this.doc.text("W365 & Citrix Connection Analyzer", MARGIN_X, 18);

    this.doc.setFont("helvetica", "normal");
    this.setText(C.quiet);
    const rightMeta = pdfSafe(
      `${this.bundle.executiveSummary.profileLabel}  |  Score ${this.bundle.executiveSummary.overallScore}/100  |  ${this.bundle.redacted ? "Redacted" : "Full"}`,
    );
    this.doc.text(rightMeta, PAGE_W - MARGIN_X, 18, { align: "right" });

    this.y = TOP_Y;
  }

  private ensureSpace(neededHeight: number): void {
    if (this.y + neededHeight > MAX_Y) {
      this.newPage();
    }
  }

  private drawSectionHeading(title: string, subtitle?: string, minFollowHeight = 56): void {
    const needed = subtitle ? 26 : 16;
    this.ensureSpace(needed + minFollowHeight);
    this.doc.setFont("helvetica", "bold");
    this.doc.setFontSize(11);
    this.setText(C.ink);
    this.doc.text(pdfSafe(title), MARGIN_X, this.y);

    if (subtitle) {
      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(8);
      this.setText(C.quiet);
      this.doc.text(pdfSafe(subtitle), MARGIN_X, this.y + 11);
      this.setDraw(C.border);
      this.doc.setLineWidth(0.6);
      this.doc.line(MARGIN_X, this.y + 16, MARGIN_X + CONTENT_W, this.y + 16);
      this.y += 24;
    } else {
      this.setDraw(C.border);
      this.doc.setLineWidth(0.6);
      this.doc.line(MARGIN_X, this.y + 5, MARGIN_X + CONTENT_W, this.y + 5);
      this.y += 14;
    }
  }

  private drawPill(
    x: number,
    y: number,
    text: string,
    tone: Tone,
    opts?: { fontSize?: number; mono?: boolean; height?: number; padX?: number; alignRight?: boolean },
  ): number {
    const fontSize = opts?.fontSize ?? 7.2;
    const height = opts?.height ?? 14;
    const padX = opts?.padX ?? 6;
    const clean = pdfSafe(text);
    this.doc.setFont(opts?.mono ? "courier" : "helvetica", "bold");
    this.doc.setFontSize(fontSize);
    const w = this.doc.getTextWidth(clean) + padX * 2;
    const drawX = opts?.alignRight ? x - w : x;
    const tc = toneColors(tone);

    this.setFill(tc.bg);
    this.setDraw(tc.border);
    this.doc.setLineWidth(0.6);
    this.doc.roundedRect(drawX, y, w, height, height / 2, height / 2, "FD");
    this.setText(tc.fg);
    this.doc.text(clean, drawX + padX, y + height * 0.7);
    return w;
  }

  private drawArcRing(
    cx: number,
    cy: number,
    r: number,
    pct: number,
    strokeW: number,
    color: Rgb,
    trackColor: Rgb = C.border,
  ): void {
    this.setDraw(trackColor);
    this.doc.setLineWidth(strokeW);
    this.doc.circle(cx, cy, r, "S");

    const clamped = Math.max(0, Math.min(1, pct));
    if (clamped <= 0.01) return;

    const steps = Math.max(8, Math.round(clamped * 48));
    const startAngle = -Math.PI / 2;
    const sweep = clamped * Math.PI * 2;
    this.setDraw(color);
    this.doc.setLineWidth(strokeW);
    for (let i = 0; i < steps; i++) {
      const a0 = startAngle + (i / steps) * sweep;
      const a1 = startAngle + ((i + 1) / steps) * sweep;
      this.doc.line(
        cx + Math.cos(a0) * r,
        cy + Math.sin(a0) * r,
        cx + Math.cos(a1) * r,
        cy + Math.sin(a1) * r,
      );
    }
  }

  private drawMasthead(): void {
    const h = 58;
    this.setFill(C.masthead);
    this.doc.rect(0, 0, PAGE_W, h, "F");

    // Emerald accent stripe along bottom of masthead
    this.setFill(C.w365);
    this.doc.rect(0, h - 2.5, PAGE_W, 2.5, "F");

    this.doc.setFont("helvetica", "bold");
    this.doc.setFontSize(14.5);
    this.setText(C.white);
    this.doc.text("W365 & Citrix Connection Analyzer", MARGIN_X, 25);

    this.doc.setFont("helvetica", "normal");
    this.doc.setFontSize(8.5);
    this.setText(C.mastheadSub);
    this.doc.text(
      "End-to-End Cloud PC & VDI Connectivity Diagnostic Report  |  w365check.tylermiranda.com",
      MARGIN_X,
      40,
    );

    // Right badges inside masthead
    const rightEdge = PAGE_W - MARGIN_X;
    const redactText = this.bundle.redacted ? "REDACTED" : "UNREDACTED";
    const redactW = this.drawPill(
      rightEdge,
      12,
      redactText,
      this.bundle.redacted ? "pass" : "warn",
      { fontSize: 6.8, height: 13, padX: 6, alignRight: true },
    );

    const profileShort =
      this.bundle.executiveSummary.profile === "w365"
        ? "WINDOWS 365"
        : this.bundle.executiveSummary.profile === "citrix"
          ? "CITRIX HDX PLUS"
          : "DUAL PROFILE";
    this.drawPill(rightEdge - redactW - 6, 12, profileShort, "info", {
      fontSize: 6.8,
      height: 13,
      padX: 6,
      alignRight: true,
    });

    this.doc.setFont("courier", "normal");
    this.doc.setFontSize(7.5);
    this.setText(C.mastheadSub);
    this.doc.text(formatDateShort(this.bundle.exportedAt), rightEdge, 41, { align: "right" });

    this.y = h + 16;
  }

  private drawExecutiveVerdict(): void {
    const ex = this.bundle.executiveSummary;
    const env = this.bundle.environment;
    const verdictTone = verdictToTone(ex.overallVerdict);
    const verdictColors = toneColors(verdictTone);

    const subLines = ex.subheadline
      ? (this.doc.splitTextToSize(pdfSafe(ex.subheadline), CONTENT_W - 115) as string[]).slice(0, 3)
      : [];

    const topH = Math.max(76, 56 + subLines.length * 10);
    const metricsH = 44;
    const cardH = topH + metricsH;

    this.ensureSpace(cardH + 14);
    const cardY = this.y;

    // Outer card
    this.setFill(C.white);
    this.setDraw(C.borderStrong);
    this.doc.setLineWidth(0.8);
    this.doc.roundedRect(MARGIN_X, cardY, CONTENT_W, cardH, 6, 6, "FD");

    // Score ring on left
    const ringCx = MARGIN_X + 42;
    const ringCy = cardY + topH / 2;
    this.drawArcRing(ringCx, ringCy, 23, ex.overallScore / 100, 4.2, verdictColors.fg, C.border);

    this.doc.setFont("helvetica", "bold");
    this.doc.setFontSize(14);
    this.setText(verdictColors.fg);
    this.doc.text(String(ex.overallScore), ringCx, ringCy + 3, { align: "center" });

    this.doc.setFont("courier", "normal");
    this.doc.setFontSize(6.8);
    this.setText(C.quiet);
    this.doc.text("/100", ringCx, ringCy + 12, { align: "center" });

    // Right of ring: verdict pill + headline + subheadline + transport badges
    const textX = MARGIN_X + 82;
    let curY = cardY + 13;

    const pillW = this.drawPill(textX, curY - 9, ex.overallVerdict.toUpperCase(), verdictTone, {
      fontSize: 7,
      height: 13,
      padX: 6,
    });

    const provText = pdfSafe(
      `${ex.hasDeepLocalData ? "Deep Local Verified" : "Browser Scan"}${ex.hasHostData ? " + Cloud PC / VDA Host" : ""}  |  ${ex.counts.pass} passed, ${ex.counts.warn} warn, ${ex.counts.fail} blocked`,
    );
    this.doc.setFont("helvetica", "normal");
    this.doc.setFontSize(7.6);
    this.setText(C.quiet);
    this.doc.text(provText, textX + pillW + 8, curY);

    curY += 15;
    this.doc.setFont("helvetica", "bold");
    this.doc.setFontSize(12);
    this.setText(C.ink);
    this.doc.text(pdfSafe(ex.headline), textX, curY);

    if (subLines.length > 0) {
      curY += 12;
      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(8.2);
      this.setText(C.muted);
      for (const line of subLines) {
        this.doc.text(line, textX, curY);
        curY += 10;
      }
    }

    // Protocol transport pills
    let badgeX = textX;
    const badgeY = cardY + topH - 18;
    if (ex.verdicts.citrix.status !== "not_tested") {
      const w = this.drawPill(
        badgeX,
        badgeY,
        `Citrix: ${ex.verdicts.citrix.transportLabel}`,
        verdictToTone(ex.verdicts.citrix.status),
        { fontSize: 6.8, height: 13, padX: 5 },
      );
      badgeX += w + 6;
    }
    if (ex.verdicts.w365.status !== "not_tested") {
      const w = this.drawPill(
        badgeX,
        badgeY,
        `W365: ${ex.verdicts.w365.transportLabel}`,
        verdictToTone(ex.verdicts.w365.status),
        { fontSize: 6.8, height: 13, padX: 5 },
      );
      badgeX += w + 6;
    }
    if (ex.verdicts.customNetScaler) {
      this.drawPill(
        badgeX,
        badgeY,
        `Custom: ${ex.verdicts.customNetScaler.transportLabel}`,
        verdictToTone(ex.verdicts.customNetScaler.status),
        { fontSize: 6.8, height: 13, padX: 5 },
      );
    }

    // Bottom 4-column key metrics strip
    const stripY = cardY + topH;
    this.setFill(C.surface);
    this.doc.rect(MARGIN_X + 0.5, stripY, CONTENT_W - 1, metricsH - 0.5, "F");
    this.setDraw(C.border);
    this.doc.setLineWidth(0.6);
    this.doc.line(MARGIN_X, stripY, MARGIN_X + CONTENT_W, stripY);

    const speed = this.bundle.latencyAnalytics.speed;
    const metrics: Array<{ label: string; value: string; sub: string; tone?: Tone }> = [
      {
        label: "EDGE RTT / JITTER",
        value: speed?.edgeRttMs !== null && speed?.edgeRttMs !== undefined ? `${speed.edgeRttMs} ms` : "--",
        sub: speed?.jitterMs !== null && speed?.jitterMs !== undefined ? `Jitter ${speed.jitterMs} ms` : "Browser speed not run",
      },
      {
        label: "DOWNLOAD SPEED",
        value: speed?.downloadMbps !== null && speed?.downloadMbps !== undefined ? `${speed.downloadMbps} Mbps` : "--",
        sub: env.edge?.colo ? `CF Edge ${env.edge.colo} (${env.edge.httpProtocol ?? "TLS"})` : "Direct probes",
      },
      {
        label: "NAT / TRANSPORT",
        value: formatNatShort(env.webrtc?.natType),
        sub:
          env.localClient?.pathMtu !== null && env.localClient?.pathMtu !== undefined
            ? `Path MTU ${env.localClient.pathMtu} B`
            : env.edge?.tlsVersion ?? "TLS 1.3",
      },
      {
        label: "TLS INSPECTION",
        value: ex.tlsInspectionDetected
          ? "MITM Detected"
          : this.bundle.checkSummary.byTlsInspection.direct > 0
            ? "Direct TLS"
            : "Unverified",
        sub:
          ex.tlsInspectionDetected
            ? `${this.bundle.checkSummary.tlsInspectedCheckIds.length} endpoint(s) intercepted`
            : this.bundle.checkSummary.byTlsInspection.direct > 0
              ? `${this.bundle.checkSummary.byTlsInspection.direct} issuers verified`
              : "Run Deep Script to verify",
        tone: ex.tlsInspectionDetected
          ? "fail"
          : this.bundle.checkSummary.byTlsInspection.direct > 0
            ? "pass"
            : "neutral",
      },
    ];

    const colW = CONTENT_W / 4;
    for (let i = 0; i < metrics.length; i++) {
      const m = metrics[i];
      const cx = MARGIN_X + i * colW;
      if (i > 0) {
        this.setDraw(C.border);
        this.doc.line(cx, stripY + 6, cx, stripY + metricsH - 6);
      }
      this.doc.setFont("helvetica", "bold");
      this.doc.setFontSize(6.5);
      this.setText(C.quiet);
      this.doc.text(m.label, cx + 10, stripY + 13);

      this.doc.setFont("helvetica", "bold");
      this.doc.setFontSize(10.5);
      this.setText(m.tone ? toneColors(m.tone).fg : C.ink);
      this.doc.text(pdfSafe(m.value), cx + 10, stripY + 27);

      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(7);
      this.setText(C.quiet);
      this.doc.text(this.truncateText(m.sub, colW - 18), cx + 10, stripY + 37);
    }

    this.y = cardY + cardH + 14;
  }

  private drawTransportSchematic(): void {
    const ex = this.bundle.executiveSummary;
    const env = this.bundle.environment;
    const profile: ProtocolProfile = ex.profile;
    const showW365 = profile === "all" || profile === "w365" || ex.verdicts.w365.status !== "not_tested";
    const showCitrix = profile === "all" || profile === "citrix" || ex.verdicts.citrix.status !== "not_tested";
    const laneCount = (showW365 ? 1 : 0) + (showCitrix ? 1 : 0);

    const boxH = laneCount > 1 ? 66 : 44;
    const totalH = boxH + 22;
    this.ensureSpace(totalH + 10);

    const y0 = this.y;
    this.setFill(C.surface);
    this.setDraw(C.border);
    this.doc.setLineWidth(0.7);
    this.doc.roundedRect(MARGIN_X, y0, CONTENT_W, totalH, 5, 5, "FD");

    this.doc.setFont("helvetica", "bold");
    this.doc.setFontSize(7.5);
    this.setText(C.muted);
    this.doc.text("TRANSPORT PATH SCHEMATIC", MARGIN_X + 10, y0 + 13);

    const metaRight = pdfSafe(
      `${env.localClient?.pathMtu ? `MTU ${env.localClient.pathMtu} B  |  ` : ""}${env.edge?.tlsVersion ?? "TLS 1.3"}`,
    );
    this.doc.setFont("courier", "normal");
    this.doc.setFontSize(7.2);
    this.setText(C.quiet);
    this.doc.text(metaRight, MARGIN_X + CONTENT_W - 10, y0 + 13, { align: "right" });

    const hopY = y0 + 20 + (boxH - 34) / 2;
    const hopW = 94;
    const arrowW = 14;
    const hops = [
      {
        title: "This Device",
        sub: env.localClient?.osName ?? "Web Client",
        tone: "pass" as Tone,
      },
      {
        title: "Local Net / VPN",
        sub:
          env.localClient?.vpnOrSwgDetected && env.localClient.vpnOrSwgDetected.length > 0
            ? env.localClient.vpnOrSwgDetected.join(", ")
            : env.localClient?.gatewayRttMs !== undefined && env.localClient?.gatewayRttMs !== null
              ? `GW ${env.localClient.gatewayRttMs} ms`
              : "Browser / NIC",
        tone: "pass" as Tone,
      },
      {
        title: "Internet Edge",
        sub: env.edge ? `${env.edge.colo ?? "Edge"} | ${env.edge.asOrganization ?? "ISP"}` : "Direct Probes",
        tone: "pass" as Tone,
      },
    ];

    let curX = MARGIN_X + 10;
    for (let i = 0; i < hops.length; i++) {
      const h = hops[i];
      this.setFill(C.white);
      this.setDraw(C.borderStrong);
      this.doc.setLineWidth(0.6);
      this.doc.roundedRect(curX, hopY, hopW, 34, 4, 4, "FD");

      this.setFill(toneColors(h.tone).fg);
      this.doc.circle(curX + 9, hopY + 12, 2.5, "F");
      this.doc.setFont("helvetica", "bold");
      this.doc.setFontSize(7.8);
      this.setText(C.ink);
      this.doc.text(pdfSafe(h.title), curX + 15, hopY + 14.5);

      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(6.8);
      this.setText(C.quiet);
      this.doc.text(this.truncateText(h.sub, hopW - 14), curX + 8, hopY + 26);

      // Connector arrow
      const ax0 = curX + hopW;
      const ax1 = ax0 + arrowW;
      const midY = hopY + 17;
      this.setDraw(C.borderStrong);
      this.doc.setLineWidth(1);
      this.doc.line(ax0, midY, ax1 - 2, midY);
      this.doc.line(ax1 - 5, midY - 2.5, ax1 - 1.5, midY);
      this.doc.line(ax1 - 5, midY + 2.5, ax1 - 1.5, midY);

      curX = ax1;
    }

    // Destination lane cards
    const laneX = curX;
    const laneW = MARGIN_X + CONTENT_W - 10 - laneX;
    const lanes: Array<{ name: string; meta: string; badge: string; tone: Tone }> = [];

    if (showW365) {
      const w365Check =
        this.bundle.checks.find((c) => c.id === "L-W365-SHORTPATH-UDP" && c.status === "pass") ??
        this.bundle.checks.find(
          (c) => c.id === "L-W365-SHORTPATH-UDP" || c.id === "B-W365-GATEWAY" || c.id === "B-W365-RDWEB",
        );
      lanes.push({
        name: "Windows 365 Direct Stream",
        meta: ex.verdicts.w365.transportLabel,
        badge: w365Check?.latencyMs !== null && w365Check?.latencyMs !== undefined ? `${w365Check.latencyMs} ms` : ex.verdicts.w365.status.toUpperCase(),
        tone: verdictToTone(ex.verdicts.w365.status),
      });
    }
    if (showCitrix) {
      const ctxCheck =
        this.bundle.checks.find(
          (c) => (c.id === "L-CTX-EDT-UDP443" || c.id === "L-CTX-EDT-SC-UDP443") && c.status === "pass",
        ) ??
        this.bundle.checks.find(
          (c) =>
            c.id === "L-CTX-EDT-UDP443" ||
            c.id === "L-CTX-EDT-SC-UDP443" ||
            c.id === "B-CTX-POP-GLOBAL",
        );
      lanes.push({
        name: "Citrix Gateway & HDX",
        meta: ex.verdicts.citrix.transportLabel,
        badge: ctxCheck?.latencyMs !== null && ctxCheck?.latencyMs !== undefined ? `${ctxCheck.latencyMs} ms` : ex.verdicts.citrix.status.toUpperCase(),
        tone: verdictToTone(ex.verdicts.citrix.status),
      });
    }

    const singleLaneH = lanes.length > 1 ? 29 : 34;
    let laneY = y0 + 20 + (boxH - (lanes.length * singleLaneH + (lanes.length - 1) * 6)) / 2;
    for (const lane of lanes) {
      const tc = toneColors(lane.tone);
      this.setFill(C.white);
      this.setDraw(tc.border);
      this.doc.setLineWidth(0.8);
      this.doc.roundedRect(laneX, laneY, laneW, singleLaneH, 4, 4, "FD");

      this.setFill(tc.fg);
      this.doc.circle(laneX + 8, laneY + 11, 2.5, "F");

      this.doc.setFont("helvetica", "bold");
      this.doc.setFontSize(7.8);
      this.setText(C.ink);
      this.doc.text(pdfSafe(lane.name), laneX + 14, laneY + 13);

      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(6.8);
      this.setText(C.muted);
      this.doc.text(this.truncateText(lane.meta, laneW - 76), laneX + 14, laneY + 23);

      this.drawPill(laneX + laneW - 6, laneY + (singleLaneH - 13) / 2, lane.badge, lane.tone, {
        fontSize: 6.8,
        mono: true,
        height: 13,
        padX: 5,
        alignRight: true,
      });

      laneY += singleLaneH + 6;
    }

    this.y = y0 + totalH + 14;
  }

  private drawPopRoutingSection(globeSnapshot?: GlobeSnapshotAsset | null): void {
    const popInfo = this.bundle.popRoutingAndFiberEfficiency;
    const routing = popInfo.routing;
    if (!routing && !globeSnapshot) return;

    this.drawSectionHeading(
      "Global PoP Route & Speed-of-Light Efficiency",
      `Discovery confidence: ${popInfo.confidence.replace(/_/g, " ")}`,
      170,
    );

    const cards: Array<{ title: string; badge: string; tone: Tone; sub: string; rows: Array<[string, string]> }> = [];
    if (routing?.userLocation) {
      const u = routing.userLocation;
      const loc = [u.city, u.region, u.country].filter(Boolean).join(", ") || "Approximate Edge";
      cards.push({
        title: "Your Approx. Location",
        badge: "YOU",
        tone: "neutral",
        sub: `${loc} | ${u.isp ?? "ISP"}`,
        rows: [
          ["Cloudflare Edge Colo", `${u.colo ?? "--"}${this.bundle.latencyAnalytics.speed?.edgeRttMs ? ` (${this.bundle.latencyAnalytics.speed.edgeRttMs} ms)` : ""}`],
        ],
      });
    }

    const w365Primary = routing?.azureAfdEdge ?? routing?.azureW365Gateway ?? null;
    if (w365Primary) {
      const sub =
        routing?.azureAfdEdge && routing?.azureW365Gateway && routing.azureAfdEdge.code !== routing.azureW365Gateway.code
          ? `AFD ${routing.azureAfdEdge.code} -> ${routing.azureW365Gateway.label}`
          : w365Primary.label;
      cards.push({
        title: "Windows 365 / Azure PoP",
        badge: w365Primary.code,
        tone: "pass",
        sub,
        rows: [
          ["Measured RTT", w365Primary.latencyMs !== null && w365Primary.latencyMs !== undefined ? `${w365Primary.latencyMs} ms` : "--"],
          ["Great-Circle Distance", formatDistanceShort(w365Primary.distanceKm)],
        ],
      });
    }

    const ctxPop = routing?.citrixPrimaryPop ?? routing?.citrixContinuityPop ?? null;
    if (ctxPop) {
      const rows: Array<[string, string]> = [
        ["Measured RTT", ctxPop.latencyMs !== null && ctxPop.latencyMs !== undefined ? `${ctxPop.latencyMs} ms` : "--"],
        ["Great-Circle Distance", formatDistanceShort(ctxPop.distanceKm)],
      ];
      if (routing?.citrixContinuityPop && routing.citrixContinuityPop.code !== ctxPop.code) {
        rows.push(["Continuity PoP", routing.citrixContinuityPop.city ?? routing.citrixContinuityPop.code]);
      }
      cards.push({
        title: "Citrix Gateway Service PoP",
        badge: (ctxPop.cloudVendor ?? "CITRIX").toUpperCase(),
        tone: "info",
        sub: ctxPop.label,
        rows,
      });
    }

    if (routing?.hostCloudRegion) {
      const hp = routing.hostCloudRegion;
      cards.push({
        title: "Cloud PC / VDA Host (3rd Hop)",
        badge: hp.code,
        tone: "warn",
        sub: hp.label,
        rows: [
          ["PoP -> Host Hop", formatDistanceShort(hp.distanceKm)],
          ["Host Outbound RTT", hp.latencyMs !== null && hp.latencyMs !== undefined ? `${hp.latencyMs} ms` : "--"],
        ],
      });
    }

    const hasValidImage = Boolean(
      globeSnapshot &&
        globeSnapshot.dataUrl.startsWith("data:image/png;base64,") &&
        globeSnapshot.width > 0 &&
        globeSnapshot.height > 0,
    );

    if (hasValidImage && globeSnapshot) {
      const mapW = 286;
      const stackW = CONTENT_W - mapW - 10;
      const cardEstH = cards.reduce((acc, c) => acc + 28 + c.rows.length * 11 + 6, 0);
      const mapH = Math.max(170, Math.min(230, cardEstH));
      const rowH = Math.max(mapH, cardEstH);
      this.ensureSpace(rowH + 10);

      const y0 = this.y;
      // Dark rounded frame around globe snapshot
      this.setFill([10, 15, 28]);
      this.setDraw(C.borderStrong);
      this.doc.setLineWidth(0.8);
      this.doc.roundedRect(MARGIN_X, y0, mapW, mapH, 6, 6, "FD");

      // Preserve aspect ratio centered inside frame
      const innerPad = 4;
      const availW = mapW - innerPad * 2;
      const availH = mapH - innerPad * 2 - 14;
      const ratio = globeSnapshot.width / globeSnapshot.height;
      let drawW = availW;
      let drawH = drawW / ratio;
      if (drawH > availH) {
        drawH = availH;
        drawW = drawH * ratio;
      }
      const imgX = MARGIN_X + innerPad + (availW - drawW) / 2;
      const imgY = y0 + innerPad + (availH - drawH) / 2;
      try {
        this.doc.addImage(globeSnapshot.dataUrl, "PNG", imgX, imgY, drawW, drawH, undefined, "FAST");
      } catch {
        this.doc.setFont("helvetica", "normal");
        this.doc.setFontSize(8);
        this.setText(C.mastheadSub);
        this.doc.text("Map snapshot unavailable", MARGIN_X + mapW / 2, y0 + mapH / 2, { align: "center" });
      }

      // Legend footer inside map frame
      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(6.8);
      this.setText(C.mastheadSub);
      const legendParts: string[] = [];
      if (w365Primary) legendParts.push("Emerald: W365 / Azure");
      if (ctxPop) legendParts.push("Sky: Citrix Gateway");
      if (routing?.hostCloudRegion) legendParts.push("Amber: Cloud PC / VDA");
      legendParts.push(globeSnapshot.projectionMode === "flat" ? "2D Map" : "3D Globe");
      this.doc.text(pdfSafe(legendParts.join("   |   ")), MARGIN_X + 8, y0 + mapH - 6);

      // Right stack of PoP cards
      let cy = y0;
      const sx = MARGIN_X + mapW + 10;
      for (const c of cards) {
        const ch = 26 + c.rows.length * 11;
        this.drawCompactPopCard(sx, cy, stackW, ch, c);
        cy += ch + 6;
      }

      this.y = y0 + rowH + 10;
    } else if (cards.length > 0) {
      // 2-column grid of PoP cards when no canvas snapshot is present
      const colW = (CONTENT_W - 10) / 2;
      for (let i = 0; i < cards.length; i += 2) {
        const left = cards[i];
        const right = cards[i + 1];
        const hL = 26 + left.rows.length * 11;
        const hR = right ? 26 + right.rows.length * 11 : 0;
        const rowH = Math.max(hL, hR);
        this.ensureSpace(rowH + 8);
        this.drawCompactPopCard(MARGIN_X, this.y, colW, rowH, left);
        if (right) {
          this.drawCompactPopCard(MARGIN_X + colW + 10, this.y, colW, rowH, right);
        }
        this.y += rowH + 8;
      }
    }

    // Speed-of-Light Fiber Efficiency bars
    const effItems: Array<{ title: string; color: Rgb; eff: FiberEfficiencyResult }> = [];
    if (popInfo.fiberEfficiency.w365) {
      effItems.push({ title: "Fiber Efficiency: Azure W365", color: C.w365, eff: popInfo.fiberEfficiency.w365 });
    }
    if (popInfo.fiberEfficiency.citrix) {
      effItems.push({ title: "Fiber Efficiency: Citrix Gateway", color: C.citrix, eff: popInfo.fiberEfficiency.citrix });
    }
    if (effItems.length > 0) {
      const effH = 66;
      this.ensureSpace(effH + 12);
      const colW = effItems.length > 1 ? (CONTENT_W - 10) / 2 : CONTENT_W;
      for (let i = 0; i < effItems.length; i++) {
        const item = effItems[i];
        const ex = MARGIN_X + i * (colW + 10);
        this.drawFiberEfficiencyCard(ex, this.y, colW, effH, item.title, item.color, item.eff);
      }
      this.y += effH + 12;
    }
  }

  private drawCompactPopCard(
    x: number,
    y: number,
    w: number,
    h: number,
    c: { title: string; badge: string; tone: Tone; sub: string; rows: Array<[string, string]> },
  ): void {
    this.setFill(C.white);
    this.setDraw(C.border);
    this.doc.setLineWidth(0.7);
    this.doc.roundedRect(x, y, w, h, 4, 4, "FD");

    this.doc.setFont("helvetica", "bold");
    this.doc.setFontSize(8);
    this.setText(C.ink);
    this.doc.text(pdfSafe(c.title), x + 8, y + 12);

    this.drawPill(x + w - 6, y + 4, c.badge, c.tone, {
      fontSize: 6.2,
      mono: true,
      height: 11,
      padX: 4,
      alignRight: true,
    });

    this.doc.setFont("helvetica", "normal");
    this.doc.setFontSize(7);
    this.setText(C.muted);
    this.doc.text(this.truncateText(c.sub, w - 16), x + 8, y + 22);

    let ry = y + 32;
    for (const [k, v] of c.rows) {
      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(6.9);
      this.setText(C.quiet);
      this.doc.text(pdfSafe(k), x + 8, ry);
      this.doc.setFont("courier", "bold");
      this.setText(C.ink);
      this.doc.text(pdfSafe(v), x + w - 8, ry, { align: "right" });
      ry += 10.5;
    }
  }

  private drawFiberEfficiencyCard(
    x: number,
    y: number,
    w: number,
    h: number,
    title: string,
    accent: Rgb,
    eff: FiberEfficiencyResult,
  ): void {
    this.setFill(C.surface);
    this.setDraw(C.border);
    this.doc.setLineWidth(0.7);
    this.doc.roundedRect(x, y, w, h, 4, 4, "FD");

    this.setFill(accent);
    this.doc.circle(x + 10, y + 11, 2.6, "F");
    this.doc.setFont("helvetica", "bold");
    this.doc.setFontSize(7.6);
    this.setText(C.ink);
    this.doc.text(pdfSafe(title), x + 16, y + 13.5);

    this.drawPill(x + w - 7, y + 5, eff.badgeLabel, verdictToTone(eff.verdict), {
      fontSize: 6.4,
      height: 11.5,
      padX: 5,
      alignRight: true,
    });

    this.doc.setFont("courier", "normal");
    this.doc.setFontSize(6.6);
    this.setText(C.muted);
    const statLine = `${formatDistanceShort(eff.distanceKm)} | Floor ${eff.fiberFloorMs} ms | RTT ${eff.measuredRttMs} ms`;
    this.doc.text(this.truncateText(statLine, w - 16), x + 8, y + 25.5);

    // Proportional bar
    const barX = x + 8;
    const barY = y + 31;
    const barW = w - 16;
    const barH = 6;
    const maxBar = Math.max(eff.measuredRttMs, eff.fiberFloorMs * 1.4, 25);
    const floorW = Math.max(6, Math.min(barW * 0.92, (eff.fiberFloorMs / maxBar) * barW));
    const totalW = Math.max(floorW, Math.min(barW, (eff.measuredRttMs / maxBar) * barW));

    this.setFill(C.border);
    this.doc.roundedRect(barX, barY, barW, barH, 3, 3, "F");
    if (totalW > floorW) {
      this.setFill(C.infoBorder);
      this.doc.roundedRect(barX, barY, totalW, barH, 3, 3, "F");
    }
    this.setFill(accent);
    this.doc.roundedRect(barX, barY, floorW, barH, 3, 3, "F");

    this.doc.setFont("helvetica", "normal");
    this.doc.setFontSize(6.7);
    this.setText(C.quiet);
    const explLines = (this.doc.splitTextToSize(pdfSafe(eff.explanation), w - 16) as string[]).slice(0, 2);
    let ey = y + 47;
    for (const el of explLines) {
      this.doc.text(el, x + 8, ey);
      ey += 8.8;
    }
  }

  private drawVdiExperienceSection(): void {
    const cards = this.bundle.vdiExperiencePredictions;
    if (!cards.length) return;

    const cardH = 84;
    this.drawSectionHeading(
      "VDI Session Experience Predictor",
      "Translates RTT, jitter, bandwidth, UDP/EDT, and Path MTU into real-world Cloud PC feel",
      cardH + 12,
    );

    this.ensureSpace(cardH + 12);
    const gap = 8;
    const cardW = (CONTENT_W - gap * 3) / 4;
    const y0 = this.y;

    for (let i = 0; i < cards.length; i++) {
      const c = cards[i];
      const cx = MARGIN_X + i * (cardW + gap);
      const tone = verdictToTone(c.grade);
      const tc = toneColors(tone);

      this.setFill(C.white);
      this.setDraw(C.border);
      this.doc.setLineWidth(0.7);
      this.doc.roundedRect(cx, y0, cardW, cardH, 5, 5, "FD");

      // Subtle top accent bar
      this.setFill(tc.fg);
      this.doc.rect(cx + 1, y0 + 0.5, cardW - 2, 2.2, "F");

      // Title
      this.doc.setFont("helvetica", "bold");
      this.doc.setFontSize(7.8);
      this.setText(C.ink);
      this.doc.text(pdfSafe(c.title), cx + 8, y0 + 15);

      // Verdict label
      this.doc.setFont("helvetica", "bold");
      this.doc.setFontSize(7.4);
      this.setText(tc.fg);
      this.doc.text(pdfSafe(c.verdictLabel), cx + 8, y0 + 26);

      // Mini radial gauge on right
      const gCx = cx + cardW - 20;
      const gCy = y0 + 24;
      const pct = c.score !== null ? c.score / 100 : 0;
      this.drawArcRing(gCx, gCy, 12, pct, 2.6, tc.fg, C.border);
      this.doc.setFont("courier", "bold");
      this.doc.setFontSize(7.5);
      this.setText(C.ink);
      this.doc.text(c.score !== null ? String(c.score) : "--", gCx, gCy + 2.5, { align: "center" });

      // Driver wrapped text
      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(6.8);
      this.setText(C.muted);
      const driverLines = (this.doc.splitTextToSize(pdfSafe(c.driver), cardW - 16) as string[]).slice(0, 2);
      let dy = y0 + 47;
      for (const dl of driverLines) {
        this.doc.text(dl, cx + 8, dy);
        dy += 9;
      }

      // Bottom metric badge
      this.drawPill(cx + 8, y0 + cardH - 17, c.metricPill, "neutral", {
        fontSize: 6.4,
        mono: true,
        height: 11.5,
        padX: 4.5,
      });
    }

    this.y = y0 + cardH + 14;
  }

  private drawLatencyAndWaterfall(): void {
    const stats = this.bundle.latencyAnalytics.sampleStats;
    const samples =
      this.bundle.latencyAnalytics.speed?.samplesMs?.filter(
        (n) => typeof n === "number" && Number.isFinite(n) && n > 0,
      ) ?? [];
    const waterfall = this.bundle.latencyAnalytics.endpointWaterfall;
    if (samples.length === 0 && waterfall.length === 0) return;

    const cardH = Math.max(146, 36 + waterfall.length * 13 + 16);
    this.drawSectionHeading(
      "Latency Distribution & Endpoint Waterfall",
      "Edge RTT stability samples paired with fastest-to-slowest timed endpoint breakdown",
      cardH + 12,
    );

    this.ensureSpace(cardH + 12);
    const gap = 10;
    const colW = (CONTENT_W - gap) / 2;
    const y0 = this.y;

    // Left: Sparkline Card
    this.setFill(C.white);
    this.setDraw(C.border);
    this.doc.setLineWidth(0.7);
    this.doc.roundedRect(MARGIN_X, y0, colW, cardH, 5, 5, "FD");

    this.doc.setFont("helvetica", "bold");
    this.doc.setFontSize(8.4);
    this.setText(C.ink);
    this.doc.text("Edge RTT & Jitter Sparkline", MARGIN_X + 10, y0 + 15);

    if (stats && samples.length > 0) {
      this.doc.setFont("courier", "normal");
      this.doc.setFontSize(6.6);
      this.setText(C.warn);
      this.doc.text(`SPIKE THRESHOLD ${stats.spikeThresholdMs} MS`, MARGIN_X + colW - 10, y0 + 15, {
        align: "right",
      });

      const plotX = MARGIN_X + 34;
      const plotW = colW - 44;
      const plotTop = y0 + 26;
      const plotBot = y0 + cardH - 34;
      const plotH = plotBot - plotTop;

      const yMax = Math.max(stats.spikeThresholdMs * 1.12, stats.maxMs * 1.15, 40);
      const yMin = Math.max(0, Math.floor(stats.minMs * 0.6));
      const yRange = Math.max(10, yMax - yMin);
      const toY = (v: number) => plotBot - ((v - yMin) / yRange) * plotH;

      // Gridlines + Y-axis labels
      for (const frac of [0, 0.33, 0.66, 1]) {
        const val = Math.round(yMin + frac * yRange);
        const gy = toY(val);
        this.setDraw(C.border);
        this.doc.setLineWidth(0.45);
        this.doc.line(plotX, gy, plotX + plotW, gy);
        this.doc.setFont("courier", "normal");
        this.doc.setFontSize(6.3);
        this.setText(C.quiet);
        this.doc.text(`${val}ms`, plotX - 4, gy + 2, { align: "right" });
      }

      // Shaded jitter band
      const jit = stats.jitterMs ?? 1.5;
      const bandTop = Math.max(plotTop, toY(stats.medianMs + Math.max(jit, 1.5)));
      const bandBot = Math.min(plotBot, toY(Math.max(yMin, stats.medianMs - Math.max(jit, 1.5))));
      this.setFill(C.passSoft);
      this.doc.rect(plotX, bandTop, plotW, Math.max(3, bandBot - bandTop), "F");

      // Dashed amber spike threshold
      const spikeY = Math.max(plotTop, Math.min(plotBot, toY(stats.spikeThresholdMs)));
      this.setDraw(C.warn);
      this.doc.setLineWidth(0.75);
      for (let dx = plotX; dx < plotX + plotW; dx += 6) {
        this.doc.line(dx, spikeY, Math.min(dx + 3.5, plotX + plotW), spikeY);
      }

      // Polyline + dots
      const pts = samples.map((val, idx) => ({
        x: samples.length === 1 ? plotX + plotW / 2 : plotX + (idx / (samples.length - 1)) * plotW,
        y: Math.max(plotTop, Math.min(plotBot, toY(val))),
        isSpike: val > stats.spikeThresholdMs,
      }));
      this.setDraw(C.pass);
      this.doc.setLineWidth(1.5);
      for (let i = 1; i < pts.length; i++) {
        this.doc.line(pts[i - 1].x, pts[i - 1].y, pts[i].x, pts[i].y);
      }
      for (const p of pts) {
        this.setFill(p.isSpike ? C.fail : C.pass);
        this.setDraw(C.white);
        this.doc.setLineWidth(0.8);
        this.doc.circle(p.x, p.y, p.isSpike ? 2.8 : 2.2, "FD");
      }

      // Bottom stat strip
      const statY = y0 + cardH - 18;
      this.setFill(C.surface);
      this.doc.rect(MARGIN_X + 1, statY - 6, colW - 2, 23, "F");
      this.setDraw(C.border);
      this.doc.setLineWidth(0.5);
      this.doc.line(MARGIN_X, statY - 6, MARGIN_X + colW, statY - 6);

      this.doc.setFont("courier", "normal");
      this.doc.setFontSize(6.8);
      this.setText(C.muted);
      this.doc.text(
        `Min ${stats.minMs}ms  |  Med ${stats.medianMs}ms  |  P95 ${stats.p95Ms}ms  |  Jitter ${stats.jitterMs ?? "--"}ms`,
        MARGIN_X + colW / 2,
        statY + 7,
        { align: "center" },
      );
    } else {
      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(8);
      this.setText(C.quiet);
      this.doc.text("Browser RTT samples not present in this scan.", MARGIN_X + 10, y0 + 50);
    }

    // Right: Endpoint Latency Waterfall
    const wx = MARGIN_X + colW + gap;
    this.setFill(C.white);
    this.setDraw(C.border);
    this.doc.setLineWidth(0.7);
    this.doc.roundedRect(wx, y0, colW, cardH, 5, 5, "FD");

    this.doc.setFont("helvetica", "bold");
    this.doc.setFontSize(8.4);
    this.setText(C.ink);
    this.doc.text("Endpoint Latency Waterfall", wx + 10, y0 + 15);

    if (waterfall.length > 0) {
      const maxMs = Math.max(150, ...waterfall.map((r) => r.latencyMs));
      const labelW = 92;
      const valW = 34;
      const trackX = wx + 10 + labelW;
      const trackW = colW - 20 - labelW - valW;

      // 55 ms reference line
      const refX = trackX + Math.min(0.95, 55 / maxMs) * trackW;
      this.setDraw(C.warnBorder);
      this.doc.setLineWidth(0.7);
      const topBarY = y0 + 24;
      const botBarY = topBarY + waterfall.length * 12.5;
      for (let dy = topBarY; dy < botBarY; dy += 4) {
        this.doc.line(refX, dy, refX, Math.min(dy + 2, botBarY));
      }

      let ry = y0 + 31;
      for (const r of waterfall) {
        const laneColor =
          r.status === "fail"
            ? C.fail
            : r.status === "warn"
              ? C.warn
              : r.lane === "w365"
                ? C.w365
                : r.lane === "citrix"
                  ? C.citrix
                  : r.lane === "stun"
                    ? C.stun
                    : C.muted;

        this.setFill(laneColor);
        this.doc.circle(wx + 11, ry - 2.5, 2, "F");

        this.doc.setFont("helvetica", "normal");
        this.doc.setFontSize(6.8);
        this.setText(C.ink);
        const shortName = pdfSafe(r.name);
        this.doc.text(shortName.length > 19 ? `${shortName.slice(0, 17)}..` : shortName, wx + 16, ry);

        // Bar track + fill
        this.setFill(C.surfaceAlt);
        this.doc.roundedRect(trackX, ry - 6, trackW, 6.5, 2, 2, "F");
        const fillW = Math.max(4, Math.min(trackW, (r.latencyMs / maxMs) * trackW));
        this.setFill(laneColor);
        this.doc.roundedRect(trackX, ry - 6, fillW, 6.5, 2, 2, "F");

        this.doc.setFont("courier", "bold");
        this.doc.setFontSize(6.8);
        this.setText(C.muted);
        this.doc.text(`${r.latencyMs}ms`, wx + colW - 8, ry, { align: "right" });

        ry += 12.5;
      }

      // Axis labels
      const axisY = y0 + cardH - 10;
      this.doc.setFont("courier", "normal");
      this.doc.setFontSize(6.2);
      this.setText(C.quiet);
      this.doc.text("0ms", trackX, axisY);
      this.setText(C.warn);
      this.doc.text("55ms", refX, axisY, { align: "center" });
      this.setText(C.quiet);
      this.doc.text(`${Math.round(maxMs)}ms`, trackX + trackW, axisY, { align: "right" });
    } else {
      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(8);
      this.setText(C.quiet);
      this.doc.text("No timed endpoint latency bars recorded.", wx + 10, y0 + 50);
    }

    this.y = y0 + cardH + 14;
  }

  private drawDeepScanAndHostSection(): void {
    const ex = this.bundle.executiveSummary;
    const env = this.bundle.environment;
    if (!ex.hasDeepLocalData && !ex.hasHostData) return;

    const lc = env.localClient;
    const hc = env.hostClient;
    const clientChecks = this.bundle.checks.filter((c) => !c.hostOnly);
    const hostChecks = this.bundle.checks.filter((c) => c.hostOnly);

    const osLabel = lc?.osName
      ? `${lc.osName}${lc.osBuild ? ` (Build ${lc.osBuild})` : ""}`
      : hc?.osName ?? "Local Endpoint";

    this.drawSectionHeading(
      "Deep Local & Host Verification Scorecard",
      `${osLabel}  |  Sources: ${ex.sources.join(", ")}`,
      110,
    );

    // Verification coverage segmented bar
    const barChecks = clientChecks.length > 0 ? clientChecks : hostChecks;
    if (barChecks.length > 0) {
      this.ensureSpace(30);
      const total = barChecks.length;
      const passN = barChecks.filter((c) => c.status === "pass").length;
      const warnN = barChecks.filter((c) => c.status === "warn").length;
      const failN = barChecks.filter((c) => c.status === "fail").length;
      const infoN = total - passN - warnN - failN;

      this.doc.setFont("helvetica", "bold");
      this.doc.setFontSize(7.6);
      this.setText(C.muted);
      this.doc.text("Verification Coverage", MARGIN_X, this.y);

      this.doc.setFont("courier", "bold");
      this.setText(C.ink);
      this.doc.text(
        `${passN}/${total} Passed${warnN > 0 ? ` | ${warnN} Warn` : ""}${failN > 0 ? ` | ${failN} Fail` : ""}`,
        MARGIN_X + CONTENT_W,
        this.y,
        { align: "right" },
      );

      const barY = this.y + 5;
      const barH = 8;
      this.setFill(C.surfaceAlt);
      this.doc.roundedRect(MARGIN_X, barY, CONTENT_W, barH, 3, 3, "F");

      let curX = MARGIN_X;
      const segs: Array<{ count: number; color: Rgb }> = [
        { count: passN, color: C.pass },
        { count: infoN, color: C.info },
        { count: warnN, color: C.warn },
        { count: failN, color: C.fail },
      ];
      for (const s of segs) {
        if (s.count <= 0) continue;
        const sw = (s.count / total) * CONTENT_W;
        this.setFill(s.color);
        this.doc.rect(curX, barY, sw, barH, "F");
        curX += sw;
      }

      this.y = barY + barH + 10;
    }

    // 4 Local Pillars in 2x2 grid
    if (lc || clientChecks.some((c) => c.origin !== "browser")) {
      const pillars = this.buildLocalPillars(clientChecks);
      this.drawPillarGrid(pillars);
    }

    // Cloud PC / VDA Host Pillars (2-column)
    if (hc || hostChecks.length > 0) {
      const hostPillars = this.buildHostPillars(hostChecks);
      this.ensureSpace(22);
      this.doc.setFont("helvetica", "bold");
      this.doc.setFontSize(8.5);
      this.setText(C.host);
      this.doc.text(
        pdfSafe(`Cloud PC / VDA Host Results (-HostMode)${hc?.vdaVersion ? `  |  VDA v${hc.vdaVersion}` : ""}`),
        MARGIN_X,
        this.y,
      );
      this.y += 8;
      this.drawPillarGrid(hostPillars);
    }
  }

  private buildLocalPillars(
    checks: DiagnosticCheck[],
  ): Array<{ title: string; tone: Tone; rows: Array<{ label: string; value: string; tone?: Tone }> }> {
    const lc = this.bundle.environment.localClient;
    const webrtc = this.bundle.environment.webrtc;

    // 1. UDP & NAT
    const udpRows: Array<{ label: string; value: string; tone?: Tone }> = [];
    const w365Udp = checks.find((c) => c.id === "L-W365-SHORTPATH-UDP");
    if (w365Udp) {
      udpRows.push({
        label: "W365 Shortpath UDP 3478",
        value: w365Udp.status === "pass" ? `${w365Udp.latencyMs ?? ""} ms Direct UDP`.trim() : "TCP 443 Fallback",
        tone: verdictToTone(w365Udp.status),
      });
    }
    const edt = checks.find((c) => c.id === "L-CTX-EDT-UDP443");
    if (edt) {
      udpRows.push({
        label: "Citrix EDT UDP 443",
        value: edt.status === "pass" ? `${edt.latencyMs ?? ""} ms DTLS 1.2`.trim() : "TCP 443 Fallback",
        tone: verdictToTone(edt.status),
      });
    }
    const edtSc = checks.find((c) => c.id === "L-CTX-EDT-SC-UDP443");
    if (edtSc) {
      udpRows.push({
        label: "Service Continuity EDT",
        value: edtSc.status === "pass" ? `${edtSc.latencyMs ?? ""} ms DTLS 1.2`.trim() : "Timed out",
        tone: verdictToTone(edtSc.status),
      });
    }
    if (webrtc) {
      udpRows.push({
        label: "HDX Direct NAT",
        value: formatNatShort(webrtc.natType),
        tone: webrtc.natType === "endpoint_independent" ? "pass" : webrtc.natType === "unknown" ? "info" : "warn",
      });
    }
    if (udpRows.length === 0) {
      udpRows.push({ label: "UDP Probes", value: "Not in profile", tone: "neutral" });
    }

    // 2. TLS & Security Path
    const directTls = checks.filter((c) => c.tlsInspection === "direct");
    const inspectedTls = checks.filter((c) => c.tlsInspection === "inspected");
    const issuerSource = inspectedTls.length > 0 ? inspectedTls : directTls;
    const issuers = Array.from(
      new Set(
        issuerSource
          .map((c) => c.tlsIssuer)
          .filter((v): v is string => Boolean(v && v.trim()))
          .map(extractIssuerShort),
      ),
    ).slice(0, 3);
    const vpnList = lc?.vpnOrSwgDetected ?? [];
    const tlsRows: Array<{ label: string; value: string; tone?: Tone }> = [
      {
        label: "TLS Inspection",
        value:
          inspectedTls.length > 0
            ? `${inspectedTls.length} Inspected (MITM)`
            : directTls.length > 0
              ? `${directTls.length}/${directTls.length} Direct TLS`
              : "Unverified",
        tone: inspectedTls.length > 0 ? "fail" : directTls.length > 0 ? "pass" : "info",
      },
      {
        label: inspectedTls.length > 0 ? "Detected Issuers" : "Verified Public CAs",
        value: issuers.length > 0 ? issuers.join(", ") : "Trusted public roots",
        tone: inspectedTls.length > 0 ? "fail" : "neutral",
      },
      {
        label: "VPN / SWG Client",
        value: vpnList.length > 0 ? vpnList.join(", ") : "None detected",
        tone: vpnList.length > 0 ? "info" : "pass",
      },
      {
        label: "System Proxy",
        value:
          lc?.proxyConfigured === true
            ? `Configured${lc.proxyPacUrl ? " (PAC)" : ""}`
            : lc?.proxyConfigured === false
              ? "Direct / No Proxy"
              : "Not reported",
        tone: lc?.proxyConfigured === true ? "info" : lc?.proxyConfigured === false ? "pass" : "neutral",
      },
    ];

    // 3. Local Machine & Network
    const netRows: Array<{ label: string; value: string; tone?: Tone }> = [];
    if (lc?.gatewayRttMs !== undefined && lc.gatewayRttMs !== null) {
      netRows.push({
        label: "Default Gateway RTT",
        value: `${lc.gatewayRttMs} ms`,
        tone:
          lc.gatewayRttMs <= THRESHOLDS.gatewayRttGoodMs
            ? "pass"
            : lc.gatewayRttMs <= THRESHOLDS.gatewayRttWarnMs
              ? "warn"
              : "fail",
      });
    }
    if (lc?.pathMtu !== undefined && lc.pathMtu !== null) {
      netRows.push({
        label: "Path MTU",
        value: `${lc.pathMtu} B (${lc.pathMtu >= THRESHOLDS.minEdtMtu ? "EDT Ready" : "<1400 B"})`,
        tone: lc.pathMtu >= THRESHOLDS.minEdtMtu ? "pass" : "warn",
      });
    }
    if (lc?.wifiSignalPct !== undefined && lc.wifiSignalPct !== null) {
      netRows.push({
        label: "Wi-Fi Signal",
        value: `${lc.wifiSignalPct}%${lc.wifiBand ? ` | ${lc.wifiBand}` : ""}${lc.wifiLinkMbps ? ` | ${lc.wifiLinkMbps} Mbps` : ""}`,
        tone:
          lc.wifiSignalPct >= THRESHOLDS.wifiSignalGoodPct
            ? "pass"
            : lc.wifiSignalPct >= THRESHOLDS.wifiSignalWarnPct
              ? "warn"
              : "fail",
      });
    } else {
      netRows.push({ label: "Interface", value: "Wired / Wi-Fi stats N/A", tone: "neutral" });
    }
    if (lc?.dnsServers && lc.dnsServers.length > 0) {
      netRows.push({ label: "DNS Servers", value: lc.dnsServers.slice(0, 2).join(", "), tone: "neutral" });
    }

    // 4. Installed Clients & VDI Plugins
    const clientRows: Array<{ label: string; value: string; tone?: Tone }> = [];
    if (lc?.windowsAppVersion) {
      clientRows.push({ label: "Windows App", value: `v${lc.windowsAppVersion}`, tone: "pass" });
    }
    if (lc?.citrixWorkspaceVersion) {
      clientRows.push({ label: "Citrix Workspace", value: `v${lc.citrixWorkspaceVersion}`, tone: "pass" });
    }
    for (const meta of PLUGIN_CHECK_META) {
      const info = lc?.plugins?.[meta.id];
      if (!info) continue;
      const val = info.installed
        ? info.version
          ? `v${info.version}`
          : "Installed"
        : info.stagingReady
          ? "Auto-stage ready"
          : "Not detected";
      clientRows.push({
        label: meta.shortLabel,
        value: val,
        tone: info.installed || info.stagingReady ? "pass" : "warn",
      });
    }
    if (clientRows.length === 0) {
      clientRows.push({ label: "Clients & Plugins", value: "Not reported", tone: "neutral" });
    }

    const resolveTone = (rows: Array<{ tone?: Tone }>): Tone => {
      if (rows.some((r) => r.tone === "fail")) return "fail";
      if (rows.some((r) => r.tone === "warn")) return "warn";
      if (rows.some((r) => r.tone === "pass")) return "pass";
      return "info";
    };

    return [
      { title: "UDP Transport & NAT", tone: resolveTone(udpRows), rows: udpRows },
      { title: "TLS & Security Path", tone: resolveTone(tlsRows), rows: tlsRows },
      { title: "Local Machine & Network", tone: resolveTone(netRows), rows: netRows },
      { title: "Installed Clients & VDI Plugins", tone: resolveTone(clientRows), rows: clientRows },
    ];
  }

  private buildHostPillars(
    hostChecks: DiagnosticCheck[],
  ): Array<{ title: string; tone: Tone; rows: Array<{ label: string; value: string; tone?: Tone }> }> {
    const hc = this.bundle.environment.hostClient;
    const netRows: Array<{ label: string; value: string; tone?: Tone }> = [];
    const directTls = hostChecks.filter((c) => c.tlsInspection === "direct");
    const inspectedTls = hostChecks.filter((c) => c.tlsInspection === "inspected");
    if (directTls.length > 0 || inspectedTls.length > 0) {
      netRows.push({
        label: "Host TLS Inspection",
        value: inspectedTls.length > 0 ? `${inspectedTls.length} Inspected (MITM)` : `${directTls.length} Direct TLS`,
        tone: inspectedTls.length > 0 ? "fail" : "pass",
      });
    }
    const hostEdt = hostChecks.find((c) => c.id === "C-CTX-EDT-UDP443");
    if (hostEdt) {
      netRows.push({
        label: "Host Citrix EDT UDP 443",
        value: hostEdt.status === "pass" ? `${hostEdt.latencyMs ?? ""} ms DTLS 1.2`.trim() : "TCP Fallback",
        tone: verdictToTone(hostEdt.status),
      });
    }
    const hostUdp = hostChecks.find((c) => c.id === "C-W365-SHORTPATH-UDP");
    if (hostUdp) {
      netRows.push({
        label: "Host W365 UDP 3478",
        value: hostUdp.status === "pass" ? `${hostUdp.latencyMs ?? ""} ms Direct UDP`.trim() : "TCP Fallback",
        tone: verdictToTone(hostUdp.status),
      });
    }
    if (hc?.pathMtu !== undefined && hc.pathMtu !== null) {
      netRows.push({
        label: "Host Path MTU",
        value: `${hc.pathMtu} B`,
        tone: hc.pathMtu >= THRESHOLDS.minEdtMtu ? "pass" : "warn",
      });
    }
    if (netRows.length === 0) {
      netRows.push({ label: "Host Outbound", value: "Checked", tone: "info" });
    }

    const cfgRows: Array<{ label: string; value: string; tone?: Tone }> = [];
    if (hc?.vdaVersion) {
      cfgRows.push({
        label: "Citrix VDA",
        value: `v${hc.vdaVersion}${hc.vdaServiceStatus ? ` (${hc.vdaServiceStatus})` : ""}`,
        tone: "pass",
      });
    }
    if (typeof hc?.rendezvousV2Enabled === "boolean") {
      cfgRows.push({
        label: "Rendezvous v2 Policy",
        value: hc.rendezvousV2Enabled ? "Enabled" : "Disabled",
        tone: hc.rendezvousV2Enabled ? "pass" : "warn",
      });
    }
    if (typeof hc?.rdpShortpathConfigured === "boolean") {
      cfgRows.push({
        label: "RDP Shortpath Policy",
        value: hc.rdpShortpathConfigured ? "Allowed" : "Restricted",
        tone: hc.rdpShortpathConfigured ? "pass" : "warn",
      });
    }
    if (hc?.plugins) {
      for (const meta of PLUGIN_CHECK_META) {
        const info = hc.plugins[meta.id];
        if (!info) continue;
        cfgRows.push({
          label: `${meta.shortLabel} Host`,
          value: info.hostReady ? (info.version ? `v${info.version} Ready` : "Ready") : "Needs attention",
          tone: info.hostReady ? "pass" : "warn",
        });
      }
    }
    if (cfgRows.length === 0) {
      cfgRows.push({ label: "Host Role", value: hc?.hostType ?? "Windows Host", tone: "info" });
    }

    const resolveTone = (rows: Array<{ tone?: Tone }>): Tone => {
      if (rows.some((r) => r.tone === "fail")) return "fail";
      if (rows.some((r) => r.tone === "warn")) return "warn";
      if (rows.some((r) => r.tone === "pass")) return "pass";
      return "info";
    };

    return [
      { title: "Host Outbound Network", tone: resolveTone(netRows), rows: netRows },
      { title: "Host VDI Config & Plugins", tone: resolveTone(cfgRows), rows: cfgRows },
    ];
  }

  private drawPillarGrid(
    pillars: Array<{ title: string; tone: Tone; rows: Array<{ label: string; value: string; tone?: Tone }> }>,
  ): void {
    const gap = 10;
    const colW = (CONTENT_W - gap) / 2;

    for (let i = 0; i < pillars.length; i += 2) {
      const left = pillars[i];
      const right = pillars[i + 1];
      const maxRows = Math.max(left.rows.length, right ? right.rows.length : 0);
      const cardH = 26 + maxRows * 13.5 + 4;
      this.ensureSpace(cardH + 10);

      const y0 = this.y;
      this.drawPillarCard(MARGIN_X, y0, colW, cardH, left);
      if (right) {
        this.drawPillarCard(MARGIN_X + colW + gap, y0, colW, cardH, right);
      }
      this.y = y0 + cardH + 10;
    }
  }

  private drawPillarCard(
    x: number,
    y: number,
    w: number,
    h: number,
    p: { title: string; tone: Tone; rows: Array<{ label: string; value: string; tone?: Tone }> },
  ): void {
    const tc = toneColors(p.tone);
    this.setFill(C.white);
    this.setDraw(C.border);
    this.doc.setLineWidth(0.7);
    this.doc.roundedRect(x, y, w, h, 5, 5, "FD");

    // Header band
    this.setFill(C.surface);
    this.doc.rect(x + 0.5, y + 0.5, w - 1, 20, "F");
    this.setDraw(C.border);
    this.doc.setLineWidth(0.5);
    this.doc.line(x, y + 20.5, x + w, y + 20.5);

    this.setFill(tc.fg);
    this.doc.rect(x + 8, y + 7.5, 5, 5, "F");

    this.doc.setFont("helvetica", "bold");
    this.doc.setFontSize(8);
    this.setText(C.ink);
    this.doc.text(pdfSafe(p.title), x + 17, y + 13);

    this.drawPill(x + w - 7, y + 4.5, p.tone === "neutral" ? "INFO" : p.tone.toUpperCase(), p.tone, {
      fontSize: 6.2,
      height: 11,
      padX: 4.5,
      alignRight: true,
    });

    let ry = y + 32;
    for (const row of p.rows) {
      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(7.2);
      this.setText(C.muted);
      this.doc.text(pdfSafe(row.label), x + 9, ry);

      const valTone = row.tone ? toneColors(row.tone).fg : C.ink;
      this.doc.setFont("courier", "bold");
      this.doc.setFontSize(7.1);
      this.setText(valTone);
      this.doc.text(this.truncateText(row.value, w * 0.56), x + w - 9, ry, {
        align: "right",
      });
      ry += 13.5;
    }
  }

  private drawPriorityFindings(): void {
    const actions = this.bundle.priorityActions;
    this.drawSectionHeading(
      "Priority Findings & IT Remediation",
      actions.length > 0
        ? `${actions.length} actionable finding${actions.length === 1 ? "" : "s"} with expanded Firewall & Zscaler bypass guidance`
        : "Zero blocking or degraded issues detected",
      actions.length > 0 ? 110 : 50,
    );

    if (actions.length === 0) {
      const bannerH = 38;
      this.ensureSpace(bannerH + 12);
      this.setFill(C.passSoft);
      this.setDraw(C.passBorder);
      this.doc.setLineWidth(0.8);
      this.doc.roundedRect(MARGIN_X, this.y, CONTENT_W, bannerH, 5, 5, "FD");

      this.doc.setFont("helvetica", "bold");
      this.doc.setFontSize(9.5);
      this.setText(C.pass);
      this.doc.text(
        pdfSafe(
          `All Clear -- ${this.bundle.executiveSummary.counts.pass} of ${this.bundle.executiveSummary.counts.total} checks passed with zero blocking issues.`,
        ),
        MARGIN_X + 12,
        this.y + 16,
      );

      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(7.8);
      this.setText(C.muted);
      this.doc.text(
        pdfSafe(this.bundle.executiveSummary.subheadline || "Your connection path is ready for Cloud PC / VDI."),
        MARGIN_X + 12,
        this.y + 29,
      );
      this.y += bannerH + 14;
      return;
    }

    for (const act of actions) {
      const tone = verdictToTone(act.severity);
      const tc = toneColors(tone);
      const plainLines = this.doc.splitTextToSize(pdfSafe(act.plainEnglish), CONTENT_W - 24) as string[];
      const remLines = this.doc.splitTextToSize(pdfSafe(act.itRemediation), CONTENT_W - 34) as string[];
      const hasDoc = Boolean(act.docUrl);

      const remBoxH = 16 + remLines.length * 9.5 + (hasDoc ? 14 : 4);
      const cardH = 22 + plainLines.length * 9.8 + remBoxH + 10;
      this.ensureSpace(cardH + 8);

      const y0 = this.y;
      this.setFill(C.white);
      this.setDraw(C.border);
      this.doc.setLineWidth(0.7);
      this.doc.roundedRect(MARGIN_X, y0, CONTENT_W, cardH, 5, 5, "FD");

      // Left severity accent stripe
      this.setFill(tc.fg);
      this.doc.rect(MARGIN_X, y0 + 1, 3.5, cardH - 2, "F");

      const pillW = this.drawPill(MARGIN_X + 12, y0 + 7, act.severity.toUpperCase(), tone, {
        fontSize: 6.6,
        height: 12,
        padX: 5,
      });

      this.doc.setFont("helvetica", "bold");
      this.doc.setFontSize(9);
      this.setText(C.ink);
      this.doc.text(pdfSafe(act.title), MARGIN_X + 18 + pillW, y0 + 15.5);

      let cy = y0 + 28;
      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(8);
      this.setText(C.muted);
      for (const line of plainLines) {
        this.doc.text(line, MARGIN_X + 12, cy);
        cy += 9.8;
      }

      // Shaded IT Remediation callout box
      const remY = cy + 2;
      this.setFill(C.surface);
      this.setDraw(C.border);
      this.doc.setLineWidth(0.5);
      this.doc.roundedRect(MARGIN_X + 12, remY, CONTENT_W - 22, remBoxH, 4, 4, "FD");

      this.doc.setFont("helvetica", "bold");
      this.doc.setFontSize(7);
      this.setText(C.ink);
      this.doc.text("IT FIREWALL & REMEDIATION GUIDANCE", MARGIN_X + 18, remY + 10);

      let ry = remY + 20;
      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(7.6);
      this.setText(C.muted);
      for (const rl of remLines) {
        this.doc.text(rl, MARGIN_X + 18, ry);
        ry += 9.5;
      }

      if (act.docUrl) {
        this.doc.setFont("helvetica", "bold");
        this.doc.setFontSize(7.2);
        this.setText(C.info);
        this.doc.textWithLink(pdfSafe(`Official Docs: ${act.docUrl}`), MARGIN_X + 18, ry + 1, {
          url: act.docUrl,
        });
      }

      this.y = y0 + cardH + 8;
    }
    this.y += 4;
  }

  private drawDiagnosticsLedger(): void {
    const checks = this.bundle.checks;
    this.drawSectionHeading(
      "Complete Endpoint Diagnostics Ledger",
      `All ${checks.length} checks across Browser, Local Script, and Host with expanded summaries, TLS issuers, and guidance`,
      70,
    );

    const drawHeader = () => {
      this.ensureSpace(22);
      const y0 = this.y;
      this.setFill(C.masthead);
      this.doc.roundedRect(MARGIN_X, y0, CONTENT_W, 18, 3, 3, "F");

      this.doc.setFont("helvetica", "bold");
      this.doc.setFontSize(7);
      this.setText(C.white);
      this.doc.text("CHECK NAME / ID", MARGIN_X + 6, y0 + 11.5);
      this.doc.text("TARGET & PROTOCOL", MARGIN_X + 178, y0 + 11.5);
      this.doc.text("TLS", MARGIN_X + 362, y0 + 11.5);
      this.doc.text("STATUS", MARGIN_X + 422, y0 + 11.5);
      this.doc.text("LATENCY", MARGIN_X + CONTENT_W - 6, y0 + 11.5, { align: "right" });
      this.y = y0 + 20;
    };

    drawHeader();

    for (let idx = 0; idx < checks.length; idx++) {
      const c = checks[idx];
      const extraParts: string[] = [];
      if (c.summary) extraParts.push(c.summary);
      if (c.tlsIssuer) extraParts.push(`TLS Issuer: ${c.tlsIssuer}`);
      if (c.detail) extraParts.push(`Detail: ${c.detail}`);
      if (c.remediation) extraParts.push(`Fix: ${c.remediation}`);
      const detailText = pdfSafe(extraParts.join("  |  "));
      const detailLines = detailText
        ? (this.doc.splitTextToSize(detailText, CONTENT_W - 14) as string[]).slice(0, 4)
        : [];

      const rowH = 24 + detailLines.length * 8.4 + 4;
      if (this.y + rowH > MAX_Y) {
        this.newPage();
        drawHeader();
      }

      const y0 = this.y;
      if (idx % 2 === 1) {
        this.setFill(C.surface);
        this.doc.rect(MARGIN_X, y0, CONTENT_W, rowH, "F");
      }

      // Col 1: Name + ID + Origin
      this.doc.setFont("helvetica", "bold");
      this.doc.setFontSize(7.8);
      this.setText(C.ink);
      const nameTxt = pdfSafe(c.name);
      this.doc.text(nameTxt.length > 36 ? `${nameTxt.slice(0, 33)}...` : nameTxt, MARGIN_X + 6, y0 + 10);

      this.doc.setFont("courier", "normal");
      this.doc.setFontSize(6.4);
      this.setText(C.quiet);
      const originLabel =
        c.origin === "local_script"
          ? "SCRIPT"
          : c.origin === "host_script"
            ? "HOST"
            : c.origin === "imported"
              ? "IMPORT"
              : "BROWSER";
      this.doc.text(pdfSafe(`${c.id}  [${originLabel}]`), MARGIN_X + 6, y0 + 19);

      // Col 2: Target + Protocol
      this.doc.setFont("courier", "normal");
      this.doc.setFontSize(6.9);
      this.setText(C.ink);
      const targetTxt = pdfSafe(c.target);
      this.doc.text(targetTxt.length > 32 ? `${targetTxt.slice(0, 29)}...` : targetTxt, MARGIN_X + 178, y0 + 10);
      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(6.6);
      this.setText(C.quiet);
      this.doc.text(pdfSafe(c.protocol), MARGIN_X + 178, y0 + 19);

      // Col 3: TLS
      const tlsTone: Tone =
        c.tlsInspection === "direct"
          ? "pass"
          : c.tlsInspection === "inspected"
            ? "fail"
            : c.tlsInspection === "not_applicable"
              ? "neutral"
              : "info";
      const tlsText =
        c.tlsInspection === "direct"
          ? "Direct"
          : c.tlsInspection === "inspected"
            ? "MITM"
            : c.tlsInspection === "not_applicable"
              ? "N/A"
              : "Unverified";
      this.drawPill(MARGIN_X + 362, y0 + 5, tlsText, tlsTone, {
        fontSize: 6.2,
        height: 11,
        padX: 4,
      });

      // Col 4: Status
      this.drawPill(MARGIN_X + 422, y0 + 5, c.status.toUpperCase(), verdictToTone(c.status), {
        fontSize: 6.4,
        height: 11,
        padX: 5,
      });

      // Col 5: Latency
      this.doc.setFont("courier", "bold");
      this.doc.setFontSize(7.4);
      this.setText(C.ink);
      const latText =
        typeof c.latencyMs === "number" && Number.isFinite(c.latencyMs) && c.latencyMs > 0
          ? `${c.latencyMs} ms`
          : "--";
      this.doc.text(latText, MARGIN_X + CONTENT_W - 6, y0 + 13, { align: "right" });

      // Sub-line details
      let dy = y0 + 28;
      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(6.9);
      this.setText(C.muted);
      for (const dl of detailLines) {
        this.doc.text(dl, MARGIN_X + 8, dy);
        dy += 8.4;
      }

      // Row divider
      this.setDraw(C.border);
      this.doc.setLineWidth(0.4);
      this.doc.line(MARGIN_X, y0 + rowH, MARGIN_X + CONTENT_W, y0 + rowH);
      this.y = y0 + rowH;
    }

    this.y += 12;
  }

  private drawBaselineComparison(): void {
    const comp = this.bundle.baselineComparison;
    if (!comp || comp.rows.length === 0) return;

    this.drawSectionHeading(
      "Before / After Baseline Comparison",
      `${comp.summary.improved} improved  |  ${comp.summary.regressed} regressed  |  ${comp.summary.unchanged} unchanged`,
    );

    const drawHeader = () => {
      this.ensureSpace(20);
      const y0 = this.y;
      this.setFill(C.masthead);
      this.doc.roundedRect(MARGIN_X, y0, CONTENT_W, 17, 3, 3, "F");
      this.doc.setFont("helvetica", "bold");
      this.doc.setFontSize(7);
      this.setText(C.white);
      this.doc.text("CHECK", MARGIN_X + 6, y0 + 11);
      this.doc.text("BEFORE", MARGIN_X + 235, y0 + 11);
      this.doc.text("AFTER", MARGIN_X + 335, y0 + 11);
      this.doc.text("DELTA", MARGIN_X + 445, y0 + 11, { align: "right" });
      this.doc.text("CHANGE", MARGIN_X + CONTENT_W - 6, y0 + 11, { align: "right" });
      this.y = y0 + 19;
    };

    drawHeader();

    for (let i = 0; i < comp.rows.length; i++) {
      const r = comp.rows[i];
      const rowH = 17;
      if (this.y + rowH > MAX_Y) {
        this.newPage();
        drawHeader();
      }
      const y0 = this.y;
      if (i % 2 === 1) {
        this.setFill(C.surface);
        this.doc.rect(MARGIN_X, y0, CONTENT_W, rowH, "F");
      }

      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(7.4);
      this.setText(C.ink);
      this.doc.text(pdfSafe(r.name).slice(0, 42), MARGIN_X + 6, y0 + 11.5);

      this.doc.setFont("courier", "normal");
      this.doc.setFontSize(7);
      this.setText(C.muted);
      this.doc.text(
        pdfSafe(`${r.beforeStatus}${r.beforeMs !== null ? ` (${r.beforeMs}ms)` : ""}`),
        MARGIN_X + 235,
        y0 + 11.5,
      );
      this.doc.text(
        pdfSafe(`${r.afterStatus}${r.afterMs !== null ? ` (${r.afterMs}ms)` : ""}`),
        MARGIN_X + 335,
        y0 + 11.5,
      );
      this.doc.text(
        r.deltaMs !== null ? `${r.deltaMs > 0 ? "+" : ""}${r.deltaMs} ms` : "--",
        MARGIN_X + 445,
        y0 + 11.5,
        { align: "right" },
      );

      const chTone: Tone = r.change === "improved" ? "pass" : r.change === "regressed" ? "fail" : "neutral";
      this.drawPill(MARGIN_X + CONTENT_W - 6, y0 + 3, r.change.toUpperCase(), chTone, {
        fontSize: 6.2,
        height: 11,
        padX: 4.5,
        alignRight: true,
      });

      this.setDraw(C.border);
      this.doc.setLineWidth(0.35);
      this.doc.line(MARGIN_X, y0 + rowH, MARGIN_X + CONTENT_W, y0 + rowH);
      this.y = y0 + rowH;
    }

    this.y += 12;
  }

  private drawAiAssistantOutput(): void {
    const ai = this.bundle.aiAssistantOutput;
    if (!ai || !ai.content.trim()) return;

    this.drawSectionHeading(
      "Diagnostic Assistant Output",
      `Mode: ${ai.mode.toUpperCase()}${ai.model ? `  |  Model: ${ai.model}` : ""}`,
    );

    const paragraphs = ai.content.split(/\r?\n/);
    const wrappedLines: string[] = [];
    this.doc.setFont("helvetica", "normal");
    this.doc.setFontSize(8);
    for (const p of paragraphs) {
      const clean = pdfSafe(p);
      if (!clean) {
        wrappedLines.push("");
      } else {
        wrappedLines.push(...(this.doc.splitTextToSize(clean, CONTENT_W - 24) as string[]));
      }
    }

    const lineH = 10.5;
    let idx = 0;
    while (idx < wrappedLines.length) {
      const availLines = Math.max(4, Math.floor((MAX_Y - this.y - 18) / lineH));
      const chunk = wrappedLines.slice(idx, idx + availLines);
      const boxH = chunk.length * lineH + 14;
      this.ensureSpace(boxH + 6);

      const y0 = this.y;
      this.setFill(C.surface);
      this.setDraw(C.border);
      this.doc.setLineWidth(0.6);
      this.doc.roundedRect(MARGIN_X, y0, CONTENT_W, boxH, 4, 4, "FD");

      let cy = y0 + 12;
      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(8);
      this.setText(C.ink);
      for (const line of chunk) {
        if (line) this.doc.text(line, MARGIN_X + 10, cy);
        cy += lineH;
      }

      this.y = y0 + boxH + 8;
      idx += chunk.length;
      if (idx < wrappedLines.length) {
        this.newPage();
      }
    }
  }

  private stampPageFooters(): void {
    const total = this.doc.getNumberOfPages();
    for (let i = 1; i <= total; i++) {
      this.doc.setPage(i);
      const footerY = PAGE_H - 22;
      this.setDraw(C.border);
      this.doc.setLineWidth(0.5);
      this.doc.line(MARGIN_X, footerY - 9, MARGIN_X + CONTENT_W, footerY - 9);

      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(7);
      this.setText(C.quiet);
      this.doc.text(
        pdfSafe(
          `W365 & Citrix Connection Analyzer  |  ${formatDateShort(this.bundle.exportedAt)}  |  ${this.bundle.redacted ? "IP & Hostname Redacted" : "Unredacted Export"}`,
        ),
        MARGIN_X,
        footerY,
      );

      this.doc.setFont("courier", "normal");
      this.doc.text(`Page ${i} of ${total}`, MARGIN_X + CONTENT_W, footerY, { align: "right" });
    }
  }

  public build(globeSnapshot?: GlobeSnapshotAsset | null): Uint8Array {
    this.drawMasthead();
    this.drawExecutiveVerdict();
    this.drawTransportSchematic();
    this.drawPopRoutingSection(globeSnapshot);
    this.drawVdiExperienceSection();
    this.drawLatencyAndWaterfall();
    this.drawDeepScanAndHostSection();
    this.drawPriorityFindings();
    this.drawDiagnosticsLedger();
    this.drawBaselineComparison();
    this.drawAiAssistantOutput();
    this.stampPageFooters();

    return new Uint8Array(this.doc.output("arraybuffer"));
  }
}

/**
 * Generates a publication-grade, vector multi-page PDF diagnostic report
 * capturing all sections of the page cleanly with automatic pagination.
 */
export function buildReportPdfBytes(
  bundle: AgentDiagnosticBundle,
  globeSnapshot?: GlobeSnapshotAsset | null,
): Uint8Array {
  const builder = new ReportPdfBuilder(bundle);
  return builder.build(globeSnapshot);
}
