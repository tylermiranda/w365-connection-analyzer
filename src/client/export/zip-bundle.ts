import { strToU8, zipSync } from "fflate";
import {
  buildAgentBundleJson,
  buildAgentMarkdownDossier,
  type AgentDiagnosticBundle,
  type ExportBundleInput,
} from "./agent-bundle";
import { buildReportPdfBytes } from "./pdf-report";

export interface BuiltExportZipBundle {
  filename: string;
  zipBytes: Uint8Array;
  bundle: AgentDiagnosticBundle;
  files: {
    pdfBytes: Uint8Array;
    agentJson: string;
    agentMarkdown: string;
  };
}

export function buildExportZipFilename(profile: string, exportedAtIso: string): string {
  const safeProfile =
    profile === "w365" || profile === "citrix" || profile === "all" ? profile : "scan";
  const d = new Date(exportedAtIso);
  const stamp = Number.isNaN(d.getTime())
    ? "report"
    : `${d.getUTCFullYear()}${String(d.getUTCMonth() + 1).padStart(2, "0")}${String(
        d.getUTCDate(),
      ).padStart(2, "0")}-${String(d.getUTCHours()).padStart(2, "0")}${String(
        d.getUTCMinutes(),
      ).padStart(2, "0")}`;
  return `w365check-report-${safeProfile}-${stamp}.zip`;
}

/**
 * Generates the complete client-side ZIP bundle containing:
 *  - report.pdf         (human-readable vector PDF with charts & live PoP globe)
 *  - agent-report.json  (verbose, self-describing JSON for AI agents & re-import)
 *  - agent-report.md    (verbose Markdown diagnostic dossier for LLMs & tickets)
 */
export function createExportZipBundle(input: ExportBundleInput): BuiltExportZipBundle {
  const exportedAt = input.exportedAt ?? new Date().toISOString();
  const bundle = buildAgentBundleJson({ ...input, exportedAt });
  const agentJson = JSON.stringify(bundle, null, 2);
  const agentMarkdown = buildAgentMarkdownDossier(bundle);
  const pdfBytes = buildReportPdfBytes(bundle, input.globeSnapshot);

  const zipBytes = zipSync(
    {
      "report.pdf": [pdfBytes, { level: 6 }],
      "agent-report.json": [strToU8(agentJson), { level: 6 }],
      "agent-report.md": [strToU8(agentMarkdown), { level: 6 }],
    },
    { level: 6 },
  );

  const filename = buildExportZipFilename(bundle.executiveSummary.profile, exportedAt);
  return {
    filename,
    zipBytes,
    bundle,
    files: {
      pdfBytes,
      agentJson,
      agentMarkdown,
    },
  };
}
