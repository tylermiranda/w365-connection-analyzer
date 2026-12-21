const FQDN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

const BLOCKED_HOSTS = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "metadata.google.internal",
]);

const IPV4_REGEX = /^\d{1,3}(?:\.\d{1,3}){3}$/;

export interface FqdnValidationResult {
  valid: boolean;
  normalized: string;
  error?: string;
}

/**
 * Validates user-entered optional Citrix Workspace URL or custom NetScaler Gateway FQDN.
 * Probes run strictly from the user's device, never from the Cloudflare Worker,
 * and we still enforce strict public FQDN syntax to prevent malformed URLs or local targets.
 */
export function validateCustomFqdn(raw: string): FqdnValidationResult {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { valid: true, normalized: "" };
  }

  let candidate = trimmed;
  if (/^https?:\/\//i.test(candidate)) {
    try {
      const parsed = new URL(candidate);
      if (parsed.protocol !== "https:") {
        return {
          valid: false,
          normalized: "",
          error: "Use an HTTPS hostname (for example citrix.company.com).",
        };
      }
      candidate = parsed.hostname;
    } catch {
      return {
        valid: false,
        normalized: "",
        error: "Enter a valid hostname like citrix.company.com.",
      };
    }
  } else {
    // Strip trailing path or slash if user pasted host/path
    candidate = candidate.split("/")[0].split(":")[0];
  }

  candidate = candidate.toLowerCase().replace(/\.$/, "");

  if (candidate.length < 4 || candidate.length > 253) {
    return {
      valid: false,
      normalized: "",
      error: "Hostname must be between 4 and 253 characters.",
    };
  }

  if (BLOCKED_HOSTS.has(candidate) || IPV4_REGEX.test(candidate) || candidate.includes(":")) {
    return {
      valid: false,
      normalized: "",
      error: "Enter a public DNS hostname rather than a raw IP or localhost.",
    };
  }

  const labels = candidate.split(".");
  if (labels.length < 2) {
    return {
      valid: false,
      normalized: "",
      error: "Hostname must include a domain suffix (for example company.cloud.com).",
    };
  }

  const tld = labels[labels.length - 1];
  if (!/^[a-z]{2,24}$/i.test(tld) || tld === "local" || tld === "internal" || tld === "localhost") {
    return {
      valid: false,
      normalized: "",
      error: "Enter a publicly routable domain name (not .local or .internal).",
    };
  }

  for (const label of labels) {
    if (!FQDN_LABEL.test(label)) {
      return {
        valid: false,
        normalized: "",
        error: "Hostname contains invalid characters.",
      };
    }
  }

  return { valid: true, normalized: candidate };
}
