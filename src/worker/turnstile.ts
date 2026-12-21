import { CLOUDFLARE_DUMMY_SECRET } from "./edge";

export interface TurnstileVerifier {
  (
    token: string,
    secret: string,
    remoteIp: string | null,
    expectedHostname: string | null,
    expectedAction?: string | null,
  ): Promise<boolean>;
}

export const verifyTurnstileToken: TurnstileVerifier = async (
  token: string,
  secret: string,
  remoteIp: string | null,
  expectedHostname: string | null,
  expectedAction: string | null = null,
): Promise<boolean> => {
  if (!token || !secret) return false;

  const form = new FormData();
  form.append("secret", secret);
  form.append("response", token);
  if (remoteIp) form.append("remoteip", remoteIp);

  const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST",
    body: form,
  });
  if (!res.ok) return false;

  const data = (await res.json()) as {
    success?: boolean;
    hostname?: string;
    action?: string;
  };
  if (data.success !== true) return false;

  // Bind verified Turnstile token strictly to our expected hostname and action in production
  if (secret !== CLOUDFLARE_DUMMY_SECRET) {
    if (!expectedHostname) {
      return false;
    }
    const actual = (data.hostname ?? "").toLowerCase();
    if (!actual || actual !== expectedHostname.toLowerCase()) {
      return false;
    }
    if (expectedAction) {
      if (!data.action || data.action !== expectedAction) {
        return false;
      }
    }
  }

  return true;
};

export function extractExpectedHostname(appOrigin?: string): string | null {
  if (!appOrigin) return null;
  try {
    return new URL(appOrigin).hostname;
  } catch {
    return null;
  }
}
