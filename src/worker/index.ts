import { handleAnalyze } from "./ai";
import {
  handleEdge,
  handleHealth,
  handlePopHint,
  handleSpeed,
  jsonResponse,
  type WorkerEnv,
} from "./edge";
import { handleFeedback } from "./feedback";
import {
  handleCreateSession,
  handleGetSession,
  handleUploadSession,
  purgeExpiredRows,
} from "./sessions";
import { handleStats, handleTelemetry } from "./telemetry";

export default {
  async fetch(request: Request, env: WorkerEnv, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    if (pathname === "/api/health" && request.method === "GET") {
      return handleHealth(env);
    }

    if (pathname === "/api/edge" && request.method === "GET") {
      return handleEdge(request);
    }

    if (pathname === "/api/pop-hint" && request.method === "GET") {
      return handlePopHint(request);
    }

    if (pathname === "/api/speed" && request.method === "GET") {
      return handleSpeed(request);
    }

    if (pathname === "/api/sessions" && request.method === "POST") {
      ctx.waitUntil(purgeExpiredRows(env.DB, Math.floor(Date.now() / 1000)).catch(() => {}));
      return handleCreateSession(env, request, ctx);
    }

    const sessionMatch = pathname.match(/^\/api\/sessions\/([a-f0-9]+)$/i);
    if (sessionMatch) {
      const sessionId = sessionMatch[1];
      if (request.method === "PUT" || request.method === "POST") {
        return handleUploadSession(request, env, sessionId);
      }
      if (request.method === "GET") {
        return handleGetSession(request, env, sessionId);
      }
      return jsonResponse({ ok: false, error: "Method not allowed." }, 405);
    }

    if (pathname === "/api/analyze" && request.method === "POST") {
      return handleAnalyze(request, env, undefined, ctx);
    }

    if (pathname === "/api/feedback" && request.method === "POST") {
      return handleFeedback(request, env, ctx);
    }

    if (pathname === "/api/telemetry" && request.method === "POST") {
      return handleTelemetry(request, env);
    }

    if (pathname === "/api/stats" && request.method === "GET") {
      return handleStats(request, env);
    }

    if (pathname.startsWith("/api/")) {
      return jsonResponse({ ok: false, error: "Not found." }, 404);
    }

    return env.ASSETS.fetch(request);
  },
};
