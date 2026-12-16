import type { IncomingMessage, ServerResponse } from "node:http";
import { fileURLToPath, URL } from "node:url";
import { defineConfig, type Plugin } from "vite";

const root = fileURLToPath(new URL("../..", import.meta.url));
const MAX_BODY_BYTES = 1_048_576;
const FORWARDED_REQUEST_HEADERS = ["content-type", "accept", "authorization", "dpop"] as const;
const FORWARDED_RESPONSE_HEADERS = ["content-type", "dpop-nonce", "www-authenticate", "location", "retry-after"] as const;

function isAllowedTarget(raw: string): URL | null {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.username.length > 0 || url.password.length > 0) return null;
  const local =
    url.hostname === "localhost" ||
    url.hostname === "127.0.0.1" ||
    url.hostname === "::1" ||
    url.hostname === "[::1]";
  if (url.protocol === "https:" || (url.protocol === "http:" && local)) return url;
  return null;
}

function isAllowedProxyPath(pathname: string): boolean {
  if (
    pathname === "/.well-known/openid-configuration" ||
    pathname === "/.well-known/jwks.json" ||
    pathname === "/.well-known/passkey-endpoints" ||
    pathname === "/.well-known/oauth-authorization-server" ||
    pathname === "/token" ||
    pathname === "/revoke" ||
    pathname === "/userinfo" ||
    pathname === "/oauth/par" ||
    pathname === "/me/v1"
  ) {
    return true;
  }
  return pathname.startsWith("/me/v1/");
}

function isSameOriginProxyRequest(req: IncomingMessage): boolean {
  const secFetchSite = req.headers["sec-fetch-site"];
  if (typeof secFetchSite === "string" && secFetchSite !== "same-origin" && secFetchSite !== "none") {
    return false;
  }
  const origin = req.headers["origin"];
  const host = req.headers["host"];
  if (typeof origin === "string" && typeof host === "string" && host.length > 0) {
    try {
      return new URL(origin).host === host;
    } catch {
      return false;
    }
  }
  return true;
}

async function readBody(req: IncomingMessage): Promise<{ readonly data?: Uint8Array; readonly tooLarge?: boolean }> {
  if (req.method === "GET" || req.method === "HEAD") return {};
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
    total += buf.byteLength;
    if (total > MAX_BODY_BYTES) return { tooLarge: true };
    chunks.push(buf);
  }
  return chunks.length === 0 ? {} : { data: Buffer.concat(chunks) };
}

function sendJson(res: ServerResponse, status: number, body: Record<string, string>): void {
  res.statusCode = status;
  res.setHeader("content-type", "application/json; charset=utf-8");
  res.end(JSON.stringify(body));
}

function tenantProxyPlugin(): Plugin {
  return {
    name: "sigilen-tenant-proxy",
    configureServer(server) {
      server.middlewares.use((_req, res, next) => {
        res.setHeader("x-content-type-options", "nosniff");
        res.setHeader("referrer-policy", "no-referrer");
        next();
      });
      server.middlewares.use("/__tenant-proxy", (req, res) => {
        void (async () => {
          if (!isSameOriginProxyRequest(req)) {
            sendJson(res, 403, { error: "forbidden", message: "Cross-origin proxy requests are not allowed." });
            return;
          }
          const reqUrl = new URL(req.url ?? "/", "http://localhost");
          const targetParam = reqUrl.searchParams.get("target");
          const targetHeader = req.headers["x-sigilen-target"];
          const rawTarget =
            targetParam !== null && targetParam.length > 0
              ? targetParam
              : Array.isArray(targetHeader)
                ? targetHeader[0]
                : targetHeader;
          const target = typeof rawTarget === "string" ? isAllowedTarget(rawTarget) : null;
          if (target === null) {
            sendJson(res, 400, { error: "invalid_request", message: "Missing or invalid target URL." });
            return;
          }
          if (!isAllowedProxyPath(target.pathname)) {
            sendJson(res, 403, { error: "forbidden", message: "Proxy target path is not an allowed Sigilen endpoint." });
            return;
          }
          const headers = new Headers();
          for (const name of FORWARDED_REQUEST_HEADERS) {
            const value = req.headers[name];
            if (typeof value === "string" && value.length > 0) headers.set(name, value);
          }
          const body = await readBody(req);
          if (body.tooLarge) {
            sendJson(res, 413, { error: "payload_too_large", message: "Request body exceeds limit." });
            return;
          }
          let upstream: Response;
          try {
            upstream = await fetch(target.href, {
              method: req.method ?? "GET",
              headers,
              ...(body.data !== undefined ? { body: Buffer.from(body.data) } : {}),
              redirect: "manual",
              signal: AbortSignal.timeout(15_000),
            });
          } catch (error) {
            const message = error instanceof Error ? error.message : "Upstream tenant request failed.";
            sendJson(res, 502, { error: "network_error", message });
            return;
          }
          res.statusCode = upstream.status;
          for (const name of FORWARDED_RESPONSE_HEADERS) {
            const value = upstream.headers.get(name);
            if (value !== null) res.setHeader(name, value);
          }
          res.setHeader("cache-control", "no-store");
          res.setHeader("vary", "x-sigilen-target");
          const bytes = Buffer.from(await upstream.arrayBuffer());
          if (bytes.length === 0) {
            res.end();
            return;
          }
          res.end(bytes);
        })();
      });
    },
  };
}

export default defineConfig({
  plugins: [tenantProxyPlugin()],
  resolve: {
    alias: {
      "@sigilen/auth": fileURLToPath(new URL("../../src/index.ts", import.meta.url)),
    },
  },
  server: {
    port: 5173,
    strictPort: true,
    fs: { allow: [root] },
  },
});
