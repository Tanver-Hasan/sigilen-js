import { stepUpChallenge } from "./account.js";
import { isRecord } from "./decode.js";
import { normalizeIssuer } from "./discovery.js";
import { AuthError } from "./errors.js";
import { encodedPath, HOSTED_ROUTES, matchesRoute, ORGANIZATION_ROUTES, pathSegments, type OrganizationRoute } from "./organization-routes.js";
import {
  isOrganizationId,
  isPortalAddress,
  ORGANIZATION_ID_HEADER,
  ORGANIZATION_PROXY_HEADER,
  sendForOverview,
  sendWithGrant,
  type OrganizationTokens,
} from "./organization.js";

/**
 * Whatever holds one person's tokens on the server. `createServerAuthClient` returns one. `getGrant` gives a handle for the
 * Organization API that adds the token and a DPoP proof, refreshes them, and names the token's `organization`.
 */
export type OrganizationApiSession = OrganizationTokens;

export interface OrganizationApiProxyLogEntry {
  readonly event: "refused" | "unavailable";
  readonly code: string;
}

export interface OrganizationApiProxyOptions {
  readonly issuer: string;
  /** Where the application serves the proxy, for example `/api/organization`. The rest of the path is below `/org/v1`. */
  readonly basePath: string;
  /** The session of the person who sent the request, from the application's own cookie. Null when nobody is signed in. */
  session(request: Request): Promise<OrganizationApiSession | null> | OrganizationApiSession | null;
  /** For one request, from its first byte to the last one of the answer. Default 15,000, at most 60,000. */
  readonly timeoutMs?: number;
  /** Default 64 KiB. */
  readonly maxRequestBytes?: number;
  /** Default 10 MiB, which holds an audit export. */
  readonly maxResponseBytes?: number;
  /** Never gets a token, a path or an id. */
  readonly log?: (entry: OrganizationApiProxyLogEntry) => void;
}

const REQUEST_HEADERS = ["accept-language"] as const;
const RESPONSE_HEADERS = ["content-type", "retry-after"] as const;
const FORWARDED_STATUSES: ReadonlySet<number> = new Set([200, 201, 202, 204, 400, 401, 403, 404, 409, 422, 429, 503]);

/** A refusal of the proxy itself. */
class ProxyRefusal extends Error {
  constructor(
    readonly status: 400 | 401 | 403 | 404 | 405 | 409 | 413 | 415 | 502 | 503 | 504,
    readonly code: string,
    readonly description: string,
    readonly extra: Readonly<Record<string, unknown>> = {},
  ) {
    super(description);
  }
}

/**
 * A `fetch` handler for the application's server, in Node.js or a Worker. The page calls it with the application's own
 * session cookie. It sends the call on to `/org/v1` of the issuer with the token and the DPoP key of that session, and
 * nothing of either is ever in its answer.
 */
export function createOrganizationApiProxy(options: OrganizationApiProxyOptions): (request: Request) => Promise<Response> {
  const issuer = normalizeIssuer(options.issuer);
  const basePath = options.basePath.replace(/\/+$/, "");
  if (basePath === "" || pathSegments(basePath) === null || new URL(basePath, "https://proxy.invalid").pathname !== basePath) {
    throw new AuthError("invalid_request", "basePath must be a path such as /api/organization.");
  }
  const timeoutMs = limit(options.timeoutMs, 15_000, 60_000, "timeoutMs");
  const maxRequestBytes = limit(options.maxRequestBytes, 64 * 1024, 1024 * 1024, "maxRequestBytes");
  const maxResponseBytes = limit(options.maxResponseBytes, 10 * 1024 * 1024, 64 * 1024 * 1024, "maxResponseBytes");

  async function forward(request: Request, signal: AbortSignal): Promise<Response> {
    const { route, address } = targetOf(request, basePath);
    assertFromPage(request.headers);
    const organization = organizationOf(request.headers, route);
    const body = await requestBody(request, route, maxRequestBytes, signal);
    const session = await options.session(request);
    if (session === null) throw new ProxyRefusal(401, "login_required", "Sign in to continue.");

    const headers = new Headers({ accept: "application/json" });
    for (const name of REQUEST_HEADERS) {
      const value = request.headers.get(name);
      if (value !== null) headers.set(name, value);
    }
    if (body !== null) headers.set("content-type", "application/json");
    const call = { issuer, address, organization, ...(route.scope !== undefined ? { scope: route.scope } : {}) };
    const init = { method: route.method, headers, signal, ...(body !== null ? { body } : {}) };
    if (route === ORGANIZATION_ROUTES.overview) {
      const { response, addition } = await sendForOverview(session, call, init);
      return answerFor(response, route, { issuer, maxResponseBytes, signal, addition });
    }
    const { response } = await sendWithGrant(session, call, init);
    return answerFor(response, route, { issuer, maxResponseBytes, signal, addition: {} });
  }

  return async (request) => {
    const signal = AbortSignal.timeout(timeoutMs);
    try {
      return await Promise.race([forward(request, signal), expiry(signal)]);
    } catch (error) {
      const refusal = refusalOf(error, signal);
      options.log?.({ event: refusal.status >= 500 ? "unavailable" : "refused", code: refusal.code });
      return Response.json(
        { error: refusal.code, error_description: refusal.description, ...refusal.extra },
        { status: refusal.status, headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" } },
      );
    }
  };
}

function limit(value: number | undefined, fallback: number, max: number, name: string): number {
  if (value === undefined) return fallback;
  if (!Number.isInteger(value) || value < 1 || value > max) throw new AuthError("invalid_request", `${name} must be an integer from 1 to ${max}.`);
  return value;
}

/** `/org/v1` and the address below it are built again from checked parts, so nothing of the request's own address is sent on. */
function targetOf(request: Request, basePath: string): { readonly route: OrganizationRoute; readonly address: string } {
  const { pathname, searchParams } = new URL(request.url);
  const below = pathname.startsWith(basePath) ? pathname.slice(basePath.length) : null;
  const segments = below === null ? null : pathSegments(below);
  if (segments === null) throw new ProxyRefusal(404, "not_found", "There is no such address here.");

  const hosted = HOSTED_ROUTES.find((route) => matchesRoute(route, request.method, segments));
  if (hosted !== undefined) {
    throw new ProxyRefusal(403, "hosted_handoff_required", "This is done in the hosted portal.", { handoff: { section: hosted.section } });
  }
  const routes: readonly OrganizationRoute[] = Object.values(ORGANIZATION_ROUTES);
  const route = routes.find((candidate) => matchesRoute(candidate, request.method, segments));
  if (route === undefined) {
    const known = routes.some((candidate) => matchesRoute(candidate, candidate.method, segments));
    throw known
      ? new ProxyRefusal(405, "invalid_request", "This address does not take that method.")
      : new ProxyRefusal(404, "not_found", "There is no such address here.");
  }

  const query = new URLSearchParams();
  for (const [name, value] of searchParams) {
    if (route.query?.includes(name) !== true || query.has(name) || value.length > 512) {
      throw new ProxyRefusal(400, "invalid_request", "A query parameter is not allowed here.");
    }
    query.set(name, value);
  }
  return { route, address: `${encodedPath(segments)}${query.size > 0 ? `?${query}` : ""}` };
}

/** Cross-site request forgery: another site can make the browser send the cookie, but not this header. */
function assertFromPage(headers: Headers): void {
  const site = headers.get("sec-fetch-site");
  if (headers.get(ORGANIZATION_PROXY_HEADER) !== "1" || (site !== null && site !== "same-origin")) {
    throw new ProxyRefusal(403, "access_denied", "The request did not come from this application.");
  }
}

/**
 * One browser has one session, and another tab may have changed its organization. Every call therefore names the one that its
 * page shows. Only the overview may leave it out: that is how a page finds out.
 */
function organizationOf(headers: Headers, route: OrganizationRoute): string | undefined {
  const named = headers.get(ORGANIZATION_ID_HEADER);
  if (named === null && route === ORGANIZATION_ROUTES.overview) return undefined;
  if (named === null || !isOrganizationId(named)) throw new ProxyRefusal(400, "invalid_request", "The request does not name its organization.");
  return named;
}

async function requestBody(request: Request, route: OrganizationRoute, max: number, signal: AbortSignal): Promise<string | null> {
  if (request.body === null) return null;
  const bytes = await readLimited(request, max, signal);
  if (bytes === null) throw new ProxyRefusal(413, "invalid_request", "The request is too large.");
  if (bytes.length === 0) return null;
  if (route.method === "GET" || route.method === "DELETE") throw new ProxyRefusal(400, "invalid_request", "This request takes no body.");
  if (mediaType(request.headers) !== "application/json") throw new ProxyRefusal(415, "invalid_request", "The request must be JSON.");
  const parsed = parseJson(bytes);
  if (!isRecord(parsed)) throw new ProxyRefusal(400, "invalid_request", "The request must be a JSON object.");
  return JSON.stringify(parsed);
}

interface AnswerOptions {
  readonly issuer: string;
  readonly maxResponseBytes: number;
  readonly signal: AbortSignal;
  /** What the token tells, for an answer that does not say it itself. */
  readonly addition: Readonly<Record<string, unknown>>;
}

async function answerFor(
  upstream: Response,
  route: OrganizationRoute,
  { issuer, maxResponseBytes, signal, addition }: AnswerOptions,
): Promise<Response> {
  const { status } = upstream;
  if (!FORWARDED_STATUSES.has(status)) {
    await upstream.body?.cancel();
    throw new ProxyRefusal(502, "network_error", "The organization service gave an answer that cannot be used.");
  }
  const headers = new Headers({ "cache-control": "no-store", "x-content-type-options": "nosniff" });
  if (status === 204) return new Response(null, { status, headers });

  if (status === 401 && stepUpChallenge(upstream) === null) {
    await upstream.body?.cancel();
    throw new ProxyRefusal(401, "login_required", "Sign in to continue.");
  }
  if (mediaType(upstream.headers) !== "application/json") {
    await upstream.body?.cancel();
    throw new ProxyRefusal(502, "network_error", "The organization service gave an answer that cannot be used.");
  }
  const bytes = await readLimited(upstream, maxResponseBytes, signal);
  const body = bytes === null ? undefined : parseJson(bytes);
  if (!isRecord(body)) throw new ProxyRefusal(502, "network_error", "The organization service gave an answer that cannot be used.");

  if (route === ORGANIZATION_ROUTES.handoff && upstream.ok && !(typeof body["url"] === "string" && isPortalAddress(body["url"], issuer))) {
    throw new ProxyRefusal(502, "network_error", "The hand-off address is not one of the issuer.");
  }
  for (const name of RESPONSE_HEADERS) {
    const value = upstream.headers.get(name);
    if (value !== null) headers.set(name, value);
  }
  const challenge = upstream.headers.get("www-authenticate");
  if (status === 401 && challenge !== null) headers.set("www-authenticate", challenge);
  const shown = Object.fromEntries(Object.entries(upstream.ok ? { ...addition, ...body } : body).filter(([name]) => route.secrets?.includes(name) !== true));
  return new Response(JSON.stringify(shown), { status, headers });
}

function mediaType(headers: Headers): string {
  return (headers.get("content-type") ?? "").split(";", 1)[0]?.trim().toLowerCase() ?? "";
}

/** Undefined when it is not JSON in UTF-8. */
function parseJson(bytes: Uint8Array): unknown {
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return undefined;
  }
}

/** The whole body, or null when it is longer than `max`. A stated length is not believed, the bytes are counted. */
async function readLimited(source: Request | Response, max: number, signal: AbortSignal): Promise<Uint8Array | null> {
  if (source.body === null) return new Uint8Array();
  const reader = source.body.getReader();
  const stop = (): void => void reader.cancel().catch(() => undefined);
  signal.addEventListener("abort", stop, { once: true });
  const chunks: Uint8Array[] = [];
  let length = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    length += value.byteLength;
    if (length > max) {
      stop();
      return null;
    }
    chunks.push(value);
  }
  signal.removeEventListener("abort", stop);
  signal.throwIfAborted();
  const all = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    all.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return all;
}

/** Rejects when the time is up, also while something that takes no signal is still waiting. */
function expiry(signal: AbortSignal): Promise<never> {
  return new Promise((_resolve, reject) => {
    signal.addEventListener("abort", () => reject(new ProxyRefusal(504, "network_error", "The organization service did not answer in time.")), {
      once: true,
    });
  });
}

const SESSION_ENDED: ReadonlySet<string> = new Set([
  "interaction_required",
  "login_required",
  "invalid_grant",
  "invalid_client",
  "unauthorized_client",
  "invalid_token",
  "token_bound",
  "client_destroyed",
]);

/** What went wrong while the token was read stays on the server: only whether to sign in again, or to try later. */
function refusalOf(error: unknown, signal: AbortSignal): ProxyRefusal {
  if (error instanceof ProxyRefusal) return error;
  if (signal.aborted) return new ProxyRefusal(504, "network_error", "The organization service did not answer in time.");
  const code = error instanceof AuthError ? error.code : "";
  if (SESSION_ENDED.has(code)) return new ProxyRefusal(401, "login_required", "Sign in to continue.");
  if (code === "organization_changed") {
    return new ProxyRefusal(409, "organization_changed", "You are signed in to another organization now. Nothing was done.");
  }
  if (code === "insufficient_scope" || code === "invalid_scope") {
    return new ProxyRefusal(403, "insufficient_scope", "This application was not given access to that.");
  }
  if (code === "invalid_target") {
    return new ProxyRefusal(403, "access_denied", "This organization is not open to this application.");
  }
  return new ProxyRefusal(503, "network_error", "The organization service cannot be reached.");
}
