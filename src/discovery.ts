import { AuthError } from "./errors.js";

export interface AuthorizationServerMetadata {
  readonly issuer: string;
  readonly authorizationEndpoint: string;
  readonly tokenEndpoint: string;
  readonly jwksUri: string;
  readonly userinfoEndpoint?: string;
  readonly endSessionEndpoint?: string;
  readonly revocationEndpoint?: string;
  readonly pushedAuthorizationRequestEndpoint?: string;
  readonly codeChallengeMethods: readonly string[];
  readonly grantTypes: readonly string[];
  readonly idTokenSigningAlgs: readonly string[];
  readonly authorizationSigningAlgs: readonly string[];
  readonly dpopSigningAlgs: readonly string[];
  readonly issParameterSupported: boolean;
  readonly requirePushedAuthorizationRequests: boolean;
}

export function discoveryUrl(issuer: string): string {
  return `${issuer}/.well-known/openid-configuration`;
}

export function parseMetadata(body: unknown, expectedIssuer: string): AuthorizationServerMetadata {
  if (!isRecord(body)) {
    throw new AuthError("discovery_failed", "The discovery document was not a JSON object.");
  }
  const issuer = requiredUrl(body["issuer"], expectedIssuer, "issuer");
  if (normalizeIssuer(issuer) !== expectedIssuer) {
    throw new AuthError("discovery_failed", "The discovery document named a different issuer.");
  }
  const allowHttp = isLocalHttp(expectedIssuer);
  const origin = new URL(expectedIssuer).origin;
  const userinfoEndpoint = optionalUrl(body["userinfo_endpoint"], allowHttp);
  const endSessionEndpoint = optionalUrl(body["end_session_endpoint"], allowHttp);
  const revocationEndpoint = optionalUrl(body["revocation_endpoint"], allowHttp);
  const pushedAuthorizationRequestEndpoint = optionalUrl(body["pushed_authorization_request_endpoint"], allowHttp);
  const metadata: AuthorizationServerMetadata = {
    issuer: normalizeIssuer(issuer),
    authorizationEndpoint: requiredUrl(body["authorization_endpoint"], expectedIssuer, "authorization_endpoint", allowHttp),
    tokenEndpoint: requiredUrl(body["token_endpoint"], expectedIssuer, "token_endpoint", allowHttp),
    jwksUri: requiredUrl(body["jwks_uri"], expectedIssuer, "jwks_uri", allowHttp),
    ...(userinfoEndpoint !== undefined ? { userinfoEndpoint } : {}),
    ...(endSessionEndpoint !== undefined ? { endSessionEndpoint } : {}),
    ...(revocationEndpoint !== undefined ? { revocationEndpoint } : {}),
    ...(pushedAuthorizationRequestEndpoint !== undefined ? { pushedAuthorizationRequestEndpoint } : {}),
    codeChallengeMethods: stringList(body["code_challenge_methods_supported"]),
    grantTypes: stringList(body["grant_types_supported"]),
    idTokenSigningAlgs: stringList(body["id_token_signing_alg_values_supported"]),
    authorizationSigningAlgs: stringList(body["authorization_signing_alg_values_supported"]),
    dpopSigningAlgs: stringList(body["dpop_signing_alg_values_supported"]),
    issParameterSupported: body["authorization_response_iss_parameter_supported"] === true,
    requirePushedAuthorizationRequests: body["require_pushed_authorization_requests"] === true,
  };
  for (const endpoint of [
    metadata.authorizationEndpoint,
    metadata.tokenEndpoint,
    metadata.userinfoEndpoint,
    metadata.endSessionEndpoint,
    metadata.revocationEndpoint,
    metadata.pushedAuthorizationRequestEndpoint,
  ]) {
    if (endpoint !== undefined && new URL(endpoint).origin !== origin) {
      throw new AuthError("discovery_failed", "A discovery endpoint is not on the issuer origin.");
    }
  }
  return metadata;
}

export function normalizeIssuer(issuer: string): string {
  let url: URL;
  try {
    url = new URL(issuer);
  } catch {
    throw new AuthError("invalid_request", "The issuer must be an absolute URL.");
  }
  if (url.username.length > 0 || url.password.length > 0 || url.search.length > 0 || url.hash.length > 0) {
    throw new AuthError("invalid_request", "The issuer must not include a user, query, or fragment.");
  }
  const local = isLocalHost(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && local)) {
    throw new AuthError("invalid_request", "The issuer must use https.");
  }
  return `${url.origin}${url.pathname.replace(/\/+$/, "")}`;
}

export function assertApplicationUrl(value: string, label: string): void {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new AuthError("invalid_request", `${label} must be an absolute URL.`);
  }
  if (url.username.length > 0 || url.password.length > 0 || url.hash.length > 0) {
    throw new AuthError("invalid_request", `${label} must not include a user or a fragment.`);
  }
  const local = isLocalHost(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && local)) {
    throw new AuthError("invalid_request", `${label} must use https.`);
  }
}

function requiredUrl(value: unknown, expectedIssuer: string, field: string, allowHttp = isLocalHttp(expectedIssuer)): string {
  if (typeof value !== "string") {
    throw new AuthError("discovery_failed", `The discovery document is missing ${field}.`);
  }
  return assertEndpoint(value, allowHttp, field);
}

function optionalUrl(value: unknown, allowHttp: boolean): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "string") {
    throw new AuthError("discovery_failed", "A discovery endpoint was not a string.");
  }
  return assertEndpoint(value, allowHttp, "endpoint");
}

function assertEndpoint(value: string, allowHttp: boolean, field: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new AuthError("discovery_failed", `The discovery document has an invalid ${field}.`);
  }
  if (url.username.length > 0 || url.password.length > 0 || url.hash.length > 0) {
    throw new AuthError("discovery_failed", `The discovery document has an invalid ${field}.`);
  }
  const local = isLocalHost(url.hostname);
  if (url.protocol === "https:" || (allowHttp && url.protocol === "http:" && local)) return url.href;
  throw new AuthError("discovery_failed", `The discovery document has an invalid ${field}.`);
}

function stringList(value: unknown): readonly string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) {
    throw new AuthError("discovery_failed", "A discovery list was not an array of strings.");
  }
  return value;
}

function isLocalHttp(issuer: string): boolean {
  try {
    const url = new URL(issuer);
    return url.protocol === "http:" && isLocalHost(url.hostname);
  } catch {
    return false;
  }
}

function isLocalHost(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1" || hostname === "[::1]";
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
