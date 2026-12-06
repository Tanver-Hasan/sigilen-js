import { AuthError } from "./errors.js";

export interface AuthorizationServerMetadata {
  readonly issuer: string;
  readonly authorizationEndpoint: string;
  readonly tokenEndpoint: string;
  readonly jwksUri: string;
  readonly userinfoEndpoint?: string;
  readonly endSessionEndpoint?: string;
  readonly revocationEndpoint?: string;
  readonly codeChallengeMethods: readonly string[];
  readonly grantTypes: readonly string[];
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
  const userinfoEndpoint = optionalUrl(body["userinfo_endpoint"], allowHttp);
  const endSessionEndpoint = optionalUrl(body["end_session_endpoint"], allowHttp);
  const revocationEndpoint = optionalUrl(body["revocation_endpoint"], allowHttp);
  return {
    issuer: normalizeIssuer(issuer),
    authorizationEndpoint: requiredUrl(body["authorization_endpoint"], expectedIssuer, "authorization_endpoint", allowHttp),
    tokenEndpoint: requiredUrl(body["token_endpoint"], expectedIssuer, "token_endpoint", allowHttp),
    jwksUri: requiredUrl(body["jwks_uri"], expectedIssuer, "jwks_uri", allowHttp),
    ...(userinfoEndpoint !== undefined ? { userinfoEndpoint } : {}),
    ...(endSessionEndpoint !== undefined ? { endSessionEndpoint } : {}),
    ...(revocationEndpoint !== undefined ? { revocationEndpoint } : {}),
    codeChallengeMethods: stringList(body["code_challenge_methods_supported"]),
    grantTypes: stringList(body["grant_types_supported"]),
    issParameterSupported: body["authorization_response_iss_parameter_supported"] === true,
    requirePushedAuthorizationRequests: body["require_pushed_authorization_requests"] === true,
  };
}

export function normalizeIssuer(issuer: string): string {
  let url: URL;
  try {
    url = new URL(issuer);
  } catch {
    throw new AuthError("invalid_issuer", "The issuer must be an absolute URL.");
  }
  if (url.username.length > 0 || url.password.length > 0 || url.search.length > 0 || url.hash.length > 0) {
    throw new AuthError("invalid_issuer", "The issuer must not include a user, query, or fragment.");
  }
  const local = isLocalHost(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && local)) {
    throw new AuthError("invalid_issuer", "The issuer must use https.");
  }
  return `${url.origin}${url.pathname.replace(/\/+$/, "")}`;
}

export function assertApplicationUrl(value: string, label: string): void {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new AuthError("invalid_redirect", `${label} must be an absolute URL.`);
  }
  if (url.username.length > 0 || url.password.length > 0) {
    throw new AuthError("invalid_redirect", `${label} must not include a user.`);
  }
  const local = isLocalHost(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && local)) {
    throw new AuthError("invalid_redirect", `${label} must use https.`);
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
  return hostname === "localhost" || hostname === "127.0.0.1";
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
