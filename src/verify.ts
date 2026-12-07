import { createLocalJWKSet, decodeJwt, decodeProtectedHeader, errors, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from "jose";
import { encodeBase64Url } from "./base64url.js";
import { AuthError } from "./errors.js";
import type { OrganizationClaims, User, UserInfo } from "./types.js";

export const SUPPORTED_ALGS = ["ES256", "RS256", "PS256", "ML-DSA-65"] as const;

export function algorithmsFor(advertised: readonly string[]): readonly string[] {
  const allowed = advertised.length === 0 ? SUPPORTED_ALGS : SUPPORTED_ALGS.filter((alg) => advertised.includes(alg));
  if (allowed.length === 0) {
    throw new AuthError("unsupported_alg", "This client cannot verify the issuer's signing algorithms.");
  }
  return allowed;
}

export interface VerifiedAccessToken {
  readonly token: string;
  readonly subject: string;
  readonly audiences: readonly string[];
  readonly scope: string;
  readonly expiresAt: number;
  readonly clientId: string;
}

export interface VerifiedIdToken {
  readonly token: string;
  readonly subject: string;
  readonly user: User;
  readonly algorithm: string;
  readonly accessTokenHash?: string;
  /** Seconds since the epoch, from the `auth_time` claim. */
  readonly authTime?: number;
}

export async function verifyAccessToken(
  token: string,
  keys: JWTVerifyGetKey,
  expected: { readonly issuer: string; readonly audience: string; readonly clientId: string; readonly now: Date; readonly clockSkewSeconds: number },
): Promise<VerifiedAccessToken> {
  const { payload } = await verify(token, keys, {
    issuer: expected.issuer,
    audience: expected.audience,
    clockTolerance: expected.clockSkewSeconds,
    currentDate: expected.now,
    typ: "at+JWT",
  });
  if (isBound(payload)) {
    throw new AuthError(
      "token_bound",
      "This access token is bound to a key this client does not hold. Bearer use is refused.",
    );
  }
  const subject = requiredStringClaim(payload, "sub");
  const clientId = requiredStringClaim(payload, "client_id");
  if (clientId !== expected.clientId) {
    throw new AuthError("invalid_token", "The access token was issued to a different client.");
  }
  const scope = payload["scope"];
  if (typeof scope !== "string") {
    throw new AuthError("invalid_token", "The access token did not contain a scope string.");
  }
  const exp = payload.exp;
  if (typeof exp !== "number") {
    throw new AuthError("invalid_token", "The access token did not contain an expiry.");
  }
  return {
    token,
    subject,
    audiences: audiencesOf(payload),
    scope,
    expiresAt: exp * 1000,
    clientId,
  };
}

export async function verifyIdToken(
  token: string,
  keys: JWTVerifyGetKey,
  expected: {
    readonly issuer: string;
    readonly clientId: string;
    readonly nonce?: string;
    readonly now: Date;
    readonly clockSkewSeconds: number;
    readonly algorithms: readonly string[];
  },
): Promise<VerifiedIdToken> {
  const header = decodeProtectedHeader(token);
  if (header.alg === "ML-DSA-65" && !(await mlDsaSupported())) {
    throw new AuthError("unsupported_alg", "This browser cannot verify ML-DSA-65 ID tokens. Use ES256 or RS256 for browser apps.");
  }
  const { payload, protectedHeader } = await verify(token, keys, {
    issuer: expected.issuer,
    audience: expected.clientId,
    clockTolerance: expected.clockSkewSeconds,
    currentDate: expected.now,
    algorithms: expected.algorithms,
  });
  assertAzp(payload, expected.clientId);
  if (expected.nonce !== undefined && payload["nonce"] !== expected.nonce) {
    throw new AuthError("invalid_token", "The ID token nonce did not match this sign-in.");
  }
  const subject = requiredStringClaim(payload, "sub");
  const accessTokenHash = payload["at_hash"];
  if (accessTokenHash !== undefined && typeof accessTokenHash !== "string") {
    throw new AuthError("invalid_token", "The ID token access-token hash was not a string.");
  }
  const authTime = payload["auth_time"];
  if (authTime !== undefined && (typeof authTime !== "number" || !Number.isInteger(authTime))) {
    throw new AuthError("invalid_token", "The ID token auth_time was not an integer.");
  }
  const alg = protectedHeader.alg;
  if (typeof alg !== "string") {
    throw new AuthError("invalid_token", "The ID token did not name a signing algorithm.");
  }
  return {
    token,
    subject,
    user: userFromClaims(subject, payload),
    algorithm: alg,
    ...(typeof accessTokenHash === "string" ? { accessTokenHash } : {}),
    ...(typeof authTime === "number" ? { authTime } : {}),
  };
}

export async function accessTokenHash(accessToken: string, alg: string): Promise<string> {
  const hash = hashAlgorithm(alg);
  const digest = await crypto.subtle.digest(hash, new TextEncoder().encode(accessToken));
  const bytes = new Uint8Array(digest);
  return encodeBase64Url(bytes.slice(0, bytes.byteLength / 2));
}

/**
 * `org_id`, `org_name`, and `org_roles` from a claim map. Missing or malformed
 * claims return undefined. This does not read UserInfo.
 */
export function organizationFromClaims(claims: Readonly<Record<string, unknown>>): OrganizationClaims | undefined {
  const id = claims["org_id"];
  const name = claims["org_name"];
  const roles = claims["org_roles"];
  if (typeof id !== "string" || id.length === 0 || id.length > 128) return undefined;
  if (typeof name !== "string" || name.length === 0 || name.length > 128) return undefined;
  if (!Array.isArray(roles) || roles.length > 32) return undefined;
  const names: string[] = [];
  for (const role of roles) {
    if (typeof role !== "string" || role.length === 0 || role.length > 128) return undefined;
    names.push(role);
  }
  return { id, name, roles: names };
}

/** Payload of a JWT this client already accepted. Unreadable input returns an empty object. */
export function claimsOf(token: string): Record<string, unknown> {
  try {
    const claims: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(decodeJwt(token))) {
      if (jsonClaim(value)) claims[key] = value;
    }
    return claims;
  } catch {
    return {};
  }
}

/** True when the token should not be reused. An unreadable token is expired. */
export function accessTokenExpired(token: string, nowMs: number, clockSkewSeconds: number): boolean {
  try {
    const payload = decodeJwt(token);
    if (typeof payload.exp !== "number") return true;
    return payload.exp * 1000 + clockSkewSeconds * 1000 <= nowMs;
  } catch {
    return true;
  }
}

export function expiresAtFromToken(token: string): number | undefined {
  try {
    const exp = decodeJwt(token).exp;
    return typeof exp === "number" ? exp * 1000 : undefined;
  } catch {
    return undefined;
  }
}

export interface AuthorizationResponseClaims {
  readonly code?: string;
  readonly state?: string;
  readonly error?: string;
  readonly iss?: string;
}

/** JARM: the authorization response is one signed JWT. */
export async function verifyAuthorizationResponse(
  token: string,
  keys: JWTVerifyGetKey,
  expected: { readonly issuer: string; readonly clientId: string; readonly now: Date; readonly clockSkewSeconds: number; readonly algorithms: readonly string[] },
): Promise<AuthorizationResponseClaims> {
  const { payload, protectedHeader } = await verify(token, keys, {
    issuer: expected.issuer,
    audience: expected.clientId,
    clockTolerance: expected.clockSkewSeconds,
    currentDate: expected.now,
    algorithms: expected.algorithms,
  });
  const typ = protectedHeader.typ;
  if (typ !== undefined && typ !== "oauth-authz-res+jwt" && typ !== "JWT") {
    throw new AuthError("invalid_token", "The authorization response JWT type was not recognized.");
  }
  return {
    ...(typeof payload["code"] === "string" ? { code: payload["code"] } : {}),
    ...(typeof payload["state"] === "string" ? { state: payload["state"] } : {}),
    ...(typeof payload["error"] === "string" ? { error: payload["error"] } : {}),
    ...(typeof payload["iss"] === "string" ? { iss: payload["iss"] } : {}),
  };
}

export function userInfoFromBody(body: unknown, expectedSubject: string | undefined): UserInfo {
  if (!isRecord(body) || typeof body["sub"] !== "string" || body["sub"].length === 0) {
    throw new AuthError("userinfo_failed", "The user info response did not contain a subject.");
  }
  if (expectedSubject !== undefined && body["sub"] !== expectedSubject) {
    throw new AuthError("invalid_token", "The user info subject did not match the signed-in user.");
  }
  return {
    sub: body["sub"],
    ...stringClaim(body, "name", "name"),
    ...stringClaim(body, "given_name", "givenName"),
    ...stringClaim(body, "family_name", "familyName"),
    ...stringClaim(body, "email", "email"),
    ...booleanClaim(body, "email_verified", "emailVerified"),
    ...stringClaim(body, "phone_number", "phoneNumber"),
    ...booleanClaim(body, "phone_number_verified", "phoneNumberVerified"),
    ...stringClaim(body, "picture", "picture"),
    ...stringClaim(body, "locale", "locale"),
    ...stringClaim(body, "nickname", "nickname"),
    ...stringClaim(body, "preferred_username", "preferredUsername"),
    ...stringClaim(body, "website", "website"),
    ...stringClaim(body, "zoneinfo", "zoneinfo"),
  };
}

export function isJwks(body: unknown): body is { keys: Record<string, unknown>[] } {
  return isRecord(body) && Array.isArray(body["keys"]);
}

export function localKeys(body: { keys: Record<string, unknown>[] }): JWTVerifyGetKey {
  return createLocalJWKSet(body as Parameters<typeof createLocalJWKSet>[0]);
}

function userFromClaims(subject: string, payload: JWTPayload): User {
  return {
    sub: subject,
    ...stringClaim(payload, "name", "name"),
    ...stringClaim(payload, "given_name", "givenName"),
    ...stringClaim(payload, "family_name", "familyName"),
    ...stringClaim(payload, "email", "email"),
    ...booleanClaim(payload, "email_verified", "emailVerified"),
    ...stringClaim(payload, "picture", "picture"),
  };
}

async function verify(
  token: string,
  keys: JWTVerifyGetKey,
  options: {
    readonly issuer: string;
    readonly audience: string;
    readonly clockTolerance: number;
    readonly currentDate: Date;
    readonly algorithms?: readonly string[];
    readonly typ?: string;
  },
): Promise<{ payload: JWTPayload; protectedHeader: { alg?: string; typ?: string } }> {
  try {
    const result = await jwtVerify(token, keys, {
      issuer: options.issuer,
      audience: options.audience,
      clockTolerance: options.clockTolerance,
      currentDate: options.currentDate,
      ...(options.algorithms !== undefined ? { algorithms: [...options.algorithms] } : {}),
      ...(options.typ !== undefined ? { typ: options.typ } : {}),
    });
    return { payload: result.payload, protectedHeader: result.protectedHeader };
  } catch (error) {
    if (error instanceof errors.JWKSNoMatchingKey) throw error;
    throw new AuthError("invalid_token", "The token could not be verified.", { cause: error });
  }
}

function assertAzp(payload: JWTPayload, clientId: string): void {
  const audience = payload.aud;
  const azp = payload["azp"];
  if (azp !== undefined && azp !== clientId) {
    throw new AuthError("invalid_token", "The ID token azp did not match this client.");
  }
  if (Array.isArray(audience) && audience.length > 1 && azp !== clientId) {
    throw new AuthError("invalid_token", "The ID token did not name this client as the authorized party.");
  }
}

async function mlDsaSupported(): Promise<boolean> {
  try {
    await crypto.subtle.generateKey({ name: "ML-DSA-65" } as AlgorithmIdentifier, false, ["sign", "verify"]);
    return true;
  } catch {
    return false;
  }
}

function jsonClaim(value: unknown): boolean {
  if (value === null || typeof value === "string" || typeof value === "number" || typeof value === "boolean") return true;
  if (Array.isArray(value)) return value.every(jsonClaim);
  if (typeof value === "object") {
    return Object.values(value).every(jsonClaim);
  }
  return false;
}

function audiencesOf(payload: JWTPayload): readonly string[] {
  const aud = payload.aud;
  if (typeof aud === "string" && aud.length > 0) return [aud];
  if (Array.isArray(aud) && aud.length > 0 && aud.every((item) => typeof item === "string" && item.length > 0)) {
    return aud;
  }
  throw new AuthError("invalid_token", "The access token did not name an audience.");
}

function isBound(payload: JWTPayload): boolean {
  const confirmation = payload["cnf"];
  if (!isRecord(confirmation)) return false;
  return typeof confirmation["jkt"] === "string" || typeof confirmation["x5t#S256"] === "string";
}

function requiredStringClaim(payload: JWTPayload, name: string): string {
  const value = payload[name];
  if (typeof value !== "string" || value.length === 0) {
    throw new AuthError("invalid_token", "The access token was missing a required claim.");
  }
  return value;
}

function hashAlgorithm(alg: string): "SHA-256" | "SHA-384" | "SHA-512" {
  if (alg.endsWith("256")) return "SHA-256";
  if (alg.endsWith("384")) return "SHA-384";
  if (alg.endsWith("512")) return "SHA-512";
  throw new AuthError("unsupported_alg", "The ID token algorithm is not supported.");
}

function stringClaim(source: object, claim: string, key: string): Record<string, string> {
  const value = (source as Record<string, unknown>)[claim];
  return typeof value === "string" && value.length > 0 ? { [key]: value } : {};
}

function booleanClaim(source: object, claim: string, key: string): Record<string, boolean> {
  const value = (source as Record<string, unknown>)[claim];
  return typeof value === "boolean" ? { [key]: value } : {};
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
