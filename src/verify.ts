import { createLocalJWKSet, decodeJwt, errors, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from "jose";
import { encodeBase64Url } from "./base64url.js";
import { AuthError } from "./errors.js";
import type { User, UserInfo } from "./types.js";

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
  },
): Promise<VerifiedIdToken> {
  const { payload, protectedHeader } = await verify(token, keys, {
    issuer: expected.issuer,
    audience: expected.clientId,
    clockTolerance: expected.clockSkewSeconds,
    currentDate: expected.now,
  });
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

/** True when the JWT `exp` is in the past. Does not trust any other claim. */
export function accessTokenExpired(token: string, nowMs: number, clockSkewSeconds: number): boolean {
  try {
    const payload = decodeJwt(token);
    return typeof payload.exp === "number" && payload.exp * 1000 + clockSkewSeconds * 1000 <= nowMs;
  } catch {
    return false;
  }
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
    readonly typ?: string;
  },
): Promise<{ payload: JWTPayload; protectedHeader: { alg?: string } }> {
  try {
    const result = await jwtVerify(token, keys, options);
    return { payload: result.payload, protectedHeader: result.protectedHeader };
  } catch (error) {
    if (error instanceof errors.JWKSNoMatchingKey) throw error;
    throw new AuthError("invalid_token", "The token could not be verified.");
  }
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
