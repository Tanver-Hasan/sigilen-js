import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { accessTokenHash } from "../src/verify.js";

export const ISSUER = "https://acme.verifyx.example";
export const CLIENT_ID = "tracker";
export const REDIRECT = "https://tracker.example/callback";
export const RESOURCE = "https://api.tracker.example";

type PrivateKey = Awaited<ReturnType<typeof generateKeyPair>>["privateKey"];

export interface SigningKeys {
  readonly privateKey: PrivateKey;
  readonly jwk: Record<string, unknown>;
}

export async function createSigningKeys(): Promise<SigningKeys> {
  const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
  const jwk = await exportJWK(publicKey);
  return { privateKey, jwk: { ...jwk, alg: "ES256", kid: "test-key", use: "sig" } };
}

export async function signAccessToken(
  keys: SigningKeys,
  input: {
    readonly nowSec: number;
    readonly expiresIn?: number;
    readonly audience?: string;
    readonly scope?: string;
    readonly subject?: string;
    readonly clientId?: string;
    readonly confirmation?: Record<string, string>;
    readonly kid?: string;
    readonly extra?: Record<string, unknown>;
  },
): Promise<string> {
  const claims: Record<string, unknown> = {
    client_id: input.clientId ?? CLIENT_ID,
    scope: input.scope ?? "openid profile email orders.read",
    ...input.extra,
  };
  if (input.confirmation !== undefined) claims["cnf"] = input.confirmation;
  return new SignJWT(claims)
    .setProtectedHeader({ alg: "ES256", typ: "at+JWT", kid: input.kid ?? "test-key" })
    .setIssuer(ISSUER)
    .setSubject(input.subject ?? "user-1")
    .setAudience(input.audience ?? RESOURCE)
    .setIssuedAt(input.nowSec)
    .setExpirationTime(input.nowSec + (input.expiresIn ?? 3600))
    .setJti(`jti-${input.nowSec}`)
    .sign(keys.privateKey);
}

export async function signIdToken(
  keys: SigningKeys,
  input: {
    readonly nowSec: number;
    readonly nonce: string;
    readonly accessToken: string;
    readonly atHash?: string;
    readonly subject?: string;
    readonly authTime?: number;
    readonly audience?: string | string[];
    readonly kid?: string;
    readonly extra?: Record<string, unknown>;
  },
): Promise<string> {
  const atHash = input.atHash ?? (await accessTokenHash(input.accessToken, "ES256"));
  return new SignJWT({
    nonce: input.nonce,
    at_hash: atHash,
    name: "Ada Lovelace",
    email: "ada@example.com",
    ...(input.authTime !== undefined ? { auth_time: input.authTime } : {}),
    ...input.extra,
  })
    .setProtectedHeader({ alg: "ES256", typ: "JWT", kid: input.kid ?? "test-key" })
    .setIssuer(ISSUER)
    .setSubject(input.subject ?? "user-1")
    .setAudience(input.audience ?? CLIENT_ID)
    .setIssuedAt(input.nowSec)
    .setExpirationTime(input.nowSec + 3600)
    .sign(keys.privateKey);
}

export function discoveryDocument(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    issuer: ISSUER,
    authorization_endpoint: `${ISSUER}/authorize`,
    token_endpoint: `${ISSUER}/token`,
    userinfo_endpoint: `${ISSUER}/userinfo`,
    jwks_uri: `${ISSUER}/.well-known/jwks.json`,
    end_session_endpoint: `${ISSUER}/logout`,
    revocation_endpoint: `${ISSUER}/revoke`,
    code_challenge_methods_supported: ["S256"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    authorization_response_iss_parameter_supported: true,
    require_pushed_authorization_requests: false,
    ...overrides,
  };
}

export function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}
