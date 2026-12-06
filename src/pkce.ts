import { encodeBase64Url, randomUrlToken } from "./base64url.js";

/** RFC 7636 verifier. 32 random bytes become 43 unreserved characters. */
export function createCodeVerifier(): string {
  return randomUrlToken(32);
}

/** S256 challenge: BASE64URL(SHA-256(verifier)), with no padding. */
export async function createCodeChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return encodeBase64Url(new Uint8Array(digest));
}
