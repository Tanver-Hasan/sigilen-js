const RESPONSE_PARAMS = ["code", "state", "iss", "error", "error_description", "error_uri", "session_state", "response"] as const;

/** True when `url` looks like an authorization redirect this client should finish. */
export function isAuthorizationCallback(value: string): boolean {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  const params = url.searchParams;
  if (params.has("response")) return true;
  if (params.has("state") && (params.has("code") || params.has("error"))) return true;
  return url.hash.includes("access_token=") || url.hash.includes("id_token=") || url.hash.includes("response=");
}

/**
 * The same URL with the authorization response removed. The code, the issuer
 * mix-up parameter, and an implicit-grant fragment must not stay in history or
 * leak on the next navigation's Referer.
 */
export function withoutAuthorizationResponse(value: string): string {
  const url = new URL(value);
  for (const name of RESPONSE_PARAMS) url.searchParams.delete(name);
  if (/(?:^|[?#&])(?:access_token|id_token|code|error|response)=/.test(url.hash)) url.hash = "";
  return url.href;
}
