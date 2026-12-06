/** True when `url` looks like an authorization redirect this client should finish. */
export function isAuthorizationCallback(value: string): boolean {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  const params = url.searchParams;
  if (params.has("state") && (params.has("code") || params.has("error"))) return true;
  return url.hash.includes("access_token=") || url.hash.includes("id_token=");
}
