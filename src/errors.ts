/** Failure from the authorization server or from a check this client refuses to skip. */
export class AuthError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "AuthError";
    this.code = code;
  }
}

export function isAuthError(error: unknown): error is AuthError {
  return error instanceof AuthError;
}

/** A client secret in a browser bundle can be read by any script on the page. */
export function assertClientSecretPlacement(clientSecret: string | undefined, inBrowser: boolean): void {
  if (clientSecret !== undefined && inBrowser) {
    throw new AuthError(
      "client_secret_in_browser",
      "Do not put a client secret in a browser app. Keep it on a server, or use a public client.",
    );
  }
}

export function isBrowserDocument(): boolean {
  return typeof globalThis.window !== "undefined" && typeof globalThis.document !== "undefined";
}
