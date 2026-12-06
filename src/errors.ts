/** Failure from the authorization server or from a check this client refuses to skip. */
export class AuthError extends Error {
  readonly code: string;
  /** The server's `error_description`, with control characters removed. Never a token. */
  readonly description?: string;

  constructor(code: string, message: string, options?: { readonly cause?: unknown; readonly description?: string }) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "AuthError";
    this.code = code;
    const description = cleanDescription(options?.description);
    if (description !== undefined) this.description = description;
  }
}

export function isAuthError(error: unknown): error is AuthError {
  return error instanceof AuthError;
}

export function cleanDescription(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const cleaned = value.replace(/[\u0000-\u001f\u007f]/g, "").slice(0, 256).trim();
  return cleaned.length > 0 ? cleaned : undefined;
}

export function isBrowserDocument(): boolean {
  return typeof globalThis.window !== "undefined" && typeof globalThis.document !== "undefined";
}
