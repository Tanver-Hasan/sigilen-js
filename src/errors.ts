/** Failure from the authorization server or from a check this client refuses to skip. */
export interface AccountFieldError {
  readonly attribute: string;
  readonly code: string;
  readonly message: string;
}

export class AuthError extends Error {
  readonly code: string;
  /** The server's `error_description`, with control characters removed. Never a token. */
  readonly description?: string;
  /** Issuer account page from `hosted_url`, when that URL is on this issuer. */
  readonly hostedUrl?: string;
  /** Profile validation rows from `errors`, when the server sent them. */
  readonly fields?: readonly AccountFieldError[];

  constructor(
    code: string,
    message: string,
    options?: {
      readonly cause?: unknown;
      readonly description?: string;
      readonly hostedUrl?: string;
      readonly fields?: readonly AccountFieldError[];
    },
  ) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "AuthError";
    this.code = code;
    const description = cleanDescription(options?.description);
    if (description !== undefined) this.description = description;
    if (options?.hostedUrl !== undefined) this.hostedUrl = options.hostedUrl;
    if (options?.fields !== undefined && options.fields.length > 0) this.fields = options.fields;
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
