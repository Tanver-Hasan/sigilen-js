import type { MyAccountScope, ProfileValidationErrorItem } from "./account-types.js";
import type { StepUpChallenge } from "./step-up.js";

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

/**
 * Raised when a `/me/v1/*` request requires stronger or fresher user
 * authentication (RFC 9470 `error="insufficient_user_authentication"`) and
 * automatic step-up was declined, configured as manual/redirect, unavailable,
 * or still returned a challenge after one retry.
 */
export class StepUpRequiredError extends AuthError {
  readonly status = 401;
  readonly challenge: StepUpChallenge;
  readonly acrValues?: string;
  readonly maxAge?: number;
  readonly audience: string;
  readonly requiredScope: MyAccountScope;

  constructor(
    challenge: StepUpChallenge,
    options: {
      readonly audience: string;
      readonly requiredScope: MyAccountScope;
      readonly message?: string;
      readonly cause?: unknown;
    },
  ) {
    super("insufficient_user_authentication", options.message ?? "Fresh or stronger authentication is required for this account action.", {
      ...(options.cause !== undefined ? { cause: options.cause } : {}),
      ...(challenge.description !== undefined ? { description: challenge.description } : {}),
    });
    this.name = "StepUpRequiredError";
    this.challenge = challenge;
    this.audience = options.audience;
    this.requiredScope = options.requiredScope;
    if (challenge.acrValues !== undefined) this.acrValues = challenge.acrValues;
    if (challenge.maxAge !== undefined) this.maxAge = challenge.maxAge;
  }
}

export function isStepUpRequiredError(error: unknown): error is StepUpRequiredError {
  return error instanceof StepUpRequiredError;
}

/**
 * Structured error returned by the My Account API (`/me/v1/*`), carrying HTTP
 * status, OAuth error code, sanitized description, and optional per-attribute
 * validation errors. Never carries tokens, passwords, or secrets.
 */
export class AccountApiError extends AuthError {
  readonly status: number;
  readonly reason?: string;
  readonly hostedUrl?: string;
  readonly errors?: readonly ProfileValidationErrorItem[];

  constructor(
    code: string,
    status: number,
    message: string,
    options?: {
      readonly cause?: unknown;
      readonly description?: string;
      readonly reason?: string;
      readonly hostedUrl?: string;
      readonly errors?: readonly ProfileValidationErrorItem[];
    },
  ) {
    super(code, message, {
      ...(options?.cause !== undefined ? { cause: options.cause } : {}),
      ...(options?.description !== undefined ? { description: options.description } : {}),
    });
    this.name = "AccountApiError";
    this.status = status;
    const reason = cleanDescription(options?.reason);
    if (reason !== undefined) this.reason = reason;
    if (options?.hostedUrl !== undefined) this.hostedUrl = options.hostedUrl;
    if (options?.errors !== undefined && options.errors.length > 0) this.errors = options.errors;
  }
}

export function isAccountApiError(error: unknown): error is AccountApiError {
  return error instanceof AccountApiError;
}

export function cleanDescription(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const cleaned = value.replace(/[\u0000-\u001f\u007f]/g, "").slice(0, 256).trim();
  return cleaned.length > 0 ? cleaned : undefined;
}

export function isBrowserDocument(): boolean {
  return typeof globalThis.window !== "undefined" && typeof globalThis.document !== "undefined";
}
