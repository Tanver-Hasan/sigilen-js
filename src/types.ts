/** Person named by a verified ID token. Authorization uses the access token, not this object. */
export interface User {
  readonly sub: string;
  readonly name?: string;
  readonly givenName?: string;
  readonly familyName?: string;
  readonly email?: string;
  readonly emailVerified?: boolean;
  readonly picture?: string;
}

/** Claims this client copies from UserInfo. Anything else in the response is dropped. */
export interface UserInfo {
  readonly sub: string;
  readonly name?: string;
  readonly givenName?: string;
  readonly familyName?: string;
  readonly email?: string;
  readonly emailVerified?: boolean;
  readonly phoneNumber?: string;
  readonly phoneNumberVerified?: boolean;
  readonly picture?: string;
  readonly locale?: string;
}

export interface ClientError {
  readonly code: string;
}

/**
 * Session view for `useSyncExternalStore`. It never contains an access token,
 * a refresh token, or an ID token.
 */
export interface SessionSnapshot {
  readonly status: "loading" | "anonymous" | "authenticated";
  readonly user: User | null;
  readonly error: ClientError | null;
}

export interface GrantRequest {
  /** RFC 8707 resource indicator. Omit to use the resource from sign-in, or the issuer. */
  readonly resource?: string;
  /** Each scope must already be on the access token. This client does not ask for a wider grant. */
  readonly scope?: string;
}

/** A handle for one audience. Call {@link Grant.fetch} instead of reading the token when you can. */
export interface Grant {
  readonly audience: string;
  readonly scope: string;
  readonly expiresAt: number;
  accessToken(): Promise<string>;
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

export interface LoginOptions {
  readonly loginHint?: string;
  readonly prompt?: "none" | "login" | "consent" | "select_account";
  readonly maxAge?: number;
  /** Space-separated BCP 47 tags. Sent as `ui_locales`. */
  readonly uiLocales?: string;
  /** Space-separated Authentication Context Class References. Sent as `acr_values`. */
  readonly acrValues?: string;
  /** Returned from {@link AuthClient.finishLogin}. A route, not a token. Max 512 characters. */
  readonly appState?: string;
  readonly scope?: string;
  readonly resource?: string;
}

export interface LoginResult {
  readonly snapshot: SessionSnapshot;
  readonly appState?: string;
}

export interface LogoutOptions {
  /** Must already be registered as a post-logout redirect URI. */
  readonly returnTo?: string;
}
