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

/** What an authorize redirect should ask for when the current grant is not enough. */
export interface StepUp {
  /** Sent as `acr_values` when the API challenge does not name one. */
  readonly acrValues?: string;
  /** Sent as `max_age` when the API challenge does not name one. */
  readonly maxAge?: number;
  /** Same-origin path returned from {@link AuthClient.finishLogin}. */
  readonly appState?: string;
}

export interface GrantRequest {
  /** RFC 8707 resource indicator. Omit to use the resource from sign-in, or the issuer. */
  readonly resource?: string;
  /**
   * Each scope must already be on the access token, unless `stepUp` is set.
   * With `stepUp`, a missing scope starts an authorize redirect.
   */
  readonly scope?: string;
  /** Origins that may receive this audience's token when the audience is not that origin. */
  readonly allowedOrigins?: readonly string[];
  /**
   * Start an authorize redirect when this grant lacks the scope, or when an API
   * answers 401 with a step-up challenge. `true` uses the challenge as-is.
   */
  readonly stepUp?: boolean | StepUp;
}

/**
 * Tokens for the current sign-in. Read this only when the page must show them.
 * {@link SessionSnapshot} never includes these values.
 */
export interface TokenSet {
  readonly accessToken: string;
  readonly idToken?: string;
  readonly refreshToken?: string;
  /** Payload of the verified access token. */
  readonly accessClaims: Readonly<Record<string, unknown>>;
  /** Payload of the verified ID token. Empty when this sign-in has no ID token. */
  readonly idClaims: Readonly<Record<string, unknown>>;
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
  /**
   * Sent as `id_token_hint`. When `prompt` is `none` and this is omitted, the
   * current ID token is sent.
   */
  readonly idTokenHint?: string;
  /**
   * OpenID Connect claims request. Only `userinfo` and `id_token` are sent,
   * as the `claims` parameter.
   */
  readonly claims?: Readonly<Record<string, unknown>>;
  /** Returned from {@link AuthClient.finishLogin}. A route, not a token. Max 512 characters. */
  readonly appState?: string;
  readonly scope?: string;
  readonly resource?: string | readonly string[];
  /** RFC 9396. Each object must include a string `type`. */
  readonly authorizationDetails?: readonly Record<string, unknown>[];
  /** JARM. `query.jwt` puts the authorization response in a signed `response` parameter. */
  readonly responseMode?: "query" | "query.jwt" | "fragment.jwt" | "form_post.jwt";
}

export interface LoginResult {
  readonly snapshot: SessionSnapshot;
  readonly appState?: string;
  /** True when this result came from `prompt=none` and no interaction was required. */
  readonly silent?: boolean;
  readonly authorizationDetails?: readonly Record<string, unknown>[];
}

export interface LogoutOptions {
  /** Must already be registered as a post-logout redirect URI. */
  readonly returnTo?: string;
}

/** App-supplied log line. It never contains a token, a code, or a verifier. */
export interface ClientEvent {
  readonly event: string;
  readonly code?: string;
}
