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
  readonly nickname?: string;
  readonly preferredUsername?: string;
  readonly website?: string;
  readonly zoneinfo?: string;
}

export interface ClientError {
  readonly code: string;
  /** Stable server `error_description`, such as `organization_required`. Never a token. */
  readonly description?: string;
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
  /** Origins that may receive this audience's token when the audience is not that origin. */
  readonly allowedOrigins?: readonly string[];
  /** Bypass token leeway check and rotate the refresh token immediately. */
  readonly forceRefresh?: boolean;
  /**
   * With `forceRefresh`, after an API refused the token of this handle: refresh only while that token is still the one that
   * is held. Several calls that are refused together then cause one refresh.
   */
  readonly replaces?: Grant;
  /** Id of the organization that the caller means. The session of another one fails with `organization_changed`. */
  readonly organization?: string;
}

/**
 * Tokens for the current sign-in. Read this only when the page must show them.
 * {@link SessionSnapshot} never includes these values.
 */
/** Organization bound to this sign-in. Read from token claims. UserInfo does not carry it. */
export interface OrganizationClaims {
  readonly id: string;
  readonly name: string;
  readonly roles: readonly string[];
}

export interface TokenSet {
  readonly accessToken: string;
  readonly tokenType?: "Bearer" | "DPoP";
  readonly idToken?: string;
  readonly refreshToken?: string;
  /** Payload of the verified access token. */
  readonly accessClaims: Readonly<Record<string, unknown>>;
  /** Payload of the verified ID token. Empty when this sign-in has no ID token. */
  readonly idClaims: Readonly<Record<string, unknown>>;
  /** `org_id`, `org_name`, and `org_roles` from the ID token, or from the access token when the ID token has none. */
  readonly organization?: OrganizationClaims;
}

/** A handle for one audience. Call {@link Grant.fetch} instead of reading the token when you can. */
export interface Grant {
  readonly audience: string;
  readonly scope: string;
  readonly expiresAt: number;
  /** The organization that the token is for, as its claims name it. For display and comparison. */
  readonly organization?: { readonly id: string; readonly name?: string };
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
  readonly resource?: string | readonly string[];
  /** RFC 9396. Each object must include a string `type`. */
  readonly authorizationDetails?: readonly Record<string, unknown>[];
  /** JARM. `query.jwt` puts the authorization response in a signed `response` parameter. */
  readonly responseMode?: "query" | "query.jwt" | "fragment.jwt" | "form_post.jwt";
  /** Organization id or name. Sent as `organization`. 1 to 128 characters. */
  readonly organization?: string;
  /** Upstream identity-provider connection id. Sent as `connection`. */
  readonly connection?: string;
  /** User-database key. Sent as `database`. `default`, or 2 to 24 lower-case letters and digits. */
  readonly database?: string;
  /** OIDC display hint. Sent as `display`. */
  readonly display?: "page" | "popup" | "touch" | "wap";
  /** Previously issued ID token. Sent as `id_token_hint`. It is not logged. */
  readonly idTokenHint?: string;
  /** OIDC claims request, as JSON. Sent as `claims`. Sigilen enforces only the `acr` member. */
  readonly claims?: string;
  /** Cancels an in-flight {@link AuthClient.startLoginPopup} when aborted. */
  readonly signal?: AbortSignal;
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

/** Ask the user to sign in again for a wider scope or a stronger authentication context. */
export interface StepUpOptions {
  readonly scope?: string;
  readonly acrValues?: string;
  readonly maxAge?: number;
  /** Same-origin path to return to after the redirect. */
  readonly appState?: string;
  readonly resource?: string | readonly string[];
  /** Organization id or name for this sign-in. Switching organization starts a new sign-in. */
  readonly organization?: string;
  /** Upstream identity-provider connection id. */
  readonly connection?: string;
  /** User-database key. */
  readonly database?: string;
  /** OIDC claims request, as JSON. */
  readonly claims?: string;
}
