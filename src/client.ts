import { errors, type JWTVerifyGetKey } from "jose";
import { randomUrlToken } from "./base64url.js";
import { isAuthorizationCallback, withoutAuthorizationResponse } from "./callback.js";
import { browserRefreshLock, runLocked, type LockChain, type RefreshLock } from "./lock.js";
import { assertApplicationUrl, discoveryUrl, normalizeIssuer, parseMetadata, type AuthorizationServerMetadata } from "./discovery.js";
import { AuthError } from "./errors.js";
import { createCodeChallenge, createCodeVerifier } from "./pkce.js";
import { createDpopProof, deleteDpopKey, loadOrCreateDpopKey, publicKeyThumbprint } from "./dpop.js";
import {
  memoryTokenCache,
  memoryTransactionStorage,
  sessionTransactionStorage,
  type StoredAccessToken,
  type StoredSession,
  type TokenCache,
  type TransactionStorage,
} from "./storage.js";
import type { ClientEvent, Grant, GrantRequest, LoginOptions, LoginResult, LogoutOptions, SessionSnapshot, StepUp, TokenSet, User } from "./types.js";
import {
  accessTokenExpired,
  accessTokenHash,
  algorithmsFor,
  claimsOf,
  expiresAtFromToken,
  isJwks,
  localKeys,
  userInfoFromBody,
  verifyAuthorizationResponse,
  verifyIdToken,
  type VerifiedIdToken,
} from "./verify.js";

const TRANSACTION_TTL_MS = 600_000;
const JWKS_MAX_AGE_MS = 300_000;
const JWKS_COOLDOWN_MS = 30_000;
const REQUEST_TIMEOUT_MS = 10_000;
const MAX_TRANSACTIONS = 4;
const MAX_AUDIENCES = 8;
const SILENT_COOLDOWN_MS = 60_000;
const CLEAR_REFRESH = new Set(["invalid_grant", "invalid_client", "unauthorized_client"]);
const SILENT_ERRORS = new Set(["login_required", "consent_required", "interaction_required"]);

export interface AuthClientOptions {
  /** Tenant issuer, for example `https://acme.verifyx.example`. */
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri: string;
  /** Defaults to `openid profile email`. Include `offline_access` to receive a refresh token. */
  readonly scope?: string;
  /** RFC 8707 resource indicator. Repeated values request more than one audience. */
  readonly resource?: string | readonly string[];
  /**
   * Send the authorize request through PAR when discovery publishes the endpoint.
   * An issuer that requires PAR uses it even when this is omitted.
   */
  readonly par?: boolean;
  /**
   * Send DPoP proofs. When omitted, proofs are on only if discovery advertises
   * ES256 and this runtime can create a non-extractable key.
   */
  readonly dpop?: boolean;
  readonly transactionStorage?: TransactionStorage;
  readonly tokenCache?: TokenCache;
  /** Cross-tab lock. The browser uses the Web Locks API when this is omitted. */
  readonly refreshLock?: RefreshLock;
  readonly fetch?: typeof fetch;
  readonly navigate?: (url: string) => void;
  /** Replaces `window.open` for {@link AuthClient.startLoginPopup}. */
  readonly openWindow?: (url: string) => void;
  /** Replaces `window` for the popup reply. Tests dispatch `MessageEvent` here. */
  readonly messageTarget?: EventTarget;
  readonly now?: () => number;
  /** Refresh an access token this many seconds before it expires. Default 60. */
  readonly leewaySeconds?: number;
  /** Clock skew allowed while verifying JWTs. Default 30. */
  readonly clockSkewSeconds?: number;
  /**
   * When the tab becomes visible, focused, or online, refresh a token that is
   * inside the leeway. Default true in a browser. There is no background timer.
   */
  readonly refreshOnWake?: boolean;
  /**
   * Receives `{ event, code }` for sign-in, refresh, step-up, and sign-out.
   * The argument never contains a token, a code, or a verifier.
   */
  readonly onEvent?: (event: ClientEvent) => void;
}

export interface AuthClient {
  startLogin(options?: LoginOptions): Promise<void>;
  /**
   * Top-level `prompt=none` check. There is no hidden iframe. A second call
   * within 60 seconds throws `invalid_request`.
   */
  checkSession(): Promise<void>;
  /**
   * Open a sign-in window. The popup page posts `{ type: "authorization_response", url }`
   * to `window.opener`. A message from another origin is ignored.
   */
  startLoginPopup(options?: LoginOptions): Promise<LoginResult>;
  /**
   * Finish a redirect if this URL is an authorization response. Returns null on
   * an ordinary page load. Call it on every load, then render.
   */
  handleRedirect(callbackUrl?: string): Promise<LoginResult | null>;
  /**
   * Drop the local session when the issuer loads the front-channel logout URI
   * (`iss`, and `sid` when this session has one). An authorization callback
   * returns false. This does not navigate to the end-session endpoint.
   */
  handleFrontChannelLogout(pageUrl?: string): Promise<boolean>;
  finishLogin(callbackUrl?: string): Promise<LoginResult>;
  getGrant(request?: GrantRequest): Promise<Grant>;
  /**
   * The access token, ID token, and refresh token for this sign-in, plus the
   * claim sets. The snapshot still omits every token. Access claims are decoded
   * for display and are not a verification.
   */
  getTokens(): Promise<TokenSet>;
  /** False unless an unexpired access token for that audience contains this exact scope. Never calls the network. */
  hasScope(scope: string, request?: GrantRequest): boolean;
  fetchUser(): Promise<ReturnType<typeof userInfoFromBody>>;
  /**
   * Call an API with the access token. The URL must be on the resource origin,
   * or on the issuer when no resource is configured. A 401 refreshes once and
   * retries the API once. Pass `stepUp` to start an authorize redirect when the
   * retried call is a step-up challenge.
   */
  fetch(input: RequestInfo | URL, init?: RequestInit, request?: GrantRequest): Promise<Response>;
  logout(options?: LogoutOptions): Promise<void>;
  /** Drop listeners and the logout channel. Later calls throw `client_destroyed`. */
  destroy(): void;
  getSnapshot(): SessionSnapshot;
  /** Stable snapshot for server rendering. Always `loading`, with no user. */
  getServerSnapshot(): SessionSnapshot;
  subscribe(listener: () => void): () => void;
  whenReady(): Promise<void>;
}

interface Transaction {
  readonly state: string;
  readonly nonce: string;
  readonly codeVerifier: string;
  readonly redirectUri: string;
  readonly scope: string;
  readonly createdAt: number;
  readonly resources: readonly string[];
  readonly appState?: string;
  readonly maxAge?: number;
  readonly prompt?: LoginOptions["prompt"];
}

interface HeldToken {
  readonly audience: string;
  readonly token: string;
  readonly scope: string;
  readonly expiresAt: number;
  readonly tokenType: "Bearer" | "DPoP";
}

interface Session {
  readonly tokens: ReadonlyMap<string, HeldToken>;
  readonly refreshToken?: string;
  readonly idToken?: string;
  readonly user: User | null;
  readonly authTime?: number;
  readonly sid?: string;
  readonly resources: readonly string[];
  readonly requestedScope: string;
}

interface TokenResponse {
  readonly access_token: string;
  readonly token_type: string;
  readonly refresh_token?: string;
  readonly id_token?: string;
  readonly scope?: string;
  readonly expires_in?: number;
  readonly authorization_details?: readonly Record<string, unknown>[];
}

interface CallbackFields {
  readonly code?: string;
  readonly state?: string;
  readonly error?: string;
  readonly iss?: string;
}

const SERVER_SNAPSHOT: SessionSnapshot = Object.freeze({
  status: "loading",
  user: null,
  error: null,
});

/**
 * Use `appState` as a same-origin path. Anything else, including a protocol-relative
 * URL, becomes `fallback`.
 */
export function safeReturnTo(appState: string | undefined, fallback = "/"): string {
  return appState !== undefined && isAppPath(appState) ? appState : fallback;
}

export function createAuthClient(options: AuthClientOptions): AuthClient {
  rejectClientSecret(options);
  const issuer = normalizeIssuer(options.issuer);
  assertApplicationUrl(options.redirectUri, "redirectUri");
  assertClientId(options.clientId);
  const defaultScope = options.scope ?? "openid profile email";
  assertScope(defaultScope);
  const configuredResources = resolveResources(options.resource);
  const leewayMs = seconds(options.leewaySeconds, 60, 300, "leewaySeconds") * 1000;
  const clockSkewSeconds = seconds(options.clockSkewSeconds, 30, 120, "clockSkewSeconds");
  const fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
  const navigate = options.navigate ?? defaultNavigate;
  const now = options.now ?? Date.now;
  const transactions = options.transactionStorage ?? defaultTransactionStorage();
  const tokenCache = options.tokenCache ?? memoryTokenCache();
  const transactionKey = `verifyx.tx.${options.clientId}`;
  const silentKey = `verifyx.silent.${options.clientId}`;

  let session: Session = emptySession();
  let snapshot: SessionSnapshot = SERVER_SNAPSHOT;
  let destroyed = false;
  const listeners = new Set<() => void>();
  let metadataPromise: Promise<AuthorizationServerMetadata> | null = null;
  let jwksCache: { readonly keys: JWTVerifyGetKey; readonly at: number } | null = null;
  let lastForcedJwks = 0;
  const chain: LockChain = { current: Promise.resolve() };
  const refreshLock = options.refreshLock ?? browserRefreshLock();
  const lockName = `verifyx:${encodeURIComponent(options.clientId)}`;
  const nonces = new Map<string, string>();
  let dpopChoice: boolean | undefined;
  let dpopKeyPromise: Promise<CryptoKeyPair> | null = null;
  let memorySilentAt = 0;
  let popupCleanup: (() => void) | undefined;
  let wake: ((event: Event) => void) | undefined;
  const logoutChannel = openLogoutChannel();

  const ready = restore();
  if (options.refreshOnWake !== false) attachWakeRefresh();

  return {
    startLogin: (login) => begin(login ?? {}, navigate),
    checkSession,
    startLoginPopup,
    handleRedirect,
    handleFrontChannelLogout,
    finishLogin,
    getGrant,
    getTokens,
    hasScope,
    fetchUser,
    fetch: fetchApi,
    logout,
    destroy,
    getSnapshot: () => {
      assertLive();
      return snapshot;
    },
    getServerSnapshot: () => SERVER_SNAPSHOT,
    subscribe(listener) {
      assertLive();
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    whenReady: async () => {
      assertLive();
      await ready;
      assertLive();
    },
  };

  function emptySession(): Session {
    return { tokens: new Map(), user: null, resources: [], requestedScope: defaultScope };
  }

  function assertLive(): void {
    if (destroyed) throw new AuthError("client_destroyed", "This client has been destroyed.");
  }

  async function begin(login: LoginOptions, go: (url: string) => void): Promise<void> {
    assertLive();
    await ready;
    assertLive();
    const url = await authorizationUrl(login);
    go(url);
  }

  async function checkSession(): Promise<void> {
    assertLive();
    if (now() - readSilent() < SILENT_COOLDOWN_MS) {
      throw new AuthError("invalid_request", "A silent session check already ran.");
    }
    writeSilent(now());
    await begin({ prompt: "none" }, navigate);
  }

  async function startLoginPopup(login: LoginOptions = {}): Promise<LoginResult> {
    assertLive();
    await ready;
    assertLive();
    const url = await authorizationUrl(login);
    const open = options.openWindow ?? defaultOpen;
    open(url);
    return waitForPopup();
  }

  async function authorizationUrl(login: LoginOptions): Promise<string> {
    if (login.idTokenHint !== undefined) assertIdTokenHint(login.idTokenHint);
    if (login.claims !== undefined) encodeClaims(login.claims);
    const metadata = await loadMetadata();
    if (metadata.codeChallengeMethods.length > 0 && !metadata.codeChallengeMethods.includes("S256")) {
      throw new AuthError("invalid_request", "This issuer does not support S256 PKCE.");
    }
    if (metadata.grantTypes.length > 0 && !metadata.grantTypes.includes("authorization_code")) {
      throw new AuthError("invalid_request", "This issuer does not support the authorization code grant.");
    }
    const scope = login.scope ?? defaultScope;
    const requested = login.resource !== undefined ? resolveResources(login.resource) : configuredResources;
    const resources = scope.split(" ").includes("openid") && requested.length > 0 && !requested.includes(issuer) ? [...requested, issuer] : requested;
    assertScope(scope);
    if (login.appState !== undefined) assertAppState(login.appState, options.redirectUri);
    if (login.loginHint !== undefined && (login.loginHint.length === 0 || login.loginHint.length > 320)) {
      throw new AuthError("invalid_request", "loginHint must be 1 to 320 characters.");
    }
    if (login.maxAge !== undefined && (!Number.isInteger(login.maxAge) || login.maxAge < 0)) {
      throw new AuthError("invalid_request", "maxAge must be a non-negative integer.");
    }
    const details = login.authorizationDetails === undefined ? undefined : encodeAuthorizationDetails(login.authorizationDetails);
    const codeVerifier = createCodeVerifier();
    const transaction: Transaction = {
      state: randomUrlToken(),
      nonce: randomUrlToken(),
      codeVerifier,
      redirectUri: options.redirectUri,
      scope,
      createdAt: now(),
      resources,
      ...(login.appState !== undefined ? { appState: login.appState } : {}),
      ...(login.maxAge !== undefined ? { maxAge: login.maxAge } : {}),
      ...(login.prompt !== undefined ? { prompt: login.prompt } : {}),
    };
    await saveTransaction(transaction);
    const params = new URLSearchParams();
    params.set("response_type", "code");
    params.set("client_id", options.clientId);
    params.set("redirect_uri", options.redirectUri);
    params.set("scope", scope);
    params.set("state", transaction.state);
    params.set("code_challenge", await createCodeChallenge(codeVerifier));
    params.set("code_challenge_method", "S256");
    if (scope.split(" ").includes("openid")) params.set("nonce", transaction.nonce);
    for (const resource of resources) params.append("resource", resource);
    if (login.loginHint !== undefined) params.set("login_hint", login.loginHint);
    if (login.prompt !== undefined) params.set("prompt", login.prompt);
    if (login.maxAge !== undefined) params.set("max_age", String(login.maxAge));
    if (login.uiLocales !== undefined) params.set("ui_locales", assertLanguageTags(login.uiLocales));
    if (login.acrValues !== undefined) params.set("acr_values", assertAcrValues(login.acrValues));
    const hint = login.idTokenHint ?? (login.prompt === "none" ? session.idToken : undefined);
    if (hint !== undefined) params.set("id_token_hint", assertIdTokenHint(hint));
    if (login.claims !== undefined) params.set("claims", encodeClaims(login.claims));
    if (login.responseMode !== undefined) params.set("response_mode", login.responseMode);
    if (details !== undefined) params.set("authorization_details", details);
    if (await useDpop(metadata)) params.set("dpop_jkt", await publicKeyThumbprint(await dpopKey()));
    const usePar = metadata.pushedAuthorizationRequestEndpoint !== undefined && (metadata.requirePushedAuthorizationRequests || options.par === true);
    if (metadata.requirePushedAuthorizationRequests && metadata.pushedAuthorizationRequestEndpoint === undefined) {
      throw new AuthError("par_required", "This issuer requires a pushed authorization request, and discovery did not publish the endpoint.");
    }
    if (options.par === true && metadata.pushedAuthorizationRequestEndpoint === undefined) {
      throw new AuthError("par_required", "This issuer does not publish a pushed authorization request endpoint.");
    }
    let href: string;
    if (usePar && metadata.pushedAuthorizationRequestEndpoint !== undefined) {
      const pushed = await pushAuthorization(metadata.pushedAuthorizationRequestEndpoint, params);
      const url = new URL(metadata.authorizationEndpoint);
      url.searchParams.set("client_id", options.clientId);
      url.searchParams.set("request_uri", pushed);
      href = url.href;
    } else {
      const url = new URL(metadata.authorizationEndpoint);
      params.forEach((value, key) => url.searchParams.append(key, value));
      href = url.href;
    }
    emit("login_started");
    return href;
  }

  async function pushAuthorization(endpoint: string, params: URLSearchParams): Promise<string> {
    const response = await postForm(endpoint, params);
    const payload = await readJson(response);
    if (response.status !== 200 && response.status !== 201) {
      const code = isRecord(payload) ? tokenErrorCode(payload["error"]) : "token_request_failed";
      throw new AuthError(code, "The pushed authorization request failed.", { description: descriptionOf(payload) });
    }
    if (!isRecord(payload) || typeof payload["request_uri"] !== "string" || !payload["request_uri"].startsWith("urn:ietf:params:oauth:request_uri:")) {
      throw new AuthError("invalid_request", "The pushed authorization response did not include a request URI.");
    }
    const expiresIn = payload["expires_in"];
    if (typeof expiresIn !== "number" || !Number.isFinite(expiresIn) || expiresIn <= 0) {
      throw new AuthError("invalid_request", "The pushed authorization response expiry was not a positive number.");
    }
    return payload["request_uri"];
  }

  async function handleFrontChannelLogout(pageUrl?: string): Promise<boolean> {
    assertLive();
    await ready;
    assertLive();
    const raw = pageUrl ?? currentBrowserUrl();
    if (raw === null) {
      throw new AuthError("invalid_request", "Pass the page URL to handleFrontChannelLogout() outside a browser.");
    }
    let url: URL;
    try {
      url = new URL(raw);
    } catch (error) {
      throw new AuthError("invalid_request", "The logout URL is not absolute.", { cause: error });
    }
    const iss = boundedParam(url, "iss", 512);
    if (
      iss === undefined ||
      boundedParam(url, "code", 2048) !== undefined ||
      boundedParam(url, "state", 256) !== undefined ||
      boundedParam(url, "error", 64) !== undefined
    ) {
      return false;
    }
    if (iss !== issuer) throw new AuthError("invalid_request", "The logout request named a different issuer.");
    const sid = boundedParam(url, "sid", 128);
    if (sid !== undefined && /[\u0000-\u001f\u007f\s]/.test(sid)) {
      throw new AuthError("invalid_request", "The logout session id was not accepted.");
    }
    const hasSession = session.tokens.size > 0 || session.refreshToken !== undefined;
    if (sid !== undefined && session.sid !== sid && (session.sid !== undefined || hasSession)) return false;
    if (!hasSession) return true;
    const refreshToken = session.refreshToken;
    session = emptySession();
    await tokenCache.clear();
    publish(null);
    logoutChannel?.postMessage({ type: "logout" });
    const metadata = await loadMetadata().catch(() => null);
    if (metadata?.revocationEndpoint !== undefined && refreshToken !== undefined) {
      const body = new URLSearchParams({
        token: refreshToken,
        token_type_hint: "refresh_token",
        client_id: options.clientId,
      });
      await postForm(metadata.revocationEndpoint, body).catch(() => undefined);
    }
    if (dpopChoice === true) {
      dpopKeyPromise = null;
      await deleteDpopKey(options.clientId).catch(() => undefined);
    }
    emit("frontchannel_logout");
    return true;
  }

  async function handleRedirect(callbackUrl?: string): Promise<LoginResult | null> {
    assertLive();
    const url = callbackUrl ?? currentBrowserUrl();
    if (url === null || !isAuthorizationCallback(url)) return null;
    return finishLogin(url);
  }

  async function finishLogin(callbackUrl?: string): Promise<LoginResult> {
    assertLive();
    await ready;
    assertLive();
    const raw = callbackUrl ?? currentLocation();
    clearCurrentAuthorizationResponse(raw);
    const callback = await readCallback(raw);
    if (callback.error !== undefined) {
      const code = oauthCode(callback.error);
      const pending = callback.state === undefined ? undefined : (await readTransactions()).find((item) => item.state === callback.state);
      if (pending?.prompt === "none" && SILENT_ERRORS.has(code)) {
        await deleteTransaction(pending.state);
        publish(null);
        return { snapshot, silent: true };
      }
      if (callback.state !== undefined) await deleteTransaction(callback.state);
      publish(code);
      emit("login_failed", code);
      throw new AuthError(code, "Sign-in was not completed.");
    }
    if (callback.code === undefined || callback.state === undefined) {
      throw new AuthError("invalid_request", "The sign-in redirect did not include a code and state.");
    }
    const metadata = await loadMetadata();
    let transaction: Transaction;
    let details: readonly Record<string, unknown>[] | undefined;
    try {
      const completed = await exclusive(async () => {
        const found = await takeTransaction(callback.state as string);
        if (found === null) {
          throw new AuthError("invalid_state", "The sign-in state does not match a request from this client.");
        }
        if ((metadata.issParameterSupported || callback.iss !== undefined) && callback.iss !== metadata.issuer) {
          throw new AuthError("invalid_request", "The sign-in redirect named a different issuer.");
        }
        const echoed = await completeLogin(metadata, found, callback.code as string);
        return { found, echoed };
      });
      transaction = completed.found;
      details = completed.echoed;
    } catch (error) {
      const code = error instanceof AuthError ? error.code : "invalid_token";
      publish(code);
      emit("login_failed", code);
      throw error;
    }
    publish(null);
    emit("login_completed");
    const appState = returnableAppState(transaction.appState);
    return {
      snapshot,
      ...(appState !== undefined ? { appState } : {}),
      ...(details !== undefined ? { authorizationDetails: details } : {}),
    };
  }

  function returnableAppState(value: string | undefined): string | undefined {
    if (value === undefined) return undefined;
    try {
      assertAppState(value, options.redirectUri);
      return value;
    } catch {
      return undefined;
    }
  }

  async function getGrant(request: GrantRequest = {}): Promise<Grant> {
    assertLive();
    await ready;
    assertLive();
    if (request.resource !== undefined) assertResource(request.resource);
    if (request.scope !== undefined) assertScope(request.scope);
    return exclusive(async () => {
      try {
        await ensureGrant(request.resource);
      } catch (error) {
        if (request.stepUp !== undefined && error instanceof AuthError && error.code === "interaction_required") {
          await redirectForStepUp(request, undefined);
        }
        throw error;
      }
      const audience = request.resource ?? session.resources[0] ?? issuer;
      const held = session.tokens.get(audience);
      if (held === undefined) {
        if (request.stepUp !== undefined) await redirectForStepUp(request, undefined);
        throw new AuthError("interaction_required", "Sign in again to continue.");
      }
      if (request.scope !== undefined && !scopeCovers(held.scope, request.scope)) {
        if (request.stepUp !== undefined) {
          await redirectForStepUp(request, undefined);
          throw new AuthError("interaction_required", "Sign in again to grant the requested scope.");
        }
        throw new AuthError("insufficient_scope", "The access token does not include the requested scope.");
      }
      return asGrant(audience, request.allowedOrigins);
    });
  }

  async function getTokens(): Promise<TokenSet> {
    assertLive();
    await ready;
    assertLive();
    return exclusive(async () => {
      await ensureGrant(undefined);
      const audience = session.resources[0] ?? issuer;
      const held = session.tokens.get(audience);
      if (held === undefined) throw new AuthError("interaction_required", "Sign in again to continue.");
      const idToken = session.idToken;
      return {
        accessToken: held.token,
        accessClaims: claimsOf(held.token),
        idClaims: idToken === undefined ? {} : claimsOf(idToken),
        ...(idToken !== undefined ? { idToken } : {}),
        ...(session.refreshToken !== undefined ? { refreshToken: session.refreshToken } : {}),
      };
    });
  }

  function hasScope(scope: string, request: GrantRequest = {}): boolean {
    if (destroyed) return false;
    const audience = request.resource ?? session.resources[0] ?? issuer;
    const held = session.tokens.get(audience);
    if (held === undefined || held.expiresAt <= now()) return false;
    if (request.resource !== undefined && held.audience !== request.resource) return false;
    return scope.length > 0 && !scope.includes(" ") && scopeCovers(held.scope, scope);
  }

  async function fetchApi(input: RequestInfo | URL, init?: RequestInit, request?: GrantRequest): Promise<Response> {
    assertLive();
    const url = requestUrl(input);
    const resource = apiResourceFor(url);
    if (request?.resource !== undefined && request.resource !== resource) {
      throw new AuthError("invalid_target", "The access token is not for the requested resource.");
    }
    const first = await callApi(url, init, resource);
    if (first.status === 401 && request?.stepUp !== undefined) await maybeStepUp(first, request);
    if (first.status !== 401 || session.refreshToken === undefined) return first;
    await exclusive(async () => {
      await ensureGrant(resource, true);
    });
    const second = await callApi(url, init, resource);
    if (second.status === 401 && request?.stepUp !== undefined) await maybeStepUp(second, request);
    return second;
  }

  async function callApi(url: string, init: RequestInit | undefined, resource: string | undefined): Promise<Response> {
    const grant = await getGrant(resource === undefined ? {} : { resource });
    return grant.fetch(url, init);
  }

  function apiResourceFor(url: string): string | undefined {
    assertApplicationUrl(url, "API");
    const target = new URL(url);
    const resources = session.resources.length > 0 ? session.resources : configuredResources;
    if (resources.length > 0) {
      const match = resources.find((item) => new URL(item).origin === target.origin);
      if (match === undefined) throw new AuthError("invalid_target", "This access token is not for that API.");
      return match;
    }
    if (target.origin !== new URL(issuer).origin) {
      throw new AuthError("invalid_target", "Set a resource before calling an API on another origin.");
    }
    return undefined;
  }

  async function fetchUser() {
    assertLive();
    const metadata = await loadMetadata();
    if (metadata.userinfoEndpoint === undefined) {
      throw new AuthError("userinfo_failed", "This issuer does not publish a userinfo endpoint.");
    }
    const grant = await getGrant({ resource: metadata.issuer });
    const response = await grant.fetch(metadata.userinfoEndpoint, { method: "GET" });
    if (response.status === 401) throw new AuthError("invalid_token", "The user info request was rejected.");
    if (response.status !== 200) throw new AuthError("userinfo_failed", "The user info request failed.");
    let body: unknown;
    try {
      body = await response.json();
    } catch (error) {
      throw new AuthError("userinfo_failed", "The user info response was not JSON.", { cause: error });
    }
    return userInfoFromBody(body, session.user?.sub);
  }

  async function logout(logoutOptions: LogoutOptions = {}): Promise<void> {
    assertLive();
    await ready;
    if (logoutOptions.returnTo !== undefined) assertApplicationUrl(logoutOptions.returnTo, "returnTo");
    const refreshToken = session.refreshToken;
    const idToken = session.idToken;
    session = emptySession();
    await tokenCache.clear();
    publish(null);
    logoutChannel?.postMessage({ type: "logout" });
    const metadata = await loadMetadata().catch(() => null);
    if (metadata?.revocationEndpoint !== undefined && refreshToken !== undefined) {
      const body = new URLSearchParams({
        token: refreshToken,
        token_type_hint: "refresh_token",
        client_id: options.clientId,
      });
      await postForm(metadata.revocationEndpoint, body).catch(() => undefined);
    }
    if (dpopChoice === true) {
      dpopKeyPromise = null;
      await deleteDpopKey(options.clientId).catch(() => undefined);
    }
    emit("logout");
    if (metadata?.endSessionEndpoint !== undefined) {
      const url = new URL(metadata.endSessionEndpoint);
      url.searchParams.set("client_id", options.clientId);
      if (idToken !== undefined) url.searchParams.set("id_token_hint", idToken);
      if (logoutOptions.returnTo !== undefined) url.searchParams.set("post_logout_redirect_uri", logoutOptions.returnTo);
      navigate(url.href);
    }
  }

  function destroy(): void {
    if (destroyed) return;
    destroyed = true;
    popupCleanup?.();
    if (wake !== undefined && typeof document !== "undefined" && typeof window !== "undefined") {
      document.removeEventListener("visibilitychange", wake);
      window.removeEventListener("focus", wake);
      window.removeEventListener("online", wake);
    }
    logoutChannel?.close();
    listeners.clear();
  }

  async function completeLogin(metadata: AuthorizationServerMetadata, transaction: Transaction, code: string): Promise<readonly Record<string, unknown>[] | undefined> {
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: transaction.redirectUri,
      client_id: options.clientId,
      code_verifier: transaction.codeVerifier,
    });
    for (const resource of transaction.resources) body.append("resource", resource);
    session = { ...session, resources: transaction.resources, requestedScope: transaction.scope };
    const tokens = await requestToken(metadata, body);
    const audiences = transaction.resources.length > 0 ? transaction.resources : [metadata.issuer];
    await acceptTokens(metadata, tokens, {
      audiences,
      requestedScope: transaction.scope,
      nonce: transaction.scope.split(" ").includes("openid") ? transaction.nonce : undefined,
      requireIdToken: transaction.scope.split(" ").includes("openid"),
      ...(transaction.maxAge !== undefined ? { maxAge: transaction.maxAge } : {}),
    });
    return tokens.authorization_details;
  }

  async function ensureGrant(resource: string | undefined, renew = false): Promise<void> {
    const metadata = await loadMetadata();
    // The value read before this lock can be stale. A shared cache returns the latest write.
    await reconcile(metadata.issuer);
    if (resource !== undefined && !audienceAllowed(resource, metadata.issuer)) {
      throw new AuthError("invalid_target", "The access token is not for the requested resource.");
    }
    const audience = resource ?? session.resources[0] ?? metadata.issuer;
    const held = session.tokens.get(audience);
    if (!renew && held !== undefined && held.expiresAt - leewayMs > now()) return;
    if (session.refreshToken === undefined) {
      if (held !== undefined && held.expiresAt > now()) return;
      throw new AuthError("interaction_required", "Sign in again to continue.");
    }
    const body = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: session.refreshToken,
      client_id: options.clientId,
    });
    if (session.resources.length > 0) body.set("resource", audience);
    let tokens: TokenResponse;
    try {
      // One attempt. If the server rotated the token and this response was lost,
      // the next refresh presents the old token, receives invalid_grant, and the session is cleared then.
      tokens = await requestToken(metadata, body);
    } catch (error) {
      if (error instanceof AuthError && CLEAR_REFRESH.has(error.code)) forgetSession();
      if (error instanceof AuthError) emit("refresh_failed", error.code);
      throw error;
    }
    if (tokens.refresh_token === undefined) {
      forgetSession();
      throw new AuthError("invalid_grant", "The authorization server did not rotate the refresh token.");
    }
    await acceptTokens(metadata, tokens, {
      audiences: [audience],
      requestedScope: held?.scope ?? session.requestedScope,
      requireIdToken: false,
    });
    emit("refresh_succeeded");
  }

  function audienceAllowed(resource: string, issuerUrl: string): boolean {
    if (session.resources.length === 0) return resource === issuerUrl;
    return session.resources.includes(resource);
  }

  async function acceptTokens(
    metadata: AuthorizationServerMetadata,
    tokens: TokenResponse,
    expected: {
      readonly audiences: readonly string[];
      readonly requestedScope: string;
      readonly nonce?: string;
      readonly requireIdToken: boolean;
      readonly maxAge?: number;
    },
  ): Promise<void> {
    const tokenType = assertTokenType(tokens.token_type, await useDpop(metadata));
    const receivedAt = now();
    const expiresAt = typeof tokens.expires_in === "number" ? receivedAt + tokens.expires_in * 1000 : (expiresAtFromToken(tokens.access_token) ?? receivedAt);
    const existing = session.tokens.get(expected.audiences[0] ?? "");
    const scope = tokens.scope ?? existing?.scope ?? expected.requestedScope;
    let user = session.user;
    let idToken = session.idToken;
    let authTime = session.authTime;
    let sid = session.sid;
    if (tokens.id_token !== undefined) {
      const verified = await verifyWithRotation(metadata, (keys) => verifyId(tokens.id_token as string, keys, metadata, expected.nonce));
      if (verified.accessTokenHash !== undefined && !verified.algorithm.startsWith("ML-DSA")) {
        const actual = await accessTokenHash(tokens.access_token, verified.algorithm);
        if (actual !== verified.accessTokenHash) {
          throw new AuthError("invalid_token", "The ID token is not bound to this access token.");
        }
      }
      if (!expected.requireIdToken && session.user !== null && continuesSession(session.user, session.authTime, verified) === false) {
        if (tokens.refresh_token !== undefined) {
          session = { ...session, refreshToken: tokens.refresh_token };
          await persist();
        }
        throw new AuthError("invalid_token", "The refreshed ID token does not continue this session.");
      }
      if (expected.maxAge !== undefined) assertAuthAge(verified.authTime, expected.maxAge, now(), clockSkewSeconds);
      user = verified.user;
      idToken = verified.token;
      authTime = verified.authTime ?? authTime;
      if (verified.sid !== undefined) sid = verified.sid;
    } else if (expected.requireIdToken) {
      throw new AuthError("invalid_token", "The token response did not include an ID token.");
    }
    const next = new Map(session.tokens);
    const held: HeldToken = {
      audience: "",
      token: tokens.access_token,
      scope,
      expiresAt,
      tokenType,
    };
    for (const audience of expected.audiences) next.set(audience, { ...held, audience });
    const refreshToken = tokens.refresh_token ?? session.refreshToken;
    session = {
      tokens: next,
      user,
      resources: session.resources,
      requestedScope: session.requestedScope,
      ...(refreshToken !== undefined ? { refreshToken } : {}),
      ...(idToken !== undefined ? { idToken } : {}),
      ...(authTime !== undefined ? { authTime } : {}),
      ...(sid !== undefined ? { sid } : {}),
    };
    await persist();
    publish(null);
  }

  function continuesSession(user: User, authTime: number | undefined, verified: VerifiedIdToken): boolean {
    if (verified.subject !== user.sub) return false;
    if (authTime !== undefined && verified.authTime !== undefined && authTime !== verified.authTime) return false;
    return true;
  }

  async function verifyId(token: string, keys: JWTVerifyGetKey, metadata: AuthorizationServerMetadata, nonce: string | undefined) {
    return verifyIdToken(token, keys, {
      issuer: metadata.issuer,
      clientId: options.clientId,
      now: new Date(now()),
      clockSkewSeconds,
      algorithms: algorithmsFor(metadata.idTokenSigningAlgs),
      ...(nonce !== undefined ? { nonce } : {}),
    });
  }

  async function verifyWithRotation<T>(metadata: AuthorizationServerMetadata, run: (keys: JWTVerifyGetKey) => Promise<T>): Promise<T> {
    try {
      return await run(await signingKeys(metadata, false));
    } catch (error) {
      if (!(error instanceof errors.JWKSNoMatchingKey)) throw error;
      try {
        return await run(await signingKeys(metadata, true));
      } catch (again) {
        if (again instanceof errors.JWKSNoMatchingKey) {
          throw new AuthError("invalid_token", "The signing key was not found.", { cause: again });
        }
        throw again;
      }
    }
  }

  async function restore(): Promise<void> {
    try {
      const peek = await tokenCache.read();
      if (peek !== null) await exclusive(() => restoreLocked());
    } catch (error) {
      session = emptySession();
      if (!isTransient(error)) await Promise.resolve(tokenCache.clear()).catch(() => undefined);
      publish(error instanceof AuthError ? error.code : "network_error");
      return;
    }
    publish(null);
  }

  async function restoreLocked(): Promise<void> {
    const metadata = await loadMetadata();
    const stored = await tokenCache.read();
    if (stored === null) {
      session = emptySession();
      return;
    }
    adopt(stored, metadata.issuer);
    const audience = session.resources[0] ?? metadata.issuer;
    const held = session.tokens.get(audience);
    const fresh = held !== undefined && held.expiresAt - leewayMs > now();
    if (!fresh && session.refreshToken !== undefined) {
      await ensureGrant(session.resources.length > 0 ? audience : undefined);
    }
    if (session.user === null && session.idToken !== undefined) {
      const verified = await verifyWithRotation(metadata, (keys) => verifyId(session.idToken as string, keys, metadata, undefined));
      session = {
        ...session,
        user: verified.user,
        ...(verified.authTime !== undefined ? { authTime: verified.authTime } : {}),
        ...(verified.sid !== undefined ? { sid: verified.sid } : {}),
      };
    }
  }

  async function reconcile(issuerUrl: string): Promise<void> {
    const stored = await tokenCache.read();
    if (stored === null) {
      if (session.refreshToken !== undefined || session.tokens.size > 0) session = emptySession();
      return;
    }
    if (stored.refreshToken !== session.refreshToken || session.tokens.size === 0) adopt(stored, issuerUrl);
  }

  function adopt(stored: StoredSession, issuerUrl: string): void {
    const resources = stored.resources ?? (stored.resource !== undefined ? [stored.resource] : session.resources);
    const tokens = new Map<string, HeldToken>();
    if (stored.tokens !== undefined && stored.tokens.length > 0) {
      for (const item of stored.tokens.slice(0, MAX_AUDIENCES)) tokens.set(item.audience, heldFromStored(item));
    } else if (stored.accessToken !== undefined) {
      const audience = stored.resource ?? issuerUrl;
      const live = stored.expiresAt !== undefined ? stored.expiresAt > now() : !accessTokenExpired(stored.accessToken, now(), clockSkewSeconds);
      const expiresAt = live ? (stored.expiresAt ?? expiresAtFromToken(stored.accessToken) ?? 0) : 0;
      tokens.set(audience, {
        audience,
        token: stored.accessToken,
        scope: stored.scope ?? "",
        expiresAt,
        tokenType: "Bearer",
      });
    }
    const sameUser = session.user !== null && session.idToken !== undefined && session.idToken === stored.idToken;
    session = {
      tokens,
      user: sameUser ? session.user : null,
      resources,
      requestedScope: stored.scope ?? session.requestedScope,
      ...(stored.refreshToken !== undefined ? { refreshToken: stored.refreshToken } : {}),
      ...(stored.idToken !== undefined ? { idToken: stored.idToken } : {}),
      ...(stored.authTime !== undefined ? { authTime: stored.authTime } : sameUser && session.authTime !== undefined ? { authTime: session.authTime } : {}),
      ...(stored.sid !== undefined ? { sid: stored.sid } : sameUser && session.sid !== undefined ? { sid: session.sid } : {}),
    };
  }

  function asGrant(audience: string, allowedOrigins: readonly string[] | undefined): Grant {
    const held = session.tokens.get(audience);
    if (held === undefined) throw new AuthError("interaction_required", "Sign in again to continue.");
    return {
      audience,
      scope: held.scope,
      expiresAt: held.expiresAt,
      accessToken: () => tokenFor(audience),
      fetch: (input, init) => fetchWithGrant(input, init, audience, allowedOrigins),
    };
  }

  async function tokenFor(audience: string): Promise<string> {
    return exclusive(async () => {
      await ensureGrant(session.resources.length > 0 ? audience : undefined);
      const held = session.tokens.get(audience);
      if (held === undefined || held.audience !== audience) {
        throw new AuthError("invalid_target", "The access token is not for the requested resource.");
      }
      return held.token;
    });
  }

  async function fetchWithGrant(input: RequestInfo | URL, init: RequestInit | undefined, audience: string, allowedOrigins: readonly string[] | undefined): Promise<Response> {
    const url = requestUrl(input);
    assertGrantOrigin(url, audience, allowedOrigins);
    const token = await tokenFor(audience);
    const held = session.tokens.get(audience);
    const scheme = held?.tokenType === "DPoP" ? "DPoP" : "Bearer";
    const headers = mergedHeaders(input, init);
    headers.set("authorization", `${scheme} ${token}`);
    const method = init?.method ?? (typeof Request !== "undefined" && input instanceof Request ? input.method : "GET");
    const metadata = await loadMetadata();
    if (await useDpop(metadata)) {
      headers.set("DPoP", await createDpopProof(await dpopKey(), { method, url, accessToken: token, nonce: nonceFor(url) }));
    }
    let response = await fetchImpl(input, { ...init, headers, redirect: init?.redirect ?? "manual" });
    rememberNonce(url, response);
    if ((await useDpop(metadata)) && (await nonceChallenge(response))) {
      const nonce = response.headers.get("dpop-nonce");
      if (nonce !== null && nonce.length > 0) {
        nonces.set(new URL(url).origin, nonce);
        headers.set("DPoP", await createDpopProof(await dpopKey(), { method, url, accessToken: token, nonce }));
        response = await fetchImpl(input, { ...init, headers, redirect: init?.redirect ?? "manual" });
        rememberNonce(url, response);
      }
    }
    return response;
  }

  function assertGrantOrigin(url: string, audience: string, allowedOrigins: readonly string[] | undefined): void {
    let target: URL;
    try {
      target = new URL(url);
    } catch {
      throw new AuthError("invalid_target", "The API URL is not absolute.");
    }
    const allowed = new Set<string>([new URL(issuer).origin]);
    if (URL.canParse(audience)) allowed.add(new URL(audience).origin);
    for (const origin of allowedOrigins ?? []) {
      if (!URL.canParse(origin)) throw new AuthError("invalid_target", "allowedOrigins must be absolute URLs.");
      allowed.add(new URL(origin).origin);
    }
    if (!allowed.has(target.origin)) throw new AuthError("invalid_target", "This access token is not for that API.");
  }

  async function loadMetadata(): Promise<AuthorizationServerMetadata> {
    metadataPromise ??= fetchMetadata();
    try {
      return await metadataPromise;
    } catch (error) {
      metadataPromise = null;
      throw error;
    }
  }

  async function fetchMetadata(): Promise<AuthorizationServerMetadata> {
    const response = await request(discoveryUrl(issuer), { method: "GET", headers: { accept: "application/json" } });
    if (response.status !== 200) throw new AuthError("discovery_failed", "The discovery document could not be loaded.");
    return parseMetadata(await readJson(response), issuer);
  }

  async function signingKeys(metadata: AuthorizationServerMetadata, force: boolean): Promise<JWTVerifyGetKey> {
    if (force) {
      if (now() - lastForcedJwks < JWKS_COOLDOWN_MS) {
        throw new AuthError("invalid_token", "The signing key was not found.");
      }
      lastForcedJwks = now();
    } else if (jwksCache !== null && now() - jwksCache.at < JWKS_MAX_AGE_MS) {
      return jwksCache.keys;
    }
    const response = await request(metadata.jwksUri, { method: "GET", headers: { accept: "application/json" } });
    if (response.status !== 200) throw new AuthError("jwks_unavailable", "The issuer signing keys could not be loaded.");
    const body = await readJson(response);
    if (!isJwks(body)) throw new AuthError("jwks_unavailable", "The issuer signing keys could not be loaded.");
    const keys = localKeys(body);
    jwksCache = { keys, at: now() };
    return keys;
  }

  async function requestToken(metadata: AuthorizationServerMetadata, body: URLSearchParams): Promise<TokenResponse> {
    const response = await postForm(metadata.tokenEndpoint, body);
    const payload = await readJson(response);
    if (response.status !== 200) {
      const code = isRecord(payload) ? tokenErrorCode(payload["error"]) : "token_request_failed";
      throw new AuthError(code, "The token request failed.", { description: descriptionOf(payload) });
    }
    if (!isRecord(payload) || typeof payload["access_token"] !== "string") {
      throw new AuthError("invalid_token", "The token response did not include an access token.");
    }
    const tokenType = payload["token_type"];
    if (typeof tokenType !== "string" || tokenType.length === 0) {
      throw new AuthError("invalid_token", "The token response did not include a token type.");
    }
    const expiresIn = payload["expires_in"];
    if (expiresIn !== undefined && (typeof expiresIn !== "number" || !Number.isFinite(expiresIn) || expiresIn < 0)) {
      throw new AuthError("invalid_token", "The token response expiry was not a number.");
    }
    const scope = payload["scope"];
    if (scope !== undefined && typeof scope !== "string") {
      throw new AuthError("invalid_token", "The token response scope was not a string.");
    }
    return {
      access_token: payload["access_token"],
      token_type: tokenType,
      ...(typeof payload["refresh_token"] === "string" ? { refresh_token: payload["refresh_token"] } : {}),
      ...(typeof payload["id_token"] === "string" ? { id_token: payload["id_token"] } : {}),
      ...(typeof scope === "string" ? { scope } : {}),
      ...(typeof expiresIn === "number" ? { expires_in: expiresIn } : {}),
      ...(payload["authorization_details"] !== undefined ? { authorization_details: authorizationDetailsFrom(payload["authorization_details"]) } : {}),
    };
  }

  async function postForm(url: string, body: URLSearchParams): Promise<Response> {
    const headers = new Headers({ "content-type": "application/x-www-form-urlencoded", accept: "application/json" });
    const metadata = metadataPromise === null ? null : await loadMetadata();
    const dpop = metadata !== null && (await useDpop(metadata));
    if (dpop) {
      headers.set("DPoP", await createDpopProof(await dpopKey(), { method: "POST", url, nonce: nonceFor(url) }));
    }
    let response = await request(url, { method: "POST", headers, body });
    rememberNonce(url, response);
    if (dpop && (await nonceChallenge(response))) {
      const nonce = response.headers.get("dpop-nonce");
      if (nonce !== null && nonce.length > 0) {
        nonces.set(new URL(url).origin, nonce);
        headers.set("DPoP", await createDpopProof(await dpopKey(), { method: "POST", url, nonce }));
        response = await request(url, { method: "POST", headers, body });
        rememberNonce(url, response);
      }
    }
    return response;
  }

  async function request(url: string, init: RequestInit): Promise<Response> {
    try {
      return await fetchImpl(url, { ...init, redirect: "manual", signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
    } catch (error) {
      throw new AuthError("network_error", "The authorization server could not be reached.", { cause: error });
    }
  }

  async function useDpop(metadata: AuthorizationServerMetadata): Promise<boolean> {
    if (options.dpop === false) return false;
    if (dpopChoice !== undefined) return dpopChoice;
    const advertised = metadata.dpopSigningAlgs.includes("ES256");
    const wanted = options.dpop === true || (options.dpop === undefined && advertised && globalThis.crypto?.subtle !== undefined);
    if (!wanted) {
      dpopChoice = false;
      return false;
    }
    try {
      await dpopKey();
      dpopChoice = true;
      return true;
    } catch (error) {
      if (options.dpop === true) throw new AuthError("unsupported_alg", "This browser cannot create a DPoP key.", { cause: error });
      dpopChoice = false;
      return false;
    }
  }

  function dpopKey(): Promise<CryptoKeyPair> {
    dpopKeyPromise ??= loadOrCreateDpopKey(options.clientId);
    return dpopKeyPromise;
  }

  function nonceFor(url: string): string | undefined {
    return nonces.get(new URL(url).origin);
  }

  function rememberNonce(url: string, response: Response): void {
    const nonce = response.headers.get("dpop-nonce");
    if (nonce !== null && nonce.length > 0 && nonce.length <= 256) nonces.set(new URL(url).origin, nonce);
  }

  function publish(code: string | null): void {
    const error = code === null ? null : { code };
    snapshot = session.tokens.size === 0 ? { status: "anonymous", user: null, error } : { status: "authenticated", user: session.user, error };
    queueMicrotask(() => {
      if (destroyed) return;
      for (const listener of [...listeners]) listener();
    });
  }

  function forgetSession(): void {
    session = emptySession();
    void tokenCache.clear();
    publish(null);
    emit("session_cleared");
  }

  function emit(event: string, code?: string): void {
    options.onEvent?.({ event, ...(code !== undefined ? { code } : {}) });
  }

  async function redirectForStepUp(request: GrantRequest, challenge: StepUpChallenge | undefined): Promise<void> {
    const extra: StepUp | undefined = typeof request.stepUp === "object" ? request.stepUp : undefined;
    const acrValues = challenge?.acrValues ?? extra?.acrValues;
    const maxAge = challenge?.maxAge ?? extra?.maxAge;
    const audience = request.resource ?? session.resources[0] ?? issuer;
    const held = session.tokens.get(audience);
    const base = held?.scope || session.requestedScope || defaultScope;
    const extraScope = challenge?.error === "insufficient_scope" ? (challenge.scope ?? request.scope) : request.scope;
    const scope = extraScope === undefined ? base : unionScope(base, extraScope);
    const resources = session.resources.length > 0 ? session.resources : configuredResources;
    emit("step_up");
    await begin(
      {
        scope,
        prompt: acrValues !== undefined || maxAge !== undefined ? "login" : "consent",
        ...(resources.length > 0 ? { resource: resources } : {}),
        ...(acrValues !== undefined ? { acrValues } : {}),
        ...(maxAge !== undefined ? { maxAge } : {}),
        ...(extra?.appState !== undefined ? { appState: extra.appState } : {}),
        ...(session.idToken !== undefined ? { idTokenHint: session.idToken } : {}),
      },
      navigate,
    );
  }

  async function maybeStepUp(response: Response, request: GrantRequest): Promise<void> {
    const challenge = await readStepUpChallenge(response);
    if (challenge === null) return;
    await redirectForStepUp(request, challenge);
    throw new AuthError("interaction_required", "Sign in again to satisfy the API challenge.");
  }

  async function persist(): Promise<void> {
    const list = [...session.tokens.values()].slice(0, MAX_AUDIENCES);
    const primary = list[0];
    if (primary === undefined && session.refreshToken === undefined) {
      await tokenCache.clear();
      return;
    }
    const stored: StoredSession = {
      ...(session.refreshToken !== undefined ? { refreshToken: session.refreshToken } : {}),
      ...(session.idToken !== undefined ? { idToken: session.idToken } : {}),
      ...(session.authTime !== undefined ? { authTime: session.authTime } : {}),
      ...(session.sid !== undefined ? { sid: session.sid } : {}),
      ...(session.resources.length > 0 ? { resources: session.resources, resource: session.resources[0] } : {}),
      ...(session.requestedScope.length > 0 ? { scope: primary?.scope ?? session.requestedScope } : {}),
      ...(list.length > 0
        ? {
            tokens: list.map((item) => ({
              audience: item.audience,
              token: item.token,
              scope: item.scope,
              expiresAt: item.expiresAt,
              tokenType: item.tokenType,
            })),
          }
        : {}),
      ...(primary !== undefined ? { accessToken: primary.token, expiresAt: primary.expiresAt } : {}),
    };
    await tokenCache.write(stored);
  }

  async function saveTransaction(transaction: Transaction): Promise<void> {
    const fresh = (await readTransactions()).filter((item) => item.createdAt + TRANSACTION_TTL_MS > now());
    fresh.push(transaction);
    while (fresh.length > MAX_TRANSACTIONS) fresh.shift();
    await transactions.set(transactionKey, JSON.stringify(fresh));
  }

  async function takeTransaction(state: string): Promise<Transaction | null> {
    const all = await readTransactions();
    const match = all.find((item) => item.state === state && item.createdAt + TRANSACTION_TTL_MS > now());
    if (match === undefined) return null;
    const rest = all.filter((item) => item.state !== state);
    if (rest.length === 0) await transactions.delete(transactionKey);
    else await transactions.set(transactionKey, JSON.stringify(rest));
    return match;
  }

  async function deleteTransaction(state: string): Promise<void> {
    const rest = (await readTransactions()).filter((item) => item.state !== state);
    if (rest.length === 0) await transactions.delete(transactionKey);
    else await transactions.set(transactionKey, JSON.stringify(rest));
  }

  async function readTransactions(): Promise<Transaction[]> {
    const raw = await transactions.get(transactionKey);
    if (raw === null) return [];
    try {
      const parsed: unknown = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      return parsed.filter(isTransaction).map(normalizeTransaction);
    } catch {
      return [];
    }
  }

  function exclusive<T>(task: () => Promise<T>): Promise<T> {
    return runLocked(chain, refreshLock, lockName, task);
  }

  function readSilent(): number {
    let stored = 0;
    try {
      const raw = globalThis.sessionStorage?.getItem(silentKey);
      if (raw !== null && raw !== undefined) stored = Number(raw);
    } catch {
      stored = 0;
    }
    return Math.max(memorySilentAt, Number.isFinite(stored) ? stored : 0);
  }

  function writeSilent(at: number): void {
    memorySilentAt = at;
    try {
      globalThis.sessionStorage?.setItem(silentKey, String(at));
    } catch {
      // Private mode can reject the write. The in-memory marker still applies in this tab.
    }
  }

  function waitForPopup(): Promise<LoginResult> {
    const target = options.messageTarget ?? globalThis.window;
    if (target === undefined) {
      return Promise.reject(new AuthError("invalid_request", "Provide messageTarget to finish a popup sign-in outside a browser."));
    }
    const origin = new URL(options.redirectUri).origin;
    return new Promise((resolve, reject) => {
      const onMessage = (event: Event): void => {
        if (!(event instanceof MessageEvent) || event.origin !== origin) return;
        const data: unknown = event.data;
        if (!isRecord(data) || data["type"] !== "authorization_response" || typeof data["url"] !== "string") return;
        cleanup();
        finishLogin(data["url"]).then(resolve, reject);
      };
      const cleanup = (): void => {
        target.removeEventListener("message", onMessage);
        if (popupCleanup === cleanup) popupCleanup = undefined;
      };
      popupCleanup = cleanup;
      target.addEventListener("message", onMessage);
    });
  }

  function openLogoutChannel(): BroadcastChannel | undefined {
    if (typeof BroadcastChannel === "undefined") return undefined;
    try {
      const channel = new BroadcastChannel(lockName);
      (channel as BroadcastChannel & { unref?: () => void }).unref?.();
      channel.addEventListener("message", (event: MessageEvent<unknown>) => {
        if (destroyed) return;
        if (!isRecord(event.data) || event.data["type"] !== "logout") return;
        if (session.tokens.size === 0 && session.refreshToken === undefined) return;
        forgetSession();
      });
      return channel;
    } catch {
      return undefined;
    }
  }

  function attachWakeRefresh(): void {
    if (typeof document === "undefined" || typeof window === "undefined") return;
    wake = (event: Event) => {
      if (destroyed) return;
      if (event.type === "visibilitychange" && document.visibilityState !== "visible") return;
      if (session.tokens.size === 0 && session.refreshToken === undefined) return;
      void exclusive(async () => {
        if (destroyed) return;
        try {
          await ensureGrant(session.resources[0]);
        } catch {
          // The next getGrant reports a refresh that failed.
        }
      });
    };
    document.addEventListener("visibilitychange", wake);
    window.addEventListener("focus", wake);
    window.addEventListener("online", wake);
  }

  async function readCallback(value: string): Promise<CallbackFields> {
    let url: URL;
    try {
      url = new URL(value);
    } catch (error) {
      throw new AuthError("invalid_request", "The callback URL is not absolute.", { cause: error });
    }
    if (url.hash.includes("access_token") || url.hash.includes("id_token")) {
      throw new AuthError("implicit_grant_disabled", "This client only accepts an authorization code.");
    }
    const response = responseToken(url);
    if (response !== undefined) {
      const metadata = await loadMetadata();
      return verifyWithRotation(metadata, (keys) =>
        verifyAuthorizationResponse(response, keys, {
          issuer: metadata.issuer,
          clientId: options.clientId,
          now: new Date(now()),
          clockSkewSeconds,
          algorithms: algorithmsFor(metadata.idTokenSigningAlgs),
        }),
      );
    }
    const code = boundedParam(url, "code", 2048);
    const state = boundedParam(url, "state", 256);
    const error = boundedParam(url, "error", 64);
    const iss = boundedParam(url, "iss", 512);
    return {
      ...(code !== undefined ? { code } : {}),
      ...(state !== undefined ? { state } : {}),
      ...(error !== undefined ? { error } : {}),
      ...(iss !== undefined ? { iss } : {}),
    };
  }
}

function heldFromStored(item: StoredAccessToken): HeldToken {
  return {
    audience: item.audience,
    token: item.token,
    scope: item.scope,
    expiresAt: item.expiresAt,
    tokenType: item.tokenType ?? "Bearer",
  };
}

function assertTokenType(value: string, dpop: boolean): "Bearer" | "DPoP" {
  const type = value.toLowerCase();
  if (type === "dpop") {
    if (!dpop) throw new AuthError("token_bound", "This client only accepts bearer tokens.");
    return "DPoP";
  }
  if (type !== "bearer") throw new AuthError("token_bound", "This client only accepts bearer tokens.");
  return "Bearer";
}

function rejectClientSecret(options: AuthClientOptions): void {
  if ("clientSecret" in options && (options as { clientSecret?: unknown }).clientSecret !== undefined) {
    throw new AuthError("client_secret_unsupported", "This package is a browser client and does not send a client secret. Use @verifyx/server for a confidential client.");
  }
}

function defaultNavigate(url: string): void {
  if (typeof globalThis.window === "undefined" || typeof globalThis.window.location?.assign !== "function") {
    throw new AuthError("invalid_request", "Provide navigate() to start sign-in outside a browser.");
  }
  globalThis.window.location.assign(url);
}

function defaultOpen(url: string): void {
  const opened = globalThis.window?.open(url, "verifyx-login", "popup=yes");
  if (opened === null || opened === undefined) {
    throw new AuthError("invalid_request", "The browser blocked the sign-in window.");
  }
}

function defaultTransactionStorage(): TransactionStorage {
  if (typeof globalThis.sessionStorage !== "undefined") return sessionTransactionStorage();
  return memoryTransactionStorage();
}

function clearCurrentAuthorizationResponse(callbackUrl: string): void {
  const href = currentBrowserUrl();
  const history = globalThis.history;
  if (href === null || href !== callbackUrl || typeof history?.replaceState !== "function") return;
  const next = withoutAuthorizationResponse(href);
  if (next !== href) history.replaceState(history.state, "", next);
}

function assertAuthAge(authTime: number | undefined, maxAge: number, nowMs: number, skewSeconds: number): void {
  if (authTime === undefined) throw new AuthError("invalid_token", "The ID token did not include auth_time.");
  const nowSec = Math.floor(nowMs / 1000);
  if (authTime > nowSec + skewSeconds) throw new AuthError("invalid_token", "The ID token auth_time is in the future.");
  if (nowSec - skewSeconds > authTime + maxAge) throw new AuthError("login_required", "The sign-in is older than max_age.");
}

interface StepUpChallenge {
  readonly error: string;
  readonly acrValues?: string;
  readonly maxAge?: number;
  readonly scope?: string;
}

const STEP_UP_ERRORS = new Set(["insufficient_user_authentication", "unmet_authentication_requirements", "insufficient_scope"]);

async function readStepUpChallenge(response: Response): Promise<StepUpChallenge | null> {
  const fromHeader = challengeFromAuthenticate(response.headers.get("www-authenticate"));
  if (fromHeader !== null) return fromHeader;
  let payload: unknown;
  try {
    payload = await response.clone().json();
  } catch {
    return null;
  }
  if (!isRecord(payload) || typeof payload["error"] !== "string" || !STEP_UP_ERRORS.has(payload["error"])) return null;
  const maxAge = payload["max_age"];
  if (maxAge !== undefined && (typeof maxAge !== "number" || !Number.isInteger(maxAge) || maxAge < 0)) {
    throw new AuthError("invalid_request", "The step-up challenge max_age was not an integer.");
  }
  return acceptChallenge({
    error: payload["error"],
    ...(typeof payload["acr_values"] === "string" ? { acrValues: payload["acr_values"] } : {}),
    ...(typeof maxAge === "number" ? { maxAge } : {}),
    ...(typeof payload["scope"] === "string" ? { scope: payload["scope"] } : {}),
  });
}

function challengeFromAuthenticate(header: string | null): StepUpChallenge | null {
  if (header === null) return null;
  const error = quotedParam(header, "error");
  if (error === undefined || !STEP_UP_ERRORS.has(error)) return null;
  const maxAgeRaw = quotedParam(header, "max_age");
  if (maxAgeRaw !== undefined && !/^\d+$/.test(maxAgeRaw)) {
    throw new AuthError("invalid_request", "The step-up challenge max_age was not an integer.");
  }
  const acrValues = quotedParam(header, "acr_values");
  const scope = quotedParam(header, "scope");
  return acceptChallenge({
    error,
    ...(acrValues !== undefined ? { acrValues } : {}),
    ...(maxAgeRaw !== undefined ? { maxAge: Number(maxAgeRaw) } : {}),
    ...(scope !== undefined ? { scope } : {}),
  });
}

function acceptChallenge(value: StepUpChallenge): StepUpChallenge {
  if (value.scope !== undefined) assertScope(value.scope);
  return {
    error: value.error,
    ...(value.acrValues !== undefined ? { acrValues: assertAcrValues(value.acrValues) } : {}),
    ...(value.maxAge !== undefined ? { maxAge: assertMaxAge(value.maxAge) } : {}),
    ...(value.scope !== undefined ? { scope: value.scope } : {}),
  };
}

function quotedParam(header: string, name: string): string | undefined {
  const match = new RegExp(`(?:^|[\\s,])${name}="([^"]*)"`, "i").exec(header);
  const value = match?.[1];
  if (value === undefined || value.length === 0 || value.length > 512) return undefined;
  return value;
}

function assertIdTokenHint(value: string): string {
  if (value.length === 0 || value.length > 4096 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value)) {
    throw new AuthError("invalid_request", "idTokenHint must be a JWT.");
  }
  return value;
}

function encodeClaims(value: Readonly<Record<string, unknown>>): string {
  const keys = Object.keys(value);
  if (keys.length === 0 || keys.some((key) => key !== "userinfo" && key !== "id_token")) {
    throw new AuthError("invalid_request", "claims may only contain userinfo and id_token.");
  }
  for (const key of keys) {
    const section = value[key];
    if (!isRecord(section)) throw new AuthError("invalid_request", "claims must be a JSON object.");
    assertJsonValue(section, 0);
  }
  const json = JSON.stringify(value);
  if (json.length > 4096) throw new AuthError("invalid_request", "claims is too large.");
  return json;
}

function assertJsonValue(value: unknown, depth: number): void {
  if (depth > 6) throw new AuthError("invalid_request", "claims is too deep.");
  if (value === null || typeof value === "string" || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new AuthError("invalid_request", "claims must be JSON.");
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) assertJsonValue(item, depth + 1);
    return;
  }
  if (isRecord(value)) {
    for (const item of Object.values(value)) assertJsonValue(item, depth + 1);
    return;
  }
  throw new AuthError("invalid_request", "claims must be JSON.");
}

function unionScope(granted: string, required: string): string {
  const scopes: string[] = [];
  for (const scope of `${granted} ${required}`.split(" ")) {
    if (scope.length > 0 && !scopes.includes(scope)) scopes.push(scope);
  }
  const joined = scopes.join(" ");
  assertScope(joined);
  return joined;
}

function assertMaxAge(value: number): number {
  if (!Number.isInteger(value) || value < 0) throw new AuthError("invalid_request", "maxAge must be a non-negative integer.");
  return value;
}

function assertLanguageTags(value: string): string {
  const tags = value.split(" ").filter((tag) => tag.length > 0);
  if (tags.length === 0 || tags.length > 8 || value.length > 200 || tags.some((tag) => !/^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$/.test(tag))) {
    throw new AuthError("invalid_request", "uiLocales must be 1 to 8 BCP 47 language tags.");
  }
  return tags.join(" ");
}

function assertAcrValues(value: string): string {
  const values = value.split(" ").filter((item) => item.length > 0);
  if (values.length === 0 || values.length > 8 || value.length > 512 || values.some((item) => !/^[A-Za-z0-9._:/+-]+$/.test(item))) {
    throw new AuthError("invalid_request", "acrValues must be 1 to 8 authentication context references.");
  }
  return values.join(" ");
}

function currentBrowserUrl(): string | null {
  if (typeof globalThis.window === "undefined") return null;
  return globalThis.window.location.href;
}

function currentLocation(): string {
  if (typeof globalThis.window === "undefined") {
    throw new AuthError("invalid_request", "Pass the callback URL to finishLogin() outside a browser.");
  }
  return globalThis.window.location.href;
}

function responseToken(url: URL): string | undefined {
  const query = boundedParam(url, "response", 8192);
  if (query !== undefined) return query;
  const hash = new URLSearchParams(url.hash.startsWith("#") ? url.hash.slice(1) : url.hash);
  const value = hash.get("response");
  if (value === null || value.length === 0 || value.length > 8192) return undefined;
  return value;
}

function boundedParam(url: URL, name: string, max: number): string | undefined {
  const value = url.searchParams.get(name);
  if (value === null || value.length === 0 || value.length > max) return undefined;
  return value;
}

function oauthCode(value: unknown): string {
  return safeCode(value, "access_denied");
}

function tokenErrorCode(value: unknown): string {
  return safeCode(value, "token_request_failed");
}

function safeCode(value: unknown, fallback: string): string {
  return typeof value === "string" && /^[a-z0-9_]+$/.test(value) ? value : fallback;
}

function descriptionOf(payload: unknown): string | undefined {
  if (!isRecord(payload) || typeof payload["error_description"] !== "string") return undefined;
  return payload["error_description"];
}

function encodeAuthorizationDetails(value: readonly Record<string, unknown>[]): string {
  if (value.length === 0 || value.length > 8) {
    throw new AuthError("invalid_request", "authorizationDetails must contain 1 to 8 objects.");
  }
  for (const item of value) {
    const type = item["type"];
    if (typeof type !== "string" || type.length === 0 || type.length > 128) {
      throw new AuthError("invalid_request", "Each authorization detail needs a type.");
    }
  }
  const json = JSON.stringify(value);
  if (json.length > 4096) throw new AuthError("invalid_request", "authorizationDetails is too large.");
  return json;
}

function authorizationDetailsFrom(value: unknown): readonly Record<string, unknown>[] {
  if (!Array.isArray(value) || value.length > 8) {
    throw new AuthError("invalid_token", "The authorization details were not accepted.");
  }
  const details: Record<string, unknown>[] = [];
  for (const item of value) {
    if (!isRecord(item) || typeof item["type"] !== "string" || item["type"].length === 0) {
      throw new AuthError("invalid_token", "The authorization details were not accepted.");
    }
    details.push(item);
  }
  return details;
}

function scopeCovers(granted: string, required: string): boolean {
  const held = new Set(granted.split(" ").filter((scope) => scope.length > 0));
  return required.split(" ").filter((scope) => scope.length > 0).every((scope) => held.has(scope));
}

function assertClientId(clientId: string): void {
  if (clientId.length === 0 || clientId.length > 256 || /\s/.test(clientId)) {
    throw new AuthError("invalid_request", "clientId must be 1 to 256 characters without spaces.");
  }
}

function assertScope(scope: string): void {
  if (scope.length === 0 || scope.length > 512) throw new AuthError("invalid_request", "scope must be 1 to 512 characters.");
}

function resolveResources(value: string | readonly string[] | undefined): readonly string[] {
  if (value === undefined) return [];
  const list = typeof value === "string" ? [value] : [...value];
  if (list.length > MAX_AUDIENCES) throw new AuthError("invalid_request", "At most 8 resources can be requested.");
  const unique = [...new Set(list)];
  for (const item of unique) assertResource(item);
  return unique;
}

function assertResource(resource: string): void {
  assertApplicationUrl(resource, "resource");
}

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.href;
  return input.url;
}

function mergedHeaders(input: RequestInfo | URL, init: RequestInit | undefined): Headers {
  const headers = new Headers();
  if (typeof Request !== "undefined" && input instanceof Request) {
    input.headers.forEach((value, key) => headers.set(key, value));
  }
  if (init?.headers !== undefined) new Headers(init.headers).forEach((value, key) => headers.set(key, value));
  return headers;
}

function isAppPath(value: string): boolean {
  if (value.length === 0 || value.length > 512 || /[\u0000-\u001f\u007f]/.test(value)) return false;
  if (!value.startsWith("/") || value.startsWith("//") || value[1] === "\\") return false;
  if (value.includes("\\")) return false;
  return true;
}

function assertAppState(value: string, redirectUri: string): void {
  if (!isAppPath(value)) throw new AuthError("invalid_request", "appState must be a same-origin path.");
  const resolved = new URL(value, redirectUri);
  if (resolved.origin !== new URL(redirectUri).origin) {
    throw new AuthError("invalid_request", "appState must stay on the redirect origin.");
  }
}

function seconds(value: number | undefined, fallback: number, max: number, label: string): number {
  if (value === undefined) return fallback;
  if (!Number.isInteger(value) || value < 0 || value > max) {
    throw new AuthError("invalid_request", `${label} must be an integer from 0 to ${max}.`);
  }
  return value;
}

function isTransaction(value: unknown): value is Transaction {
  if (!isRecord(value)) return false;
  const resourcesOk = value["resources"] === undefined || (Array.isArray(value["resources"]) && value["resources"].every((item) => typeof item === "string"));
  const promptOk = value["prompt"] === undefined || typeof value["prompt"] === "string";
  const appStateOk = value["appState"] === undefined || typeof value["appState"] === "string";
  return (
    resourcesOk &&
    promptOk &&
    appStateOk &&
    typeof value["state"] === "string" &&
    typeof value["nonce"] === "string" &&
    typeof value["codeVerifier"] === "string" &&
    typeof value["redirectUri"] === "string" &&
    typeof value["scope"] === "string" &&
    typeof value["createdAt"] === "number" &&
    (value["maxAge"] === undefined || (typeof value["maxAge"] === "number" && Number.isInteger(value["maxAge"]) && value["maxAge"] >= 0))
  );
}

function normalizeTransaction(value: Transaction): Transaction {
  return { ...value, resources: value.resources ?? [] };
}

function isTransient(error: unknown): boolean {
  if (!(error instanceof AuthError)) return true;
  return error.code === "network_error" || error.code === "discovery_failed" || error.code === "jwks_unavailable" || error.code === "token_request_failed";
}

async function nonceChallenge(response: Response): Promise<boolean> {
  const www = response.headers.get("www-authenticate") ?? "";
  if (www.toLowerCase().includes("use_dpop_nonce")) return true;
  try {
    const payload: unknown = await response.clone().json();
    return isRecord(payload) && payload["error"] === "use_dpop_nonce";
  } catch {
    return false;
  }
}

async function readJson(response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    return null;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
