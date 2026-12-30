import { errors, type JWTVerifyGetKey } from "jose";
import { randomUrlToken } from "./base64url.js";
import { isAuthorizationCallback, withoutAuthorizationResponse } from "./callback.js";
import { browserRefreshLock, runLocked, type LockChain, type RefreshLock } from "./lock.js";
import { assertApplicationUrl, discoveryUrl, normalizeIssuer, parseMetadata, type AuthorizationServerMetadata } from "./discovery.js";
import { AuthError, cleanDescription } from "./errors.js";
import { createCodeChallenge, createCodeVerifier } from "./pkce.js";
import { clearDpopMemoryCache, createDpopProof, deleteDpopKey, loadOrCreateDpopKey, publicKeyThumbprint } from "./dpop.js";
import { createRefreshVault, type RefreshVault } from "./refresh-vault.js";
import {
  memoryTokenCache,
  memoryTransactionStorage,
  sessionTransactionStorage,
  type StoredAccessToken,
  type StoredSession,
  type TokenCache,
  type TransactionStorage,
} from "./storage.js";
import { createAccount, myAccountAudience, type AccountApi, type AccountScope, type StepUpChallenge } from "./account.js";
import type { Grant, GrantRequest, LoginOptions, LoginResult, LogoutOptions, SessionSnapshot, StepUpOptions, TokenSet, User } from "./types.js";
import {
  accessTokenExpired,
  accessTokenHash,
  algorithmsFor,
  claimsOf,
  dpopThumbprintFromToken,
  expiresAtFromToken,
  organizationFromClaims,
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
/** A holder that hangs must not keep a person from signing out. */
const LOGOUT_LOCK_WAIT_MS = 5_000;
const CLEAR_REFRESH = new Set(["invalid_grant", "invalid_client", "unauthorized_client"]);
const SILENT_ERRORS = new Set(["login_required", "consent_required", "interaction_required"]);

export interface AuthClientOptions {
  /** Tenant issuer, for example `https://acme.sigilen.example`. */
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
   * ES256 and this runtime can create a non-extractable key. Set `"required"`
   * to refuse bearer downgrades.
   */
  readonly dpop?: boolean | "required";
  readonly transactionStorage?: TransactionStorage;
  readonly tokenCache?: TokenCache;
  /** Cross-tab lock. The browser uses the Web Locks API when this is omitted. */
  readonly refreshLock?: RefreshLock;
  readonly fetch?: typeof fetch;
  readonly navigate?: (url: string) => void;
  /** Replaces `window.open` for {@link AuthClient.startLoginPopup}. */
  readonly openWindow?: (url: string) => { readonly closed: boolean; close(): void } | null | void;
  /** Maximum wait for {@link AuthClient.startLoginPopup} in ms (1,000–900,000). Default 300,000. */
  readonly popupTimeoutMs?: number;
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
   * When no `tokenCache` is passed, keep the refresh token out of the page.
   * A browser stores it in a Web Worker. Default true. Passing `tokenCache`
   * keeps the token in that cache, because that is how a tab survives reload.
   */
  readonly isolateRefreshToken?: boolean;
}

export interface AuthClient {
  startLogin(options?: LoginOptions): Promise<void>;
  /** Sign in again with `prompt=login`, for a missing scope or a stronger `acr`. */
  stepUp(options?: StepUpOptions): Promise<void>;
  /**
   * Top-level `prompt=none` check. There is no hidden iframe. A second call
   * within 60 seconds throws `invalid_request`.
   */
  checkSession(options?: { readonly appState?: string }): Promise<void>;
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
  finishLogin(callbackUrl?: string): Promise<LoginResult>;
  getGrant(request?: GrantRequest): Promise<Grant>;
  /**
   * The access token and ID token for this sign-in, plus the claim sets.
   * The refresh token is included only when the app passed a `tokenCache`.
   * The snapshot still omits every token. Access claims are decoded for display
   * and are not a verification.
   */
  getTokens(): Promise<TokenSet>;
  /** False unless an unexpired access token for that audience contains this exact scope. Never calls the network. */
  hasScope(scope: string, request?: GrantRequest): boolean;
  fetchUser(): Promise<ReturnType<typeof userInfoFromBody>>;
  /**
   * Call an API with the access token. The URL must be on the resource origin,
   * or on the issuer when no resource is configured. A 401 refreshes once and
   * retries the API once.
   */
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
  /** My Account API at `{issuer}/me/`. Writes step up once, then retry once. */
  readonly account: AccountApi;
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
  /** True when the refresh token is held by the vault, not by this object. */
  readonly refreshHeld?: boolean;
  readonly idToken?: string;
  readonly user: User | null;
  readonly authTime?: number;
  readonly resources: readonly string[];
  readonly requestedScope: string;
}

interface Renewal {
  readonly force?: boolean;
  readonly refused?: string | undefined;
}

interface TokenResponse {
  readonly access_token: string;
  readonly token_type: string;
  readonly refresh_token?: string;
  /** The vault stored the refresh token and removed it from the response. */
  readonly refreshHeld?: boolean;
  readonly id_token?: string;
  readonly scope?: string;
  readonly expires_in?: number;
  readonly authorization_details?: readonly Record<string, unknown>[];
}

interface CallbackFields {
  readonly code?: string;
  readonly state?: string;
  readonly error?: string;
  readonly description?: string;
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
  return createClient(options, undefined);
}

/** What a client on the application's server does differently. Not exported from the browser entry. */
export interface ServerSide {
  /** The server's key. Every person's tokens are bound to it, so signing one of them out does not delete it. */
  readonly dpopKey: CryptoKeyPair;
  /** Adds client authentication. Called for every request, also for the one repeated with a DPoP nonce. */
  authenticate(headers: Headers, body: URLSearchParams): Promise<void>;
}

export function createClient(options: AuthClientOptions, server: ServerSide | undefined): AuthClient {
  rejectClientSecret(options);
  const issuer = normalizeIssuer(options.issuer);
  assertApplicationUrl(options.redirectUri, "redirectUri");
  assertClientId(options.clientId);
  const defaultScope = options.scope ?? "openid profile email";
  assertScope(defaultScope);
  const configuredResources = resolveResources(options.resource);
  const leewayMs = seconds(options.leewaySeconds, 60, 300, "leewaySeconds") * 1000;
  const clockSkewSeconds = seconds(options.clockSkewSeconds, 30, 120, "clockSkewSeconds");
  const popupTimeoutMs = popupTimeout(options.popupTimeoutMs);
  const fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
  const navigate = options.navigate ?? defaultNavigate;
  const now = options.now ?? Date.now;
  const transactions = options.transactionStorage ?? defaultTransactionStorage();
  const isolateRefresh = options.tokenCache === undefined && options.isolateRefreshToken !== false;
  const tokenCache = options.tokenCache ?? memoryTokenCache();
  const vault: RefreshVault | null = isolateRefresh ? createRefreshVault(fetchImpl, options.fetch === undefined) : null;
  const transactionKey = `sigilen.tx.${options.clientId}`;
  const silentKey = `sigilen.silent.${options.clientId}`;

  let session: Session = emptySession();
  let snapshot: SessionSnapshot = SERVER_SNAPSHOT;
  let destroyed = false;
  let generation = 0;
  const listeners = new Set<() => void>();
  let metadataPromise: Promise<AuthorizationServerMetadata> | null = null;
  let jwksCache: { readonly keys: JWTVerifyGetKey; readonly at: number } | null = null;
  let lastForcedJwks = 0;
  const chain: LockChain = { current: Promise.resolve() };
  const refreshLock = options.refreshLock ?? browserRefreshLock();
  const lockName = `sigilen:${encodeURIComponent(options.clientId)}`;
  /** This client is inside the lock now. */
  let holding = false;
  const nonces = new Map<string, string>();
  /** The token that a handle sent last, so that a refused one is replaced once and not once for every call. */
  const sentTokens = new WeakMap<Grant, string>();
  const inflightRedirects = new Map<string, Promise<LoginResult>>();
  let dpopChoice: boolean | undefined;
  let dpopKeyPromise: Promise<CryptoKeyPair> | null = null;
  let memorySilentAt = 0;
  let popupCleanup: (() => void) | undefined;
  let popupReject: ((error: AuthError) => void) | undefined;
  let wake: ((event: Event) => void) | undefined;
  // One server process holds many people's clients: a message to "other tabs" would sign all of them out.
  const logoutChannel = server === undefined ? openLogoutChannel() : undefined;

  const ready = restore();
  if (options.refreshOnWake !== false) attachWakeRefresh();

  async function accountStepUp(challenge: StepUpChallenge, scope: AccountScope): Promise<void> {
    const audience = myAccountAudience(issuer);
    const resource = [...new Set([audience, ...session.resources, ...configuredResources])];
    const parts = new Set(
      [...session.requestedScope.split(/\s+/), ...defaultScope.split(/\s+/)].filter((part) => part.length > 0),
    );
    parts.add(scope);
    await startLoginPopup({
      prompt: "login",
      resource: resource.length === 1 ? resource[0] : resource,
      scope: [...parts].join(" "),
      ...(challenge.acrValues !== undefined ? { acrValues: challenge.acrValues } : {}),
      ...(challenge.maxAge !== undefined ? { maxAge: challenge.maxAge } : {}),
    });
  }

  return {
    startLogin: (login) => begin(login ?? {}, navigate),
    stepUp: (step) =>
      begin(
        {
          prompt: "login",
          ...(step?.scope !== undefined ? { scope: step.scope } : {}),
          ...(step?.acrValues !== undefined ? { acrValues: step.acrValues } : {}),
          ...(step?.maxAge !== undefined ? { maxAge: step.maxAge } : {}),
          ...(step?.appState !== undefined ? { appState: step.appState } : {}),
          ...(step?.resource !== undefined ? { resource: step.resource } : {}),
          ...(step?.organization !== undefined ? { organization: step.organization } : {}),
          ...(step?.connection !== undefined ? { connection: step.connection } : {}),
          ...(step?.database !== undefined ? { database: step.database } : {}),
          ...(step?.claims !== undefined ? { claims: step.claims } : {}),
        },
        navigate,
      ),
    checkSession,
    startLoginPopup,
    handleRedirect,
    finishLogin,
    getGrant,
    getTokens,
    hasScope,
    fetchUser,
    fetch: fetchApi,
    account: createAccount({
      issuer,
      clientId: options.clientId,
      redirectUri: options.redirectUri,
      getGrant,
      navigate,
      assertLive,
      sessionEnded: () => {
        forgetSession(null);
        logoutChannel?.postMessage({ type: "logout" });
        if (options.dpop !== false && server === undefined) {
          dpopKeyPromise = null;
          dpopChoice = undefined;
          void deleteDpopKey(options.clientId).catch(() => undefined);
        }
      },
      stepUp: (challenge, scope) => accountStepUp(challenge, scope),
      fetch: fetchImpl,
    }),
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

  function hasRefresh(): boolean {
    return session.refreshToken !== undefined || session.refreshHeld === true;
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

  async function checkSession(checkOptions?: { readonly appState?: string }): Promise<void> {
    assertLive();
    await ready;
    assertLive();
    if (now() - readSilent() < SILENT_COOLDOWN_MS) {
      throw new AuthError("invalid_request", "A silent session check already ran.");
    }
    const url = await authorizationUrl({
      prompt: "none",
      ...(checkOptions?.appState !== undefined ? { appState: checkOptions.appState } : {}),
    });
    assertLive();
    writeSilent(now());
    navigate(url);
  }

  async function startLoginPopup(login: LoginOptions = {}): Promise<LoginResult> {
    assertLive();
    if (login.signal?.aborted) throw new AuthError("access_denied", "Sign-in was cancelled.");
    await ready;
    assertLive();
    if (login.signal?.aborted) throw new AuthError("access_denied", "Sign-in was cancelled.");
    const url = await authorizationUrl(login);
    assertLive();
    if (login.signal?.aborted) throw new AuthError("access_denied", "Sign-in was cancelled.");
    const open = options.openWindow ?? defaultOpen;
    const opened = open(url) ?? null;
    return waitForPopup(opened, login.signal);
  }

  async function authorizationUrl(login: LoginOptions): Promise<string> {
    const metadata = await loadMetadata();
    if (metadata.codeChallengeMethods.length > 0 && !metadata.codeChallengeMethods.includes("S256")) {
      throw new AuthError("invalid_request", "This issuer does not support S256 PKCE.");
    }
    if (metadata.grantTypes.length > 0 && !metadata.grantTypes.includes("authorization_code")) {
      throw new AuthError("invalid_request", "This issuer does not support the authorization code grant.");
    }
    const scope = login.scope ?? defaultScope;
    const resources = login.resource !== undefined ? resolveResources(login.resource) : configuredResources;
    assertScope(scope);
    if (login.appState !== undefined) assertAppState(login.appState, options.redirectUri);
    if (login.loginHint !== undefined && (login.loginHint.length === 0 || login.loginHint.length > 320)) {
      throw new AuthError("invalid_request", "loginHint must be 1 to 320 characters.");
    }
    if (login.maxAge !== undefined && (!Number.isInteger(login.maxAge) || login.maxAge < 0)) {
      throw new AuthError("invalid_request", "maxAge must be a non-negative integer.");
    }
    const details = login.authorizationDetails === undefined ? undefined : encodeAuthorizationDetails(login.authorizationDetails);
    const organization = login.organization === undefined ? undefined : assertReference(login.organization, "organization");
    const connection = login.connection === undefined ? undefined : assertReference(login.connection, "connection");
    const database = login.database === undefined ? undefined : assertDatabase(login.database);
    const display = login.display === undefined ? undefined : assertDisplay(login.display);
    const idTokenHint = login.idTokenHint === undefined ? undefined : assertIdTokenHint(login.idTokenHint);
    const claims = login.claims === undefined ? undefined : assertClaims(login.claims);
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
    if (login.responseMode !== undefined) params.set("response_mode", login.responseMode);
    if (details !== undefined) params.set("authorization_details", details);
    if (organization !== undefined) params.set("organization", organization);
    if (connection !== undefined) params.set("connection", connection);
    if (database !== undefined) params.set("database", database);
    if (display !== undefined) params.set("display", display);
    if (idTokenHint !== undefined) params.set("id_token_hint", idTokenHint);
    if (claims !== undefined) params.set("claims", claims);
    if (await useDpop(metadata)) params.set("dpop_jkt", await publicKeyThumbprint(await dpopKey()));
    const usePar = metadata.pushedAuthorizationRequestEndpoint !== undefined && (metadata.requirePushedAuthorizationRequests || options.par === true || server !== undefined);
    if (metadata.requirePushedAuthorizationRequests && metadata.pushedAuthorizationRequestEndpoint === undefined) {
      throw new AuthError("par_required", "This issuer requires a pushed authorization request, and discovery did not publish the endpoint.");
    }
    if (options.par === true && metadata.pushedAuthorizationRequestEndpoint === undefined) {
      throw new AuthError("par_required", "This issuer does not publish a pushed authorization request endpoint.");
    }
    if (usePar && metadata.pushedAuthorizationRequestEndpoint !== undefined) {
      const pushed = await pushAuthorization(metadata.pushedAuthorizationRequestEndpoint, params);
      const url = new URL(metadata.authorizationEndpoint);
      url.searchParams.set("client_id", options.clientId);
      url.searchParams.set("request_uri", pushed);
      return url.href;
    }
    const url = new URL(metadata.authorizationEndpoint);
    params.forEach((value, key) => url.searchParams.append(key, value));
    return url.href;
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

  async function handleRedirect(callbackUrl?: string): Promise<LoginResult | null> {
    assertLive();
    const url = callbackUrl ?? currentBrowserUrl();
    if (url === null || !isAuthorizationCallback(url)) return null;
    return finishLogin(url);
  }

  async function finishLogin(callbackUrl?: string): Promise<LoginResult> {
    assertLive();
    const raw = callbackUrl ?? currentLocation();
    const inflight = inflightRedirects.get(raw);
    if (inflight !== undefined) return inflight;
    const redemption = redeemCallback(raw);
    inflightRedirects.set(raw, redemption);
    const clear = () => {
      if (inflightRedirects.get(raw) === redemption) inflightRedirects.delete(raw);
    };
    void redemption.then(clear, clear);
    return redemption;
  }

  async function redeemCallback(raw: string): Promise<LoginResult> {
    await ready;
    assertLive();
    clearCurrentAuthorizationResponse(raw);
    const callback = await readCallback(raw);
    if (callback.error !== undefined) {
      const code = oauthCode(callback.error);
      if (callback.state === undefined) {
        throw new AuthError("invalid_state", "The sign-in state does not match a request from this client.");
      }
      const pending = await exclusive(() => takeTransaction(callback.state as string));
      if (pending === null) {
        throw new AuthError("invalid_state", "The sign-in state does not match a request from this client.");
      }
      if (callback.iss !== undefined && callback.iss !== issuer) {
        throw new AuthError("invalid_request", "The sign-in redirect named a different issuer.");
      }
      if (pending.prompt === "none" && SILENT_ERRORS.has(code)) {
        publish(null);
        const appState = returnableAppState(pending.appState);
        return { snapshot, silent: true, ...(appState !== undefined ? { appState } : {}) };
      }
      const description = cleanDescription(callback.description);
      publish(code, description);
      throw new AuthError(code, "Sign-in was not completed.", description !== undefined ? { description } : {});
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
      publish(error instanceof AuthError ? error.code : "invalid_token", error instanceof AuthError ? error.description : undefined);
      throw error;
    }
    publish(null);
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
    const held = await tokenFor(request.resource, {
      force: request.forceRefresh === true,
      ...(request.replaces !== undefined ? { refused: sentTokens.get(request.replaces) } : {}),
    });
    assertOrganization(held, request.organization);
    if (request.scope !== undefined && !scopeCovers(held.scope, request.scope)) {
      throw new AuthError("insufficient_scope", "The access token does not include the requested scope.");
    }
    return asGrant(held, request.allowedOrigins, request.organization);
  }

  /** Refuses a token of another organization than the one that the caller means. */
  function assertOrganization(held: HeldToken, expected: string | undefined): void {
    if (expected !== undefined && organizationOf(held)?.id !== expected) {
      throw new AuthError("organization_changed", "This session is for another organization.");
    }
  }

  /** None when the ID token and the access token do not agree. */
  function organizationOf(held: HeldToken): Grant["organization"] {
    const claims = [claimsOf(held.token), session.idToken === undefined ? {} : claimsOf(session.idToken)];
    const ids = new Set(claims.map((item) => item["org_id"]).filter((id) => typeof id === "string" && id !== ""));
    const [id] = ids;
    if (typeof id !== "string" || ids.size !== 1) return undefined;
    const name = claims.map((item) => item["org_name"]).find((item) => typeof item === "string" && item !== "");
    return { id, ...(typeof name === "string" ? { name } : {}) };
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
      const accessClaims = claimsOf(held.token);
      const idClaims = idToken === undefined ? {} : claimsOf(idToken);
      const organization = organizationFromClaims(idClaims) ?? organizationFromClaims(accessClaims);
      return {
        accessToken: held.token,
        tokenType: held.tokenType,
        accessClaims,
        idClaims,
        ...(idToken !== undefined ? { idToken } : {}),
        ...(session.refreshToken !== undefined ? { refreshToken: session.refreshToken } : {}),
        ...(organization !== undefined ? { organization } : {}),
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

  async function fetchApi(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    assertLive();
    await ready;
    assertLive();
    const url = requestUrl(input);
    const resource = apiResourceFor(url);
    const first = await callApi(url, init, resource);
    if (first.status !== 401 || !hasRefresh()) return first;
    await exclusive(async () => {
      await ensureGrant(resource, { force: true });
    });
    return callApi(url, init, resource);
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
    await ready;
    assertLive();
    const metadata = await loadMetadata();
    if (metadata.userinfoEndpoint === undefined) {
      throw new AuthError("userinfo_failed", "This issuer does not publish a userinfo endpoint.");
    }
    const userinfoOrigin = new URL(metadata.userinfoEndpoint).origin;
    const grant = await exclusive(async () => {
      const target = session.resources.includes(metadata.issuer) ? metadata.issuer : undefined;
      await ensureGrant(target);
      const audience = target ?? session.resources[0] ?? metadata.issuer;
      const held = session.tokens.get(audience);
      if (held === undefined) throw new AuthError("interaction_required", "Sign in again to continue.");
      if (!scopeCovers(held.scope, "openid")) {
        throw new AuthError("insufficient_scope", "The access token does not include the requested scope.");
      }
      return asGrant(held, [userinfoOrigin]);
    });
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
    assertLive();
    if (logoutOptions.returnTo !== undefined) assertApplicationUrl(logoutOptions.returnTo, "returnTo");
    // From here on, an answer to a refresh that is still on its way is revoked and not stored.
    generation += 1;
    let { refreshToken, idToken } = session;
    const heldInVault = session.refreshHeld === true;
    session = emptySession();
    // Another client of this session may have stored a newer token than the one that this client knows.
    const takeStored = async (): Promise<void> => {
      const stored = await tokenCache.read();
      if (stored !== null) await tokenCache.clear();
      refreshToken = stored?.refreshToken ?? refreshToken;
      idToken = stored?.idToken ?? idToken;
    };
    await takeStored();
    publish(null);
    logoutChannel?.postMessage({ type: "logout" });
    const metadata = await loadMetadata().catch(() => null);
    await insideLock(async () => {
      // It may also have been about to store one just now.
      await takeStored();
      if (metadata !== null && (refreshToken !== undefined || heldInVault)) await revoke(metadata, refreshToken);
    });
    await vault?.clear();
    if (options.dpop !== false && server === undefined) {
      dpopKeyPromise = null;
      dpopChoice = undefined;
      await deleteDpopKey(options.clientId).catch(() => undefined);
    }
    if (metadata?.endSessionEndpoint !== undefined) {
      const url = new URL(metadata.endSessionEndpoint);
      url.searchParams.set("client_id", options.clientId);
      if (idToken !== undefined) url.searchParams.set("id_token_hint", idToken);
      if (logoutOptions.returnTo !== undefined) url.searchParams.set("post_logout_redirect_uri", logoutOptions.returnTo);
      navigate(url.href);
    }
  }

  /**
   * Runs `task` once, inside the lock. A holder that hangs and a lock that fails do not stop it: a client that refreshes at
   * the same time finds no stored session afterwards, and drops what it got.
   */
  async function insideLock(task: () => Promise<void>): Promise<void> {
    if (holding) return task();
    let run: Promise<void> | undefined;
    const once = (): Promise<void> => (run ??= task());
    let timer: ReturnType<typeof setTimeout> | undefined;
    const patience = new Promise<void>((resolve) => {
      timer = setTimeout(resolve, LOGOUT_LOCK_WAIT_MS);
    });
    await Promise.race([exclusive(once).catch(() => undefined), patience]);
    clearTimeout(timer);
    await once();
  }

  /** `refreshToken`: absent when the vault holds it. A failure changes nothing for the person. */
  async function revoke(metadata: AuthorizationServerMetadata, refreshToken: string | undefined): Promise<void> {
    if (metadata.revocationEndpoint === undefined) return;
    const body = new URLSearchParams({ token_type_hint: "refresh_token", client_id: options.clientId });
    if (refreshToken !== undefined) body.set("token", refreshToken);
    await postForm(metadata.revocationEndpoint, body).catch(() => undefined);
  }

  /** The session ended while these tokens were on their way. They are not kept, and do not stay usable. */
  async function discardLate(metadata: AuthorizationServerMetadata, tokens: TokenResponse): Promise<never> {
    if (tokens.refresh_token !== undefined) await revoke(metadata, tokens.refresh_token);
    if (tokens.refreshHeld === true && !destroyed) {
      await revoke(metadata, undefined);
      await vault?.clear();
    }
    throw new AuthError("interaction_required", "Sign in again to continue.");
  }

  function destroy(): void {
    if (destroyed) return;
    destroyed = true;
    const rejectPopup = popupReject;
    popupCleanup?.();
    rejectPopup?.(new AuthError("client_destroyed", "This client has been destroyed."));
    if (wake !== undefined && typeof document !== "undefined" && typeof window !== "undefined") {
      document.removeEventListener("visibilitychange", wake);
      window.removeEventListener("focus", wake);
      window.removeEventListener("online", wake);
    }
    logoutChannel?.close();
    vault?.terminate();
    listeners.clear();
  }

  async function completeLogin(metadata: AuthorizationServerMetadata, transaction: Transaction, code: string): Promise<readonly Record<string, unknown>[] | undefined> {
    const startGen = generation;
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: transaction.redirectUri,
      client_id: options.clientId,
      code_verifier: transaction.codeVerifier,
    });
    for (const resource of transaction.resources) body.append("resource", resource);
    const tokens = await requestToken(metadata, body);
    if (destroyed || generation !== startGen) return discardLate(metadata, tokens);
    const audiences = transaction.resources.length > 0 ? transaction.resources : [metadata.issuer];
    // Nothing of an earlier sign-in goes on: it may be another person's, or another organization's.
    await acceptTokens(metadata, tokens, {
      base: { ...emptySession(), resources: transaction.resources, requestedScope: transaction.scope },
      audiences,
      requestedScope: transaction.scope,
      nonce: transaction.scope.split(" ").includes("openid") ? transaction.nonce : undefined,
      requireIdToken: transaction.scope.split(" ").includes("openid"),
      generation: startGen,
      ...(transaction.maxAge !== undefined ? { maxAge: transaction.maxAge } : {}),
    });
    return tokens.authorization_details;
  }

  /** `refused`: the token that an API did not take. Another one that is here by now is used, without a refresh. */
  async function ensureGrant(resource: string | undefined, { force = false, refused }: Renewal = {}): Promise<void> {
    const startGen = generation;
    const metadata = await loadMetadata();
    if (destroyed || generation !== startGen) throw new AuthError("interaction_required", "Sign in again to continue.");
    // The value read before this lock can be stale. A shared cache returns the latest write.
    await reconcile(metadata);
    if (destroyed || generation !== startGen) throw new AuthError("interaction_required", "Sign in again to continue.");
    if (resource !== undefined && !audienceAllowed(resource, metadata.issuer)) {
      throw new AuthError("invalid_target", "The access token is not for the requested resource.");
    }
    const audience = resource ?? session.resources[0] ?? metadata.issuer;
    const held = session.tokens.get(audience);
    const renew = force && (refused === undefined || held?.token === refused);
    if (!renew && isFresh(held)) return;
    if (!hasRefresh()) {
      if (!renew && held !== undefined && held.expiresAt > now()) return;
      throw new AuthError(
        "interaction_required",
        renew ? "No refresh token is available to refresh this session." : "Sign in again to continue.",
      );
    }
    const body = new URLSearchParams({
      grant_type: "refresh_token",
      client_id: options.clientId,
    });
    if (session.refreshToken !== undefined) body.set("refresh_token", session.refreshToken);
    if (session.resources.length > 0) body.set("resource", audience);
    let tokens: TokenResponse;
    try {
      // One attempt. If the server rotated the token and this response was lost,
      // the next refresh presents the old token, receives invalid_grant, and the session is cleared then.
      tokens = await requestToken(metadata, body);
    } catch (error) {
      if (destroyed || generation !== startGen) throw new AuthError("interaction_required", "Sign in again to continue.");
      if (error instanceof AuthError && CLEAR_REFRESH.has(error.code)) forgetSession(error.code);
      throw error;
    }
    // A client that was destroyed meanwhile still stores the token: the one before is spent, and others may share the store.
    if (generation !== startGen || (await signedOutElsewhere())) {
      if (generation === startGen) forgetSession(null);
      return discardLate(metadata, tokens);
    }
    if (tokens.refresh_token === undefined && tokens.refreshHeld !== true) {
      forgetSession("invalid_grant");
      throw new AuthError("invalid_grant", "The authorization server did not rotate the refresh token.");
    }
    await acceptTokens(metadata, tokens, {
      base: session,
      audiences: [audience],
      requestedScope: held?.scope ?? session.requestedScope,
      requireIdToken: false,
      generation: startGen,
    });
    assertLive();
  }

  /** The stored session is gone. A store that cannot be read says nothing about that. */
  async function signedOutElsewhere(): Promise<boolean> {
    try {
      return (await tokenCache.read()) === null;
    } catch {
      return false;
    }
  }

  function audienceAllowed(resource: string, issuerUrl: string): boolean {
    if (session.resources.length === 0) return resource === issuerUrl;
    return session.resources.includes(resource);
  }

  async function acceptTokens(
    metadata: AuthorizationServerMetadata,
    tokens: TokenResponse,
    expected: {
      /** What the new tokens are added to. */
      readonly base: Session;
      readonly audiences: readonly string[];
      readonly requestedScope: string;
      readonly nonce?: string;
      readonly requireIdToken: boolean;
      readonly maxAge?: number;
      readonly generation: number;
    },
  ): Promise<void> {
    const tokenType = assertTokenType(tokens.token_type, await useDpop(metadata), options.dpop === "required");
    if (tokenType === "DPoP") {
      const tokenJkt = dpopThumbprintFromToken(tokens.access_token);
      if (tokenJkt !== undefined && tokenJkt !== (await publicKeyThumbprint(await dpopKey()))) {
        throw new AuthError("token_bound", "The access token is bound to a different DPoP key.");
      }
    }
    const receivedAt = now();
    const expiresAt = typeof tokens.expires_in === "number" ? receivedAt + tokens.expires_in * 1000 : (expiresAtFromToken(tokens.access_token) ?? receivedAt);
    const { base } = expected;
    const existing = base.tokens.get(expected.audiences[0] ?? "");
    const scope = tokens.scope ?? existing?.scope ?? expected.requestedScope;
    let user = base.user;
    let idToken = base.idToken;
    let authTime = base.authTime;
    if (tokens.id_token !== undefined) {
      const verified = await verifyWithRotation(metadata, (keys) => verifyId(tokens.id_token as string, keys, metadata, expected.nonce));
      if (verified.accessTokenHash !== undefined && !verified.algorithm.startsWith("ML-DSA")) {
        const actual = await accessTokenHash(tokens.access_token, verified.algorithm);
        if (actual !== verified.accessTokenHash) {
          throw new AuthError("invalid_token", "The ID token is not bound to this access token.");
        }
      }
      if (!expected.requireIdToken && base.user !== null && continuesSession(base.user, base.authTime, verified) === false) {
        if (tokens.refreshHeld === true) {
          session = {
            tokens: session.tokens,
            user: session.user,
            resources: session.resources,
            requestedScope: session.requestedScope,
            refreshHeld: true,
            ...(session.idToken !== undefined ? { idToken: session.idToken } : {}),
            ...(session.authTime !== undefined ? { authTime: session.authTime } : {}),
          };
          await persist();
        } else if (tokens.refresh_token !== undefined) {
          session = { ...session, refreshToken: tokens.refresh_token };
          await persist();
        }
        throw new AuthError("invalid_token", "The refreshed ID token does not continue this session.");
      }
      if (expected.maxAge !== undefined) assertAuthAge(verified.authTime, expected.maxAge, now(), clockSkewSeconds);
      user = verified.user;
      idToken = verified.token;
      authTime = verified.authTime ?? authTime;
    } else if (expected.requireIdToken) {
      throw new AuthError("invalid_token", "The token response did not include an ID token.");
    }
    if (generation !== expected.generation) return discardLate(metadata, tokens);
    const next = new Map(base.tokens);
    const held: HeldToken = {
      audience: "",
      token: tokens.access_token,
      scope,
      expiresAt,
      tokenType,
    };
    for (const audience of expected.audiences) next.set(audience, { ...held, audience });
    const refreshHeld = tokens.refreshHeld === true;
    const refreshToken = refreshHeld ? undefined : tokens.refresh_token;
    session = {
      tokens: next,
      user,
      resources: base.resources,
      requestedScope: base.requestedScope,
      ...(refreshToken !== undefined ? { refreshToken } : {}),
      ...(refreshHeld ? { refreshHeld: true } : {}),
      ...(idToken !== undefined ? { idToken } : {}),
      ...(authTime !== undefined ? { authTime } : {}),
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
      // Only a refresh needs the lock.
      if ((await tokenCache.read()) !== null && !(await restoreFresh())) await exclusive(() => restoreLocked());
    } catch (error) {
      session = emptySession();
      if (!isTransient(error)) await Promise.resolve(tokenCache.clear()).catch(() => undefined);
      publish(error instanceof AuthError ? error.code : "network_error");
      return;
    }
    publish(null);
  }

  /** False when the stored access token has to be refreshed first. */
  async function restoreFresh(): Promise<boolean> {
    const metadata = await loadMetadata();
    const stored = await tokenCache.read();
    if (destroyed || stored === null) return true;
    adopt(stored, metadata.issuer);
    const held = session.tokens.get(session.resources[0] ?? metadata.issuer);
    if (hasRefresh() && !isFresh(held)) return false;
    await adoptUser(metadata);
    return true;
  }

  function isFresh(held: HeldToken | undefined): held is HeldToken {
    return held !== undefined && held.expiresAt - leewayMs > now();
  }

  async function adoptUser(metadata: AuthorizationServerMetadata): Promise<void> {
    const startGen = generation;
    if (session.user !== null || session.idToken === undefined) return;
    const verified = await verifyWithRotation(metadata, (keys) => verifyId(session.idToken as string, keys, metadata, undefined));
    if (destroyed || generation !== startGen) return;
    session = { ...session, user: verified.user, ...(verified.authTime !== undefined ? { authTime: verified.authTime } : {}) };
  }

  async function restoreLocked(): Promise<void> {
    const startGen = generation;
    const metadata = await loadMetadata();
    if (destroyed || generation !== startGen) return;
    const stored = await tokenCache.read();
    if (destroyed || generation !== startGen) return;
    if (stored === null) {
      session = emptySession();
      return;
    }
    adopt(stored, metadata.issuer);
    const audience = session.resources[0] ?? metadata.issuer;
    const held = session.tokens.get(audience);
    if (!isFresh(held) && hasRefresh()) {
      await ensureGrant(session.resources.length > 0 ? audience : undefined);
    }
    if (destroyed || generation !== startGen) return;
    await adoptUser(metadata);
  }

  async function reconcile(metadata: AuthorizationServerMetadata): Promise<void> {
    const startGen = generation;
    const stored = await tokenCache.read();
    if (generation !== startGen) return;
    if (stored === null) {
      if (hasRefresh() || session.tokens.size > 0) {
        session = emptySession();
        void vault?.clear();
      }
      return;
    }
    if (stored.refreshToken !== session.refreshToken || session.tokens.size === 0) {
      const prevUser = session.user;
      const prevAuthTime = session.authTime;
      adopt(stored, metadata.issuer);
      if (session.user === null && session.idToken !== undefined) {
        const verified = await verifyWithRotation(metadata, (keys) => verifyId(session.idToken as string, keys, metadata, undefined));
        if (prevUser !== null && !continuesSession(prevUser, prevAuthTime, verified)) {
          session = { ...session, user: prevUser, ...(prevAuthTime !== undefined ? { authTime: prevAuthTime } : {}) };
          throw new AuthError("invalid_token", "The refreshed ID token does not continue this session.");
        }
        session = { ...session, user: verified.user, ...(verified.authTime !== undefined ? { authTime: verified.authTime } : {}) };
        publish(null);
      }
    }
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
    const refreshHeld = stored.refreshToken === undefined && session.refreshHeld === true;
    session = {
      tokens,
      user: sameUser ? session.user : null,
      resources,
      requestedScope: stored.scope ?? session.requestedScope,
      ...(stored.refreshToken !== undefined ? { refreshToken: stored.refreshToken } : {}),
      ...(refreshHeld ? { refreshHeld: true } : {}),
      ...(stored.idToken !== undefined ? { idToken: stored.idToken } : {}),
      ...(stored.authTime !== undefined ? { authTime: stored.authTime } : sameUser && session.authTime !== undefined ? { authTime: session.authTime } : {}),
    };
  }

  function asGrant(held: HeldToken, allowedOrigins: readonly string[] | undefined, expected?: string): Grant {
    const { audience } = held;
    const organization = organizationOf(held);
    const current = async (): Promise<HeldToken> => {
      const latest = await tokenFor(session.resources.length > 0 ? audience : undefined);
      if (latest.audience !== audience) throw new AuthError("invalid_target", "The access token is not for the requested resource.");
      assertOrganization(latest, expected);
      sentTokens.set(grant, latest.token);
      return latest;
    };
    const grant: Grant = {
      audience,
      scope: held.scope,
      expiresAt: held.expiresAt,
      ...(organization !== undefined ? { organization } : {}),
      accessToken: async () => (await current()).token,
      fetch: async (input, init) => {
        assertGrantOrigin(requestUrl(input), audience, allowedOrigins);
        return sendWithToken(input, init, await current());
      },
    };
    return grant;
  }

  /** A token that is fresh, for the session that is stored, needs no lock. */
  async function tokenFor(resource: string | undefined, renewal: Renewal = {}): Promise<HeldToken> {
    if (renewal.force !== true) {
      const fresh = await freshToken(resource);
      if (fresh !== null) return fresh;
    }
    return exclusive(async () => {
      await ensureGrant(resource, renewal);
      const held = session.tokens.get(resource ?? session.resources[0] ?? issuer);
      if (held === undefined) throw new AuthError("interaction_required", "Sign in again to continue.");
      return held;
    });
  }

  async function freshToken(resource: string | undefined): Promise<HeldToken | null> {
    if (resource !== undefined && !audienceAllowed(resource, issuer)) return null;
    const { refreshToken } = session;
    const held = session.tokens.get(resource ?? session.resources[0] ?? issuer);
    if (!isFresh(held)) return null;
    const startGen = generation;
    const stored = await tokenCache.read();
    assertLive();
    return stored !== null && stored.refreshToken === refreshToken && session.refreshToken === refreshToken && generation === startGen ? held : null;
  }

  async function sendWithToken(input: RequestInfo | URL, init: RequestInit | undefined, { token, tokenType }: HeldToken): Promise<Response> {
    const url = requestUrl(input);
    const scheme = tokenType === "DPoP" ? "DPoP" : "Bearer";
    const headers = mergedHeaders(input, init);
    headers.set("authorization", `${scheme} ${token}`);
    const method = init?.method ?? (typeof Request !== "undefined" && input instanceof Request ? input.method : "GET");
    const metadata = await loadMetadata();
    const attachDpop = scheme === "DPoP" && (await useDpop(metadata));
    if (attachDpop) {
      headers.set("DPoP", await createDpopProof(await dpopKey(), { method, url, accessToken: token, nonce: nonceFor(url), now: now() }));
    }
    let response = await fetchImpl(input, { ...init, headers, redirect: init?.redirect ?? "manual" });
    rememberNonce(url, response);
    if (attachDpop && (await nonceChallenge(response))) {
      const nonce = response.headers.get("dpop-nonce");
      if (nonce !== null && nonce.length > 0) {
        nonces.set(new URL(url).origin, nonce);
        headers.set("DPoP", await createDpopProof(await dpopKey(), { method, url, accessToken: token, nonce, now: now() }));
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
    const allowed = new Set<string>(audience === issuer ? [new URL(issuer).origin] : []);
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
    const posted = await sendForm(metadata.tokenEndpoint, body);
    const response = posted.response;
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
      ...(posted.refreshHeld ? { refreshHeld: true } : {}),
      ...(typeof payload["id_token"] === "string" ? { id_token: payload["id_token"] } : {}),
      ...(typeof scope === "string" ? { scope } : {}),
      ...(typeof expiresIn === "number" ? { expires_in: expiresIn } : {}),
      ...(payload["authorization_details"] !== undefined ? { authorization_details: authorizationDetailsFrom(payload["authorization_details"]) } : {}),
    };
  }

  async function postForm(url: string, body: URLSearchParams): Promise<Response> {
    const posted = await sendForm(url, body);
    return posted.response;
  }

  async function sendForm(url: string, body: URLSearchParams): Promise<{ response: Response; refreshHeld: boolean }> {
    const headers = new Headers({ "content-type": "application/x-www-form-urlencoded", accept: "application/json" });
    const metadata = metadataPromise === null ? null : await loadMetadata();
    const dpop = metadata !== null && (await useDpop(metadata));
    if (dpop) {
      headers.set("DPoP", await createDpopProof(await dpopKey(), { method: "POST", url, nonce: nonceFor(url), now: now() }));
    }
    const vaultKind = vault !== null && metadata !== null && (url === metadata.tokenEndpoint || url === metadata.revocationEndpoint) ? (url === metadata.tokenEndpoint ? "token" : "revoke") : null;
    if (vault !== null && metadata !== null && vaultKind !== null) {
      const opened = await vault.init(metadata.issuer, metadata.tokenEndpoint, metadata.revocationEndpoint ?? metadata.tokenEndpoint);
      if (opened.error === "rejected") throw new AuthError("invalid_request", "The token endpoint is not on the issuer.");
      const once = async (): Promise<{ response: Response; refreshHeld: boolean }> => {
        const record: Record<string, string> = {};
        headers.forEach((value, key) => {
          record[key] = value;
        });
        const reply = await vault.exchange(url, record, body.toString(), REQUEST_TIMEOUT_MS, vaultKind);
        if (reply.error === "network") throw new AuthError("network_error", "The authorization server could not be reached.");
        if (reply.error === "rejected") throw new AuthError("invalid_grant", "The refresh token is not available.");
        const status = reply.status >= 200 && reply.status <= 599 ? reply.status : 502;
        return {
          response: new Response(reply.body === null ? null : JSON.stringify(reply.body), { status, headers: { ...reply.headers } }),
          refreshHeld: reply.refreshHeld,
        };
      };
      let posted = await once();
      rememberNonce(url, posted.response);
      if (dpop && (await nonceChallenge(posted.response))) {
        const nonce = posted.response.headers.get("dpop-nonce");
        if (nonce !== null && nonce.length > 0) {
          nonces.set(new URL(url).origin, nonce);
          headers.set("DPoP", await createDpopProof(await dpopKey(), { method: "POST", url, nonce, now: now() }));
          posted = await once();
          rememberNonce(url, posted.response);
        }
      }
      return posted;
    }
    await server?.authenticate(headers, body);
    let response = await request(url, { method: "POST", headers, body });
    rememberNonce(url, response);
    if (dpop && (await nonceChallenge(response))) {
      const nonce = response.headers.get("dpop-nonce");
      if (nonce !== null && nonce.length > 0) {
        nonces.set(new URL(url).origin, nonce);
        headers.set("DPoP", await createDpopProof(await dpopKey(), { method: "POST", url, nonce, now: now() }));
        await server?.authenticate(headers, body);
        response = await request(url, { method: "POST", headers, body });
        rememberNonce(url, response);
      }
    }
    return { response, refreshHeld: false };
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
    if (options.dpop === "required" && metadata.dpopSigningAlgs.length > 0 && !advertised) {
      throw new AuthError("unsupported_alg", "This issuer does not advertise ES256 for DPoP.");
    }
    const explicit = options.dpop === true || options.dpop === "required";
    const wanted = explicit || (options.dpop === undefined && advertised && globalThis.crypto?.subtle !== undefined);
    if (!wanted) {
      dpopChoice = false;
      return false;
    }
    try {
      await dpopKey();
      dpopChoice = true;
      return true;
    } catch (error) {
      if (explicit) throw new AuthError("unsupported_alg", "This browser cannot create a DPoP key.", { cause: error });
      dpopChoice = false;
      return false;
    }
  }

  function dpopKey(): Promise<CryptoKeyPair> {
    if (server !== undefined) return Promise.resolve(server.dpopKey);
    dpopKeyPromise ??= loadOrCreateDpopKey(options.clientId).catch((error: unknown) => {
      dpopKeyPromise = null;
      throw error;
    });
    return dpopKeyPromise;
  }

  function nonceFor(url: string): string | undefined {
    return nonces.get(new URL(url).origin);
  }

  function rememberNonce(url: string, response: Response): void {
    const nonce = response.headers.get("dpop-nonce");
    if (nonce !== null && nonce.length > 0 && nonce.length <= 256) nonces.set(new URL(url).origin, nonce);
  }

  function publish(code: string | null, description?: string): void {
    const error = code === null ? null : { code, ...(description !== undefined ? { description } : {}) };
    snapshot = session.tokens.size === 0 ? { status: "anonymous", user: null, error } : { status: "authenticated", user: session.user, error };
    queueMicrotask(() => {
      if (destroyed) return;
      for (const listener of [...listeners]) listener();
    });
  }

  function forgetSession(code: string | null): void {
    generation += 1;
    session = emptySession();
    void tokenCache.clear();
    void vault?.clear();
    publish(code);
  }

  async function persist(): Promise<void> {
    const list = [...session.tokens.values()].slice(0, MAX_AUDIENCES);
    const primary = list[0];
    if (primary === undefined && !hasRefresh()) {
      await tokenCache.clear();
      return;
    }
    const stored: StoredSession = {
      ...(session.refreshHeld === true || session.refreshToken === undefined ? {} : { refreshToken: session.refreshToken }),
      ...(session.idToken !== undefined ? { idToken: session.idToken } : {}),
      ...(session.authTime !== undefined ? { authTime: session.authTime } : {}),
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
    return runLocked(chain, refreshLock, lockName, async () => {
      holding = true;
      try {
        return await task();
      } finally {
        holding = false;
      }
    });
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

  function waitForPopup(opened: { readonly closed: boolean; close(): void } | null, signal: AbortSignal | undefined): Promise<LoginResult> {
    const target = options.messageTarget ?? globalThis.window;
    if (target === undefined) {
      return Promise.reject(new AuthError("invalid_request", "Provide messageTarget to finish a popup sign-in outside a browser."));
    }
    const prevReject = popupReject;
    popupCleanup?.();
    prevReject?.(new AuthError("interaction_required", "Sign-in was superseded."));
    const origin = new URL(options.redirectUri).origin;
    return new Promise((resolve, reject) => {
      let settled = false;
      const failWith = (error: AuthError): void => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(error);
      };
      const onMessage = (event: Event): void => {
        if (!(event instanceof MessageEvent) || event.origin !== origin) return;
        if (opened !== null && event.source !== opened) return;
        const data: unknown = event.data;
        if (!isRecord(data) || data["type"] !== "authorization_response" || typeof data["url"] !== "string") return;
        settled = true;
        cleanup();
        finishLogin(data["url"]).then(resolve, reject);
      };
      const onAbort = (): void => {
        if (opened !== null) {
          try {
            opened.close();
          } catch {
            // Cross-origin window references may deny close in strict environments.
          }
        }
        failWith(new AuthError("access_denied", "Sign-in was cancelled."));
      };
      const timeoutTimer = setTimeout(() => {
        failWith(new AuthError("interaction_required", "The sign-in window timed out."));
      }, popupTimeoutMs);
      (timeoutTimer as { unref?: () => void }).unref?.();
      const closeTimer =
        opened !== null && "closed" in opened
          ? setInterval(() => {
              try {
                if (opened.closed) failWith(new AuthError("access_denied", "The sign-in window was closed."));
              } catch {
                // Ignore COOP read errors on closed property.
              }
            }, 500)
          : undefined;
      (closeTimer as { unref?: () => void } | undefined)?.unref?.();
      const cleanup = (): void => {
        target.removeEventListener("message", onMessage);
        signal?.removeEventListener("abort", onAbort);
        clearTimeout(timeoutTimer);
        if (closeTimer !== undefined) clearInterval(closeTimer);
        if (popupCleanup === cleanup) popupCleanup = undefined;
        if (popupReject === failWith) popupReject = undefined;
      };
      popupCleanup = cleanup;
      popupReject = failWith;
      target.addEventListener("message", onMessage);
      signal?.addEventListener("abort", onAbort, { once: true });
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
        if (options.dpop !== false) {
          dpopKeyPromise = null;
          dpopChoice = undefined;
          clearDpopMemoryCache(options.clientId);
        }
        if (session.tokens.size === 0 && !hasRefresh()) return;
        forgetSession(null);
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
      if (session.tokens.size === 0 && !hasRefresh()) return;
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
    if (/(?:^|[#?&])(?:access_token|id_token)=/.test(url.hash)) {
      throw new AuthError("implicit_grant_disabled", "This client only accepts an authorization code.");
    }
    const response = responseToken(url);
    if (response !== undefined) {
      const metadata = await loadMetadata();
      const jarmAlgs = metadata.authorizationSigningAlgs.length > 0 ? metadata.authorizationSigningAlgs : metadata.idTokenSigningAlgs;
      return verifyWithRotation(metadata, (keys) =>
        verifyAuthorizationResponse(response, keys, {
          issuer: metadata.issuer,
          clientId: options.clientId,
          now: new Date(now()),
          clockSkewSeconds,
          algorithms: algorithmsFor(jarmAlgs),
        }),
      );
    }
    const code = boundedParam(url, "code", 2048);
    const state = boundedParam(url, "state", 256);
    const error = boundedParam(url, "error", 64);
    const description = boundedParam(url, "error_description", 256);
    const iss = boundedParam(url, "iss", 512);
    return {
      ...(code !== undefined ? { code } : {}),
      ...(state !== undefined ? { state } : {}),
      ...(error !== undefined ? { error } : {}),
      ...(description !== undefined ? { description } : {}),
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

function assertTokenType(value: string, dpop: boolean, required = false): "Bearer" | "DPoP" {
  const type = value.toLowerCase();
  if (type === "dpop") {
    if (!dpop) throw new AuthError("token_bound", "This client only accepts bearer tokens.");
    return "DPoP";
  }
  if (required) throw new AuthError("token_bound", "This client requires DPoP-bound tokens.");
  if (type !== "bearer") throw new AuthError("token_bound", "This client only accepts bearer tokens.");
  return "Bearer";
}

function rejectClientSecret(options: AuthClientOptions): void {
  if ("clientSecret" in options && (options as { clientSecret?: unknown }).clientSecret !== undefined) {
    throw new AuthError("client_secret_unsupported", "This package is a browser client and does not send a client secret. Use @sigilen/server for a confidential client.");
  }
}

function defaultNavigate(url: string): void {
  if (typeof globalThis.window === "undefined" || typeof globalThis.window.location?.assign !== "function") {
    throw new AuthError("invalid_request", "Provide navigate() to start sign-in outside a browser.");
  }
  globalThis.window.location.assign(url);
}

function defaultOpen(url: string): Window | null {
  const opened = globalThis.window?.open(url, "sigilen-login", "popup=yes");
  if (opened === null || opened === undefined) {
    throw new AuthError("invalid_request", "The browser blocked the sign-in window.");
  }
  return opened;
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

function assertLanguageTags(value: string): string {
  const tags = value.split(" ").filter((tag) => tag.length > 0);
  if (tags.length === 0 || tags.length > 8 || value.length > 200 || tags.some((tag) => !/^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$/.test(tag))) {
    throw new AuthError("invalid_request", "uiLocales must be 1 to 8 BCP 47 language tags.");
  }
  return tags.join(" ");
}

function assertReference(value: string, name: string): string {
  if (value.length < 1 || value.length > 128 || /[^\x21-\x7e]/.test(value)) {
    throw new AuthError("invalid_request", `${name} must be 1 to 128 characters.`);
  }
  return value;
}

function assertDatabase(value: string): string {
  if (!/^[a-z][a-z0-9]{1,23}$/.test(value)) {
    throw new AuthError("invalid_request", "database must be 2 to 24 lower-case letters and digits.");
  }
  return value;
}

function assertDisplay(value: string): "page" | "popup" | "touch" | "wap" {
  if (value !== "page" && value !== "popup" && value !== "touch" && value !== "wap") {
    throw new AuthError("invalid_request", "display must be page, popup, touch, or wap.");
  }
  return value;
}

function assertIdTokenHint(value: string): string {
  const parts = value.split(".");
  if (value.length < 20 || value.length > 8192 || parts.length !== 3 || parts.some((part) => part.length === 0 || !/^[A-Za-z0-9_-]+$/.test(part))) {
    throw new AuthError("invalid_request", "idTokenHint must be a compact JWT.");
  }
  return value;
}

function assertClaims(value: string): string {
  if (value.length === 0 || value.length > 4096) {
    throw new AuthError("invalid_request", "claims must be a JSON object.");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new AuthError("invalid_request", "claims must be a JSON object.");
  }
  if (!isRecord(parsed)) throw new AuthError("invalid_request", "claims must be a JSON object.");
  return value;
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

function popupTimeout(value: number | undefined): number {
  if (value === undefined) return 300_000;
  if (!Number.isInteger(value) || value < 1_000 || value > 900_000) {
    throw new AuthError("invalid_request", "popupTimeoutMs must be an integer from 1000 to 900000.");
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
