import { errors, type JWTVerifyGetKey } from "jose";
import { randomUrlToken } from "./base64url.js";
import { isAuthorizationCallback, withoutAuthorizationResponse } from "./callback.js";
import { browserRefreshLock, runLocked, type LockChain } from "./lock.js";
import { assertApplicationUrl, discoveryUrl, normalizeIssuer, parseMetadata, type AuthorizationServerMetadata } from "./discovery.js";
import { AuthError, assertClientSecretPlacement, isBrowserDocument } from "./errors.js";
import { createCodeChallenge, createCodeVerifier } from "./pkce.js";
import {
  memoryTokenCache,
  memoryTransactionStorage,
  sessionTransactionStorage,
  type StoredSession,
  type TokenCache,
  type TransactionStorage,
} from "./storage.js";
import type { Grant, GrantRequest, LoginOptions, LoginResult, LogoutOptions, SessionSnapshot, User } from "./types.js";
import {
  accessTokenExpired,
  accessTokenHash,
  isJwks,
  localKeys,
  userInfoFromBody,
  verifyAccessToken,
  verifyIdToken,
  type VerifiedAccessToken,
} from "./verify.js";

const TRANSACTION_TTL_MS = 600_000;
const JWKS_MAX_AGE_MS = 300_000;
const REQUEST_TIMEOUT_MS = 10_000;
const MAX_TRANSACTIONS = 4;

export interface AuthClientOptions {
  /** Tenant issuer, for example `https://acme.verifyx.example`. */
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri: string;
  /** Defaults to `openid profile email`. Include `offline_access` to receive a refresh token. */
  readonly scope?: string;
  /** RFC 8707 resource indicator. This becomes the access token audience. */
  readonly resource?: string;
  /**
   * Confidential clients only. Sent to the token and revocation endpoints, never to the browser redirect.
   * Refused when this code is running in a document.
   */
  readonly clientSecret?: string;
  readonly transactionStorage?: TransactionStorage;
  readonly tokenCache?: TokenCache;
  readonly fetch?: typeof fetch;
  readonly navigate?: (url: string) => void;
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
}

export interface AuthClient {
  startLogin(options?: LoginOptions): Promise<void>;
  /**
   * Finish a redirect if this URL is an authorization response. Returns null on
   * an ordinary page load. Call it on every load, then render.
   */
  handleRedirect(callbackUrl?: string): Promise<LoginResult | null>;
  finishLogin(callbackUrl?: string): Promise<LoginResult>;
  getGrant(request?: GrantRequest): Promise<Grant>;
  /** False unless a verified, unexpired access token contains this exact scope. Never calls the network. */
  hasScope(scope: string, request?: GrantRequest): boolean;
  fetchUser(): Promise<ReturnType<typeof userInfoFromBody>>;
  logout(options?: LogoutOptions): Promise<void>;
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
  readonly resource?: string;
  readonly appState?: string;
  readonly maxAge?: number;
}

interface Session {
  readonly grant: VerifiedAccessToken | null;
  readonly refreshToken?: string;
  readonly idToken?: string;
  readonly user: User | null;
  readonly resource?: string;
}

const SERVER_SNAPSHOT: SessionSnapshot = Object.freeze({
  status: "loading",
  user: null,
  error: null,
});

const EMPTY_SESSION: Session = { grant: null, user: null };

export function createAuthClient(options: AuthClientOptions): AuthClient {
  const issuer = normalizeIssuer(options.issuer);
  assertClientSecretPlacement(options.clientSecret, isBrowserDocument());
  assertApplicationUrl(options.redirectUri, "redirectUri");
  assertClientId(options.clientId);
  const defaultScope = options.scope ?? "openid profile email";
  assertScope(defaultScope);
  if (options.resource !== undefined) assertResource(options.resource);
  const leewayMs = seconds(options.leewaySeconds, 60, 300, "leewaySeconds") * 1000;
  const clockSkewSeconds = seconds(options.clockSkewSeconds, 30, 120, "clockSkewSeconds");
  const fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
  const navigate = options.navigate ?? defaultNavigate;
  const now = options.now ?? Date.now;
  const transactions = options.transactionStorage ?? defaultTransactionStorage();
  const tokenCache = options.tokenCache ?? memoryTokenCache();
  const transactionKey = `verifyx.tx.${options.clientId}`;

  let session: Session = EMPTY_SESSION;
  let snapshot: SessionSnapshot = SERVER_SNAPSHOT;
  const listeners = new Set<() => void>();
  let metadataPromise: Promise<AuthorizationServerMetadata> | null = null;
  let jwksCache: { readonly keys: JWTVerifyGetKey; readonly at: number } | null = null;
  const chain: LockChain = { current: Promise.resolve() };
  const refreshLock = browserRefreshLock();
  const lockName = `verifyx:${encodeURIComponent(options.clientId)}`;

  const ready = restore();
  const logoutChannel = openLogoutChannel();
  if (options.refreshOnWake !== false) attachWakeRefresh();

  return {
    startLogin,
    handleRedirect,
    finishLogin,
    getGrant,
    hasScope,
    fetchUser,
    logout,
    getSnapshot: () => snapshot,
    getServerSnapshot: () => SERVER_SNAPSHOT,
    subscribe(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    whenReady: () => ready,
  };

  async function startLogin(login: LoginOptions = {}): Promise<void> {
    await ready;
    const metadata = await loadMetadata();
    if (metadata.requirePushedAuthorizationRequests) {
      throw new AuthError("par_required", "This issuer requires a pushed authorization request, which this client does not send.");
    }
    if (metadata.codeChallengeMethods.length > 0 && !metadata.codeChallengeMethods.includes("S256")) {
      throw new AuthError("pkce_unavailable", "This issuer does not support S256 PKCE.");
    }
    if (metadata.grantTypes.length > 0 && !metadata.grantTypes.includes("authorization_code")) {
      throw new AuthError("unsupported_grant", "This issuer does not support the authorization code grant.");
    }
    const scope = login.scope ?? defaultScope;
    const resource = login.resource ?? options.resource;
    assertScope(scope);
    if (resource !== undefined) assertResource(resource);
    const appState = login.appState;
    if (appState !== undefined) assertAppState(appState);
    if (login.loginHint !== undefined && (login.loginHint.length === 0 || login.loginHint.length > 320)) {
      throw new AuthError("invalid_request", "loginHint must be 1 to 320 characters.");
    }
    if (login.maxAge !== undefined && (!Number.isInteger(login.maxAge) || login.maxAge < 0)) {
      throw new AuthError("invalid_request", "maxAge must be a non-negative integer.");
    }

    const codeVerifier = createCodeVerifier();
    const transaction: Transaction = {
      state: randomUrlToken(),
      nonce: randomUrlToken(),
      codeVerifier,
      redirectUri: options.redirectUri,
      scope,
      createdAt: now(),
      ...(resource !== undefined ? { resource } : {}),
      ...(appState !== undefined ? { appState } : {}),
      ...(login.maxAge !== undefined ? { maxAge: login.maxAge } : {}),
    };
    await saveTransaction(transaction);
    const url = new URL(metadata.authorizationEndpoint);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", options.clientId);
    url.searchParams.set("redirect_uri", options.redirectUri);
    url.searchParams.set("scope", scope);
    url.searchParams.set("state", transaction.state);
    url.searchParams.set("code_challenge", await createCodeChallenge(codeVerifier));
    url.searchParams.set("code_challenge_method", "S256");
    if (scope.split(" ").includes("openid")) url.searchParams.set("nonce", transaction.nonce);
    if (resource !== undefined) url.searchParams.set("resource", resource);
    if (login.loginHint !== undefined) url.searchParams.set("login_hint", login.loginHint);
    if (login.prompt !== undefined) url.searchParams.set("prompt", login.prompt);
    if (login.maxAge !== undefined) url.searchParams.set("max_age", String(login.maxAge));
    if (login.uiLocales !== undefined) url.searchParams.set("ui_locales", assertLanguageTags(login.uiLocales));
    if (login.acrValues !== undefined) url.searchParams.set("acr_values", assertAcrValues(login.acrValues));
    navigate(url.href);
  }

  async function handleRedirect(callbackUrl?: string): Promise<LoginResult | null> {
    const url = callbackUrl ?? currentBrowserUrl();
    if (url === null || !isAuthorizationCallback(url)) return null;
    return finishLogin(url);
  }

  async function finishLogin(callbackUrl?: string): Promise<LoginResult> {
    await ready;
    const raw = callbackUrl ?? currentLocation();
    clearCurrentAuthorizationResponse(raw);
    const callback = readCallback(raw);
    if (callback.error !== undefined) {
      if (callback.state !== undefined) await deleteTransaction(callback.state);
      const code = oauthCode(callback.error);
      publish(code);
      throw new AuthError(code, "Sign-in was not completed.");
    }
    if (callback.code === undefined || callback.state === undefined) {
      throw new AuthError("invalid_request", "The sign-in redirect did not include a code and state.");
    }
    const metadata = await loadMetadata();
    let transaction: Transaction;
    try {
      transaction = await exclusive(async () => {
        const found = await takeTransaction(callback.state as string);
        if (found === null) {
          throw new AuthError("invalid_state", "The sign-in state does not match a request from this client.");
        }
        if ((metadata.issParameterSupported || callback.iss !== undefined) && callback.iss !== metadata.issuer) {
          throw new AuthError("invalid_request", "The sign-in redirect named a different issuer.");
        }
        await completeLogin(metadata, found, callback.code as string);
        return found;
      });
    } catch (error) {
      publish(error instanceof AuthError ? error.code : "invalid_token");
      throw error;
    }
    publish(null);
    return {
      snapshot,
      ...(transaction.appState !== undefined ? { appState: transaction.appState } : {}),
    };
  }

  async function getGrant(request: GrantRequest = {}): Promise<Grant> {
    await ready;
    if (request.resource !== undefined) assertResource(request.resource);
    if (request.scope !== undefined) assertScopeList(request.scope);
    return exclusive(async () => {
      await ensureGrant(request.resource);
      const grant = session.grant;
      if (grant === null) throw new AuthError("interaction_required", "Sign in again to continue.");
      if (request.resource !== undefined && !grant.audiences.includes(request.resource)) {
        throw new AuthError("invalid_target", "The access token is not for the requested resource.");
      }
      if (request.scope !== undefined && !scopeCovers(grant.scope, request.scope)) {
        throw new AuthError("insufficient_scope", "The access token does not include the requested scope.");
      }
      const audience = request.resource ?? grant.audiences[0] ?? "";
      return asGrant(grant, audience);
    });
  }

  function hasScope(scope: string, request: GrantRequest = {}): boolean {
    const grant = session.grant;
    if (grant === null || grant.expiresAt <= now()) return false;
    if (request.resource !== undefined && !grant.audiences.includes(request.resource)) return false;
    return scope.length > 0 && !scope.includes(" ") && scopeCovers(grant.scope, scope);
  }

  async function fetchUser() {
    const metadata = await loadMetadata();
    if (metadata.userinfoEndpoint === undefined) {
      throw new AuthError("userinfo_unavailable", "This issuer does not publish a userinfo endpoint.");
    }
    const grant = await getGrant();
    const response = await grant.fetch(metadata.userinfoEndpoint, { method: "GET" });
    if (response.status === 401) throw new AuthError("invalid_token", "The user info request was rejected.");
    if (response.status !== 200) throw new AuthError("userinfo_failed", "The user info request failed.");
    let body: unknown;
    try {
      body = await response.json();
    } catch {
      throw new AuthError("userinfo_failed", "The user info response was not JSON.");
    }
    return userInfoFromBody(body, session.user?.sub);
  }

  async function logout(logoutOptions: LogoutOptions = {}): Promise<void> {
    await ready;
    if (logoutOptions.returnTo !== undefined) assertApplicationUrl(logoutOptions.returnTo, "returnTo");
    const refreshToken = session.refreshToken;
    const idToken = session.idToken;
    session = EMPTY_SESSION;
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
      if (options.clientSecret !== undefined) body.set("client_secret", options.clientSecret);
      await postForm(metadata.revocationEndpoint, body).catch(() => undefined);
    }
    if (metadata?.endSessionEndpoint !== undefined) {
      const url = new URL(metadata.endSessionEndpoint);
      url.searchParams.set("client_id", options.clientId);
      if (idToken !== undefined) url.searchParams.set("id_token_hint", idToken);
      if (logoutOptions.returnTo !== undefined) url.searchParams.set("post_logout_redirect_uri", logoutOptions.returnTo);
      navigate(url.href);
    }
  }

  async function completeLogin(metadata: AuthorizationServerMetadata, transaction: Transaction, code: string): Promise<void> {
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: transaction.redirectUri,
      client_id: options.clientId,
      code_verifier: transaction.codeVerifier,
    });
    if (transaction.resource !== undefined) body.set("resource", transaction.resource);
    if (options.clientSecret !== undefined) body.set("client_secret", options.clientSecret);
    const tokens = await requestToken(metadata, body);
    await acceptTokens(metadata, tokens, {
      resource: transaction.resource,
      nonce: transaction.scope.split(" ").includes("openid") ? transaction.nonce : undefined,
      requireIdToken: transaction.scope.split(" ").includes("openid"),
      ...(transaction.maxAge !== undefined ? { maxAge: transaction.maxAge } : {}),
    });
  }

  async function ensureGrant(resource: string | undefined): Promise<void> {
    const grant = session.grant;
    const audienceOk = resource === undefined || (grant !== null && grant.audiences.includes(resource));
    if (grant !== null && audienceOk && grant.expiresAt - leewayMs > now()) return;
    if (session.refreshToken === undefined) {
      if (grant !== null && audienceOk && grant.expiresAt > now()) return;
      throw new AuthError("interaction_required", "Sign in again to continue.");
    }
    const metadata = await loadMetadata();
    const body = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: session.refreshToken,
      client_id: options.clientId,
    });
    const requested = resource ?? session.resource;
    if (requested !== undefined) body.set("resource", requested);
    if (options.clientSecret !== undefined) body.set("client_secret", options.clientSecret);
    const publicClient = options.clientSecret === undefined;
    let tokens: TokenResponse;
    try {
      // One attempt. The refresh token may already have been spent if the response was lost.
      tokens = await requestToken(metadata, body);
    } catch (error) {
      if (publicClient || (error instanceof AuthError && error.code === "invalid_grant")) forgetSession();
      throw error;
    }
    if (tokens.refresh_token !== undefined) {
      session = { ...session, refreshToken: tokens.refresh_token };
      await persist();
    } else if (publicClient) {
      forgetSession();
      throw new AuthError("invalid_grant", "The authorization server did not rotate the refresh token.");
    }
    await acceptTokens(metadata, tokens, { resource: requested, requireIdToken: false });
  }

  async function acceptTokens(
    metadata: AuthorizationServerMetadata,
    tokens: TokenResponse,
    expected: { readonly resource: string | undefined; readonly nonce?: string; readonly requireIdToken: boolean; readonly maxAge?: number },
  ): Promise<void> {
    if (tokens.token_type !== undefined && tokens.token_type.toLowerCase() !== "bearer") {
      throw new AuthError("token_bound", "This client only accepts bearer tokens.");
    }
    const keys = await signingKeys(metadata, false);
    const audience = expected.resource ?? metadata.issuer;
    let access: VerifiedAccessToken;
    try {
      access = await verifyAccess(tokens.access_token, keys, metadata, audience);
    } catch (error) {
      if (error instanceof errors.JWKSNoMatchingKey) {
        access = await verifyAccess(tokens.access_token, await signingKeys(metadata, true), metadata, audience);
      } else {
        throw error;
      }
    }
    let user = session.user;
    let idToken = session.idToken;
    if (tokens.id_token !== undefined) {
      const verified = await verifyId(tokens.id_token, keys, metadata, expected.nonce);
      if (verified.accessTokenHash !== undefined) {
        const actual = await accessTokenHash(tokens.access_token, verified.algorithm);
        if (actual !== verified.accessTokenHash) {
          throw new AuthError("invalid_token", "The ID token is not bound to this access token.");
        }
      }
      if (verified.subject !== access.subject) {
        throw new AuthError("invalid_token", "The ID token subject did not match the access token.");
      }
      if (expected.maxAge !== undefined) assertAuthAge(verified.authTime, expected.maxAge, now(), clockSkewSeconds);
      user = verified.user;
      idToken = verified.token;
    } else if (expected.requireIdToken) {
      throw new AuthError("invalid_token", "The token response did not include an ID token.");
    }
    const refreshToken = tokens.refresh_token ?? session.refreshToken;
    session = {
      grant: access,
      user,
      ...(refreshToken !== undefined ? { refreshToken } : {}),
      ...(idToken !== undefined ? { idToken } : {}),
      ...(expected.resource !== undefined ? { resource: expected.resource } : {}),
    };
    await persist();
    publish(null);
  }

  async function verifyAccess(token: string, keys: JWTVerifyGetKey, metadata: AuthorizationServerMetadata, audience: string) {
    return verifyAccessToken(token, keys, {
      issuer: metadata.issuer,
      audience,
      clientId: options.clientId,
      now: new Date(now()),
      clockSkewSeconds,
    });
  }

  async function verifyId(token: string, keys: JWTVerifyGetKey, metadata: AuthorizationServerMetadata, nonce: string | undefined) {
    return verifyIdToken(token, keys, {
      issuer: metadata.issuer,
      clientId: options.clientId,
      now: new Date(now()),
      clockSkewSeconds,
      ...(nonce !== undefined ? { nonce } : {}),
    });
  }

  async function restore(): Promise<void> {
    try {
      const stored = await tokenCache.read();
      if (stored !== null) await restoreStored(stored);
    } catch {
      session = EMPTY_SESSION;
      await tokenCache.clear();
    }
    publish(null);
  }

  async function restoreStored(stored: StoredSession): Promise<void> {
    session = {
      grant: null,
      user: null,
      ...(stored.refreshToken !== undefined ? { refreshToken: stored.refreshToken } : {}),
      ...(stored.idToken !== undefined ? { idToken: stored.idToken } : {}),
      ...(stored.resource !== undefined ? { resource: stored.resource } : {}),
    };
    if (stored.accessToken === undefined) {
      if (stored.refreshToken !== undefined) await ensureGrant(stored.resource);
      return;
    }
    const metadata = await loadMetadata();
    const live = !accessTokenExpired(stored.accessToken, now(), clockSkewSeconds);
    if (!live) {
      if (stored.refreshToken === undefined) return;
      await ensureGrant(stored.resource);
      return;
    }
    const keys = await signingKeys(metadata, false);
    const audience = stored.resource ?? metadata.issuer;
    const access = await verifyAccess(stored.accessToken, keys, metadata, audience);
    let user: User | null = null;
    if (stored.idToken !== undefined) {
      try {
        const verified = await verifyId(stored.idToken, keys, metadata, undefined);
        if (verified.subject === access.subject) user = verified.user;
      } catch {
        user = null;
      }
    }
    session = {
      grant: access,
      user,
      ...(stored.refreshToken !== undefined ? { refreshToken: stored.refreshToken } : {}),
      ...(stored.idToken !== undefined ? { idToken: stored.idToken } : {}),
      ...(stored.resource !== undefined ? { resource: stored.resource } : {}),
    };
  }

  function asGrant(access: VerifiedAccessToken, audience: string): Grant {
    return {
      audience,
      scope: access.scope,
      expiresAt: access.expiresAt,
      accessToken: () => currentAccessToken(),
      fetch: async (input, init) => {
        const token = await currentAccessToken();
        const headers = new Headers(init?.headers);
        headers.set("authorization", `Bearer ${token}`);
        return fetchImpl(input, { ...init, headers, redirect: init?.redirect ?? "manual" });
      },
    };
  }

  async function currentAccessToken(): Promise<string> {
    return exclusive(async () => {
      await ensureGrant(session.resource);
      const grant = session.grant;
      if (grant === null) throw new AuthError("interaction_required", "Sign in again to continue.");
      return grant.token;
    });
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
    if (!force && jwksCache !== null && now() - jwksCache.at < JWKS_MAX_AGE_MS) return jwksCache.keys;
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
      throw new AuthError(code, "The token request failed.");
    }
    if (!isRecord(payload) || typeof payload["access_token"] !== "string") {
      throw new AuthError("invalid_token", "The token response did not include an access token.");
    }
    const tokenType = payload["token_type"];
    if (typeof tokenType !== "string" || tokenType.length === 0) {
      throw new AuthError("invalid_token", "The token response did not include a token type.");
    }
    if (tokenType.toLowerCase() !== "bearer") {
      throw new AuthError("token_bound", "This client only accepts bearer tokens.");
    }
    const expiresIn = payload["expires_in"];
    if (expiresIn !== undefined && (typeof expiresIn !== "number" || !Number.isFinite(expiresIn) || expiresIn < 0)) {
      throw new AuthError("invalid_token", "The token response expiry was not a number.");
    }
    return {
      access_token: payload["access_token"],
      token_type: tokenType,
      ...(typeof payload["refresh_token"] === "string" ? { refresh_token: payload["refresh_token"] } : {}),
      ...(typeof payload["id_token"] === "string" ? { id_token: payload["id_token"] } : {}),
    };
  }

  async function postForm(url: string, body: URLSearchParams): Promise<Response> {
    return request(url, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
      body,
    });
  }

  async function request(url: string, init: RequestInit): Promise<Response> {
    try {
      return await fetchImpl(url, { ...init, redirect: "manual", signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
    } catch {
      throw new AuthError("network_error", "The authorization server could not be reached.");
    }
  }

  function publish(code: string | null): void {
    const error = code === null ? null : { code };
    snapshot =
      session.grant === null
        ? { status: "anonymous", user: null, error }
        : { status: "authenticated", user: session.user, error };
    // Notify after the current token operation releases its lock, so a listener can call getGrant.
    queueMicrotask(() => {
      for (const listener of [...listeners]) listener();
    });
  }

  function forgetSession(): void {
    session = EMPTY_SESSION;
    void tokenCache.clear();
    publish(null);
  }

  async function persist(): Promise<void> {
    const stored: StoredSession = {
      ...(session.grant !== null ? { accessToken: session.grant.token } : {}),
      ...(session.refreshToken !== undefined ? { refreshToken: session.refreshToken } : {}),
      ...(session.idToken !== undefined ? { idToken: session.idToken } : {}),
      ...(session.resource !== undefined ? { resource: session.resource } : {}),
    };
    if (stored.accessToken === undefined && stored.refreshToken === undefined) {
      await tokenCache.clear();
      return;
    }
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
      return parsed.filter(isTransaction);
    } catch {
      return [];
    }
  }

  function exclusive<T>(task: () => Promise<T>): Promise<T> {
    return runLocked(chain, refreshLock, lockName, task);
  }

  function openLogoutChannel(): BroadcastChannel | undefined {
    if (typeof BroadcastChannel === "undefined") return undefined;
    try {
    const channel = new BroadcastChannel(lockName);
    // Node keeps the process alive for an open channel. A browser has no unref.
    (channel as BroadcastChannel & { unref?: () => void }).unref?.();
    channel.addEventListener("message", (event: MessageEvent<unknown>) => {
        if (!isRecord(event.data) || event.data["type"] !== "logout") return;
        if (session.grant === null && session.refreshToken === undefined) return;
        forgetSession();
      });
      return channel;
    } catch {
      return undefined;
    }
  }

  function attachWakeRefresh(): void {
    if (typeof document === "undefined" || typeof window === "undefined") return;
    const wake = (event: Event) => {
      if (event.type === "visibilitychange" && document.visibilityState !== "visible") return;
      if (session.grant === null && session.refreshToken === undefined) return;
      void exclusive(async () => {
        try {
          await ensureGrant(session.resource);
        } catch {
          // The next getGrant reports a refresh that failed.
        }
      });
    };
    document.addEventListener("visibilitychange", wake);
    window.addEventListener("focus", wake);
    window.addEventListener("online", wake);
  }
}

interface TokenResponse {
  readonly access_token: string;
  readonly token_type?: string;
  readonly refresh_token?: string;
  readonly id_token?: string;
}

function defaultNavigate(url: string): void {
  if (typeof globalThis.window === "undefined" || typeof globalThis.window.location?.assign !== "function") {
    throw new AuthError("navigation_unavailable", "Provide navigate() to start sign-in outside a browser.");
  }
  globalThis.window.location.assign(url);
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
  if (authTime === undefined) {
    throw new AuthError("invalid_token", "The ID token did not include auth_time.");
  }
  const nowSec = Math.floor(nowMs / 1000);
  if (authTime > nowSec + skewSeconds) {
    throw new AuthError("invalid_token", "The ID token auth_time is in the future.");
  }
  if (nowSec - skewSeconds > authTime + maxAge) {
    throw new AuthError("login_required", "The sign-in is older than max_age.");
  }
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

function readCallback(value: string): { code?: string; state?: string; error?: string; iss?: string } {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new AuthError("invalid_request", "The callback URL is not absolute.");
  }
  if (url.hash.includes("access_token") || url.hash.includes("id_token")) {
    throw new AuthError("implicit_grant_disabled", "This client only accepts an authorization code.");
  }
  return {
    ...(boundedParam(url, "code", 2048) !== undefined ? { code: boundedParam(url, "code", 2048) } : {}),
    ...(boundedParam(url, "state", 256) !== undefined ? { state: boundedParam(url, "state", 256) } : {}),
    ...(boundedParam(url, "error", 64) !== undefined ? { error: boundedParam(url, "error", 64) } : {}),
    ...(boundedParam(url, "iss", 512) !== undefined ? { iss: boundedParam(url, "iss", 512) } : {}),
  };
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
  if (scope.length === 0 || scope.length > 512) {
    throw new AuthError("invalid_request", "scope must be 1 to 512 characters.");
  }
}

function assertScopeList(scope: string): void {
  assertScope(scope);
}

function assertResource(resource: string): void {
  assertApplicationUrl(resource, "resource");
}

function assertAppState(value: string): void {
  if (value.length > 512 || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new AuthError("invalid_request", "appState must be at most 512 characters without control characters.");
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
  return (
    typeof value["state"] === "string" &&
    typeof value["nonce"] === "string" &&
    typeof value["codeVerifier"] === "string" &&
    typeof value["redirectUri"] === "string" &&
    typeof value["scope"] === "string" &&
    typeof value["createdAt"] === "number" &&
    (value["maxAge"] === undefined || (typeof value["maxAge"] === "number" && Number.isInteger(value["maxAge"]) && value["maxAge"] >= 0))
  );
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
