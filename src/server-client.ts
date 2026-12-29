import { createClient, type AuthClientOptions } from "./client.js";
import { normalizeIssuer } from "./discovery.js";
import { AuthError } from "./errors.js";
import { processRefreshLock, type RefreshLock } from "./lock.js";
import { organizationApiAudience } from "./organization.js";
import { createCodeChallenge } from "./pkce.js";
import type { TokenCache, TransactionStorage } from "./storage.js";
import type { Grant, GrantRequest, LoginOptions, LoginResult, LogoutOptions, SessionSnapshot } from "./types.js";

/** How this server proves which client it is at the token, revocation and pushed authorization endpoints. */
export type ServerClientAuthentication =
  | { readonly method: "client_secret_basic"; readonly clientSecret: string }
  /** `createAssertion` returns a new signed assertion on every call. This package does not hold or use its key. */
  | { readonly method: "private_key_jwt"; createAssertion(issuer: string): Promise<string> };

export interface ServerAuthClientOptions {
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly clientAuthentication: ServerClientAuthentication;
  /** ES256 key pair with a private key that cannot be exported. One for the server, kept as long as its sessions. */
  readonly dpopKey: CryptoKeyPair;
  /** This person's tokens, on the server. Never share one between two sessions. */
  readonly tokenCache: TokenCache;
  /** This person's sign-in in progress, on the server. */
  readonly transactionStorage: TransactionStorage;
  readonly scope: string;
  /** Default: the Organization API of the issuer. Sigilen does not combine that audience with another one. */
  readonly resource?: string;
  /**
   * Which session this is: the same for every client of one session, on every server, and another one for every other
   * session. Refreshes with the same key wait for each other. The name of the lock has only a SHA-256 digest of it.
   */
  readonly sessionKey: string;
  /**
   * Needed when several processes, or isolates of a Worker, serve one session: a refresh token works once, and sending it
   * twice ends the session. Default: a lock in this process only.
   */
  readonly refreshLock?: RefreshLock;
  readonly fetch?: typeof fetch;
  readonly now?: () => number;
}

/**
 * One person's session with Sigilen, on the application's server. The snapshot has no token. `getGrant()` can read the
 * access token, so give a page the answers of your server and never this client's.
 */
export interface ServerAuthClient {
  /** The address to send the browser to. For a step-up, pass `prompt: "login"` and the challenge's values. */
  loginUrl(options?: LoginOptions): Promise<string>;
  /** Pass the full callback address. Give the browser a new session id afterwards. */
  finishLogin(callbackUrl: string): Promise<LoginResult>;
  getGrant(request?: GrantRequest): Promise<Grant>;
  getSnapshot(): SessionSnapshot;
  /** Ends the session and returns the address that ends the one at Sigilen, when there is one. */
  logout(options?: LogoutOptions): Promise<string | null>;
  whenReady(): Promise<void>;
  destroy(): void;
}

/**
 * The sign-in, refresh and DPoP of the browser client for a confidential client on a server. Tokens stay in
 * `tokenCache`, and only sender-constrained ones are accepted.
 */
export function createServerAuthClient(options: ServerAuthClientOptions): ServerAuthClient {
  assertServerKey(options.dpopKey);
  const authenticate = clientAuthenticator(options);
  let target: string | null = null;
  const settings: AuthClientOptions = {
    issuer: options.issuer,
    clientId: options.clientId,
    redirectUri: options.redirectUri,
    scope: options.scope,
    resource: options.resource ?? organizationApiAudience(options.issuer),
    dpop: "required",
    tokenCache: options.tokenCache,
    transactionStorage: options.transactionStorage,
    refreshLock: sessionLock(options),
    refreshOnWake: false,
    navigate: (url) => {
      target = url;
    },
    ...(options.fetch !== undefined ? { fetch: options.fetch } : {}),
    ...(options.now !== undefined ? { now: options.now } : {}),
  };
  const client = createClient(settings, { dpopKey: options.dpopKey, authenticate });

  let last: Promise<unknown> = Promise.resolve();
  /** One at a time, so that a call never gets the address of another one. */
  function addressOf(action: () => Promise<void>): Promise<string | null> {
    const run = last.then(async () => {
      target = null;
      await action();
      return target;
    });
    last = run.catch(() => undefined);
    return run;
  }

  return {
    async loginUrl(login) {
      const url = await addressOf(() => client.startLogin(login));
      if (url === null) throw new AuthError("invalid_request", "The sign-in has no address.");
      return url;
    },
    finishLogin: (callbackUrl) => client.finishLogin(callbackUrl),
    getGrant: (request) => client.getGrant(request),
    getSnapshot: () => client.getSnapshot(),
    logout: (logout) => addressOf(() => client.logout(logout)),
    whenReady: () => client.whenReady(),
    destroy: () => client.destroy(),
  };
}

/** The client names its lock after the application alone, which would make every person wait for every other one. */
function sessionLock({ issuer, clientId, sessionKey, refreshLock = processRefreshLock() }: ServerAuthClientOptions): RefreshLock {
  if (sessionKey.trim() === "") throw new AuthError("invalid_request", "sessionKey is empty.");
  const name = createCodeChallenge(JSON.stringify([normalizeIssuer(issuer), clientId, sessionKey])).then(
    (digest) => `sigilen:${encodeURIComponent(clientId)}:${digest}`,
  );
  return { request: async (_name, callback) => refreshLock.request(await name, callback) };
}

function assertServerKey({ privateKey, publicKey }: CryptoKeyPair): void {
  const fits = [privateKey, publicKey].every(({ algorithm }) => algorithm.name === "ECDSA" && "namedCurve" in algorithm && algorithm.namedCurve === "P-256");
  if (!fits || !privateKey.usages.includes("sign")) {
    throw new AuthError("unsupported_alg", "dpopKey must be an ES256 key pair that can sign.");
  }
  if (privateKey.extractable) throw new AuthError("invalid_request", "The private key of dpopKey must not be extractable.");
}

function clientAuthenticator({ clientAuthentication, clientId, ...options }: ServerAuthClientOptions) {
  const issuer = normalizeIssuer(options.issuer);
  if (clientAuthentication.method === "client_secret_basic") {
    const { clientSecret } = clientAuthentication;
    if (clientSecret.length === 0) throw new AuthError("invalid_request", "The client secret is empty.");
    const credentials = `Basic ${btoa(`${formEncoded(clientId)}:${formEncoded(clientSecret)}`)}`;
    return async (headers: Headers): Promise<void> => {
      headers.set("authorization", credentials);
    };
  }
  return async (_headers: Headers, body: URLSearchParams): Promise<void> => {
    body.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
    body.set("client_assertion", await clientAuthentication.createAssertion(issuer));
  };
}

/** RFC 6749 section 2.3.1: the id and the secret are form-encoded before they are joined. */
function formEncoded(value: string): string {
  return new URLSearchParams({ v: value }).toString().slice(2);
}
