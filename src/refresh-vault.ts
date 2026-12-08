/**
 * Holds the refresh token outside the page's session object.
 * In a browser the same function runs inside a Web Worker, so the page never
 * receives the token string. Node tests use an in-process copy.
 */

export interface VaultState {
  readonly origin: string | null;
  readonly tokenPath: string | null;
  readonly revokePath: string | null;
  readonly refreshToken: string | null;
}

export type VaultMessage =
  | { readonly type: "init"; readonly origin: string; readonly tokenPath: string; readonly revokePath: string }
  | { readonly type: "clear" }
  | {
      readonly type: "fetch";
      readonly url: string;
      readonly headers: Readonly<Record<string, string>>;
      readonly body: string;
      readonly timeoutMs: number;
      readonly kind: "token" | "revoke";
    };

export interface VaultReply {
  readonly ok: boolean;
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Record<string, unknown> | null;
  readonly refreshHeld: boolean;
  readonly error?: "network" | "rejected";
}

export interface RefreshVault {
  init(origin: string, tokenPath: string, revokePath: string): Promise<VaultReply>;
  exchange(url: string, headers: Readonly<Record<string, string>>, body: string, timeoutMs: number, kind: "token" | "revoke"): Promise<VaultReply>;
  clear(): Promise<void>;
  terminate(): void;
}

export function emptyVaultState(): VaultState {
  return { origin: null, tokenPath: null, revokePath: null, refreshToken: null };
}

export function createRefreshVault(fetchImpl: typeof fetch, useWorker = true): RefreshVault {
  if (useWorker && typeof document !== "undefined" && typeof Worker === "function") {
    try {
      return workerVault();
    } catch {
      // A page that blocks blob workers still keeps the token out of getTokens().
    }
  }
  return localVault(fetchImpl);
}

export function refreshVaultWorkerSource(): string {
  // esbuild names nested functions with a `__name` helper that is not in the blob.
  return `
    function __name(target, value) {
      try { Object.defineProperty(target, "name", { value, configurable: true }); } catch { /* The name is optional. */ }
      return target;
    }
    let state = { origin: null, tokenPath: null, revokePath: null, refreshToken: null };
    const handle = ${handleVaultMessage.toString()};
    addEventListener("message", (event) => {
      const port = event.ports && event.ports[0];
      if (!port) return;
      Promise.resolve(handle(state, event.data, fetch)).then((result) => {
        state = result.state;
        port.postMessage(result.reply);
      });
    });
  `;
}

export async function handleVaultMessage(
  state: VaultState,
  message: VaultMessage,
  fetchImpl: typeof fetch,
): Promise<{ state: VaultState; reply: VaultReply }> {
  const quiet = (current: VaultState, error?: "network" | "rejected"): { state: VaultState; reply: VaultReply } => ({
    state: current,
    reply: {
      ok: error === undefined,
      status: error === undefined ? 204 : 0,
      headers: {},
      body: null,
      refreshHeld: current.refreshToken !== null,
      ...(error !== undefined ? { error } : {}),
    },
  });

  if (message.type === "clear") return quiet({ ...state, refreshToken: null });

  if (message.type === "init") {
    if (state.origin !== null) return quiet(state);
    try {
      const origin = new URL(message.origin).origin;
      const token = new URL(message.tokenPath);
      const revoke = new URL(message.revokePath);
      if (origin === "null" || token.origin === "null" || revoke.origin === "null" || token.origin !== origin || revoke.origin !== origin || token.pathname.length === 0 || revoke.pathname.length === 0) {
        return quiet(state, "rejected");
      }
      return quiet({ ...state, origin, tokenPath: token.pathname, revokePath: revoke.pathname });
    } catch {
      return quiet(state, "rejected");
    }
  }

  const allowed = (url: string, kind: "token" | "revoke"): boolean => {
    if (state.origin === null || state.tokenPath === null || state.revokePath === null) return false;
    try {
      const target = new URL(url);
      const path = kind === "revoke" ? state.revokePath : state.tokenPath;
      return target.origin !== "null" && target.origin === state.origin && target.pathname === path && target.username === "" && target.password === "" && target.search === "" && target.hash === "";
    } catch {
      return false;
    }
  };
  if (!allowed(message.url, message.kind)) return quiet(state, "rejected");

  const params = new URLSearchParams(message.body);
  const grant = params.get("grant_type");
  params.delete("refresh_token");
  if (message.kind === "revoke") {
    params.delete("token");
    if (state.refreshToken === null) return quiet({ ...state, refreshToken: null });
    params.set("token", state.refreshToken);
  } else if (grant === "refresh_token") {
    if (state.refreshToken === null) return quiet(state, "rejected");
    params.set("refresh_token", state.refreshToken);
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), message.timeoutMs);
  let response: Response;
  try {
    response = await fetchImpl(message.url, {
      method: "POST",
      headers: { ...message.headers },
      body: params.toString(),
      redirect: "manual",
      signal: controller.signal,
    });
  } catch {
    return quiet(state, "network");
  } finally {
    clearTimeout(timer);
  }

  let json: Record<string, unknown> = {};
  try {
    const parsed: unknown = await response.json();
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) json = { ...(parsed as Record<string, unknown>) };
  } catch {
    json = {};
  }
  const errorCode = typeof json["error"] === "string" ? json["error"] : null;
  let next = state;
  if (errorCode === "invalid_grant" || errorCode === "invalid_client" || errorCode === "unauthorized_client") {
    next = { ...state, refreshToken: null };
  }
  const issued = json["refresh_token"];
  if (typeof issued === "string" && issued.length > 0 && issued.length <= 4096) {
    next = { ...next, refreshToken: issued };
  } else if (message.kind === "revoke" && response.ok) {
    next = { ...next, refreshToken: null };
  } else if (message.kind === "token" && (grant === "refresh_token" || grant === "authorization_code") && errorCode === null && response.ok) {
    next = { ...next, refreshToken: null };
  }
  delete json["refresh_token"];
  const headers: Record<string, string> = {};
  for (const name of ["content-type", "dpop-nonce", "www-authenticate"]) {
    const value = response.headers.get(name);
    if (value !== null && value.length <= 1024) headers[name] = value;
  }
  return {
    state: next,
    reply: {
      ok: response.ok,
      status: response.status,
      headers,
      body: json,
      refreshHeld: next.refreshToken !== null,
    },
  };
}

function localVault(fetchImpl: typeof fetch): RefreshVault {
  let state = emptyVaultState();
  return {
    async init(origin, tokenPath, revokePath) {
      const result = await handleVaultMessage(state, { type: "init", origin, tokenPath, revokePath }, fetchImpl);
      state = result.state;
      return result.reply;
    },
    async exchange(url, headers, body, timeoutMs, kind) {
      const result = await handleVaultMessage(state, { type: "fetch", url, headers, body, timeoutMs, kind }, fetchImpl);
      state = result.state;
      return result.reply;
    },
    async clear() {
      const result = await handleVaultMessage(state, { type: "clear" }, fetchImpl);
      state = result.state;
    },
    terminate() {},
  };
}

function workerVault(): RefreshVault {
  const blobUrl = URL.createObjectURL(new Blob([refreshVaultWorkerSource()], { type: "text/javascript" }));
  let worker: Worker;
  try {
    worker = new Worker(blobUrl);
  } finally {
    URL.revokeObjectURL(blobUrl);
  }
  let broken = false;
  const pending = new Set<(error: Error) => void>();
  worker.addEventListener("error", () => {
    broken = true;
    const failure = new Error("The refresh vault worker failed.");
    for (const fail of pending) fail(failure);
    pending.clear();
  });
  const send = (message: VaultMessage): Promise<VaultReply> => {
    if (broken) return Promise.reject(new Error("The refresh vault worker failed."));
    return new Promise((resolve, reject) => {
      const channel = new MessageChannel();
      const fail = (error: Error): void => {
        clearTimeout(timer);
        channel.port1.close();
        pending.delete(fail);
        reject(error);
      };
      const timer = setTimeout(() => {
        fail(new Error("The refresh vault did not answer."));
      }, 15_000);
      pending.add(fail);
      channel.port1.onmessage = (event: MessageEvent<VaultReply>) => {
        clearTimeout(timer);
        channel.port1.close();
        pending.delete(fail);
        resolve(event.data);
      };
      worker.postMessage(message, [channel.port2]);
    });
  };
  return {
    init: (origin, tokenPath, revokePath) => send({ type: "init", origin, tokenPath, revokePath }),
    exchange: (url, headers, body, timeoutMs, kind) => send({ type: "fetch", url, headers, body, timeoutMs, kind }),
    async clear() {
      await send({ type: "clear" });
    },
    terminate() {
      broken = true;
      const failure = new Error("The refresh vault was terminated.");
      for (const fail of pending) fail(failure);
      pending.clear();
      worker.terminate();
    },
  };
}
