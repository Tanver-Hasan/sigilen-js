/** PKCE `state`, `nonce`, and `code_verifier` for an in-flight redirect. */
export interface TransactionStorage {
  get(key: string): Promise<string | null> | string | null;
  set(key: string, value: string): Promise<void> | void;
  delete(key: string): Promise<void> | void;
}

/**
 * Tokens this client may persist. A custom cache is the only supported place
 * for a refresh token that must survive a reload. Do not use localStorage.
 * A cache shared by more than one tab must return the latest write.
 */
export interface StoredAccessToken {
  readonly audience: string;
  readonly token: string;
  readonly scope: string;
  readonly expiresAt: number;
  readonly tokenType?: "Bearer" | "DPoP";
}

export interface StoredSession {
  readonly accessToken?: string;
  readonly refreshToken?: string;
  readonly idToken?: string;
  readonly resource?: string;
  readonly resources?: readonly string[];
  readonly tokens?: readonly StoredAccessToken[];
  readonly scope?: string;
  readonly expiresAt?: number;
  readonly authTime?: number;
  /** Session id from the ID token `sid` claim. */
  readonly sid?: string;
}

export interface TokenCache {
  read(): Promise<StoredSession | null> | StoredSession | null;
  write(session: StoredSession): Promise<void> | void;
  clear(): Promise<void> | void;
}

export function memoryTransactionStorage(): TransactionStorage {
  const values = new Map<string, string>();
  return {
    get: (key) => values.get(key) ?? null,
    set: (key, value) => {
      values.set(key, value);
    },
    delete: (key) => {
      values.delete(key);
    },
  };
}

export function memoryTokenCache(): TokenCache {
  let session: StoredSession | null = null;
  return {
    read: () => session,
    write: (next) => {
      session = next;
    },
    clear: () => {
      session = null;
    },
  };
}

export function sessionTransactionStorage(): TransactionStorage {
  return browserStorage(globalThis.sessionStorage);
}

/**
 * Tab-scoped token cache. Any script that can run on the page can read it.
 * Prefer {@link memoryTokenCache} unless a reload must keep the session.
 */
export function sessionTokenCache(): TokenCache {
  const storage = globalThis.sessionStorage;
  return {
    read: () => {
      const raw = storage.getItem(SESSION_TOKEN_KEY);
      if (raw === null) return null;
      return parseStoredSession(raw);
    },
    write: (session) => {
      storage.setItem(SESSION_TOKEN_KEY, JSON.stringify(session));
    },
    clear: () => {
      storage.removeItem(SESSION_TOKEN_KEY);
    },
  };
}

const SESSION_TOKEN_KEY = "verifyx.session";

function browserStorage(storage: Storage): TransactionStorage {
  return {
    get: (key) => storage.getItem(key),
    set: (key, value) => {
      storage.setItem(key, value);
    },
    delete: (key) => {
      storage.removeItem(key);
    },
  };
}

function parseStoredSession(raw: string): StoredSession | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!isRecord(parsed)) return null;
  const accessToken = boundedString(parsed["accessToken"], 8192);
  const refreshToken = boundedString(parsed["refreshToken"], 4096);
  const idToken = boundedString(parsed["idToken"], 8192);
  const resource = boundedString(parsed["resource"], 512);
  const scope = boundedString(parsed["scope"], 512);
  const resources = stringList(parsed["resources"]);
  const tokens = storedTokens(parsed["tokens"]);
  const expiresAt = typeof parsed["expiresAt"] === "number" && Number.isFinite(parsed["expiresAt"]) ? parsed["expiresAt"] : undefined;
  const authTime = typeof parsed["authTime"] === "number" && Number.isInteger(parsed["authTime"]) ? parsed["authTime"] : undefined;
  const sid = sessionId(parsed["sid"]);
  if (accessToken === undefined && refreshToken === undefined && (tokens === undefined || tokens.length === 0)) return null;
  return {
    ...(accessToken !== undefined ? { accessToken } : {}),
    ...(refreshToken !== undefined ? { refreshToken } : {}),
    ...(idToken !== undefined ? { idToken } : {}),
    ...(resource !== undefined ? { resource } : {}),
    ...(resources !== undefined ? { resources } : {}),
    ...(tokens !== undefined ? { tokens } : {}),
    ...(scope !== undefined ? { scope } : {}),
    ...(expiresAt !== undefined ? { expiresAt } : {}),
    ...(authTime !== undefined ? { authTime } : {}),
    ...(sid !== undefined ? { sid } : {}),
  };
}

function stringList(value: unknown): readonly string[] | undefined {
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string" && item.length > 0 && item.length <= 512)) return undefined;
  return value;
}

function storedTokens(value: unknown): readonly StoredAccessToken[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const tokens: StoredAccessToken[] = [];
  for (const item of value) {
    if (!isRecord(item)) return undefined;
    const audience = boundedString(item["audience"], 512);
    const token = boundedString(item["token"], 8192);
    const scope = boundedString(item["scope"], 512);
    const expiresAt = item["expiresAt"];
    if (audience === undefined || token === undefined || scope === undefined || typeof expiresAt !== "number") return undefined;
    const tokenType = item["tokenType"] === "DPoP" ? "DPoP" : item["tokenType"] === "Bearer" ? "Bearer" : undefined;
    tokens.push({ audience, token, scope, expiresAt, ...(tokenType !== undefined ? { tokenType } : {}) });
  }
  return tokens;
}

function sessionId(value: unknown): string | undefined {
  if (typeof value !== "string" || value.length === 0 || value.length > 128 || /[\u0000-\u001f\u007f\s]/.test(value)) return undefined;
  return value;
}

function boundedString(value: unknown, max: number): string | undefined {
  if (typeof value !== "string" || value.length === 0 || value.length > max) return undefined;
  return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
