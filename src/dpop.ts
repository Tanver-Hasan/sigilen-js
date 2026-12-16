import { SignJWT, calculateJwkThumbprint, exportJWK } from "jose";
import { encodeBase64Url } from "./base64url.js";

const DB_NAME = "sigilen-dpop";
const STORE = "keys";

export interface DpopProofInput {
  readonly method: string;
  readonly url: string;
  readonly accessToken?: string;
  readonly nonce?: string;
  readonly now?: number;
}

/** One non-extractable ES256 key for this client. IndexedDB when the browser has it. */
export async function loadOrCreateDpopKey(clientId: string): Promise<CryptoKeyPair> {
  const existing = await readKey(clientId);
  if (existing !== null) return existing;
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  await writeKey(clientId, pair);
  return pair;
}

export function clearDpopMemoryCache(clientId: string): void {
  memoryKeys.delete(clientId);
}

export async function deleteDpopKey(clientId: string): Promise<void> {
  memoryKeys.delete(clientId);
  const db = await openDb();
  if (db === null) return;
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE, "readwrite");
      tx.objectStore(STORE).delete(clientId);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("delete failed"));
    });
  } finally {
    db.close();
  }
}

export async function createDpopProof(pair: CryptoKeyPair, input: DpopProofInput): Promise<string> {
  const jwk = await exportJWK(pair.publicKey);
  const claims: Record<string, unknown> = {
    htm: input.method.toUpperCase(),
    htu: proofUrl(input.url),
    iat: Math.floor((input.now ?? Date.now()) / 1000),
    jti: encodeBase64Url(crypto.getRandomValues(new Uint8Array(16))),
  };
  if (input.nonce !== undefined) claims["nonce"] = input.nonce;
  if (input.accessToken !== undefined) claims["ath"] = await accessTokenHash(input.accessToken);
  return new SignJWT(claims).setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk }).sign(pair.privateKey);
}

export async function publicKeyThumbprint(pair: CryptoKeyPair): Promise<string> {
  return calculateJwkThumbprint(await exportJWK(pair.publicKey), "sha256");
}

export function proofUrl(value: string): string {
  const url = new URL(value);
  url.search = "";
  url.hash = "";
  return url.href;
}

async function accessTokenHash(token: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  return encodeBase64Url(new Uint8Array(digest));
}

const memoryKeys = new Map<string, CryptoKeyPair>();

async function readKey(clientId: string): Promise<CryptoKeyPair | null> {
  const memory = memoryKeys.get(clientId);
  if (memory !== undefined) return memory;
  const db = await openDb();
  if (db === null) return null;
  let pair: CryptoKeyPair | null;
  try {
    pair = await new Promise<CryptoKeyPair | null>((resolve, reject) => {
      const tx = db.transaction(STORE, "readonly");
      const request = tx.objectStore(STORE).get(clientId);
      request.onsuccess = () => resolve(isKeyPair(request.result) ? request.result : null);
      request.onerror = () => reject(request.error ?? new Error("read failed"));
    });
  } finally {
    db.close();
  }
  if (pair !== null) memoryKeys.set(clientId, pair);
  return pair;
}

async function writeKey(clientId: string, pair: CryptoKeyPair): Promise<void> {
  memoryKeys.set(clientId, pair);
  const db = await openDb();
  if (db === null) return;
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE, "readwrite");
      tx.objectStore(STORE).put(pair, clientId);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("write failed"));
    });
  } finally {
    db.close();
  }
}

function openDb(): Promise<IDBDatabase | null> {
  const factory = globalThis.indexedDB;
  if (factory === undefined) return Promise.resolve(null);
  return new Promise((resolve, reject) => {
    const request = factory.open(DB_NAME, 1);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE);
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("indexedDB failed"));
  });
}

function isKeyPair(value: unknown): value is CryptoKeyPair {
  return typeof value === "object" && value !== null && "privateKey" in value && "publicKey" in value;
}
