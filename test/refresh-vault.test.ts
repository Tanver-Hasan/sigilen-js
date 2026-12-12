import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createRefreshVault, emptyVaultState, handleVaultMessage, refreshVaultWorkerSource, type VaultState } from "../src/refresh-vault.js";

const ISSUER = "https://acme.verifyx.example";

describe("refresh vault", () => {
  it("stores a refresh token and never returns it", async () => {
    let state = emptyVaultState();
    const opened = await handleVaultMessage(state, { type: "init", origin: ISSUER, tokenPath: `${ISSUER}/token`, revokePath: `${ISSUER}/revoke` }, fetch);
    state = opened.state;
    const exchanged = await handleVaultMessage(
      state,
      {
        type: "fetch",
        url: `${ISSUER}/token`,
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: "grant_type=authorization_code&code=abc",
        timeoutMs: 1000,
        kind: "token",
      },
      async () => Response.json({ access_token: "access", token_type: "Bearer", refresh_token: "rt-1" }),
    );
    assert.equal(exchanged.reply.refreshHeld, true);
    assert.equal(exchanged.reply.body?.["refresh_token"], undefined);
    assert.equal(exchanged.state.refreshToken, "rt-1");
    const refreshed = await handleVaultMessage(
      exchanged.state,
      {
        type: "fetch",
        url: `${ISSUER}/token`,
        headers: {},
        body: "grant_type=refresh_token&refresh_token=stolen",
        timeoutMs: 1000,
        kind: "token",
      },
      async (_url, init) => {
        const body = new URLSearchParams(String(init?.body ?? ""));
        assert.equal(body.get("refresh_token"), "rt-1");
        return Response.json({ access_token: "next", token_type: "Bearer", refresh_token: "rt-2" });
      },
    );
    assert.equal(refreshed.reply.body?.["refresh_token"], undefined);
    assert.equal(refreshed.state.refreshToken, "rt-2");
  });

  it("refuses an opaque origin", async () => {
    const result = await handleVaultMessage(
      emptyVaultState(),
      { type: "init", origin: "data:text/plain,hi", tokenPath: "data:text/plain,token", revokePath: "data:text/plain,revoke" },
      fetch,
    );
    assert.equal(result.reply.error, "rejected");
    assert.equal(result.state.origin, null);
  });

  it("refuses a token request to another origin", async () => {
    const state: VaultState = { origin: ISSUER, tokenPath: "/token", revokePath: "/revoke", refreshToken: "rt-1" };
    let called = false;
    const result = await handleVaultMessage(
      state,
      { type: "fetch", url: "https://evil.example/token", headers: {}, body: "grant_type=refresh_token", timeoutMs: 1000, kind: "token" },
      async () => {
        called = true;
        return Response.json({});
      },
    );
    assert.equal(result.reply.error, "rejected");
    assert.equal(called, false);
    assert.equal(result.state.refreshToken, "rt-1");
  });

  it("runs the worker script without the bundler helper", async () => {
    const listeners: Array<(event: { ports?: Array<{ postMessage: (data: unknown) => void }>; data: unknown }) => void> = [];
    const previous = globalThis.addEventListener;
    let posted: unknown;
    globalThis.addEventListener = ((type: string, listener: (event: { ports?: Array<{ postMessage: (data: unknown) => void }>; data: unknown }) => void) => {
      if (type === "message") listeners.push(listener);
    }) as typeof addEventListener;
    try {
      new Function(refreshVaultWorkerSource())();
      const port = { postMessage: (data: unknown) => { posted = data; } };
      listeners[0]?.({
        ports: [port],
        data: { type: "init", origin: ISSUER, tokenPath: `${ISSUER}/token`, revokePath: `${ISSUER}/revoke` },
      });
      await new Promise((resolve) => setTimeout(resolve, 0));
      assert.equal(typeof posted, "object");
      assert.equal((posted as { error?: string }).error, undefined);
    } finally {
      globalThis.addEventListener = previous;
    }
  });

  it("drops the refresh token on invalid_grant and on clear", async () => {
    const state: VaultState = { origin: ISSUER, tokenPath: "/token", revokePath: "/revoke", refreshToken: "rt-1" };
    const failed = await handleVaultMessage(
      state,
      { type: "fetch", url: `${ISSUER}/token`, headers: {}, body: "grant_type=refresh_token", timeoutMs: 1000, kind: "token" },
      async () => Response.json({ error: "invalid_grant" }, { status: 400 }),
    );
    assert.equal(failed.state.refreshToken, null);
    assert.equal(failed.reply.body?.["refresh_token"], undefined);
    const cleared = await handleVaultMessage({ ...state }, { type: "clear" }, fetch);
    assert.equal(cleared.state.refreshToken, null);
  });

  it("uses the injected fetch when worker mode is disabled", async () => {
    let calls = 0;
    const vault = createRefreshVault(
      async () => {
        calls += 1;
        return Response.json({ access_token: "access", token_type: "Bearer", refresh_token: "rt-1" });
      },
      false,
    );
    await vault.init(ISSUER, `${ISSUER}/token`, `${ISSUER}/revoke`);
    const reply = await vault.exchange(`${ISSUER}/token`, {}, "grant_type=authorization_code&code=abc", 1000, "token");
    assert.equal(calls, 1);
    assert.equal(reply.refreshHeld, true);
    assert.equal(reply.body?.["refresh_token"], undefined);
  });

  it("clears a prior refresh token when an authorization_code exchange omits refresh_token", async () => {
    const state: VaultState = { origin: ISSUER, tokenPath: "/token", revokePath: "/revoke", refreshToken: "rt-old" };
    const result = await handleVaultMessage(
      state,
      { type: "fetch", url: `${ISSUER}/token`, headers: {}, body: "grant_type=authorization_code&code=abc", timeoutMs: 1000, kind: "token" },
      async () => Response.json({ access_token: "access", token_type: "Bearer" }),
    );
    assert.equal(result.state.refreshToken, null);
    assert.equal(result.reply.refreshHeld, false);
  });
});
