import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createCodeChallenge, createCodeVerifier } from "../src/pkce.js";

describe("PKCE", () => {
  it("matches the RFC 7636 S256 vector", async () => {
    const challenge = await createCodeChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    assert.equal(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  });

  it("creates a verifier in the RFC 7636 length range", () => {
    const verifier = createCodeVerifier();
    assert.match(verifier, /^[A-Za-z0-9._~-]{43,128}$/);
  });
});
