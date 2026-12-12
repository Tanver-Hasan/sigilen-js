import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isAuthorizationCallback, withoutAuthorizationResponse } from "../src/callback.js";

describe("isAuthorizationCallback", () => {
  it("recognizes a code redirect and an error redirect", () => {
    assert.equal(
      isAuthorizationCallback("https://app.example/callback?code=abc&state=xyz&iss=https%3A%2F%2Fauth.example"),
      true,
    );
    assert.equal(isAuthorizationCallback("https://app.example/callback?error=access_denied&state=xyz"), true);
  });

  it("ignores an ordinary page URL", () => {
    assert.equal(isAuthorizationCallback("https://app.example/orders?tab=open"), false);
    assert.equal(isAuthorizationCallback("https://app.example/callback?error=access_denied"), false);
    assert.equal(isAuthorizationCallback("not a url"), false);
  });

  it("recognizes an implicit-grant fragment so the client can reject it", () => {
    assert.equal(isAuthorizationCallback("https://app.example/callback#access_token=abc&token_type=Bearer"), true);
  });

  it("C-05 removes the authorization response and leaves the rest of the URL", () => {
    assert.equal(
      withoutAuthorizationResponse("https://app.example/callback?code=abc&state=xyz&iss=https%3A%2F%2Fauth.example&tab=open"),
      "https://app.example/callback?tab=open",
    );
    assert.equal(
      withoutAuthorizationResponse("https://app.example/callback#error=access_denied&state=xyz"),
      "https://app.example/callback",
    );
  });
});
