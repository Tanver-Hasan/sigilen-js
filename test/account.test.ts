import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { decodeJwt, decodeProtectedHeader, importJWK, jwtVerify } from "jose";
import {
  AccountApiError,
  AuthError,
  HOSTED_ACCOUNT_RESULTS,
  MY_ACCOUNT_SCOPES,
  StepUpRequiredError,
  buildHostedAccountUrl,
  buildHostedPasskeyUrl,
  createAccountClient,
  createAuthClient,
  handleHostedAccountReturn,
  isAccountApiError,
  isAuthError,
  isMyAccountScope,
  isStepUpRequiredError,
  myAccountAudience,
  parseStepUpChallenge,
  withoutHostedAccountResult,
  type AuthClient,
  type AuthClientOptions,
} from "../src/index.js";
import { encodeBase64Url } from "../src/base64url.js";
import { memoryTokenCache, memoryTransactionStorage } from "../src/storage.js";
import {
  CLIENT_ID,
  ISSUER,
  REDIRECT,
  RESOURCE,
  createSigningKeys,
  discoveryDocument,
  jsonResponse,
  signAccessToken,
  signIdToken,
  type SigningKeys,
} from "./issuer.js";

const NOW = 1_700_000_000_000;
const ACCOUNT_AUDIENCE = `${ISSUER}/me/`;
const ALL_ACCOUNT_SCOPES = ["openid", "profile", "email", "offline_access", ...MY_ACCOUNT_SCOPES].join(" ");

interface RecordedRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: Headers;
  readonly body: string | null;
  readonly redirect: RequestRedirect | undefined;
}

describe("myAccountAudience and MY_ACCOUNT_SCOPES", () => {
  it("normalizes issuer trailing slashes without double slashes", () => {
    assert.equal(myAccountAudience("https://acme.verifyx.example"), "https://acme.verifyx.example/me/");
    assert.equal(myAccountAudience("https://acme.verifyx.example/"), "https://acme.verifyx.example/me/");
    assert.equal(myAccountAudience("https://acme.verifyx.example///"), "https://acme.verifyx.example/me/");
    assert.equal(myAccountAudience("https://acme.verifyx.example/t/demo/"), "https://acme.verifyx.example/t/demo/me/");
    assert.equal(myAccountAudience("http://localhost:8787/"), "http://localhost:8787/me/");
  });

  it("rejects insecure or malformed issuers", () => {
    assert.throws(() => myAccountAudience("http://acme.verifyx.example"), (err: unknown) => isAuthError(err) && err.code === "invalid_request");
    assert.throws(() => myAccountAudience("https://acme.verifyx.example?x=1"), (err: unknown) => isAuthError(err) && err.code === "invalid_request");
    assert.throws(() => myAccountAudience("not-a-url"), (err: unknown) => isAuthError(err) && err.code === "invalid_request");
  });

  it("exposes all 11 built-in account scopes", () => {
    assert.equal(MY_ACCOUNT_SCOPES.length, 11);
    assert.equal(isMyAccountScope("account:profile:read"), true);
    assert.equal(isMyAccountScope("account:delete"), true);
    assert.equal(isMyAccountScope("account:unknown"), false);
  });
});

describe("parseStepUpChallenge (RFC 9470)", () => {
  it("parses a Bearer challenge with acr_values, max_age, and error_description", () => {
    const parsed = parseStepUpChallenge(
      'Bearer error="insufficient_user_authentication", error_description="More recent authentication is required", acr_values="urn:nist:800-63-3:aal:2", max_age="600"',
    );
    assert.deepEqual(parsed, {
      scheme: "Bearer",
      error: "insufficient_user_authentication",
      acrValues: "urn:nist:800-63-3:aal:2",
      maxAge: 600,
      description: "More recent authentication is required",
    });
  });

  it("parses a DPoP challenge with case-insensitive scheme and unquoted max_age", () => {
    const parsed = parseStepUpChallenge(
      'dpop error=insufficient_user_authentication, ACR_VALUES="urn:nist:800-63-3:aal:2 urn:nist:800-63-3:aal:3", max_age=0, scope="account:authenticators:manage"',
    );
    assert.deepEqual(parsed, {
      scheme: "DPoP",
      error: "insufficient_user_authentication",
      acrValues: "urn:nist:800-63-3:aal:2 urn:nist:800-63-3:aal:3",
      maxAge: 0,
      scope: "account:authenticators:manage",
    });
  });

  it("parses multiple comma-separated challenges and escaped commas inside quoted values", () => {
    const header =
      'DPoP algs="ES256", Bearer realm="me", error="insufficient_user_authentication", error_description="Step up, then \\"retry\\"", acr_values="urn:nist:800-63-3:aal:2", max_age="300"';
    const parsed = parseStepUpChallenge(header);
    assert.deepEqual(parsed, {
      scheme: "Bearer",
      error: "insufficient_user_authentication",
      acrValues: "urn:nist:800-63-3:aal:2",
      maxAge: 300,
      description: 'Step up, then "retry"',
    });
  });

  it("ignores non-step-up errors, unknown schemes, invalid max_age, and oversized headers", () => {
    assert.equal(parseStepUpChallenge(null), null);
    assert.equal(parseStepUpChallenge(""), null);
    assert.equal(parseStepUpChallenge('Bearer error="invalid_token"'), null);
    assert.equal(parseStepUpChallenge('DPoP error="use_dpop_nonce"'), null);
    assert.equal(parseStepUpChallenge('Basic error="insufficient_user_authentication"'), null);
    assert.equal(parseStepUpChallenge(`Bearer error="insufficient_user_authentication", ${"a".repeat(5000)}`), null);

    const badAge = parseStepUpChallenge('Bearer error="insufficient_user_authentication", acr_values="aal2", max_age="-10"');
    assert.deepEqual(badAge, {
      scheme: "Bearer",
      error: "insufficient_user_authentication",
      acrValues: "aal2",
    });
  });
});

describe("hosted passkey and account return helpers", () => {
  it("builds hosted passkey enrollment, management, and profile URLs with client_id and redirect_uri", () => {
    const enroll = buildHostedPasskeyUrl({
      issuer: `${ISSUER}/`,
      clientId: CLIENT_ID,
      redirectUri: `${REDIRECT}?tab=security`,
    });
    const enrollUrl = new URL(enroll);
    assert.equal(enrollUrl.origin, ISSUER);
    assert.equal(enrollUrl.pathname, "/account/security/passkey");
    assert.equal(enrollUrl.searchParams.get("client_id"), CLIENT_ID);
    assert.equal(enrollUrl.searchParams.get("redirect_uri"), `${REDIRECT}?tab=security`);

    const manage = buildHostedPasskeyUrl({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      redirectUri: REDIRECT,
      mode: "manage",
    });
    assert.equal(new URL(manage).pathname, "/account/security");

    const profile = buildHostedAccountUrl({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      redirectUri: REDIRECT,
      page: "profile",
    });
    assert.equal(new URL(profile).pathname, "/account/profile");
  });

  it("rejects invalid redirect URIs and fragments when building hosted account URLs", () => {
    assert.throws(
      () =>
        buildHostedPasskeyUrl({
          issuer: ISSUER,
          clientId: CLIENT_ID,
          redirectUri: "javascript:alert(1)",
        }),
      (err: unknown) => isAuthError(err) && err.code === "invalid_request",
    );
    assert.throws(
      () =>
        buildHostedPasskeyUrl({
          issuer: ISSUER,
          clientId: CLIENT_ID,
          redirectUri: `${REDIRECT}#frag`,
        }),
      (err: unknown) => isAuthError(err) && err.code === "invalid_request",
    );
  });

  it("parses every allowed ?result= hint as verified: false and preserves other query parameters and hash", () => {
    for (const outcome of HOSTED_ACCOUNT_RESULTS) {
      const parsed = handleHostedAccountReturn(`${REDIRECT}?tab=security&result=${outcome}&view=compact#account`, { cleanUrl: false });
      assert.deepEqual(parsed, {
        result: outcome,
        hint: outcome,
        verified: false,
        cleanedUrl: `${REDIRECT}?tab=security&view=compact#account`,
      });
    }
    assert.equal(withoutHostedAccountResult(`${REDIRECT}?a=1&result=done&b=2#sec`), `${REDIRECT}?a=1&b=2#sec`);
    assert.equal(handleHostedAccountReturn(`${REDIRECT}?tab=security`), null);
    assert.equal(handleHostedAccountReturn(`${REDIRECT}?result=not_a_verifyx_result`), null);
    assert.equal(handleHostedAccountReturn("not a url"), null);
  });

  it("opens hosted passkey management through client.account using configured navigate", async () => {
    const keys = await createSigningKeys();
    let navigatedTo = "";
    const client = await signedInAccountClient(keys, {
      navigate: (url) => {
        navigatedTo = url;
      },
    });

    client.account.openHostedPasskeyManagement();
    const target = new URL(navigatedTo);
    assert.equal(target.origin, ISSUER);
    assert.equal(target.pathname, "/account/security/passkey");
    assert.equal(target.searchParams.get("client_id"), CLIENT_ID);
    assert.equal(target.searchParams.get("redirect_uri"), REDIRECT);

    client.account.openHostedPasskeyManagement({ mode: "manage", redirectUri: `${REDIRECT}?from=passkey` });
    const manageTarget = new URL(navigatedTo);
    assert.equal(manageTarget.pathname, "/account/security");
    assert.equal(manageTarget.searchParams.get("redirect_uri"), `${REDIRECT}?from=passkey`);
  });

  it("cleans ?result= from browser history when handleHostedAccountReturn matches window.location.href", () => {
    const originalWindow = globalThis.window;
    const originalHistory = globalThis.history;
    const href = `${REDIRECT}?tab=security&result=passkey_added#account`;
    const replaced: string[] = [];
    try {
      Object.defineProperty(globalThis, "window", {
        configurable: true,
        value: { location: { href } },
      });
      Object.defineProperty(globalThis, "history", {
        configurable: true,
        value: {
          state: { s: 1 },
          replaceState: (_state: unknown, _title: string, nextUrl: string) => {
            replaced.push(nextUrl);
          },
        },
      });
      const returned = handleHostedAccountReturn();
      assert.equal(returned?.result, "passkey_added");
      assert.equal(returned?.verified, false);
      assert.deepEqual(replaced, [`${REDIRECT}?tab=security#account`]);
    } finally {
      Object.defineProperty(globalThis, "window", { configurable: true, value: originalWindow });
      Object.defineProperty(globalThis, "history", { configurable: true, value: originalHistory });
    }
  });
});

describe("client.account /me/v1 endpoints", () => {
  it("gets and updates profile with RFC 7396 application/merge-patch+json and exact audience/scopes", async () => {
    const keys = await createSigningKeys();
    const requests: RecordedRequest[] = [];
    const profileBody = sampleProfile("Ada");
    const updatedBody = sampleProfile("Augusta");

    const client = await signedInAccountClient(keys, {
      apiHandler: (req) => {
        requests.push(req);
        if (req.method === "GET" && req.url === `${ISSUER}/me/v1/profile`) {
          return jsonResponse(profileBody);
        }
        if (req.method === "PATCH" && req.url === `${ISSUER}/me/v1/profile`) {
          return jsonResponse(updatedBody);
        }
        return jsonResponse({ error: "not_found" }, 404);
      },
    });

    assert.equal(client.account.audience, ACCOUNT_AUDIENCE);
    const profile = await client.account.getProfile();
    assert.equal(profile.sub, "user-1");
    assert.equal(profile.username, "ada");
    assert.equal(profile.attributes[0]?.name, "given_name");
    assert.equal(profile.attributes[0]?.displayName, "Given name");
    assert.equal(profile.attributes[0]?.value, "Ada");
    assert.equal(profile.attributes[0]?.policy, "read_write");
    assert.equal(profile.attributes[1]?.readOnlyReason, "verified_flow_only");
    assert.equal(profile.attributes[1]?.verified, true);

    const updated = await client.account.updateProfile({
      given_name: "Augusta",
      picture: null,
      locale: undefined,
    });
    assert.equal(updated.attributes[0]?.value, "Augusta");

    assert.equal(requests.length, 2);
    assert.equal(requests[0]?.redirect, "manual");
    const authHeader = requests[0]?.headers.get("authorization") ?? "";
    assert.equal(authHeader.startsWith("Bearer "), true);
    const tokenClaims = decodeJwt(authHeader.slice("Bearer ".length));
    assert.equal(tokenClaims.aud, ACCOUNT_AUDIENCE);

    assert.equal(requests[1]?.headers.get("content-type"), "application/merge-patch+json");
    assert.deepEqual(JSON.parse(requests[1]?.body ?? "{}"), { given_name: "Augusta", picture: null });
  });

  it("starts and verifies email and phone identifier changes", async () => {
    const keys = await createSigningKeys();
    const requests: RecordedRequest[] = [];
    const client = await signedInAccountClient(keys, {
      apiHandler: (req) => {
        requests.push(req);
        if (req.method === "POST" && req.url === `${ISSUER}/me/v1/profile/email`) {
          return jsonResponse({ challenge_id: "ch-email", email_masked: "n***@example.com", expires_in: 600 });
        }
        if (req.method === "POST" && req.url === `${ISSUER}/me/v1/profile/email/verify`) {
          return jsonResponse({ email: "new@example.com", email_verified: true });
        }
        if (req.method === "POST" && req.url === `${ISSUER}/me/v1/profile/phone`) {
          return jsonResponse({ challenge_id: "ch-phone", phone_masked: "+1 ***-***-1234", phone_last4: "1234", resend_at: 1700000060, expires_in: 300 });
        }
        if (req.method === "POST" && req.url === `${ISSUER}/me/v1/profile/phone/verify`) {
          return jsonResponse({ phone_number: "+15551231234", phone_number_verified: true });
        }
        return jsonResponse({ error: "not_found" }, 404);
      },
    });

    const emailStart = await client.account.startEmailChange("new@example.com");
    assert.deepEqual(emailStart, { challengeId: "ch-email", emailMasked: "n***@example.com", expiresIn: 600 });
    const emailVerified = await client.account.verifyEmailChange("ch-email", "123456");
    assert.deepEqual(emailVerified, { email: "new@example.com", emailVerified: true });

    const phoneStart = await client.account.startPhoneChange("+15551231234");
    assert.deepEqual(phoneStart, {
      challengeId: "ch-phone",
      phoneMasked: "+1 ***-***-1234",
      phoneLast4: "1234",
      resendAt: 1700000060,
      expiresIn: 300,
    });
    const phoneVerified = await client.account.verifyPhoneChange("ch-phone", "654321");
    assert.deepEqual(phoneVerified, { phoneNumber: "+15551231234", phoneNumberVerified: true });

    assert.deepEqual(JSON.parse(requests[0]?.body ?? "{}"), { email: "new@example.com" });
    assert.deepEqual(JSON.parse(requests[1]?.body ?? "{}"), { challenge_id: "ch-email", code: "123456" });
    assert.deepEqual(JSON.parse(requests[2]?.body ?? "{}"), { phone_number: "+15551231234" });
    assert.deepEqual(JSON.parse(requests[3]?.body ?? "{}"), { challenge_id: "ch-phone", code: "654321" });
  });

  it("manages authentication methods (list, TOTP, email OTP, SMS OTP, recovery codes, rename, remove, changePassword)", async () => {
    const keys = await createSigningKeys();
    const requests: RecordedRequest[] = [];
    const totpMethod = {
      id: "mfa-totp-1",
      type: "totp",
      name: "Work phone",
      created_at: 1700000000,
      last_used_at: null,
      bound_at_aal: 2,
    };
    const passkeyMethod = {
      id: "pk-1",
      type: "passkey",
      name: "MacBook Touch ID",
      aaguid: "00000000-0000-0000-0000-000000000000",
      device_type: "multi_device",
      backed_up: true,
      discoverable: true,
      transports: ["internal", "hybrid"],
      attestation_trusted: true,
      certification_level: null,
      usage: ["primary", "secondary"],
      created_at: 1700000010,
      last_used_at: 1700000100,
      bound_at_aal: 2,
    };

    const client = await signedInAccountClient(keys, {
      apiHandler: (req) => {
        requests.push(req);
        if (req.method === "GET" && req.url === `${ISSUER}/me/v1/authentication-methods`) {
          return jsonResponse({ authentication_methods: [totpMethod, passkeyMethod] });
        }
        if (req.method === "POST" && req.url === `${ISSUER}/me/v1/authentication-methods/totp`) {
          return jsonResponse({ challenge_id: "totp-ch", secret: "JBSWY3DPEHPK3PXP", otpauth_uri: "otpauth://totp/acme:ada?secret=JBSWY3DPEHPK3PXP", expires_in: 600 });
        }
        if (req.method === "POST" && req.url === `${ISSUER}/me/v1/authentication-methods/totp/verify`) {
          return jsonResponse({ authentication_method: totpMethod }, 201);
        }
        if (req.method === "POST" && req.url === `${ISSUER}/me/v1/authentication-methods/email`) {
          return jsonResponse({ challenge_id: "email-ch", destination_masked: "a***@example.com", expires_in: 600 });
        }
        if (req.method === "POST" && req.url === `${ISSUER}/me/v1/authentication-methods/email/verify`) {
          return jsonResponse({ authentication_method: { ...totpMethod, id: "mfa-email-1", type: "email" } }, 201);
        }
        if (req.method === "POST" && req.url === `${ISSUER}/me/v1/authentication-methods/sms`) {
          return jsonResponse({ challenge_id: "sms-ch", phone_masked: "+1 ***-***-5555", phone_last4: "5555", resend_at: null, expires_in: 300 });
        }
        if (req.method === "POST" && req.url === `${ISSUER}/me/v1/authentication-methods/sms/verify`) {
          return jsonResponse({ authentication_method: { ...totpMethod, id: "mfa-sms-1", type: "sms" } }, 201);
        }
        if (req.method === "POST" && req.url === `${ISSUER}/me/v1/authentication-methods/recovery-codes`) {
          return jsonResponse({ recovery_codes: ["ABCD-1234", "EFGH-5678"], count: 2 }, 201);
        }
        if (req.method === "PATCH" && req.url === `${ISSUER}/me/v1/authentication-methods/mfa-totp-1`) {
          return jsonResponse({ authentication_method: { ...totpMethod, name: "Personal phone" } });
        }
        if (req.method === "DELETE" && req.url === `${ISSUER}/me/v1/authentication-methods/mfa-totp-1`) {
          return jsonResponse({ deleted: true, id: "mfa-totp-1", type: "totp" });
        }
        if (req.method === "POST" && req.url === `${ISSUER}/me/v1/password`) {
          return jsonResponse({ changed: true });
        }
        return jsonResponse({ error: "not_found" }, 404);
      },
    });

    const listed = await client.account.listAuthenticationMethods();
    assert.equal(listed.length, 2);
    assert.equal(listed[0]?.type, "totp");
    assert.equal(listed[1]?.type, "passkey");
    if (listed[1]?.type === "passkey") {
      assert.equal(listed[1].deviceType, "multi_device");
      assert.deepEqual(listed[1].transports, ["internal", "hybrid"]);
    }

    const totpStart = await client.account.startTotpEnrollment();
    assert.equal(totpStart.challengeId, "totp-ch");
    assert.equal(totpStart.secret, "JBSWY3DPEHPK3PXP");
    const totpVerified = await client.account.verifyTotpEnrollment("totp-ch", "123456", { name: "Work phone" });
    assert.equal(totpVerified.id, "mfa-totp-1");

    const emailStart = await client.account.startEmailOtpEnrollment({ email: "ada@example.com" });
    assert.equal(emailStart.destinationMasked, "a***@example.com");
    const emailVerified = await client.account.verifyEmailOtpEnrollment("email-ch", "222222");
    assert.equal(emailVerified.type, "email");

    const smsStart = await client.account.startSmsOtpEnrollment({ phoneNumber: "+15550005555" });
    assert.equal(smsStart.phoneLast4, "5555");
    const smsVerified = await client.account.verifySmsOtpEnrollment("sms-ch", "333333", { name: "SMS" });
    assert.equal(smsVerified.type, "sms");

    const codes = await client.account.regenerateRecoveryCodes();
    assert.deepEqual(codes, { recoveryCodes: ["ABCD-1234", "EFGH-5678"], count: 2 });

    const renamed = await client.account.renameAuthenticationMethod("mfa-totp-1", "Personal phone");
    assert.equal(renamed.name, "Personal phone");

    const deleted = await client.account.removeAuthenticationMethod("mfa-totp-1");
    assert.deepEqual(deleted, { deleted: true, id: "mfa-totp-1", type: "totp" });

    await client.account.changePassword("old-secret-pw", "new-secret-pw");
    const passwordReq = requests[requests.length - 1];
    assert.deepEqual(JSON.parse(passwordReq?.body ?? "{}"), {
      current_password: "old-secret-pw",
      new_password: "new-secret-pw",
    });
  });

  it("manages sessions, consents (URL-encoding CIMD client IDs), identities, export, and account deletion", async () => {
    const keys = await createSigningKeys();
    const requests: RecordedRequest[] = [];
    const cimdClientId = "https://partner.example/oauth/client.json?v=1";
    const encodedCimd = encodeURIComponent(cimdClientId);

    const sessionView = {
      id: "sess-1",
      current: true,
      device: "Chrome on macOS",
      user_agent: "Mozilla/5.0",
      created_at: 1700000000,
      last_activity_at: 1700000500,
      expires_at: 1700086400,
      dbsc_bound: false,
      amr: ["pwd", "otp"],
    };
    const consentView = {
      client_id: cimdClientId,
      client_name: "Partner App",
      logo_uri: "https://partner.example/logo.png",
      client_uri: "https://partner.example",
      scopes: ["openid", "profile"],
      created_at: 1700000000,
      updated_at: 1700000000,
    };
    const identityView = {
      id: "ident-1",
      connection_id: "conn-google",
      connection_type: "google",
      connection_name: "Google",
      email: "ada@example.com",
      linked_at: 1700000000,
    };

    const client = await signedInAccountClient(keys, {
      apiHandler: (req) => {
        requests.push(req);
        if (req.method === "GET" && req.url === `${ISSUER}/me/v1/sessions`) {
          return jsonResponse({ sessions: [sessionView] });
        }
        if (req.method === "DELETE" && req.url === `${ISSUER}/me/v1/sessions/sess-2`) {
          return jsonResponse({ revoked: true, id: "sess-2" });
        }
        if (req.method === "DELETE" && req.url === `${ISSUER}/me/v1/sessions`) {
          return jsonResponse({ revoked_sessions: 3 });
        }
        if (req.method === "GET" && req.url === `${ISSUER}/me/v1/consents`) {
          return jsonResponse({ consents: [consentView] });
        }
        if (req.method === "DELETE" && req.url === `${ISSUER}/me/v1/consents/${encodedCimd}`) {
          return new Response(null, { status: 204 });
        }
        if (req.method === "GET" && req.url === `${ISSUER}/me/v1/identities`) {
          return jsonResponse({ identities: [identityView] });
        }
        if (req.method === "DELETE" && req.url === `${ISSUER}/me/v1/identities/ident-1`) {
          return new Response(null, { status: 204 });
        }
        if (req.method === "GET" && req.url === `${ISSUER}/me/v1/export`) {
          return jsonResponse({
            exported_at: "2026-12-07T00:00:00.000Z",
            profile: {
              id: "user-1",
              username: "ada",
              email: "ada@example.com",
              email_verified: true,
              given_name: "Ada",
              family_name: "Lovelace",
              locale: "en-GB",
              picture: null,
              phone_number: null,
              phone_number_verified: false,
              custom_attributes: { team: "analytical-engine" },
              created_at: 1699000000,
              updated_at: 1700000000,
            },
            authentication_methods: [],
            identities: [identityView],
            consents: [consentView],
            sessions: [sessionView],
          });
        }
        if (req.method === "DELETE" && req.url === `${ISSUER}/me/v1`) {
          return new Response(null, { status: 204 });
        }
        return jsonResponse({ error: "not_found" }, 404);
      },
    });

    const sessions = await client.account.listSessions();
    assert.equal(sessions[0]?.id, "sess-1");
    assert.equal(sessions[0]?.current, true);
    assert.deepEqual(sessions[0]?.amr, ["pwd", "otp"]);

    assert.deepEqual(await client.account.revokeSession("sess-2"), { revoked: true, id: "sess-2" });
    assert.deepEqual(await client.account.revokeOtherSessions(), { revokedSessions: 3 });

    const consents = await client.account.listConsents();
    assert.equal(consents[0]?.clientId, cimdClientId);
    await client.account.revokeConsent(cimdClientId);

    const identities = await client.account.listIdentities();
    assert.equal(identities[0]?.connectionName, "Google");
    await client.account.unlinkIdentity("ident-1");

    const exported = await client.account.exportData();
    assert.equal(exported.exportedAt, "2026-12-07T00:00:00.000Z");
    assert.equal(exported.profile.customAttributes["team"], "analytical-engine");
    assert.equal(exported.consents.length, 1);

    await client.account.deleteAccount();
    assert.equal(requests.some((r) => r.method === "DELETE" && r.url === `${ISSUER}/me/v1/consents/${encodedCimd}`), true);
    assert.equal(requests.some((r) => r.method === "DELETE" && r.url === `${ISSUER}/me/v1`), true);
  });
});

describe("RFC 9470 step-up auto-retry once", () => {
  it("runs interactive popup step-up with acr_values and max_age, then retries ONCE and succeeds", async () => {
    const keys = await createSigningKeys();
    const messageTarget = new EventTarget();
    const authorizeUrls: string[] = [];
    let apiCalls = 0;

    const client = await signedInAccountClient(keys, {
      messageTarget,
      openWindow: (url) => {
        authorizeUrls.push(url);
        const state = new URL(url).searchParams.get("state") ?? "";
        const callbackUrl = `${REDIRECT}?code=step-up-code&state=${encodeURIComponent(state)}&iss=${encodeURIComponent(ISSUER)}`;
        queueMicrotask(() => {
          messageTarget.dispatchEvent(
            new MessageEvent("message", {
              origin: new URL(REDIRECT).origin,
              data: { type: "authorization_response", url: callbackUrl },
            }),
          );
        });
      },
      tokenFactory: async (code) => {
        const steppedUp = code === "step-up-code";
        return {
          access: await signAccessToken(keys, {
            nowSec: NOW / 1000,
            audience: ACCOUNT_AUDIENCE,
            scope: ALL_ACCOUNT_SCOPES,
            extra: {
              acr: steppedUp ? "urn:nist:800-63-3:aal:2" : "urn:nist:800-63-3:aal:1",
              auth_time: steppedUp ? NOW / 1000 : NOW / 1000 - 3600,
            },
          }),
          authTime: steppedUp ? NOW / 1000 : NOW / 1000 - 3600,
        };
      },
      apiHandler: (req) => {
        apiCalls += 1;
        const token = (req.headers.get("authorization") ?? "").replace(/^Bearer /, "");
        const claims = decodeJwt(token);
        if (claims["acr"] !== "urn:nist:800-63-3:aal:2") {
          return jsonResponse(
            {
              error: "insufficient_user_authentication",
              error_description: "A different authentication level is required",
              acr_values: "urn:nist:800-63-3:aal:2",
              max_age: 600,
            },
            401,
            {
              "WWW-Authenticate":
                'Bearer error="insufficient_user_authentication", error_description="A different authentication level is required", acr_values="urn:nist:800-63-3:aal:2", max_age="600"',
            },
          );
        }
        return jsonResponse({ deleted: true, id: "mfa-1", type: "totp" });
      },
    });

    const deleted = await client.account.removeAuthenticationMethod("mfa-1");
    assert.deepEqual(deleted, { deleted: true, id: "mfa-1", type: "totp" });
    assert.equal(apiCalls, 2);
    assert.equal(authorizeUrls.length, 1);

    const stepUpParams = new URL(authorizeUrls[0] ?? "").searchParams;
    assert.equal(stepUpParams.get("acr_values"), "urn:nist:800-63-3:aal:2");
    assert.equal(stepUpParams.get("max_age"), "600");
    assert.equal(stepUpParams.getAll("resource").includes(ACCOUNT_AUDIENCE), true);
    assert.equal((stepUpParams.get("scope") ?? "").split(" ").includes("account:authenticators:manage"), true);
  });

  it("never infinite-loops when the retried request still returns 401 insufficient_user_authentication", async () => {
    const keys = await createSigningKeys();
    let stepUpCount = 0;
    let apiCalls = 0;

    const client = await signedInAccountClient(keys, {
      account: {
        onStepUp: async (ctx) => {
          stepUpCount += 1;
          assert.equal(ctx.audience, ACCOUNT_AUDIENCE);
          assert.equal(ctx.requiredScope, "account:delete");
          assert.equal(ctx.acrValues, "urn:nist:800-63-3:aal:2");
          assert.equal(ctx.maxAge, 600);
        },
      },
      apiHandler: () => {
        apiCalls += 1;
        return jsonResponse(
          { error: "insufficient_user_authentication", error_description: "More recent authentication is required" },
          401,
          {
            "WWW-Authenticate":
              'Bearer error="insufficient_user_authentication", error_description="More recent authentication is required", acr_values="urn:nist:800-63-3:aal:2", max_age="600"',
          },
        );
      },
    });

    await assert.rejects(client.account.deleteAccount(), (err: unknown) => {
      assert.equal(isStepUpRequiredError(err), true);
      assert.equal(isAuthError(err), true);
      if (!(err instanceof StepUpRequiredError)) return false;
      assert.equal(err.code, "insufficient_user_authentication");
      assert.equal(err.status, 401);
      assert.equal(err.acrValues, "urn:nist:800-63-3:aal:2");
      assert.equal(err.maxAge, 600);
      assert.equal(err.audience, ACCOUNT_AUDIENCE);
      assert.equal(err.requiredScope, "account:delete");
      assert.equal(err.challenge.scheme, "Bearer");
      return true;
    });

    assert.equal(stepUpCount, 1);
    assert.equal(apiCalls, 2);
  });

  it("aborts immediately when onStepUp returns false or stepUpMode is manual/redirect", async () => {
    const keys = await createSigningKeys();
    let apiCalls = 0;
    const challengeResponse = () => {
      apiCalls += 1;
      return jsonResponse({ error: "insufficient_user_authentication" }, 401, {
        "WWW-Authenticate": 'DPoP error="insufficient_user_authentication", acr_values="urn:nist:800-63-3:aal:2", max_age="300"',
      });
    };

    const client = await signedInAccountClient(keys, {
      apiHandler: challengeResponse,
    });

    // Declined custom handler: 1 API call, no retry
    const declined = createAccountClient(client, {
      onStepUp: async () => false,
    });
    await assert.rejects(declined.revokeOtherSessions(), (err: unknown) => isStepUpRequiredError(err) && err.challenge.scheme === "DPoP");
    assert.equal(apiCalls, 1);

    // Manual mode: 1 API call, throws StepUpRequiredError directly
    const manual = createAccountClient(client, { stepUpMode: "manual" });
    await assert.rejects(manual.revokeOtherSessions(), (err: unknown) => isStepUpRequiredError(err) && err.maxAge === 300);
    assert.equal(apiCalls, 2);

    // Redirect mode: triggers client.stepUp once with acr_values + max_age, throws StepUpRequiredError without second API call
    let redirectedUrl = "";
    const redirectClient = await signedInAccountClient(keys, {
      navigate: (url) => {
        redirectedUrl = url;
      },
      account: { stepUpMode: "redirect", stepUpAppState: "/settings" },
      apiHandler: challengeResponse,
    });
    await assert.rejects(redirectClient.account.revokeOtherSessions(), (err: unknown) => isStepUpRequiredError(err));
    assert.equal(apiCalls, 3);
    const params = new URL(redirectedUrl).searchParams;
    assert.equal(params.get("prompt"), "login");
    assert.equal(params.get("acr_values"), "urn:nist:800-63-3:aal:2");
    assert.equal(params.get("max_age"), "300");
    assert.equal(params.getAll("resource").includes(ACCOUNT_AUDIENCE), true);
  });
});

describe("DPoP (RFC 9449) on /me/v1/*", () => {
  it("C-70 attaches DPoP proof with ath, retries use_dpop_nonce once, and composes with RFC 9470 step-up", async () => {
    const keys = await createSigningKeys();
    const messageTarget = new EventTarget();
    const seenProofs: string[] = [];
    let meCalls = 0;

    const client = await signedInAccountClient(keys, {
      dpop: true,
      messageTarget,
      openWindow: (url) => {
        const state = new URL(url).searchParams.get("state") ?? "";
        const callbackUrl = `${REDIRECT}?code=dpop-step-up&state=${encodeURIComponent(state)}&iss=${encodeURIComponent(ISSUER)}`;
        queueMicrotask(() => {
          messageTarget.dispatchEvent(
            new MessageEvent("message", {
              origin: new URL(REDIRECT).origin,
              data: { type: "authorization_response", url: callbackUrl },
            }),
          );
        });
      },
      tokenFactory: async (code) => {
        const steppedUp = code === "dpop-step-up";
        return {
          access: await signAccessToken(keys, {
            nowSec: NOW / 1000,
            audience: ACCOUNT_AUDIENCE,
            scope: ALL_ACCOUNT_SCOPES,
            extra: {
              acr: steppedUp ? "urn:nist:800-63-3:aal:2" : "urn:nist:800-63-3:aal:1",
              auth_time: steppedUp ? NOW / 1000 : NOW / 1000 - 1200,
            },
          }),
          authTime: steppedUp ? NOW / 1000 : NOW / 1000 - 1200,
        };
      },
      apiHandler: async (req) => {
        meCalls += 1;
        const authHeader = req.headers.get("authorization") ?? "";
        const proof = req.headers.get("dpop");
        assert.equal(authHeader.startsWith("DPoP "), true);
        assert.equal(typeof proof, "string");
        if (proof === null) return jsonResponse({ error: "invalid_dpop_proof" }, 401);
        seenProofs.push(proof);

        const header = decodeProtectedHeader(proof);
        assert.equal(header.typ, "dpop+jwt");
        assert.equal(header.alg, "ES256");
        assert.ok(header.jwk !== undefined);
        const pub = await importJWK(header.jwk, "ES256");
        const verified = await jwtVerify(proof, pub, { typ: "dpop+jwt" });
        assert.equal(verified.payload["htm"], "POST");
        assert.equal(verified.payload["htu"], `${ISSUER}/me/v1/authentication-methods/totp`);
        const presentedToken = authHeader.slice("DPoP ".length);
        const expectedAth = encodeBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(presentedToken))));
        assert.equal(verified.payload["ath"], expectedAth);

        // Call 1: challenge for DPoP-Nonce
        if (meCalls === 1) {
          return jsonResponse({ error: "use_dpop_nonce" }, 401, {
            "WWW-Authenticate": 'DPoP error="use_dpop_nonce"',
            "DPoP-Nonce": "me-nonce-1",
          });
        }
        // Call 2: nonce accepted, now require RFC 9470 step-up
        if (meCalls === 2) {
          assert.equal(verified.payload["nonce"], "me-nonce-1");
          return jsonResponse({ error: "insufficient_user_authentication" }, 401, {
            "WWW-Authenticate": 'DPoP error="insufficient_user_authentication", acr_values="urn:nist:800-63-3:aal:2", max_age="600"',
          });
        }
        // Call 3: stepped-up DPoP token with cached nonce succeeds!
        assert.equal(verified.payload["nonce"], "me-nonce-1");
        assert.equal(decodeJwt(presentedToken)["acr"], "urn:nist:800-63-3:aal:2");
        return jsonResponse({
          challenge_id: "totp-dpop",
          secret: "JBSWY3DPEHPK3PXP",
          otpauth_uri: "otpauth://totp/acme:ada?secret=JBSWY3DPEHPK3PXP",
          expires_in: 600,
        });
      },
    });

    const challenge = await client.account.startTotpEnrollment();
    assert.equal(challenge.challengeId, "totp-dpop");
    assert.equal(meCalls, 3);
    assert.equal(seenProofs.length, 3);
  });
});

describe("account error handling and fail-closed invariants", () => {
  it("surfaces 409 last_authenticator, 403 insufficient_scope, and 400/422 profile validation errors cleanly", async () => {
    const keys = await createSigningKeys();
    const client = await signedInAccountClient(keys, {
      apiHandler: (req) => {
        if (req.method === "DELETE" && req.url === `${ISSUER}/me/v1/authentication-methods/mfa-last`) {
          return jsonResponse(
            {
              error: "last_authenticator",
              error_description: "Cannot remove the last authentication method.",
            },
            409,
          );
        }
        if (req.method === "PATCH" && req.url === `${ISSUER}/me/v1/profile`) {
          return jsonResponse(
            {
              error: "read_only_attribute",
              error_description: 'Attribute "email" cannot be edited directly.',
              errors: [{ attribute: "email", code: "read_only_attribute", message: "Use the verified email change flow." }],
            },
            422,
          );
        }
        if (req.method === "GET" && req.url === `${ISSUER}/me/v1/export`) {
          return jsonResponse(
            {
              error: "insufficient_scope",
              error_description: "The access token requires the account:profile:read scope",
            },
            403,
          );
        }
        return jsonResponse({ error: "not_found" }, 404);
      },
    });

    await assert.rejects(client.account.removeAuthenticationMethod("mfa-last"), (err: unknown) => {
      return (
        isAccountApiError(err) &&
        err instanceof AccountApiError &&
        err.status === 409 &&
        err.code === "last_authenticator" &&
        err.description === "Cannot remove the last authentication method."
      );
    });

    await assert.rejects(client.account.updateProfile({ email: "x@example.com" }), (err: unknown) => {
      return (
        isAccountApiError(err) &&
        err.status === 422 &&
        err.code === "read_only_attribute" &&
        err.errors?.length === 1 &&
        err.errors[0]?.attribute === "email"
      );
    });

    await assert.rejects(client.account.exportData(), (err: unknown) => {
      return isAccountApiError(err) && err.status === 403 && err.code === "insufficient_scope";
    });
  });

  it("fails closed locally on missing scope, prototype keys, path traversal, redirects, malformed payloads, and destroyed client", async () => {
    const keys = await createSigningKeys();
    let apiCalls = 0;

    // Limited scope: only account:profile:read
    const limited = await signedInAccountClient(keys, {
      scope: "openid profile email account:profile:read",
      apiHandler: () => {
        apiCalls += 1;
        return new Response(null, { status: 302, headers: { location: "https://evil.example" } });
      },
    });

    // Missing scope fails closed without touching the network
    await assert.rejects(limited.account.listSessions(), (err: unknown) => isAuthError(err) && err.code === "insufficient_scope");
    assert.equal(apiCalls, 0);

    // Prototype pollution keys rejected locally
    const badPatch = JSON.parse('{"__proto__":"polluted"}') as Record<string, string>;
    await assert.rejects(limited.account.updateProfile(badPatch), (err: unknown) => isAuthError(err) && err.code === "invalid_request");

    // Path traversal rejected locally
    await assert.rejects(limited.account.revokeSession(".."), (err: unknown) => isAuthError(err) && err.code === "invalid_request");
    await assert.rejects(limited.account.revokeConsent("."), (err: unknown) => isAuthError(err) && err.code === "invalid_request");
    assert.equal(apiCalls, 0);

    // C-42: 302 redirect on /me/v1 fails closed
    await assert.rejects(limited.account.getProfile(), (err: unknown) => isAccountApiError(err) && err.code === "invalid_response");
    assert.equal(apiCalls, 1);

    // C-51: destroyed client refuses account calls
    limited.destroy();
    await assert.rejects(limited.account.getProfile(), (err: unknown) => isAuthError(err) && err.code === "client_destroyed");
    assert.throws(() => limited.account.buildHostedPasskeyUrl(), (err: unknown) => isAuthError(err) && err.code === "client_destroyed");

    // Malformed 200 JSON payload fails closed
    const broken = await signedInAccountClient(keys, {
      apiHandler: () => jsonResponse({ sub: 123, attributes: "not-an-array" }),
    });
    await assert.rejects(broken.account.getProfile(), (err: unknown) => isAuthError(err) && err.code === "invalid_response");

    // C-60: passwords and tokens never appear in error messages
    const secretPw = "SuperSecretPassword!9876";
    const pwClient = await signedInAccountClient(keys, {
      apiHandler: () => jsonResponse({ error: "invalid_current_password", error_description: "Current password is incorrect" }, 400),
    });
    await assert.rejects(pwClient.account.changePassword(secretPw, "AnotherSecret!1234"), (err: unknown) => {
      assert.equal(err instanceof AuthError, true);
      const serialized = `${err instanceof Error ? err.message : ""} ${isAuthError(err) ? (err.description ?? "") : ""}`;
      assert.equal(serialized.includes(secretPw), false);
      assert.equal(serialized.includes("AnotherSecret!1234"), false);
      return true;
    });
  });

  it("enforces exact per-endpoint account:* scopes before sending network requests", async () => {
    const keys = await createSigningKeys();
    let calls = 0;
    const readOnlyAuth = await signedInAccountClient(keys, {
      scope: "openid account:authenticators:read",
      apiHandler: () => {
        calls += 1;
        return jsonResponse({ authentication_methods: [] });
      },
    });

    assert.deepEqual(await readOnlyAuth.account.listAuthenticationMethods(), []);
    assert.equal(calls, 1);

    await assert.rejects(readOnlyAuth.account.startTotpEnrollment(), (e: unknown) => isAuthError(e) && e.code === "insufficient_scope");
    await assert.rejects(readOnlyAuth.account.changePassword("a", "b"), (e: unknown) => isAuthError(e) && e.code === "insufficient_scope");
    await assert.rejects(readOnlyAuth.account.getProfile(), (e: unknown) => isAuthError(e) && e.code === "insufficient_scope");
    await assert.rejects(readOnlyAuth.account.updateProfile({ given_name: "X" }), (e: unknown) => isAuthError(e) && e.code === "insufficient_scope");
    await assert.rejects(readOnlyAuth.account.listConsents(), (e: unknown) => isAuthError(e) && e.code === "insufficient_scope");
    await assert.rejects(readOnlyAuth.account.revokeConsent("c1"), (e: unknown) => isAuthError(e) && e.code === "insufficient_scope");
    await assert.rejects(readOnlyAuth.account.listIdentities(), (e: unknown) => isAuthError(e) && e.code === "insufficient_scope");
    await assert.rejects(readOnlyAuth.account.unlinkIdentity("i1"), (e: unknown) => isAuthError(e) && e.code === "insufficient_scope");
    await assert.rejects(readOnlyAuth.account.deleteAccount(), (e: unknown) => isAuthError(e) && e.code === "insufficient_scope");
    assert.equal(calls, 1);
  });

  it("preserves application/merge-patch+json body across RFC 9470 step-up retry on updateProfile", async () => {
    const keys = await createSigningKeys();
    const seen: RecordedRequest[] = [];
    let steppedUp = false;
    const client = await signedInAccountClient(keys, {
      account: {
        onStepUp: async () => {
          steppedUp = true;
        },
      },
      apiHandler: (req) => {
        seen.push(req);
        if (!steppedUp) {
          return jsonResponse({ error: "insufficient_user_authentication" }, 401, {
            "WWW-Authenticate": 'Bearer error="insufficient_user_authentication", acr_values="urn:nist:800-63-3:aal:2", max_age="600"',
          });
        }
        return jsonResponse(sampleProfile("Ada"));
      },
    });

    await client.account.updateProfile({ given_name: "Ada", nickname: null });
    assert.equal(seen.length, 2);
    for (const req of seen) {
      assert.equal(req.method, "PATCH");
      assert.equal(req.headers.get("content-type"), "application/merge-patch+json");
      assert.deepEqual(JSON.parse(req.body ?? "{}"), { given_name: "Ada", nickname: null });
    }
  });

  it("surfaces StepUpRequiredError when default popup step-up cannot open, and does not invoke step-up on plain 401 invalid_token", async () => {
    const keys = await createSigningKeys();
    const popupBlocked = await signedInAccountClient(keys, {
      apiHandler: () =>
        jsonResponse({ error: "insufficient_user_authentication" }, 401, {
          "WWW-Authenticate": 'Bearer error="insufficient_user_authentication", acr_values="urn:nist:800-63-3:aal:2", max_age="600"',
        }),
    });
    await assert.rejects(popupBlocked.account.deleteAccount(), (err: unknown) => {
      return isStepUpRequiredError(err) && err.acrValues === "urn:nist:800-63-3:aal:2" && err.maxAge === 600;
    });

    let stepUpCalled = false;
    const invalidTokenClient = await signedInAccountClient(keys, {
      account: {
        onStepUp: async () => {
          stepUpCalled = true;
        },
      },
      apiHandler: () =>
        jsonResponse({ error: "invalid_token", error_description: "Token revoked" }, 401, {
          "WWW-Authenticate": 'Bearer error="invalid_token"',
        }),
    });
    await assert.rejects(invalidTokenClient.account.getProfile(), (err: unknown) => {
      return isAccountApiError(err) && err.status === 401 && err.code === "invalid_token";
    });
    assert.equal(stepUpCalled, false);
  });

  it("validates hosted_url on AccountApiError strictly against the issuer origin", async () => {
    const keys = await createSigningKeys();
    const client = await signedInAccountClient(keys, {
      apiHandler: (req) => {
        if (req.url.endsWith("/profile")) {
          return jsonResponse(
            {
              error: "web_origin_not_supported",
              error_description: "Use hosted account security page.",
              hosted_url: `${ISSUER}/account/security`,
            },
            403,
          );
        }
        return jsonResponse(
          {
            error: "web_origin_not_supported",
            hosted_url: "https://evil.example/phish",
          },
          403,
        );
      },
    });

    await assert.rejects(client.account.getProfile(), (err: unknown) => {
      return isAccountApiError(err) && err.hostedUrl === `${ISSUER}/account/security`;
    });
    await assert.rejects(client.account.listSessions(), (err: unknown) => {
      return isAccountApiError(err) && err.hostedUrl === undefined;
    });
  });
});

// ─── Test helpers ─────────────────────────────────────────────────────────────

function sampleProfile(givenName: string): Record<string, unknown> {
  return {
    sub: "user-1",
    username: "ada",
    updated_at: 1700000000,
    attributes: [
      {
        name: "given_name",
        display_name: "Given name",
        type: "string",
        value: givenName,
        policy: "read_write",
        read_only_reason: null,
        source: "user",
        required: false,
        sensitive: false,
        validation: { max_length: 100 },
      },
      {
        name: "email",
        display_name: "Email",
        type: "email",
        value: "ada@example.com",
        policy: "read_only",
        read_only_reason: "verified_flow_only",
        source: "user",
        required: true,
        sensitive: true,
        validation: {},
        verified: true,
      },
    ],
  };
}

async function signedInAccountClient(
  keys: SigningKeys,
  config: {
    readonly scope?: string;
    readonly dpop?: boolean;
    readonly navigate?: (url: string) => void;
    readonly openWindow?: (url: string) => void;
    readonly messageTarget?: EventTarget;
    readonly account?: AuthClientOptions["account"];
    readonly tokenFactory?: (code: string) => Promise<{ readonly access: string; readonly authTime?: number }>;
    readonly apiHandler?: (request: RecordedRequest) => Response | Promise<Response>;
  } = {},
): Promise<AuthClient> {
  const scope = config.scope ?? ALL_ACCOUNT_SCOPES;
  let lastAuthorize = "";
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const method = (init?.method ?? "GET").toUpperCase();
    const headers = new Headers(init?.headers);
    if (url === `${ISSUER}/.well-known/openid-configuration`) {
      return jsonResponse(
        discoveryDocument(config.dpop === true ? { dpop_signing_alg_values_supported: ["ES256"] } : {}),
      );
    }
    if (url === `${ISSUER}/.well-known/jwks.json`) {
      return jsonResponse({ keys: [keys.jwk] });
    }
    if (url === `${ISSUER}/token`) {
      const form = new URLSearchParams(typeof init?.body === "string" ? init.body : init?.body instanceof URLSearchParams ? init.body.toString() : "");
      const code = form.get("code") ?? "initial";
      const issued =
        config.tokenFactory !== undefined
          ? await config.tokenFactory(code)
          : {
              access: await signAccessToken(keys, {
                nowSec: NOW / 1000,
                audience: ACCOUNT_AUDIENCE,
                scope,
              }),
              authTime: NOW / 1000,
            };
      const nonce = new URL(lastAuthorize).searchParams.get("nonce") ?? "";
      const id = await signIdToken(keys, {
        nowSec: NOW / 1000,
        nonce,
        accessToken: issued.access,
        ...(issued.authTime !== undefined ? { authTime: issued.authTime } : {}),
      });
      return jsonResponse({
        access_token: issued.access,
        token_type: config.dpop === true ? "DPoP" : "Bearer",
        expires_in: 3600,
        refresh_token: `rt-${code}`,
        id_token: id,
        scope,
      });
    }
    if (url.startsWith(`${ISSUER}/me/v1`)) {
      if (config.apiHandler === undefined) return jsonResponse({ error: "not_found" }, 404);
      const body = typeof init?.body === "string" ? init.body : null;
      return config.apiHandler({ method, url, headers, body, redirect: init?.redirect });
    }
    return jsonResponse({ error: "not_found" }, 404);
  };

  const client = createAuthClient({
    issuer: ISSUER,
    clientId: CLIENT_ID,
    redirectUri: REDIRECT,
    resource: [RESOURCE, ACCOUNT_AUDIENCE],
    scope,
    dpop: config.dpop ?? false,
    fetch: fetchImpl,
    navigate: (url) => {
      lastAuthorize = url;
      config.navigate?.(url);
    },
    ...(config.openWindow !== undefined
      ? {
          openWindow: (url) => {
            lastAuthorize = url;
            config.openWindow?.(url);
          },
        }
      : {}),
    ...(config.messageTarget !== undefined ? { messageTarget: config.messageTarget } : {}),
    ...(config.account !== undefined ? { account: config.account } : {}),
    transactionStorage: memoryTransactionStorage(),
    tokenCache: memoryTokenCache(),
    now: () => NOW,
    refreshOnWake: false,
  });

  await client.startLogin();
  const state = new URL(lastAuthorize).searchParams.get("state") ?? "";
  await client.finishLogin(`${REDIRECT}?code=initial&state=${encodeURIComponent(state)}&iss=${encodeURIComponent(ISSUER)}`);
  return client;
}
