import {
  HOSTED_ACCOUNT_RESULTS,
  myAccountAudience,
  type AccountClient,
  type AccountClientOptions,
  type AccountConsent,
  type AccountExport,
  type AccountExportProfile,
  type AccountIdentity,
  type AccountProfile,
  type AccountProfileAttribute,
  type AccountProfileAttributePolicy,
  type AccountProfileAttributeSource,
  type AccountProfileAttributeType,
  type AccountProfileAttributeValidation,
  type AccountProfileAttributeValue,
  type AccountProfilePatch,
  type AccountProfileReadOnlyReason,
  type AccountSession,
  type AccountStepUpContext,
  type AuthenticationMethod,
  type DeletedAuthenticationMethod,
  type EmailChangeChallenge,
  type EmailOtpEnrollmentChallenge,
  type HandleHostedAccountReturnOptions,
  type HostedAccountPage,
  type HostedAccountResult,
  type HostedAccountReturn,
  type HostedAccountUrlOptions,
  type HostedPasskeyUrlOptions,
  type MyAccountScope,
  type PhoneChangeChallenge,
  type ProfileValidationErrorItem,
  type RecoveryCodesResult,
  type RevokedOtherSessionsResult,
  type RevokedSessionResult,
  type SmsOtpEnrollmentChallenge,
  type StartEmailOtpOptions,
  type StartSmsOtpOptions,
  type TotpEnrollmentChallenge,
  type VerifiedEmailResult,
  type VerifiedPhoneResult,
  type VerifyEnrollmentOptions,
} from "./account-types.js";
import { assertApplicationUrl, normalizeIssuer } from "./discovery.js";
import { AccountApiError, AuthError, StepUpRequiredError, cleanDescription } from "./errors.js";
import { parseStepUpChallenge, type StepUpChallenge } from "./step-up.js";
import type { Grant, GrantRequest, LoginOptions, LoginResult, StepUpOptions } from "./types.js";

const DEFAULT_TIMEOUT_MS = 10_000;
const MAX_TIMEOUT_MS = 120_000;
const MAX_CLIENT_ID_LENGTH = 256;
const MAX_REDIRECT_URI_LENGTH = 2048;
const MAX_AUDIENCES = 8;
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
const PROTOTYPE_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const HOSTED_PAGE_PATHS: Readonly<Record<HostedAccountPage, string>> = {
  passkey: "/account/security/passkey",
  security: "/account/security",
  password: "/account/security/password",
  sessions: "/account/sessions",
  apps: "/account/apps",
  profile: "/account/profile",
};

const ATTRIBUTE_TYPES = ["string", "email", "phone", "url", "locale", "boolean", "number", "enum"] as const;
const ATTRIBUTE_POLICIES = ["read_write", "read_only"] as const;
const READ_ONLY_REASONS = ["admin_only", "verified_flow_only", "upstream_owned", "system_managed"] as const;
const ATTRIBUTE_SOURCES = ["user", "idp", "system"] as const;
const URL_SCHEMES = ["https", "http"] as const;
const ENROLLMENT_METHOD_TYPES = ["totp", "sms", "email"] as const;
const ALL_METHOD_TYPES = ["totp", "sms", "email", "passkey"] as const;

/** Minimal auth-client surface needed to construct a standalone {@link AccountClient}. */
export interface AccountAuthClient {
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri: string;
  getGrant(request?: GrantRequest): Promise<Grant>;
  startLoginPopup(options?: LoginOptions): Promise<LoginResult>;
  stepUp(options?: StepUpOptions): Promise<void>;
  getSnapshot(): unknown;
}

export interface BoundAccountConfig {
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly getGrant: (request?: GrantRequest) => Promise<Grant>;
  readonly startLoginPopup: (options?: LoginOptions) => Promise<LoginResult>;
  readonly stepUp: (options?: StepUpOptions) => Promise<void>;
  readonly navigate: (url: string) => void;
  readonly assertLive: () => void;
  readonly sessionContext?: () => { readonly resources: readonly string[]; readonly scope: string };
}

interface RegisteredClientHooks {
  readonly navigate: (url: string) => void;
  readonly assertLive: () => void;
  readonly sessionContext: () => { readonly resources: readonly string[]; readonly scope: string };
}

const registeredClientHooks = new WeakMap<object, RegisteredClientHooks>();

/** Internal hook registration so `createAccountClient(auth, options)` inherits `auth`'s navigate/session context. */
export function registerAccountClientHooks(client: object, hooks: RegisteredClientHooks): void {
  registeredClientHooks.set(client, hooks);
}

/**
 * Builds a validated hosted VerifyX account URL (`{issuer}/account/...`) with
 * `client_id` and `redirect_uri` query parameters so VerifyX can return the user
 * to the calling application with `?result=<outcome>`.
 */
export function buildHostedAccountUrl(options: HostedAccountUrlOptions): string {
  const issuer = normalizeIssuer(options.issuer);
  assertHostedClientId(options.clientId);
  assertHostedRedirectUri(options.redirectUri);
  const page = options.page ?? "security";
  const path = HOSTED_PAGE_PATHS[page];
  if (path === undefined) {
    throw new AuthError("invalid_request", "Unsupported hosted account page.");
  }
  const url = new URL(`${issuer}${path}`);
  url.searchParams.set("client_id", options.clientId);
  url.searchParams.set("redirect_uri", options.redirectUri);
  return url.href;
}

/**
 * Builds the hosted passkey enrollment (`{issuer}/account/security/passkey`) or
 * management (`{issuer}/account/security`) URL with `client_id` and `redirect_uri`.
 *
 * Web applications cannot enroll passkeys directly through `/me/v1` because
 * WebAuthn binds credentials to the relying-party origin. Direct the user to this
 * hosted page instead, then call {@link handleHostedAccountReturn} and re-read
 * authoritative state from `account.listAuthenticationMethods()`.
 */
export function buildHostedPasskeyUrl(options: HostedPasskeyUrlOptions): string {
  const mode = options.mode ?? "enroll";
  if (mode !== "enroll" && mode !== "manage") {
    throw new AuthError("invalid_request", "mode must be enroll or manage.");
  }
  return buildHostedAccountUrl({
    issuer: options.issuer,
    clientId: options.clientId,
    redirectUri: options.redirectUri,
    page: mode === "manage" ? "security" : "passkey",
  });
}

/**
 * Returns `value` with only the `result` query parameter removed, preserving all
 * other query parameters and any hash fragment.
 */
export function withoutHostedAccountResult(value: string): string {
  const url = new URL(value);
  url.searchParams.delete("result");
  return url.href;
}

/**
 * Parses a hosted account return redirect (`?result=<outcome>`).
 *
 * Returns `null` when `url` is unavailable, invalid, lacks a `result` parameter,
 * or carries a `result` value outside the VerifyX allowlist.
 *
 * SECURITY: The returned `result` / `hint` (`verified: false`) is strictly a UX
 * hint. Applications MUST NOT treat it as proof that a passkey was added or an
 * account change occurred — always re-read authoritative state from `/me/v1`
 * (for example, `account.listAuthenticationMethods()`).
 */
export function handleHostedAccountReturn(url?: string, options?: HandleHostedAccountReturnOptions): HostedAccountReturn | null {
  const raw = url ?? currentBrowserUrl();
  if (raw === null) return null;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return null;
  }
  const value = parsed.searchParams.get("result");
  if (value === null || !isHostedAccountResult(value)) return null;
  const cleanedUrl = withoutHostedAccountResult(parsed.href);
  if (options?.cleanUrl !== false) {
    clearHostedReturnQuery(parsed.href, cleanedUrl);
  }
  return {
    result: value,
    hint: value,
    verified: false,
    cleanedUrl,
  };
}

/**
 * Creates a standalone {@link AccountClient} backed by an existing VerifyX auth
 * client, allowing custom RFC 9470 step-up handling (`onStepUp` or `stepUpMode`).
 */
export function createAccountClient(client: AccountAuthClient, options: AccountClientOptions = {}): AccountClient {
  const hooks = registeredClientHooks.get(client);
  return createBoundAccountClient(
    {
      issuer: client.issuer,
      clientId: client.clientId,
      redirectUri: client.redirectUri,
      getGrant: (request) => client.getGrant(request),
      startLoginPopup: (login) => client.startLoginPopup(login),
      stepUp: (step) => client.stepUp(step),
      navigate: options.navigate ?? hooks?.navigate ?? defaultNavigate,
      assertLive: () => {
        if (hooks !== undefined) hooks.assertLive();
        else client.getSnapshot();
      },
      ...(hooks !== undefined ? { sessionContext: hooks.sessionContext } : {}),
    },
    options,
  );
}

/** Internal factory used by `createAuthClient` to attach `client.account`. */
export function createBoundAccountClient(binding: BoundAccountConfig, options: AccountClientOptions = {}): AccountClient {
  const issuer = normalizeIssuer(binding.issuer);
  const audience = myAccountAudience(issuer);
  const timeoutMs = resolveTimeoutMs(options.timeoutMs);
  const stepUpMode = options.stepUpMode ?? "popup";
  if (stepUpMode !== "popup" && stepUpMode !== "redirect" && stepUpMode !== "manual") {
    throw new AuthError("invalid_request", "stepUpMode must be popup, redirect, or manual.");
  }
  const navigate = options.navigate ?? binding.navigate;

  return {
    audience,

    // ── Profile ───────────────────────────────────────────────────────────────
    async getProfile(): Promise<AccountProfile> {
      const body = await callAccountJson("GET", "/me/v1/profile", "account:profile:read", { expectedStatus: [200] });
      return parseProfile(body);
    },

    async updateProfile(patch: AccountProfilePatch): Promise<AccountProfile> {
      const sanitized = sanitizeProfilePatch(patch);
      const body = await callAccountJson("PATCH", "/me/v1/profile", "account:profile:write", {
        expectedStatus: [200],
        contentType: "application/merge-patch+json",
        body: JSON.stringify(sanitized),
      });
      return parseProfile(body);
    },

    async startEmailChange(email: string): Promise<EmailChangeChallenge> {
      const normalized = assertBoundedString(email, "email", 1, 320, true);
      const body = await callAccountJson("POST", "/me/v1/profile/email", "account:profile:write", {
        expectedStatus: [200],
        contentType: "application/json",
        body: JSON.stringify({ email: normalized }),
      });
      return parseEmailChangeChallenge(body);
    },

    async verifyEmailChange(challengeId: string, code: string): Promise<VerifiedEmailResult> {
      const cid = assertBoundedString(challengeId, "challengeId", 1, 128, false);
      const normalizedCode = assertBoundedString(code, "code", 1, 32, false);
      const body = await callAccountJson("POST", "/me/v1/profile/email/verify", "account:profile:write", {
        expectedStatus: [200],
        contentType: "application/json",
        body: JSON.stringify({ challenge_id: cid, code: normalizedCode }),
      });
      return parseVerifiedEmailResult(body);
    },

    async startPhoneChange(phoneNumber: string): Promise<PhoneChangeChallenge> {
      const normalized = assertBoundedString(phoneNumber, "phoneNumber", 1, 32, true);
      const body = await callAccountJson("POST", "/me/v1/profile/phone", "account:profile:write", {
        expectedStatus: [200],
        contentType: "application/json",
        body: JSON.stringify({ phone_number: normalized }),
      });
      return parsePhoneChangeChallenge(body);
    },

    async verifyPhoneChange(challengeId: string, code: string): Promise<VerifiedPhoneResult> {
      const cid = assertBoundedString(challengeId, "challengeId", 1, 128, false);
      const normalizedCode = assertBoundedString(code, "code", 1, 32, false);
      const body = await callAccountJson("POST", "/me/v1/profile/phone/verify", "account:profile:write", {
        expectedStatus: [200],
        contentType: "application/json",
        body: JSON.stringify({ challenge_id: cid, code: normalizedCode }),
      });
      return parseVerifiedPhoneResult(body);
    },

    // ── Authentication methods & password ─────────────────────────────────────
    async listAuthenticationMethods(): Promise<readonly AuthenticationMethod[]> {
      const body = await callAccountJson("GET", "/me/v1/authentication-methods", "account:authenticators:read", {
        expectedStatus: [200],
      });
      return parseAuthenticationMethodsList(body);
    },

    async startTotpEnrollment(): Promise<TotpEnrollmentChallenge> {
      const body = await callAccountJson("POST", "/me/v1/authentication-methods/totp", "account:authenticators:manage", {
        expectedStatus: [200],
        contentType: "application/json",
        body: "{}",
      });
      return parseTotpChallenge(body);
    },

    async verifyTotpEnrollment(
      challengeId: string,
      code: string,
      verifyOptions?: VerifyEnrollmentOptions,
    ): Promise<AuthenticationMethod> {
      const payload = buildVerifyEnrollmentPayload(challengeId, code, verifyOptions);
      const body = await callAccountJson("POST", "/me/v1/authentication-methods/totp/verify", "account:authenticators:manage", {
        expectedStatus: [201],
        contentType: "application/json",
        body: JSON.stringify(payload),
      });
      return parseWrappedAuthenticationMethod(body);
    },

    async startEmailOtpEnrollment(startOptions?: StartEmailOtpOptions): Promise<EmailOtpEnrollmentChallenge> {
      const payload: Record<string, string> = {};
      if (startOptions?.email !== undefined) {
        payload["email"] = assertBoundedString(startOptions.email, "email", 1, 320, true);
      }
      const body = await callAccountJson("POST", "/me/v1/authentication-methods/email", "account:authenticators:manage", {
        expectedStatus: [200],
        contentType: "application/json",
        body: JSON.stringify(payload),
      });
      return parseEmailOtpChallenge(body);
    },

    async verifyEmailOtpEnrollment(
      challengeId: string,
      code: string,
      verifyOptions?: VerifyEnrollmentOptions,
    ): Promise<AuthenticationMethod> {
      const payload = buildVerifyEnrollmentPayload(challengeId, code, verifyOptions);
      const body = await callAccountJson("POST", "/me/v1/authentication-methods/email/verify", "account:authenticators:manage", {
        expectedStatus: [201],
        contentType: "application/json",
        body: JSON.stringify(payload),
      });
      return parseWrappedAuthenticationMethod(body);
    },

    async startSmsOtpEnrollment(startOptions?: StartSmsOtpOptions): Promise<SmsOtpEnrollmentChallenge> {
      const payload: Record<string, string> = {};
      if (startOptions?.phoneNumber !== undefined) {
        payload["phone_number"] = assertBoundedString(startOptions.phoneNumber, "phoneNumber", 1, 32, true);
      }
      const body = await callAccountJson("POST", "/me/v1/authentication-methods/sms", "account:authenticators:manage", {
        expectedStatus: [200],
        contentType: "application/json",
        body: JSON.stringify(payload),
      });
      return parseSmsOtpChallenge(body);
    },

    async verifySmsOtpEnrollment(
      challengeId: string,
      code: string,
      verifyOptions?: VerifyEnrollmentOptions,
    ): Promise<AuthenticationMethod> {
      const payload = buildVerifyEnrollmentPayload(challengeId, code, verifyOptions);
      const body = await callAccountJson("POST", "/me/v1/authentication-methods/sms/verify", "account:authenticators:manage", {
        expectedStatus: [201],
        contentType: "application/json",
        body: JSON.stringify(payload),
      });
      return parseWrappedAuthenticationMethod(body);
    },

    async regenerateRecoveryCodes(): Promise<RecoveryCodesResult> {
      const body = await callAccountJson("POST", "/me/v1/authentication-methods/recovery-codes", "account:authenticators:manage", {
        expectedStatus: [201],
        contentType: "application/json",
        body: "{}",
      });
      return parseRecoveryCodes(body);
    },

    async renameAuthenticationMethod(id: string, name: string): Promise<AuthenticationMethod> {
      const methodId = assertPathSegment(id, "id", 128);
      const trimmedName = assertBoundedString(name, "name", 1, 50, true);
      const body = await callAccountJson(
        "PATCH",
        `/me/v1/authentication-methods/${encodeURIComponent(methodId)}`,
        "account:authenticators:manage",
        {
          expectedStatus: [200],
          contentType: "application/json",
          body: JSON.stringify({ name: trimmedName }),
        },
      );
      return parseWrappedAuthenticationMethod(body);
    },

    async removeAuthenticationMethod(id: string): Promise<DeletedAuthenticationMethod> {
      const methodId = assertPathSegment(id, "id", 128);
      const body = await callAccountJson(
        "DELETE",
        `/me/v1/authentication-methods/${encodeURIComponent(methodId)}`,
        "account:authenticators:manage",
        { expectedStatus: [200] },
      );
      return parseDeletedAuthenticationMethod(body);
    },

    async changePassword(currentPassword: string, newPassword: string): Promise<void> {
      assertSecretInput(currentPassword, "currentPassword", 1, 1024);
      assertSecretInput(newPassword, "newPassword", 1, 1024);
      const body = await callAccountJson("POST", "/me/v1/password", "account:authenticators:manage", {
        expectedStatus: [200],
        contentType: "application/json",
        body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
      });
      if (!isRecord(body) || body["changed"] !== true) {
        throw new AuthError("invalid_response", "The password change response was not recognized.");
      }
    },

    // ── Sessions ──────────────────────────────────────────────────────────────
    async listSessions(): Promise<readonly AccountSession[]> {
      const body = await callAccountJson("GET", "/me/v1/sessions", "account:sessions:read", { expectedStatus: [200] });
      return parseSessionsList(body);
    },

    async revokeSession(sessionId: string): Promise<RevokedSessionResult> {
      const id = assertPathSegment(sessionId, "sessionId", 128);
      const body = await callAccountJson("DELETE", `/me/v1/sessions/${encodeURIComponent(id)}`, "account:sessions:manage", {
        expectedStatus: [200],
      });
      return parseRevokedSession(body);
    },

    async revokeOtherSessions(): Promise<RevokedOtherSessionsResult> {
      const body = await callAccountJson("DELETE", "/me/v1/sessions", "account:sessions:manage", {
        expectedStatus: [200],
      });
      return parseRevokedOtherSessions(body);
    },

    // ── Connected apps & linked identities ────────────────────────────────────
    async listConsents(): Promise<readonly AccountConsent[]> {
      const body = await callAccountJson("GET", "/me/v1/consents", "account:consents:read", { expectedStatus: [200] });
      return parseConsentsList(body);
    },

    async revokeConsent(clientId: string): Promise<void> {
      const id = assertPathSegment(clientId, "clientId", 2048);
      await callAccountEmpty("DELETE", `/me/v1/consents/${encodeURIComponent(id)}`, "account:consents:manage", [204]);
    },

    async listIdentities(): Promise<readonly AccountIdentity[]> {
      const body = await callAccountJson("GET", "/me/v1/identities", "account:identities:read", { expectedStatus: [200] });
      return parseIdentitiesList(body);
    },

    async unlinkIdentity(identityId: string): Promise<void> {
      const id = assertPathSegment(identityId, "identityId", 128);
      await callAccountEmpty("DELETE", `/me/v1/identities/${encodeURIComponent(id)}`, "account:identities:manage", [204]);
    },

    // ── Export & deletion (GDPR opt-in) ───────────────────────────────────────
    async exportData(): Promise<AccountExport> {
      const body = await callAccountJson("GET", "/me/v1/export", "account:profile:read", { expectedStatus: [200] });
      return parseAccountExport(body);
    },

    async deleteAccount(): Promise<void> {
      await callAccountEmpty("DELETE", "/me/v1", "account:delete", [204]);
    },

    // ── Hosted passkey & account page helpers ─────────────────────────────────
    buildHostedAccountUrl(urlOptions?: { readonly page?: HostedAccountPage; readonly redirectUri?: string }): string {
      binding.assertLive();
      return buildHostedAccountUrl({
        issuer,
        clientId: binding.clientId,
        redirectUri: urlOptions?.redirectUri ?? binding.redirectUri,
        ...(urlOptions?.page !== undefined ? { page: urlOptions.page } : {}),
      });
    },

    buildHostedPasskeyUrl(urlOptions?: { readonly mode?: "enroll" | "manage"; readonly redirectUri?: string }): string {
      binding.assertLive();
      return buildHostedPasskeyUrl({
        issuer,
        clientId: binding.clientId,
        redirectUri: urlOptions?.redirectUri ?? binding.redirectUri,
        ...(urlOptions?.mode !== undefined ? { mode: urlOptions.mode } : {}),
      });
    },

    openHostedAccountPage(urlOptions?: { readonly page?: HostedAccountPage; readonly redirectUri?: string }): void {
      binding.assertLive();
      const target = buildHostedAccountUrl({
        issuer,
        clientId: binding.clientId,
        redirectUri: urlOptions?.redirectUri ?? binding.redirectUri,
        ...(urlOptions?.page !== undefined ? { page: urlOptions.page } : {}),
      });
      navigate(target);
    },

    openHostedPasskeyManagement(urlOptions?: { readonly mode?: "enroll" | "manage"; readonly redirectUri?: string }): void {
      binding.assertLive();
      const target = buildHostedPasskeyUrl({
        issuer,
        clientId: binding.clientId,
        redirectUri: urlOptions?.redirectUri ?? binding.redirectUri,
        ...(urlOptions?.mode !== undefined ? { mode: urlOptions.mode } : {}),
      });
      navigate(target);
    },

    handleHostedAccountReturn(url?: string, returnOptions?: HandleHostedAccountReturnOptions): HostedAccountReturn | null {
      binding.assertLive();
      return handleHostedAccountReturn(url, returnOptions);
    },
  };

  async function callAccountJson(
    method: "GET" | "POST" | "PATCH" | "DELETE",
    path: string,
    requiredScope: MyAccountScope,
    requestOptions: {
      readonly expectedStatus: readonly number[];
      readonly contentType?: string;
      readonly body?: string;
    },
  ): Promise<unknown> {
    const response = await executeWithStepUp(method, path, requiredScope, requestOptions.contentType, requestOptions.body);
    if (!requestOptions.expectedStatus.includes(response.status)) {
      throw await toAccountError(response, issuer);
    }
    try {
      return await response.json();
    } catch (error) {
      throw new AuthError("invalid_response", "The account response was not valid JSON.", { cause: error });
    }
  }

  async function callAccountEmpty(
    method: "DELETE",
    path: string,
    requiredScope: MyAccountScope,
    expectedStatus: readonly number[],
  ): Promise<void> {
    const response = await executeWithStepUp(method, path, requiredScope, undefined, undefined);
    if (!expectedStatus.includes(response.status)) {
      throw await toAccountError(response, issuer);
    }
  }

  async function executeWithStepUp(
    method: "GET" | "POST" | "PATCH" | "DELETE",
    path: string,
    requiredScope: MyAccountScope,
    contentType: string | undefined,
    body: string | undefined,
  ): Promise<Response> {
    binding.assertLive();
    const url = `${issuer}${path}`;
    let retriedStepUp = false;

    while (true) {
      const grant = await binding.getGrant({ resource: audience, scope: requiredScope });
      const headers = new Headers({ accept: "application/json" });
      if (contentType !== undefined) headers.set("content-type", contentType);
      const init: RequestInit = {
        method,
        headers,
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
        ...(body !== undefined ? { body } : {}),
      };
      let response: Response;
      try {
        response = await grant.fetch(url, init);
      } catch (error) {
        if (error instanceof AuthError) throw error;
        throw new AuthError("network_error", "The account request could not be completed.", { cause: error });
      }

      // Never follow redirects while carrying an access token (CONTRACT §6.2 / C-42).
      if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
        throw new AccountApiError("invalid_response", response.status, "The account endpoint returned an unexpected redirect.");
      }

      if (response.status === 401) {
        const challenge = parseStepUpChallenge(response.headers.get("www-authenticate"));
        if (challenge !== null) {
          if (retriedStepUp) {
            throw new StepUpRequiredError(challenge, {
              audience,
              requiredScope,
              message: "Step-up authentication is still required after retrying once.",
            });
          }
          retriedStepUp = true;
          await performStepUp(challenge, requiredScope);
          continue;
        }
      }

      return response;
    }
  }

  async function performStepUp(challenge: StepUpChallenge, requiredScope: MyAccountScope): Promise<void> {
    const context: AccountStepUpContext = {
      challenge,
      audience,
      requiredScope,
      ...(challenge.acrValues !== undefined ? { acrValues: challenge.acrValues } : {}),
      ...(challenge.maxAge !== undefined ? { maxAge: challenge.maxAge } : {}),
    };

    if (options.onStepUp !== undefined) {
      const outcome = await options.onStepUp(context);
      if (outcome === false) {
        throw new StepUpRequiredError(challenge, {
          audience,
          requiredScope,
          message: "Step-up authentication was cancelled.",
        });
      }
      return;
    }

    if (stepUpMode === "manual") {
      throw new StepUpRequiredError(challenge, { audience, requiredScope });
    }

    const stepUpResources = buildStepUpResources(audience, binding.sessionContext?.().resources);
    const stepUpScope = buildStepUpScope(requiredScope, challenge.scope, binding.sessionContext?.().scope);

    if (stepUpMode === "redirect") {
      await binding.stepUp({
        resource: stepUpResources,
        scope: stepUpScope,
        ...(challenge.acrValues !== undefined ? { acrValues: challenge.acrValues } : {}),
        ...(challenge.maxAge !== undefined ? { maxAge: challenge.maxAge } : {}),
        ...(options.stepUpAppState !== undefined ? { appState: options.stepUpAppState } : {}),
      });
      throw new StepUpRequiredError(challenge, {
        audience,
        requiredScope,
        message: "Redirecting for step-up authentication.",
      });
    }

    // Default `"popup"` mode: run interactive popup sign-in with RFC 9470 params and retry once.
    const loginOptions: LoginOptions = {
      resource: stepUpResources,
      scope: stepUpScope,
      ...(challenge.acrValues !== undefined ? { acrValues: challenge.acrValues } : {}),
      ...(challenge.maxAge !== undefined ? { maxAge: challenge.maxAge } : {}),
      ...(challenge.acrValues === undefined && challenge.maxAge === undefined ? { prompt: "login" } : {}),
    };
    try {
      await binding.startLoginPopup(loginOptions);
    } catch (error) {
      if (error instanceof AuthError && error.code === "invalid_request") {
        throw new StepUpRequiredError(challenge, {
          audience,
          requiredScope,
          message: "Interactive step-up could not be started automatically.",
          cause: error,
        });
      }
      throw error;
    }
  }
}

function buildStepUpResources(accountAudience: string, existing: readonly string[] | undefined): readonly string[] {
  const combined: string[] = [accountAudience];
  for (const resource of existing ?? []) {
    if (!combined.includes(resource) && combined.length < MAX_AUDIENCES) {
      combined.push(resource);
    }
  }
  return combined;
}

function buildStepUpScope(requiredScope: MyAccountScope, challengeScope: string | undefined, existingScope: string | undefined): string {
  const parts = new Set<string>();
  for (const token of (existingScope ?? "").split(" ")) {
    if (token.length > 0) parts.add(token);
  }
  if (parts.size === 0) {
    parts.add("openid");
  }
  parts.add(requiredScope);
  for (const token of (challengeScope ?? "").split(" ")) {
    if (token.length > 0) parts.add(token);
  }
  return [...parts].join(" ");
}

async function toAccountError(response: Response, issuer: string): Promise<AccountApiError> {
  const payload = await readJsonSafely(response);
  const status = response.status;
  const fallback = fallbackCodeForStatus(status);
  const code = isRecord(payload) ? safeErrorCode(payload["error"], fallback) : fallback;
  const rawDescription = isRecord(payload) && typeof payload["error_description"] === "string" ? payload["error_description"] : undefined;
  const description = cleanDescription(rawDescription);
  const reason = isRecord(payload) && typeof payload["reason"] === "string" ? cleanDescription(payload["reason"]) : undefined;
  const hostedUrl = isRecord(payload) ? safeHostedUrl(payload["hosted_url"], issuer) : undefined;
  const errors = isRecord(payload) ? parseProfileValidationErrors(payload["errors"]) : undefined;
  const message = description ?? defaultMessageForStatus(status);
  return new AccountApiError(code, status, message, {
    ...(description !== undefined ? { description } : {}),
    ...(reason !== undefined ? { reason } : {}),
    ...(hostedUrl !== undefined ? { hostedUrl } : {}),
    ...(errors !== undefined && errors.length > 0 ? { errors } : {}),
  });
}

function fallbackCodeForStatus(status: number): string {
  if (status === 400 || status === 422) return "invalid_request";
  if (status === 401) return "invalid_token";
  if (status === 403) return "access_denied";
  if (status === 404) return "not_found";
  if (status === 409) return "conflict";
  if (status === 413) return "payload_too_large";
  if (status === 415) return "unsupported_media_type";
  if (status === 429) return "too_many_requests";
  return "server_error";
}

function defaultMessageForStatus(status: number): string {
  if (status === 401) return "Authentication is required for this account action.";
  if (status === 403) return "This account action is not permitted.";
  if (status === 404) return "The requested account resource was not found.";
  if (status === 409) return "The requested account change conflicts with current account state.";
  if (status === 429) return "Too many requests. Try again later.";
  return `The account request failed with status ${status}.`;
}

function safeErrorCode(value: unknown, fallback: string): string {
  return typeof value === "string" && /^[a-z0-9_]+$/.test(value) ? value : fallback;
}

function safeHostedUrl(value: unknown, issuer: string): string | undefined {
  if (typeof value !== "string" || value.length === 0 || value.length > MAX_REDIRECT_URI_LENGTH) return undefined;
  try {
    const parsed = new URL(value);
    const expectedOrigin = new URL(issuer).origin;
    if (parsed.origin !== expectedOrigin) return undefined;
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return undefined;
    if (parsed.username.length > 0 || parsed.password.length > 0) return undefined;
    return parsed.href;
  } catch {
    return undefined;
  }
}

function parseProfileValidationErrors(value: unknown): readonly ProfileValidationErrorItem[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const items: ProfileValidationErrorItem[] = [];
  for (const entry of value) {
    if (!isRecord(entry)) continue;
    const attribute = typeof entry["attribute"] === "string" ? cleanText(entry["attribute"], 128) : "";
    const code = safeErrorCode(entry["code"], "invalid_request");
    const message = typeof entry["message"] === "string" ? (cleanDescription(entry["message"]) ?? "Invalid attribute value.") : "Invalid attribute value.";
    items.push({ attribute, code, message });
  }
  return items.length > 0 ? items : undefined;
}

// ─── Input validation ─────────────────────────────────────────────────────────

function resolveTimeoutMs(value: number | undefined): number {
  if (value === undefined) return DEFAULT_TIMEOUT_MS;
  if (!Number.isInteger(value) || value < 100 || value > MAX_TIMEOUT_MS) {
    throw new AuthError("invalid_request", `timeoutMs must be an integer from 100 to ${MAX_TIMEOUT_MS}.`);
  }
  return value;
}

function assertHostedClientId(clientId: string): void {
  if (clientId.length === 0 || clientId.length > MAX_CLIENT_ID_LENGTH || /\s/.test(clientId) || CONTROL_CHARS.test(clientId)) {
    throw new AuthError("invalid_request", "clientId must be 1 to 256 characters without whitespace.");
  }
}

function assertHostedRedirectUri(redirectUri: string): void {
  if (redirectUri.length === 0 || redirectUri.length > MAX_REDIRECT_URI_LENGTH || redirectUri.trim() !== redirectUri || CONTROL_CHARS.test(redirectUri)) {
    throw new AuthError("invalid_request", "redirectUri must be a valid URL without control characters.");
  }
  assertApplicationUrl(redirectUri, "redirectUri");
}

function sanitizeProfilePatch(patch: AccountProfilePatch): Record<string, AccountProfileAttributeValue> {
  if (!isRecord(patch)) {
    throw new AuthError("invalid_request", "Profile patch must be a plain JSON object.");
  }
  const clean: Record<string, AccountProfileAttributeValue> = {};
  for (const [key, value] of Object.entries(patch)) {
    if (PROTOTYPE_KEYS.has(key)) {
      throw new AuthError("invalid_request", "Profile patch contains a forbidden property name.");
    }
    if (value === undefined) continue;
    if (value === null || typeof value === "string" || typeof value === "boolean") {
      clean[key] = value;
      continue;
    }
    if (typeof value === "number" && Number.isFinite(value)) {
      clean[key] = value;
      continue;
    }
    throw new AuthError("invalid_request", "Profile patch values must be strings, finite numbers, booleans, or null.");
  }
  return clean;
}

function assertBoundedString(value: string, label: string, min: number, max: number, trim: boolean): string {
  if (typeof value !== "string") {
    throw new AuthError("invalid_request", `${label} must be a string.`);
  }
  const candidate = trim ? value.trim() : value;
  if (candidate.length < min || candidate.length > max || CONTROL_CHARS.test(candidate)) {
    throw new AuthError("invalid_request", `${label} must be ${min} to ${max} characters.`);
  }
  return candidate;
}

function assertSecretInput(value: string, label: string, min: number, max: number): void {
  if (typeof value !== "string" || value.length < min || value.length > max) {
    throw new AuthError("invalid_request", `${label} must be ${min} to ${max} characters.`);
  }
}

function assertPathSegment(value: string, label: string, max: number): string {
  if (typeof value !== "string") {
    throw new AuthError("invalid_request", `${label} must be a string.`);
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > max || trimmed === "." || trimmed === ".." || CONTROL_CHARS.test(trimmed)) {
    throw new AuthError("invalid_request", `${label} must be a non-empty identifier.`);
  }
  return trimmed;
}

function buildVerifyEnrollmentPayload(
  challengeId: string,
  code: string,
  options?: VerifyEnrollmentOptions,
): Record<string, string> {
  const payload: Record<string, string> = {
    challenge_id: assertBoundedString(challengeId, "challengeId", 1, 128, false),
    code: assertBoundedString(code, "code", 1, 32, false),
  };
  if (options?.name !== undefined) {
    payload["name"] = assertBoundedString(options.name, "name", 1, 50, true);
  }
  return payload;
}

// ─── Response parsers (fail closed on malformed wire payloads) ────────────────

function parseProfile(body: unknown): AccountProfile {
  const record = requireRecord(body, "profile");
  const sub = requireString(record["sub"], "profile.sub");
  const username = requireString(record["username"], "profile.username");
  const rawAttributes = record["attributes"];
  if (!Array.isArray(rawAttributes)) {
    throw new AuthError("invalid_response", "The profile response did not contain an attributes array.");
  }
  const attributes = rawAttributes.map(parseProfileAttribute);
  const updatedAt = requireNullableInteger(record["updated_at"], "profile.updated_at");
  return { sub, username, attributes, updatedAt };
}

function parseProfileAttribute(value: unknown): AccountProfileAttribute {
  const record = requireRecord(value, "profile attribute");
  const name = requireString(record["name"], "attribute.name");
  const displayName = requireString(record["display_name"], "attribute.display_name");
  const type = requireEnum<AccountProfileAttributeType>(record["type"], ATTRIBUTE_TYPES, "attribute.type");
  const attrValue = parseAttributeValue(record["value"]);
  const policy = requireEnum<AccountProfileAttributePolicy>(record["policy"], ATTRIBUTE_POLICIES, "attribute.policy");
  const rawReason = record["read_only_reason"];
  const readOnlyReason = rawReason === null ? null : requireEnum<AccountProfileReadOnlyReason>(rawReason, READ_ONLY_REASONS, "attribute.read_only_reason");
  const source = requireEnum<AccountProfileAttributeSource>(record["source"], ATTRIBUTE_SOURCES, "attribute.source");
  const required = requireBoolean(record["required"], "attribute.required");
  const sensitive = requireBoolean(record["sensitive"], "attribute.sensitive");
  const validation = parseAttributeValidation(record["validation"]);
  const verified = optionalBoolean(record["verified"], "attribute.verified");
  return {
    name,
    displayName,
    type,
    value: attrValue,
    policy,
    readOnlyReason,
    source,
    required,
    sensitive,
    validation,
    ...(verified !== undefined ? { verified } : {}),
  };
}

function parseAttributeValue(value: unknown): AccountProfileAttributeValue {
  if (value === null || typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value === "number" && Number.isFinite(value)) return value;
  throw new AuthError("invalid_response", "The profile attribute value had an unexpected type.");
}

function parseAttributeValidation(value: unknown): AccountProfileAttributeValidation {
  const record = requireRecord(value, "attribute.validation");
  const minLength = optionalInteger(record["min_length"], "validation.min_length");
  const maxLength = optionalInteger(record["max_length"], "validation.max_length");
  const pattern = optionalString(record["pattern"], "validation.pattern");
  const enumValues = optionalStringArray(record["enum_values"], "validation.enum_values");
  const rawSchemes = record["allowed_schemes"];
  let allowedSchemes: readonly ("https" | "http")[] | undefined;
  if (rawSchemes !== undefined) {
    if (!Array.isArray(rawSchemes)) {
      throw new AuthError("invalid_response", "The attribute validation allowed_schemes was not an array.");
    }
    allowedSchemes = rawSchemes.map((entry) => requireEnum<"https" | "http">(entry, URL_SCHEMES, "validation.allowed_schemes"));
  }
  const min = optionalFiniteNumber(record["min"], "validation.min");
  const max = optionalFiniteNumber(record["max"], "validation.max");
  return {
    ...(minLength !== undefined ? { minLength } : {}),
    ...(maxLength !== undefined ? { maxLength } : {}),
    ...(pattern !== undefined ? { pattern } : {}),
    ...(enumValues !== undefined ? { enumValues } : {}),
    ...(allowedSchemes !== undefined ? { allowedSchemes } : {}),
    ...(min !== undefined ? { min } : {}),
    ...(max !== undefined ? { max } : {}),
  };
}

function parseEmailChangeChallenge(body: unknown): EmailChangeChallenge {
  const record = requireRecord(body, "email change challenge");
  return {
    challengeId: requireString(record["challenge_id"], "challenge_id"),
    emailMasked: requireString(record["email_masked"], "email_masked"),
    expiresIn: requireInteger(record["expires_in"], "expires_in"),
  };
}

function parseVerifiedEmailResult(body: unknown): VerifiedEmailResult {
  const record = requireRecord(body, "email verification");
  if (record["email_verified"] !== true) {
    throw new AuthError("invalid_response", "The email verification response was not verified.");
  }
  return {
    email: requireString(record["email"], "email"),
    emailVerified: true,
  };
}

function parsePhoneChangeChallenge(body: unknown): PhoneChangeChallenge {
  const record = requireRecord(body, "phone change challenge");
  return {
    challengeId: requireString(record["challenge_id"], "challenge_id"),
    phoneMasked: requireString(record["phone_masked"], "phone_masked"),
    phoneLast4: requireString(record["phone_last4"], "phone_last4"),
    resendAt: requireNullableInteger(record["resend_at"], "resend_at"),
    expiresIn: requireInteger(record["expires_in"], "expires_in"),
  };
}

function parseVerifiedPhoneResult(body: unknown): VerifiedPhoneResult {
  const record = requireRecord(body, "phone verification");
  if (record["phone_number_verified"] !== true) {
    throw new AuthError("invalid_response", "The phone verification response was not verified.");
  }
  return {
    phoneNumber: requireString(record["phone_number"], "phone_number"),
    phoneNumberVerified: true,
  };
}

function parseAuthenticationMethodsList(body: unknown): readonly AuthenticationMethod[] {
  const record = requireRecord(body, "authentication methods");
  const raw = record["authentication_methods"];
  if (!Array.isArray(raw)) {
    throw new AuthError("invalid_response", "The response did not contain authentication_methods.");
  }
  return raw.map(parseAuthenticationMethod);
}

function parseWrappedAuthenticationMethod(body: unknown): AuthenticationMethod {
  const record = requireRecord(body, "authentication method response");
  return parseAuthenticationMethod(record["authentication_method"]);
}

function parseAuthenticationMethod(value: unknown): AuthenticationMethod {
  const record = requireRecord(value, "authentication method");
  const id = requireString(record["id"], "method.id");
  const rawType = record["type"];
  const name = requireNullableString(record["name"], "method.name");
  const createdAt = requireInteger(record["created_at"], "method.created_at");
  const lastUsedAt = requireNullableInteger(record["last_used_at"], "method.last_used_at");
  const boundAtAal = requireNullableInteger(record["bound_at_aal"], "method.bound_at_aal");

  if (rawType === "passkey") {
    const deviceType = record["device_type"];
    if (deviceType !== "single_device" && deviceType !== "multi_device") {
      throw new AuthError("invalid_response", "The passkey device_type was not recognized.");
    }
    return {
      id,
      type: "passkey",
      name,
      aaguid: requireNullableString(record["aaguid"], "passkey.aaguid"),
      deviceType,
      backedUp: requireBoolean(record["backed_up"], "passkey.backed_up"),
      discoverable: requireBoolean(record["discoverable"], "passkey.discoverable"),
      transports: requireStringArray(record["transports"], "passkey.transports"),
      attestationTrusted: requireBoolean(record["attestation_trusted"], "passkey.attestation_trusted"),
      certificationLevel: requireNullableString(record["certification_level"], "passkey.certification_level"),
      usage: requireStringArray(record["usage"], "passkey.usage"),
      createdAt,
      lastUsedAt,
      boundAtAal,
    };
  }

  const type = requireEnum<"totp" | "sms" | "email">(rawType, ENROLLMENT_METHOD_TYPES, "method.type");
  return { id, type, name, createdAt, lastUsedAt, boundAtAal };
}

function parseTotpChallenge(body: unknown): TotpEnrollmentChallenge {
  const record = requireRecord(body, "TOTP enrollment");
  return {
    challengeId: requireString(record["challenge_id"], "challenge_id"),
    secret: requireString(record["secret"], "secret"),
    otpauthUri: requireString(record["otpauth_uri"], "otpauth_uri"),
    expiresIn: requireInteger(record["expires_in"], "expires_in"),
  };
}

function parseEmailOtpChallenge(body: unknown): EmailOtpEnrollmentChallenge {
  const record = requireRecord(body, "email OTP enrollment");
  return {
    challengeId: requireString(record["challenge_id"], "challenge_id"),
    destinationMasked: requireString(record["destination_masked"], "destination_masked"),
    expiresIn: requireInteger(record["expires_in"], "expires_in"),
  };
}

function parseSmsOtpChallenge(body: unknown): SmsOtpEnrollmentChallenge {
  const record = requireRecord(body, "SMS OTP enrollment");
  return {
    challengeId: requireString(record["challenge_id"], "challenge_id"),
    phoneMasked: requireString(record["phone_masked"], "phone_masked"),
    phoneLast4: requireString(record["phone_last4"], "phone_last4"),
    resendAt: requireNullableInteger(record["resend_at"], "resend_at"),
    expiresIn: requireInteger(record["expires_in"], "expires_in"),
  };
}

function parseRecoveryCodes(body: unknown): RecoveryCodesResult {
  const record = requireRecord(body, "recovery codes");
  return {
    recoveryCodes: requireStringArray(record["recovery_codes"], "recovery_codes"),
    count: requireInteger(record["count"], "count"),
  };
}

function parseDeletedAuthenticationMethod(body: unknown): DeletedAuthenticationMethod {
  const record = requireRecord(body, "delete authentication method");
  if (record["deleted"] !== true) {
    throw new AuthError("invalid_response", "The delete response was not confirmed.");
  }
  return {
    deleted: true,
    id: requireString(record["id"], "id"),
    type: requireEnum<"totp" | "sms" | "email" | "passkey">(record["type"], ALL_METHOD_TYPES, "type"),
  };
}

function parseSessionsList(body: unknown): readonly AccountSession[] {
  const record = requireRecord(body, "sessions");
  const raw = record["sessions"];
  if (!Array.isArray(raw)) {
    throw new AuthError("invalid_response", "The response did not contain sessions.");
  }
  return raw.map(parseSession);
}

function parseSession(value: unknown): AccountSession {
  const record = requireRecord(value, "session");
  const rawAmr = record["amr"];
  const amr = rawAmr === null ? null : requireStringArray(rawAmr, "session.amr");
  return {
    id: requireString(record["id"], "session.id"),
    current: requireBoolean(record["current"], "session.current"),
    device: requireNullableString(record["device"], "session.device"),
    userAgent: requireNullableString(record["user_agent"], "session.user_agent"),
    createdAt: requireInteger(record["created_at"], "session.created_at"),
    lastActivityAt: requireInteger(record["last_activity_at"], "session.last_activity_at"),
    expiresAt: requireInteger(record["expires_at"], "session.expires_at"),
    dbscBound: requireBoolean(record["dbsc_bound"], "session.dbsc_bound"),
    amr,
  };
}

function parseRevokedSession(body: unknown): RevokedSessionResult {
  const record = requireRecord(body, "revoke session");
  if (record["revoked"] !== true) {
    throw new AuthError("invalid_response", "The session revocation response was not confirmed.");
  }
  return { revoked: true, id: requireString(record["id"], "id") };
}

function parseRevokedOtherSessions(body: unknown): RevokedOtherSessionsResult {
  const record = requireRecord(body, "revoke other sessions");
  const count = requireInteger(record["revoked_sessions"], "revoked_sessions");
  if (count < 0) throw new AuthError("invalid_response", "revoked_sessions must be non-negative.");
  return { revokedSessions: count };
}

function parseConsentsList(body: unknown): readonly AccountConsent[] {
  const record = requireRecord(body, "consents");
  const raw = record["consents"];
  if (!Array.isArray(raw)) {
    throw new AuthError("invalid_response", "The response did not contain consents.");
  }
  return raw.map(parseConsent);
}

function parseConsent(value: unknown): AccountConsent {
  const record = requireRecord(value, "consent");
  return {
    clientId: requireString(record["client_id"], "consent.client_id"),
    clientName: requireNullableString(record["client_name"], "consent.client_name"),
    logoUri: requireNullableString(record["logo_uri"], "consent.logo_uri"),
    clientUri: requireNullableString(record["client_uri"], "consent.client_uri"),
    scopes: requireStringArray(record["scopes"], "consent.scopes"),
    createdAt: requireInteger(record["created_at"], "consent.created_at"),
    updatedAt: requireInteger(record["updated_at"], "consent.updated_at"),
  };
}

function parseIdentitiesList(body: unknown): readonly AccountIdentity[] {
  const record = requireRecord(body, "identities");
  const raw = record["identities"];
  if (!Array.isArray(raw)) {
    throw new AuthError("invalid_response", "The response did not contain identities.");
  }
  return raw.map(parseIdentity);
}

function parseIdentity(value: unknown): AccountIdentity {
  const record = requireRecord(value, "identity");
  return {
    id: requireString(record["id"], "identity.id"),
    connectionId: requireString(record["connection_id"], "identity.connection_id"),
    connectionType: requireString(record["connection_type"], "identity.connection_type"),
    connectionName: requireString(record["connection_name"], "identity.connection_name"),
    email: requireNullableString(record["email"], "identity.email"),
    linkedAt: requireInteger(record["linked_at"], "identity.linked_at"),
  };
}

function parseAccountExport(body: unknown): AccountExport {
  const record = requireRecord(body, "account export");
  const exportedAt = requireString(record["exported_at"], "exported_at");
  const profile = parseExportProfile(record["profile"]);
  const rawMethods = record["authentication_methods"];
  const rawIdentities = record["identities"];
  const rawConsents = record["consents"];
  const rawSessions = record["sessions"];
  if (!Array.isArray(rawMethods) || !Array.isArray(rawIdentities) || !Array.isArray(rawConsents) || !Array.isArray(rawSessions)) {
    throw new AuthError("invalid_response", "The account export response was missing required collections.");
  }
  return {
    exportedAt,
    profile,
    authenticationMethods: rawMethods.map(parseAuthenticationMethod),
    identities: rawIdentities.map(parseIdentity),
    consents: rawConsents.map(parseConsent),
    sessions: rawSessions.map(parseSession),
  };
}

function parseExportProfile(value: unknown): AccountExportProfile {
  const record = requireRecord(value, "export.profile");
  const customRaw = requireRecord(record["custom_attributes"], "export.profile.custom_attributes");
  const customAttributes: Record<string, string> = {};
  for (const [key, entry] of Object.entries(customRaw)) {
    if (PROTOTYPE_KEYS.has(key)) continue;
    if (typeof entry !== "string") {
      throw new AuthError("invalid_response", "export.profile.custom_attributes values must be strings.");
    }
    customAttributes[key] = entry;
  }
  const email = optionalNullableString(record["email"], "export.profile.email");
  const emailVerified = optionalBoolean(record["email_verified"], "export.profile.email_verified");
  const givenName = optionalNullableString(record["given_name"], "export.profile.given_name");
  const familyName = optionalNullableString(record["family_name"], "export.profile.family_name");
  const locale = optionalNullableString(record["locale"], "export.profile.locale");
  const picture = optionalNullableString(record["picture"], "export.profile.picture");
  const phoneNumber = optionalNullableString(record["phone_number"], "export.profile.phone_number");
  const phoneNumberVerified = optionalBoolean(record["phone_number_verified"], "export.profile.phone_number_verified");
  return {
    id: requireString(record["id"], "export.profile.id"),
    username: requireString(record["username"], "export.profile.username"),
    ...(email !== undefined ? { email } : {}),
    ...(emailVerified !== undefined ? { emailVerified } : {}),
    ...(givenName !== undefined ? { givenName } : {}),
    ...(familyName !== undefined ? { familyName } : {}),
    ...(locale !== undefined ? { locale } : {}),
    ...(picture !== undefined ? { picture } : {}),
    ...(phoneNumber !== undefined ? { phoneNumber } : {}),
    ...(phoneNumberVerified !== undefined ? { phoneNumberVerified } : {}),
    customAttributes,
    createdAt: requireNullableInteger(record["created_at"], "export.profile.created_at"),
    updatedAt: requireNullableInteger(record["updated_at"], "export.profile.updated_at"),
  };
}

// ─── Primitive guards & helpers ───────────────────────────────────────────────

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requireRecord(value: unknown, label: string): Record<string, unknown> {
  if (!isRecord(value)) throw new AuthError("invalid_response", `Expected a JSON object for ${label}.`);
  return value;
}

function requireString(value: unknown, label: string): string {
  if (typeof value !== "string") throw new AuthError("invalid_response", `Expected a string for ${label}.`);
  return value;
}

function optionalString(value: unknown, label: string): string | undefined {
  if (value === undefined) return undefined;
  return requireString(value, label);
}

function requireNullableString(value: unknown, label: string): string | null {
  if (value === null) return null;
  return requireString(value, label);
}

function optionalNullableString(value: unknown, label: string): string | null | undefined {
  if (value === undefined) return undefined;
  return requireNullableString(value, label);
}

function requireBoolean(value: unknown, label: string): boolean {
  if (typeof value !== "boolean") throw new AuthError("invalid_response", `Expected a boolean for ${label}.`);
  return value;
}

function optionalBoolean(value: unknown, label: string): boolean | undefined {
  if (value === undefined) return undefined;
  return requireBoolean(value, label);
}

function requireInteger(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw new AuthError("invalid_response", `Expected an integer for ${label}.`);
  }
  return value;
}

function optionalInteger(value: unknown, label: string): number | undefined {
  if (value === undefined) return undefined;
  return requireInteger(value, label);
}

function requireNullableInteger(value: unknown, label: string): number | null {
  if (value === null) return null;
  return requireInteger(value, label);
}

function optionalFiniteNumber(value: unknown, label: string): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new AuthError("invalid_response", `Expected a finite number for ${label}.`);
  }
  return value;
}

function requireStringArray(value: unknown, label: string): readonly string[] {
  if (!Array.isArray(value) || !value.every((entry): entry is string => typeof entry === "string")) {
    throw new AuthError("invalid_response", `Expected a string array for ${label}.`);
  }
  return [...value];
}

function optionalStringArray(value: unknown, label: string): readonly string[] | undefined {
  if (value === undefined) return undefined;
  return requireStringArray(value, label);
}

function requireEnum<T extends string>(value: unknown, allowed: readonly T[], label: string): T {
  if (typeof value === "string") {
    const match = allowed.find((item) => item === value);
    if (match !== undefined) return match;
  }
  throw new AuthError("invalid_response", `Unexpected value for ${label}.`);
}

function isHostedAccountResult(value: string): value is HostedAccountResult {
  return HOSTED_ACCOUNT_RESULTS.some((item) => item === value);
}

function cleanText(value: string, max: number): string {
  return value.replace(CONTROL_CHARS, "").slice(0, max);
}

async function readJsonSafely(response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    return null;
  }
}

function currentBrowserUrl(): string | null {
  if (typeof globalThis.window === "undefined") return null;
  return globalThis.window.location.href;
}

function clearHostedReturnQuery(originalHref: string, cleanedHref: string): void {
  const current = currentBrowserUrl();
  const history = globalThis.history;
  if (current === null || current !== originalHref || cleanedHref === originalHref || typeof history?.replaceState !== "function") {
    return;
  }
  history.replaceState(history.state, "", cleanedHref);
}

function defaultNavigate(url: string): void {
  if (typeof globalThis.window === "undefined" || typeof globalThis.window.location?.assign !== "function") {
    throw new AuthError("invalid_request", "Provide navigate() to open hosted account pages outside a browser.");
  }
  globalThis.window.location.assign(url);
}
