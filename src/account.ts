import { normalizeIssuer } from "./discovery.js";
import { AuthError, cleanDescription } from "./errors.js";
import type { Grant, GrantRequest } from "./types.js";

/** Scopes of the built-in `{issuer}/me/` resource server. */
export const ACCOUNT_SCOPES = [
  "account:profile:read",
  "account:profile:write",
  "account:authenticators:read",
  "account:authenticators:manage",
  "account:sessions:read",
  "account:sessions:manage",
  "account:consents:read",
  "account:consents:manage",
  "account:identities:read",
  "account:identities:manage",
  "account:delete",
] as const;

export type AccountScope = (typeof ACCOUNT_SCOPES)[number];

const ACCOUNT_RESULTS = new Set([
  "done",
  "cancelled",
  "unavailable",
  "passkey_added",
  "password_changed",
  "removed",
  "renamed",
  "connected",
  "disconnected",
  "session_revoked",
  "sessions_revoked",
  "app_revoked",
  "profile_updated",
  "email_changed",
  "phone_changed",
  "account_deleted",
]);

const HOSTED_PAGES = {
  home: "/account",
  profile: "/account/profile",
  security: "/account/security",
  passkey: "/account/security/passkey",
  password: "/account/security/password",
  email: "/account/email",
  phone: "/account/phone",
  sessions: "/account/sessions",
  apps: "/account/apps",
  delete: "/account/delete",
} as const;

const ATTRIBUTE_TYPES = ["string", "email", "phone", "url", "locale", "boolean", "number", "enum"] as const;
const ATTRIBUTE_SOURCES = ["user", "idp", "system"] as const;
const READ_ONLY_REASONS = ["admin_only", "verified_flow_only", "upstream_owned", "system_managed"] as const;
const URL_SCHEMES = ["https", "http"] as const;

export type HostedAccountPage = keyof typeof HOSTED_PAGES;

const VERIFIED_ONLY = new Set(["email", "phone_number", "email_verified", "phone_number_verified"]);

export interface AccountAttributeValidation {
  readonly minLength?: number;
  readonly maxLength?: number;
  readonly pattern?: string;
  readonly enumValues?: readonly string[];
  readonly allowedSchemes?: readonly ("https" | "http")[];
  readonly min?: number;
  readonly max?: number;
}

export interface AccountProfileAttribute {
  readonly name: string;
  readonly displayName: string;
  readonly type: (typeof ATTRIBUTE_TYPES)[number];
  readonly value: string | number | boolean | null;
  readonly policy: "read_write" | "read_only";
  readonly readOnlyReason: (typeof READ_ONLY_REASONS)[number] | null;
  readonly source: (typeof ATTRIBUTE_SOURCES)[number];
  readonly required: boolean;
  readonly sensitive: boolean;
  readonly validation: AccountAttributeValidation;
  readonly verified?: boolean;
}

export interface AccountProfile {
  readonly sub: string;
  readonly username: string;
  readonly attributes: readonly AccountProfileAttribute[];
  readonly updatedAt: number | null;
}

export interface EmailChallenge {
  readonly challengeId: string;
  readonly emailMasked: string;
  readonly expiresIn: number;
}

export interface PhoneChallenge {
  readonly challengeId: string;
  readonly phoneMasked: string;
  readonly phoneLast4: string;
  readonly resendAt: number;
  readonly expiresIn: number;
}

export interface FactorChallenge {
  readonly challengeId: string;
  readonly destinationMasked: string;
  readonly expiresIn: number;
}

export interface SmsChallenge {
  readonly challengeId: string;
  readonly phoneMasked: string;
  readonly phoneLast4: string;
  readonly resendAt: number;
  readonly expiresIn: number;
}

export interface TotpEnrollment {
  readonly challengeId: string;
  readonly secret: string;
  readonly otpauthUri: string;
  readonly expiresIn: number;
}

interface AuthenticationMethodBase {
  readonly id: string;
  readonly name: string | null;
  readonly createdAt: number;
  readonly lastUsedAt: number | null;
  readonly boundAtAal: number | null;
}

export interface EnrollmentMethod extends AuthenticationMethodBase {
  readonly type: "totp" | "sms" | "email";
}

export interface PasskeyMethod extends AuthenticationMethodBase {
  readonly type: "passkey";
  readonly aaguid: string | null;
  readonly deviceType: "single_device" | "multi_device";
  readonly backedUp: boolean;
  readonly discoverable: boolean;
  readonly transports: readonly string[];
  readonly attestationTrusted: boolean;
  readonly certificationLevel: string | null;
  readonly usage: readonly string[];
}

export type AuthenticationMethod = EnrollmentMethod | PasskeyMethod;

export interface PasskeyEndpoints {
  readonly enroll: string;
  readonly manage: string;
}

export interface AccountSession {
  readonly id: string;
  readonly current: boolean;
  readonly device: string | null;
  readonly userAgent: string | null;
  readonly createdAt: number;
  readonly lastActivityAt: number;
  readonly expiresAt: number;
  readonly dbscBound: boolean;
  readonly amr: readonly string[] | null;
}

export interface AccountConsent {
  readonly clientId: string;
  readonly clientName: string | null;
  readonly logoUri: string | null;
  readonly clientUri: string | null;
  readonly scopes: readonly string[];
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface AccountIdentity {
  readonly id: string;
  readonly connectionId: string;
  readonly connectionType: string;
  readonly connectionName: string;
  readonly email: string | null;
  readonly linkedAt: number;
}

export interface AccountExport {
  readonly exportedAt: string;
  readonly profile: {
    readonly id: string;
    readonly username: string;
    readonly email: string | null;
    readonly emailVerified: boolean;
    readonly givenName: string | null;
    readonly familyName: string | null;
    readonly locale: string | null;
    readonly picture: string | null;
    readonly phoneNumber: string | null;
    readonly phoneNumberVerified: boolean;
    readonly customAttributes: Readonly<Record<string, string>>;
    readonly createdAt: number | null;
    readonly updatedAt: number | null;
  };
  readonly authenticationMethods: readonly AuthenticationMethod[];
  readonly identities: readonly AccountIdentity[];
  readonly consents: readonly AccountConsent[];
  readonly sessions: readonly AccountSession[];
}

export interface StepUpChallenge {
  readonly acrValues?: string;
  readonly maxAge?: number;
}

export interface AccountDeps {
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri: string;
  getGrant(request: GrantRequest): Promise<Grant>;
  /** Finish a stronger sign-in without leaving this page, then the call is retried once. */
  stepUp(challenge: StepUpChallenge, scope: AccountScope): Promise<void>;
  navigate(url: string): void;
  /** The server revoked every session. Drop the local one without saying it expired. */
  sessionEnded(): void;
  /** Discovery and other unauthenticated issuer calls. Defaults to `fetch`. */
  fetch?(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
  /** Throws `client_destroyed` if the parent client was disposed. */
  assertLive?(): void;
}

export interface AccountApi {
  readonly audience: string;
  getProfile(): Promise<AccountProfile>;
  patchProfile(patch: Readonly<Record<string, string | number | boolean | null>>): Promise<AccountProfile>;
  startEmailChange(email: string): Promise<EmailChallenge>;
  verifyEmailChange(challengeId: string, code: string): Promise<{ readonly email: string; readonly emailVerified: boolean }>;
  startPhoneChange(phoneNumber: string): Promise<PhoneChallenge>;
  verifyPhoneChange(challengeId: string, code: string): Promise<{ readonly phoneNumber: string; readonly phoneNumberVerified: boolean }>;
  listAuthenticationMethods(): Promise<readonly AuthenticationMethod[]>;
  startTotp(): Promise<TotpEnrollment>;
  verifyTotp(input: { readonly challengeId: string; readonly code: string; readonly name?: string }): Promise<AuthenticationMethod>;
  startEmailFactor(email?: string): Promise<FactorChallenge>;
  verifyEmailFactor(input: { readonly challengeId: string; readonly code: string; readonly name?: string }): Promise<AuthenticationMethod>;
  startSmsFactor(phoneNumber?: string): Promise<SmsChallenge>;
  verifySmsFactor(input: { readonly challengeId: string; readonly code: string; readonly name?: string }): Promise<AuthenticationMethod>;
  createRecoveryCodes(): Promise<{ readonly codes: readonly string[]; readonly count: number }>;
  startPasskey(): Promise<{ readonly challengeId: string; readonly options: Readonly<Record<string, unknown>> }>;
  verifyPasskey(input: {
    readonly challengeId: string;
    readonly attestationResponse: Readonly<Record<string, unknown>>;
    readonly name?: string;
  }): Promise<AuthenticationMethod>;
  passkeyEndpoints(): Promise<PasskeyEndpoints>;
  renameAuthenticationMethod(id: string, name: string): Promise<AuthenticationMethod>;
  deleteAuthenticationMethod(id: string): Promise<{ readonly deleted: true; readonly id: string; readonly type: string }>;
  changePassword(currentPassword: string, newPassword: string): Promise<{ readonly changed: true }>;
  listSessions(): Promise<readonly AccountSession[]>;
  revokeSession(sessionId: string): Promise<{ readonly revoked: true; readonly id: string }>;
  revokeOtherSessions(): Promise<{ readonly revokedSessions: number }>;
  listConsents(): Promise<readonly AccountConsent[]>;
  revokeConsent(clientId: string): Promise<void>;
  listIdentities(): Promise<readonly AccountIdentity[]>;
  unlinkIdentity(identityId: string): Promise<void>;
  exportData(): Promise<AccountExport>;
  deleteAccount(): Promise<void>;
  hostedUrl(page: HostedAccountPage): string;
  openHosted(page: HostedAccountPage): void;
}

/** `{issuer}/me/` — the audience of the My Account API. */
export function myAccountAudience(issuer: string): string {
  return `${normalizeIssuer(issuer)}/me/`;
}

/**
 * Hosted account page. `client_id` and `redirect_uri` are sent together.
 * `redirect_uri` must be the registered redirect.
 */
export function hostedAccountUrl(issuer: string, page: HostedAccountPage, clientId: string, redirectUri: string): string {
  const path = HOSTED_PAGES[page];
  const base = new URL(path, `${new URL(normalizeIssuer(issuer)).origin}/`);
  if (base.origin === "null" || base.pathname !== path) {
    throw new AuthError("invalid_request", "The hosted account page is not on the issuer.");
  }
  assertClientId(clientId);
  const redirect = new URL(redirectUri);
  if (redirect.origin === "null" || (redirect.protocol !== "https:" && redirect.protocol !== "http:") || redirect.username.length > 0 || redirect.password.length > 0 || redirect.hash.length > 0) {
    throw new AuthError("invalid_request", "The redirect URI cannot contain a fragment or credentials.");
  }
  base.searchParams.set("client_id", clientId);
  base.searchParams.set("redirect_uri", redirect.href);
  return base.href;
}

/** Known `result` on a return URL, or null. The value is a hint, not proof. */
export function accountReturnHint(href: string): string | null {
  const result = new URL(href).searchParams.get("result");
  if (result === null || !ACCOUNT_RESULTS.has(result)) return null;
  return result;
}

/** Same address with `result` removed. Other query parameters stay. */
export function withoutAccountResult(href: string): string {
  const url = new URL(href);
  url.searchParams.delete("result");
  return url.href;
}

/** RFC 9470 challenge, or null when this 401 is not a step-up. */
export function stepUpChallenge(response: Response): StepUpChallenge | null {
  if (response.status !== 401) return null;
  const header = response.headers.get("www-authenticate") ?? "";
  if (!/(?:^|,)\s*(?:Bearer|DPoP)\s+/i.test(header)) return null;
  if (authParam(header, "error") !== "insufficient_user_authentication") return null;
  const acrValues = authParam(header, "acr_values");
  const maxAgeRaw = authParam(header, "max_age");
  const maxAge = maxAgeRaw === undefined ? undefined : Number(maxAgeRaw);
  if (maxAge !== undefined && (!Number.isInteger(maxAge) || maxAge < 0 || maxAge > 86_400)) {
    throw new AuthError("invalid_request", "The step-up challenge max_age is not usable.");
  }
  return {
    ...(acrValues !== undefined && acrValues.length > 0 ? { acrValues } : {}),
    ...(maxAge !== undefined ? { maxAge } : {}),
  };
}

export function createAccount(deps: AccountDeps): AccountApi {
  const audience = myAccountAudience(deps.issuer);
  const fetchImpl = deps.fetch ?? globalThis.fetch.bind(globalThis);

  async function call(path: string, scope: AccountScope, init?: RequestInit): Promise<Response> {
    deps.assertLive?.();
    const send = async (forceRefresh = false): Promise<Response> => {
      deps.assertLive?.();
      const grant = await deps.getGrant({
        resource: audience,
        scope,
        ...(forceRefresh ? { forceRefresh: true } : {}),
      });
      return grant.fetch(accountUrl(deps.issuer, path), {
        ...init,
        headers: init?.headers,
      });
    };
    const first = await send();
    const challenge = stepUpChallenge(first);
    if (challenge === null) {
      if (first.status !== 401) return first;
      try {
        return await send(true);
      } catch {
        return first;
      }
    }
    await deps.stepUp(challenge, scope);
    const second = await send();
    if (stepUpChallenge(second) !== null) {
      throw new AuthError("insufficient_user_authentication", "Sign in again to continue.");
    }
    return second;
  }

  async function ok(response: Response, statuses: readonly number[]): Promise<unknown> {
    if (!statuses.includes(response.status)) throw await accountError(response, deps.issuer);
    if (response.status === 204) return null;
    return readJson(response);
  }

  return {
    audience,
    async getProfile() {
      return profileFrom(await ok(await call("/me/v1/profile", "account:profile:read"), [200]));
    },
    async patchProfile(patch) {
      const body = profilePatch(patch);
      return profileFrom(
        await ok(
          await call("/me/v1/profile", "account:profile:write", {
            method: "PATCH",
            headers: { "content-type": "application/merge-patch+json", accept: "application/json" },
            body: JSON.stringify(body),
          }),
          [200],
        ),
      );
    },
    async startEmailChange(email) {
      const payload = await ok(
        await call("/me/v1/profile/email", "account:profile:write", jsonPost({ email })),
        [200],
      );
      return {
        challengeId: requiredString(payload, "challenge_id"),
        emailMasked: requiredString(payload, "email_masked"),
        expiresIn: requiredNumber(payload, "expires_in"),
      };
    },
    async verifyEmailChange(challengeId, code) {
      const payload = await ok(
        await call("/me/v1/profile/email/verify", "account:profile:write", jsonPost({ challenge_id: challengeId, code })),
        [200],
      );
      return { email: requiredString(payload, "email"), emailVerified: requiredBoolean(payload, "email_verified") };
    },
    async startPhoneChange(phoneNumber) {
      const payload = await ok(
        await call("/me/v1/profile/phone", "account:profile:write", jsonPost({ phone_number: phoneNumber })),
        [200],
      );
      return {
        challengeId: requiredString(payload, "challenge_id"),
        phoneMasked: requiredString(payload, "phone_masked"),
        phoneLast4: requiredString(payload, "phone_last4"),
        resendAt: requiredNumber(payload, "resend_at"),
        expiresIn: requiredNumber(payload, "expires_in"),
      };
    },
    async verifyPhoneChange(challengeId, code) {
      const payload = await ok(
        await call("/me/v1/profile/phone/verify", "account:profile:write", jsonPost({ challenge_id: challengeId, code })),
        [200],
      );
      return {
        phoneNumber: requiredString(payload, "phone_number"),
        phoneNumberVerified: requiredBoolean(payload, "phone_number_verified"),
      };
    },
    async listAuthenticationMethods() {
      const payload = await ok(await call("/me/v1/authentication-methods", "account:authenticators:read"), [200]);
      return methodsFrom(record(payload)["authentication_methods"]);
    },
    async startTotp() {
      const payload = await ok(await call("/me/v1/authentication-methods/totp", "account:authenticators:manage", jsonPost({})), [200]);
      return {
        challengeId: requiredString(payload, "challenge_id"),
        secret: requiredString(payload, "secret"),
        otpauthUri: requiredString(payload, "otpauth_uri"),
        expiresIn: requiredNumber(payload, "expires_in"),
      };
    },
    async verifyTotp(input) {
      const payload = await ok(
        await call("/me/v1/authentication-methods/totp/verify", "account:authenticators:manage", jsonPost(codeBody(input))),
        [201],
      );
      return methodFrom(record(payload)["authentication_method"]);
    },
    async startEmailFactor(email) {
      const payload = await ok(
        await call("/me/v1/authentication-methods/email", "account:authenticators:manage", jsonPost(email === undefined ? {} : { email })),
        [200],
      );
      return {
        challengeId: requiredString(payload, "challenge_id"),
        destinationMasked: requiredString(payload, "destination_masked"),
        expiresIn: requiredNumber(payload, "expires_in"),
      };
    },
    async verifyEmailFactor(input) {
      const payload = await ok(
        await call("/me/v1/authentication-methods/email/verify", "account:authenticators:manage", jsonPost(codeBody(input))),
        [201],
      );
      return methodFrom(record(payload)["authentication_method"]);
    },
    async startSmsFactor(phoneNumber) {
      const payload = await ok(
        await call(
          "/me/v1/authentication-methods/sms",
          "account:authenticators:manage",
          jsonPost(phoneNumber === undefined ? {} : { phone_number: phoneNumber }),
        ),
        [200],
      );
      return {
        challengeId: requiredString(payload, "challenge_id"),
        phoneMasked: requiredString(payload, "phone_masked"),
        phoneLast4: requiredString(payload, "phone_last4"),
        resendAt: requiredNumber(payload, "resend_at"),
        expiresIn: requiredNumber(payload, "expires_in"),
      };
    },
    async verifySmsFactor(input) {
      const payload = await ok(
        await call("/me/v1/authentication-methods/sms/verify", "account:authenticators:manage", jsonPost(codeBody(input))),
        [201],
      );
      return methodFrom(record(payload)["authentication_method"]);
    },
    async createRecoveryCodes() {
      const payload = await ok(
        await call("/me/v1/authentication-methods/recovery-codes", "account:authenticators:manage", jsonPost({})),
        [201],
      );
      const codes = stringList(record(payload)["recovery_codes"], "recovery_codes");
      return { codes, count: requiredNumber(payload, "count") };
    },
    async startPasskey() {
      const payload = record(
        await ok(await call("/me/v1/authentication-methods/passkeys/options", "account:authenticators:manage", jsonPost({})), [200]),
      );
      const challengeId = requiredString(payload, "challenge_id");
      const options: Record<string, unknown> = {};
      for (const [key, value] of Object.entries(payload)) {
        if (key !== "challenge_id") options[key] = value;
      }
      return { challengeId, options };
    },
    async verifyPasskey(input) {
      const payload = await ok(
        await call(
          "/me/v1/authentication-methods/passkeys/verify",
          "account:authenticators:manage",
          jsonPost({
            challenge_id: input.challengeId,
            attestationResponse: input.attestationResponse,
            ...(input.name !== undefined ? { name: input.name } : {}),
          }),
        ),
        [201],
      );
      return methodFrom(record(payload)["authentication_method"]);
    },
    async renameAuthenticationMethod(id, name) {
      const payload = await ok(
        await call(`/me/v1/authentication-methods/${segment(id)}`, "account:authenticators:manage", {
          method: "PATCH",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify({ name }),
        }),
        [200],
      );
      return methodFrom(record(payload)["authentication_method"]);
    },
    async deleteAuthenticationMethod(id) {
      const payload = await ok(
        await call(`/me/v1/authentication-methods/${segment(id)}`, "account:authenticators:manage", { method: "DELETE" }),
        [200],
      );
      if (record(payload)["deleted"] !== true) throw new AuthError("invalid_request", "The account response was missing deleted.");
      return { deleted: true, id: requiredString(payload, "id"), type: requiredString(payload, "type") };
    },
    async changePassword(currentPassword, newPassword) {
      const payload = await ok(
        await call("/me/v1/password", "account:authenticators:manage", jsonPost({ current_password: currentPassword, new_password: newPassword })),
        [200],
      );
      if (record(payload)["changed"] !== true) throw new AuthError("invalid_request", "The account response was missing changed.");
      deps.sessionEnded();
      return { changed: true };
    },
    async listSessions() {
      const payload = await ok(await call("/me/v1/sessions", "account:sessions:read"), [200]);
      return sessionsFrom(record(payload)["sessions"]);
    },
    async revokeSession(sessionId) {
      const payload = await ok(
        await call(`/me/v1/sessions/${segment(sessionId)}`, "account:sessions:manage", { method: "DELETE" }),
        [200],
      );
      if (record(payload)["revoked"] !== true) throw new AuthError("invalid_request", "The account response was missing revoked.");
      return { revoked: true, id: requiredString(payload, "id") };
    },
    async revokeOtherSessions() {
      const payload = await ok(await call("/me/v1/sessions", "account:sessions:manage", { method: "DELETE" }), [200]);
      return { revokedSessions: requiredNumber(payload, "revoked_sessions") };
    },
    async listConsents() {
      const payload = await ok(await call("/me/v1/consents", "account:consents:read"), [200]);
      return consentsFrom(record(payload)["consents"]);
    },
    async revokeConsent(clientId) {
      await ok(await call(`/me/v1/consents/${segment(clientId)}`, "account:consents:manage", { method: "DELETE" }), [204]);
    },
    async listIdentities() {
      const payload = await ok(await call("/me/v1/identities", "account:identities:read"), [200]);
      return identitiesFrom(record(payload)["identities"]);
    },
    async unlinkIdentity(identityId) {
      await ok(await call(`/me/v1/identities/${segment(identityId)}`, "account:identities:manage", { method: "DELETE" }), [204]);
    },
    async exportData() {
      return exportFrom(await ok(await call("/me/v1/export", "account:profile:read"), [200]));
    },
    async deleteAccount() {
      await ok(await call("/me/v1", "account:delete", { method: "DELETE" }), [204]);
      deps.sessionEnded();
    },
    async passkeyEndpoints() {
      deps.assertLive?.();
      let response: Response;
      try {
        response = await fetchImpl(accountUrl(deps.issuer, "/.well-known/passkey-endpoints"), {
          method: "GET",
          redirect: "manual",
          headers: { accept: "application/json" },
          signal: AbortSignal.timeout(10_000),
        });
      } catch (error) {
        throw new AuthError("network_error", "The issuer could not be reached.", { cause: error });
      }
      const payload = record(await ok(response, [200]));
      return {
        enroll: accountPageUrl(deps.issuer, requiredString(payload, "enroll")),
        manage: accountPageUrl(deps.issuer, requiredString(payload, "manage")),
      };
    },
    hostedUrl(page) {
      deps.assertLive?.();
      return hostedAccountUrl(deps.issuer, page, deps.clientId, deps.redirectUri);
    },
    openHosted(page) {
      deps.assertLive?.();
      deps.navigate(hostedAccountUrl(deps.issuer, page, deps.clientId, deps.redirectUri));
    },
  };
}

function accountPageUrl(issuer: string, value: string): string {
  const page = parsedUrl(value);
  const trusted = new URL(normalizeIssuer(issuer));
  if (!sameOrigin(page, trusted)) throw new AuthError("invalid_request", "That account URL is not on the issuer.");
  if (page.username.length > 0 || page.password.length > 0 || page.hash.length > 0) {
    throw new AuthError("invalid_request", "That account URL is not on the issuer.");
  }
  if (page.protocol !== "https:" && page.protocol !== "http:") {
    throw new AuthError("invalid_request", "That account URL is not on the issuer.");
  }
  if (page.pathname !== "/account" && !page.pathname.startsWith("/account/")) {
    throw new AuthError("invalid_request", "That account URL is not an account page.");
  }
  return page.href;
}

function parsedUrl(value: string): URL {
  try {
    return new URL(value);
  } catch (error) {
    throw new AuthError("invalid_request", "That account URL is not usable.", { cause: error });
  }
}

function sameOrigin(candidate: URL, trusted: URL): boolean {
  if (candidate.origin === "null" || trusted.origin === "null") return false;
  const OriginApi = (globalThis as { Origin?: { from(value: URL): { isSameOrigin(other: unknown): boolean } } }).Origin;
  if (OriginApi !== undefined) {
    try {
      return OriginApi.from(candidate).isSameOrigin(OriginApi.from(trusted));
    } catch {
      return false;
    }
  }
  return candidate.origin === trusted.origin;
}

function accountUrl(issuer: string, path: string): string {
  const trusted = new URL(normalizeIssuer(issuer));
  const url = new URL(path, `${trusted.origin}/`);
  if (!sameOrigin(url, trusted)) {
    throw new AuthError("invalid_target", "The account URL is not on the issuer.");
  }
  return url.href;
}

function jsonPost(body: Readonly<Record<string, unknown>>): RequestInit {
  return {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify(body),
  };
}

function codeBody(input: { readonly challengeId: string; readonly code: string; readonly name?: string }): Record<string, string> {
  return {
    challenge_id: input.challengeId,
    code: input.code,
    ...(input.name !== undefined ? { name: input.name } : {}),
  };
}

function profilePatch(patch: Readonly<Record<string, string | number | boolean | null>>): Record<string, string | number | boolean | null> {
  const body: Record<string, string | number | boolean | null> = {};
  for (const [key, value] of Object.entries(patch)) {
    if (!/^[a-z][a-z0-9_]{0,63}$/.test(key) || VERIFIED_ONLY.has(key)) {
      throw new AuthError("invalid_request", "That profile field cannot be patched. Email and phone use the verified change.");
    }
    if (typeof value !== "string" && typeof value !== "number" && typeof value !== "boolean" && value !== null) {
      throw new AuthError("invalid_request", "A profile patch value must be text, a number, a boolean, or null.");
    }
    body[key] = value;
  }
  return body;
}

function segment(value: string): string {
  if (value.length === 0 || value.length > 2048 || value.trim() !== value || /[\u0000-\u001f\u007f]/.test(value) || value === "." || value === "..") {
    throw new AuthError("invalid_request", "That account id is not valid.");
  }
  return encodeURIComponent(value);
}

function assertClientId(clientId: string): void {
  if (clientId.length === 0 || clientId.length > 256 || clientId.trim() !== clientId || /[\u0000-\u001f\u007f]/.test(clientId)) {
    throw new AuthError("invalid_request", "The client id is not valid.");
  }
}

function authParam(header: string, name: string): string | undefined {
  const quoted = new RegExp(`(?:^|[\\s,])${name}="([^"]*)"`, "i").exec(header);
  if (quoted?.[1] !== undefined) return quoted[1];
  const bare = new RegExp(`(?:^|[\\s,])${name}=([^\\s,]+)`, "i").exec(header);
  return bare?.[1];
}

async function accountError(response: Response, issuer: string): Promise<AuthError> {
  let code = "invalid_request";
  let description: string | undefined;
  let hostedUrl: string | undefined;
  let fields: ReturnType<typeof fieldErrors>;
  try {
    const body: unknown = await response.json();
    if (isRecord(body) && typeof body["error"] === "string" && /^[a-z0-9_]+$/.test(body["error"])) code = body["error"];
    if (isRecord(body) && typeof body["error_description"] === "string") description = cleanDescription(body["error_description"]);
    if (isRecord(body) && typeof body["hosted_url"] === "string") {
      try {
        hostedUrl = accountPageUrl(issuer, body["hosted_url"]);
      } catch {
        hostedUrl = undefined;
      }
    }
    if (isRecord(body)) fields = fieldErrors(body["errors"]);
  } catch {
    description = undefined;
  }
  return new AuthError(code, "The account request was refused.", {
    ...(description !== undefined ? { description } : {}),
    ...(hostedUrl !== undefined ? { hostedUrl } : {}),
    ...(fields !== undefined ? { fields } : {}),
  });
}

function fieldErrors(value: unknown): readonly { readonly attribute: string; readonly code: string; readonly message: string }[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const fields: { readonly attribute: string; readonly code: string; readonly message: string }[] = [];
  for (const item of value) {
    if (!isRecord(item)) continue;
    const attribute = item["attribute"];
    const code = item["code"];
    const message = cleanDescription(typeof item["message"] === "string" ? item["message"] : undefined);
    if (typeof attribute !== "string" || !/^[a-z][a-z0-9_]{0,63}$/.test(attribute)) continue;
    if (typeof code !== "string" || !/^[a-z0-9_]+$/.test(code)) continue;
    if (message === undefined) continue;
    fields.push({ attribute, code, message });
  }
  return fields.length > 0 ? fields : undefined;
}

async function readJson(response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch (error) {
    throw new AuthError("invalid_request", "The account response was not JSON.", { cause: error });
  }
}

function profileFrom(value: unknown): AccountProfile {
  const body = record(value);
  const attributes = body["attributes"];
  if (!Array.isArray(attributes)) throw new AuthError("invalid_request", "The profile did not include attributes.");
  return {
    sub: requiredString(body, "sub"),
    username: requiredString(body, "username"),
    updatedAt: body["updated_at"] === null ? null : requiredNumber(body, "updated_at"),
    attributes: attributes.map(attributeFrom),
  };
}

function attributeFrom(value: unknown): AccountProfileAttribute {
  const body = record(value);
  const policy = body["policy"];
  if (policy !== "read_write" && policy !== "read_only") throw new AuthError("invalid_request", "A profile attribute policy is missing.");
  const raw = body["value"];
  if (typeof raw !== "string" && typeof raw !== "number" && typeof raw !== "boolean" && raw !== null) {
    throw new AuthError("invalid_request", "A profile attribute value is not usable.");
  }
  return {
    name: requiredString(body, "name"),
    displayName: requiredString(body, "display_name"),
    type: oneOf(body["type"], ATTRIBUTE_TYPES, "type"),
    value: raw,
    policy,
    readOnlyReason: body["read_only_reason"] === null ? null : oneOf(body["read_only_reason"], READ_ONLY_REASONS, "read_only_reason"),
    source: oneOf(body["source"], ATTRIBUTE_SOURCES, "source"),
    required: requiredBoolean(body, "required"),
    sensitive: requiredBoolean(body, "sensitive"),
    validation: validationFrom(body["validation"]),
    ...(typeof body["verified"] === "boolean" ? { verified: body["verified"] } : {}),
  };
}

function validationFrom(value: unknown): AccountAttributeValidation {
  const body = record(value);
  const validation: {
    minLength?: number;
    maxLength?: number;
    pattern?: string;
    enumValues?: readonly string[];
    allowedSchemes?: readonly ("https" | "http")[];
    min?: number;
    max?: number;
  } = {};
  if (body["min_length"] !== undefined) validation.minLength = finiteNumber(body["min_length"], "min_length");
  if (body["max_length"] !== undefined) validation.maxLength = finiteNumber(body["max_length"], "max_length");
  if (body["pattern"] !== undefined) {
    if (typeof body["pattern"] !== "string") throw new AuthError("invalid_request", "A profile validation pattern is missing.");
    validation.pattern = body["pattern"];
  }
  if (body["enum_values"] !== undefined) validation.enumValues = stringList(body["enum_values"], "enum_values");
  if (body["allowed_schemes"] !== undefined) {
    if (!Array.isArray(body["allowed_schemes"])) throw new AuthError("invalid_request", "A profile validation scheme is missing.");
    validation.allowedSchemes = body["allowed_schemes"].map((item) => oneOf(item, URL_SCHEMES, "allowed_schemes"));
  }
  if (body["min"] !== undefined) validation.min = finiteNumber(body["min"], "min");
  if (body["max"] !== undefined) validation.max = finiteNumber(body["max"], "max");
  return validation;
}

function methodsFrom(value: unknown): readonly AuthenticationMethod[] {
  if (!Array.isArray(value)) throw new AuthError("invalid_request", "The account response did not include methods.");
  return value.map(methodFrom);
}

function methodFrom(value: unknown): AuthenticationMethod {
  const body = record(value);
  const type = requiredString(body, "type");
  const base = {
    id: requiredString(body, "id"),
    name: body["name"] === null ? null : requiredString(body, "name"),
    createdAt: requiredNumber(body, "created_at"),
    lastUsedAt: body["last_used_at"] === null ? null : requiredNumber(body, "last_used_at"),
    boundAtAal: body["bound_at_aal"] === null ? null : requiredNumber(body, "bound_at_aal"),
  };
  if (type === "passkey") {
    const deviceType = body["device_type"];
    if (deviceType !== "single_device" && deviceType !== "multi_device") {
      throw new AuthError("invalid_request", "A passkey device type is missing.");
    }
    return {
      ...base,
      type,
      aaguid: nullableString(body, "aaguid"),
      deviceType,
      backedUp: requiredBoolean(body, "backed_up"),
      discoverable: requiredBoolean(body, "discoverable"),
      transports: stringList(body["transports"], "transports"),
      attestationTrusted: requiredBoolean(body, "attestation_trusted"),
      certificationLevel: nullableString(body, "certification_level"),
      usage: stringList(body["usage"], "usage"),
    };
  }
  if (type !== "totp" && type !== "sms" && type !== "email") {
    throw new AuthError("invalid_request", "An authentication method type is missing.");
  }
  return { ...base, type };
}

function sessionsFrom(value: unknown): readonly AccountSession[] {
  if (!Array.isArray(value)) throw new AuthError("invalid_request", "The account response did not include sessions.");
  return value.map(sessionFrom);
}

function sessionFrom(value: unknown): AccountSession {
  const body = record(value);
  const amr = body["amr"];
  return {
    id: requiredString(body, "id"),
    current: requiredBoolean(body, "current"),
    device: nullableString(body, "device"),
    userAgent: nullableString(body, "user_agent"),
    createdAt: requiredNumber(body, "created_at"),
    lastActivityAt: requiredNumber(body, "last_activity_at"),
    expiresAt: requiredNumber(body, "expires_at"),
    dbscBound: requiredBoolean(body, "dbsc_bound"),
    amr: amr === null ? null : stringList(amr, "amr"),
  };
}

function consentsFrom(value: unknown): readonly AccountConsent[] {
  if (!Array.isArray(value)) throw new AuthError("invalid_request", "The account response did not include consents.");
  return value.map((item) => {
    const body = record(item);
    return {
      clientId: requiredString(body, "client_id"),
      clientName: nullableString(body, "client_name"),
      logoUri: nullableString(body, "logo_uri"),
      clientUri: nullableString(body, "client_uri"),
      scopes: stringList(body["scopes"], "scopes"),
      createdAt: requiredNumber(body, "created_at"),
      updatedAt: requiredNumber(body, "updated_at"),
    };
  });
}

function identitiesFrom(value: unknown): readonly AccountIdentity[] {
  if (!Array.isArray(value)) throw new AuthError("invalid_request", "The account response did not include identities.");
  return value.map(identityFrom);
}

function identityFrom(value: unknown): AccountIdentity {
  const body = record(value);
  return {
    id: requiredString(body, "id"),
    connectionId: requiredString(body, "connection_id"),
    connectionType: requiredString(body, "connection_type"),
    connectionName: requiredString(body, "connection_name"),
    email: nullableString(body, "email"),
    linkedAt: requiredNumber(body, "linked_at"),
  };
}

function exportFrom(value: unknown): AccountExport {
  const body = record(value);
  const profile = record(body["profile"]);
  const custom = record(profile["custom_attributes"]);
  const customAttributes: Record<string, string> = {};
  for (const [key, item] of Object.entries(custom)) {
    if (typeof item !== "string") throw new AuthError("invalid_request", "An exported attribute was not text.");
    customAttributes[key] = item;
  }
  return {
    exportedAt: requiredString(body, "exported_at"),
    profile: {
      id: requiredString(profile, "id"),
      username: requiredString(profile, "username"),
      email: profile["email"] === undefined ? null : nullableString(profile, "email"),
      emailVerified: profile["email_verified"] === true,
      givenName: profile["given_name"] === undefined ? null : nullableString(profile, "given_name"),
      familyName: profile["family_name"] === undefined ? null : nullableString(profile, "family_name"),
      locale: profile["locale"] === undefined ? null : nullableString(profile, "locale"),
      picture: profile["picture"] === undefined ? null : nullableString(profile, "picture"),
      phoneNumber: profile["phone_number"] === undefined ? null : nullableString(profile, "phone_number"),
      phoneNumberVerified: profile["phone_number_verified"] === true,
      customAttributes,
      createdAt: profile["created_at"] === null || profile["created_at"] === undefined ? null : requiredNumber(profile, "created_at"),
      updatedAt: profile["updated_at"] === null ? null : requiredNumber(profile, "updated_at"),
    },
    authenticationMethods: methodsFrom(body["authentication_methods"]),
    identities: identitiesFrom(body["identities"]),
    consents: consentsFrom(body["consents"]),
    sessions: sessionsFrom(body["sessions"]),
  };
}

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new AuthError("invalid_request", "The account response was not an object.");
  }
  return value as Record<string, unknown>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requiredString(body: unknown, key: string): string {
  const value = record(body)[key];
  if (typeof value !== "string" || value.length === 0) throw new AuthError("invalid_request", `The account response was missing ${key}.`);
  return value;
}

function nullableString(body: Record<string, unknown>, key: string): string | null {
  const value = body[key];
  if (value === null) return null;
  if (typeof value !== "string") throw new AuthError("invalid_request", `The account response was missing ${key}.`);
  return value;
}

function requiredNumber(body: unknown, key: string): number {
  return finiteNumber(record(body)[key], key);
}

function finiteNumber(value: unknown, key: string): number {
  if (typeof value !== "number" || !Number.isFinite(value)) throw new AuthError("invalid_request", `The account response was missing ${key}.`);
  return value;
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[], key: string): T {
  if (typeof value === "string" && allowed.some((item) => item === value)) return value as T;
  throw new AuthError("invalid_request", `The account response was missing ${key}.`);
}

function requiredBoolean(body: unknown, key: string): boolean {
  const value = record(body)[key];
  if (typeof value !== "boolean") throw new AuthError("invalid_request", `The account response was missing ${key}.`);
  return value;
}

function stringList(value: unknown, key: string): readonly string[] {
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string")) {
    throw new AuthError("invalid_request", `The account response was missing ${key}.`);
  }
  return value;
}
