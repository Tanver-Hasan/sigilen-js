import { normalizeIssuer } from "./discovery.js";
import type { StepUpChallenge } from "./step-up.js";

/** Built-in scopes for the VerifyX My Account API (`/me/v1/*`). */
export const MY_ACCOUNT_SCOPES = [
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

export type MyAccountScope = (typeof MY_ACCOUNT_SCOPES)[number];

/** True when `scope` is one of the 11 built-in `account:*` scopes. */
export function isMyAccountScope(scope: string): scope is MyAccountScope {
  return MY_ACCOUNT_SCOPES.some((item) => item === scope);
}

/**
 * Canonical RFC 8707 resource audience for a tenant's My Account API (`{issuer}/me/`).
 * Strips any trailing slashes from `issuer` so there is never a double slash.
 */
export function myAccountAudience(issuer: string): string {
  return `${normalizeIssuer(issuer)}/me/`;
}

/** Closed allowlist of `?result=` UX hints appended when returning from hosted account pages. */
export const HOSTED_ACCOUNT_RESULTS = [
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
] as const;

export type HostedAccountResult = (typeof HOSTED_ACCOUNT_RESULTS)[number];

/** Hosted account page destinations supported by VerifyX return links. */
export type HostedAccountPage = "passkey" | "security" | "password" | "sessions" | "apps" | "profile";

export interface HostedAccountUrlOptions {
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri: string;
  /** Target hosted account page. Defaults to `"security"`. */
  readonly page?: HostedAccountPage;
}

export interface HostedPasskeyUrlOptions {
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri: string;
  /** `"enroll"` opens `/account/security/passkey` (default); `"manage"` opens `/account/security`. */
  readonly mode?: "enroll" | "manage";
}

export interface HandleHostedAccountReturnOptions {
  /**
   * When true (default) and running in a browser whose current URL matches `url`,
   * removes the `result` query parameter with `history.replaceState` while keeping
   * all other query parameters and the hash intact.
   */
  readonly cleanUrl?: boolean;
}

/**
 * Result of parsing a hosted account return redirect (`?result=<outcome>`).
 *
 * SECURITY: `result` / `hint` is strictly an unverified UX hint (for example, to
 * trigger a refresh or show a toast). Any browser navigation can supply arbitrary
 * query parameters. Always re-read authoritative state from `/me/v1` (such as
 * `account.listAuthenticationMethods()` or `account.getProfile()`).
 */
export interface HostedAccountReturn {
  /** Unverified UX hint from `?result=`. Never treat this as proof of completion. */
  readonly result: HostedAccountResult;
  /** Alias of `result` emphasizing that this value is an unverified UX hint. */
  readonly hint: HostedAccountResult;
  /** Always `false`: query parameters are never proof of an account change. */
  readonly verified: false;
  /** The return URL with only the `result` query parameter removed. */
  readonly cleanedUrl: string;
}

/** Per-attribute validation error returned by `PATCH /me/v1/profile`. */
export interface ProfileValidationErrorItem {
  readonly attribute: string;
  readonly code: string;
  readonly message: string;
}

export type AccountProfileAttributeType = "string" | "email" | "phone" | "url" | "locale" | "boolean" | "number" | "enum";
export type AccountProfileAttributePolicy = "read_write" | "read_only";
export type AccountProfileReadOnlyReason = "admin_only" | "verified_flow_only" | "upstream_owned" | "system_managed";
export type AccountProfileAttributeSource = "user" | "idp" | "system";
export type AccountProfileAttributeValue = string | number | boolean | null;

export interface AccountProfileAttributeValidation {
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
  readonly type: AccountProfileAttributeType;
  readonly value: AccountProfileAttributeValue;
  readonly policy: AccountProfileAttributePolicy;
  readonly readOnlyReason: AccountProfileReadOnlyReason | null;
  readonly source: AccountProfileAttributeSource;
  readonly required: boolean;
  readonly sensitive: boolean;
  readonly validation: AccountProfileAttributeValidation;
  readonly verified?: boolean;
}

export interface AccountProfile {
  readonly sub: string;
  readonly username: string;
  readonly attributes: readonly AccountProfileAttribute[];
  readonly updatedAt: number | null;
}

/**
 * RFC 7396 JSON Merge Patch for `PATCH /me/v1/profile`.
 * Set an optional attribute to `null` to remove it; omit keys (or pass `undefined`)
 * to leave them unchanged.
 */
export type AccountProfilePatch = Readonly<Record<string, AccountProfileAttributeValue | undefined>>;

export interface EmailChangeChallenge {
  readonly challengeId: string;
  readonly emailMasked: string;
  readonly expiresIn: number;
}

export interface VerifiedEmailResult {
  readonly email: string;
  readonly emailVerified: true;
}

export interface PhoneChangeChallenge {
  readonly challengeId: string;
  readonly phoneMasked: string;
  readonly phoneLast4: string;
  readonly resendAt: number | null;
  readonly expiresIn: number;
}

export interface VerifiedPhoneResult {
  readonly phoneNumber: string;
  readonly phoneNumberVerified: true;
}

export interface EnrollmentAuthenticationMethod {
  readonly id: string;
  readonly type: "totp" | "sms" | "email";
  readonly name: string | null;
  readonly createdAt: number;
  readonly lastUsedAt: number | null;
  readonly boundAtAal: number | null;
}

export interface PasskeyAuthenticationMethod {
  readonly id: string;
  readonly type: "passkey";
  readonly name: string | null;
  readonly aaguid: string | null;
  readonly deviceType: "single_device" | "multi_device";
  readonly backedUp: boolean;
  readonly discoverable: boolean;
  readonly transports: readonly string[];
  readonly attestationTrusted: boolean;
  readonly certificationLevel: string | null;
  readonly usage: readonly string[];
  readonly createdAt: number;
  readonly lastUsedAt: number | null;
  readonly boundAtAal: number | null;
}

export type AuthenticationMethod = EnrollmentAuthenticationMethod | PasskeyAuthenticationMethod;

export interface TotpEnrollmentChallenge {
  readonly challengeId: string;
  readonly secret: string;
  readonly otpauthUri: string;
  readonly expiresIn: number;
}

export interface StartEmailOtpOptions {
  readonly email?: string;
}

export interface EmailOtpEnrollmentChallenge {
  readonly challengeId: string;
  readonly destinationMasked: string;
  readonly expiresIn: number;
}

export interface StartSmsOtpOptions {
  readonly phoneNumber?: string;
}

export interface SmsOtpEnrollmentChallenge {
  readonly challengeId: string;
  readonly phoneMasked: string;
  readonly phoneLast4: string;
  readonly resendAt: number | null;
  readonly expiresIn: number;
}

export interface VerifyEnrollmentOptions {
  readonly name?: string;
}

export interface RecoveryCodesResult {
  readonly recoveryCodes: readonly string[];
  readonly count: number;
}

export interface DeletedAuthenticationMethod {
  readonly deleted: true;
  readonly id: string;
  readonly type: "totp" | "sms" | "email" | "passkey";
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

export interface RevokedSessionResult {
  readonly revoked: true;
  readonly id: string;
}

export interface RevokedOtherSessionsResult {
  readonly revokedSessions: number;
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

export interface AccountExportProfile {
  readonly id: string;
  readonly username: string;
  readonly email?: string | null;
  readonly emailVerified?: boolean;
  readonly givenName?: string | null;
  readonly familyName?: string | null;
  readonly locale?: string | null;
  readonly picture?: string | null;
  readonly phoneNumber?: string | null;
  readonly phoneNumberVerified?: boolean;
  readonly customAttributes: Readonly<Record<string, string>>;
  readonly createdAt: number | null;
  readonly updatedAt: number | null;
}

export interface AccountExport {
  readonly exportedAt: string;
  readonly profile: AccountExportProfile;
  readonly authenticationMethods: readonly AuthenticationMethod[];
  readonly identities: readonly AccountIdentity[];
  readonly consents: readonly AccountConsent[];
  readonly sessions: readonly AccountSession[];
}

/**
 * How the account client responds to an RFC 9470 `insufficient_user_authentication`
 * challenge when no custom `onStepUp` handler is provided:
 * - `"popup"` (default): opens interactive step-up via `startLoginPopup` with the
 *   server's `acr_values` and `max_age`, acquires a fresh token, and retries ONCE.
 * - `"redirect"`: calls `client.stepUp(...)` to trigger a top-level redirect and
 *   throws `StepUpRequiredError` without issuing a duplicate request.
 * - `"manual"`: throws `StepUpRequiredError` immediately so the app can prompt the user.
 */
export type AccountStepUpMode = "popup" | "redirect" | "manual";

export interface AccountStepUpContext {
  readonly challenge: StepUpChallenge;
  readonly audience: string;
  readonly requiredScope: MyAccountScope;
  readonly acrValues?: string;
  readonly maxAge?: number;
}

/**
 * Custom handler invoked when `/me/v1/*` returns an RFC 9470 step-up challenge.
 * Return `false` to abort without retrying (throws `StepUpRequiredError`).
 * Resolve normally (or return `true`) after acquiring fresh stepped-up tokens to
 * trigger a single retry of the original request.
 */
export type AccountStepUpHandler = (context: AccountStepUpContext) => Promise<boolean | void>;

export interface AccountClientOptions {
  /** Custom handler for RFC 9470 `insufficient_user_authentication` challenges. */
  readonly onStepUp?: AccountStepUpHandler;
  /** Built-in strategy used when `onStepUp` is not provided. Defaults to `"popup"`. */
  readonly stepUpMode?: AccountStepUpMode;
  /** Same-origin return path passed when `stepUpMode` is `"redirect"`. */
  readonly stepUpAppState?: string;
  /** Optional navigation override for hosted account page helpers. */
  readonly navigate?: (url: string) => void;
  /** Per-request network timeout in milliseconds. Defaults to 10000. */
  readonly timeoutMs?: number;
}

/** End-user self-service My Account API (`/me/v1/*`) and hosted account link client. */
export interface AccountClient {
  /** Canonical audience `{issuer}/me/` targeted by every `/me/v1/*` call. */
  readonly audience: string;

  // Profile
  getProfile(): Promise<AccountProfile>;
  updateProfile(patch: AccountProfilePatch): Promise<AccountProfile>;
  startEmailChange(email: string): Promise<EmailChangeChallenge>;
  verifyEmailChange(challengeId: string, code: string): Promise<VerifiedEmailResult>;
  startPhoneChange(phoneNumber: string): Promise<PhoneChangeChallenge>;
  verifyPhoneChange(challengeId: string, code: string): Promise<VerifiedPhoneResult>;

  // Authentication methods & password
  listAuthenticationMethods(): Promise<readonly AuthenticationMethod[]>;
  startTotpEnrollment(): Promise<TotpEnrollmentChallenge>;
  verifyTotpEnrollment(challengeId: string, code: string, options?: VerifyEnrollmentOptions): Promise<AuthenticationMethod>;
  startEmailOtpEnrollment(options?: StartEmailOtpOptions): Promise<EmailOtpEnrollmentChallenge>;
  verifyEmailOtpEnrollment(challengeId: string, code: string, options?: VerifyEnrollmentOptions): Promise<AuthenticationMethod>;
  startSmsOtpEnrollment(options?: StartSmsOtpOptions): Promise<SmsOtpEnrollmentChallenge>;
  verifySmsOtpEnrollment(challengeId: string, code: string, options?: VerifyEnrollmentOptions): Promise<AuthenticationMethod>;
  regenerateRecoveryCodes(): Promise<RecoveryCodesResult>;
  renameAuthenticationMethod(id: string, name: string): Promise<AuthenticationMethod>;
  removeAuthenticationMethod(id: string): Promise<DeletedAuthenticationMethod>;
  changePassword(currentPassword: string, newPassword: string): Promise<void>;

  // Sessions
  listSessions(): Promise<readonly AccountSession[]>;
  revokeSession(sessionId: string): Promise<RevokedSessionResult>;
  revokeOtherSessions(): Promise<RevokedOtherSessionsResult>;

  // Connected apps & linked identities
  listConsents(): Promise<readonly AccountConsent[]>;
  revokeConsent(clientId: string): Promise<void>;
  listIdentities(): Promise<readonly AccountIdentity[]>;
  unlinkIdentity(identityId: string): Promise<void>;

  // Export & deletion (GDPR opt-in)
  exportData(): Promise<AccountExport>;
  deleteAccount(): Promise<void>;

  // Hosted passkey & account page helpers
  buildHostedAccountUrl(options?: { readonly page?: HostedAccountPage; readonly redirectUri?: string }): string;
  buildHostedPasskeyUrl(options?: { readonly mode?: "enroll" | "manage"; readonly redirectUri?: string }): string;
  openHostedAccountPage(options?: { readonly page?: HostedAccountPage; readonly redirectUri?: string }): void;
  openHostedPasskeyManagement(options?: { readonly mode?: "enroll" | "manage"; readonly redirectUri?: string }): void;
  handleHostedAccountReturn(url?: string, options?: HandleHostedAccountReturnOptions): HostedAccountReturn | null;
}
