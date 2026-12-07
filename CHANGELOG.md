# Changelog

## Unreleased

- Added the `account` module (`client.account` and `createAccountClient`) for VerifyX's My Account API (`/me/v1/*`): profile read/merge-patch, verified email and phone changes, authentication methods (TOTP, email OTP, SMS OTP, recovery codes, rename, remove, password change), sessions, connected app consents, linked identities, data export, and account deletion targeting `{issuer}/me/` (`myAccountAudience`) with DPoP support, RFC 9470 step-up auto-retry once (`parseStepUpChallenge`, `StepUpRequiredError`, `AccountApiError`), and hosted passkey return helpers (`buildHostedPasskeyUrl`, `buildHostedAccountUrl`, `handleHostedAccountReturn`).
- Sign-in can send `organization`, `connection`, `database`, `display`, `id_token_hint`, and `claims`. `organization` stays off the refresh request. `getTokens().organization` reads `org_id`, `org_name`, and `org_roles`.
- The package is a browser client. `clientSecret` is rejected.
- Access tokens are opaque. Expiry uses `expires_in`, and scope uses the token response.
- Refresh clears the session only for `invalid_grant`, `invalid_client`, `unauthorized_client`, or a response that does not rotate the refresh token.
- Restore keeps the cached session when discovery or the network fails.
- ID tokens use the issuer's advertised signing algorithms, check `azp`, and retry JWKS once when the key id is unknown.
- A refreshed ID token must continue the same `sub` and `auth_time`.
- PAR, DPoP, JARM, and rich authorization requests are supported.
- `getGrant` can hold one access token per requested audience.
- When `openid` is requested with API resources, sign-in also requests the issuer, and `fetchUser` uses that issuer-audience token.
- Client errors use the contract code list. A bad issuer or redirect is `invalid_request`. A missing userinfo endpoint is `userinfo_failed`.
- `checkSession` is a top-level `prompt=none` redirect. `startLoginPopup` accepts a same-origin reply.
- With no `tokenCache`, the refresh token is held in a Web Worker and is not returned by `getTokens()`.
- A dead refresh sets `error.code` on the anonymous snapshot. `stepUp()` repeats sign-in with `prompt=login`.
- `destroy` drops listeners. `safeReturnTo` keeps `appState` on the redirect origin.
- The sample shop shows the three pieces as still-lifes, with the price beside Add to bag.
