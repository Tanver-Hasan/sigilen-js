# Changelog

## Unreleased

- `createOrganizationApi`: a typed client for the Organization API (`{issuer}/org/v1`), for a page behind a proxy (`apiBase`) or with a token of its own (`issuer` and `auth`). `OrganizationApiError` carries the refusal's reason, the request id and a step-up challenge.
- New entry `@sigilen/auth/server` for Node.js and Workers: `createOrganizationApiProxy`, which keeps the tokens and the DPoP key on the server, and `createServerAuthClient`, the sign-in of a confidential client with sender-constrained tokens. The browser entry still refuses `clientSecret`.
- CONTRACT.md §14.6: the rules and scenarios of an Organization API proxy. §14.3 allows DPoP tokens in a server login SDK.

## 0.1.0-alpha.1

- The package is renamed from `@verifyx/auth` to `@sigilen/auth` (the alpha.0 tarball was `verifyx-auth-0.1.0-alpha.0.tgz`; this one is `sigilen-auth-0.1.0-alpha.1.tgz`). VerifyX references throughout are now Sigilen.
- CONTRACT.md gains the server-SDK rules and scenario IDs (§14) that the server SDKs test against, including `screen_hint=signup` for server-side sign-up. No change to this package's behavior.
- CI falls back to the local runner pool when hosted runners are refused.

## 0.1.0-alpha.0

- `client.account` calls `/me/v1` on `{issuer}/me/`. A step-up is one popup and one retry. Hosted links cover the account home, profile, security, passkey, password, email, phone, sessions, apps, and deletion pages. `passkeyEndpoints()` reads enroll and manage URLs from the issuer. A passkey method and a profile attribute keep the server's fields. `hosted_url` is kept only for an account page on that issuer.
- The sample account page opens the issuer's hosted profile at `/account/profile` and, on return, drops `result` and reads the profile again.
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
- Concurrent `handleRedirect` or `finishLogin` calls for one callback URL redeem the code once instead of failing the second call with `invalid_state`.
