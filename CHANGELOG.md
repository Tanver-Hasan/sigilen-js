# Changelog

## Unreleased

- `stepUp` on `getGrant` and `fetch` starts an authorize redirect when the access token lacks a scope or an API returns a step-up challenge.
- `idTokenHint` and `claims` are sent on the authorize request. A silent check sends the current ID token as `id_token_hint`.
- `handleFrontChannelLogout` clears the local session when the issuer opens the front-channel logout URI.
- `onEvent` reports sign-in, refresh, step-up, and sign-out without tokens.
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
- `destroy` drops listeners. `safeReturnTo` keeps `appState` on the redirect origin.
