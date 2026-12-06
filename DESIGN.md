# Design of @verifyx/auth

This package is the core client. A React adapter, when it exists, should call `subscribe`, `getSnapshot`, and `getServerSnapshot` and add nothing to the protocol.

## What other clients do

| Client | What is worth keeping |
| --- | --- |
| [Auth0 SPA JS](https://github.com/auth0/auth0-spa-js) | One client object. Authorization code + PKCE. Cache key is audience + scope. In-memory tokens by default. A lock so two tabs do not rotate one refresh token. Transactions (`state`, `nonce`, `code_verifier`) in session storage. Refresh about 60 seconds before expiry. |
| [oidc-client-ts](https://github.com/authts/oidc-client-ts) | A user manager, a storage interface, and events (`userLoaded`, `userUnloaded`). The protocol is not hidden inside a framework. |
| [Clerk](https://clerk.com/docs/guides/how-clerk-works/overview) | The session outlives a single token. `getToken()` is how an app obtains a token. React reads the client through `useSyncExternalStore`, including a server snapshot so SSR does not invent a user. |
| [WorkOS AuthKit](https://github.com/workos/authkit-nextjs) | `getAccessToken()` refreshes when the tab wakes. The browser client is thin. The durable session for a server render belongs in a cookie the page script cannot read. |

Patterns that are not copied:

- Auth0's silent iframe fallback. Browsers block it, and a failed iframe is a poor signal.
- Auth0's `localstorage` cache as a recommended option. It survives XSS.
- Clerk's proprietary session API. VerifyX is an OAuth 2.1 / OpenID Connect issuer. The client should speak the protocol.
- A client-side role string that was never signed. Scope checks read the verified access token.

## What VerifyX requires

These come from the authorization server, not from a generic OAuth sketch:

- Public clients must send S256 PKCE. The code grant is the interactive grant. `response_type=token` is not how a new app signs in.
- With no `resource`, the access token audience is the issuer. With a `resource`, that value is the audience ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)).
- Public clients always rotate refresh tokens. The token you sent is spent. A second request with it is `invalid_grant` and can revoke the family. Confidential clients rotate unless `rotate_refresh_tokens` is off, in which case the response omits `refresh_token` and the old one still works.
- Access tokens are JWTs with `typ` `at+JWT` ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)). They carry `client_id` and a space-delimited `scope`. `cnf.jkt` or `cnf["x5t#S256"]` means the token is bound to a key.
- Discovery is `GET /.well-known/openid-configuration`. A strict profile sets `require_pushed_authorization_requests`.
- Successful redirects include `iss` ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)).
- ID tokens include `at_hash` for the code flow. When the claim is present, the client must check it.

## Decisions

**A grant handle, not a global token.** `getGrant({ resource, scope })` returns an object whose `fetch` calls one API. The scope check fails closed when the verified token does not include every requested scope. A different `resource` is requested with the refresh token. The client does not attach a token for the wrong audience.

**The snapshot has no secrets.** `status`, `user`, and `error.code` are the only fields. Adapters can pass the three store functions to `useSyncExternalStore` without a provider inventing its own cache.

**One refresh at a time.** A mutex covers code exchange and refresh. Two callers cannot spend the same public refresh token.

**Bound tokens are refused.** Until this package can build a DPoP proof (including VerifyX's `use_dpop_nonce` retry), it will not send a DPoP or certificate-bound token as `Bearer`.

**PAR is refused, not ignored.** If discovery says `require_pushed_authorization_requests`, `startLogin` throws `par_required` before navigation.

**Secrets stay off the redirect.** `clientSecret` is posted to the token and revocation endpoints only, and the constructor throws when `window.document` exists.

**UserInfo is a copy of known claims.** `fetchUser()` returns `sub`, name, email, and phone claims. It drops every other field so a surprising claim is not treated as application state.

## Deferred

- DPoP proofs, with the nonce challenge VerifyX returns on the first token request.
- Pushed authorization requests for FAPI 2.0 and HAIP profiles.
- A server helper that calls AuthZEN with a client-credentials token. That does not belong in a browser bundle.
- A back-end-for-frontend that keeps the refresh token in an `HttpOnly` cookie. That is the WorkOS shape, and it should be a second package that uses this one on the server.
- Multi-audience cache so switching APIs does not discard a still-valid access token. Today one access token is stored. The refresh token is shared and rotated.
