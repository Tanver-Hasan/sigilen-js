# Design of @verifyx/auth

This package is the core client. A React adapter, when it exists, should call `subscribe`, `getSnapshot`, and `getServerSnapshot` and add nothing to the protocol.

## Standards

[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) (OAuth 2.0 Security Best Current Practice) and [RFC 10017](https://www.rfc-editor.org/rfc/rfc10017) (OAuth 2.0 for Browser-Based Applications) are the rules for this client. OpenID Connect Core covers the ID token.

What this package follows:

- Authorization code with S256 PKCE ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)). No implicit grant. No client secret in a document.
- Exact redirect URI, `state`, and `nonce`. The callback `iss` is required when discovery sets `authorization_response_iss_parameter_supported` ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)).
- Resource indicators ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)) and `at+JWT` access tokens ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)).
- Memory is the token store. RFC 10017 treats memory as the safest place a JavaScript client can keep a token. `localStorage`, `sessionStorage`, and IndexedDB are all readable by any script on the page, so none of them stop XSS. `sessionTokenCache()` is an explicit opt-in for a tab, with that limit stated. There is no `localStorage` helper.
- A service worker that holds tokens is not used. RFC 10017 says that pattern does not stop an attacker who can start a new code grant from the page.
- Refresh happens when the application asks for a grant, and again when a visible tab wakes. There is no background timer.

## What other clients do

| Client | Kept | Not copied |
| --- | --- | --- |
| [Auth0 SPA JS](https://github.com/auth0/auth0-spa-js) | One client. Code + PKCE. Memory by default. Web Locks so two tabs do not spend one refresh token. Transaction in session storage. About 60 seconds of leeway. | Silent iframe. Recommending `localStorage`. |
| [oidc-client-ts](https://github.com/authts/oidc-client-ts) | A storage interface, and a user manager that is not tied to a framework. | Putting the user object, including tokens, in `localStorage` by default. |
| [Okta Auth JS](https://github.com/okta/okta-auth-js) | PKCE by default. Renew when the token is read, not on a timer. | Their storage menu includes `localStorage` and cookies. Their security note still allows `localStorage` for UX. This client does not. |
| [Microsoft Entra, MSAL.js](https://github.com/AzureAD/microsoft-authentication-library-for-js) | `handleRedirect` on every load, returning null when the URL is not a callback. Public clients, PKCE, no client secret. | Cache default of `sessionStorage`, and the `localStorage` option. Silent iframe renew. |
| [Ping Identity](https://github.com/pingidentity/ping-oidc-client-sdk) | PKCE is the default. Session storage is one of the token stores. Their ForgeRock SDK documents the same `sessionStorage` / `localStorage` choice and treats local storage as the compatibility default. | `storageType: "local"` as the default. The worker store falls back to local storage. A web-worker token store is not used here: [RFC 10017](https://www.rfc-editor.org/rfc/rfc10017) does not treat it as protection against a new code grant. |
| [Clerk](https://clerk.com/docs/guides/how-clerk-works/overview) | A session that outlives one access token. `getToken()` as the way to obtain a token. `useSyncExternalStore` plus a server snapshot. | A proprietary session API. VerifyX is an OAuth 2.1 / OpenID Connect issuer. |
| [Descope](https://docs.descope.com/getting-started/frontend/spa) | Production refresh tokens in an `HttpOnly` `SameSite=Strict` cookie on a custom domain. The browser SDK is not the authorization authority. | Their response-body `localStorage` mode. That is not the production path. |
| [WorkOS AuthKit](https://github.com/workos/authkit-nextjs) | Refresh when the tab becomes visible, focused, or online. A thin browser client. A sealed `HttpOnly` cookie when a server renders. | Sealed cookies in this package. That belongs in a second, server-side package. |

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

**One refresh at a time, including across tabs.** An in-process queue and the Web Locks API cover code exchange and refresh. Two tabs cannot spend the same public refresh token. Where `navigator.locks` is missing, the in-process queue remains.

**Finish the redirect on every load.** `handleRedirect` returns null when the URL is not an authorization response. A fragment that carries `access_token` or `id_token` is still passed to `finishLogin`, which rejects the implicit grant.

**Renew when the tab wakes.** A visible, focused, or online tab refreshes a token that is inside the leeway, under the same lock. A hidden visibility change does nothing. There is no interval.

**Bound tokens are refused.** Until this package can build a DPoP proof (including VerifyX's `use_dpop_nonce` retry), it will not send a DPoP or certificate-bound token as `Bearer`.

**PAR is refused, not ignored.** If discovery says `require_pushed_authorization_requests`, `startLogin` throws `par_required` before navigation.

**Secrets stay off the redirect.** `clientSecret` is posted to the token and revocation endpoints only, and the constructor throws when `window.document` exists.

**UserInfo is a copy of known claims.** `fetchUser()` returns `sub`, name, email, and phone claims. It drops every other field so a surprising claim is not treated as application state.

## Gaps closed after a second comparison

[oauth4webapi](https://github.com/panva/oauth4webapi) is the strict reading of the current RFCs. Auth0 SPA JS, Entra MSAL, Okta Auth JS, and oidc-client-ts each add a session on top of that. These are the gaps that comparison found in this client, and what changed:

| Gap | What the others do | What this client does now |
| --- | --- | --- |
| Authorization code left in the address bar | oauth4webapi's examples drop the query after `validateAuthResponse`. MSAL replaces the history entry. The code can leak through history and `Referer`. | `finishLogin` removes `code`, `state`, `iss`, `error`, and an implicit-grant fragment from the current page with `history.replaceState`. |
| Refresh retried after a network error | A public refresh token is single-use. Retrying the same value can trip reuse detection and revoke the family. oauth4webapi does not retry that grant. | One refresh request. If it fails, a public session is cleared. |
| `token_type` optional | [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749) requires it. oauth4webapi rejects a response without it, and rejects anything other than the token type the client can send. | Missing `token_type` is `invalid_token`. A value other than `Bearer` is refused. |
| `max_age` not checked | OpenID Connect Core requires `auth_time` when `max_age` was sent, and the client checks that the authentication is recent enough. oauth4webapi enforces this. | The transaction remembers `maxAge`. The ID token must contain `auth_time` inside that window. |
| Sign-out is one tab | Auth0 and MSAL tell other tabs. A message that carries no token is enough. | A `BroadcastChannel` named for the client id says `logout`. Other tabs drop their session. They do not navigate. |
| Authorization response `iss` only when advertised | [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207) says a client that receives `iss` must check it. | `iss` is checked whenever it is present, and required when discovery advertises it. |
| State can be redeemed twice | oidc-client-ts consumes the stored request when the callback is read. | The matching transaction is deleted before the code is sent. A second callback with the same `state` fails locally. |

Still deferred, and still the right call: DPoP (oauth4webapi can do it; this client still refuses a bound token rather than sending it as `Bearer`), PAR when the issuer requires it, a per-audience token cache, and an `HttpOnly` cookie session in a server package. `ui_locales` and `acr_values` are sent. A free-form extra-parameter bag is not, because that is how `response_type` gets overwritten.

## Deferred

- DPoP proofs, with the nonce challenge VerifyX returns on the first token request.
- Pushed authorization requests for FAPI 2.0 and HAIP profiles.
- A server helper that calls AuthZEN with a client-credentials token. That does not belong in a browser bundle.
- A back-end-for-frontend that keeps the refresh token in an `HttpOnly` cookie. That is the WorkOS shape, and it should be a second package that uses this one on the server.
- Multi-audience cache so switching APIs does not discard a still-valid access token. Today one access token is stored. The refresh token is shared and rotated.
