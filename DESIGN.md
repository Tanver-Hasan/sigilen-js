# Design of @sigilen/auth

This package is the core client. A React adapter, when it exists, should call `subscribe`, `getSnapshot`, and `getServerSnapshot` and add nothing to the protocol.

## Standards

[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) (OAuth 2.0 Security Best Current Practice) and [RFC 10017](https://www.rfc-editor.org/rfc/rfc10017) (OAuth 2.0 for Browser-Based Applications) are the rules for this client. OpenID Connect Core covers the ID token.

What this package follows:

- Authorization code with S256 PKCE ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)). No implicit grant. No client secret in a document.
- Exact redirect URI, `state`, and `nonce`. The callback `iss` is required when discovery sets `authorization_response_iss_parameter_supported` ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)).
- Resource indicators ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)). The client treats the access token as opaque. Sigilen may still issue an `at+JWT` ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)); this client does not read it to decide expiry, scope, or audience.
- Pushed authorization requests ([RFC 9126](https://www.rfc-editor.org/rfc/rfc9126)), DPoP ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)), rich authorization requests ([RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)), and JWT authorization responses (JARM).
- Memory is the token store. RFC 10017 treats memory as the safest place a JavaScript client can keep a token. When the app does not pass a `tokenCache`, the refresh token is kept in a Web Worker and is removed from every token response before the page sees it. The access token still lives in the page, and a reload still drops both. `sessionTokenCache()` is an explicit opt-in for a tab, with that limit stated. There is no `localStorage` helper. A worker does not stop an XSS script from calling `getGrant()` or from starting a new code flow.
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
| [Clerk](https://clerk.com/docs/guides/how-clerk-works/overview) | A session that outlives one access token. `getToken()` as the way to obtain a token. `useSyncExternalStore` plus a server snapshot. | A proprietary session API. Sigilen is an OAuth 2.1 / OpenID Connect issuer. |
| [Descope](https://docs.descope.com/getting-started/frontend/spa) | Production refresh tokens in an `HttpOnly` `SameSite=Strict` cookie on a custom domain. The browser SDK is not the authorization authority. | Their response-body `localStorage` mode. That is not the production path. |
| [WorkOS AuthKit](https://github.com/workos/authkit-nextjs) | Refresh when the tab becomes visible, focused, or online. A thin browser client. A sealed `HttpOnly` cookie when a server renders. | Sealed cookies in this package. That belongs in a second, server-side package. |

## What Sigilen requires

These come from the authorization server, not from a generic OAuth sketch:

- Public clients must send S256 PKCE. The code grant is the interactive grant. `response_type=token` is not how a new app signs in.
- With no `resource`, the access token audience is the issuer. With a `resource`, that value is the audience ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)).
- Public clients always rotate refresh tokens. The token you sent is spent. A second request with it is `invalid_grant` and can revoke the family. Confidential clients rotate unless `rotate_refresh_tokens` is off, in which case the response omits `refresh_token` and the old one still works.
- Access tokens are opaque to this client. Expiry is receipt time plus `expires_in`. Scope is the token-response `scope`, or the requested scope when that field is omitted. Audience is the resource you asked for, or the issuer.
- Discovery is `GET /.well-known/openid-configuration`. A strict profile sets `require_pushed_authorization_requests`.
- Successful redirects include `iss` ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)).
- ID tokens include `at_hash` for the code flow. When the claim is present, the client must check it.

## Decisions

**A grant handle, not a global token.** `getGrant({ resource, scope })` returns an object whose `fetch` calls one API. The scope check fails closed when that audience's token does not include every requested scope. Each requested audience keeps its own access token. The refresh token is shared and rotated under the lock. The handle never sends a token for a different audience.

**API calls stay on one origin.** `fetch(url)` sends the bearer token only when the URL’s origin is the configured resource, or the issuer when no resource was set. A `401` refreshes once and retries that API call once. A lost refresh response is still not retried.

**The snapshot has no secrets.** `status`, `user`, and `error.code` are the only fields. Adapters can pass the three store functions to `useSyncExternalStore` without a provider inventing its own cache. `getTokens()` is the explicit read for a page that must show the tokens and their claims.

**One refresh at a time, including across tabs.** An in-process queue and the Web Locks API cover code exchange and refresh. Two tabs cannot spend the same public refresh token. Where `navigator.locks` is missing, the in-process queue remains.

**Finish the redirect on every load.** `handleRedirect` returns null when the URL is not an authorization response. A fragment that carries `access_token` or `id_token` is still passed to `finishLogin`, which rejects the implicit grant. Calls for the same callback URL made before the first settles share one in-flight redemption; a call after it settles is a replay and still fails `invalid_state`.

**Renew when the tab wakes.** A visible, focused, or online tab refreshes a token that is inside the leeway, under the same lock. A hidden visibility change does nothing. There is no interval.

**DPoP is a proof, not a bearer fallback.** When DPoP is on, resource calls send `Authorization: DPoP` and a proof. `use_dpop_nonce` is retried once. When DPoP is off, `token_type: DPoP` is `token_bound` and nothing is sent. The private key is non-extractable. Logout deletes it.

**PAR is the authorize request when the issuer requires it.** The token endpoint still sees the code and the PKCE verifier. The browser is redirected with `client_id` and `request_uri` only. A missing endpoint fails closed.

**No client secret in the browser entry.** `clientSecret` throws `client_secret_unsupported`. Server-rendered apps belong in `@sigilen/server`.

**A server entry for the Organization API.** `@sigilen/auth/server` has `createOrganizationApiProxy` and `createServerAuthClient`. The Organization API takes only sender-constrained tokens, and `@sigilen/server` accepts only bearer tokens today, so the sign-in, refresh and DPoP code of this package is used on the server too, instead of a second copy. What differs there: the client authenticates (`client_secret_basic`, or an assertion that the application makes), PAR is used whenever it is advertised, the DPoP key belongs to the server and survives a sign-out, there is no message to other tabs, and a bearer token is refused. It uses Web APIs only, so it runs in Node.js and in Workers.

**One lock for one session.** The browser client names its lock after the application, because a browser has one session for it. A server has many, so `createServerAuthClient` names the lock after a digest of `sessionKey`. The key is required: a client cannot tell by itself which other clients share its store, and a mistake there ends sessions at random. The default lock covers one process, and a fresh token is read without it.

**A sign-out wins.** It clears the store at once, then again inside the lock, and revokes the newest refresh token it finds. It waits at most 5 seconds for a holder that hangs. A refresh that ends later finds that the session is gone, and revokes what it got.

**A page names the organization that it shows.** One cookie is one session, and another tab can change its organization. User ids are the same in every organization, so a call that names none could change the wrong one. `createOrganizationApi` therefore has only `getOverview()` until the page has said which organization it means. The id is compared with the token's claim at the moment the token is sent. This is for the page's sake: Sigilen still decides by the token.

**The overview without the profile.** The scopes in a token are already cut down to what the role and the tenant allow. When the profile scope is missing, the sections are read from them, so that the other parts of a page still work.

**The proxy has a list of routes, not a prefix.** The client and the proxy share one table of routes. An address is split into segments, each one is decoded and checked, and a new address is built from them. A route that can answer with a one-time secret is not on the list. New routes of the API therefore need a release, and a mistake in the check cannot open the rest of the issuer.

**UserInfo is a copy of known claims.** `fetchUser()` returns `sub`, name, email, and phone claims. It drops every other field so a surprising claim is not treated as application state.

## Gaps closed after a second comparison

[oauth4webapi](https://github.com/panva/oauth4webapi) is the strict reading of the current RFCs. Auth0 SPA JS, Entra MSAL, Okta Auth JS, and oidc-client-ts each add a session on top of that. These are the gaps that comparison found in this client, and what changed:

| Gap | What the others do | What this client does now |
| --- | --- | --- |
| Authorization code left in the address bar | oauth4webapi's examples drop the query after `validateAuthResponse`. MSAL replaces the history entry. The code can leak through history and `Referer`. | `finishLogin` removes `code`, `state`, `iss`, `error`, and an implicit-grant fragment from the current page with `history.replaceState`. |
| Refresh retried after a network error | A public refresh token is single-use. Retrying the same value can trip reuse detection and revoke the family. oauth4webapi does not retry that grant. | One refresh request. `invalid_grant`, `invalid_client`, and `unauthorized_client` clear the session. A network error or `invalid_target` does not. |
| `token_type` optional | [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749) requires it. oauth4webapi rejects a response without it, and rejects anything other than the token type the client can send. | Missing `token_type` is `invalid_token`. `Bearer` is accepted. `DPoP` is accepted only when DPoP is on. |
| `max_age` not checked | OpenID Connect Core requires `auth_time` when `max_age` was sent, and the client checks that the authentication is recent enough. oauth4webapi enforces this. | The transaction remembers `maxAge`. The ID token must contain `auth_time` inside that window. |
| Sign-out is one tab | Auth0 and MSAL tell other tabs. A message that carries no token is enough. | A `BroadcastChannel` named for the client id says `logout`. Other tabs drop their session. They do not navigate. |
| Authorization response `iss` only when advertised | [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207) says a client that receives `iss` must check it. | `iss` is checked whenever it is present, and required when discovery advertises it. |
| State can be redeemed twice | oidc-client-ts consumes the stored request when the callback is read. | The matching transaction is deleted before the code is sent. A second callback with the same `state` fails locally. |

`ui_locales`, `acr_values`, `organization`, `connection`, `database`, `display`, `id_token_hint`, and `claims` are typed fields. `organization` is sent only on authorize. A refresh does not repeat it. `org_id`, `org_name`, and `org_roles` are read from the token claims, not from UserInfo. A free-form extra-parameter bag is not, because that is how `response_type` gets overwritten. DPoP, PAR, JARM, RAR, and a per-audience token cache are in this package.

`account` is the My Account API. Its audience is `{issuer}/me/`. Email and phone are not fields on the profile patch. They use the verified change calls. A step-up uses the popup sign-in so the same call can be retried once. A second `insufficient_user_authentication` stops. Web apps add a passkey on the hosted page. The passkey API remains for a native client that is allowed to call it. `passkeyEndpoints()` reads the W3C enroll and manage URLs. Hosted links cover the account home, profile, security, passkey, password, email, phone, sessions, apps, and deletion pages. A passkey method and a profile attribute keep the fields the server schema returns. `hosted_url` is attached to the error only when that page is on this issuer.

## Not this package

- JAR. A browser must not hold the client private key. That belongs in `@sigilen/server`.
- CIBA, the device grant, and token exchange. Those are not a browser sign-in.
- Cookies, sessions and routes for a server app. The application brings its own, or uses `@sigilen/server`.
- A server helper that calls AuthZEN with a client-credentials token.
- A back-end-for-frontend that keeps the refresh token in an `HttpOnly` cookie. That is a second package.
