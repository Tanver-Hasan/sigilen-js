# @sigilen/auth

[Guides](docs/wiki/Home.md) | [Quickstart](docs/wiki/Quickstart.md) | [API reference](docs/wiki/API-reference.md) | [My Account and organizations](docs/wiki/Account-and-organizations.md) | [Wiki](https://github.com/Tanver-Hasan/sigilen-js/wiki)

Framework-agnostic TypeScript client for Sigilen sign-in and scoped API access. React, Next.js, and other adapters should sit on this package. They should not start a second OAuth implementation.

This package is a browser client. It uses the authorization code grant with S256 PKCE. It verifies ID tokens with the issuer's JWKS. It treats access tokens as opaque: expiry comes from `expires_in`, and scope comes from the token response. Passing `clientSecret` throws `client_secret_unsupported`. A server-rendered app that signs people in belongs in `@sigilen/server`. The separate entry `@sigilen/auth/server` has only what a [proxy for the Organization API](#organization-api) needs.

## Install

Install the release tarball, or build `dist/` from a source checkout with `npm ci && npm run build`.

```bash
npm install https://github.com/Tanver-Hasan/sigilen-js/releases/download/v0.1.0-alpha.2/sigilen-auth-0.1.0-alpha.2.tgz
```

## Sign in

```ts
import { createAuthClient, safeReturnTo } from "@sigilen/auth";

const auth = createAuthClient({
  issuer: "https://acme.sigilen.example",
  clientId: "tracker",
  redirectUri: "https://tracker.example/callback",
  // Audience of the API you will call. Omit it and the access token is for the issuer.
  resource: "https://api.tracker.example",
  scope: "openid profile email orders.read offline_access",
});

await auth.startLogin({ appState: "/orders" });
```

`startLogin` and `stepUp` also take `organization` (an organization id or name, 1–128 characters), `connection`, `database`, and `claims`. `startLogin` takes `display` (`page`, `popup`, `touch`, or `wap`) and `idTokenHint`. These are sent on the authorize request, and on the pushed request when PAR is used. They are not an open parameter map. `organization` is not sent again when the access token is refreshed. A client that requires an organization and is called without one comes back with `error.description` `organization_required`.

`getTokens().organization` is `{ id, name, roles }` when the ID token, or otherwise the access token, carries `org_id`, `org_name`, and `org_roles`. `fetchUser()` does not return those claims.

On every page load, finish the redirect only when this URL is the callback:

```ts
const result = await auth.handleRedirect(window.location.href);
// null on an ordinary page. snapshot.user is set only after the ID token is verified.
if (result !== null) location.assign(safeReturnTo(result.appState, "/"));
```

`finishLogin` is the same exchange when you already know this navigation is the callback. On a browser page it removes the code, state, and issuer from the address bar, so a reload does not redeem the code again and the next navigation does not leak it. Concurrent calls for the same callback URL share one redemption, so a double-invoked effect does not surface `invalid_state`.

## Call an API

```ts
const response = await auth.fetch("https://api.tracker.example/orders");
```

`fetch` gets a grant for the configured resource, sets `Authorization`, and does not follow redirects unless you pass `redirect` yourself. The URL has to be on that resource’s origin, or on an origin you pass as `allowedOrigins`. Userinfo on the issuer is still allowed. With no `resource`, it only calls the issuer. A different origin throws `invalid_target` and sends nothing. A grant is pinned to one audience: it will not send another audience’s token.

A `401` refreshes once and retries the API once. The refresh request itself is not retried. `getGrant({ scope: "orders.read" })` is still there when you need the grant before the call.

`hasScope("orders.read")` is safe to call while rendering. It returns false unless the unexpired access token for that audience includes the scope. It does not call the network. Pass `{ resource }` when the sign-in requested more than one audience.

`getTokens()` returns the access token, the ID token, and the verified claim sets. It also returns the refresh token when you passed a `tokenCache`. Use it when a page has to show them. The session snapshot still does not contain a token.

## React

The snapshot is built for `useSyncExternalStore`. It has `status`, `user`, and `error`. It never contains an access token, a refresh token, or an ID token.

```tsx
import { useSyncExternalStore } from "react";

export function useSession() {
  return useSyncExternalStore(auth.subscribe, auth.getSnapshot, auth.getServerSnapshot);
}
```

`getServerSnapshot()` is always `loading`, so a server render does not show a user the server has not verified.

## Sessions

Tokens live in memory. With no `tokenCache`, the refresh token stays out of the page: a browser keeps it in a Web Worker, and `getTokens()` does not return it. That copy belongs to this page. Another tab has its own worker. A reload still signs the person out, because the worker dies with the page. Call `checkSession()` on that load to reuse the Sigilen cookie with a top-level `prompt=none` redirect. `sessionTokenCache()` keeps the refresh token for the browser tab, which means any script on the page can read it. Do not use `localStorage`. A worker hides the refresh-token string. It does not stop a script on the page from calling the client or starting a new sign-in.

When a refresh dies with `invalid_grant`, `invalid_client`, or `unauthorized_client`, the snapshot stays anonymous and `error.code` is that value. `stepUp()` starts a new sign-in with `prompt=login` for a wider scope or a stronger authentication context.

The DPoP key stays in IndexedDB until `logout()`. A reload does not delete it. The next sign-in on this client reuses that key.

Public clients: Sigilen cancels the refresh token it just received and returns a new one. This client never sends a refresh token twice, and it does not retry a refresh whose response was lost. If that lost response had already rotated the token, the next refresh gets `invalid_grant` and the session is cleared then. One tab, and other tabs through the Web Locks API, share one refresh. The session is cleared on `invalid_grant`, `invalid_client`, or `unauthorized_client`, and when the server does not return a new refresh token. `invalid_target`, `invalid_scope`, a network failure, or a 5xx response keeps the session. A token inside the refresh window is renewed when the application asks for it, and again when the tab becomes visible, focused, or online. `logout()` also tells other open tabs of this client to drop their session. The message contains no token. `destroy()` removes those listeners.

`appState` has to be a same-origin path such as `/orders`. `safeReturnTo` turns anything else into `/`.

## Organization API

`createOrganizationApi` is a typed client for `{issuer}/org/v1`, where an administrator of an organization manages its members, roles, domains and sign-in from your application. The person acts with their own rights; Sigilen checks every call. The [React source checkout](https://github.com/Tanver-Hasan/sigilen-react/tree/main/examples/organization-admin) provides UI components in `@sigilen/react/org-admin`; the React alpha.1 release does not include that entry.

There are two ways to use it. The methods are the same.

**Through your server (recommended).** Tokens stay on the server, and the page has only your session cookie:

```ts
// On the server: Node.js 22+ or a Worker.
import { createOrganizationApiProxy, createServerAuthClient } from "@sigilen/auth/server";

const proxy = createOrganizationApiProxy({
  issuer,
  basePath: "/api/organization",
  session: (request) => findSession(request)?.client ?? null, // from your own cookie
});
// (request: Request) => Promise<Response>

// One per signed-in person. finishLogin, getGrant and the proxy use it.
const client = createServerAuthClient({
  issuer,
  clientId,
  redirectUri,
  clientAuthentication: { method: "client_secret_basic", clientSecret },
  dpopKey, // one ES256 key pair of the server, not extractable
  tokenCache, // this person's tokens, in your session store
  transactionStorage, // this person's sign-in in progress
  sessionKey, // which session this is: the same value on every server
  refreshLock, // needed when more than one process serves a session, see below
  scope: "openid offline_access org:profile:read org:members:read org:members:manage",
});
const url = await client.loginUrl({ organization: "acme" });
```

```ts
// On the page.
import { createOrganizationApi } from "@sigilen/auth";

const client = createOrganizationApi({ apiBase: "/api/organization" });
const { id, displayName, sections } = await client.getOverview();
const organization = client.forOrganization(id);
const { members, nextCursor } = await organization.listMembers({ search: "ada" });
```

**Refresh and `refreshLock`.** A refresh token works once. Sending it a second time ends the session, because Sigilen takes that for theft. All clients of one session, also one client per request, therefore wait for each other by their `sessionKey`. The default lock covers **one process**. Several processes, servers or isolates of a Worker need a lock that they share, for example in Redis or a Durable Object:

```ts
const refreshLock = {
  // Hold `name` until `callback` has settled. Let a lock that nobody gives back run out, after 30 seconds or more.
  request: (name, callback) => withSharedLock(name, callback),
};
```

`name` is `sigilen:<client id>:<digest>`. It has a SHA-256 digest of `sessionKey`, and never a token. A fresh access token is read without the lock. `tokenCache` must return the latest write.

**Signing in again.** `finishLogin` replaces the tokens and keeps nothing of the sign-in before. Its refresh token stays valid until it expires, so end the old session with `logout()` when you replace it. `logout()` runs in the same lock: a token that a refresh brings afterwards is revoked and not stored.

The proxy sends on only the routes, query parameters and headers it knows. It wants the headers `sigilen-organization-request` and `sigilen-organization` (the typed client sends them) and, where the browser says it, a request from the same origin. It follows no redirect, and stops after 15 seconds, 64 KiB of request or 10 MiB of answer. Change these with `timeoutMs`, `maxRequestBytes` and `maxResponseBytes`. Give the browser a new session id after `finishLogin`. `examples/organization-admin` in `sigilen-react` is a whole application.

**From the page.** A public client with a DPoP key in the browser:

```ts
const auth = createAuthClient({
  issuer,
  clientId,
  redirectUri,
  resource: organizationApiAudience(issuer),
  scope: "openid org:profile:read org:members:read",
  dpop: true,
});
const client = createOrganizationApi({ issuer, auth });
```

The answer to an invitation then has the invitation link in it. The client drops it, but a script on the page can read the answer. Use the proxy if that matters.

- **A page names its organization.** A person can sign in to another organization in another tab, with the same session. `forOrganization(id)` sends the id with every call, and the call fails with `organization_changed` (409 from the proxy) before anything reaches Sigilen. Read the overview again then. A session of your own making for the proxy must set `organization` on its grants.

- **One resource.** Sigilen does not put the Organization API and another API in one token, and this package asks for all the resources of a sign-in at once. Use a client for the Organization API alone.
- **A change is done, or it waits.** A change answers `{ status: "done", value }` or `{ status: "approval_required", approvalId }`. The second one changed nothing: another administrator approves it, then the person repeats it.
- **Errors** are an `OrganizationApiError` with `code`, `reason`, `status` and `requestId`. `challenge` is there when the server wants a stronger or fresh sign-in: start one with its `acrValues` and `maxAge`, then let the person repeat the change. The client never repeats it.
- **No answer is not a no.** `network_error` on a change can mean that it was made. Read the data again before the person repeats it.
- **The overview** needs `org:profile:read`. A tenant can hide the profile section, and Sigilen then leaves this scope out. `getOverview()` answers all the same: the id and name from the sign-in, the sections from its scopes, `fullAdmin: false` and no contacts.
- **Approvals.** `mayDecideApprovals` tells whether the person may approve and reject. It is true when the sign-in holds `org:approvals:decide`, also when `fullAdmin` is false.
- **Hosted portal only.** Through the proxy, a new provisioning token, a reset of the second factor and every change to single sign-on or branding answer `hosted_handoff_required`. The client says the same for an id with `/`, `\`, `%`, `?` or `#` in it, which it never puts in an address. `createHandoff({ section, returnUrl })` returns an address in the portal that works once. `org_portal=closed` and `state` in the address that comes back are a hint, not a result: read the data again.

## Defaults that fail closed

- S256 PKCE on every sign-in. The implicit grant is rejected.
- Endpoints come from `/.well-known/openid-configuration`. The `issuer` value must match the issuer you configured.
- When the server advertises `authorization_response_iss_parameter_supported`, the callback `iss` must match.
- ID tokens are verified (`iss`, `aud`, `exp`, `nonce`, and `azp` when it is present). The allowed algorithms are the intersection of discovery with ES256, RS256, PS256, and ML-DSA-65. A browser that cannot verify ML-DSA-65 should use ES256 or RS256. `at_hash` is checked when it is present, except for ML-DSA.
- Access tokens are opaque. Expiry is the time the response arrived plus `expires_in`. If `expires_in` is missing, `exp` is only a fallback. Scope is the token response `scope`, or the scope you requested when the server omits it. `token_type: DPoP` is accepted only when DPoP is on.
- Pushed authorization requests are sent when discovery requires them, or when you set `par: true`, and the endpoint is on the issuer. The browser is sent only `client_id` and `request_uri`.
- DPoP (ES256) is on when you set `dpop: true`, and by default when discovery advertises ES256 and the browser can keep a non-extractable key. A `use_dpop_nonce` response is retried once. The key is kept in IndexedDB and removed on logout.
- `authorizationDetails` is sent as RFC 9396 `authorization_details`. `responseMode: "query.jwt"` asks for a signed authorization response (JARM). `checkSession()` is a top-level `prompt=none` redirect, not a hidden iframe.

## Not in this package

JAR, CIBA, the device grant, token exchange, and AuthZEN. JAR needs a client private key. CIBA, device authorization, and token exchange are not browser sign-in. AuthZEN on Sigilen is a confidential policy decision point. See [DESIGN.md](./DESIGN.md).

## Sample

[examples/spa](./examples/spa) is a Vite page that signs in to a tenant you name. The issuer looks like `https://acme.sigilen.com`. Register a public client for the authorization code grant, with redirect URI `http://localhost:5173/` and the scopes you request. Leave the API resource empty to call the tenant userinfo endpoint, or set it to an audience that tenant issues.

```bash
npm install
npm run build
npm install --prefix examples/spa
npm run dev --prefix examples/spa
```

`client.account` calls `{issuer}/me/v1`. The access token audience is `{issuer}/me/`, and each method sends its own `account:*` scope. Request that resource, and the scopes you call, at sign-in. A `401` whose `WWW-Authenticate` error is `insufficient_user_authentication` opens one step-up window and retries the call once. The redirect page posts `{ type: "authorization_response", url }` to `window.opener` and does not redeem the code itself. `hostedUrl` opens a hosted account page (`home`, `profile`, `security`, `passkey`, `password`, `email`, `phone`, `sessions`, `apps`, or `delete`) with `client_id` and the registered `redirect_uri`. `passkeyEndpoints()` reads `GET /.well-known/passkey-endpoints` and keeps `enroll` and `manage` only when they are account pages on that issuer. A profile attribute includes its validation rules. A passkey includes its device, transports, attestation, and usage. A refusal can carry `hostedUrl` and `fields`. `result` on the way back is a hint. Read the profile again. `changePassword` and `deleteAccount` drop the local session because the server has revoked it.

Open `http://localhost:5173/`. The page stores the issuer and client id in session storage so the redirect can return to the same configuration. Account shows the profile, the claims, and the tokens for that sign-in, and it can save a given name, start an authenticator, and open the hosted profile and passkey pages. The session snapshot still does not contain a token.

## Develop

```bash
npm install
npm test
npm run typecheck
npm run build
```

Node.js 22 or newer, for the tests and the build. The published package is a browser library.
