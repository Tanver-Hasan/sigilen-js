# @verifyx/auth

Framework-agnostic TypeScript client for VerifyX sign-in and scoped API access. React, Next.js, and other adapters should sit on this package. They should not start a second OAuth implementation.

This package is a browser client. It uses the authorization code grant with S256 PKCE. It verifies ID tokens with the issuer's JWKS. It treats access tokens as opaque: expiry comes from `expires_in`, and scope comes from the token response. A confidential client belongs in `@verifyx/server`, which is not part of this package. Passing `clientSecret` throws `client_secret_unsupported`.

## Install

```bash
npm install @verifyx/auth
```

The package is not on npm yet. Install from this repository, or build `dist/` with `npm run build`.

## Sign in

```ts
import { createAuthClient, safeReturnTo } from "@verifyx/auth";

const auth = createAuthClient({
  issuer: "https://acme.verifyx.example",
  clientId: "tracker",
  redirectUri: "https://tracker.example/callback",
  // Audience of the API you will call. Omit it and the access token is for the issuer.
  resource: "https://api.tracker.example",
  scope: "openid profile email orders.read offline_access",
});

await auth.startLogin({ appState: "/orders" });
```

On every page load, finish the redirect only when this URL is the callback:

```ts
const result = await auth.handleRedirect(window.location.href);
// null on an ordinary page. snapshot.user is set only after the ID token is verified.
if (result !== null) location.assign(safeReturnTo(result.appState, "/"));
```

`finishLogin` is the same exchange when you already know this navigation is the callback. On a browser page it removes the code, state, and issuer from the address bar, so a reload does not redeem the code again and the next navigation does not leak it.

## Call an API

```ts
const response = await auth.fetch("https://api.tracker.example/orders");
```

`fetch` gets a grant for the configured resource, sets `Authorization`, and does not follow redirects unless you pass `redirect` yourself. The URL has to be on that resource’s origin, or on an origin you pass as `allowedOrigins`. Userinfo on the issuer is still allowed. With no `resource`, it only calls the issuer. A different origin throws `invalid_target` and sends nothing. A grant is pinned to one audience: it will not send another audience’s token.

A `401` refreshes once and retries the API once. The refresh request itself is not retried. `getGrant({ scope: "orders.read" })` is still there when you need the grant before the call.

`hasScope("orders.read")` is safe to call while rendering. It returns false unless the unexpired access token for that audience includes the scope. It does not call the network. Pass `{ resource }` when the sign-in requested more than one audience.

`getTokens()` returns the access token, the ID token, the refresh token, and the verified claim sets. Use it when a page has to show them. The session snapshot still does not contain a token.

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

Tokens live in memory. A reload signs the person out unless you pass a `tokenCache`. `sessionTokenCache()` keeps the session for the browser tab. Any script on the page can read it. Do not use `localStorage`.

Public clients: VerifyX cancels the refresh token it just received and returns a new one. This client never sends a refresh token twice, and it does not retry a refresh whose response was lost. If that lost response had already rotated the token, the next refresh gets `invalid_grant` and the session is cleared then. One tab, and other tabs through the Web Locks API, share one refresh. The session is cleared on `invalid_grant`, `invalid_client`, or `unauthorized_client`, and when the server does not return a new refresh token. `invalid_target`, `invalid_scope`, a network failure, or a 5xx response keeps the session. A token inside the refresh window is renewed when the application asks for it, and again when the tab becomes visible, focused, or online. `logout()` also tells other open tabs of this client to drop their session. The message contains no token. `destroy()` removes those listeners.

`appState` has to be a same-origin path such as `/orders`. `safeReturnTo` turns anything else into `/`.

## Step-up

`getGrant({ scope: "orders.admin" })` throws `insufficient_scope` when the access token does not include that scope. Pass `stepUp` to start an authorize redirect instead. The promise rejects with `interaction_required` after `navigate` runs. Finish it with `handleRedirect` on the way back.

```ts
await auth.getGrant({ scope: "orders.admin", stepUp: { appState: "/orders" } });
```

`auth.fetch(url, init, { stepUp: { appState: "/orders" } })` does the same when the API answers 401 with `insufficient_user_authentication`, `unmet_authentication_requirements`, or `insufficient_scope`. The challenge's `acr_values` and `max_age` are sent on the authorize request, with `prompt=login`. A 401 that is only an expired access token still refreshes once and does not redirect.

`idTokenHint` is sent as `id_token_hint`. A silent check (`checkSession`, or `prompt: "none"`) sends the current ID token when you omit it. `claims` is the OpenID Connect claims request and may only contain `userinfo` and `id_token`.

## Front-channel logout

Call this on the page you register as the client's front-channel logout URI, before `handleRedirect`:

```ts
const cleared = await auth.handleFrontChannelLogout(window.location.href);
```

`iss` must be this client's issuer. When the current ID token has `sid`, a different `sid` leaves the session in place. An authorization callback (`code` or `state`) returns false. The local session is cleared and the refresh token is revoked. The browser is not sent to the end-session endpoint.

`onEvent` receives `{ event, code }` for sign-in, refresh, step-up, and sign-out. It does not receive tokens.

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

JAR, CIBA, the device grant, token exchange, and AuthZEN. JAR needs a client private key. CIBA, device authorization, and token exchange are not browser sign-in. AuthZEN on VerifyX is a confidential policy decision point. See [DESIGN.md](./DESIGN.md).

## Sample

[examples/spa](./examples/spa) is a Vite page that signs in to a tenant you name. The issuer looks like `https://acme.verifyx.tanver.xyz`. Register a public client for the authorization code grant, with redirect URI `http://localhost:5173/` and the scopes you request. Leave the API resource empty to call the tenant userinfo endpoint, or set it to an audience that tenant issues.

```bash
npm install
npm run build
npm install --prefix examples/spa
npm run dev --prefix examples/spa
```

Open `http://localhost:5173/`. The page stores the issuer and client id in session storage so the redirect can return to the same configuration. Account shows the profile, the claims, and the tokens for that sign-in. Check session sends the current ID token as a hint. Ask for this scope starts a step-up redirect. Orders follows an API step-up challenge. The line under the title is the latest `onEvent` value, with no token. The session snapshot still does not contain a token.

## Develop

```bash
npm install
npm test
npm run typecheck
npm run build
```

Node.js 22 or newer, for the tests and the build. The published package is a browser library.
