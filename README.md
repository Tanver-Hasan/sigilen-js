# @verifyx/auth

Framework-agnostic TypeScript client for VerifyX sign-in and scoped API access. React, Next.js, and other adapters should sit on this package. They should not start a second OAuth implementation.

The client is a public (or confidential, on a server) OAuth 2.1 / OpenID Connect application. It uses the authorization code grant with S256 PKCE, verifies ID tokens and access tokens with the issuer's JWKS, and checks scopes from the verified access token.

## Install

```bash
npm install @verifyx/auth
```

The package is not on npm yet. Install from this repository, or build `dist/` with `npm run build`.

## Sign in

```ts
import { createAuthClient } from "@verifyx/auth";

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
```

`finishLogin` is the same exchange when you already know this navigation is the callback. On a browser page it removes the code, state, and issuer from the address bar, so a reload does not redeem the code again and the next navigation does not leak it.

## Call an API

```ts
const grant = await auth.getGrant({ scope: "orders.read" });
const response = await grant.fetch("https://api.tracker.example/orders");
```

`fetch` sets `Authorization: Bearer` and does not follow redirects unless you pass `redirect` yourself. A stolen redirect cannot carry the token to another origin by default.

`hasScope("orders.read")` is safe to call while rendering. It returns false unless a verified, unexpired access token contains that scope. It does not call the network.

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

Public clients: VerifyX cancels the refresh token it just received and returns a new one. This client never sends a refresh token twice, and it does not retry a refresh whose response was lost. One tab, and other tabs through the Web Locks API, share one refresh. If the server does not return a new refresh token, the local session is cleared. A token inside the refresh window is renewed when the application asks for it, and again when the tab becomes visible, focused, or online. `logout()` also tells other open tabs of this client to drop their session. The message contains no token.

Confidential clients may pass `clientSecret`. It is sent only to the token and revocation endpoints. The constructor throws in a browser document.

## Defaults that fail closed

- S256 PKCE on every sign-in. The implicit grant is rejected.
- Endpoints come from `/.well-known/openid-configuration`. The `issuer` value must match the issuer you configured.
- When the server advertises `authorization_response_iss_parameter_supported`, the callback `iss` must match.
- ID tokens are verified (`iss`, `aud`, `exp`, `nonce`). `at_hash` is checked when it is present.
- Access tokens must be `at+JWT`, for this client, and for the requested audience. A token with `cnf` (DPoP or certificate binding) is refused. This package does not send bearer requests with a bound token.
- An issuer that requires pushed authorization requests (`require_pushed_authorization_requests`) is refused. This package does not pretend the redirect succeeded.

## Not in this package

DPoP proofs, PAR, JAR, CIBA, the device grant, and AuthZEN decisions. AuthZEN on VerifyX is a confidential policy decision point. A browser must not call it with a client secret. See [DESIGN.md](./DESIGN.md).

## Sample

[examples/spa](./examples/spa) is a Vite page that signs in to a tenant you name. The issuer looks like `https://acme.verifyx.tanver.xyz`. Register a public client for the authorization code grant, with redirect URI `http://localhost:5173/` and the scopes you request. Leave the API resource empty to call the tenant userinfo endpoint, or set it to an audience that tenant issues.

```bash
npm install
npm run build
npm install --prefix examples/spa
npm run dev --prefix examples/spa
```

Open `http://localhost:5173/`. The page stores the issuer and client id in session storage so the redirect can return to the same configuration. Tokens stay in the SDK. The page does not render them.

## Develop

```bash
npm install
npm test
npm run typecheck
npm run build
```

Node.js 22 or newer.
