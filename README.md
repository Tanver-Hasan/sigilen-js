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

`startLogin` and `stepUp` also take `organization` (an organization id or name, 1–128 characters), `connection`, `database`, and `claims`. `startLogin` takes `display` (`page`, `popup`, `touch`, or `wap`) and `idTokenHint`. These are sent on the authorize request, and on the pushed request when PAR is used. They are not an open parameter map. `organization` is not sent again when the access token is refreshed. A client that requires an organization and is called without one comes back with `error.description` `organization_required`.

`getTokens().organization` is `{ id, name, roles }` when the ID token, or otherwise the access token, carries `org_id`, `org_name`, and `org_roles`. `fetchUser()` does not return those claims.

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

`getTokens()` returns the access token, the ID token, and the verified claim sets. It also returns the refresh token when you passed a `tokenCache`. Use it when a page has to show them. The session snapshot still does not contain a token.

## My Account (`/me/v1`)

`auth.account` (or `createAccountClient(auth, options)`) calls the tenant's built-in My Account API using tokens pinned to `{issuer}/me/` (`myAccountAudience(issuer)`) and the required `account:*` scope. Grant the `{issuer}/me/` resource server and scopes to the public client in VerifyX, and include `myAccountAudience(issuer)` in `resource` at sign-in:

```ts
import {
  createAuthClient,
  isStepUpRequiredError,
  myAccountAudience,
} from "@verifyx/auth";

const issuer = "https://acme.verifyx.example";
const auth = createAuthClient({
  issuer,
  clientId: "tracker",
  redirectUri: "https://tracker.example/callback",
  resource: ["https://api.tracker.example", myAccountAudience(issuer)],
  scope:
    "openid profile email offline_access account:profile:read account:profile:write account:authenticators:read account:authenticators:manage",
});

// Read & update profile (RFC 7396 application/merge-patch+json; null removes optional fields)
const profile = await auth.account.getProfile();
const updated = await auth.account.updateProfile({ given_name: "Ada", picture: null });

// Verified email / phone change
const emailChallenge = await auth.account.startEmailChange("new@example.com");
await auth.account.verifyEmailChange(emailChallenge.challengeId, "123456");

// Sign-in methods (TOTP, email OTP, SMS OTP, recovery codes, rename, remove, password)
const methods = await auth.account.listAuthenticationMethods();
const totp = await auth.account.startTotpEnrollment();
await auth.account.verifyTotpEnrollment(totp.challengeId, "123456", { name: "Work phone" });
await auth.account.removeAuthenticationMethod(methods[0].id);

// Sessions, connected apps (consents), linked identities, GDPR export & deletion
const sessions = await auth.account.listSessions();
await auth.account.revokeOtherSessions();
const consents = await auth.account.listConsents();
await auth.account.revokeConsent(consents[0].clientId);
const identities = await auth.account.listIdentities();
await auth.account.unlinkIdentity(identities[0].id);
```

### RFC 9470 step-up and DPoP

When a sensitive `/me/v1/*` operation returns `401` with an RFC 9470 `WWW-Authenticate` (`Bearer` or `DPoP`) challenge (`error="insufficient_user_authentication"`), `auth.account` extracts `acr_values` and `max_age`, runs the configured step-up handler (or `startLoginPopup` by default), acquires a fresh token for `{issuer}/me/`, and **retries the request once**. If the retry still fails step-up, it throws `StepUpRequiredError` and never loops:

```ts
try {
  await auth.account.changePassword(currentPassword, newPassword);
} catch (error) {
  if (isStepUpRequiredError(error)) {
    await auth.stepUp({
      resource: error.audience,
      scope: error.requiredScope,
      acrValues: error.acrValues,
      maxAge: error.maxAge,
    });
  }
}
```

Customize step-up via `createAuthClient({ ..., account: { onStepUp, stepUpMode: "popup" | "redirect" | "manual" } })` or `createAccountClient(auth, { onStepUp })`. When DPoP is enabled, every `/me/v1/*` request sends `Authorization: DPoP`, signs an ES256 proof with `ath`, and retries once on `use_dpop_nonce`.

### Hosted passkey management

Web applications cannot register passkeys for the tenant's sign-in origin directly. Send the user to VerifyX's hosted passkey page and re-read authoritative state on return:

```ts
// Open {issuer}/account/security/passkey?client_id=...&redirect_uri=...
auth.account.openHostedPasskeyManagement({ mode: "enroll" });

// On page load, parse and clean ?result=<outcome>.
// SECURITY: returned.result is an unverified UX hint (verified: false) — never trust it as proof.
const returned = auth.account.handleHostedAccountReturn(window.location.href);
if (returned !== null) {
  const latestMethods = await auth.account.listAuthenticationMethods();
}
```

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

Tokens live in memory. With no `tokenCache`, the refresh token stays out of the page: a browser keeps it in a Web Worker, and `getTokens()` does not return it. That copy belongs to this page. Another tab has its own worker. A reload still signs the person out, because the worker dies with the page. Call `checkSession()` on that load to reuse the VerifyX cookie with a top-level `prompt=none` redirect. `sessionTokenCache()` keeps the refresh token for the browser tab, which means any script on the page can read it. Do not use `localStorage`. A worker hides the refresh-token string. It does not stop a script on the page from calling the client or starting a new sign-in.

When a refresh dies with `invalid_grant`, `invalid_client`, or `unauthorized_client`, the snapshot stays anonymous and `error.code` is that value. `stepUp()` starts a new sign-in with `prompt=login` for a wider scope or a stronger authentication context.

The DPoP key stays in IndexedDB until `logout()`. A reload does not delete it. The next sign-in on this client reuses that key.

Public clients: VerifyX cancels the refresh token it just received and returns a new one. This client never sends a refresh token twice, and it does not retry a refresh whose response was lost. If that lost response had already rotated the token, the next refresh gets `invalid_grant` and the session is cleared then. One tab, and other tabs through the Web Locks API, share one refresh. The session is cleared on `invalid_grant`, `invalid_client`, or `unauthorized_client`, and when the server does not return a new refresh token. `invalid_target`, `invalid_scope`, a network failure, or a 5xx response keeps the session. A token inside the refresh window is renewed when the application asks for it, and again when the tab becomes visible, focused, or online. `logout()` also tells other open tabs of this client to drop their session. The message contains no token. `destroy()` removes those listeners.

`appState` has to be a same-origin path such as `/orders`. `safeReturnTo` turns anything else into `/`.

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

Open `http://localhost:5173/`. The page stores the issuer and client id in session storage so the redirect can return to the same configuration. Account shows the profile, the claims, and the tokens for that sign-in. The session snapshot still does not contain a token.

## Develop

```bash
npm install
npm test
npm run typecheck
npm run build
```

Node.js 22 or newer, for the tests and the build. The published package is a browser library.
