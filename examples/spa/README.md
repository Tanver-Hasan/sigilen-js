# Marlow · VerifyX TypeScript SDK Sample

Marlow is a responsive home-goods storefront built with vanilla TypeScript and `@verifyx/auth`. The catalog is public; signing in unlocks the **Orders** workspace (bag checkout and optional protected API fetching) and the **Account** inspector (OIDC profile via `fetchUser()`, scope checks via `hasScope()`, organization claims, and decoded token/claim views).

## 1. Register a public client in VerifyX

Create an **Authorization Code (Public)** client in your VerifyX tenant with:

- **Grant type:** `authorization_code` (with S256 PKCE; no client secret)
- **Redirect URI:** `http://localhost:5173/`
- **Post-logout redirect URI:** `http://localhost:5173/`
- **Scopes:** `openid`, `profile`, `email`, `offline_access` (plus any custom API scope you want to inspect)
- **Optional API resource:** register your resource server URI if you want **Orders** to fetch JSON from a protected API

## 2. Run the sample

From the repository root:

```bash
npm install
npm run build
npm install --prefix examples/spa
npm run example
```

Open `http://localhost:5173/` (port `5173` is fixed so your redirect URI never drifts).

- **No `.env` required:** click **Tenant setup** (or **Sign in**) in the UI and enter any VerifyX issuer URL (such as `https://<tenant>.verifyx.example`) and client ID. The Vite dev server exposes a built-in `/__tenant-proxy` middleware so discovery, JWKS, token exchange, and UserInfo work for any tenant without restarting Vite.
- **Optional `.env.local`:** copy `examples/spa/.env.example` to `examples/spa/.env.local` to pre-fill your tenant defaults on every fresh tab.

## 3. Session & multi-tab behavior

- **Token storage:**
  - **Memory only (default):** access tokens live in memory and the refresh token stays inside an isolated vault (`RefreshVault` / Web Worker) away from `getTokens()`.
  - **This tab (`sessionTokenCache()`):** keeps tokens in `sessionStorage` so reloading that tab keeps the session. Any script on the origin can read `sessionStorage`.
  - Tokens are **never** stored in `localStorage` or cookies (`CONTRACT.md` §7).
- **Cross-tab session continuity:**
  - Non-secret tenant configuration (`issuer`, `clientId`, `redirectUri`, `scope`, `resource`, `organization`, `storage`, `dpop`) and bag/order state sync across tabs via `localStorage`.
  - When you sign in on one tab, a token-free `BroadcastChannel` signal + non-secret SSO marker lets other open or newly opened tabs seamlessly resume the session using `checkSession()` (`prompt=none` top-level redirect) without ever sharing tokens in `localStorage`.
  - Signing out in one tab immediately signs out all other open tabs of the same client via `@verifyx/auth`'s `BroadcastChannel` (`C-50`).

## 4. My Account self-service (`/me/v1` & hosted pages)

- **Hosted account pages:** Account provides direct links (`client.account.hostedUrl(...)`) to VerifyX hosted Profile, Passkey, Security, Sessions, Connected apps, Email, and Phone pages, plus `client.account.passkeyEndpoints()` discovery (`/.well-known/passkey-endpoints`). When the issuer returns with `?result=`, the sample removes the parameter (`withoutAccountResult`), treats `accountReturnHint()` as an unverified hint, and re-reads authoritative state from `/me/v1`.
- **My Account API (`/me/v1`):** Enable **Enable My Account self-service API** in **Tenant setup → Advanced options** (after granting the `my-account` resource server and `account:*` scopes to your public client) to request `{issuer}/me/` at sign-in and manage profile attributes, TOTP enrollment, recovery codes, password changes, active sessions, connected apps, linked identities, and GDPR export/deletion.
- **RFC 9470 step-up popup relay:** If `/me/v1` challenges with `insufficient_user_authentication`, `@verifyx/auth` opens a step-up popup; the sample relays the callback via `window.opener.postMessage({ type: "authorization_response", url }, location.origin)` without redeeming the code twice.
