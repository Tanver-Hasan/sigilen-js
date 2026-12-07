# Tenant sample

Marlow is a small shop. The catalog is public. Sign-in, through `@verifyx/auth`, opens the bag, orders, and account. Account shows the profile, self-service profile editing (`/me/v1/profile`), authenticator app (TOTP) enrollment and method removal (`/me/v1/authentication-methods`), hosted passkey management with return handling, the ID token and access token claims, and the tokens for this sign-in. If an API resource is set, Orders loads a JSON list from that origin.

## Register the client

In the tenant, register a public client:

- Grant: authorization code
- Redirect URI: `http://localhost:5173/`
- Scopes: `openid`, `profile`, `email`, `offline_access`, plus any API scope you will check
- Optional My Account self-service: grant the built-in `{issuer}/me/` resource server and scopes (`account:profile:read`, `account:profile:write`, `account:authenticators:read`, `account:authenticators:manage`) to this client, then check **Request My Account self-service access** in Tenant setup
- Post-logout redirect URI: `http://localhost:5173/` if you use Sign out

The issuer is `https://<tenant>.verifyx.example`.

## Run

From the repository root:

```bash
npm install
npm run build
npm install --prefix examples/spa
npm run dev --prefix examples/spa
```

The dev server is `http://localhost:5173/` and the port is fixed, so the registered redirect does not drift.

Memory storage drops the session on reload. The refresh token for that choice stays in a worker. On the next load the page calls `checkSession()` once, which redirects with `prompt=none` and comes back signed in only when VerifyX still has a browser session. “This tab” uses `sessionTokenCache()`. Any script on this origin can read that copy. The page has no local storage option and no client secret field. A failed refresh shows “Your session expired” and returns the header to the guest state.
