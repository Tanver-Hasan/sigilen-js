# Tenant sample

Marlow is a small shop. The catalog is public. Sign-in, through `@verifyx/auth`, opens the bag, orders, and account. Sign-in sends a claims request for an essential email and `auth_time`. Account shows the profile, the token claims, and the tokens for this sign-in. It can check the session, which sends the current ID token as `id_token_hint`, and it can ask for one more scope, which starts a step-up redirect. If an API resource is set, Orders loads a JSON list from that origin and follows a step-up challenge. A line under the title shows the latest client event and its code. It never shows a token.

## Register the client

In the tenant, register a public client:

- Grant: authorization code
- Redirect URI: `http://localhost:5173/`
- Scopes: `openid`, `profile`, `email`, `offline_access`, plus any API scope you will check
- Post-logout redirect URI: `http://localhost:5173/` if you use Sign out
- Front-channel logout URI: `http://localhost:5173/` if the issuer should clear this page when the session ends

The issuer is `https://{tenant}.verifyx.tanver.xyz`.

## Run

From the repository root:

```bash
npm install
npm run build
npm install --prefix examples/spa
npm run dev --prefix examples/spa
```

The dev server is `http://localhost:5173/` and the port is fixed, so the registered redirect does not drift.

Memory storage drops the session on reload. “This tab” uses `sessionTokenCache()`. Any script on this origin can read that copy. The page has no local storage option and no client secret field.
