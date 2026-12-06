# Tenant sample

A public browser client for one VerifyX tenant. Sign-in happens on the tenant. This page only starts the code grant and reads the session through `@verifyx/auth`.

## Register the client

In the tenant, register a public client:

- Grant: authorization code
- Redirect URI: `http://localhost:5173/`
- Scopes: `openid`, `profile`, `email`, `offline_access`, plus any API scope you will check
- Post-logout redirect URI: `http://localhost:5173/` if you use Sign out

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
