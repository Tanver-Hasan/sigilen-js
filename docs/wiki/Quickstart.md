## Register the browser app

Register a **public authorization code** client with S256 PKCE. For a Vite app, register `http://localhost:5173/` as both the redirect URI and post-logout URI. Allow `openid profile email`. Add `offline_access` only if you need refresh. Use your real HTTPS origin outside local development.

## Try the repository sample

The sample's **Tenant setup** form requests `openid profile email offline_access` by default. Grant all four scopes for the default setup, or remove `offline_access` from **Scopes** before signing in if the client only has the three basic scopes. Leave the My Account API option off unless you have granted its additional permissions.

From a [source checkout](https://github.com/Tanver-Hasan/sigilen-js) with Node.js 22, 24 or 26:

```sh
npm ci
npm run build
npm ci --prefix examples/spa
npm run example
```

Open `http://localhost:5173/`, choose **Tenant setup** and enter your test issuer and public client ID. Sign in, inspect the profile, then sign out. Use a disposable account. The [sample](https://github.com/Tanver-Hasan/sigilen-js/tree/main/examples/spa) includes development-only diagnostics; do not ship its proxy or inspectors in production.

## Integrate your own app

The standalone example requests only `openid profile email`. Unlike the local sample, it calls the issuer directly. Check that CORS allows your application's exact origin on discovery, JWKS, the token endpoint and other endpoints your app calls from the browser.

```sh
npm install https://github.com/Tanver-Hasan/sigilen-js/releases/download/v0.1.0-alpha.2/sigilen-auth-0.1.0-alpha.2.tgz
```

Create the client once at browser startup. Replace the example issuer and client ID. Mount the app on the callback path too, so the SDK can finish the redirect.

```ts
import { createAuthClient, safeReturnTo } from "@sigilen/auth";

const redirectUri = "http://localhost:5173/";
export const auth = createAuthClient({
  issuer: "https://acme.sigilen.example",
  clientId: "<client-id>",
  redirectUri,
  scope: "openid profile email",
});

export async function startApp() {
  const result = await auth.handleRedirect(window.location.href);
  if (result) history.replaceState(null, "", safeReturnTo(result.appState));
  return auth.getSnapshot();
}

export const signIn = () => auth.startLogin({ appState: "/orders" });
export const signOut = () => auth.logout({ returnTo: redirectUri });
```

Call `startApp()` once before rendering. Show a recoverable error on rejection; do not automatically restart login. Attach `signIn` and `signOut` to separate buttons. Use a local route that exists in your app in place of `/orders`. Use `auth.subscribe` to update the UI after startup.

An ordinary navigation returns `null` from `handleRedirect`. A successful callback restores the local path and exposes the verified user in the snapshot. [Add an API resource](Calling-APIs.md) before calling a separate service.
