## `createAuthClient(options)`

Import from `@sigilen/auth`. Required: `issuer`, public `clientId` and exact `redirectUri`. The default scope is `openid profile email`. `resource` accepts a single identifier or an array. Without it the audience defaults to the issuer. The client refuses `clientSecret`.

`par` requests pushed authorization when advertised; an issuer requirement takes precedence. `dpop: "required"` refuses a bearer fallback. Leave storage options unset for the default in-memory behavior.

| Method | Return or effect |
| --- | --- |
| `startLogin(options?)` | Navigates to hosted sign-in. Use `appState` for a local path and `organization` for a login preference |
| `handleRedirect(url?)` | Resolves to the login result on a callback or `null` on an ordinary page |
| `finishLogin(url?)` | Completes a known callback; do not also call `handleRedirect` for it |
| `startLoginPopup(options?)` | Resolves to a login result when the popup returns its response to the opener |
| `checkSession({ appState }?)` | Top-level `prompt=none` session check; not an iframe or a polling API |
| `stepUp(options?)` | New sign-in for additional scopes or stronger authentication |
| `getSnapshot()` / `getServerSnapshot()` | Current `{ status, user, error }` / loading state for server rendering |
| `subscribe(listener)` | Returns an unsubscribe function; read a fresh snapshot in the listener |
| `hasScope(scope, request?)` | Synchronous boolean for an unexpired grant |
| `getGrant(request?)` / `fetch(url, init?)` | [Audience-specific grant or authenticated request](Calling-APIs.md) |
| `fetchUser()` | Issuer UserInfo; not a source of organization roles |
| `account` | [Hosted links and typed self-service methods](Account-and-organizations.md) |
| `logout({ returnTo }?)` | Clears this client's session and uses the registered logout destination |
| `destroy()` | Releases resources; further client calls fail. Not a substitute for logout |

Use `safeReturnTo(appState, "/")` before navigating. Do not display, store or log `getTokens()` output. The session snapshot is the UI contract. See [the public exports](https://github.com/Tanver-Hasan/sigilen-js/blob/main/src/index.ts) for the full set of types.
