## Session lifecycle

By default, access tokens live in memory. In browsers the refresh token is isolated in a Web Worker when no token cache is supplied. Reloading the page ends that worker. If the issuer still has a session, a single `checkSession()` can attempt to restore access with a top-level redirect. Handle `login_required` by offering an explicit sign-in button.

`sessionTokenCache()` opts into tab storage and makes the refresh token accessible to scripts on the page. Do not use `localStorage`. Sign out with `logout()` to notify other tabs, then use `destroy()` only when disposing of the client permanently.

## Diagnose by symptom

| Symptom | Next check |
| --- | --- |
| `invalid_state` | Verify the callback URI and that the redirect was started in this tab. Start a new transaction instead of reloading a callback |
| `invalid_target` | Compare the requested audience, grant and API origin. Only allow fixed trusted origins |
| `invalid_scope` | Check tenant grants and sign in again for additional scopes |
| `invalid_grant` after refresh | Offer a fresh login. A rotated refresh token cannot be reused |
| `network_error` or issuer outage | Report a temporary failure. Do not discard the session or replay a refresh manually |
| `client_destroyed` | The application disposed of the client. Create one new client at the application boundary |
| `organization_required` | Supply the tenant's expected organization ID or name when starting login |

For cross-origin apps, verify the issuer and API allow your app origin, including discovery and JWKS requests. Never log full callback URLs, headers, token sets or profile data. Reproduce with the [sample](Quickstart.md) before filing a redacted report.
