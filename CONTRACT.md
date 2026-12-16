# Sigilen client SDK contract

The rules every Sigilen client SDK follows, on every platform: the browser core (`@sigilen/auth`), framework adapters (React and others), Android, iOS, and any SDK added later.

Each SDK lives in its own repository with its own samples (`sigilen-js`, `sigilen-react`, `sigilen-android`, `sigilen-ios`, ...). **This file is canonical in `Tanver-Hasan/sigilen-js`.** Every SDK repository keeps an identical copy, and CI fails when the copy differs from `sigilen-js` `main`. Change it here first, in its own PR, then copy it. A platform that cannot meet a rule says so in its own `AGENTS.md`, with the reason and a tracking issue. It never just skips the rule.

MUST, MUST NOT and SHOULD are used as in RFC 2119.

## 1. Who the client is

- Every SDK in this contract is a **public client** (RFC 6749 §2.1): browser apps, single-page apps, native and mobile apps. It MUST NOT accept, store or send a client secret. Passing one fails with `client_secret_unsupported`. Server-side and confidential clients belong in a separate server SDK.
- An SDK MUST NOT log, print, return in errors, or expose in observable state any access token, refresh token, ID token, authorization code, PKCE verifier, DPoP private key or `state`/`nonce` value.

## 2. Sign-in

1. Authorization code grant with PKCE **S256** only (RFC 7636, RFC 9700). No implicit grant, no hybrid flow, no ROPC. A redirect that carries `access_token` or `id_token` is refused with `implicit_grant_disabled`.
2. Endpoints come from discovery (`{issuer}/.well-known/openid-configuration`). The document's `issuer` MUST equal the configured issuer. Every endpoint except `jwks_uri` MUST be on the issuer's origin. HTTPS only. Plain HTTP is allowed only for `localhost`, `127.0.0.1` and `[::1]`.
3. Each attempt creates fresh `state`, `nonce` (when `openid` is requested) and `code_verifier`. They are 32 or more random bytes from the platform CSPRNG. The transaction is stored, expires after 10 minutes, and is **consumed** when the callback is read. A second callback with the same `state` fails with `invalid_state`.
4. The callback `iss` (RFC 9207) MUST match whenever it is present. It is required when discovery sets `authorization_response_iss_parameter_supported`.
5. After the callback is read, the code and state are removed from wherever the platform keeps them: browser history (`history.replaceState`), the Android intent, or the iOS URL.
6. When discovery sets `require_pushed_authorization_requests`, the SDK uses PAR (RFC 9126). Until a platform implements PAR, it fails with `par_required` **before** navigating.
7. A return path the app passes through sign-in (`appState`, `returnTo` or similar) MUST be a same-origin path in browsers, or an app-defined route on mobile. Absolute URLs, `//host`, `/\host` and `javascript:` are refused.
8. Native apps (RFC 8252):
   - Use the **system browser**: Android Custom Tabs, iOS `ASWebAuthenticationSession`. Never an embedded WebView.
   - Use a claimed HTTPS redirect (Android App Links, iOS Universal Links) where the app can claim one. Otherwise use a private-use scheme in reverse-domain form (`com.example.app:/callback`).
9. Framework adapters add no protocol logic. They call the core.

## 3. ID token

1. Claims, all MUST be checked:
   - `iss` equals the issuer;
   - `aud` contains the client id;
   - if `aud` has more than one value, `azp` is required;
   - if `azp` is present, it equals the client id;
   - `exp` is in the future, with at most 120 s of clock skew;
   - `nonce` equals the transaction's nonce on sign-in;
   - when `max_age` was sent, `auth_time` is present and recent enough.
2. Signature:
   - **Browser/JS:** verify with the issuer's JWKS through `jose`, with an algorithm allow-list: the intersection of discovery `id_token_signing_alg_values_supported` and `ES256`, `RS256`, `PS256`, `ML-DSA-65`.
   - **Native:** the ID token comes straight from the token endpoint over TLS, so the SDK MAY rely on TLS server validation instead of the signature (OIDC Core §3.1.3.7, step 6). All claim checks in item 1 still apply.
   - An SDK that verifies signatures MUST re-fetch the JWKS **once** on an unknown `kid` (with a cooldown of about 30 s), and use the refreshed set for every token in that response.
3. `at_hash`: checked when present and when the algorithm is ES*/RS*/PS*. Sigilen omits it for ML-DSA-65. A platform that cannot verify ML-DSA-65 fails with `unsupported_alg` and a message that recommends ES256 ID tokens for that client.
4. An ID token returned by a **refresh** MUST name the same `sub` and the same `auth_time` (when both are present) as the current session (OIDC Core §12.2). Otherwise the result is `invalid_token`, and the user is not switched.

## 4. Access token

1. The access token is **opaque** to the client (RFC 6749 §1.4). Don't parse it to decide anything.
   - **Expiry** = local receipt time + `expires_in`.
   - **Scope** = the token response `scope`, or the requested scope if it is omitted.
   - **Audience** = the requested `resource`, or the issuer when none was requested.
2. `token_type` is required. Only `Bearer` is accepted, or `DPoP` when DPoP is on. Anything else is `token_bound`.
3. Refresh happens when the app asks for a token and it is within 60 s of expiry, and when the app becomes active again (browser: visible, focused or online; mobile: foreground). There are no background timers.

## 5. Session and refresh

1. **One refresh at a time, everywhere the refresh token is shared.**
   - That means within a process, across browser tabs (Web Locks), across an app and its extensions (iOS app groups), and across processes (Android).
   - Inside the lock, re-read the stored session first. If another holder already rotated the refresh token, use their result and don't refresh again.
2. Sigilen rotates refresh tokens for public clients. The token you send is spent, and sending it again can revoke the whole grant. So:
   - never retry a refresh automatically;
   - if a successful refresh returns no new refresh token, clear the session.
3. Clear the session **only** on `invalid_grant`, `invalid_client` or `unauthorized_client`, or on tokens that fail verification. On `invalid_target`, `invalid_scope`, a network error, a timeout or a 5xx: keep the session, surface the error code, and let the next call try again.
4. Restoring at startup MUST NOT delete stored tokens because of an outage: offline, discovery down, JWKS down, or 5xx. Restoring that refreshes does so under the lock from item 1.
5. A refresh may only narrow to resources granted at sign-in (RFC 8707). To call several APIs, request every `resource` at sign-in and cache one access token per audience.
6. The SDK exposes a `destroy()` (or equivalent). It removes listeners and observers and closes channels. Calls after it fail with `client_destroyed`.

## 6. Calling APIs

1. A grant handle is tied to one audience. It only ever attaches a token whose audience includes it.
2. The handle's `fetch` (or interceptor) refuses a request to a different origin from the audience, unless the app listed that origin. It does not follow redirects while carrying the token.
3. `hasScope` style checks are synchronous, never touch the network, and return false when the token is expired or missing.
4. UserInfo: Sigilen will require an access token that was issued with `openid` and whose audience includes the issuer. Call it with the issuer-audience token, not an API token.

## 7. Storage

| Platform | Tokens | DPoP key |
| --- | --- | --- |
| Browser | Memory by default. `sessionStorage` only as an explicit opt-in. Never `localStorage` or cookies written by the SDK. | Non-extractable WebCrypto key in IndexedDB |
| Android | Encrypted with an AES-GCM key held in the Android Keystore; ciphertext in DataStore or a private file. Excluded from backup (`dataExtractionRules`, `fullBackupContent`). No `SharedPreferences` in plain text. | Android Keystore, non-exportable, StrongBox when available |
| iOS | Keychain with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`; an access group only if the app opts in to extensions | Secure Enclave P-256 (ES256), non-exportable |

The transaction (`state`, `nonce`, verifier) uses the same store, or memory for the duration of the attempt.

## 8. Sign-out

In this order:
1. Clear local tokens and notify every other holder (tabs, extensions) with a message that carries no token.
2. Revoke the refresh token (RFC 7009). Ignore failures.
3. If discovery has `end_session_endpoint`, open it with `client_id`, `id_token_hint` and an optional registered `post_logout_redirect_uri`. Native apps open it in the system browser.

Sign-out also deletes the DPoP key.

## 9. DPoP (RFC 9449)

When DPoP is on (default when discovery lists ES256 in `dpop_signing_alg_values_supported` and the platform can keep a non-exportable key):
- **Where proofs are sent:** on token, refresh, revocation and PAR requests, and on API calls (with `ath`).
- **Nonce:** on `use_dpop_nonce`, retry exactly once with the server's `DPoP-Nonce`. Cache nonces per origin.
- **Signing:**
  - The proof key never leaves the keystore.
  - JS signs with `jose`.
  - Native signs with the platform keystore. The JWS is serialized by one reviewed helper, tested against the RFC 9449 example values.

## 10. Errors

Every platform uses these code strings exactly:
`invalid_request`, `invalid_state`, `implicit_grant_disabled`, `par_required`, `discovery_failed`, `jwks_unavailable`, `network_error`, `invalid_token`, `unsupported_alg`, `token_bound`, `invalid_grant`, `invalid_target`, `invalid_scope`, `insufficient_scope`, `interaction_required`, `login_required`, `access_denied`, `userinfo_failed`, `client_secret_unsupported`, `client_destroyed`.

- A server `error` that matches `^[a-z0-9_]+$` is passed through. Anything else maps to the closest code above.
- Errors carry the original cause and the server's `error_description` (at most 256 characters, control characters removed). They never carry tokens.
- Optional logging goes through an app-supplied hook. It receives `{ event, code }` and nothing secret.

## 11. API surface

Same capabilities and the same meaning on every platform, in that platform's naming style:

| Capability | JS core | Kotlin | Swift |
| --- | --- | --- | --- |
| Start sign-in | `startLogin(options)` | `startLogin(activity, options)` | `startLogin(options) async` |
| Finish redirect | `handleRedirect(url)` → result or null | `handleRedirect(intent)` | `handleRedirect(url) async` |
| Token for one API | `getGrant({ resource, scope })` | `getGrant(resource, scope)` | `grant(resource:scope:) async` |
| Scope check | `hasScope(scope, { resource })` | `hasScope(scope, resource)` | `hasScope(_:resource:)` |
| User info | `fetchUser()` | `fetchUser()` | `fetchUser() async` |
| Sign-out | `logout({ returnTo })` | `logout(activity, returnTo)` | `logout(returnTo:) async` |
| Session state | `subscribe` / `getSnapshot` (no tokens) | `StateFlow<SessionSnapshot>` | `AsyncStream<SessionSnapshot>` / `@Observable` |
| Dispose | `destroy()` | `close()` | `invalidate()` |
| My Account | `account` on `{issuer}/me/` | same methods | same methods |

## 12. Conformance scenarios

Every SDK has at least one automated test per scenario that applies to it. **The test name starts with the scenario ID** (`C-31 two holders share one refresh`), so CI and reviewers can find it. A PR that changes behavior lists the IDs it covers. "Tracked in" names the `sigilen-js` issue that brings the browser core into line. An empty cell means it already conforms.

| ID | Scenario | Applies to | Tracked in |
| --- | --- | --- | --- |
| C-01 | Authorize URL: `response_type=code`, S256 challenge, `state`, `nonce` with `openid`, exact `redirect_uri`, no secret | all | |
| C-02 | Unknown, expired or replayed `state` → `invalid_state` | all | |
| C-03 | Callback `iss` mismatch refused; missing `iss` refused when advertised | all | |
| C-04 | Implicit fragment → `implicit_grant_disabled` | browser | |
| C-05 | Code and state removed from history, intent or URL after the callback | all | |
| C-06 | PAR required → PAR flow (or `par_required` before navigating) | all | |
| C-07 | Absolute, `//` or `javascript:` return path refused | all | |
| C-08 | Native sign-in uses the system browser, never a WebView | native | |
| C-09 | Authorize request sends `organization`, `connection`, `database`, `display`, `id_token_hint`, and `claims`, including through PAR. A caller-supplied `response_type` does not replace `code` | all | |
| C-10 | ID token `iss`, `aud`, `exp` and `nonce` checked; an algorithm outside the allow-list refused | all | |
| C-11 | Multi-`aud` ID token without `azp`, or with a wrong `azp`, refused | all | |
| C-12 | `max_age` sent → `auth_time` required and recent enough | all | |
| C-13 | `at_hash` checked; ML-DSA-65 unsupported → `unsupported_alg` | all | |
| C-14 | Unknown `kid` → one JWKS re-fetch, used for both tokens, with a cooldown | signature-verifying | |
| C-15 | Refresh ID token for another `sub` or `auth_time` → `invalid_token`, user unchanged | all | |
| C-16 | `organization` is not sent on refresh. `org_id`, `org_name`, and `org_roles` are on the token claim maps and the typed organization read, and absent from `fetchUser()` | all | |
| C-17 | An authorize error description of `organization_required` is surfaced on the error | all | |
| C-20 | Missing `token_type` refused; non-Bearer refused unless DPoP is on | all | |
| C-21 | Opaque access token works; expiry from `expires_in`; client clock 10 min off causes no loop or failure | all | |
| C-30 | Parallel token requests in one process → one refresh | all | |
| C-31 | Two holders sharing storage (tabs, app and extension, processes) → one refresh, both end on the new refresh token | all | |
| C-32 | Public client, refresh without a new refresh token → session cleared | all | |
| C-33 | `invalid_grant` → session and storage cleared | all | |
| C-34 | `invalid_target`, `invalid_scope`, network, timeout, 5xx → session kept, error surfaced | all | |
| C-35 | Startup restore while offline or with discovery down → stored session kept, later recovers | all | |
| C-36 | Startup restore with an expired access token → refresh under the shared lock | all | |
| C-37 | Several resources at sign-in → one cached token per audience, reused while fresh | all | |
| C-40 | A grant handle never sends a token for another audience | all | |
| C-41 | Cross-origin request refused, and the network is not called | all | |
| C-42 | Redirects are not followed with the token attached | all | |
| C-43 | `hasScope` false when expired or missing; never touches the network | all | |
| C-50 | Sign-out: local clear, other holders notified with no token, refresh token revoked, end-session opened | all | |
| C-51 | `destroy()` removes listeners; calls after it fail with `client_destroyed` | all | |
| C-60 | No token, code or verifier in snapshots, state streams, errors or logs | all | |
| C-61 | A client secret is refused | all | |
| C-62 | Tokens and keys stored per section 7 (native: excluded from backup) | all | |
| C-70 | DPoP proof `htm`, `htu`, `ath`; one nonce retry; key not exportable; same key on refresh | all | |
| C-71 | Adapter: server render shows `loading`, no tokens in context or state | framework adapters | |
| C-80 | My Account calls use audience `{issuer}/me/` and that method's `account:*` scope | all | |
| C-81 | `insufficient_user_authentication` steps up once and retries once. A second challenge is not retried | all | |
| C-82 | A hosted account URL sends `client_id` and `redirect_uri` together. `result` is a hint, not proof | browser | |
| C-83 | A consent or identity id is one encoded path segment, including a URL client id | all | |
| C-84 | A successful password change or account deletion drops the local session | all | |
| C-85 | `GET /.well-known/passkey-endpoints` returns `enroll` and `manage` on the issuer. Any other origin is refused | all | |
| C-86 | A passkey method keeps its device, transport, attestation, and usage fields. An export keeps `updated_at`. Verify sends `attestationResponse` and an optional name | all | |
| C-87 | `hosted_url` is kept only when it is an account page on this issuer. Profile `errors` stay on the refusal | all | |

## 13. Sigilen behavior to code against

- With no `resource`, the access token audience is the issuer. With a `resource`, the audience is that value. A refresh can only narrow to resources granted at sign-in, and asking for anything else is `invalid_target` (the refresh token is not spent).
- Public clients always get a rotated refresh token. Reusing a spent one revokes the grant. The reuse grace is off by default.
- The token response includes `scope`.
- Tenants may sign ID tokens with ES256, RS256 or ML-DSA-65 per client. `at_hash` is omitted for ML-DSA-65.
- Successful redirects include `iss`. Discovery may require PAR. DPoP-bound clients get a `use_dpop_nonce` challenge on the first token request.
- Public clients that send a DPoP proof get a refresh token bound to that key, and later refreshes need the same key.
