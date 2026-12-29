# AGENTS.md — Sigilen client SDKs

Instructions for any coding agent (Cursor, Claude Code, Codex, Copilot) working on a Sigilen client SDK. Read this file and [CONTRACT.md](./CONTRACT.md) before editing anything. CONTRACT.md is the protocol and security rulebook that every SDK shares. This file is how to work in this repository.

## This repository

| | |
| --- | --- |
| SDK | `@sigilen/auth`: the framework-agnostic browser core (TypeScript, ESM) |
| Built on it | Framework adapters, each in its own repository. They add no protocol logic (CONTRACT §2.9). |
| Source | `src/`. Tests: `test/*.test.ts` (`node:test`, fake issuer in `test/issuer.ts`). |
| Samples | `examples/spa` (Vite, vanilla TypeScript) |
| Design | [DESIGN.md](./DESIGN.md): the decisions behind this SDK and what other SDKs do. Read it before changing behavior, and update it when a decision changes. |
| Verify | `npm test` · `npm run typecheck` · `npm run build` |
| Runtime dependencies | `jose` only |
| Open work | None. Open an issue before the next change. |

## One repository per SDK

Each SDK lives in its own repository, with its own samples, CI, issues and releases. Suggested names:

| Repository | SDK | Samples |
| --- | --- | --- |
| `sigilen-js` (this one) | Browser core `@sigilen/auth` | `examples/spa` |
| `sigilen-react` | React adapter on `@sigilen/auth` | `examples/vite-react`, plus any other React stack it supports |
| `sigilen-android` | Kotlin SDK | `samples/compose-app` (and `samples/views-app` if Views are supported) |
| `sigilen-ios` | Swift package | `Samples/SwiftUIApp` (and an app-extension sample once extensions share the session) |

Every SDK repository:
- Copies **CONTRACT.md unchanged** from `sigilen-js`, and copies this file. It replaces only the **This repository** table, this table's row for itself, and the **Platform** section.
- Keeps `CLAUDE.md`, `.cursor/rules/sigilen-sdk.mdc`, `.github/pull_request_template.md` and `.github/ISSUE_TEMPLATE/sdk-task.md`, with that repository's verify commands.
- Does **not** copy another SDK's code. A React or other adapter depends on the published `@sigilen/auth` (or a git tag until it is published); it never vendors it.

## Samples

Every SDK ships at least one runnable sample in its own repository. A sample:
- Shows sign-in, the signed-in user, one API call through a grant handle, a scope check, and sign-out. It also shows the loading, signed-out and error states.
- Uses placeholders only (`https://<tenant>.sigilen.example`, `<client-id>`), read from env or a local config file that is git-ignored. It never contains a real tenant, client id, token or secret.
- Never renders, logs or stores a token itself; it goes through the SDK.
- Builds in CI on every PR. A change to the SDK's public API updates the samples in the same PR.
- Has a README: how to register a public client in Sigilen (redirect URI, scopes, optional API resource) and how to run it.

## Before you edit

1. **Work from an issue.** No issue means ask for one. If the issue says **Blocked by #N**, stop unless #N is merged.
2. Branch from an up-to-date `main`: `fix/<slug>`, `feat/<slug>` or `docs/<slug>`. Use a separate worktree or clone per task, so parallel agents don't overwrite each other.
3. Read the function you will change and find every caller. Update all callers in the same PR.
4. Find the CONTRACT.md scenarios (`C-xx`) the change touches. Those are your tests.

## How to work

- **Test first.** Write the failing test, named with its scenario ID (`it("C-34 keeps the session on invalid_target", ...)`), run it, and see it fail. Then fix. A bug fix ships with a test that fails without it.
- **One concern per PR.** No drive-by refactors, renames or formatting. Note anything else you notice under **Follow-ups** in the PR.
- **Keep the public API stable** (`src/index.ts`) unless the issue says otherwise. Document any change in README and CHANGELOG.
- **Fail closed.** An unexpected response, a missing claim or an unknown state is an error with a CONTRACT §10 code. It is never treated as success and never silently ignored. No empty `catch`.
- **Never weaken a test to make it pass:** no deleting it, no `.skip`/`.only`, no looser assertion, no swallowed error. If a test is wrong, say so in the PR and fix it as its own change.
- **TypeScript:** `strict` stays on. No `any`, `as any`, non-null `!`, `as unknown as`, `@ts-ignore`/`@ts-expect-error`. Narrow `unknown` with type guards at every boundary: fetch responses, storage reads, `postMessage`, URLs.
- Network calls: always a timeout (`AbortSignal.timeout`), `redirect: "manual"` for anything that carries a token or secret, and the injected `fetch`.
- Docs: when behavior changes, update README.md, and DESIGN.md if a decision changed, in the same PR.

## Hard stops: ask the owner first

- Any new runtime dependency, or a change to `jose`'s major version.
- Choosing or changing a signing or hashing algorithm, a key type, or a crypto library, or writing JWS/JWT crypto by hand. Use `jose` (JS) or the platform keystore (native).
- Changing a rule in CONTRACT.md. Open a separate PR that only changes CONTRACT.md.
- Publishing to npm, Maven or SPM, tagging a release, or changing repository settings or secrets.
- Committing to `main` directly, force-pushing a shared branch, or merging your own PR.

## Write as if this repository were public

The SDKs are private for now and will be open-sourced. Everything committed, and every issue and PR, must be safe to publish:

- Don't paste private Sigilen server code, internal file paths, tenant names, real client ids, tokens, or customer data into code, tests, issues or PRs.
- Use the fake issuer in tests (`https://acme.sigilen.example`).
- While the repository is private, track security issues as ordinary issues with the `security` label. Before it goes public, review those issues, and from then on report vulnerabilities privately as SECURITY.md describes.

## Platform: browser core (this repository)

- Runs in browsers. Node is only for tests and builds. Use Web APIs only (`fetch`, WebCrypto, `URL`, Web Locks, `BroadcastChannel`, `history`). No Node built-ins in `src/`. The entry `src/server.ts` runs on servers (Node.js and Workers) and keeps to the same Web APIs. The browser entry never imports it.
- Storage: memory by default. With no `tokenCache`, the refresh token stays in the Web Worker from `src/refresh-vault.ts` and is omitted from `getTokens()`, the session, and the cache. `sessionStorage` only through the explicit `sessionTokenCache()`, which turns the worker off. Never `localStorage`, never cookies (CONTRACT §7). `destroy()` terminates the worker.
- Cross-tab work uses `navigator.locks`, with the in-process queue as a fallback, and re-reads the token cache inside the lock (CONTRACT §5.1).
- Every `addEventListener` and channel opened by the client is released by `destroy()`.
- Browser-only behavior (locks, broadcast, history, redirects) also needs a Playwright test once issue #8 lands.

### Platform notes for the other SDK repositories (each copies its part into its own AGENTS.md)

- **React adapter (`sigilen-react`):**
  - Depends on `@sigilen/auth` as a package.
  - `useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot)`.
  - The provider never puts tokens in context or state.
  - Hooks return grant handles, not token strings.
  - Server render shows `loading` (C-71).
  - Tests use React Testing Library.
- **Android (`sigilen-android`):**
  - Kotlin, coroutines.
  - Custom Tabs for sign-in (no WebView); App Links redirect.
  - Tokens encrypted with a Keystore AES-GCM key and excluded from backup.
  - A process-wide `Mutex` plus a file lock for multi-process refresh.
  - `StateFlow` session.
  - No tokens in Logcat.
  - Verify with `./gradlew lint test` and an instrumented test for the redirect.
- **iOS (`sigilen-ios`):**
  - Swift concurrency (an `actor` serializes refresh).
  - `ASWebAuthenticationSession`; Universal Links redirect.
  - Keychain `AfterFirstUnlockThisDeviceOnly`.
  - Secure Enclave DPoP key.
  - App-group coordination when extensions share the session.
  - No tokens in `os_log`.
  - Verify with `swift test` or `xcodebuild test`.

## Definition of done

A PR is ready only when every box is true. The PR template repeats this list.

- [ ] Linked issue; its blockers are merged.
- [ ] Failing test first; test names carry the `C-xx` IDs; the PR lists the IDs covered.
- [ ] `npm test`, `npm run typecheck` and `npm run build` pass, with the output pasted in the PR.
- [ ] No token, code, verifier or key in logs, errors, snapshots or test snapshots (C-60).
- [ ] Samples still build, and are updated if the public API changed.
- [ ] README, DESIGN.md and CHANGELOG updated if behavior or the API changed. The "Tracked in" cell in CONTRACT §12 is cleared when a scenario now conforms.
- [ ] No new runtime dependency; no CONTRACT.md change in this PR (unless that is the whole PR).
- [ ] PR body sections: **Changed** (each file, why) · **Verified** (commands and results) · **Not verified** (and why) · **Follow-ups**.
