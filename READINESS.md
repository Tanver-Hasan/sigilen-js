# Browser SDK release checks

Status: alpha. A source build is not the public archive. Run `npm ci`, `npm run typecheck`, `npm test`, `npm run build` and `npm run test:package`. The package check compares two builds, restricts files to compiler outputs and public metadata, and imports `@sigilen/auth` and `@sigilen/auth/server` from an isolated install.

The release matrix covers Node 22, 24 and 26 for tooling, the SPA build, and Chromium and WebKit for browser behavior. The client tests isolate the per-tab silent-check marker, not the production cooldown. Test redirects, CORS, logout and storage policies on your actual HTTPS origins.

Before tagging, update the manifest, lockfile, changelog, README and wiki installation URL together. The tag workflow publishes only the verified Node 22 archive and `SHA256SUMS` after the matrix passes. It checks the public download afterwards. Do not replace an existing release.
