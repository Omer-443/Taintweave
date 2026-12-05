---
name: release-check
description: "Verifies npm package readiness via typecheck, build, test suite, and npm pack dry-run before publishing. Do not use during routine feature edits."
---
# Pre-Publish npm Verification
1. Run `npm run typecheck && npm run build && npm test`.
2. Run `npm pack --dry-run` and inspect the tarball file list.
3. Abort if `.env`, `fixtures/`, `src/`, or `.agents/` appear in the publishable tarball.
4. Verify CLI execution on a clean temp directory via `node ./dist/cli.js scan ./fixtures/smoke`.