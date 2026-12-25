# VS Code Extension Host + FastAPI authenticated lifecycle test

This suite runs inside a real VS Code Extension Host using the
published `@vscode/test-electron` runner. It verifies extension activation,
command registration, configuration, and connectivity to a separately
running FastAPI process. It then exercises the backend's authenticated
development-session lifecycle from the Extension Host process.

## Lifecycle coverage

The test provisions a disposable account in the isolated CI database and
checks:

1. Unauthenticated profile access is rejected.
2. Account registration, login, bearer-token profile access.
3. Authenticated development-session creation.
4. Evidence upload and server-side hash-chain sequencing.
5. Retrying the exact same event is idempotent (accepted remains one,
   duplicate count increments, total event count does not).
6. Session completion is retry-safe.
7. Evidence submitted after completion is rejected.
8. The verification report remains `INCONCLUSIVE`, requires human review,
   and does not authorize signing.

The test does not write credentials to extension secret storage or automate
the interactive Connect input boxes. It validates the authenticated backend
contract from a real Extension Host process; the extension's persistent
queue/retry mechanics remain covered by focused queue tests. A future test
should drive the extension's actual command-to-queue-to-sync path with a
testable authentication-input seam.

## CI contract

The CI job must:

1. Start FastAPI on `http://localhost:8000` with an isolated test database
   and test-only authentication secret.
2. Wait for `GET /health` to return HTTP 200.
3. Compile the extension and run its unit tests.
4. Launch the VS Code Extension Host test runner with this directory as the
   extension test entry point.

Run from `ide-extension` after installing the test runner:

```sh
npm install --no-save --package-lock=false --ignore-scripts --no-audit --no-fund @vscode/test-electron@2.5.2
xvfb-run -a node ./test/e2e/run.js
```
