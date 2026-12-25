# VS Code Extension Host + FastAPI smoke test

This suite runs inside a real VS Code Extension Host using the published
`@vscode/test-electron` runner. It verifies that Code Passport activates,
registers its user-facing commands, reads its extension configuration, and
can reach a separately running FastAPI process.

## CI contract

The CI job must:

1. Start FastAPI on `http://localhost:8000` with an isolated test database.
2. Wait for `GET /health` to return HTTP 200.
3. Compile the extension.
4. Launch the VS Code Extension Host test runner with this directory as the
   extension test entry point.

The suite intentionally does not create user accounts, persist credentials,
or sign evidence. Authenticated session lifecycle and evidence-chain behavior
remain covered by backend API tests and extension queue unit tests. A later
scenario suite should provision a disposable test user and exercise login,
session creation, evidence upload, retry/idempotency, and completion through
the extension's public commands without weakening production authentication.

Run from `ide-extension` after installing the test runner:

```sh
npx --yes --package @vscode/test-electron@2.5.2 vscode-test \
  --extensionDevelopmentPath=. \
  --extensionTestsPath=./test/e2e/index.js
```
