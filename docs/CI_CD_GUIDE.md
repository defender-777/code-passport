# Code Passport CI/CD Guide

## Architecture

The repository contains root Python agent/crypto/MCP modules, an independent FastAPI service under `backend/`, and a Next.js/TypeScript frontend under `frontend/`. The `CI` workflow runs the existing root and backend tests in one Python 3.11 environment, compiles Python modules, imports both sides, and checks expected API route registration. This is import/startup validation only: the backend documentation describes signing and generation as explicit integration points, so the pipeline does not claim that the FastAPI service currently invokes the root crypto or agent services.

All GitHub Actions are pinned to verified full commit SHAs with release comments; refresh those pins deliberately when upgrading actions. The Python jobs install the committed `requirements-ci.lock` with hash verification and wheels only, so the CI environment is reproducible and does not build Python packages from source.

The pipeline is split into stable required-check candidates:

- **Tests and integration validation**: installs the combined Python 3.11 hash lock with `--require-hashes` and `--only-binary :all:`, compiles Python modules, validates imports and routes, runs all pytest tests, and uploads a JUnit report.
- **Code quality**: runs Ruff's repository-wide baseline rules and checks formatting for changed Python files. Existing untouched files have pre-existing formatting and broader Ruff findings; this gate avoids unrelated repository-wide reformatting while enforcing the chosen rules on the maintained baseline and any changed Python files.
- **Dependency, SAST, and secret scanning**: audits the installed hash-locked Python environment with `pip-audit`, runs Bandit at medium/high severity as a blocking gate, uploads its JSON report, and scans full Git history with Gitleaks.
- **CodeQL**: performs GitHub's extended Python and JavaScript/TypeScript security queries and publishes findings to the repository's Security/Code scanning views.
- **Frontend quality, build, and dependency audit**: performs a clean `npm ci --ignore-scripts`, runs the frontend linter and TypeScript compiler in no-emit mode, builds the production app, and runs a full `npm audit` that blocks any reported advisory. Disabling lifecycle scripts prevents dependency installation hooks from running in CI. The frontend has no test framework configured, so no synthetic test suite is added.

There is no Dockerfile or container build configuration in the inspected repository. No image is introduced by this change; a container strategy should be designed only when there is a deployment target and runtime requirement to support.

## Workflow triggers

Both workflows run on every branch push and on pull requests targeting `main`. CodeQL also runs weekly (Monday at 03:23 UTC). Concurrent runs for the same ref are cancelled when a newer run supersedes them. Workflows do not publish packages or container images and do not deploy.

## GitHub secrets and permissions

No user-configured GitHub secrets are required for the current checks. Tests use mocks/local SQLite and do not need OpenRouter or Rekor credentials. Gitleaks receives the automatically provided `GITHUB_TOKEN`; it is not a manually configured secret. The CodeQL and security jobs declare the minimal `security-events: write` permission needed to publish scan results. Do not add production credentials to Actions unless a future workflow explicitly needs them; use repository/environment secrets and least privilege if that changes.

## Local development and test commands

From the repository root, using Python 3.11 or newer:

```bash
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt -r backend/requirements-dev.txt
PYTHONPATH=backend python -m pytest -q tests backend/tests
python -m compileall -q agent crypto mcp-server backend/app backend/migrations
ruff check .
```

For a CI-identical Python 3.11 environment, install the committed lock before running the test commands:

```bash
python -m pip install --disable-pip-version-check --only-binary :all: --require-hashes -r requirements-ci.lock
PYTHONPATH=backend python -m pytest -q tests backend/tests
ruff check .
```

When changing either Python requirements manifest, refresh the generated Python 3.11 lock with pip-tools 7.7.0 and review the resulting dependency upgrades:

```bash
python -m pip install pip-tools==7.7.0
pip-compile --generate-hashes --allow-unsafe --no-strip-extras --output-file requirements-ci.lock requirements-dev.txt backend/requirements-dev.txt
```

From `frontend/`, run the frontend checks with:

```bash
npm ci --ignore-scripts
./node_modules/.bin/tsc --noEmit
npm audit --audit-level=high
```

To check formatting for a changed Python file before committing:

```bash
ruff format --check path/to/changed_file.py
```

Apply formatting to that file with `ruff format path/to/changed_file.py`. The complete historical tree is not yet uniformly formatted, so avoid reformatting unrelated files as part of feature work.

## Security scanning

Run the dependency audit locally with:

```bash
python -m pip install --only-binary :all: --require-hashes -r requirements-ci.lock
pip-audit --progress-spinner off
```

Audit frontend dependencies from `frontend/`:

```bash
npm audit --audit-level=high
```

Generate the full Bandit JSON report locally; CI fails only when it finds a medium- or high-severity issue, while low-severity findings remain visible for review:

```bash
bandit -r agent crypto mcp-server backend/app --exit-zero -f json -o bandit-report.json
```

The current baseline has two low-severity findings (B110 and B112); these are reported but are not blocking. Review the report before deciding whether a finding is actionable; do not add broad suppressions.

Gitleaks runs in CI against repository history. Install the Gitleaks CLI from its official release and run `gitleaks detect --source . --redact` locally before opening a PR. `.gitleaksignore` contains only two exact historical fingerprints verified as a commented PEM template and a synthetic risky-code test fixture; it does not disable any rule or file path. Never put real API keys, private keys, or credentials in test fixtures, logs, or commits. If a secret is detected, revoke/rotate it first, remove it from the working tree and Git history according to repository policy, and confirm the replacement is stored only in an approved secret manager. Do not assume that deleting the latest copy makes an exposed credential safe.

CodeQL alerts are reviewed in GitHub's **Security → Code scanning** view. Fix confirmed exploitable issues and document intentional false positives using the repository's review process; do not suppress alerts broadly.

## Pull request validation

Open a PR against `main`. The test, quality, security, and CodeQL checks provide separate results; test and Bandit reports are retained as workflow artifacts for 14 days. A failed test should be reproduced locally with the commands above. A `pip-audit` failure should be resolved by upgrading or constraining the affected dependency to a fixed version and rerunning the audit. For a Gitleaks finding, first determine whether the value is a real credential; if it is, revoke it immediately before any history cleanup. For CodeQL findings, inspect the data flow and affected code path rather than suppressing the alert by default.

## Branch protection recommendations

Repository administrators may configure (but this workflow does not change) branch protection or a ruleset for `main` to:

1. Require a pull request before merging, with at least one independent review appropriate to project policy.
2. Require the passing **Tests and integration validation**, **Code quality**, **Dependency, SAST, and secret scanning**, and **Frontend quality, build, and dependency audit** checks; also require CodeQL when its check is available in the repository's check list.
3. Require branches to be up to date before merging if the team wants the checks to include the latest target-branch state.
4. Restrict force pushes and branch deletion, and dismiss stale approvals after material changes if appropriate.

Check names are set in the workflow job `name` fields above; select the exact names GitHub displays for this repository when configuring the ruleset.

## Troubleshooting and known limitations

- **Backend import errors**: run tests from the repository root with `PYTHONPATH=backend`; the backend has its own `app` package and tests use an in-memory SQLite database.
- **Dependency audit failures**: update the appropriate root or backend manifest, regenerate `requirements-ci.lock` as documented above, and verify that the locked environment is free of the reported advisory before opening a PR.
- **Vulnerable runner tooling**: the development manifest requires `setuptools>=84.1` because the hosted Python image may contain an older setuptools release; the hash-locked install upgrades that copy before `pip-audit` scans the environment. Do not lower the floor without re-running the audit against the runner image.
- **Frontend audit**: full `npm audit` now reports zero vulnerabilities after updating the ESLint toolchain and React type declarations. The current Next 15-compatible ESLint 9 release is marked unsupported by npm, and `next lint` prints a deprecation warning; schedule a coordinated Next 16/ESLint 10 migration rather than forcing an unsupported peer combination in this stabilization change.
- **Bandit failure**: inspect the uploaded JSON report or rerun Bandit with a lower severity threshold to see informational findings. Add narrowly scoped suppressions only with an explanation when a finding is demonstrably safe.
- **Gitleaks/CodeQL failures**: handle actual credential exposure or security findings before merge; avoid printing secret values in CI logs.
- **Formatting failure**: format only the changed file(s) with Ruff, rather than reformatting the existing tree wholesale.
- **No Docker check**: the repository has no Dockerfile/Containerfile. Add image-build and health-check validation only alongside an explicitly designed image and documented runtime contract.
- **Frontend lint/build**: CI now runs the frontend linter, TypeScript check, and production build in addition to the full npm audit. The first Next lint run adds the standard `noEmit` and `isolatedModules` compiler settings to `frontend/tsconfig.json`; those settings are committed so subsequent runs are stable. No dedicated frontend unit or browser-test framework is configured yet.
- **Python type checking**: the Python repository has no type-checker configuration. A local mypy assessment produced 11 existing type errors across `crypto/rekor.py`, `backend/app/schemas.py`, `backend/app/api/routes.py`, and `mcp-server/server.py`, so CI does not add a permanently failing Python type gate. Establish and resolve a reviewed baseline before enabling mypy.
- **Python lock maintenance**: development manifests retain version ranges for day-to-day use, but CI installs exact versions and hashes from `requirements-ci.lock`. Regenerate and review that lock whenever a requirements manifest changes; otherwise CI will continue using the previously committed dependency set.

## Future deployment components

The frontend is checked in a separate Node job with a committed lockfile, lint, TypeScript validation, a production build, and a full npm audit; installation scripts are disabled during CI install. Review any new dependency that requires lifecycle scripts before deciding whether to allow a narrowly scoped script. Add a dedicated unit/browser-test framework only with an agreed test strategy; keep those tools independent from Python jobs. When a deployment target is selected, add environment-protected deployment jobs triggered only from reviewed main-branch changes or releases, keep credentials in environment-scoped secrets, require approvals for production, and build/publish a container only after adding and validating a maintained Dockerfile. Never add automatic publishing or deployment without an explicit operational requirement.
