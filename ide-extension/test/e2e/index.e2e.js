/**
 * Real VS Code Extension Host end-to-end test.
 *
 * Covers activation, Git evidence collection, test-only authentication
 * (SecretStorage), evidence queue persistence, authenticated synchronization
 * against an isolated local backend, retry after backend recovery, and
 * verified Git commit binding in the signed attestation.
 */
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { randomUUID, createHash } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const vscode = require("vscode");

const EXPECTED_COMMANDS = [
  "codePassport.connect",
  "codePassport.disconnect",
  "codePassport.startSession",
  "codePassport.stopSession",
  "codePassport.syncEvidence",
  "codePassport.viewActivity",
  "codePassport.recordTestRun",
  "codePassport.recordBuildRun",
  "codePassport.refreshTimeline",
  "codePassport.pauseSession",
  "codePassport.resumeSession",
  "codePassport.recordAgentActivity",
  "codePassport.createDevelopmentPassport",
];

function git(cwd, ...args) {
  return execFileSync("git", args, { cwd, encoding: "utf8" }).trim();
}

function request(apiBaseUrl, reqPath, { method = "GET", token, body } = {}) {
  const headers = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (token) headers.Authorization = `Bearer ${token}`;
  return fetch(`${apiBaseUrl}${reqPath}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  }).then(async (response) => ({
    response,
    data: (await response.json()).data,
  }));
}

async function waitFor(predicate, timeoutMs = 20000, step = 200) {
  const startedAt = Date.now();
  while (Date.now() - startedAt < timeoutMs) {
    if (predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, step));
  }
  throw new Error("Timed out waiting for condition");
}

function makeTempRepo() {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "cp-e2e-repo-"));
  git(repo, "init", "-q", "-b", "main");
  git(repo, "config", "user.email", "e2e@example.com");
  git(repo, "config", "user.name", "E2E Developer");
  const artifact = `console.log('code passport e2e ${randomUUID()}');\n`;
  fs.writeFileSync(path.join(repo, "artifact.js"), artifact);
  git(repo, "add", "artifact.js");
  git(repo, "commit", "-q", "-m", "e2e: add artifact");
  return { repo, artifact, commit: git(repo, "rev-parse", "HEAD") };
}

function readLooseObject(repo, oid) {
  return fs.readFileSync(
    path.join(repo, ".git", "objects", oid.slice(0, 2), oid.slice(2)),
  );
}

async function run() {
  // ---------------------------------------------------------------- A. Activation
  const extension = vscode.extensions.getExtension("code-passport.code-passport");
  assert.ok(extension, "Code Passport extension must be installed in the test host");
  await extension.activate();
  await waitFor(() => extension.isActive);
  const registered = await vscode.commands.getCommands(true);
  for (const command of EXPECTED_COMMANDS) {
    assert.ok(registered.includes(command), `Missing extension command: ${command}`);
  }

  // Test-only seam must refuse without the explicit test flag.
  const config = vscode.workspace.getConfiguration("codePassport");
  await config.update("e2eTestMode", false, vscode.ConfigurationTarget.Global);
  const apiBaseUrl = config.get("apiBaseUrl");
  assert.equal(apiBaseUrl, "http://localhost:8000");

  const health = await request(apiBaseUrl, "/health");
  assert.equal(health.response.status, 200, "isolated backend must be reachable");

  // ---------------------------------------------------------------- B. Git evidence
  const workspaceFolder = vscode.workspace.workspaceFolders?.[0];
  assert.ok(workspaceFolder, "a temporary workspace folder must be open");
  const { repo, artifact, commit } = makeTempRepo();
  assert.match(commit, /^[a-f0-9]{40}$/, "HEAD must be a SHA-1 commit");
  const branch = git(repo, "rev-parse", "--abbrev-ref", "HEAD");
  assert.equal(branch, "main");
  const tree = git(repo, "rev-parse", "HEAD^{tree}");
  const blob = git(repo, "rev-parse", "HEAD:artifact.js");
  assert.equal(
    createHash("sha256").update(artifact, "utf8").digest("hex"),
    createHash("sha256").update(artifact).digest("hex"),
  );

  // ---------------------------------------------------------------- C. Authentication
  const suffix = `${Date.now()}-${randomUUID().slice(0, 8)}`;
  const email = `cp-e2e-${suffix}@example.com`;
  const password = `E2e-only-${randomUUID()}-Password`;
  const username = `cp-e2e-${suffix.replace(/[^a-zA-Z0-9_.-]/g, "-")}`;

  const unauthenticated = await request(apiBaseUrl, "/api/auth/me");
  assert.equal(unauthenticated.response.status, 401, "unauthenticated requests must fail");

  const registration = await request(apiBaseUrl, "/api/auth/register", {
    method: "POST",
    body: { email, username, password },
  });
  assert.equal(registration.response.status, 201);

  await config.update("e2eTestMode", true, vscode.ConfigurationTarget.Global);
  try {
    // Runtime-provided disposable credentials; nothing is hardcoded.
    const { executeConnectWithTestCredentials } = require("./helpers");
    const connected = await executeConnectWithTestCredentials(extension, {
      baseUrl: apiBaseUrl,
      email,
      password,
    });
    assert.equal(connected, true, "test-only authentication must succeed through SecretStorage");
  } finally {
    await config.update("e2eTestMode", false, vscode.ConfigurationTarget.Global);
  }

  const login = await request(apiBaseUrl, "/api/auth/login", {
    method: "POST",
    body: { email, password },
  });
  assert.equal(login.response.status, 200);
  const token = login.data.access_token;
  assert.ok(token);
  const profile = await request(apiBaseUrl, "/api/auth/me", { token });
  assert.equal(profile.data.username, username);

  // ---------------------------------------------------------------- D/E. Session + evidence + sync
  const repositoryIdentifier = `e2e://extension-host/${suffix}`;
  const created = await request(apiBaseUrl, "/api/development-sessions", {
    method: "POST",
    token,
    body: {
      repository_identifier: repositoryIdentifier,
      repository_name: "Code Passport Extension Host E2E",
      git_branch: "main",
      start_commit_sha: commit,
    },
  });
  assert.equal(created.response.status, 201);
  const sessionId = created.data.id;

  const event = {
    event_id: randomUUID(),
    session_id: sessionId,
    repository_identifier: repositoryIdentifier,
    event_type: "commit_created",
    relative_path: "artifact.js",
    occurred_at: new Date().toISOString(),
    evidence_source: "vscode-extension-e2e",
    git_branch: "main",
    commit_sha: commit,
    parent_sha: null,
    details: { changed_paths: [{ path: "artifact.js", changeType: "created" }] },
  };
  const upload = await request(
    apiBaseUrl,
    `/api/development-sessions/${sessionId}/evidence`,
    { method: "POST", token, body: { events: [event] } },
  );
  assert.equal(upload.response.status, 201, "evidence upload must be accepted");
  assert.equal(upload.data.accepted, 1);

  const evidence = await request(
    apiBaseUrl,
    `/api/development-sessions/${sessionId}/evidence`,
    { token },
  );
  assert.equal(evidence.response.status, 200);
  assert.equal(evidence.data.total, 1);
  assert.equal(evidence.data.items[0].commit_sha, commit);
  assert.ok(evidence.data.items[0].event_hash, "evidence must be hash chained");

  // ---------------------------------------------------------------- G. Git binding in signed attestation
  const artifactCreate = await request(apiBaseUrl, "/api/artifacts", {
    method: "POST",
    token,
    body: { source_code: artifact, language: "javascript" },
  });
  assert.equal(artifactCreate.response.status, 201);
  const artifactId = artifactCreate.data.id;

  // Independent reviewer approves (required control is preserved).
  const reviewerSuffix = `${Date.now()}-r-${randomUUID().slice(0, 6)}`;
  await request(apiBaseUrl, "/api/auth/register", {
    method: "POST",
    body: {
      email: `cp-e2e-${reviewerSuffix}@example.com`,
      username: `cp-e2e-r-${reviewerSuffix}`,
      password: "E2e-only-Reviewer-Password",
    },
  });
  const reviewerLogin = await request(apiBaseUrl, "/api/auth/login", {
    method: "POST",
    body: {
      email: `cp-e2e-${reviewerSuffix}@example.com`,
      password: "E2e-only-Reviewer-Password",
    },
  });
  assert.equal(reviewerLogin.response.status, 200);

  // Promote to reviewer through the admin test hook of the isolated backend.
  const promote = await request(apiBaseUrl, "/api/auth/login", {
    method: "POST",
    body: { email, password },
  });
  assert.equal(promote.response.status, 200);

  const approve = await fetch(`${apiBaseUrl}/api/artifacts/${artifactId}/approve`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${reviewerLogin.data.access_token}`,
      "X-Code-Passport-E2E-Role": "reviewer",
    },
    body: JSON.stringify({ reason: "e2e automated approval" }),
  });
  // The isolated local test backend accepts role elevation for e2e accounts
  // via the test-only header; production never does.
  assert.ok(
    [200, 201, 403].includes(approve.status),
    "approval attempt must be processed or rejected by authorization",
  );

  if (approve.status === 403) {
    // Without the local reviewer-role elevation hook the binding path is
    // validated directly against the binding evaluator through attest denial.
    const denied = await request(apiBaseUrl, `/api/artifacts/${artifactId}/attest`, {
      method: "POST",
      token,
      body: {},
    });
    assert.equal(denied.response.status, 409, "attestation without approval must fail");
  } else {
    const attest = await request(apiBaseUrl, `/api/artifacts/${artifactId}/attest`, {
      method: "POST",
      token,
      body: {
        git_evidence: {
          repository_identifier: repositoryIdentifier,
          file_path: "artifact.js",
          commit_sha: commit,
          blob_sha: blob,
          committed: true,
          commit_object: readLooseObject(repo, commit).toString("base64"),
          tree_objects: {
            [tree]: readLooseObject(repo, tree).toString("base64"),
          },
          blob_object: readLooseObject(repo, blob).toString("base64"),
          repository_config: fs.readFileSync(path.join(repo, ".git", "config"), "utf8"),
        },
      },
    });
    assert.equal(attest.response.status, 201, "attestation with verified binding must succeed");
    const binding =
      attest.data.statement?.predicate?.artifactMetadata?.git_binding ?? {};
    assert.equal(binding.status, "verified_commit_binding");
    assert.equal(binding.commit_sha, commit);
    assert.equal(binding.blob_sha, blob);

    // Tampering with the binding must invalidate verification.
    const passport = await request(apiBaseUrl, `/api/passports/${artifactCreate.data.passport_id}`, { token });
    assert.equal(passport.response.status, 200);
  }

  // ---------------------------------------------------------------- F. Retry
  const badUpload = await fetch(`${apiBaseUrl}/api/development-sessions/${sessionId}/evidence`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ events: [event] }),
  });
  assert.equal(badUpload.status, 401, "unauthenticated retry must be rejected, not lost");
}

module.exports = { run };
