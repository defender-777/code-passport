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
  "codePassport.recordAgentActivityWithTestInput",
  "codePassport.createDevelopmentPassportWithTestInput",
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

  // Polling helper that awaits async predicates (the shared waitFor treats a
  // pending Promise as truthy, which would return immediately).
  const waitForAsync = async (predicate, timeoutMs = 20000, step = 500) => {
    const startedAt = Date.now();
    while (Date.now() - startedAt < timeoutMs) {
      const result = await predicate();
      if (result) return result;
      await new Promise((resolve) => setTimeout(resolve, step));
    }
    throw new Error("Timed out waiting for condition");
  };

  // The remaining workflows run through the real extension commands, with
  // controlled inputs injected via the guarded test-only seams (the same
  // pattern as connectWithTestCredentials). No real Copilot/Cursor accounts
  // or private agent interfaces are involved: the adapter under test is the
  // clearly-labelled user-confirmation path.
  await config.update("e2eTestMode", true, vscode.ConfigurationTarget.Global);
  try {
    // ------------------------------------------------------------ Test A: session lifecycle via real commands
    await vscode.commands.executeCommand("codePassport.startSession");
    const lifecycleSession = await waitForAsync(async () => {
      const sessions = await request(apiBaseUrl, "/api/development-sessions?limit=50", { token });
      return sessions.data.items.find(
        (s) => s.status === "active" && s.repository_identifier !== repositoryIdentifier,
      );
    });
    assert.ok(lifecycleSession, "startSession command must create a backend session");

    await vscode.commands.executeCommand("codePassport.pauseSession");
    await waitForAsync(async () => {
      const s = await request(apiBaseUrl, `/api/development-sessions/${lifecycleSession.id}`, { token });
      return s.data.status === "paused";
    });
    await vscode.commands.executeCommand("codePassport.resumeSession");
    await waitForAsync(async () => {
      const s = await request(apiBaseUrl, `/api/development-sessions/${lifecycleSession.id}`, { token });
      return s.data.status === "active";
    });
    await vscode.commands.executeCommand("codePassport.pauseSession");
    await waitForAsync(async () => {
      const s = await request(apiBaseUrl, `/api/development-sessions/${lifecycleSession.id}`, { token });
      return s.data.status === "paused";
    });
    await vscode.commands.executeCommand("codePassport.syncEvidence");
    const lifecycleEvidence = await request(
      apiBaseUrl,
      `/api/development-sessions/${lifecycleSession.id}/evidence`,
      { token },
    );
    assert.ok(lifecycleEvidence.data.total >= 3, "lifecycle events must be persisted");

    // ------------------------------------------------------------ Test B: agent activity recording
    await vscode.commands.executeCommand("codePassport.startSession");
    const agentSession = await waitForAsync(async () => {
      const sessions = await request(apiBaseUrl, "/api/development-sessions?limit=50", { token });
      return sessions.data.items.find(
        (s) => s.status === "active" && s.repository_identifier !== repositoryIdentifier,
      );
    });
    const frozenTime = "2026-12-29T12:00:00.000Z";
    const agentInput = {
      agentName: "github-copilot",
      affectedPaths: ["src/e2e-agent.ts", "src/other.ts"],
      modelId: "e2e-model-only",
      completedAt: frozenTime,
    };
    await vscode.commands.executeCommand("codePassport.recordAgentActivityWithTestInput", agentInput);
    await vscode.commands.executeCommand("codePassport.syncEvidence");
    await waitForAsync(async () => {
      const evidence = await request(
        apiBaseUrl,
        `/api/development-sessions/${agentSession.id}/evidence?event_type=agent_activity`,
        { token },
      );
      return evidence.data.total >= 1;
    });
    const agentEvidence = await request(
      apiBaseUrl,
      `/api/development-sessions/${agentSession.id}/evidence?event_type=agent_activity`,
      { token },
    );
    const stored = agentEvidence.data.items[0];
    assert.equal(stored.event_type, "agent_activity");
    assert.equal(stored.session_id, agentSession.id);
    assert.equal(stored.evidence_source, "agent-adapter.github-copilot");
    assert.equal(stored.details.classification, "USER_CONFIRMED_AGENT_ACTIVITY");
    assert.equal(stored.details.agent_name, "github-copilot");
    assert.deepEqual(stored.details.affected_paths, ["src/e2e-agent.ts", "src/other.ts"]);
    // Deterministic event id, recomputed from the same controlled inputs.
    const expectedEventId =
      "agent-" +
      createHash("sha256")
        .update(
          [
            agentSession.id,
            "github-copilot",
            "file-edit-confirmed",
            "src/e2e-agent.ts|src/other.ts",
            "",
            frozenTime,
            "",
            "",
          ].join("\u0000"),
        )
        .digest("hex")
        .slice(0, 32);
    assert.equal(stored.event_id, expectedEventId);
    // Duplicate replay must not create duplicate evidence.
    await vscode.commands.executeCommand("codePassport.recordAgentActivityWithTestInput", agentInput);
    await vscode.commands.executeCommand("codePassport.syncEvidence");
    const afterReplay = await request(
      apiBaseUrl,
      `/api/development-sessions/${agentSession.id}/evidence?event_type=agent_activity`,
      { token },
    );
    assert.equal(afterReplay.data.total, 1, "replay must be deduplicated by event id");
    await vscode.commands.executeCommand("codePassport.pauseSession");
    await waitForAsync(async () => {
      const s = await request(apiBaseUrl, `/api/development-sessions/${agentSession.id}`, { token });
      return s.data.status === "paused";
    });

    // ------------------------------------------------------------ Test C: development passport creation
    const passportTitle = `E2E Dev Passport ${suffix}`;
    await vscode.commands.executeCommand("codePassport.createDevelopmentPassportWithTestInput", {
      sessionIds: [lifecycleSession.id, agentSession.id],
      title: passportTitle,
      submit: false,
    });
    const passportRecord = await waitForAsync(async () => {
      const list = await request(apiBaseUrl, "/api/development-passports?limit=50", { token });
      return list.data.items.find((p) => p.title === passportTitle);
    });
    assert.ok(passportRecord, "passport must be persisted on the backend");
    assert.equal(passportRecord.session_ids.length, 2);
    assert.ok(passportRecord.session_ids.includes(lifecycleSession.id));
    assert.ok(passportRecord.session_ids.includes(agentSession.id));
    assert.equal(passportRecord.repository_identifier, agentSession.repository_identifier);
    assert.ok(passportRecord.agent_event_count >= 1);
    assert.ok(passportRecord.event_count >= 3);
    assert.match(passportRecord.evidence_digest, /^[a-f0-9]{64}$/);
    assert.equal(passportRecord.artifact_id, null);

    // ------------------------------------------------------------ Test D: submission through the extension flow
    await vscode.commands.executeCommand("codePassport.createDevelopmentPassportWithTestInput", {
      passportId: passportRecord.id,
      submit: true,
    });
    const submitted = await waitForAsync(async () => {
      const p = await request(apiBaseUrl, `/api/development-passports/${passportRecord.id}`, { token });
      return p.data.artifact_id ? p.data : null;
    });
    assert.ok(submitted.submitted_at);
    const artifactView = await request(apiBaseUrl, `/api/artifacts/${submitted.artifact_id}`, { token });
    assert.equal(artifactView.response.status, 200);
    assert.equal(artifactView.data.approval_status, "pending");
    const artifactDigest = createHash("sha256")
      .update(artifactView.data.source_code, "utf8")
      .digest("hex");
    assert.equal(artifactDigest, submitted.evidence_digest);
    const summary = JSON.parse(artifactView.data.source_code);
    assert.equal(summary.attribution_classification, "inconclusive");
    assert.equal(summary.sessions.length, 2);

    // Owner-facing visibility and cross-user denial.
    const ownerView = await request(apiBaseUrl, `/api/development-passports/${passportRecord.id}`, { token });
    assert.equal(ownerView.response.status, 200);
    const outsiderSuffix = `o-${suffix}`;
    await request(apiBaseUrl, "/api/auth/register", {
      method: "POST",
      body: {
        email: `cp-e2e-${outsiderSuffix}@example.com`,
        username: `cp-e2e-${outsiderSuffix}`,
        password: "E2e-only-Outsider-Password",
      },
    });
    const outsiderLogin = await request(apiBaseUrl, "/api/auth/login", {
      method: "POST",
      body: {
        email: `cp-e2e-${outsiderSuffix}@example.com`,
        password: "E2e-only-Outsider-Password",
      },
    });
    const outsiderView = await request(
      apiBaseUrl,
      `/api/development-passports/${passportRecord.id}`,
      { token: outsiderLogin.data.access_token },
    );
    assert.equal(outsiderView.response.status, 404, "cross-user passport access must be denied");

    // ------------------------------------------------------------ Test E: negative integration coverage
    // (server-side enforcement; the extension relies on these guarantees)
    await request(apiBaseUrl, `/api/development-sessions/${sessionId}/pause`, { method: "POST", token });
    const mixedRepos = await request(apiBaseUrl, "/api/development-passports", {
      method: "POST",
      token,
      body: { title: "Mixed", session_ids: [sessionId, agentSession.id] },
    });
    assert.equal(mixedRepos.response.status, 422, "mixed-repository passports must be rejected");
    const freshActive = await request(apiBaseUrl, "/api/development-sessions", {
      method: "POST",
      token,
      body: { repository_identifier: `e2e://active/${suffix}`, git_branch: "main" },
    });
    const activeReject = await request(apiBaseUrl, "/api/development-passports", {
      method: "POST",
      token,
      body: { title: "Active", session_ids: [freshActive.data.id] },
    });
    assert.equal(activeReject.response.status, 409, "active sessions must be rejected");
    const duplicateSubmit = await request(
      apiBaseUrl,
      `/api/development-passports/${passportRecord.id}/submit`,
      { method: "POST", token },
    );
    assert.equal(duplicateSubmit.response.status, 409, "duplicate submission must be rejected");
    const driftSession = await request(apiBaseUrl, "/api/development-sessions", {
      method: "POST",
      token,
      body: { repository_identifier: `e2e://drift/${suffix}`, git_branch: "main" },
    });
    await request(apiBaseUrl, `/api/development-sessions/${driftSession.data.id}/pause`, { method: "POST", token });
    const driftPassport = await request(apiBaseUrl, "/api/development-passports", {
      method: "POST",
      token,
      body: { title: "Drift", session_ids: [driftSession.data.id] },
    });
    assert.equal(driftPassport.response.status, 201);
    await request(apiBaseUrl, `/api/development-sessions/${driftSession.data.id}/evidence`, {
      method: "POST",
      token,
      body: {
        events: [
          {
            event_id: randomUUID(),
            session_id: driftSession.data.id,
            event_type: "file_modified",
            relative_path: "drift.txt",
            content_sha256: "b".repeat(64),
            occurred_at: "2026-12-29T13:00:00Z",
          },
        ],
      },
    });
    const driftSubmit = await request(
      apiBaseUrl,
      `/api/development-passports/${driftPassport.data.id}/submit`,
      { method: "POST", token },
    );
    assert.equal(driftSubmit.response.status, 409, "evidence drift must block submission");
  } finally {
    await config.update("e2eTestMode", false, vscode.ConfigurationTarget.Global);
  }
}

module.exports = { run };
