const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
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

async function waitFor(predicate, timeoutMs = 15000) {
  const startedAt = Date.now();
  while (Date.now() - startedAt < timeoutMs) {
    if (predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error("Timed out waiting for Code Passport extension activation");
}

async function request(apiBaseUrl, path, { method = "GET", token, body } = {}) {
  const headers = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (token) headers.Authorization = `Bearer ${token}`;
  const response = await fetch(`${apiBaseUrl}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const payload = await response.json();
  return { response, data: payload.data, payload };
}

async function verifyAuthenticatedLifecycle(apiBaseUrl) {
  // A fresh disposable account keeps this scenario isolated and repeatable.
  const suffix = `${Date.now()}-${randomUUID().slice(0, 8)}`;
  const email = `code-passport-e2e-${suffix}@example.com`;
  const username = `cp-e2e-${suffix.replace(/[^a-zA-Z0-9_.-]/g, "-")}`;
  const password = `E2e-only-${randomUUID()}-Password`;

  const unauthenticated = await request(apiBaseUrl, "/api/auth/me");
  assert.equal(unauthenticated.response.status, 401, "profile endpoint must reject unauthenticated requests");

  const registration = await request(apiBaseUrl, "/api/auth/register", {
    method: "POST",
    body: { email, username, password },
  });
  assert.equal(registration.response.status, 201, "test account should be registered");
  assert.equal(registration.data.email, email);

  const login = await request(apiBaseUrl, "/api/auth/login", {
    method: "POST",
    body: { email, password },
  });
  assert.equal(login.response.status, 200, "registered test account should authenticate");
  assert.ok(login.data.access_token, "login must return a bearer token");

  const profile = await request(apiBaseUrl, "/api/auth/me", { token: login.data.access_token });
  assert.equal(profile.response.status, 200);
  assert.equal(profile.data.username, username);

  const repositoryIdentifier = `e2e://extension-host/${suffix}`;
  const created = await request(apiBaseUrl, "/api/development-sessions", {
    method: "POST",
    token: login.data.access_token,
    body: {
      repository_identifier: repositoryIdentifier,
      repository_name: "Code Passport Extension Host E2E",
      git_branch: "e2e/authenticated-lifecycle",
    },
  });
  assert.equal(created.response.status, 201, "authenticated session should be created");
  const sessionId = created.data.id;
  assert.ok(sessionId, "session response must include an id");
  assert.equal(created.data.status, "active");

  const event = {
    event_id: randomUUID(),
    session_id: sessionId,
    repository_identifier: repositoryIdentifier,
    event_type: "session_started",
    relative_path: ".",
    occurred_at: new Date().toISOString(),
    evidence_source: "vscode-extension-e2e",
  };
  const firstUpload = await request(apiBaseUrl, `/api/development-sessions/${sessionId}/evidence`, {
    method: "POST",
    token: login.data.access_token,
    body: { events: [event] },
  });
  assert.equal(firstUpload.response.status, 201, "evidence upload should be accepted");
  assert.equal(firstUpload.data.accepted, 1);
  assert.equal(firstUpload.data.duplicates, 0);
  assert.equal(firstUpload.data.total_events, 1);

  // Retry the identical event ID to prove the backend's idempotency contract.
  const retryUpload = await request(apiBaseUrl, `/api/development-sessions/${sessionId}/evidence`, {
    method: "POST",
    token: login.data.access_token,
    body: { events: [event] },
  });
  assert.equal(retryUpload.response.status, 201);
  assert.equal(retryUpload.data.accepted, 0);
  assert.equal(retryUpload.data.duplicates, 1);
  assert.equal(retryUpload.data.total_events, 1);

  const evidence = await request(apiBaseUrl, `/api/development-sessions/${sessionId}/evidence`, {
    token: login.data.access_token,
  });
  assert.equal(evidence.response.status, 200);
  assert.equal(evidence.data.total, 1);
  assert.equal(evidence.data.items[0].event_id, event.event_id);
  assert.equal(evidence.data.items[0].sequence, 1);
  assert.ok(evidence.data.items[0].event_hash, "accepted evidence must be hash chained");

  const completionPath = `/api/development-sessions/${sessionId}/complete`;
  const completed = await request(apiBaseUrl, completionPath, {
    method: "POST",
    token: login.data.access_token,
    body: {},
  });
  assert.equal(completed.response.status, 200);
  assert.equal(completed.data.status, "completed");

  // Completion is intentionally retry-safe for an offline extension reconnect.
  const completionRetry = await request(apiBaseUrl, completionPath, {
    method: "POST",
    token: login.data.access_token,
    body: {},
  });
  assert.equal(completionRetry.response.status, 200);
  assert.equal(completionRetry.data.status, "completed");
  assert.equal(completionRetry.data.event_count, 1);

  const rejectedLateEvidence = await request(apiBaseUrl, `/api/development-sessions/${sessionId}/evidence`, {
    method: "POST",
    token: login.data.access_token,
    body: {
      events: [{
        ...event,
        event_id: randomUUID(),
        occurred_at: new Date().toISOString(),
      }],
    },
  });
  assert.equal(rejectedLateEvidence.response.status, 409, "completed sessions must reject new evidence");

  const verification = await request(apiBaseUrl, `/api/development-sessions/${sessionId}/verification`, {
    token: login.data.access_token,
  });
  assert.equal(verification.response.status, 200);
  assert.equal(verification.data.attribution, "INCONCLUSIVE");
  assert.equal(verification.data.review_required, true);
  assert.equal(verification.data.signing_allowed, false);
}

async function run() {
  const extension = vscode.extensions.getExtension("code-passport.code-passport");
  assert.ok(extension, "Code Passport extension must be installed in the test host");

  await extension.activate();
  await waitFor(() => extension.isActive);

  const registered = await vscode.commands.getCommands(true);
  for (const command of EXPECTED_COMMANDS) {
    assert.ok(registered.includes(command), `Missing extension command: ${command}`);
  }

  const apiBaseUrl = vscode.workspace.getConfiguration("codePassport").get("apiBaseUrl");
  assert.equal(apiBaseUrl, "http://localhost:8000");

  const health = await request(apiBaseUrl, "/health");
  assert.equal(health.response.status, 200, "FastAPI health endpoint should be reachable");
  assert.equal(health.data.status, "ok");
  assert.equal(health.data.database, "ok");

  await verifyAuthenticatedLifecycle(apiBaseUrl);
}

module.exports = { run };
