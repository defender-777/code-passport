const assert = require("node:assert/strict");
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
];

async function waitFor(predicate, timeoutMs = 15000) {
  const startedAt = Date.now();
  while (Date.now() - startedAt < timeoutMs) {
    if (predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error("Timed out waiting for Code Passport extension activation");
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

  // The host process must be able to reach the real FastAPI process started by CI.
  const response = await fetch(`${apiBaseUrl}/health`);
  assert.equal(response.status, 200, "FastAPI health endpoint should be reachable");
  const envelope = await response.json();
  assert.equal(envelope.data.status, "ok");
  assert.equal(envelope.data.database, "ok");
}

module.exports = { run };
