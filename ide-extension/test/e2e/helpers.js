/**
 * Helper for the Extension Host E2E test: drives the test-only authentication
 * seam through a real VS Code command so the exercise runs through the same
 * registration path production uses.
 */
const assert = require("node:assert/strict");
const vscode = require("vscode");

async function executeConnectWithTestCredentials(extension, credentials) {
  assert.ok(credentials && credentials.baseUrl && credentials.email && credentials.password,
    "runtime-provided disposable credentials are required");
  return vscode.commands.executeCommand(
    "codePassport.connectWithTestCredentials",
    credentials,
  );
}

module.exports = { executeConnectWithTestCredentials };
