const path = require("node:path");
const { runTests } = require("@vscode/test-electron");

async function main() {
  await runTests({
    extensionDevelopmentPath: path.resolve(__dirname, "../.."),
    extensionTestsPath: path.resolve(__dirname, "index.js"),
  });
}

main().catch((error) => {
  console.error("VS Code Extension Host smoke test failed:", error);
  process.exitCode = 1;
});
