import * as vscode from "vscode";

export interface ExtensionConfig {
  apiBaseUrl: string;
  excludedPaths: string[];
  syncIntervalSeconds: number;
  hashFileContents: boolean;
  captureSourceContent: boolean;
  e2eTestMode: boolean;
  testCommand: string;
  buildCommand: string;
}

export function readConfig(): ExtensionConfig {
  const config = vscode.workspace.getConfiguration("codePassport");
  const apiBaseUrl =
    config.get<string>("apiBaseUrl", "http://localhost:8000").trim() ||
    "http://localhost:8000";
  const excludedPaths = config
    .get<string[]>("excludedPaths", [])
    .map((item) => item.trim())
    .filter(Boolean);
  const syncIntervalSeconds = Math.max(
    10,
    config.get<number>("syncIntervalSeconds", 60),
  );
  return {
    apiBaseUrl: apiBaseUrl.replace(/\/+$/, ""),
    excludedPaths,
    syncIntervalSeconds,
    hashFileContents: config.get<boolean>("hashFileContents", true),
    captureSourceContent: config.get<boolean>("captureSourceContent", false),
    e2eTestMode: config.get<boolean>("e2eTestMode", false),
    testCommand: (config.get<string>("testCommand", "") ?? "").trim(),
    buildCommand: (config.get<string>("buildCommand", "") ?? "").trim(),
  };
}
