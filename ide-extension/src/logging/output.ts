import * as vscode from "vscode";

export class Logger implements vscode.Disposable {
  private readonly channel: vscode.OutputChannel;

  constructor(name = "Code Passport") {
    this.channel = vscode.window.createOutputChannel(name);
  }

  private write(level: string, message: string, error?: unknown): void {
    const timestamp = new Date().toISOString();
    const detail =
      error instanceof Error
        ? ` ${error.name}: ${error.message}`
        : error !== undefined
          ? ` ${String(error)}`
          : "";
    this.channel.appendLine(`[${timestamp}] [${level}] ${message}${detail}`);
  }

  info(message: string): void {
    this.write("INFO", message);
    console.log(`[Code Passport] ${message}`);
  }

  warn(message: string, error?: unknown): void {
    this.write("WARN", message, error);
    console.warn(`[Code Passport] ${message}`, error ?? "");
  }

  error(message: string, error?: unknown): void {
    this.write("ERROR", message, error);
    console.error(`[Code Passport] ${message}`, error ?? "");
  }

  show(): void {
    this.channel.show(true);
  }

  dispose(): void {
    this.channel.dispose();
  }
}
