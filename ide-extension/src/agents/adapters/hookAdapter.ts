import { existsSync } from "node:fs";
import path from "node:path";

import {
  configHasHookCommand,
  hookScriptPath,
  JsonlSpoolReader,
  mergeHookConfig,
  readJsonConfig,
  spoolPath,
  writeHookScript,
} from "../hookSpool";
import type {
  AgentActivityInput,
  AgentAdapter,
  AgentAdapterContext,
  AgentCapabilityDeclaration,
  AgentDetectionResult,
  AgentHookSetupResult,
  AgentIntegrationHealth,
} from "../types";

export interface HookSpoolAdapterConfig {
  declaration: AgentCapabilityDeclaration;
  scriptName: string;
  spoolFile: string;
  hookCommand: string;
  script: string;
  configRelativePath: string;
  readyDetail: string;
  needsSetupDetail: string;
  missingDetail: string;
  workspaceRoot?: string | null;
  detect: (workspaceRoot: string | null) => Promise<AgentDetectionResult>;
  hookAdditions: () => Record<string, Array<Record<string, unknown>>>;
  parseRecord: (
    record: Record<string, unknown>,
    workspaceRoot: string,
  ) => AgentActivityInput | null;
}

/** Shared lifecycle/status plumbing for documented hook-based agents. */
export class HookSpoolAdapter implements AgentAdapter {
  readonly declaration: AgentCapabilityDeclaration;
  private workspaceRoot: string | null = null;
  private reader?: JsonlSpoolReader;

  constructor(private readonly config: HookSpoolAdapterConfig) {
    this.declaration = config.declaration;
    this.workspaceRoot = config.workspaceRoot ?? null;
  }

  detect(): Promise<AgentDetectionResult> {
    return this.config.detect(this.workspaceRoot);
  }

  initialize(context: AgentAdapterContext): void {
    this.workspaceRoot = context.workspaceRoot;
    this.reader = this.workspaceRoot
      ? new JsonlSpoolReader(spoolPath(this.workspaceRoot, this.config.spoolFile))
      : undefined;
  }

  async poll(): Promise<AgentActivityInput[]> {
    if (!this.workspaceRoot || !this.reader) {
      return [];
    }
    const records = await this.reader.readNew();
    const inputs: AgentActivityInput[] = [];
    for (const record of records) {
      try {
        const input = this.config.parseRecord(record, this.workspaceRoot);
        if (input) {
          inputs.push(input);
        }
      } catch {
        // A malformed hook record must not block the rest of the spool.
      }
    }
    return inputs;
  }

  async health(): Promise<AgentIntegrationHealth> {
    const detection = await this.detect();
    if (!detection.detected) {
      return { status: "unavailable", detail: this.config.missingDetail };
    }
    if (!this.workspaceRoot) {
      return { status: "needs_setup", detail: "Open a repository workspace to configure hooks" };
    }
    const config = await readJsonConfig(
      path.join(this.workspaceRoot, this.config.configRelativePath),
    );
    const configured =
      configHasHookCommand(config, this.config.hookCommand) &&
      existsSync(hookScriptPath(this.workspaceRoot, this.config.scriptName));
    return configured
      ? { status: "ready", detail: this.config.readyDetail }
      : { status: "needs_setup", detail: this.config.needsSetupDetail };
  }

  async installHooks(workspaceRoot: string): Promise<AgentHookSetupResult> {
    const scriptPath = await writeHookScript(
      workspaceRoot,
      this.config.scriptName,
      this.config.script,
    );
    const configPath = path.join(workspaceRoot, this.config.configRelativePath);
    await mergeHookConfig(configPath, this.config.hookAdditions());
    this.initialize({ workspaceRoot });
    return {
      configured: true,
      configPath,
      scriptPath,
      detail: `Hooks configured in ${configPath}`,
    };
  }

  dispose(): void {
    this.reader?.reset();
  }
}
