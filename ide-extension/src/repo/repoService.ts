import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { isAbsolute, join, relative, resolve } from "node:path";
import { promisify } from "node:util";
import * as vscode from "vscode";

import { isExcluded } from "../core/exclusion";
import { hashFileIfSmall } from "../core/hash";
import {
  parseRepositoryIdentifier,
  sanitizeRemoteUrl,
} from "../core/repoIdentity";
import {
  ParsedStatusLine,
  diffWorkingTreeSnapshots,
  parseGitStatusPorcelain,
  summarizeKinds,
} from "../core/snapshot";
import { FileChange, RepoInfo, SnapshotEntry } from "../core/types";
import { Logger } from "../logging/output";

const execFileAsync = promisify(execFile);

export class GitCommandError extends Error {
  constructor(
    message: string,
    readonly command: string[],
  ) {
    super(message);
    this.name = "GitCommandError";
  }
}

export class RepoService {
  constructor(private readonly logger: Logger) {}

  async runGit(args: string[], cwd: string): Promise<string> {
    try {
      const { stdout } = await execFileAsync("git", args, {
        cwd,
        encoding: "utf8",
        timeout: 20_000,
        maxBuffer: 20 * 1024 * 1024,
        windowsHide: true,
      });
      return stdout;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      throw new GitCommandError(message, args);
    }
  }

  findGitRootSync(startPath: string): string | null {
    let current = resolve(startPath);
    for (let depth = 0; depth < 64; depth += 1) {
      if (existsSync(join(current, ".git"))) {
        return current;
      }
      const parent = resolve(current, "..");
      if (parent === current) {
        return null;
      }
      current = parent;
    }
    return null;
  }

  async resolveRepositoryRoot(folderPath: string): Promise<string | null> {
    const candidate = this.findGitRootSync(folderPath);
    if (!candidate) {
      return null;
    }
    try {
      const topLevel = (await this.runGit(["rev-parse", "--show-toplevel"], candidate)).trim();
      return topLevel || candidate;
    } catch {
      return candidate;
    }
  }

  async getBranchAndHead(root: string): Promise<{ branch: string; headSha: string | null }> {
    let branch = "detached";
    try {
      const rawBranch = (await this.runGit(["rev-parse", "--abbrev-ref", "HEAD"], root)).trim();
      branch = rawBranch === "HEAD" || rawBranch === "" ? "detached" : rawBranch;
    } catch {
      branch = "detached";
    }
    let headSha: string | null = null;
    try {
      const sha = (await this.runGit(["rev-parse", "HEAD"], root)).trim();
      if (/^[a-f0-9]{40}([a-f0-9]{24})?$/i.test(sha)) {
        headSha = sha.toLowerCase();
      }
    } catch {
      headSha = null;
    }
    return { branch, headSha };
  }

  async getRemoteUrl(root: string): Promise<string | null> {
    try {
      const remote = (await this.runGit(["remote", "get-url", "origin"], root)).trim();
      if (!remote) {
        return null;
      }
      return sanitizeRemoteUrl(remote);
    } catch {
      return null;
    }
  }

  async getStatusEntries(root: string): Promise<ParsedStatusLine[]> {
    try {
      const output = await this.runGit(
        ["status", "--porcelain=v1", "-z", "--untracked-files=all"],
        root,
      );
      return parseGitStatusPorcelain(output);
    } catch (error) {
      this.logger.warn("Could not read git working tree status", error);
      return [];
    }
  }

  async detectRepository(customExcludedPaths: string[] = []): Promise<RepoInfo | null> {
    const folders = vscode.workspace.workspaceFolders ?? [];
    for (const folder of folders) {
      const root = await this.resolveRepositoryRoot(folder.uri.fsPath);
      if (!root) {
        continue;
      }
      try {
        const { branch, headSha } = await this.getBranchAndHead(root);
        const remoteUrl = await this.getRemoteUrl(root);
        const name = root.split(/[\\/]/).filter(Boolean).pop() ?? folder.name;
        const identifier = parseRepositoryIdentifier(remoteUrl, name);
        const entries = (await this.getStatusEntries(root)).filter(
          (entry) => !isExcluded(entry.path, customExcludedPaths),
        );
        const summary = summarizeKinds(
          entries.map((entry) => ({ path: entry.path, kind: entry.kind })),
        );
        return {
          name,
          root,
          identifier,
          branch,
          headSha,
          remoteUrl,
          dirtyCount: entries.length,
          changeSummary: summary,
        };
      } catch (error) {
        this.logger.error("Repository detection failed", error);
      }
    }
    return null;
  }
}

export interface TrackerOptions {
  getHashFileContents: () => boolean;
  getExcludedPatterns: () => string[];
  logger: Logger;
}

export class FileActivityTracker {
  private previousSnapshot = new Map<string, SnapshotEntry>();

  constructor(
    private readonly repoService: RepoService,
    private readonly options: TrackerOptions,
  ) {}

  reset(): void {
    this.previousSnapshot = new Map();
  }

  async captureSnapshot(root: string): Promise<Map<string, SnapshotEntry>> {
    const excluded = this.options.getExcludedPatterns();
    const hashEnabled = this.options.getHashFileContents();
    const entries = await this.repoService.getStatusEntries(root);
    const snapshot = new Map<string, SnapshotEntry>();
    for (const entry of entries) {
      if (isExcluded(entry.path, excluded)) {
        continue;
      }
      if (
        entry.previousPath &&
        isExcluded(entry.previousPath, excluded)
      ) {
        continue;
      }
      let sha256: string | undefined;
      if (hashEnabled && entry.kind !== "deleted") {
        sha256 = await this.hashRelativePath(root, entry.path);
      }
      snapshot.set(entry.path, {
        path: entry.path,
        kind: entry.kind,
        previousPath: entry.previousPath,
        sha256,
      });
    }
    return snapshot;
  }

  private async hashRelativePath(root: string, relativePath: string): Promise<string | undefined> {
    const resolvedRoot = resolve(root);
    const candidate = resolve(resolvedRoot, relativePath);
    const rel = relative(resolvedRoot, candidate);
    if (!rel || rel.startsWith("..") || isAbsolute(rel)) {
      return undefined;
    }
    return hashFileIfSmall(candidate, { root: resolvedRoot });
  }

  async establishBaseline(root: string): Promise<void> {
    this.previousSnapshot = await this.captureSnapshot(root);
  }

  async collectChanges(root: string): Promise<FileChange[]> {
    const next = await this.captureSnapshot(root);
    const resolvedRoot = resolve(root);
    const changes = diffWorkingTreeSnapshots(this.previousSnapshot, next, {
      fileExists: (relativePath) => {
        const candidate = resolve(resolvedRoot, relativePath);
        const rel = relative(resolvedRoot, candidate);
        if (!rel || rel.startsWith("..") || isAbsolute(rel)) {
          return false;
        }
        return existsSync(candidate);
      },
    });
    this.previousSnapshot = next;
    return changes;
  }
}
