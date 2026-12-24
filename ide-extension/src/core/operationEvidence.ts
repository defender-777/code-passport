/**
 * Test/build execution evidence helpers.
 *
 * Only operation metadata is recorded: operation type, a sanitized command or
 * task label without sensitive arguments, start/completion timestamps, exit
 * status, success/failure, repository, commit SHA and source. Terminal output,
 * environment variables, secrets and credentials are never captured. Success
 * is only reported when a real zero exit status was observed.
 */

export type OperationType = "test" | "build";
export type OperationSource = "manual-command" | "vscode-task" | "detected-task";

export interface OperationOutcome {
  exitStatus: number | null;
  success: boolean;
}

export interface OperationEvidenceDetails {
  operation_type: OperationType;
  command_label: string;
  task_id?: string;
  started_at: string;
  completed_at: string;
  exit_status: number | null;
  success: boolean;
  source: OperationSource;
}

const SENSITIVE_TOKEN = /(token|secret|password|passwd|pwd|api[-_]?key|apikey|credential|auth|bearer|private[-_]?key)/i;
const URL_LIKE = /^[a-z][a-z0-9+.-]*:\/\//i;
const SAFE_TOKEN = /^[A-Za-z0-9_./:@-]+$/;
const MAX_LABEL_LENGTH = 120;

function tokenizeCommand(command: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let quote: string | null = null;
  for (const char of command.trim()) {
    if (quote) {
      if (char === quote) {
        quote = null;
      }
      current += char;
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      continue;
    }
    if (/\s/.test(char)) {
      if (current) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += char;
  }
  if (current) {
    tokens.push(current);
  }
  return tokens;
}

function isSafeToken(token: string): boolean {
  if (!token || token.length > 60) {
    return false;
  }
  if (token.includes("=")) {
    return false;
  }
  if (URL_LIKE.test(token) || token.includes("://")) {
    return false;
  }
  if (SENSITIVE_TOKEN.test(token)) {
    return false;
  }
  return SAFE_TOKEN.test(token);
}

function basename(value: string): string {
  const parts = value.split(/[\\/]/);
  return parts[parts.length - 1] || value;
}

function truncateLabel(label: string): string {
  if (label.length <= MAX_LABEL_LENGTH) {
    return label;
  }
  return `${label.slice(0, MAX_LABEL_LENGTH - 1)}…`;
}

/**
 * Produces a short, safe command label such as "npm test" or "pytest".
 * Arguments, flags with values, environment assignments, URLs and any token
 * that looks sensitive are stripped rather than recorded.
 */
export function sanitizeCommandLabel(command: string | string[]): string {
  const tokens = Array.isArray(command)
    ? command.filter(Boolean).map(String)
    : tokenizeCommand(command);
  if (tokens.length === 0) {
    return "unknown";
  }
  // Drop leading environment assignments such as FOO=bar or secrets.
  let index = 0;
  while (index < tokens.length && tokens[index].includes("=")) {
    index += 1;
  }
  if (index >= tokens.length) {
    return "unknown";
  }
  const programRaw = basename(tokens[index]);
  const program = isSafeToken(programRaw) ? programRaw : "command";
  const selected = [program];
  let next = index + 1;
  while (next < tokens.length && selected.length < 3) {
    const token = tokens[next];
    if (token.startsWith("-")) {
      // Allow `python -m pytest` style module invocation only.
      if (
        (program === "python" || program === "python3") &&
        token === "-m" &&
        tokens[next + 1] &&
        isSafeToken(basename(tokens[next + 1]))
      ) {
        selected.push("-m", basename(tokens[next + 1]));
        next += 2;
        continue;
      }
      break;
    }
    if (!isSafeToken(token)) {
      break;
    }
    selected.push(token);
    next += 1;
    if (["test", "tests", "build", "lint", "check"].includes(token.toLowerCase())) {
      break;
    }
    if (program === "npm" || program === "yarn" || program === "pnpm" || program === "bun") {
      if (selected.length === 2) {
        continue;
      }
      break;
    }
    break;
  }
  return truncateLabel(selected.join(" "));
}

/**
 * Ensures a VS Code task name is sanitized like a command label.
 * Sensitive flags such as `--token` or `--api-key` are removed together with
 * their following value so credential values never appear in the label.
 */
export function sanitizeTaskLabel(taskName: string): string {
  const cleaned = taskName.replace(/\s+/g, " ").trim();
  if (!cleaned) {
    return "task";
  }
  const parts = cleaned.split(" ");
  const safeParts: string[] = [];
  for (let index = 0; index < parts.length; index += 1) {
    const part = parts[index];
    if (part.startsWith("-") && SENSITIVE_TOKEN.test(part)) {
      const hasInlineValue = part.includes("=");
      if (!hasInlineValue && index + 1 < parts.length) {
        index += 1;
      }
      continue;
    }
    if (isSafeToken(part)) {
      safeParts.push(part);
    }
  }
  const label = safeParts.length ? safeParts.join(" ") : "task";
  return truncateLabel(label);
}

/** Classifies a command or task as test/build evidence, or null if neither. */
export function classifyOperation(
  label: string,
  hinted?: OperationType | null,
): OperationType | null {
  if (hinted === "test" || hinted === "build") {
    return hinted;
  }
  const lower = label.toLowerCase();
  if (/\b(test|tests|testing|spec|vitest|jest|pytest|mocha|ava|cypress|playwright)\b/.test(lower)) {
    return "test";
  }
  if (/\b(build|compile|tsc|webpack|vite|rollup|esbuild|gradle|maven)\b/.test(lower)) {
    return "build";
  }
  return null;
}

/** Real exit status only: a missing/invalid exit status is never success. */
export function deriveOperationOutcome(exitCode: number | null | undefined): OperationOutcome {
  if (typeof exitCode !== "number" || !Number.isInteger(exitCode)) {
    return { exitStatus: null, success: false };
  }
  if (exitCode < -255 || exitCode > 255) {
    return { exitStatus: null, success: false };
  }
  return { exitStatus: exitCode, success: exitCode === 0 };
}

export function buildOperationDetails(input: {
  operationType: OperationType;
  commandLabel: string;
  taskId?: string | null;
  startedAt: Date;
  completedAt: Date;
  exitStatus: number | null;
  source: OperationSource;
}): OperationEvidenceDetails {
  const completedAt =
    input.completedAt.getTime() < input.startedAt.getTime()
      ? input.startedAt
      : input.completedAt;
  const outcome = deriveOperationOutcome(input.exitStatus);
  const details: OperationEvidenceDetails = {
    operation_type: input.operationType,
    command_label: truncateLabel(input.commandLabel.trim() || "unknown"),
    started_at: input.startedAt.toISOString(),
    completed_at: completedAt.toISOString(),
    exit_status: outcome.exitStatus,
    success: outcome.success,
    source: input.source,
  };
  if (input.taskId && input.taskId.trim()) {
    details.task_id = truncateLabel(input.taskId.trim());
  }
  return details;
}

export interface CommandRunnerResult {
  exitCode: number | null;
  error?: string;
}

export type CommandRunner = (
  command: string,
  cwd: string,
  timeoutMs: number,
) => Promise<CommandRunnerResult>;

export interface OperationRecordResult {
  outcome: OperationOutcome;
  timedOut: boolean;
  error: string | null;
}

/** Runs a user-initiated test/build command, discarding all output. */
export async function executeOperation(
  runner: CommandRunner,
  command: string,
  cwd: string,
  timeoutMs = 10 * 60 * 1000,
): Promise<OperationRecordResult> {
  const result = await runner(command, cwd, timeoutMs);
  const outcome = deriveOperationOutcome(result.exitCode);
  const timedOut = result.error === "timeout";
  return {
    outcome,
    timedOut,
    error: result.error ?? null,
  };
}
