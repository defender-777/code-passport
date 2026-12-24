export const DEFAULT_EXCLUDED_DIRECTORY_NAMES: ReadonlySet<string> = new Set([
  ".git",
  "node_modules",
  "bower_components",
  "dist",
  "build",
  "out",
  "coverage",
  ".next",
  ".nuxt",
  ".output",
  ".parcel-cache",
  ".turbo",
  "target",
  "vendor",
  "__pycache__",
  ".venv",
  "venv",
  ".pytest_cache",
  ".mypy_cache",
  ".ruff_cache",
  ".tox",
  ".cache",
  ".gradle",
  ".terraform",
  ".serverless",
  ".idea",
  ".aws",
  ".ssh",
  "credentials",
  "secrets",
  ".kube",
  ".gnupg",
]);

export const DEFAULT_EXCLUDED_BASENAME_PATTERNS: readonly string[] = [
  ".env",
  ".env.*",
  "*.env",
  ".envrc",
  "*.pem",
  "*.key",
  "*.p12",
  "*.pfx",
  "*.jks",
  "*.keystore",
  "*.ppk",
  "*.kdbx",
  "*.gpg",
  "*.asc",
  "id_rsa*",
  "id_ed25519*",
  "id_ecdsa*",
  "id_dsa*",
  ".npmrc",
  ".netrc",
  ".git-credentials",
  ".htpasswd",
  "credentials*",
  "secrets*",
  "*.secret",
  "*.secrets",
  "*.token",
  "service-account*.json",
];

function escapeRegExp(value: string): string {
  return value.replace(/[.+^${}()|[\]\\]/g, "\\$&");
}

export function globToRegExp(pattern: string): RegExp {
  let regex = "";
  for (let index = 0; index < pattern.length; index += 1) {
    const char = pattern[index];
    if (char === "*") {
      if (pattern[index + 1] === "*") {
        if (pattern[index + 2] === "/") {
          regex += "(?:.*/)?";
          index += 2;
        } else {
          regex += ".*";
          index += 1;
        }
      } else {
        regex += "[^/]*";
      }
    } else if (char === "?") {
      regex += "[^/]";
    } else {
      regex += escapeRegExp(char);
    }
  }
  return new RegExp(`^${regex}$`, "i");
}

export function normalizeRelativePath(rawPath: string): string {
  return rawPath
    .replace(/\\/g, "/")
    .replace(/^\.\//, "")
    .replace(/^\/+/, "")
    .replace(/\/+$/, "");
}

interface CompiledPatterns {
  basename: RegExp[];
  fullPath: RegExp[];
}

function compilePatterns(patterns: readonly string[]): CompiledPatterns {
  const basename: RegExp[] = [];
  const fullPath: RegExp[] = [];
  for (const raw of patterns) {
    const pattern = normalizeRelativePath(raw.trim());
    if (!pattern) {
      continue;
    }
    if (pattern.includes("/")) {
      fullPath.push(globToRegExp(pattern));
    } else {
      basename.push(globToRegExp(pattern));
    }
  }
  return { basename, fullPath };
}

const DEFAULT_BASENAME_REGEXPS = compilePatterns(
  DEFAULT_EXCLUDED_BASENAME_PATTERNS,
).basename;

export interface ExclusionResult {
  excluded: boolean;
  reason?: string;
}

export function evaluateExclusion(
  rawPath: string,
  customPatterns: readonly string[] = [],
): ExclusionResult {
  const normalized = normalizeRelativePath(rawPath);
  if (!normalized) {
    return { excluded: true, reason: "empty path" };
  }
  const segments = normalized.split("/");
  const basename = segments[segments.length - 1];
  for (const segment of segments) {
    if (DEFAULT_EXCLUDED_DIRECTORY_NAMES.has(segment.toLowerCase())) {
      return { excluded: true, reason: `excluded directory: ${segment}` };
    }
  }
  for (const pattern of DEFAULT_BASENAME_REGEXPS) {
    if (pattern.test(basename)) {
      return { excluded: true, reason: "built-in sensitive file pattern" };
    }
  }
  const custom = compilePatterns(customPatterns);
  for (const pattern of custom.fullPath) {
    if (pattern.test(normalized)) {
      return { excluded: true, reason: "user-configured excluded path" };
    }
  }
  for (const pattern of custom.basename) {
    if (
      pattern.test(basename) ||
      segments.some((segment) => pattern.test(segment))
    ) {
      return { excluded: true, reason: "user-configured excluded path" };
    }
  }
  return { excluded: false };
}

export function isExcluded(
  relativePath: string,
  customPatterns: readonly string[] = [],
): boolean {
  return evaluateExclusion(relativePath, customPatterns).excluded;
}

export function defaultExcludedPatternCount(customPatterns: readonly string[]): number {
  return (
    DEFAULT_EXCLUDED_DIRECTORY_NAMES.size +
    DEFAULT_EXCLUDED_BASENAME_PATTERNS.length +
    customPatterns.length
  );
}
