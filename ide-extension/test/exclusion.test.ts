import { describe, expect, it } from "vitest";

import {
  defaultExcludedPatternCount,
  evaluateExclusion,
  globToRegExp,
  isExcluded,
  normalizeRelativePath,
} from "../src/core/exclusion";

describe("exclusion rules", () => {
  it("excludes dependencies, git internals, build output and credentials by default", () => {
    for (const path of [
      "node_modules/react/index.js",
      "packages/web/node_modules/pkg/a.ts",
      ".git/config",
      "dist/bundle.js",
      "build/output.js",
      "out/extension.js",
      "coverage/lcov.info",
      ".env",
      "apps/api/.env.local",
      "config/production.env",
      "keys/deploy.pem",
      "certs/private.key",
      "secrets.json",
      "credentials/prod.json",
      "id_rsa",
      "home/.ssh/id_ed25519",
      "src/__pycache__/mod.pyc",
    ]) {
      expect(isExcluded(path), path).toBe(true);
    }
  });

  it("tracks ordinary source files", () => {
    for (const path of [
      "src/index.ts",
      "backend/app/main.py",
      "docs/README.md",
      "src/components/Button.tsx",
      "environment.ts",
      "README.md",
    ]) {
      expect(isExcluded(path), path).toBe(false);
    }
  });

  it("supports user-configured path and basename patterns", () => {
    const custom = ["fixtures/**", "*.generated.ts", "vendor-legacy"];
    expect(isExcluded("fixtures/data.json", custom)).toBe(true);
    expect(isExcluded("src/types.generated.ts", custom)).toBe(true);
    expect(isExcluded("vendor-legacy/lib/index.js", custom)).toBe(true);
    expect(isExcluded("src/fixtures.ts", custom)).toBe(false);
    expect(isExcluded("src/index.ts", custom)).toBe(false);
  });

  it("normalizes paths and combines ** correctly", () => {
    expect(normalizeRelativePath("./src\\main.ts")).toBe("src/main.ts");
    expect(globToRegExp("**/*.log").test("logs/app.log")).toBe(true);
    expect(globToRegExp("**/*.log").test("app.log")).toBe(true);
    expect(globToRegExp("fixtures/**").test("fixtures/a/b.json")).toBe(true);
    expect(globToRegExp("*.key").test("src/private.key")).toBe(false);
  });

  it("reports why a path was excluded and counts built-in patterns", () => {
    expect(evaluateExclusion(".env").reason).toBe("built-in sensitive file pattern");
    expect(evaluateExclusion("node_modules/x.js").reason).toContain("excluded directory");
    expect(defaultExcludedPatternCount(["a", "b"])).toBeGreaterThan(10);
  });
});
