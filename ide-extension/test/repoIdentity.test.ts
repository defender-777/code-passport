import { describe, expect, it } from "vitest";

import {
  parseRepositoryIdentifier,
  sanitizeRemoteUrl,
} from "../src/core/repoIdentity";

describe("repository identity", () => {
  it("parses common git remote URL formats", () => {
    expect(parseRepositoryIdentifier("https://github.com/acme/passport.git", "repo")).toBe(
      "acme/passport",
    );
    expect(parseRepositoryIdentifier("git@github.com:acme/passport.git", "repo")).toBe(
      "acme/passport",
    );
    expect(parseRepositoryIdentifier("ssh://git@github.com/acme/passport.git", "repo")).toBe(
      "acme/passport",
    );
    expect(parseRepositoryIdentifier("https://github.com/acme/passport", "repo")).toBe(
      "acme/passport",
    );
  });

  it("never keeps credentials from remote URLs", () => {
    const sanitized = sanitizeRemoteUrl(
      "https://user:ghp_secret@github.com/acme/passport.git",
    );
    expect(sanitized).toBe("https://github.com/acme/passport.git");
    expect(sanitized).not.toContain("ghp_secret");
    expect(
      parseRepositoryIdentifier(
        "https://x-access-token:secret@github.com/acme/passport.git",
        "repo",
      ),
    ).toBe("acme/passport");
  });

  it("falls back to the workspace folder name without a remote", () => {
    expect(parseRepositoryIdentifier(null, "code-passport")).toBe("code-passport");
    expect(parseRepositoryIdentifier("", "My Project")).toBe("My-Project");
    expect(parseRepositoryIdentifier("not a url", "")).toBe("unknown-repository");
  });

  it("uses the host-style path for single-segment remotes", () => {
    expect(parseRepositoryIdentifier("git@example.com:passport.git", "local")).toBe(
      "local/passport",
    );
  });
});
