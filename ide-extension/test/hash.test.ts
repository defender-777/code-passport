import { createHash } from "node:crypto";
import { promises as fs } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { hashFileIfSmall, sha256Hex } from "../src/core/hash";

async function makeWorkspace(): Promise<{ root: string; outside: string }> {
  const workspace = await fs.mkdtemp(join(tmpdir(), "code-passport-hash-"));
  const root = join(workspace, "repo");
  const outside = join(workspace, "outside");
  await fs.mkdir(root);
  await fs.mkdir(outside);
  return { root, outside };
}

describe("symlink-safe file hashing", () => {
  it("hashes regular files inside the repository root", async () => {
    const { root } = await makeWorkspace();
    const content = "export const value = 42;\n";
    const file = join(root, "src.ts");
    await fs.writeFile(file, content);
    const expected = createHash("sha256").update(content).digest("hex");
    expect(await hashFileIfSmall(file, { root })).toBe(expected);
    expect(sha256Hex(content)).toBe(expected);
  });

  it("refuses to hash a symlink pointing outside the root", async () => {
    const { root, outside } = await makeWorkspace();
    const secret = join(outside, "secret.txt");
    await fs.writeFile(secret, "outside secret");
    const link = join(root, "link.txt");
    await fs.symlink(secret, link);
    expect(await hashFileIfSmall(link, { root })).toBeUndefined();
  });

  it("never follows symlinks even when they point inside the root", async () => {
    const { root } = await makeWorkspace();
    const target = join(root, "target.txt");
    await fs.writeFile(target, "inside target");
    const link = join(root, "link.txt");
    await fs.symlink(target, link);
    expect(await hashFileIfSmall(link, { root })).toBeUndefined();
    expect(await hashFileIfSmall(target, { root })).toBeDefined();
  });

  it("rejects directory symlinks and traversal outside the root", async () => {
    const { root, outside } = await makeWorkspace();
    await fs.writeFile(join(outside, "escape.txt"), "escaped");
    await fs.symlink(outside, join(root, "linked-dir"));
    expect(
      await hashFileIfSmall(join(root, "linked-dir", "escape.txt"), { root }),
    ).toBeUndefined();
    expect(await hashFileIfSmall(join(root, "..", "outside", "escape.txt"), { root })).toBeUndefined();
    expect(await hashFileIfSmall(join(root, "../outside/escape.txt"), { root })).toBeUndefined();
    expect(await hashFileIfSmall(outside, { root })).toBeUndefined();
  });

  it("skips files above the size limit or missing files", async () => {
    const { root } = await makeWorkspace();
    const file = join(root, "large.bin");
    await fs.writeFile(file, Buffer.alloc(200, 1));
    expect(await hashFileIfSmall(file, { root, maxBytes: 100 })).toBeUndefined();
    expect(await hashFileIfSmall(join(root, "missing.ts"), { root })).toBeUndefined();
  });
});
