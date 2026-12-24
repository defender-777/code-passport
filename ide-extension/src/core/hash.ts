import { constants, promises as fs } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { createHash } from "node:crypto";

export const MAX_HASH_BYTES = 2 * 1024 * 1024;

export function sha256Hex(input: Buffer | Uint8Array | string): string {
  const hash = createHash("sha256");
  if (typeof input === "string") {
    hash.update(input, "utf8");
  } else {
    hash.update(input);
  }
  return hash.digest("hex");
}

export interface HashFileOptions {
  root?: string;
  maxBytes?: number;
}

function isWithinRoot(root: string, candidate: string): boolean {
  const rel = relative(root, candidate);
  return rel !== "" && rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

async function containsSymlink(root: string, relativePath: string): Promise<boolean> {
  const parts = relativePath.split(/[\\/]+/).filter(Boolean);
  let current = root;
  for (let index = 0; index < parts.length; index += 1) {
    current = resolve(current, parts[index]);
    let stats;
    try {
      stats = await fs.lstat(current);
    } catch {
      return true;
    }
    if (stats.isSymbolicLink()) {
      return true;
    }
    if (index < parts.length - 1 && !stats.isDirectory()) {
      return true;
    }
  }
  return false;
}

/**
 * Hashes a regular file up to maxBytes without following symbolic links.
 * When `root` is provided, the resolved path must stay inside that root.
 * Opens the file once and reads from the same handle to avoid TOCTOU races.
 */
export async function hashFileIfSmall(
  absolutePath: string,
  options: HashFileOptions = {},
): Promise<string | undefined> {
  const maxBytes = options.maxBytes ?? MAX_HASH_BYTES;
  try {
    const candidate = resolve(absolutePath);
    let target = candidate;
    if (options.root !== undefined) {
      const root = resolve(options.root);
      if (!isWithinRoot(root, candidate)) {
        return undefined;
      }
      const realRoot = await fs.realpath(root);
      const relativePath = relative(root, candidate);
      if (relativePath === "" || relativePath.startsWith("..")) {
        return undefined;
      }
      if (await containsSymlink(realRoot, relativePath)) {
        return undefined;
      }
      target = await fs.realpath(resolve(realRoot, relativePath));
      if (!isWithinRoot(realRoot, target)) {
        return undefined;
      }
    } else {
      const stats = await fs.lstat(candidate);
      if (stats.isSymbolicLink() || !stats.isFile()) {
        return undefined;
      }
    }
    const noFollow =
      typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0;
    const handle = await fs.open(target, constants.O_RDONLY | noFollow);
    try {
      const stats = await handle.stat();
      if (!stats.isFile() || stats.size > maxBytes) {
        return undefined;
      }
      const buffer = await handle.readFile();
      if (buffer.length > maxBytes) {
        return undefined;
      }
      return sha256Hex(buffer);
    } finally {
      await handle.close();
    }
  } catch {
    return undefined;
  }
}
