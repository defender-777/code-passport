import { createHash } from "node:crypto";
import { promises as fs } from "node:fs";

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

export async function hashFileIfSmall(
  absolutePath: string,
  maxBytes: number = MAX_HASH_BYTES,
): Promise<string | undefined> {
  try {
    const stats = await fs.stat(absolutePath);
    if (!stats.isFile() || stats.size > maxBytes) {
      return undefined;
    }
    const buffer = await fs.readFile(absolutePath);
    return sha256Hex(buffer);
  } catch {
    return undefined;
  }
}
