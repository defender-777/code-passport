import { randomBytes } from "node:crypto";

/**
 * Generates a cryptographically secure CSP nonce for webview scripts.
 * The same value is used in the Content-Security-Policy script-src
 * directive and on the script element itself.
 */
export function generateNonce(byteLength = 16): string {
  return randomBytes(byteLength).toString("base64");
}
