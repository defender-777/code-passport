export class BackendUrlError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BackendUrlError";
  }
}

function isLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "localhost" || host === "::1") {
    return true;
  }
  const ipv4 = host.split(".");
  if (ipv4.length === 4 && ipv4[0] === "127") {
    return ipv4.every((part) => {
      if (!/^\d{1,3}$/.test(part)) {
        return false;
      }
      const value = Number(part);
      return value >= 0 && value <= 255;
    });
  }
  return false;
}

/**
 * Validates and normalizes a Code Passport backend base URL.
 *
 * - HTTPS is required for remote hosts.
 * - HTTP is permitted only for localhost and loopback addresses.
 * - Embedded URL credentials are rejected.
 */
export function normalizeBackendBaseUrl(input: string): string {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new BackendUrlError("Enter the Code Passport backend URL");
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new BackendUrlError("Enter a valid http:// or https:// URL");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new BackendUrlError("The backend URL must use https:// (http:// only for localhost)");
  }
  if (url.username !== "" || url.password !== "") {
    throw new BackendUrlError("The backend URL must not include embedded credentials");
  }
  if (url.protocol === "http:" && !isLoopbackHost(url.hostname)) {
    throw new BackendUrlError(
      "Use https:// for a remote backend; http:// is only allowed for localhost/loopback",
    );
  }
  if (!url.hostname) {
    throw new BackendUrlError("The backend URL must include a hostname");
  }
  if (url.search !== "" || url.hash !== "") {
    throw new BackendUrlError("The backend URL must not include a query string or fragment");
  }
  const path = url.pathname.replace(/\/+$/, "");
  const base = `${url.protocol}//${url.host}${path}`;
  return base.replace(/\/+$/, "");
}

export function validateBackendBaseUrl(input: string): string | undefined {
  try {
    normalizeBackendBaseUrl(input);
    return undefined;
  } catch (error) {
    return error instanceof Error ? error.message : "Invalid backend URL";
  }
}
