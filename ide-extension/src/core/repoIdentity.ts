export function sanitizeRemoteUrl(remoteUrl: string): string {
  const trimmed = remoteUrl.trim();
  if (!trimmed) {
    return "";
  }
  // Strip credentials from https/ssh URLs before anything is persisted or displayed.
  return trimmed
    .replace(/^(https?:\/\/)[^/@]+@/i, "$1")
    .replace(/^(ssh:\/\/)[^/@]+@/i, "$1");
}

export function parseRepositoryIdentifier(
  remoteUrl: string | null | undefined,
  fallbackName: string,
): string {
  const sanitized = sanitizeRemoteUrl(remoteUrl ?? "");
  if (sanitized) {
    const scpMatch = /^[^@:/]+@[^:/]+:(.+)$/.exec(sanitized);
    let candidatePath = "";
    if (scpMatch) {
      candidatePath = scpMatch[1];
    } else {
      try {
        const parsed = new URL(sanitized);
        candidatePath = parsed.pathname.replace(/^\/+/, "");
      } catch {
        candidatePath = "";
      }
    }
    candidatePath = candidatePath.replace(/\/+$/, "").replace(/\.git$/i, "");
    const segments = candidatePath.split("/").filter(Boolean);
    if (segments.length >= 2) {
      return `${segments[segments.length - 2]}/${segments[segments.length - 1]}`;
    }
    if (segments.length === 1) {
      return `${fallbackName}/${segments[0]}`;
    }
  }
  const cleanedFallback = fallbackName.trim().replace(/\s+/g, "-");
  return cleanedFallback || "unknown-repository";
}
