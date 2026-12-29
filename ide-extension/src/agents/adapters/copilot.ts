import { createConfirmedActivityAdapter } from "./confirmedActivityAdapter";

/**
 * GitHub Copilot adapter.
 *
 * GitHub Copilot does not expose an authorized per-edit event API to
 * third-party extensions, so this adapter never claims direct observation.
 * Copilot-related evidence is collected only when the developer explicitly
 * confirms it through the Code Passport command; everything else stays
 * classified as unattributed editor file activity.
 */
export const CopilotAdapter = createConfirmedActivityAdapter({
  extensionId: "GitHub.copilot",
  agentName: "github-copilot",
  detectionUnavailableDetail: "GitHub Copilot extension is not installed",
  limitations: [
    "GitHub Copilot exposes no authorized per-edit event API to third-party extensions",
    "Copilot edits are recorded only when the developer explicitly confirms them via the Code Passport command",
    "unconfirmed Copilot activity remains classified as EDITOR_FILE_ACTIVITY, never as Copilot authorship",
    "prompt and response content is never collected; at most developer-supplied sha-256 hashes",
  ],
});
