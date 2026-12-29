import { createConfirmedActivityAdapter } from "./confirmedActivityAdapter";

/**
 * Continue adapter.
 *
 * Continue's local extension surfaces chat UI but no authorized per-edit
 * event stream for third-party extensions. Evidence is therefore limited to
 * developer-confirmed activity, exactly like the Copilot adapter.
 */
export const ContinueAdapter = createConfirmedActivityAdapter({
  extensionId: "Continue.continue",
  agentName: "continue",
  detectionUnavailableDetail: "Continue extension is not installed",
  limitations: [
    "Continue exposes no authorized per-edit event API to third-party extensions",
    "Continue edits are recorded only when the developer explicitly confirms them via the Code Passport command",
    "unconfirmed Continue activity remains classified as EDITOR_FILE_ACTIVITY",
    "prompt and response content is never collected",
  ],
});
