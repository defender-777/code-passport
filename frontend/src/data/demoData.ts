export type AuthorshipType = "human" | "ai-assisted" | "ai-autonomous";

export interface DemoModel {
  readonly id: string;
  readonly name: string;
  readonly provider: string;
}

export interface AuthorshipOption {
  readonly id: AuthorshipType;
  readonly title: string;
  readonly description: string;
  readonly icon: string;
}

export interface DemoDashboardStat {
  readonly label: string;
  readonly value: string;
  readonly trend: string;
}

export interface DemoPassportRecord {
  readonly id: string;
  readonly name: string;
  readonly author: string;
  readonly status: "Sample verified" | "Sample pending review";
  readonly timestamp: string;
  readonly model: string;
  readonly hash: string;
}

export const DEMO_MODELS: readonly DemoModel[] = [
  { id: "claude-3.5-sonnet", name: "Claude 3.5 Sonnet", provider: "Anthropic" },
  { id: "gpt-4o", name: "GPT-4o", provider: "OpenAI" },
  { id: "gemini-2.0", name: "Gemini 2.0", provider: "Google" },
];

export const AUTHORSHIP_OPTIONS: readonly AuthorshipOption[] = [
  {
    id: "human",
    title: "Human Only",
    description: "Code written entirely by a human developer.",
    icon: "👤",
  },
  {
    id: "ai-assisted",
    title: "AI-Assisted",
    description: "Human wrote the code with AI assistance and suggestions.",
    icon: "🤝",
  },
  {
    id: "ai-autonomous",
    title: "AI Autonomous",
    description: "Explore the sample-template flow for an AI-authored artifact.",
    icon: "🤖",
  },
];

// Static examples only. No prompt is sent to a model or used to generate these samples.
export const DEMO_CODE_TEMPLATES: Readonly<Record<string, string>> = {
  "claude-3.5-sonnet": `// Static Code Passport demo sample — no AI model was called
function processData(input: string[]): string[] {
  return input
    .filter((item) => item.length > 0)
    .map((item) => item.trim().toUpperCase())
    .sort();
}

export default processData;`,
  "gpt-4o": [
    "// Static Code Passport demo sample — no AI model was called",
    "export async function fetchUserData(userId: string) {",
    "  const response = await fetch(`/api/users/${userId}`);",
    '  if (!response.ok) throw new Error("Failed to fetch");',
    "  return response.json();",
    "}",
    "",
    "export default fetchUserData;",
  ].join("\n"),
  "gemini-2.0": `// Static Code Passport demo sample — no AI model was called
class DataValidator {
  validate(data: unknown): boolean {
    return data != null && typeof data === "object";
  }

  sanitize(input: string): string {
    return input.replace(/[<>]/g, "");
  }
}

export default new DataValidator();`,
};

export const DEMO_DASHBOARD_STATS: readonly DemoDashboardStat[] = [
  {
    label: "Sample Passports",
    value: "1,247",
    trend: "Illustrative count only",
  },
  {
    label: "Sample Verified Artifacts",
    value: "1,195",
    trend: "Illustrative rate: 95.8%",
  },
  {
    label: "Sample AI-Assisted Artifacts",
    value: "687",
    trend: "Illustrative share: 55%",
  },
];

export const DEMO_DASHBOARD_RECORDS: readonly DemoPassportRecord[] = [
  {
    id: "demo-passport-001",
    name: "React Component: UserProfile",
    author: "alice.dev + sample model",
    status: "Sample verified",
    timestamp: "2 hours ago (sample)",
    model: "Sample template: Claude 3.5 Sonnet",
    hash: "Sample only — no hash computed",
  },
  {
    id: "demo-passport-002",
    name: "Python Utility: DataParser",
    author: "bob.dev (sample)",
    status: "Sample verified",
    timestamp: "5 hours ago (sample)",
    model: "Human-only sample",
    hash: "Sample only — no hash computed",
  },
  {
    id: "demo-passport-003",
    name: "SQL Query: Analytics",
    author: "carol.dev + sample model",
    status: "Sample pending review",
    timestamp: "12 hours ago (sample)",
    model: "Sample template: GPT-4o",
    hash: "Sample only — no hash computed",
  },
  {
    id: "demo-passport-004",
    name: "TypeScript Interface",
    author: "dave.dev (sample)",
    status: "Sample verified",
    timestamp: "1 day ago (sample)",
    model: "Human-only sample",
    hash: "Sample only — no hash computed",
  },
];
