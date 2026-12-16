"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { AlertCircle, ArrowRight, Copy, ShieldCheck, Zap } from "lucide-react";
import Navigation from "@/components/Navigation";
import { createArtifact, getPassport, type ApiPassport } from "@/lib/api";
import {
  AUTHORSHIP_OPTIONS,
  DEMO_CODE_TEMPLATES,
  DEMO_MODELS,
  type AuthorshipType,
} from "@/data/demoData";

type WorkflowStep = "authorship" | "code" | "output" | "approval" | "passport";
type ApprovalAction = "approve" | "reject";

const workflowSteps: readonly { readonly id: WorkflowStep; readonly label: string }[] = [
  { id: "authorship", label: "Authorship" },
  { id: "code", label: "Code" },
  { id: "output", label: "Output" },
  { id: "approval", label: "Approval" },
  { id: "passport", label: "Preview" },
];

const getAuthorDisplayName = (authorship: AuthorshipType | null): string => {
  if (authorship === "ai-autonomous") return "Declared AI-autonomous (demo)";
  if (authorship === "ai-assisted") return "Declared AI-assisted (demo)";
  return "Declared human-only (demo)";
};

const getStepProgressClassName = (index: number, currentStepIndex: number): string => {
  if (index === currentStepIndex) return "bg-primary";
  if (index < currentStepIndex) return "bg-success";
  return "bg-dark-border";
};

export default function Workspace() {
  const [step, setStep] = useState<WorkflowStep>("authorship");
  const [authorship, setAuthorship] = useState<AuthorshipType | null>(null);
  const [prompt, setPrompt] = useState("");
  const [code, setCode] = useState("");
  const [language, setLanguage] = useState("text");
  const [model, setModel] = useState(DEMO_MODELS[0].id);
  const [isGenerating, setIsGenerating] = useState(false);
  const [generatedCode, setGeneratedCode] = useState("");
  const [qualityConfirmed, setQualityConfirmed] = useState(false);
  const [demoAcknowledged, setDemoAcknowledged] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [copyMessage, setCopyMessage] = useState<string | null>(null);
  const [isSaving, setIsSaving] = useState(false);
  const [savedPassport, setSavedPassport] = useState<ApiPassport | null>(null);
  const generationTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (generationTimer.current) clearTimeout(generationTimer.current);
    };
  }, []);

  const selectedModel = DEMO_MODELS.find((item) => item.id === model);
  const modelDisplayName = selectedModel?.name ?? "Sample template";
  const authorDisplayName = getAuthorDisplayName(authorship);

  const handleGenerateSample = (): void => {
    if (!prompt.trim()) {
      setErrorMessage("Enter a demo note before continuing.");
      return;
    }
    if (generationTimer.current) return;

    setErrorMessage(null);
    setCopyMessage(null);
    setIsGenerating(true);
    generationTimer.current = setTimeout(() => {
      const template = DEMO_CODE_TEMPLATES[model];
      generationTimer.current = null;
      setIsGenerating(false);

      if (!template) {
        setErrorMessage("The selected sample template is unavailable. Choose another template and retry.");
        return;
      }

      setGeneratedCode(template);
      setStep("output");
    }, 400);
  };

  const handleContinue = (): void => {
    setErrorMessage(null);
    setCopyMessage(null);

    if (authorship === "ai-autonomous") {
      handleGenerateSample();
      return;
    }

    if (!code.trim()) {
      setErrorMessage("Enter code before continuing.");
      return;
    }

    setGeneratedCode(code);
    setStep("output");
  };

  const handleApprovalAction = async (action: ApprovalAction): Promise<void> => {
    setErrorMessage(null);

    if (action === "reject") {
      setQualityConfirmed(false);
      setDemoAcknowledged(false);
      setGeneratedCode("");
      setStep("code");
      return;
    }

    if (!qualityConfirmed || !demoAcknowledged || !authorship) {
      setErrorMessage("Confirm both review statements before submitting the artifact.");
      return;
    }

    setIsSaving(true);
    try {
      const created = await createArtifact({
        source_code: generatedCode,
        language,
        authorship_type:
          authorship === "human"
            ? "human_only"
            : authorship === "ai-assisted"
              ? "ai_assisted"
              : "ai_autonomous",
        human_author: null,
        // The autonomous option currently uses a local sample template, not an AI provider.
        ai_model: null,
      });
      const passport = await getPassport(created.passport_id);
      setSavedPassport(passport);
      setStep("passport");
    } catch (error) {
      setErrorMessage(error instanceof Error ? error.message : "Unable to save this artifact.");
    } finally {
      setIsSaving(false);
    }
  };

  const copyToClipboard = async (): Promise<void> => {
    setCopyMessage(null);
    try {
      if (!navigator.clipboard?.writeText) {
        throw new Error("Clipboard access is not available in this browser.");
      }
      await navigator.clipboard.writeText(generatedCode);
      setCopyMessage("Sample code copied to the clipboard.");
    } catch {
      setCopyMessage("Clipboard access was unavailable or denied. Select and copy the code manually.");
    }
  };

  const inputValue = authorship === "ai-autonomous" ? prompt : code;
  const inputLabel = authorship === "ai-autonomous" ? "Demo note (not processed)" : "Code sample";
  const inputHelp =
    authorship === "ai-autonomous"
      ? "This note is kept in page state. The selected code is a local sample template; no AI model is called."
      : "Code is kept in this page until you submit it to the backend for persistent artifact storage.";
  const inputHasValue = inputValue.trim().length > 0;
  const continueDisabled = !inputHasValue || isGenerating;
  const currentStepIndex = workflowSteps.findIndex((item) => item.id === step);

  return (
    <main className="min-h-screen bg-dark-bg">
      <Navigation />

      <div className="mx-auto max-w-7xl px-4 py-12 sm:px-6 lg:px-8">
        <div className="mb-4 rounded-lg border border-warning/30 bg-warning/5 p-4 text-sm text-gray-200" role="note">
          <strong className="text-warning">Backend-connected prototype:</strong> submitted code is stored by the FastAPI backend and receives a persistent passport ID and SHA-256 content digest. AI generation, authenticated approval, signing, and Rekor publication are not enabled.
        </div>

        {errorMessage && (
          <p className="mb-6 flex items-start gap-2 rounded border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-200" role="alert">
            <AlertCircle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0" />
            {errorMessage}
          </p>
        )}

        <nav aria-label="Demo workflow progress" className="mb-12 flex justify-between">
          {workflowSteps.map((item, index) => (
            <div className="flex-1 px-1 text-center" key={item.id}>
              <div
                aria-current={step === item.id ? "step" : undefined}
                className={`mb-2 h-1 rounded ${getStepProgressClassName(index, currentStepIndex)}`}
              />
              <span className={`text-xs ${step === item.id ? "text-primary" : "text-gray-500"}`}>
                {item.label}
              </span>
            </div>
          ))}
        </nav>

        {step === "authorship" && (
          <section aria-labelledby="authorship-title">
            <h1 className="mb-2" id="authorship-title">Select a Declared Authorship Type</h1>
            <p className="mb-8 text-gray-400">
              Choose the authorship type to declare for the backend artifact record. This declaration is user-provided and is not independently verified.
            </p>
            <div className="grid gap-6 md:grid-cols-3">
              {AUTHORSHIP_OPTIONS.map((option) => (
                <button
                  aria-pressed={authorship === option.id}
                  className={`card cursor-pointer border-2 text-center transition-colors ${
                    authorship === option.id
                      ? "border-primary bg-primary/5"
                      : "border-dark-border hover:border-primary/50"
                  }`}
                  key={option.id}
                  onClick={() => {
                    setAuthorship(option.id);
                    setErrorMessage(null);
                    setStep("code");
                  }}
                  type="button"
                >
                  <span aria-hidden="true" className="mb-4 block text-4xl">{option.icon}</span>
                  <span className="mb-2 block text-xl font-semibold">{option.title}</span>
                  <span className="block text-sm text-gray-400">{option.description}</span>
                </button>
              ))}
            </div>
          </section>
        )}

        {step === "code" && authorship && (
          <section aria-labelledby="code-title">
            <h1 className="mb-2" id="code-title">
              {authorship === "ai-autonomous" ? "Explore a Sample Template" : "Submit a Code Sample"}
            </h1>
            <p className="mb-6 text-gray-400">
              {authorship === "ai-autonomous"
                ? "Choose a display label and enter a note to step through the demo. The note does not affect the template."
                : "Paste code to review it, then submit it to the backend for persistent storage."}
            </p>

            {authorship === "ai-autonomous" && (
              <div className="mb-6 max-w-xl">
                <label className="mb-3 block text-sm font-medium" htmlFor="sample-template-select">
                  Sample template label
                </label>
                <select
                  className="select"
                  disabled={isGenerating}
                  id="sample-template-select"
                  onChange={(event) => setModel(event.target.value)}
                  value={model}
                >
                  {DEMO_MODELS.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.name} — display label only
                    </option>
                  ))}
                </select>
                <p className="mt-2 text-xs text-gray-400" id="sample-template-help">
                  Provider names are illustrative labels; no provider is contacted.
                </p>
              </div>
            )}

            <label className="mb-3 block text-sm font-medium" htmlFor="code-input">
              {inputLabel}
            </label>
            <textarea
              aria-describedby={
                authorship === "ai-autonomous"
                  ? "code-input-help sample-template-help"
                  : "code-input-help"
              }
              className="textarea mb-2 h-64"
              disabled={isGenerating}
              id="code-input"
              onChange={(event) => {
                if (authorship === "ai-autonomous") setPrompt(event.target.value);
                else setCode(event.target.value);
              }}
              placeholder={
                authorship === "ai-autonomous"
                  ? "Enter a demo note (not sent to an AI model)..."
                  : "Paste your code sample here..."
              }
              required
              value={inputValue}
            />
            <p className="mb-6 text-xs text-gray-400" id="code-input-help">{inputHelp}</p>

            <div className="mb-6 max-w-sm">
              <label className="mb-2 block text-sm font-medium" htmlFor="artifact-language">Artifact language</label>
              <select className="select" id="artifact-language" onChange={(event) => setLanguage(event.target.value)} value={language}>
                {["text", "python", "javascript", "typescript", "java", "c", "cpp", "sql", "other"].map((item) => <option key={item} value={item}>{item}</option>)}
              </select>
            </div>

            <div className="flex flex-wrap gap-4">
              <button
                className="btn btn-secondary"
                disabled={isGenerating}
                onClick={() => {
                  setErrorMessage(null);
                  setStep("authorship");
                }}
                type="button"
              >
                Back
              </button>
              <button
                className="btn btn-primary flex-1 disabled:cursor-not-allowed disabled:opacity-50"
                disabled={continueDisabled}
                onClick={handleContinue}
                type="button"
              >
                {isGenerating ? "Loading sample…" : "Continue to review"}
                {!isGenerating && <ArrowRight aria-hidden="true" className="ml-2 inline h-4 w-4" />}
              </button>
            </div>
          </section>
        )}

        {step === "output" && (
          <section aria-labelledby="output-title">
            <h1 className="mb-2" id="output-title">Code Sample Review</h1>
            <p className="mb-6 text-sm text-warning">
              Review the code before submitting it to the backend. No AI model call or cryptographic attestation is performed.
            </p>
            <div className="grid gap-6 lg:grid-cols-2">
              <div className="card flex flex-col overflow-hidden p-0">
                <div className="flex items-center justify-between border-b border-dark-border bg-dark-bg px-6 py-4">
                  <span className="font-mono text-sm text-gray-400">demo-sample.txt</span>
                  <button
                    aria-label="Copy displayed sample code"
                    className="inline-flex items-center gap-1 text-sm text-primary transition-colors hover:text-accent"
                    onClick={() => { void copyToClipboard(); }}
                    type="button"
                  >
                    <Copy aria-hidden="true" className="h-4 w-4" />
                    Copy
                  </button>
                </div>
                <pre className="flex-1 overflow-auto p-6 font-mono text-sm text-gray-300">
                  <code>{generatedCode}</code>
                </pre>
                {copyMessage && <p className="px-6 pb-4 text-sm text-gray-300" role="status">{copyMessage}</p>}
              </div>

              <div className="space-y-4">
                <div className="card">
                  <h2 className="mb-4 text-xl">Demo Metadata</h2>
                  <dl className="space-y-3 text-sm">
                    <div>
                      <dt className="text-gray-400">Declared authorship</dt>
                      <dd className="font-medium">{authorship ? authorship.replace(/-/g, " ") : "Not selected"}</dd>
                    </div>
                    {authorship === "ai-autonomous" && (
                      <div>
                        <dt className="text-gray-400">Sample template label</dt>
                        <dd className="font-medium">{modelDisplayName} (not called)</dd>
                      </div>
                    )}
                    <div>
                      <dt className="text-gray-400">Lines in preview</dt>
                      <dd className="font-medium">{generatedCode.split("\n").length}</dd>
                    </div>
                  </dl>
                </div>

                <div className="card border-warning/30 bg-warning/5">
                  <div className="flex gap-3">
                    <AlertCircle aria-hidden="true" className="mt-0.5 h-5 w-5 shrink-0 text-warning" />
                    <div>
                      <h2 className="mb-1 text-lg font-semibold">Not a security or provenance result</h2>
                      <p className="text-sm text-gray-300">
                        The backend calculates a SHA-256 content digest and assigns a risk class from the declared authorship type. It does not verify who wrote the code.
                      </p>
                    </div>
                  </div>
                </div>

                <button
                  className="btn btn-primary w-full"
                  onClick={() => {
                    setQualityConfirmed(false);
                    setDemoAcknowledged(false);
                    setErrorMessage(null);
                    setStep("approval");
                  }}
                  type="button"
                >
                  Continue to demo approval
                </button>
              </div>
            </div>
          </section>
        )}

        {step === "approval" && (
          <section aria-labelledby="approval-title">
            <h1 className="mb-2" id="approval-title">Review & Submit Artifact</h1>
            <p className="mb-6 text-sm text-warning">
              This screen records a review intention only. Backend approval endpoints are not called because authentication and reviewer authorization are not yet implemented.
            </p>
            <div className="grid gap-6 lg:grid-cols-3">
              <div className="card flex flex-col overflow-hidden p-0 lg:col-span-2">
                <div className="border-b border-dark-border bg-dark-bg px-6 py-4">
                  <span className="font-mono text-sm text-gray-400">Sample for review</span>
                </div>
                <pre className="flex-1 overflow-auto p-6 font-mono text-sm text-gray-300">
                  <code>{generatedCode}</code>
                </pre>
              </div>

              <div className="space-y-4">
                <div className="card">
                  <h2 className="mb-4 text-xl">Demo Review</h2>
                  <dl className="mb-4 space-y-3 text-sm">
                    <div><dt className="text-gray-400">Local UI state</dt><dd>Awaiting your choice</dd></div>
                    <div><dt className="text-gray-400">Risk analysis</dt><dd>Not performed</dd></div>
                    <div><dt className="text-gray-400">Sample template</dt><dd>{authorship === "ai-autonomous" ? modelDisplayName : "Not applicable"}</dd></div>
                  </dl>
                  <label className="mb-4 flex cursor-pointer items-start gap-3 border-t border-dark-border pt-4 text-xs text-gray-300" htmlFor="quality-checkbox">
                    <input
                      checked={qualityConfirmed}
                      className="mt-0.5 cursor-pointer"
                      id="quality-checkbox"
                      onChange={(event) => setQualityConfirmed(event.target.checked)}
                      type="checkbox"
                    />
                    <span>I reviewed the code sample and want to submit it for backend record creation.</span>
                  </label>
                  <label className="flex cursor-pointer items-start gap-3 text-xs text-gray-300" htmlFor="demo-checkbox">
                    <input
                      checked={demoAcknowledged}
                      className="mt-0.5 cursor-pointer"
                      id="demo-checkbox"
                      onChange={(event) => setDemoAcknowledged(event.target.checked)}
                      type="checkbox"
                    />
                    <span>I understand this does not sign code, create provenance, or submit anything to Rekor.</span>
                  </label>
                </div>

                <div className="flex gap-3">
                  <button
                    className="btn btn-secondary flex-1"
                    onClick={() => { void handleApprovalAction("reject"); }}
                    type="button"
                  >
                    Discard draft
                  </button>
                  <button
                    className="btn btn-primary flex-1 disabled:cursor-not-allowed disabled:opacity-50"
                    disabled={!qualityConfirmed || !demoAcknowledged || isSaving}
                    onClick={() => { void handleApprovalAction("approve"); }}
                    type="button"
                  >
                    {isSaving ? "Saving artifact…" : "Submit artifact"}
                  </button>
                </div>
              </div>
            </div>
          </section>
        )}

        {step === "passport" && (
          <section aria-labelledby="passport-title">
            <h1 className="mb-2" id="passport-title">Persisted Passport Record</h1>
            <p className="mb-6 rounded border border-warning/30 bg-warning/5 p-4 text-sm text-warning" role="note">
              This record is persisted by the backend. A content digest and passport ID are available; no cryptographic signature or Rekor entry is created yet.
            </p>
            <div className="grid gap-6 lg:grid-cols-2">
              <div className="card border-primary/30 bg-gradient-to-br from-dark-card to-dark-bg p-8">
                <div className="mb-8 flex items-center gap-3">
                  <Zap aria-hidden="true" className="h-8 w-8 text-primary" />
                  <h2 className="text-2xl">Code Passport Record</h2>
                </div>
                <dl className="space-y-6">
                  <div>
                    <dt className="mb-2 text-xs uppercase tracking-wider text-gray-500">Passport ID</dt>
                    <dd className="break-all font-mono text-primary">{savedPassport?.passport_id ?? "Not available"}</dd>
                  </div>
                  <div className="grid grid-cols-2 gap-4">
                    <div><dt className="mb-2 text-xs uppercase tracking-wider text-gray-500">Declared author type</dt><dd className="font-medium">{authorDisplayName}</dd></div>
                    <div><dt className="mb-2 text-xs uppercase tracking-wider text-gray-500">Template label</dt><dd className="font-medium">{authorship === "ai-autonomous" ? `${modelDisplayName} (not called)` : "Not applicable"}</dd></div>
                  </div>
                  <div><dt className="mb-2 text-xs uppercase tracking-wider text-gray-500">Approval status</dt><dd className="font-medium">{savedPassport?.artifact.approval_status.replace(/_/g, " ") ?? "Not saved"}</dd></div>
                  <div><dt className="mb-2 text-xs uppercase tracking-wider text-gray-500">SHA-256 hash</dt><dd className="break-all font-mono text-sm text-gray-300">{savedPassport?.artifact.content_hash ?? "Not calculated"}</dd></div>
                  <div><dt className="mb-2 text-xs uppercase tracking-wider text-gray-500">Cryptographic signature</dt><dd className="font-medium text-gray-300">{savedPassport?.attestations.length ? "Attestation available" : "Not configured"}</dd></div>
                  <div><dt className="mb-2 text-xs uppercase tracking-wider text-gray-500">Rekor reference</dt><dd className="font-mono text-sm text-gray-400">{savedPassport?.attestations[0]?.rekor_log_index ?? "Not submitted"}</dd></div>
                </dl>
                <button
                  aria-describedby="download-explanation"
                  className="btn btn-secondary mt-8 w-full cursor-not-allowed opacity-60"
                  disabled
                  type="button"
                >
                  Signed download not available
                </button>
                <p className="mt-2 text-xs text-gray-400" id="download-explanation">
                  The artifact record is persisted. A signed attestation and downloadable verification bundle are not available yet.
                </p>
              </div>

              <div className="space-y-4">
                <div className="card">
                  <h2 className="mb-4 text-xl">Verification Status</h2>
                  <ul className="space-y-3 text-sm">
                    <li className="flex items-center gap-3"><span aria-hidden="true" className="h-3 w-3 rounded-full bg-gray-500" />Provenance statement: {savedPassport?.attestations.length ? "created" : "not configured"}</li>
                    <li className="flex items-center gap-3"><span aria-hidden="true" className="h-3 w-3 rounded-full bg-gray-500" />DSSE envelope: {savedPassport?.attestations.length ? "available" : "not signed"}</li>
                    <li className="flex items-center gap-3"><span aria-hidden="true" className="h-3 w-3 rounded-full bg-gray-500" />Rekor submission: {savedPassport?.attestations[0]?.rekor_log_index ? "recorded" : "not performed"}</li>
                    <li className="flex items-center gap-3"><span aria-hidden="true" className="h-3 w-3 rounded-full bg-gray-500" />Independent verification: not configured</li>
                  </ul>
                </div>
                <div className="card">
                  <h2 className="mb-3 text-xl">Sample Metadata</h2>
                  <dl className="space-y-3 text-sm">
                    <div><dt className="text-gray-400">Lines in preview</dt><dd className="font-medium">{generatedCode.split("\n").length}</dd></div>
                    <div><dt className="text-gray-400">Artifact language</dt><dd className="font-medium">{savedPassport?.artifact.language ?? "Unknown"}</dd></div>
                    <div><dt className="text-gray-400">Persistence</dt><dd className="font-medium">{savedPassport ? "Persisted in backend" : "Not saved"}</dd></div>
                  </dl>
                </div>
                <div className="card border-success/30 bg-success/5">
                  <div className="mb-3 flex items-center gap-2 text-success">
                    <ShieldCheck aria-hidden="true" className="h-5 w-5" />
                    <h2 className="text-lg font-semibold">Artifact saved</h2>
                  </div>
                  <p className="mb-4 text-sm text-gray-300">
                    The backend has stored this artifact. Its approval status reflects the backend policy; no authenticated human approval or signature is implied.
                  </p>
                  <Link className="text-sm text-primary hover:text-accent" href="/dashboard">
                    View backend dashboard →
                  </Link>
                </div>
              </div>
            </div>
          </section>
        )}
      </div>
    </main>
  );
}
