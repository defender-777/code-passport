"use client";

import { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { AlertCircle, ArrowRight, Copy, Fingerprint, ShieldCheck, Zap } from "lucide-react";
import Navigation from "@/components/Navigation";
import AuthGuard from "@/components/AuthGuard";
import { useAuth } from "@/components/AuthProvider";
import { analyzeProvenance, attestArtifact, createArtifact, downloadPassportBundle, generateCode, getPassport, verifyRekorEvidence, type ApiPassport, type GeneratedCodeResult, type ProvenanceAnalysis, type RekorVerificationResult } from "@/lib/api";

const LANGUAGES = ["python", "javascript", "typescript", "java", "c", "cpp", "sql", "go", "rust", "text"];
type Stage = "create" | "evidence" | "passport";
type Mode = "generate" | "import";
interface AnalysisSnapshot {
  readonly sourceHash: string;
  readonly result: ProvenanceAnalysis;
}

async function sha256Hex(source: string): Promise<string> {
  if (!globalThis.crypto?.subtle) throw new Error("Secure SHA-256 hashing is unavailable in this browser context.");
  const digest = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(source));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function WorkspaceContent() {
  const { session } = useAuth();
  const searchParams = useSearchParams();
  const requestedPassportId = searchParams.get("passport");
  const [stage, setStage] = useState<Stage>("create");
  const [mode, setMode] = useState<Mode>("generate");
  const [prompt, setPrompt] = useState("");
  const [code, setCode] = useState("");
  const [language, setLanguage] = useState("python");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [analysis, setAnalysis] = useState<AnalysisSnapshot | null>(null);
  const [generation, setGeneration] = useState<GeneratedCodeResult | null>(null);
  const [passport, setPassport] = useState<ApiPassport | null>(null);
  const [rekorVerification, setRekorVerification] = useState<RekorVerificationResult | null>(null);

  useEffect(() => {
    setStage("create");
    setMode("generate");
    setPrompt("");
    setCode("");
    setLanguage("python");
    setBusy(false);
    setError(null);
    setNotice(null);
    setAnalysis(null);
    setGeneration(null);
    setPassport(null);
    setRekorVerification(null);
  }, [session?.id]);

  useEffect(() => {
    if (!session || !requestedPassportId) return;
    let active = true;
    setBusy(true);
    setError(null);
    getPassport(requestedPassportId).then((record) => {
      if (!active) return;
      setPassport(record);
      setRekorVerification(null);
      setStage("passport");
    }).catch((cause: unknown) => {
      if (active) setError(cause instanceof Error ? cause.message : "Unable to open this passport.");
    }).finally(() => {
      if (active) setBusy(false);
    });
    return () => { active = false; };
  }, [session, requestedPassportId]);

  const updateSource = (value: string): void => {
    setCode(value);
    setAnalysis(null);
    setGeneration(null);
    setPassport(null);
    setRekorVerification(null);
    setStage("create");
    setNotice(null);
  };

  const runAnalysis = async (source: string): Promise<AnalysisSnapshot> => {
    const sourceHash = await sha256Hex(source);
    const result = await analyzeProvenance(source);
    if (result.content_hash.toLowerCase() !== sourceHash) {
      throw new Error("The analysis digest did not match the exact submitted source. No result was retained.");
    }
    return { sourceHash, result };
  };

  const processSource = async (): Promise<void> => {
    setError(null);
    setNotice(null);
    setAnalysis(null);
    setPassport(null);
    setBusy(true);
    try {
      let submittedSource = code;
      if (mode === "generate") {
        if (!prompt.trim()) throw new Error("Enter a prompt before requesting generation.");
        const generated = await generateCode({ prompt, language });
        submittedSource = generated.source_code;
        setCode(submittedSource);
        setGeneration(generated);
      }
      if (!submittedSource.trim()) throw new Error("Paste source code before running provenance analysis.");
      const snapshot = await runAnalysis(submittedSource);
      setAnalysis(snapshot);
      setStage("evidence");
      setNotice("Analysis is tied to the SHA-256 digest shown below. Attribution remains inconclusive; client-provided statements are unverified.");
    } catch (cause) {
      setAnalysis(null);
      setError(cause instanceof Error ? cause.message : "Unable to process this source.");
    } finally {
      setBusy(false);
    }
  };

  const saveArtifact = async (): Promise<void> => {
    setError(null);
    setBusy(true);
    try {
      if (!analysis) throw new Error("Analyze the current source before creating an artifact.");
      const currentHash = await sha256Hex(code);
      if (currentHash !== analysis.sourceHash || analysis.result.content_hash.toLowerCase() !== currentHash) {
        setAnalysis(null);
        throw new Error("Source changed after analysis. Run analysis again before saving.");
      }
      const created = await createArtifact({ source_code: code, language, generation_id: generation?.generation_id });
      const record = await getPassport(created.passport_id);
      setPassport(record);
      setRekorVerification(null);
      setStage("passport");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to create this artifact.");
    } finally {
      setBusy(false);
    }
  };

  const signPassport = async (): Promise<void> => {
    if (!passport || passport.artifact.approval_status !== "approved") return;
    setError(null);
    setBusy(true);
    try {
      await attestArtifact(passport.artifact.id);
      const refreshed = await getPassport(passport.passport_id);
      setPassport(refreshed);
      setNotice("A signed attestation was created. Check Rekor status separately; a local signature does not imply transparency-log inclusion.");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to sign this passport.");
    } finally {
      setBusy(false);
    }
  };

  const refreshPassport = async (): Promise<void> => {
    if (!passport) return;
    setError(null);
    setBusy(true);
    try {
      setPassport(await getPassport(passport.passport_id));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to refresh this passport.");
    } finally {
      setBusy(false);
    }
  };

  const checkRekor = async (): Promise<void> => {
    if (!passport) return;
    setError(null);
    setBusy(true);
    try {
      const result = await verifyRekorEvidence(passport.passport_id);
      setRekorVerification(result);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to verify Rekor evidence.");
    } finally {
      setBusy(false);
    }
  };

  const exportBundle = async (): Promise<void> => {
    if (!passport) return;
    setError(null);
    setBusy(true);
    try {
      await downloadPassportBundle(passport.passport_id);
      setNotice("Passport bundle downloaded. Verify it offline with the trusted public key; embedded keys are informational only.");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to download this passport bundle.");
    } finally {
      setBusy(false);
    }
  };

  const copyCode = async (): Promise<void> => {
    try {
      await navigator.clipboard.writeText(code);
      setNotice("Source copied to clipboard.");
    } catch {
      setNotice("Clipboard access is unavailable. Select the source and copy it manually.");
    }
  };

  const stageIndex = stage === "create" ? 0 : stage === "evidence" ? 1 : 2;

  return <>
    <Navigation />
    <div className="mx-auto max-w-[1440px] px-5 py-10 sm:px-8 lg:px-12">
      <header className="mb-9 max-w-4xl"><div className="mb-3 flex items-center gap-2 text-cyan-200"><Zap aria-hidden="true" className="h-5 w-5" /><span className="text-xs font-semibold uppercase tracking-[.22em]">Code Passport Workspace</span></div><h1 className="text-4xl text-white sm:text-5xl">Create an evidence record</h1><p className="mt-5 leading-7 text-slate-300">Submit source for server analysis and persistence. The analysis digest must match the exact source submitted. A source-style assessment cannot establish who authored code.</p></header>

      <nav aria-label="Workflow progress" className="mb-9 grid grid-cols-3 gap-3">{["Source", "Evidence", "Artifact"].map((label, index) => <div key={label}><div className={`mb-2 h-1 rounded ${index <= stageIndex ? "bg-gradient-to-r from-cyan-300 to-violet-300" : "bg-white/10"}`} /><span className={`text-xs ${index === stageIndex ? "text-cyan-100" : "text-slate-400"}`}>{label}</span></div>)}</nav>
      {error && <div className="mb-6 flex gap-3 rounded-xl border border-rose-300/25 bg-rose-300/[.05] p-4 text-sm text-rose-100" role="alert"><AlertCircle aria-hidden="true" className="h-5 w-5 shrink-0" />{error}</div>}
      {notice && <p className="mb-6 rounded-xl border border-cyan-300/20 bg-cyan-300/[.04] p-4 text-sm text-slate-200" role="status">{notice}</p>}

      {stage === "create" && <section className="grid gap-6 lg:grid-cols-[minmax(0,1.45fr)_minmax(280px,.75fr)]">
        <div className="card"><h2 className="mb-5 text-xl text-white">Source configuration</h2>
          <div className="mb-6 grid grid-cols-2 gap-3"><button aria-pressed={mode === "generate"} className={`rounded-xl border p-4 text-left transition ${mode === "generate" ? "border-cyan-300/35 bg-cyan-300/[.07]" : "border-white/10 hover:border-white/20"}`} onClick={() => { setMode("generate"); setAnalysis(null); }} type="button"><span className="block font-semibold text-white">Generate with server</span><span className="mt-1 block text-xs leading-5 text-slate-300">Provider and model are configured on the backend.</span></button><button aria-pressed={mode === "import"} className={`rounded-xl border p-4 text-left transition ${mode === "import" ? "border-cyan-300/35 bg-cyan-300/[.07]" : "border-white/10 hover:border-white/20"}`} onClick={() => { setMode("import"); setAnalysis(null); }} type="button"><span className="block font-semibold text-white">Submit existing source</span><span className="mt-1 block text-xs leading-5 text-slate-300">Analyze code and its available evidence.</span></button></div>
          {mode === "generate" ? <><label className="mb-2 block text-sm font-semibold text-slate-200" htmlFor="prompt">Generation prompt</label><textarea className="textarea mb-5 min-h-40" disabled={busy} id="prompt" onChange={(event) => setPrompt(event.target.value)} placeholder="Describe the code you want the configured server provider to generate…" value={prompt} /></> : <><label className="mb-2 block text-sm font-semibold text-slate-200" htmlFor="source-code">Source code</label><textarea className="textarea mb-5 min-h-64" disabled={busy} id="source-code" onChange={(event) => updateSource(event.target.value)} placeholder="Paste source code here…" value={code} />{analysis && <p className="mb-4 text-xs text-amber-100">Analysis is cleared whenever submitted source changes.</p>}</>}
          <label className="mb-2 block text-sm font-semibold text-slate-200" htmlFor="language">Programming language</label><select className="select mb-6" disabled={busy} id="language" onChange={(event) => setLanguage(event.target.value)} value={language}>{LANGUAGES.map((item) => <option key={item} value={item}>{item}</option>)}</select>
          <button className="btn btn-primary w-full disabled:cursor-not-allowed disabled:opacity-50" disabled={busy} onClick={() => { void processSource(); }} type="button">{busy ? "Processing…" : mode === "generate" ? "Generate & analyze evidence" : "Analyze submitted source"}{!busy && <ArrowRight aria-hidden="true" className="h-4 w-4" />}</button>
        </div>
        <aside className="space-y-4"><div className="card"><h2 className="mb-3 text-lg text-white">Evidence-first attribution</h2><p className="mb-5 text-sm leading-6 text-slate-300">No authorship option is treated as proof. Code Passport stores artifacts with attribution marked inconclusive and ignores client-supplied author, model, and prompt claims. For generated code, prompt/output hashes and provider-reported model metadata are retained from a server-owned generation record.</p><ul className="space-y-3 text-sm text-slate-200"><li className="flex gap-2"><ShieldCheck aria-hidden="true" className="h-4 w-4 shrink-0 text-cyan-200" />Server-computed content digest</li><li className="flex gap-2"><ShieldCheck aria-hidden="true" className="h-4 w-4 shrink-0 text-cyan-200" />Analysis hash checked against exact source</li><li className="flex gap-2"><ShieldCheck aria-hidden="true" className="h-4 w-4 shrink-0 text-cyan-200" />Unverified claims are never shown as evidence</li></ul></div><div className="card border-amber-200/20"><h2 className="mb-2 text-base font-semibold text-amber-100">Generation boundary</h2><p className="text-sm leading-6 text-slate-300">Generation requires a configured provider on the backend. A model identifier returned by generation is displayed only as provider-reported metadata, not independent proof of authorship.</p></div></aside>
      </section>}

      {stage === "evidence" && analysis && <section className="grid gap-6 lg:grid-cols-[minmax(0,1.4fr)_minmax(300px,.8fr)]">
        <div className="card overflow-hidden !p-0"><div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[.08] px-5 py-4"><div><h2 className="font-semibold text-white">Exact analyzed source</h2><p className="mt-1 text-xs text-slate-300">{language} · {code.split("\n").length} lines · hash matched</p></div><button className="inline-flex items-center gap-2 text-sm text-cyan-100 hover:text-white" onClick={() => { void copyCode(); }} type="button"><Copy aria-hidden="true" className="h-4 w-4" />Copy</button></div><pre className="max-h-[620px] overflow-auto p-5 text-sm text-slate-200"><code>{code}</code></pre></div>
        <div className="space-y-4"><section className="card"><h2 className="mb-4 text-lg text-white">Provenance analysis</h2><div className="mb-4 rounded-xl border border-amber-200/20 bg-amber-200/[.04] p-4"><p className="text-xs font-bold uppercase tracking-wider text-amber-100">Attribution</p><p className="mt-1 text-2xl font-bold text-white">INCONCLUSIVE</p><p className="mt-2 text-xs leading-5 text-slate-300">No user selection or source-style inference verifies authorship. Classifier output and client declarations remain unverified.</p></div><dl className="space-y-3 break-all text-xs"><div><dt className="mb-1 text-slate-300">Analysis basis</dt><dd className="text-slate-200">{analysis.result.basis}</dd></div><div><dt className="mb-1 text-slate-300">Exact source SHA-256</dt><dd className="font-mono text-cyan-100">{analysis.sourceHash}</dd></div>{generation && <><div><dt className="mb-1 text-slate-300">Prompt SHA-256 (generation response)</dt><dd className="font-mono text-slate-200">{generation.prompt_hash}</dd></div><div><dt className="mb-1 text-slate-300">Requested model</dt><dd className="text-slate-200">{generation.requested_model ?? "Not recorded"}</dd></div><div><dt className="mb-1 text-slate-300">Actual provider-reported model</dt><dd className="text-slate-200">{generation.ai_model ?? "Not supplied by provider"}</dd></div><div><dt className="mb-1 text-slate-300">Provider</dt><dd className="text-slate-200">{generation.provider ?? "Not recorded"}</dd></div><div><dt className="mb-1 text-slate-300">Generation ID</dt><dd className="font-mono text-slate-200">{generation.generation_id}</dd></div><div><dt className="mb-1 text-slate-300">Generated output SHA-256</dt><dd className="font-mono text-slate-200">{generation.content_hash}</dd></div></>}</dl></section>
          <section className="card"><h3 className="mb-3 font-semibold text-white">Evidence limitations</h3><ul className="list-disc space-y-2 pl-5 text-xs leading-5 text-slate-300">{analysis.result.limitations.map((item) => <li key={item}>{item}</li>)}</ul><h4 className="mb-2 mt-5 text-sm font-semibold text-white">Evidence returned</h4>{analysis.result.evidence.length > 0 ? <ul className="space-y-2 text-xs text-slate-300">{analysis.result.evidence.map((item, index) => <li className="rounded-lg border border-white/[.08] p-3" key={`${item.kind}-${index}`}><span className="font-semibold text-slate-100">{item.kind} · {item.status}</span><span className="mt-1 block">{item.note}</span></li>)}</ul> : <p className="text-xs text-slate-300">No trusted origin evidence was returned.</p>}</section>
          <button className="btn btn-primary w-full disabled:opacity-50" disabled={busy} onClick={() => { void saveArtifact(); }} type="button">{busy ? "Saving…" : "Create artifact record"}</button><button className="btn btn-secondary w-full" onClick={() => { setStage("create"); setAnalysis(null); setGeneration(null); setError(null); }} type="button">Back to source</button>
        </div>
      </section>}

      {stage === "passport" && passport && <section className="grid gap-6 lg:grid-cols-2"><article className="card border-cyan-300/20 p-8"><div className="mb-8 flex items-center gap-3"><Fingerprint aria-hidden="true" className="h-8 w-8 text-cyan-200" /><h2 className="text-2xl text-white">Artifact record</h2></div><dl className="space-y-5 text-sm"><div><dt className="mb-1 text-xs uppercase tracking-wider text-slate-300">Passport ID</dt><dd className="break-all font-mono text-cyan-100">{passport.passport_id}</dd></div><div><dt className="mb-1 text-xs uppercase tracking-wider text-slate-300">Authorship assessment</dt><dd className="font-semibold text-amber-100">INCONCLUSIVE</dd><dd className="mt-1 text-xs text-slate-400">Intake path: {passport.artifact.source_origin === "server_generated" ? "Server-generated (provider-reported)" : "User-submitted code"} · not proof of authorship</dd></div><div><dt className="mb-1 text-xs uppercase tracking-wider text-slate-300">Review status</dt><dd className="capitalize text-white">{passport.artifact.approval_status.replace(/_/g, " ")}</dd></div><div><dt className="mb-1 text-xs uppercase tracking-wider text-slate-300">Content SHA-256</dt><dd className="break-all font-mono text-xs text-slate-200">{passport.artifact.content_hash}</dd></div>{passport.artifact.prompt_hash && <div><dt className="mb-1 text-xs uppercase tracking-wider text-slate-300">Server-recorded prompt SHA-256</dt><dd className="break-all font-mono text-xs text-slate-200">{passport.artifact.prompt_hash}</dd></div>}<div><dt className="mb-1 text-xs uppercase tracking-wider text-slate-300">Provider-reported model</dt><dd className="text-slate-200">{passport.artifact.ai_model ?? "Not recorded"} (not authorship verification)</dd></div></dl>
          <div className="mt-8 rounded-xl border border-cyan-300/20 bg-cyan-300/[.04] p-5"><h3 className="mb-1 text-base font-semibold text-white">AI Generation Provenance</h3><p className="mb-4 text-xs font-semibold uppercase tracking-wider text-cyan-200">Provider-reported model attribution</p>{passport.artifact.source_origin === "server_generated" && passport.artifact.ai_model ? <><p className="mb-4 text-2xl font-bold break-all text-white">{passport.artifact.ai_model}</p><dl className="space-y-2 break-all text-xs"><div><dt className="text-slate-400">Generation ID</dt><dd className="font-mono text-slate-200">{generation?.generation_id ?? "Recorded server-side"}</dd></div><div><dt className="text-slate-400">Prompt SHA-256</dt><dd className="font-mono text-slate-200">{passport.artifact.prompt_hash ?? "Not recorded"}</dd></div><div><dt className="text-slate-400">Generated output SHA-256</dt><dd className="font-mono text-slate-200">{passport.artifact.content_hash}</dd></div><div><dt className="text-slate-400">Signing status</dt><dd className="text-slate-200">{passport.attestations.length ? "Model identity is inside the signed DSSE payload" : "Model identity will be bound into the signed DSSE payload at attestation"}</dd></div></dl></> : <p className="text-sm leading-6 text-slate-300">{passport.artifact.source_origin === "server_generated" ? "Model identity unavailable: the provider did not report an actual model for this generation." : "Legacy or user-submitted passport: no signed model provenance recorded."}</p>}<p className="mt-4 text-xs leading-5 text-slate-400">The model identifier is reported by the AI inference provider and cryptographically bound to the generation record for this artifact. It does not independently prove the underlying model weights or human authorship.</p></div></article><div className="space-y-4"><article className="card"><h2 className="mb-4 text-lg text-white">Record state</h2><button className="btn btn-secondary mb-4 w-full" disabled={busy} onClick={() => { void refreshPassport(); }} type="button">Refresh review and signature status</button><ul className="space-y-3 text-sm text-slate-200"><li>Artifact persisted: <span className="text-emerald-200">Yes</span></li><li>Content digest: <span className="text-emerald-200">Server returned</span></li><li>Attribution: <span className="text-amber-100">Inconclusive</span></li><li>Signed attestation: {passport.attestations.length ? "Present" : "Not yet signed"}</li><li>Rekor inclusion verified: {passport.attestations[0]?.rekor_log_index != null ? passport.attestations[0].rekor_verified ? "Yes" : "Not verified" : "No entry recorded"}</li></ul>
          {passport.artifact.approval_status === "approved" && passport.attestations.length === 0 && <button className="btn btn-primary mt-5 w-full disabled:opacity-50" disabled={busy} onClick={() => { void signPassport(); }} type="button">{busy ? "Signing…" : "Create cryptographic attestation"}</button>}
          {passport.attestations.length > 0 && passport.attestations[0].rekor_log_index != null && <button className="btn btn-secondary mt-3 w-full disabled:opacity-50" disabled={busy} onClick={() => { void checkRekor(); }} type="button">{busy ? "Verifying…" : "Verify Rekor inclusion"}</button>}
          {passport.attestations.length > 0 && <button className="btn btn-secondary mt-3 w-full disabled:opacity-50" disabled={busy} onClick={() => { void exportBundle(); }} type="button">{busy ? "Preparing…" : "Download passport bundle (JSON)"}</button>}
          {rekorVerification && <p className={`mt-3 text-sm ${rekorVerification.valid ? "text-emerald-200" : "text-amber-100"}`}>{rekorVerification.valid ? "Rekor inclusion proof verified against the configured trust anchor." : rekorVerification.error ?? "Rekor inclusion could not be verified."}</p>}
        </article><article className="card border-amber-200/15"><h2 className="mb-2 font-semibold text-amber-100">No authorship verification</h2><p className="text-sm leading-6 text-slate-300">A saved artifact record and digest do not establish authorship or a trusted signature. Client-provided author, model, and prompt values are not used as provenance evidence.</p></article><Link className="block text-sm font-semibold text-cyan-100 hover:text-white" href={`/scorecard?artifact=${encodeURIComponent(passport.artifact.id)}`}>Inspect verification scorecard</Link><Link className="block text-sm font-semibold text-cyan-100 hover:text-white" href="/dashboard">Return to dashboard</Link><button className="btn btn-secondary w-full" onClick={() => { setStage("create"); setCode(""); setPrompt(""); setAnalysis(null); setGeneration(null); setPassport(null); setNotice(null); }} type="button">Create another artifact</button></div></section>}
    </div>
  </>;
}

export default function Workspace() {
  return <AuthGuard><main className="min-h-screen"><Suspense fallback={null}><WorkspaceContent /></Suspense></main></AuthGuard>;
}
