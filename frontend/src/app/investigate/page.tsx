"use client";

import { useState } from "react";
import Link from "next/link";
import { AlertCircle, GitBranch, Search } from "lucide-react";
import Navigation from "@/components/Navigation";
import AuthGuard from "@/components/AuthGuard";
import { ApiError, investigateBugOrigin, type InvestigationRequest, type InvestigationResult, type InvestigationType } from "@/lib/api";

const TYPE_OPTIONS: Array<{ value: InvestigationType; label: string; hint: string }> = [
  { value: "commit", label: "Commit SHA", hint: "Trace a suspicious Git commit from its recorded evidence." },
  { value: "file", label: "File path", hint: "Trace commits and sessions that touched a file." },
  { value: "bug_description", label: "Bug description", hint: "Match a reported bug, error message or stack trace to recorded evidence." },
  { value: "regression", label: "Regression between commits", hint: "Inspect commits recorded between a base and head commit." },
];

function certaintyTone(certainty: string): string {
  if (certainty === "confirmed") return "border-emerald-300/30 text-emerald-200";
  if (certainty === "probable") return "border-amber-300/30 text-amber-100";
  return "border-slate-500/40 text-slate-300";
}

function Badge({ label, tone }: Readonly<{ label: string; tone?: string }>) {
  return <span className={`rounded-full border px-2 py-0.5 text-[11px] uppercase tracking-wide ${tone ?? "border-white/10 text-slate-300"}`}>{label}</span>;
}

function RefList({ refs }: Readonly<{ refs: Array<{ kind: string; id: string; detail?: string | null }> }>) {
  if (!refs.length) return null;
  return <ul className="mt-2 flex flex-wrap gap-2">{refs.map((ref) => <li className="break-all rounded border border-white/10 px-2 py-1 font-mono text-[11px] text-slate-300" key={`${ref.kind}:${ref.id}`}>{ref.kind}: {ref.id}{ref.detail ? ` (${ref.detail})` : ""}</li>)}</ul>;
}

interface InvestigationFields {
  kind: InvestigationType;
  commitSha: string;
  baseCommit: string;
  headCommit: string;
  filePath: string;
  bugDescription: string;
  errorMessage: string;
  stackTrace: string;
  repository: string;
}

function buildPayload(fields: InvestigationFields): InvestigationRequest {
  const { kind, commitSha, baseCommit, headCommit, filePath, bugDescription, errorMessage, stackTrace, repository } = fields;
  const payload: InvestigationRequest = { investigation_type: kind };
  if (repository.trim()) payload.repository_identifier = repository.trim();
  if (kind === "commit") payload.commit_sha = commitSha.trim();
  if (kind === "file") payload.file_path = filePath.trim();
  if (kind === "regression") {
    payload.base_commit = baseCommit.trim();
    payload.head_commit = headCommit.trim();
  }
  if (kind === "bug_description") {
    const optional: Record<string, string> = {
      bug_description: bugDescription.trim(),
      error_message: errorMessage.trim(),
      stack_trace: stackTrace.trim(),
      commit_sha: commitSha.trim(),
      file_path: filePath.trim(),
    };
    Object.assign(payload, Object.fromEntries(Object.entries(optional).filter(([, value]) => value.length > 0)));
  }
  return payload;
}

function subsequentLabel(value: boolean | null): string {
  if (value === null) return "";
  return value ? " · subsequent to target commit" : " · before target commit";
}

function originBadgeLabel(certainty: string): string {
  return certainty === "confirmed" ? "commit link confirmed" : "probable origin candidate";
}

function InvestigationContent() {
  const [kind, setKind] = useState<InvestigationType>("commit");
  const [commitSha, setCommitSha] = useState("");
  const [baseCommit, setBaseCommit] = useState("");
  const [headCommit, setHeadCommit] = useState("");
  const [filePath, setFilePath] = useState("");
  const [bugDescription, setBugDescription] = useState("");
  const [errorMessage, setErrorMessage] = useState("");
  const [stackTrace, setStackTrace] = useState("");
  const [repository, setRepository] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<InvestigationResult | null>(null);

  const activeOption = TYPE_OPTIONS.find((option) => option.value === kind);

  const run = async (event: React.FormEvent): Promise<void> => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const data = await investigateBugOrigin(buildPayload({
        kind, commitSha, baseCommit, headCommit, filePath, bugDescription, errorMessage, stackTrace, repository,
      }));
      setResult(data);
    } catch (cause) {
      setError(cause instanceof ApiError ? cause.message : "Unable to run the investigation.");
    } finally {
      setBusy(false);
    }
  };

  return <>
    <Navigation />
    <main className="mx-auto max-w-[1440px] px-5 py-10 sm:px-8 lg:px-12">
      <header className="mb-8">
        <p className="mb-3 text-xs font-bold uppercase tracking-[.22em] text-cyan-200">Evidence investigation</p>
        <h1 className="text-4xl text-white sm:text-5xl">Bug-to-origin investigation</h1>
        <p className="mt-4 max-w-3xl leading-7 text-slate-300">Trace a suspicious commit, file or reported bug back through recorded development evidence: code changes, development session, agent and model evidence, tests, review history and gaps. Findings are deterministic, evidence-backed and keep confirmed facts separate from probable correlations.</p>
      </header>

      <form className="card mb-6" onSubmit={(event) => { void run(event); }}>
        <div className="mb-4 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          {TYPE_OPTIONS.map((option) => <button className={`rounded-xl border p-3 text-left text-sm transition ${kind === option.value ? "border-cyan-300/60 bg-cyan-300/10 text-white" : "border-white/10 text-slate-300 hover:border-white/25"}`} key={option.value} onClick={() => setKind(option.value)} type="button"><span className="block font-semibold">{option.label}</span><span className="mt-1 block text-xs text-slate-400">{option.hint}</span></button>)}
        </div>

        <div className="grid gap-4 md:grid-cols-2">
          {kind === "commit" && <label className="md:col-span-2"><span className="mb-2 block text-sm font-semibold text-slate-200">Commit SHA</span><input className="input font-mono" onChange={(event) => setCommitSha(event.target.value)} placeholder="40-character commit SHA" required value={commitSha} /></label>}
          {kind === "file" && <label className="md:col-span-2"><span className="mb-2 block text-sm font-semibold text-slate-200">File path</span><input className="input font-mono" onChange={(event) => setFilePath(event.target.value)} placeholder="src/app.py" required value={filePath} /></label>}
          {kind === "regression" && <>
            <label><span className="mb-2 block text-sm font-semibold text-slate-200">Base commit</span><input className="input font-mono" onChange={(event) => setBaseCommit(event.target.value)} placeholder="Last known good commit SHA" required value={baseCommit} /></label>
            <label><span className="mb-2 block text-sm font-semibold text-slate-200">Head commit</span><input className="input font-mono" onChange={(event) => setHeadCommit(event.target.value)} placeholder="Commit SHA that shows the regression" required value={headCommit} /></label>
          </>}
          {kind === "bug_description" && <>
            <label className="md:col-span-2"><span className="mb-2 block text-sm font-semibold text-slate-200">Bug description</span><textarea className="input min-h-[96px]" onChange={(event) => setBugDescription(event.target.value)} placeholder="Describe the reported bug" required value={bugDescription} /></label>
            <label><span className="mb-2 block text-sm font-semibold text-slate-200">Affected file or module (if known)</span><input className="input font-mono" onChange={(event) => setFilePath(event.target.value)} placeholder="src/app.py" value={filePath} /></label>
            <label><span className="mb-2 block text-sm font-semibold text-slate-200">Relevant commit (if known)</span><input className="input font-mono" onChange={(event) => setCommitSha(event.target.value)} placeholder="Commit SHA" value={commitSha} /></label>
            <label><span className="mb-2 block text-sm font-semibold text-slate-200">Error message (optional)</span><textarea className="input min-h-[80px]" onChange={(event) => setErrorMessage(event.target.value)} placeholder="Exact error message" value={errorMessage} /></label>
            <label><span className="mb-2 block text-sm font-semibold text-slate-200">Stack trace (optional)</span><textarea className="input min-h-[80px] font-mono" onChange={(event) => setStackTrace(event.target.value)} placeholder="Stack trace" value={stackTrace} /></label>
          </>}
          <label className="md:col-span-2"><span className="mb-2 block text-sm font-semibold text-slate-200">Repository identifier (optional filter)</span><input className="input" onChange={(event) => setRepository(event.target.value)} placeholder="owner/repository" value={repository} /></label>
        </div>

        <div className="mt-5 flex flex-wrap items-center gap-3">
          <button className="btn btn-primary" disabled={busy} type="submit"><Search aria-hidden="true" className="h-4 w-4" />{busy ? "Investigating…" : "Start investigation"}</button>
          <span className="text-xs text-slate-400">{activeOption?.hint}</span>
        </div>
      </form>

      {error && <div className="mb-6 flex gap-3 rounded-xl border border-rose-300/25 bg-rose-300/[.05] p-4 text-sm text-rose-100" role="alert"><AlertCircle aria-hidden="true" className="h-5 w-5 shrink-0" />{error}</div>}

      {result && <>
        <section className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <article className="card"><p className="text-xs text-slate-400">Investigation</p><p className="mt-3 break-all font-mono text-sm text-white">{result.investigation_id}</p></article>
          <article className="card"><p className="text-xs text-slate-400">Session linkage</p><p className="mt-3 text-lg font-bold text-white">{result.development_origin.linkage_status.replace(/_/g, " ")}</p></article>
          <article className="card"><p className="text-xs text-slate-400">Relevant commits</p><p className="mt-3 text-3xl font-semibold text-white">{result.overview.relevant_commits.length}</p></article>
          <article className="card"><p className="text-xs text-slate-400">Evidence gaps</p><p className="mt-3 text-3xl font-semibold text-white">{result.evidence_gaps.length}</p></article>
        </section>

        <section className="card mb-6">
          <h2 className="mb-2 text-xl font-semibold text-white">Investigation conclusion</h2>
          <p className="mb-4 text-sm text-slate-300">{result.overview.input_summary}{result.input.commit_resolution_kind ? ` · commit evidence: ${result.input.commit_resolution_kind.replace(/_/g, " ")}` : ""}{result.input.base_resolution_kind ? ` · base evidence: ${result.input.base_resolution_kind.replace(/_/g, " ")}` : ""}{result.input.head_resolution_kind ? ` · head evidence: ${result.input.head_resolution_kind.replace(/_/g, " ")}` : ""}</p>
          <div className="grid gap-6 lg:grid-cols-3">
            <div><h3 className="mb-3 text-sm font-semibold uppercase tracking-wide text-emerald-200">Confirmed findings</h3>{result.conclusion.confirmed_findings.length === 0 ? <p className="text-sm text-slate-400">No confirmed findings.</p> : <ul className="space-y-3">{result.conclusion.confirmed_findings.map((finding) => <li className="rounded-xl border border-emerald-300/20 p-3" key={`${finding.basis}:${finding.statement}`}><p className="text-sm text-slate-200">{finding.statement}</p><p className="mt-1 text-xs text-slate-400">Basis: {finding.basis}</p><RefList refs={finding.evidence_refs} /></li>)}</ul>}</div>
            <div><h3 className="mb-3 text-sm font-semibold uppercase tracking-wide text-amber-100">Probable correlations</h3>{result.conclusion.probable_correlations.length === 0 ? <p className="text-sm text-slate-400">No probable correlations.</p> : <ul className="space-y-3">{result.conclusion.probable_correlations.map((finding) => <li className="rounded-xl border border-amber-300/20 p-3" key={`${finding.basis}:${finding.statement}`}><p className="text-sm text-slate-200">{finding.statement}</p><p className="mt-1 text-xs text-slate-400">Basis: {finding.basis}</p><RefList refs={finding.evidence_refs} /></li>)}</ul>}</div>
            <div><h3 className="mb-3 text-sm font-semibold uppercase tracking-wide text-slate-300">Unresolved questions</h3><ul className="list-disc space-y-2 pl-5 text-sm leading-6 text-slate-300">{result.conclusion.unresolved_questions.map((question) => <li key={question}>{question}</li>)}</ul></div>
          </div>
        </section>

        <section className="card mb-6">
          <h2 className="mb-4 flex items-center gap-2 text-xl font-semibold text-white"><GitBranch aria-hidden="true" className="h-5 w-5 text-cyan-200" />Overview and relevant commits</h2>
          <div className="mb-4 flex flex-wrap gap-2">{result.overview.affected_files.map((file) => <Badge key={file.path} label={file.path} tone="border-cyan-300/25 text-cyan-100" />)}</div>
          {result.overview.regression_range_complete !== null && <div className="mb-4 rounded-xl border border-white/10 p-3 text-sm text-slate-300"><Badge label={result.overview.regression_range_complete ? "regression range complete" : "regression range incomplete"} tone={result.overview.regression_range_complete ? "border-emerald-300/30 text-emerald-200" : "border-amber-300/30 text-amber-100"} />{!result.overview.regression_range_complete && <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-amber-100">{result.overview.regression_incomplete_reasons.map((reason) => <li key={reason}>{reason}</li>)}</ul>}</div>}
          {result.overview.relevant_commits.length === 0 ? <p className="text-sm text-slate-400">No commits were resolved from recorded evidence.</p> : <ul className="space-y-3">{result.overview.relevant_commits.map((commit) => <li className="rounded-xl border border-white/10 p-4" key={commit.commit_sha}><div className="flex flex-wrap items-center justify-between gap-2"><span className="font-mono text-sm text-white">{commit.commit_sha}</span><div className="flex flex-wrap gap-2"><Badge label={commit.relation.replace(/_/g, " ")} /><Badge label={commit.certainty} tone={certaintyTone(commit.certainty)} /><Badge label={commit.evidence_status.replace(/_/g, " ")} /></div></div><p className="mt-2 text-xs text-slate-400">basis: {commit.basis}{commit.git_branch ? ` · branch ${commit.git_branch}` : ""}{commit.occurred_at ? ` · ${new Date(commit.occurred_at).toLocaleString()}` : ""}</p>{commit.parent_reference_child_shas.length > 0 && <p className="mt-1 break-all text-xs text-amber-100">parent reference of child commit(s) {commit.parent_reference_child_shas.join(", ")} · evidence {commit.parent_reference_event_ids.join(", ")}</p>}{commit.changed_paths.length > 0 && <ul className="mt-2 space-y-1">{commit.changed_paths.map((path) => <li className="break-all font-mono text-xs text-slate-300" key={path.path}>{path.change_type} {path.path}{path.previous_path ? ` (from ${path.previous_path})` : ""}</li>)}</ul>}</li>)}</ul>}
        </section>

        <section className="card mb-6">
          <h2 className="mb-4 text-xl font-semibold text-white">Relevant code changes</h2>
          {result.code_changes.length === 0 ? <p className="text-sm text-slate-400">No code changes are reported.</p> : <ul className="space-y-3">{result.code_changes.map((change) => <li className="rounded-xl border border-white/10 p-3" key={`${change.commit_sha}:${change.path}:${change.change_type}`}><div className="flex flex-wrap items-center justify-between gap-2"><span className="break-all font-mono text-sm text-white">{change.path}</span><div className="flex gap-2"><Badge label={change.change_type} /><Badge label={change.certainty} tone={certaintyTone(change.certainty)} /></div></div><p className="mt-1 text-sm text-slate-300">{change.description}</p><p className="mt-1 text-xs text-slate-400">commit {change.commit_sha.slice(0, 12)} · basis {change.basis} · diff available: {change.diff_available ? "yes" : "no"}</p>{change.evidence_event_ids.length > 0 && <p className="mt-1 break-all font-mono text-[11px] text-slate-400">evidence events: {change.evidence_event_ids.join(", ")}</p>}</li>)}</ul>}
          <ul className="mt-4 list-disc space-y-2 pl-5 text-xs leading-6 text-slate-400">{result.code_change_limitations.map((item) => <li key={item}>{item}</li>)}</ul>
        </section>

        <section className="card mb-6">
          <h2 className="mb-4 text-xl font-semibold text-white">Development origin</h2>
          <p className="mb-4 text-sm text-slate-300">Linkage status: <span className="font-semibold text-white">{result.development_origin.linkage_status.replace(/_/g, " ")}</span></p>
          {result.development_origin.sessions.length === 0 ? <p className="text-sm text-slate-400">No development session is linked through recorded evidence.</p> : <ul className="space-y-4">{result.development_origin.sessions.map((origin) => <li className="rounded-xl border border-white/10 p-4" key={origin.session.id}>
            <div className="flex flex-wrap items-center justify-between gap-2"><span className="font-mono text-sm text-white">{origin.session.id}</span><Badge label={originBadgeLabel(origin.certainty)} tone={certaintyTone(origin.certainty)} /></div>
            <p className="mt-2 text-xs text-slate-400">{origin.session.repository_identifier} · branch {origin.session.git_branch ?? "unknown"} · {origin.session.status} · {origin.total_events} events · integrity {origin.integrity_status} · <Link className="text-cyan-200 underline" href="/verification">open verification</Link></p>
            <p className="mt-2 text-xs text-slate-300">File activity confirmed: {origin.file_activity_confirmed ? "yes" : "no"} · Origin certainty: {origin.certainty === "confirmed" ? "confirmed commit-to-session link" : "probable origin candidate only"} · Code introduction: not established from recorded evidence</p>
            <ul className="mt-3 space-y-2">{origin.correlation_basis.map((basis) => <li className="text-sm text-slate-300" key={`${basis.basis}:${basis.commit_sha ?? ""}:${basis.evidence_event_ids.join(",")}:${basis.establishes}`}><Badge label={basis.basis} tone={certaintyTone(basis.certainty)} /> <Badge label={basis.establishes} /> {basis.description}{basis.evidence_event_ids.length > 0 ? <span className="ml-1 break-all font-mono text-[11px] text-slate-400">[{basis.evidence_event_ids.join(", ")}]</span> : null}</li>)}</ul>
            {origin.evidence.length > 0 && <details className="mt-3"><summary className="cursor-pointer text-xs text-cyan-200">Session evidence timeline ({origin.evidence.length})</summary><ul className="mt-2 space-y-1">{origin.evidence.map((item) => <li className="break-all font-mono text-[11px] text-slate-300" key={item.event_id}>{new Date(item.occurred_at).toLocaleString()} · {item.event_type} · {item.summary} · {item.event_id}</li>)}</ul></details>}
          </li>)}</ul>}
          <ul className="mt-4 list-disc space-y-2 pl-5 text-xs leading-6 text-slate-400">{result.development_origin.limitations.map((item) => <li key={item}>{item}</li>)}</ul>
        </section>

        <section className="card mb-6">
          <h2 className="mb-4 text-xl font-semibold text-white">AI contribution and model evidence</h2>
          <p className="mb-4 text-sm text-slate-300">Human/AI attribution: <span className="font-semibold text-white">{result.ai_contribution.human_ai_attribution}</span>. {result.ai_contribution.attribution_note}</p>
          {result.ai_contribution.entries.length === 0 ? <p className="text-sm text-slate-400">No agent activity evidence was recorded for the related sessions.</p> : <ul className="space-y-3">{result.ai_contribution.entries.map((entry) => <li className="rounded-xl border border-white/10 p-4" key={entry.evidence_event_id}>
            <div className="flex flex-wrap items-center justify-between gap-2"><span className="text-sm font-semibold text-white">{entry.agent_name}</span><div className="flex flex-wrap gap-2"><Badge label={entry.classification} /><Badge label={entry.link_certainty} tone={certaintyTone(entry.link_certainty)} /></div></div>
            <p className="mt-2 text-xs text-slate-400">event {entry.evidence_event_id} ({entry.event_kind}) in session {entry.session_id.slice(0, 8)} · source {entry.classification_basis}</p>
            <p className="mt-2 text-sm text-slate-300">Directly observed: {entry.directly_observed ? "yes" : "no"} · User-confirmed: {entry.user_confirmed ? "yes" : "no"} · Model: {entry.model_id ?? "unknown"} ({entry.model_identification_provenance})</p>
            {entry.affected_paths.length > 0 && <p className="mt-1 break-all font-mono text-[11px] text-slate-400">affected paths: {entry.affected_paths.join(", ")}</p>}
          </li>)}</ul>}
          {result.ai_contribution.model_evidence.length > 0 && <div className="mt-4"><h3 className="mb-2 text-sm font-semibold text-slate-200">Model evidence</h3><ul className="space-y-2">{result.ai_contribution.model_evidence.map((model) => <li className="text-sm text-slate-300" key={model.model_id}>{model.model_id} · provenance {model.identification_provenance} · agents {model.agent_names.join(", ")} · events {model.evidence_event_ids.join(", ")}</li>)}</ul></div>}
          <ul className="mt-4 list-disc space-y-2 pl-5 text-xs leading-6 text-slate-400">{result.ai_contribution.limitations.map((item) => <li key={item}>{item}</li>)}</ul>
        </section>

        <section className="card mb-6">
          <h2 className="mb-4 text-xl font-semibold text-white">Tests executed during development</h2>
          {result.tests.executions.length === 0 ? <p className="text-sm text-amber-100">No test execution evidence was recorded for the related sessions or commits.</p> : <ul className="space-y-3">{result.tests.executions.map((execution) => <li className="rounded-xl border border-white/10 p-4" key={execution.evidence_event_id}>
            <div className="flex flex-wrap items-center justify-between gap-2"><span className="text-sm text-white">{execution.command_label ?? execution.evidence_event_id}</span><div className="flex flex-wrap gap-2"><Badge label={execution.success ? "passed" : "failed"} tone={execution.success ? "border-emerald-300/30 text-emerald-200" : "border-rose-300/30 text-rose-200"} /><Badge label={execution.association} tone={certaintyTone(execution.association_certainty)} /></div></div>
            <p className="mt-2 text-xs text-slate-400">event {execution.evidence_event_id} · session {execution.session_id.slice(0, 8)} · exit {execution.exit_status ?? "unknown"} · commit {execution.commit_sha?.slice(0, 12) ?? "—"} · {new Date(execution.occurred_at).toLocaleString()}{subsequentLabel(execution.subsequent_to_target_commit)}</p>
            <p className="mt-1 text-xs text-amber-100">Bug coverage: unknown</p>
          </li>)}</ul>}
          <ul className="mt-4 list-disc space-y-2 pl-5 text-xs leading-6 text-slate-400">{result.tests.notes.map((note) => <li key={note}>{note}</li>)}</ul>
        </section>

        <section className="card mb-6">
          <h2 className="mb-4 text-xl font-semibold text-white">Review and verification history</h2>
          {result.review.artifacts.length === 0 && result.review.development_passports.length === 0 ? <p className="text-sm text-slate-400">No review artifact or development passport is linked to the related sessions.</p> : <ul className="space-y-4">{result.review.artifacts.map((artifact) => <li className="rounded-xl border border-white/10 p-4" key={artifact.artifact_id}>
            <div className="flex flex-wrap items-center justify-between gap-2"><span className="font-mono text-sm text-white">{artifact.passport_id}</span><div className="flex flex-wrap gap-2"><Badge label={`review: ${artifact.reviewer_approval_status}`} /><Badge label={`owner: ${artifact.owner_attestation_status}`} tone={artifact.owner_attestation_status === "attested" ? "border-emerald-300/30 text-emerald-200" : "border-amber-300/30 text-amber-100"} /></div></div>
            <p className="mt-2 text-xs text-slate-400">artifact {artifact.artifact_id} · approval {artifact.approval_status} · verification {artifact.artifact_verification_status} · <Link className="text-cyan-200 underline" href={`/workspace?passport=${encodeURIComponent(artifact.passport_id)}`}>open passport workspace</Link></p>
            <p className="mt-2 text-xs text-slate-400">{artifact.separation_note}</p>
            {artifact.review_decisions.length > 0 && <ul className="mt-2 space-y-1">{artifact.review_decisions.map((decision) => <li className="text-sm text-slate-300" key={decision.audit_id}>{decision.decision} by {decision.reviewer_username ?? "unknown reviewer"} · {new Date(decision.created_at).toLocaleString()}{decision.reason ? ` · "${decision.reason}"` : ""} · audit {decision.audit_id}</li>)}</ul>}
            {artifact.attestations.length > 0 && <ul className="mt-2 space-y-1">{artifact.attestations.map((attestation) => <li className="text-sm text-slate-300" key={attestation.attestation_id}>Owner attestation · rekor {attestation.rekor_status} · {new Date(attestation.created_at).toLocaleString()} · {attestation.attestation_id}</li>)}</ul>}
          </li>)}</ul>}
          {result.review.development_passports.length > 0 && <div className="mt-4"><h3 className="mb-2 text-sm font-semibold text-slate-200">Development passports</h3><ul className="space-y-2">{result.review.development_passports.map((passport) => <li className="text-sm text-slate-300" key={passport.development_passport_id}>{passport.passport_id} · {passport.title} · {passport.submitted_at ? new Date(passport.submitted_at).toLocaleString() : "not submitted"}{passport.artifact_id ? ` · artifact ${passport.artifact_id}` : ""}</li>)}</ul></div>}
          <ul className="mt-4 list-disc space-y-2 pl-5 text-xs leading-6 text-slate-400">{result.review.limitations.map((item) => <li key={item}>{item}</li>)}</ul>
        </section>

        <section className="card mb-6">
          <h2 className="mb-4 text-xl font-semibold text-white">Evidence gaps</h2>
          <ul className="space-y-3">{result.evidence_gaps.map((gap) => <li className="rounded-xl border border-amber-300/20 p-3" key={`${gap.code}:${gap.message}`}>
            <div className="flex flex-wrap items-center justify-between gap-2"><span className="font-mono text-sm text-white">{gap.code}</span><Badge label={gap.severity} tone={gap.severity === "info" ? "border-slate-500/40 text-slate-300" : "border-amber-300/30 text-amber-100"} /></div>
            <p className="mt-2 text-sm text-slate-300">{gap.message}</p>
            <RefList refs={gap.related} />
          </li>)}</ul>
        </section>

        <section className="card">
          <h2 className="mb-4 text-xl font-semibold text-white">Investigation graph</h2>
          <p className="mb-4 text-sm text-slate-300">Relationships between the investigation, commits, files, sessions, agents, models, evidence events, tests, reviewer decisions and owner attestations. Each node keeps the identifier needed to open its underlying evidence record.</p>
          <div className="grid gap-6 lg:grid-cols-2">
            <div>
              <h3 className="mb-2 text-sm font-semibold text-slate-200">Nodes ({result.graph.nodes.length})</h3>
              <ul className="space-y-2">{result.graph.nodes.map((node) => <li className="rounded-xl border border-white/10 p-3" key={node.node_id}>
                <div className="flex flex-wrap items-center justify-between gap-2"><span className="break-all font-mono text-xs text-white">{node.node_id}</span><div className="flex gap-2"><Badge label={node.kind} /><Badge label={node.certainty} tone={certaintyTone(node.certainty)} /></div></div>
                <p className="mt-1 text-xs text-slate-300">{node.label}</p>
                <p className="mt-1 break-all font-mono text-[11px] text-slate-400">navigate: {JSON.stringify(node.navigation)}</p>
                {node.kind === "code_artifact" && typeof node.navigation.passport_id === "string" && <Link className="mt-1 inline-block text-xs text-cyan-200 underline" href={`/workspace?passport=${encodeURIComponent(node.navigation.passport_id)}`}>open passport workspace</Link>}
              </li>)}</ul>
            </div>
            <div>
              <h3 className="mb-2 text-sm font-semibold text-slate-200">Edges ({result.graph.edges.length})</h3>
              <ul className="space-y-2">{result.graph.edges.map((edge) => <li className="rounded-xl border border-white/10 p-3" key={`${edge.source}:${edge.target}:${edge.relationship}`}>
                <p className="break-all font-mono text-[11px] text-slate-200">{edge.source} → {edge.target}</p>
                <p className="mt-1 text-xs text-slate-400"><Badge label={edge.relationship} /> <Badge label={edge.certainty} tone={certaintyTone(edge.certainty)} /> basis {edge.basis}{edge.establishes ? ` · establishes ${edge.establishes}` : ""}{edge.evidence_event_ids.length > 0 ? ` · events ${edge.evidence_event_ids.join(", ")}` : ""}</p>
              </li>)}</ul>
            </div>
          </div>
          <div className="mt-4 text-xs text-slate-400"><p>Reused identifiers: {result.graph.reused_evidence_identifiers.join(", ")}</p>{result.graph.notes.map((note) => <p className="mt-1" key={note}>{note}</p>)}</div>
        </section>
      </>}
    </main>
  </>;
}

export default function InvestigatePage() {
  return <AuthGuard><div className="min-h-screen"><InvestigationContent /></div></AuthGuard>;
}
