"use client";

import { Suspense, useCallback, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { AlertCircle, RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import Navigation from "@/components/Navigation";
import AuthGuard from "@/components/AuthGuard";
import { ApiError, getSessionVerification, listDevelopmentSessions, type DevelopmentSessionRead, type SessionVerificationReport } from "@/lib/api";

function VerificationContent() {
  const searchParams = useSearchParams();
  const requestedSession = searchParams.get("session");
  const [sessions, setSessions] = useState<DevelopmentSessionRead[]>([]);
  const [selectedId, setSelectedId] = useState("");
  const [report, setReport] = useState<SessionVerificationReport | null>(null);
  const [loadingSessions, setLoadingSessions] = useState(true);
  const [loadingReport, setLoadingReport] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadSessions = useCallback(async () => {
    setLoadingSessions(true);
    setError(null);
    try {
      const result = await listDevelopmentSessions(100, 0);
      setSessions(result.items);
      setSelectedId((current) => {
        const preferred = requestedSession ?? current;
        return preferred && result.items.some((item) => item.id === preferred) ? preferred : result.items[0]?.id ?? "";
      });
    } catch (cause) {
      setError(cause instanceof ApiError ? cause.message : "Unable to load development sessions.");
    } finally {
      setLoadingSessions(false);
    }
  }, [requestedSession]);

  useEffect(() => { void loadSessions(); }, [loadSessions]);

  useEffect(() => {
    if (!selectedId) { setReport(null); return; }
    let active = true;
    setLoadingReport(true);
    setError(null);
    setReport(null);
    getSessionVerification(selectedId).then((result) => {
      if (active) setReport(result);
    }).catch((cause: unknown) => {
      if (active) setError(cause instanceof ApiError ? cause.message : "Unable to verify this session.");
    }).finally(() => {
      if (active) setLoadingReport(false);
    });
    return () => { active = false; };
  }, [selectedId]);

  const selected = sessions.find((item) => item.id === selectedId);
  const statusTone = report?.verification_status === "invalid" ? "text-rose-200" : report?.verification_status === "evidence_consistent" ? "text-emerald-200" : "text-amber-100";

  return <>
    <Navigation />
    <main className="mx-auto max-w-[1440px] px-5 py-10 sm:px-8 lg:px-12">
      <header className="mb-8 flex flex-wrap items-end justify-between gap-4">
        <div><p className="mb-3 text-xs font-bold uppercase tracking-[.22em] text-cyan-200">Phase 4 · Verification</p><h1 className="text-4xl text-white sm:text-5xl">Session verification</h1><p className="mt-4 max-w-3xl leading-7 text-slate-300">Inspect evidence-chain integrity, validation findings, and commit-to-file activity correlation for your development sessions.</p></div>
        <button className="btn btn-secondary" disabled={loadingSessions} onClick={() => { void loadSessions(); }} type="button"><RefreshCw aria-hidden="true" className="h-4 w-4" />Refresh sessions</button>
      </header>

      {error && <div className="mb-6 flex gap-3 rounded-xl border border-rose-300/25 bg-rose-300/[.05] p-4 text-sm text-rose-100" role="alert"><AlertCircle aria-hidden="true" className="h-5 w-5 shrink-0" />{error}</div>}

      <section className="card mb-6">
        <label className="mb-2 block text-sm font-semibold text-slate-200" htmlFor="session-select">Development session</label>
        {loadingSessions ? <p className="text-sm text-slate-300">Loading your sessions…</p> : sessions.length === 0 ? <p className="text-sm text-slate-300">No development sessions found. Start a session from the IDE extension to create evidence.</p> : <select className="select" id="session-select" onChange={(event) => setSelectedId(event.target.value)} value={selectedId}>{sessions.map((session) => <option key={session.id} value={session.id}>{session.repository_name || session.repository_identifier} · {new Date(session.started_at).toLocaleString()} · {session.status}</option>)}</select>}
        {selected && <p className="mt-3 break-all text-xs text-slate-400">{selected.repository_identifier} · {selected.event_count} evidence events · {selected.id}</p>}
      </section>

      {loadingReport && <div className="card text-sm text-slate-300">Building verification report…</div>}
      {report && <>
        <section className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <article className="card"><p className="text-xs text-slate-400">Verification status</p><p className={`mt-3 text-xl font-bold ${statusTone}`}>{report.verification_status.replace(/_/g, " ")}</p></article>
          <article className="card"><p className="text-xs text-slate-400">Evidence integrity</p><p className="mt-3 text-xl font-bold text-white">{report.integrity?.status ?? "unavailable"}</p></article>
          <article className="card"><p className="text-xs text-slate-400">Evidence events</p><p className="mt-3 text-3xl font-semibold text-white">{report.counts.total_events}</p></article>
          <article className="card"><p className="text-xs text-slate-400">Findings</p><p className="mt-3 text-3xl font-semibold text-white">{report.findings.length}</p></article>
        </section>

        <section className="card mb-6">
          <div className="flex items-start gap-3"><ShieldAlert aria-hidden="true" className="mt-1 h-6 w-6 shrink-0 text-amber-200" /><div><h2 className="text-xl font-semibold text-white">Attribution remains INCONCLUSIVE</h2><p className="mt-2 text-sm leading-6 text-slate-300">A valid evidence chain establishes integrity of recorded events, not that every client-reported event is true or who authored the code. Human review is required; this report never authorizes signing.</p><p className="mt-3 text-xs font-semibold text-amber-100">Review required: {report.review_required ? "Yes" : "No"} · Signing allowed: {report.signing_allowed ? "Yes" : "No"}</p></div></div>
        </section>

        <section className="mb-6 grid gap-6 lg:grid-cols-2">
          <div className="card"><h2 className="mb-4 text-lg font-semibold text-white">Evidence and correlation counts</h2><dl className="grid grid-cols-2 gap-4 text-sm">{Object.entries(report.counts).map(([key, value]) => <div key={key}><dt className="text-xs text-slate-400">{key.replace(/_/g, " ")}</dt><dd className="mt-1 text-xl font-semibold text-white">{value}</dd></div>)}</dl></div>
          <div className="card"><h2 className="mb-4 text-lg font-semibold text-white">Integrity details</h2><dl className="space-y-3 text-sm"><div><dt className="text-slate-400">Verified events</dt><dd className="text-white">{report.integrity?.verified_events ?? "—"}</dd></div><div><dt className="text-slate-400">Unverifiable events</dt><dd className="text-white">{report.integrity?.unverifiable_events ?? "—"}</dd></div><div><dt className="text-slate-400">Tampered events</dt><dd className="text-white">{report.integrity?.tampered_events ?? "—"}</dd></div><div><dt className="text-slate-400">Missing sequence numbers</dt><dd className="break-all text-white">{report.integrity?.missing_sequences?.join(", ") || "None reported"}</dd></div></dl></div>
        </section>

        <section className="card mb-6"><h2 className="mb-4 text-lg font-semibold text-white">Findings</h2>{report.findings.length === 0 ? <p className="flex items-center gap-2 text-sm text-emerald-100"><ShieldCheck aria-hidden="true" className="h-4 w-4" />No findings were returned. Attribution still remains inconclusive.</p> : <ul className="space-y-3">{report.findings.map((finding, index) => <li className="rounded-xl border border-white/10 p-4" key={finding.code + index}><div className="flex flex-wrap items-center justify-between gap-2"><span className="font-mono text-sm text-white">{finding.code}</span><span className="rounded-full border border-white/10 px-2 py-1 text-xs uppercase text-slate-300">{finding.severity}</span></div><p className="mt-2 text-sm leading-6 text-slate-300">{finding.message}</p></li>)}</ul>}</section>

        <section className="mb-6 grid gap-6 lg:grid-cols-2">
          <div className="card"><h2 className="mb-3 text-lg font-semibold text-white">Committed paths without IDE activity</h2>{report.correlation.unmatched_commit_paths.length ? <ul className="space-y-2">{report.correlation.unmatched_commit_paths.map((path) => <li className="break-all font-mono text-xs text-amber-100" key={path}>{path}</li>)}</ul> : <p className="text-sm text-slate-300">None reported.</p>}</div>
          <div className="card"><h2 className="mb-3 text-lg font-semibold text-white">IDE activity absent from commit metadata</h2>{report.correlation.uncommitted_activity_paths.length ? <ul className="space-y-2">{report.correlation.uncommitted_activity_paths.map((path) => <li className="break-all font-mono text-xs text-slate-200" key={path}>{path}</li>)}</ul> : <p className="text-sm text-slate-300">None reported.</p>}</div>
        </section>
        {report.correlation.path_lists_truncated && <p className="mb-5 text-xs text-amber-100">Path samples were truncated by the API. Counts include the full comparison.</p>}
        <section className="card"><h2 className="mb-3 text-lg font-semibold text-white">Limitations</h2><ul className="list-disc space-y-2 pl-5 text-sm leading-6 text-slate-300">{report.limitations.map((item) => <li key={item}>{item}</li>)}</ul></section>
      </>}
    </main>
  </>;
}

export default function VerificationPage() {
  return <AuthGuard><div className="min-h-screen"><Suspense fallback={null}><VerificationContent /></Suspense></div></AuthGuard>;
}
