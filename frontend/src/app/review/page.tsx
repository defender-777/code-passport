"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { AlertCircle, Check, ChevronLeft, ChevronRight, RefreshCw, X } from "lucide-react";
import Navigation from "@/components/Navigation";
import AuthGuard from "@/components/AuthGuard";
import { ApiError, decideArtifact, getArtifact, listAuditLogs, listReviewQueue, type ApiArtifact, type ApprovalAudit } from "@/lib/api";

const PAGE_SIZE = 20;

function ReviewContent() {
  const [queue, setQueue] = useState<ApiArtifact[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selected, setSelected] = useState<ApiArtifact | null>(null);
  const detailRequestId = useRef(0);
  const [audit, setAudit] = useState<ApprovalAudit[]>([]);
  const [reason, setReason] = useState("");
  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadQueue = useCallback(async (currentOffset: number): Promise<void> => {
    setLoading(true);
    setError(null);
    try {
      const page = await listReviewQueue(PAGE_SIZE, currentOffset);
      setQueue(page.items);
      setTotal(page.total);
      setOffset(page.offset);
      if (selectedId && !page.items.some((artifact) => artifact.id === selectedId)) {
        detailRequestId.current += 1;
        setSelectedId(null);
        setSelected(null);
      }
    } catch (cause) {
      setQueue([]);
      setError(cause instanceof ApiError ? cause.message : "Unable to load the review queue.");
    } finally {
      setLoading(false);
    }
  }, [selectedId]);

  const loadAudit = useCallback(async (): Promise<void> => {
    setAuditError(null);
    try {
      setAudit(await listAuditLogs(100, 0));
    } catch (cause) {
      setAudit([]);
      setAuditError(cause instanceof ApiError ? cause.message : "Unable to load review history.");
    }
  }, []);

  useEffect(() => {
    void loadQueue(0);
    void loadAudit();
  }, [loadQueue, loadAudit]);

  const openArtifact = async (artifactId: string): Promise<void> => {
    const requestId = ++detailRequestId.current;
    setSelectedId(artifactId);
    setSelected(null);
    setDetailLoading(true);
    setError(null);
    try {
      const artifact = await getArtifact(artifactId);
      if (requestId === detailRequestId.current) setSelected(artifact);
    } catch (cause) {
      if (requestId === detailRequestId.current) {
        setError(cause instanceof ApiError ? cause.message : "Unable to load artifact details.");
      }
    } finally {
      if (requestId === detailRequestId.current) setDetailLoading(false);
    }
  };

  const decide = async (decision: "approve" | "reject"): Promise<void> => {
    if (!selected) return;
    const artifactId = selected.id;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const updated = await decideArtifact(artifactId, decision, reason);
      if (selectedId === artifactId) setSelected(updated);
      setNotice(`Artifact ${decision === "approve" ? "approved" : "rejected"}. The backend recorded this decision in the audit history.`);
      setReason("");
      await Promise.all([loadQueue(offset), loadAudit()]);
    } catch (cause) {
      setError(cause instanceof ApiError ? cause.message : `Unable to ${decision} this artifact.`);
    } finally {
      setBusy(false);
    }
  };

  const selectedAudit = audit.filter((event) => event.artifact_id === selectedId);
  const pageNumber = Math.floor(offset / PAGE_SIZE) + 1;
  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return <>
    <Navigation />
    <div className="mx-auto max-w-[1440px] px-5 py-10 sm:px-8 lg:px-12">
      <header className="mb-8 flex flex-wrap items-end justify-between gap-4"><div><p className="mb-3 text-xs font-bold uppercase tracking-[.22em] text-violet-200">Reviewer tools</p><h1 className="text-4xl text-white sm:text-5xl">Review queue</h1><p className="mt-4 max-w-3xl leading-7 text-slate-300">Review pending artifact evidence and record an approval decision with an optional reason. Backend authorization and audit logging are authoritative.</p></div><button className="btn btn-secondary" disabled={loading} onClick={() => { void Promise.all([loadQueue(offset), loadAudit()]); }} type="button"><RefreshCw aria-hidden="true" className="h-4 w-4" />Refresh</button></header>
      {error && <div className="mb-5 flex gap-3 rounded-xl border border-rose-300/25 bg-rose-300/[.05] p-4 text-sm text-rose-100" role="alert"><AlertCircle aria-hidden="true" className="h-5 w-5 shrink-0" />{error}</div>}
      {notice && <p className="mb-5 rounded-xl border border-emerald-200/20 bg-emerald-200/[.04] p-4 text-sm text-emerald-100" role="status">{notice}</p>}

      <section className="grid items-start gap-6 xl:grid-cols-[minmax(320px,.72fr)_minmax(0,1.28fr)]">
        <div className="card !p-0"><div className="flex items-center justify-between border-b border-white/[.08] px-5 py-4"><div><h2 className="font-semibold text-white">Pending artifacts</h2><p className="mt-1 text-xs text-slate-300">{total} waiting in the queue</p></div><span className="rounded-full border border-amber-200/20 px-3 py-1 text-xs text-amber-100">Page {pageNumber} / {pageCount}</span></div>
          {loading && <p className="px-5 py-8 text-sm text-slate-300">Loading review queue…</p>}
          {!loading && !error && queue.length === 0 && <p className="px-5 py-10 text-sm text-slate-300">No pending artifacts are available for review.</p>}
          {!loading && queue.length > 0 && <ul className="divide-y divide-white/[.07]">{queue.map((artifact) => <li key={artifact.id}><button aria-current={selectedId === artifact.id ? "true" : undefined} className={`w-full px-5 py-4 text-left transition hover:bg-white/[.03] ${selectedId === artifact.id ? "bg-cyan-300/[.05]" : ""}`} onClick={() => { void openArtifact(artifact.id); }} type="button"><span className="flex items-center justify-between gap-3"><span className="truncate font-mono text-xs text-cyan-100">{artifact.passport_id}</span><span className="shrink-0 text-xs text-amber-100">Pending</span></span><span className="mt-2 block text-xs text-slate-300">{artifact.language} · {new Date(artifact.created_at).toLocaleString()}</span><span className="mt-2 block truncate font-mono text-[11px] text-slate-400">SHA-256 {artifact.content_hash}</span></button></li>)}</ul>}
          <div className="flex items-center justify-between border-t border-white/[.08] px-4 py-3"><button aria-label="Previous review queue page" className="btn btn-secondary !px-3 !py-2" disabled={offset === 0 || loading} onClick={() => { void loadQueue(Math.max(0, offset - PAGE_SIZE)); }} type="button"><ChevronLeft aria-hidden="true" className="h-4 w-4" />Previous</button><button aria-label="Next review queue page" className="btn btn-secondary !px-3 !py-2" disabled={offset + PAGE_SIZE >= total || loading} onClick={() => { void loadQueue(offset + PAGE_SIZE); }} type="button">Next<ChevronRight aria-hidden="true" className="h-4 w-4" /></button></div>
        </div>

        <div className="space-y-6">
          <section aria-labelledby="artifact-detail-title" className="card">
            <h2 className="mb-4 text-xl text-white" id="artifact-detail-title">Artifact detail</h2>
            {detailLoading && <p className="text-sm text-slate-300">Loading full artifact…</p>}
            {!detailLoading && !selected && <p className="text-sm leading-6 text-slate-300">Select a pending artifact to inspect its exact source, digest, metadata, and review controls.</p>}
            {!detailLoading && selected && <>
              <dl className="mb-5 grid gap-4 text-sm sm:grid-cols-2"><div><dt className="text-xs text-slate-300">Passport ID</dt><dd className="mt-1 break-all font-mono text-cyan-100">{selected.passport_id}</dd></div><div><dt className="text-xs text-slate-300">Created</dt><dd className="mt-1 text-slate-100">{new Date(selected.created_at).toLocaleString()}</dd></div><div><dt className="text-xs text-slate-300">Attribution</dt><dd className="mt-1 font-semibold text-amber-100">INCONCLUSIVE</dd></div><div><dt className="text-xs text-slate-300">Author/model claims</dt><dd className="mt-1 text-slate-200">Not verified; not supplied as evidence</dd></div><div className="sm:col-span-2"><dt className="text-xs text-slate-300">Content SHA-256</dt><dd className="mt-1 break-all font-mono text-xs text-slate-200">{selected.content_hash}</dd></div></dl>
              <div className="mb-5 overflow-hidden rounded-xl border border-white/[.09]"><div className="border-b border-white/[.08] bg-white/[.025] px-4 py-3 text-xs font-semibold uppercase tracking-wider text-slate-300">Submitted source · {selected.language}</div><pre className="max-h-[440px] overflow-auto p-4 text-xs leading-6 text-slate-200"><code>{selected.source_code}</code></pre></div>
              {selected.approval_status === "pending" && <><label className="mb-2 block text-sm font-semibold text-slate-200" htmlFor="review-reason">Decision reason <span className="font-normal text-slate-400">(optional)</span></label><textarea className="textarea mb-4 min-h-24" id="review-reason" maxLength={2000} onChange={(event) => setReason(event.target.value)} placeholder="Record a concise reason for this decision…" value={reason} /><div className="flex flex-wrap gap-3"><button className="btn btn-primary disabled:opacity-50" disabled={busy} onClick={() => { void decide("approve"); }} type="button"><Check aria-hidden="true" className="h-4 w-4" />{busy ? "Saving…" : "Approve artifact"}</button><button className="btn btn-secondary border-rose-200/20 text-rose-100 hover:border-rose-200/40 disabled:opacity-50" disabled={busy} onClick={() => { void decide("reject"); }} type="button"><X aria-hidden="true" className="h-4 w-4" />Reject artifact</button></div></>}
              {selected.approval_status !== "pending" && <p className="rounded-lg border border-white/10 p-3 text-sm text-slate-200">Current decision: <span className="font-semibold capitalize">{selected.approval_status}</span>. Decisions are recorded by the backend and cannot be changed here.</p>}
            </>}
          </section>

          <section aria-labelledby="audit-title" className="card"><div className="mb-4 flex flex-wrap items-center justify-between gap-3"><div><h2 className="text-xl text-white" id="audit-title">Review audit history</h2><p className="mt-1 text-xs text-slate-300">Latest server-recorded decisions</p></div><span className="rounded-full border border-white/10 px-3 py-1 text-xs text-slate-300">{audit.length} loaded</span></div>
            {auditError && <p className="mb-3 text-sm text-rose-100">{auditError}</p>}
            {audit.length === 0 && !auditError && <p className="text-sm text-slate-300">No review decisions have been recorded yet.</p>}
            {selectedId && selectedAudit.length === 0 && <p className="mb-3 text-xs text-slate-300">No audit event for the selected artifact is in the latest loaded records.</p>}
            {audit.length > 0 && <div className="overflow-x-auto"><table className="w-full min-w-[580px] text-left text-xs"><caption className="sr-only">Recent approval and rejection audit records.</caption><thead><tr className="border-b border-white/[.08] text-slate-300"><th className="py-3 pr-3" scope="col">Decision</th><th className="py-3 pr-3" scope="col">Artifact ID</th><th className="py-3 pr-3" scope="col">Reviewer</th><th className="py-3 pr-3" scope="col">Reason</th><th className="py-3" scope="col">Time</th></tr></thead><tbody>{audit.map((event) => <tr className={`border-b border-white/[.05] ${event.artifact_id === selectedId ? "bg-cyan-300/[.04]" : ""}`} key={event.id}><td className={`py-3 pr-3 font-semibold capitalize ${event.decision === "approved" ? "text-emerald-100" : "text-rose-100"}`}>{event.decision}</td><td className="py-3 pr-3 font-mono text-slate-300">{event.artifact_id.slice(0, 12)}…</td><td className="py-3 pr-3 font-mono text-slate-300">{event.reviewer_id.slice(0, 12)}…</td><td className="max-w-48 whitespace-normal py-3 pr-3 text-slate-200">{event.reason || "—"}</td><td className="py-3 text-slate-300">{new Date(event.created_at).toLocaleString()}</td></tr>)}</tbody></table></div>}
          </section>
        </div>
      </section>
    </div>
  </>;
}

export default function ReviewPage() {
  return <AuthGuard allowedRoles={["reviewer", "admin"]}><main className="min-h-screen"><ReviewContent /></main></AuthGuard>;
}
