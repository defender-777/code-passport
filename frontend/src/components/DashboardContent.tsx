"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { AlertCircle, ArrowUpRight, Boxes, ChevronLeft, ChevronRight, CircleCheck, Clock3, ShieldAlert } from "lucide-react";
import Navigation from "@/components/Navigation";
import { useAuth } from "@/components/AuthProvider";
import AttributionPanel from "@/components/AttributionPanel";
import { ApiError, listArtifacts, listDevelopmentPassports, type ApiArtifact, type DevelopmentPassport } from "@/lib/api";

const PAGE_SIZE = 20;

export default function DashboardContent() {
  const { session } = useAuth();
  const [artifacts, setArtifacts] = useState<ApiArtifact[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [passports, setPassports] = useState<DevelopmentPassport[]>([]);
  const [attributionPassport, setAttributionPassport] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setArtifacts([]);
    setTotal(0);
    setError(null);
    setLoading(true);
    listArtifacts(PAGE_SIZE, offset).then((page) => {
      if (active) {
        setArtifacts(page.items);
        setTotal(page.total);
        setOffset(page.offset);
      }
    }).catch((cause: unknown) => {
      if (active) setError(cause instanceof ApiError ? cause.message : "Unable to load artifacts.");
    }).finally(() => {
      if (active) setLoading(false);
    });
    return () => { active = false; };
  }, [session?.id, offset]);

  useEffect(() => {
    let active = true;
    listDevelopmentPassports(20, 0).then((page) => {
      if (active) setPassports(page.items);
    }).catch(() => {
      if (active) setPassports([]);
    });
    return () => { active = false; };
  }, [session?.id, offset]);

  const isPrivileged = session?.role === "reviewer" || session?.role === "admin";
  const roleTitle = session?.role === "admin" ? "Admin dashboard" : session?.role === "reviewer" ? "Reviewer dashboard" : "Owner dashboard";
  const scopeLabel = isPrivileged ? "All artifacts visible to reviewers" : "Your artifacts";
  const pending = artifacts.filter((artifact) => artifact.approval_status === "pending").length;
  const reviewed = artifacts.filter((artifact) => artifact.approval_status === "approved" || artifact.approval_status === "rejected").length;
  const pageNumber = Math.floor(offset / PAGE_SIZE) + 1;
  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const stats = [
    { label: isPrivileged ? "Artifacts visible" : "Your artifacts", value: String(total), icon: Boxes, tone: "text-cyan-200" },
    { label: "Awaiting review (this page)", value: String(pending), icon: Clock3, tone: "text-amber-200" },
    { label: "Reviewed (this page)", value: String(reviewed), icon: CircleCheck, tone: "text-emerald-200" },
  ];

  return <>
    <Navigation />
    <div className="mx-auto max-w-[1440px] px-5 py-12 sm:px-8 lg:px-12">
      <header className="mb-10 flex flex-wrap items-end justify-between gap-5">
        <div><p className="mb-3 text-xs font-bold uppercase tracking-[.22em] text-cyan-200">Private workspace</p><h1 className="text-4xl text-white sm:text-5xl">{roleTitle}</h1><p className="mt-4 max-w-2xl leading-7 text-slate-300">{scopeLabel}. Values are live API data, not illustrative samples.</p></div>
        <Link className="btn btn-primary" href="/workspace">Open workspace <ArrowUpRight aria-hidden="true" className="h-4 w-4" /></Link>
      </header>

      <section aria-label="Artifact summary" className="mb-8 grid gap-4 md:grid-cols-3">
        {stats.map(({ icon: Icon, label, value, tone }) => <article className="card !p-5" key={label}><div className="flex items-center justify-between"><p className="text-sm text-slate-300">{label}</p><Icon aria-hidden="true" className={`h-5 w-5 ${tone}`} /></div><p className="mt-5 font-mono text-3xl text-white">{value}</p></article>)}
      </section>

      <section aria-labelledby="artifacts-title" className="card !p-0">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[.08] px-5 py-5 sm:px-7"><div><h2 className="text-xl text-white" id="artifacts-title">Artifacts</h2><p className="mt-1 text-sm text-slate-300">Server-owned source digest, risk, and review status</p></div><span className="rounded-full border border-white/10 px-3 py-1 text-xs text-slate-300">{total} total</span></div>
        {loading && <p className="px-6 py-8 text-sm text-slate-300">Loading artifacts…</p>}
        {error && <div className="m-5 flex gap-3 rounded-xl border border-rose-300/25 bg-rose-300/[.05] p-4 text-sm text-rose-100" role="alert"><AlertCircle aria-hidden="true" className="h-5 w-5 shrink-0" />{error}</div>}
        {!loading && !error && artifacts.length === 0 && <div className="px-6 py-12 text-center"><ShieldAlert aria-hidden="true" className="mx-auto h-8 w-8 text-cyan-200" /><h3 className="mt-4 text-lg text-white">No artifacts on this page</h3><p className="mt-2 text-sm text-slate-300">Submit source from the workspace to create an evidence record.</p><Link className="mt-5 inline-flex text-sm font-semibold text-cyan-200 hover:text-white" href="/workspace">Go to workspace <ArrowUpRight aria-hidden="true" className="ml-1 h-4 w-4" /></Link></div>}
        {!loading && artifacts.length > 0 && <div aria-label={scopeLabel} className="overflow-x-auto" role="region" tabIndex={0}><table className="w-full min-w-[760px] text-left text-sm"><caption className="sr-only">{scopeLabel}; pending and reviewed summary counts apply only to this page.</caption><thead><tr className="border-b border-white/[.08] text-xs uppercase tracking-wider text-slate-300"><th className="px-5 py-4" scope="col">Passport ID</th><th className="px-5 py-4" scope="col">Attribution</th><th className="px-5 py-4" scope="col">Risk</th><th className="px-5 py-4" scope="col">Review</th><th className="px-5 py-4" scope="col">SHA-256</th><th className="px-5 py-4" scope="col">Created</th></tr></thead><tbody>{artifacts.map((artifact) => <tr className="border-b border-white/[.06] hover:bg-white/[.025]" key={artifact.id}><td className="px-5 py-4 font-mono text-xs text-cyan-100"><Link className="hover:text-white hover:underline" href={`/workspace?passport=${encodeURIComponent(artifact.passport_id)}`}>{artifact.passport_id}</Link></td><td className="px-5 py-4"><span className="font-semibold text-amber-100">INCONCLUSIVE</span><span className="mt-1 block text-xs text-slate-300">Client claims unverified</span></td><td className="px-5 py-4 capitalize text-slate-200">{artifact.risk_class}</td><td className="px-5 py-4 capitalize text-slate-200">{artifact.approval_status.replace(/_/g, " ")}</td><td className="px-5 py-4 font-mono text-xs text-slate-300" title={artifact.content_hash}>{artifact.content_hash.slice(0, 16)}…</td><td className="px-5 py-4 text-xs text-slate-300">{new Date(artifact.created_at).toLocaleString()}</td></tr>)}</tbody></table></div>}
        {total > PAGE_SIZE && <nav aria-label="Artifact pages" className="flex items-center justify-between border-t border-white/[.08] px-4 py-3"><button aria-label="Previous artifact page" className="btn btn-secondary !px-3 !py-2" disabled={offset === 0 || loading} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))} type="button"><ChevronLeft aria-hidden="true" className="h-4 w-4" />Previous</button><span className="text-xs text-slate-300">Page {pageNumber} / {pageCount}</span><button aria-label="Next artifact page" className="btn btn-secondary !px-3 !py-2" disabled={offset + PAGE_SIZE >= total || loading} onClick={() => setOffset(offset + PAGE_SIZE)} type="button">Next<ChevronRight aria-hidden="true" className="h-4 w-4" /></button></nav>}
      </section>

      <section aria-labelledby="passports-title" className="card mt-8 !p-0">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[.08] px-5 py-5 sm:px-7"><div><h2 className="text-xl text-white" id="passports-title">Development passports</h2><p className="mt-1 text-sm text-slate-300">Session evidence consolidated for review; the evidence digest is bound to the signed attestation on submission</p></div><span className="rounded-full border border-white/10 px-3 py-1 text-xs text-slate-300">{passports.length} loaded</span></div>
        {passports.length === 0 && <p className="px-6 py-8 text-sm text-slate-300">No development passports yet. Create one from a completed development session via the VS Code extension.</p>}
        {passports.length > 0 && <div className="overflow-x-auto" role="region" tabIndex={0}><table className="w-full min-w-[820px] text-left text-sm"><caption className="sr-only">Development passports consolidating session evidence.</caption><thead><tr className="border-b border-white/[.08] text-xs uppercase tracking-wider text-slate-300"><th className="px-5 py-4" scope="col">Passport ID</th><th className="px-5 py-4" scope="col">Title</th><th className="px-5 py-4" scope="col">Repository</th><th className="px-5 py-4" scope="col">Events</th><th className="px-5 py-4" scope="col">Commits</th><th className="px-5 py-4" scope="col">Agent events</th><th className="px-5 py-4" scope="col">Review</th><th className="px-5 py-4" scope="col">Created</th><th className="px-5 py-4" scope="col">Attribution</th></tr></thead><tbody>{passports.map((passport) => <tr className="border-b border-white/[.06] hover:bg-white/[.025]" key={passport.id}><td className="px-5 py-4 font-mono text-xs text-cyan-100">{passport.passport_id}</td><td className="px-5 py-4 text-slate-100">{passport.title}</td><td className="px-5 py-4 text-slate-200">{passport.repository_identifier}{passport.git_branch ? <span className="block text-xs text-slate-400">{passport.git_branch}</span> : null}</td><td className="px-5 py-4 font-mono text-slate-200">{passport.event_count}</td><td className="px-5 py-4 font-mono text-slate-200">{passport.commit_count}</td><td className="px-5 py-4 font-mono text-slate-200">{passport.agent_event_count}</td><td className="px-5 py-4 text-slate-200">{passport.submitted_at ? "Submitted" : "Draft"}</td><td className="px-5 py-4 text-xs text-slate-300">{new Date(passport.created_at).toLocaleString()}</td><td className="px-5 py-4"><button className="btn btn-secondary !px-3 !py-2" onClick={() => setAttributionPassport(attributionPassport === passport.passport_id ? null : passport.passport_id)} type="button">{attributionPassport === passport.passport_id ? "Show all" : "Inspect"}</button></td></tr>)}</tbody></table></div>}
      </section>

      <AttributionPanel passportId={attributionPassport ?? undefined} />
      <p className="mt-5 text-xs leading-6 text-slate-400">Attribution remains inconclusive. Any author, model, or prompt statements supplied by a client are claims, not verified provenance.</p>
    </div>
  </>;
}
