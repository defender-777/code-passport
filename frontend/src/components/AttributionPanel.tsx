"use client";

import { Fragment, useEffect, useState } from "react";
import { AlertCircle, ChevronDown, ChevronRight, GitBranch, History } from "lucide-react";
import {
  ApiError,
  getAttributionFile,
  getAttributionGraph,
  type AttributionFileDetail,
  type AttributionGraph,
  type AttributionRegion,
  type AttributionSummary,
} from "@/lib/api";

const CONTRIBUTION_LABELS: Record<string, string> = {
  ai_generated: "AI-generated",
  human_written: "Human-written",
  human_modified: "Human-modified",
  collaborative: "Collaborative",
  unknown: "Unknown",
};

const CONTRIBUTION_TONES: Record<string, string> = {
  ai_generated: "border-cyan-300/30 bg-cyan-300/[.08] text-cyan-100",
  human_written: "border-emerald-300/30 bg-emerald-300/[.08] text-emerald-100",
  human_modified: "border-amber-300/30 bg-amber-300/[.08] text-amber-100",
  collaborative: "border-violet-300/30 bg-violet-300/[.08] text-violet-100",
  unknown: "border-white/15 bg-white/[.04] text-slate-300",
};

const CONTRIBUTION_BARS: Record<string, string> = {
  ai_generated: "h-full bg-cyan-300/70",
  human_written: "h-full bg-emerald-300/70",
  human_modified: "h-full bg-amber-300/70",
  collaborative: "h-full bg-violet-300/70",
  unknown: "h-full bg-slate-400/60",
};

const PROVENANCE_LABELS: Record<string, string> = {
  verified: "Verified evidence",
  user_confirmed: "User-confirmed evidence",
  observed: "Observed evidence",
  inferred: "Inferred (never treated as proof)",
  unknown: "No evidence",
};

function SummaryBadge({ summary }: { readonly summary: AttributionSummary }) {
  const label = CONTRIBUTION_LABELS[summary.classification] ?? summary.classification;
  const tone = CONTRIBUTION_TONES[summary.classification] ?? CONTRIBUTION_TONES.unknown;
  return <span className={`inline-flex rounded-full border px-2.5 py-1 text-xs font-semibold ${tone}`}>{label}</span>;
}

function RegionRow({ region }: { readonly region: AttributionRegion }) {
  const label = CONTRIBUTION_LABELS[region.contribution_type] ?? region.contribution_type;
  const tone = CONTRIBUTION_TONES[region.contribution_type] ?? CONTRIBUTION_TONES.unknown;
  return (
    <li className="flex flex-wrap items-start gap-3 border-b border-white/[.05] px-4 py-3 text-sm last:border-b-0">
      <span className="w-16 shrink-0 font-mono text-xs text-slate-400">L{region.start_line}–{region.end_line}</span>
      <span className={`shrink-0 rounded-full border px-2.5 py-1 text-xs font-semibold ${tone}`}>{label}</span>
      <span className="min-w-0 flex-1 text-slate-300">
        <span className="text-slate-200">{PROVENANCE_LABELS[region.provenance] ?? region.provenance}</span>
        <span className="block text-xs text-slate-400">
          basis: {region.basis}
          {region.agent_identity ? ` · agent: ${region.agent_identity}` : ""}
          {region.model_identifier ? ` · model: ${region.model_identifier}` : " · model: not established by evidence"}
          {region.evidence_event_ids.length > 0 ? ` · evidence: ${region.evidence_event_ids.join(", ")}` : " · no evidence event"}
        </span>
      </span>
    </li>
  );
}

export default function AttributionPanel({
  passportId,
  repositoryIdentifier,
}: {
  readonly passportId?: string;
  readonly repositoryIdentifier?: string;
}) {
  const [graph, setGraph] = useState<AttributionGraph | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [openFile, setOpenFile] = useState<string | null>(null);
  const [detail, setDetail] = useState<AttributionFileDetail | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setGraph(null);
    setError(null);
    setDetail(null);
    setOpenFile(null);
    setLoading(true);
    getAttributionGraph({ passport_id: passportId, repository_identifier: repositoryIdentifier })
      .then((data) => { if (active) setGraph(data); })
      .catch((cause: unknown) => { if (active) setError(cause instanceof ApiError ? cause.message : "Unable to load attribution."); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [passportId, repositoryIdentifier]);

  const toggleFile = (repository: string, path: string) => {
    if (openFile === `${repository}:${path}`) {
      setOpenFile(null);
      setDetail(null);
      return;
    }
    setOpenFile(`${repository}:${path}`);
    setDetail(null);
    setDetailError(null);
    getAttributionFile({ repository_identifier: repository, relative_path: path })
      .then(setDetail)
      .catch((cause: unknown) => setDetailError(cause instanceof ApiError ? cause.message : "Unable to load file attribution."));
  };

  const totalLines = graph ? Math.max(1, graph.total_lines) : 1;

  return (
    <section aria-labelledby="attribution-title" className="card mt-8 !p-0">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[.08] px-5 py-5 sm:px-7">
        <div>
          <h2 className="text-xl text-white" id="attribution-title">Human–AI code attribution</h2>
          <p className="mt-1 text-sm text-slate-300">
            {passportId ? `Scoped to development passport ${passportId}` : "Evidence-backed attribution from hashed file revisions; code without recorded evidence stays unknown"}
          </p>
        </div>
        {graph && <span className="rounded-full border border-white/10 px-3 py-1 text-xs text-slate-300">{graph.total_files} files · {graph.total_lines} lines</span>}
      </div>

      {loading && <p className="px-6 py-8 text-sm text-slate-300">Loading attribution…</p>}
      {error && <div className="m-5 flex gap-3 rounded-xl border border-rose-300/25 bg-rose-300/[.05] p-4 text-sm text-rose-100" role="alert"><AlertCircle aria-hidden="true" className="h-5 w-5 shrink-0" />{error}</div>}

      {!loading && !error && graph && graph.total_files === 0 && (
        <p className="px-6 py-8 text-sm text-slate-300">No attributed revisions recorded yet. Capture file activity from the Code Passport VS Code extension to build a contribution graph.</p>
      )}

      {!loading && !error && graph && graph.total_files > 0 && (
        <>
          <div className="grid gap-4 px-5 py-5 sm:px-7 md:grid-cols-3">
            <div>
              <p className="text-xs uppercase tracking-wider text-slate-400">Contribution graph</p>
              <dl className="mt-3 space-y-2">
                {graph.buckets.filter((bucket) => bucket.lines > 0).map((bucket) => (
                  <div key={bucket.contribution_type}>
                    <div className="flex justify-between text-xs text-slate-300">
                      <dt>{CONTRIBUTION_LABELS[bucket.contribution_type] ?? bucket.contribution_type}</dt>
                      <dd className="font-mono">{bucket.lines} lines · {bucket.regions} regions</dd>
                    </div>
                    <div className="mt-1 h-2 overflow-hidden rounded-full bg-white/[.06]">
                      <div
                        className={CONTRIBUTION_BARS[bucket.contribution_type] ?? CONTRIBUTION_BARS.unknown}
                        style={{ width: `${Math.round((bucket.lines / totalLines) * 100)}%` }}
                      />
                    </div>
                  </div>
                ))}
              </dl>
            </div>
            <div>
              <p className="text-xs uppercase tracking-wider text-slate-400">Coverage</p>
              <p className="mt-3 font-mono text-2xl text-white">{graph.attributed_lines} / {graph.total_lines}</p>
              <p className="text-xs text-slate-400">lines backed by recorded evidence · {graph.unknown_lines} unknown · {graph.total_files} files</p>
              <div className="mt-3 space-y-1 text-xs text-slate-300">
                {Object.entries(graph.file_classifications).map(([name, count]) => (
                  <p key={name}>{CONTRIBUTION_LABELS[name] ?? name}: <span className="font-mono">{count}</span></p>
                ))}
              </div>
            </div>
            <div>
              <p className="text-xs uppercase tracking-wider text-slate-400">Evidence status</p>
              <div className="mt-3 space-y-1 text-xs text-slate-300">
                {Object.keys(graph.provenance_counts).length === 0 && <p>No attributed regions yet.</p>}
                {Object.entries(graph.provenance_counts).map(([name, count]) => (
                  <p key={name}>{PROVENANCE_LABELS[name] ?? name}: <span className="font-mono">{count}</span></p>
                ))}
              </div>
            </div>
          </div>

          <section aria-label="File-level attribution" className="overflow-x-auto border-t border-white/[.08]">
            <table className="w-full min-w-[760px] text-left text-sm">
              <caption className="sr-only">File-level attribution for the latest recorded revision of each file.</caption>
              <thead>
                <tr className="border-b border-white/[.08] text-xs uppercase tracking-wider text-slate-300">
                  <th className="px-5 py-4" scope="col">File</th>
                  <th className="px-5 py-4" scope="col">Revision</th>
                  <th className="px-5 py-4" scope="col">Attribution</th>
                  <th className="px-5 py-4" scope="col">Evidence</th>
                  <th className="px-5 py-4" scope="col">Lines</th>
                  <th className="px-5 py-4" scope="col">Inspect</th>
                </tr>
              </thead>
              <tbody>
                {graph.files.map((file) => {
                  const key = `${file.repository_identifier}:${file.relative_path}`;
                  const isOpen = openFile === key;
                  return (
                    <Fragment key={key}>
                      <tr className="border-b border-white/[.06] hover:bg-white/[.025]">
                        <td className="px-5 py-4 text-slate-100">
                          <span className="font-mono text-xs text-cyan-100">{file.relative_path}</span>
                          <span className="block text-xs text-slate-400">{file.repository_identifier}</span>
                        </td>
                        <td className="px-5 py-4 font-mono text-xs text-slate-300" title={file.commit_sha ?? file.revision_label}>
                          {file.commit_sha ? file.commit_sha.slice(0, 10) : file.revision_label.slice(0, 16)}
                        </td>
                        <td className="px-5 py-4"><SummaryBadge summary={file.summary} /></td>
                        <td className="px-5 py-4 text-xs text-slate-300">
                          {PROVENANCE_LABELS[file.summary.provenance] ?? file.summary.provenance}
                        </td>
                        <td className="px-5 py-4 font-mono text-xs text-slate-300">
                          {file.summary.coverage.attributed_lines}/{file.summary.coverage.total_lines}
                          {file.summary.coverage.unknown_lines > 0 && <span className="block text-slate-500">{file.summary.coverage.unknown_lines} unknown</span>}
                        </td>
                        <td className="px-5 py-4">
                          <button className="btn btn-secondary !px-3 !py-2" onClick={() => toggleFile(file.repository_identifier, file.relative_path)} type="button">
                            {isOpen ? <ChevronDown aria-hidden="true" className="h-4 w-4" /> : <ChevronRight aria-hidden="true" className="h-4 w-4" />}
                            {isOpen ? "Hide" : "Regions"}
                          </button>
                        </td>
                      </tr>
                      {isOpen && (
                        <tr className="border-b border-white/[.06] bg-white/[.015]">
                          <td colSpan={6} className="px-5 py-4">
                            {detailError && <p className="text-sm text-rose-100">{detailError}</p>}
                            {!detail && !detailError && <p className="text-sm text-slate-300">Loading regions…</p>}
                            {detail && (
                              <div className="grid gap-5 lg:grid-cols-2">
                                <div>
                                  <h3 className="mb-2 text-xs uppercase tracking-wider text-slate-400">Code-region attribution</h3>
                                  <ul className="rounded-xl border border-white/[.08]">
                                    {detail.regions.map((region) => <RegionRow key={region.id} region={region} />)}
                                  </ul>
                                </div>
                                <div>
                                  <h3 className="mb-2 flex items-center gap-2 text-xs uppercase tracking-wider text-slate-400">
                                    <History aria-hidden="true" className="h-3.5 w-3.5" /> Contribution history across revisions
                                  </h3>
                                  <ul className="space-y-2 text-xs text-slate-300">
                                    {(detail.history?.length ?? 0) === 0 && <li>No history events recorded yet.</li>}
                                    {detail.history.slice(0, 12).map((event) => (
                                      <li className="rounded-lg border border-white/[.08] px-3 py-2" key={event.id}>
                                        <span className="font-semibold text-slate-200">{event.event_type}</span>
                                        <span className="ml-2 font-mono text-slate-400">{event.to_commit_sha ? event.to_commit_sha.slice(0, 10) : "worktree"}</span>
                                        <span className="block text-slate-400">{new Date(event.occurred_at).toLocaleString()}</span>
                                        {event.detail && <span className="block break-words text-slate-500">{JSON.stringify(event.detail)}</span>}
                                      </li>
                                    ))}
                                  </ul>
                                  <h3 className="mb-2 mt-4 flex items-center gap-2 text-xs uppercase tracking-wider text-slate-400">
                                    <GitBranch aria-hidden="true" className="h-3.5 w-3.5" /> Recorded revisions
                                  </h3>
                                  <ul className="space-y-1 text-xs text-slate-300">
                                    {detail.revisions.map((revision) => (
                                      <li key={revision.revision_id} className="font-mono">
                                        {revision.revision_label.slice(0, 24)} · {revision.line_count} lines
                                        {revision.change_kind ? ` · ${revision.change_kind}` : ""}
                                      </li>
                                    ))}
                                  </ul>
                                </div>
                              </div>
                            )}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </section>

          {graph.commit_changes.length > 0 && (
            <div className="border-t border-white/[.08] px-5 py-5 sm:px-7">
              <h3 className="text-xs uppercase tracking-wider text-slate-400">Attribution changes by commit</h3>
              <ul className="mt-3 space-y-1 text-xs text-slate-300">
                {graph.commit_changes.slice(0, 10).map((change, index) => (
                  <li key={`${change.relative_path}-${index}`}>
                    <span className="font-mono text-slate-400">{change.commit_sha ? change.commit_sha.slice(0, 10) : "worktree"}</span>
                    <span className="mx-2 font-semibold text-slate-200">{change.event_type}</span>
                    <span className="font-mono">{change.relative_path}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          <div className="border-t border-white/[.08] px-5 py-4 sm:px-7">
            <p className="text-xs uppercase tracking-wider text-slate-400">What this cannot establish</p>
            <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-slate-400">
              {graph.noted_limitations.map((limitation) => <li key={limitation}>{limitation}</li>)}
            </ul>
          </div>
        </>
      )}
    </section>
  );
}
