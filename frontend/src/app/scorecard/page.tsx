"use client";

import { Suspense, useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { AlertCircle, AlertTriangle, CheckCircle2, RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import Navigation from "@/components/Navigation";
import AuthGuard from "@/components/AuthGuard";
import {
  ApiError,
  generateArtifactScorecard,
  generateDevelopmentPassportScorecard,
  getArtifactScorecard,
  getDevelopmentPassportScorecard,
  getScorecard,
  listArtifacts,
  listArtifactScorecards,
  listDevelopmentPassportScorecards,
  listDevelopmentPassports,
  recalculateArtifactScorecard,
  recalculateDevelopmentPassportScorecard,
  type ApiArtifact,
  type DevelopmentPassport,
  type Scorecard,
  type ScorecardCriterion,
  type ScorecardDimension,
  type ScorecardSummary,
} from "@/lib/api";

type Subject =
  | { kind: "artifact"; id: string }
  | { kind: "passport"; id: string }
  | { kind: "scorecard"; id: string };

const ATTRIBUTION_LABELS: Record<string, string> = {
  human_authored: "Human-authored",
  agent_assisted: "Agent-assisted",
  ai_generated: "AI-generated",
  unknown: "Unknown",
};

function attributionLabel(claim: string): string {
  return ATTRIBUTION_LABELS[claim] ?? "Unknown";
}

function attributionExplanation(claim: string, basis = ""): string {
  if (claim === "ai_generated") {
    return "A server-recorded generation record owned by the artifact owner is bound to this exact artifact content hash. The model identity remains provider-reported, not independently verified.";
  }
  if (claim === "agent_assisted") {
    return "Agent activity is linked to this artifact's development evidence. Recorded agent activity shows an agent was involved; it does not establish that the artifact was generated entirely by AI.";
  }
  if (claim === "human_authored") {
    if (basis === "user_confirmed_human_authorship") {
      return "Human authorship is confirmed by the developer in line-level attribution evidence. User confirmation is recorded from explicit authorship-confirmation events, is not independently verified, and is never inferred from file activity or the absence of AI evidence.";
    }
    return "Human authorship is declared in the signed in-toto statement for this contribution. The declaration is recorded by the submission workflow and is not independently verified; it is not inferred from the absence of AI evidence.";
  }
  return "The available evidence does not support a human or AI attribution claim, so no attribution is asserted. Recorded file or commit activity without explicit authorship evidence leaves authorship unknown.";
}

function runNotice(reused: boolean, mode: "generate" | "recalculate"): string {
  if (reused) {
    return "The stored scorecard already matches this evidence snapshot; no duplicate was created.";
  }
  if (mode === "generate") {
    return "Scorecard generated from the current evidence snapshot.";
  }
  return "Scorecard recalculated against the current evidence snapshot.";
}

function statusTone(status: string): string {
  if (status === "satisfied" || status === "evidence_backed") return "text-emerald-200";
  if (status === "partial" || status === "partially_evidenced") return "text-amber-100";
  return "text-rose-200";
}

function classificationTone(classification: string): string {
  if (classification === "verified") return "text-emerald-200";
  if (classification === "substantially_verified") return "text-cyan-200";
  if (classification === "partially_verified") return "text-amber-100";
  return "text-rose-200";
}

function CriterionRow({ criterion }: { readonly criterion: ScorecardCriterion }) {
  return (
    <li className="rounded-xl border border-white/10 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-semibold text-white">{criterion.title}</span>
        <span className={`text-sm font-semibold ${statusTone(criterion.status)}`}>
          {criterion.score}/{criterion.max_score} · {criterion.status.replace(/_/g, " ")}
        </span>
      </div>
      <p className="mt-2 text-sm leading-6 text-slate-300">{criterion.reason}</p>
      {criterion.evidence.length > 0 && (
        <ul className="mt-3 space-y-2">
          {criterion.evidence.map((item, index) => (
            <li className="rounded-lg border border-white/[.08] p-3 text-xs" key={`${item.kind}-${item.reference}-${index}`}>
              <span className="font-semibold text-slate-100">{item.kind.replace(/_/g, " ")}</span>
              <span className="ml-2 break-all font-mono text-cyan-100">{item.reference}</span>
              <span className="mt-1 block text-slate-300">{item.detail}</span>
            </li>
          ))}
        </ul>
      )}
      {criterion.missing_requirements.length > 0 && (
        <div className="mt-3">
          <p className="text-xs font-semibold uppercase tracking-wider text-amber-100">Missing</p>
          <ul className="mt-1 list-disc space-y-1 pl-5 text-xs text-slate-300">
            {criterion.missing_requirements.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </div>
      )}
    </li>
  );
}

function DimensionCard({ dimension }: { readonly dimension: ScorecardDimension }) {
  return (
    <section className="card">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-lg font-semibold text-white">{dimension.title}</h3>
          <p className="mt-1 text-xs text-slate-400">
            weight {dimension.weight} · {dimension.criteria_with_evidence}/{dimension.criteria_total} criteria with evidence
          </p>
        </div>
        <div className="text-right">
          <p className={`text-2xl font-bold ${statusTone(dimension.provenance_status)}`}>
            {dimension.score}/{dimension.max_score}
          </p>
          <p className="text-xs uppercase tracking-wider text-slate-400">
            {dimension.provenance_status.replace(/_/g, " ")}
          </p>
        </div>
      </div>
      <p className="mt-3 text-sm leading-6 text-slate-300">{dimension.reason}</p>
      {dimension.missing_requirements.length > 0 && (
        <p className="mt-3 text-xs text-amber-100">
          {dimension.missing_requirements.length} requirement(s) are not satisfied by the available evidence.
        </p>
      )}
      <ul className="mt-4 space-y-3">
        {dimension.criteria.map((criterion) => (
          <CriterionRow criterion={criterion} key={criterion.key} />
        ))}
      </ul>
    </section>
  );
}

function ScorecardContent() {
  const searchParams = useSearchParams();
  const requestedArtifact = searchParams.get("artifact");
  const requestedPassport = searchParams.get("passport");
  const requestedScorecard = searchParams.get("scorecard");

  const [artifacts, setArtifacts] = useState<ApiArtifact[]>([]);
  const [passports, setPassports] = useState<DevelopmentPassport[]>([]);
  const [subject, setSubject] = useState<Subject | null>(null);
  const [scorecard, setScorecard] = useState<Scorecard | null>(null);
  const [history, setHistory] = useState<ScorecardSummary[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadingSubjects, setLoadingSubjects] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadSubjects = useCallback(async () => {
    setLoadingSubjects(true);
    setError(null);
    try {
      const [artifactPage, passportPage] = await Promise.all([
        listArtifacts(50, 0),
        listDevelopmentPassports(50, 0),
      ]);
      setArtifacts(artifactPage.items);
      setPassports(passportPage.items);
    } catch (cause) {
      setError(cause instanceof ApiError ? cause.message : "Unable to load artifacts and development passports.");
    } finally {
      setLoadingSubjects(false);
    }
  }, []);

  useEffect(() => {
    void loadSubjects();
  }, [loadSubjects]);

  useEffect(() => {
    if (requestedScorecard) {
      setSubject({ kind: "scorecard", id: requestedScorecard });
      return;
    }
    if (requestedArtifact) {
      setSubject({ kind: "artifact", id: requestedArtifact });
      return;
    }
    if (requestedPassport) {
      setSubject({ kind: "passport", id: requestedPassport });
    }
  }, [requestedArtifact, requestedPassport, requestedScorecard]);

  const loadScorecard = useCallback(async (target: Subject) => {
    setLoading(true);
    setError(null);
    setNotice(null);
    try {
      if (target.kind === "artifact") {
        const stored = await getArtifactScorecard(target.id).catch((cause: unknown) => {
          if (cause instanceof ApiError && cause.status === 404) return null;
          throw cause;
        });
        setScorecard(stored);
        if (stored) {
          const page = await listArtifactScorecards(target.id, 20, 0);
          setHistory(page.items);
        } else {
          setHistory([]);
        }
      } else if (target.kind === "passport") {
        const stored = await getDevelopmentPassportScorecard(target.id).catch((cause: unknown) => {
          if (cause instanceof ApiError && cause.status === 404) return null;
          throw cause;
        });
        setScorecard(stored);
        if (stored) {
          const page = await listDevelopmentPassportScorecards(target.id, 20, 0);
          setHistory(page.items);
        } else {
          setHistory([]);
        }
      } else {
        setScorecard(await getScorecard(target.id));
        setHistory([]);
      }
    } catch (cause) {
      setScorecard(null);
      setHistory([]);
      setError(cause instanceof ApiError ? cause.message : "Unable to load the scorecard for this contribution.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!subject) return;
    void loadScorecard(subject);
  }, [subject, loadScorecard]);

  const run = async (mode: "generate" | "recalculate"): Promise<void> => {
    if (!subject || subject.kind === "scorecard") return;
    setLoading(true);
    setError(null);
    setNotice(null);
    try {
      let result: Scorecard;
      if (subject.kind === "artifact") {
        result =
          mode === "generate"
            ? await generateArtifactScorecard(subject.id)
            : await recalculateArtifactScorecard(subject.id);
      } else {
        result =
          mode === "generate"
            ? await generateDevelopmentPassportScorecard(subject.id)
            : await recalculateDevelopmentPassportScorecard(subject.id);
      }
      setScorecard(result);
      setNotice(runNotice(result.reused, mode));
      const page =
        subject.kind === "artifact"
          ? await listArtifactScorecards(subject.id, 20, 0)
          : await listDevelopmentPassportScorecards(subject.id, 20, 0);
      setHistory(page.items);
    } catch (cause) {
      setError(cause instanceof ApiError ? cause.message : "Unable to generate a scorecard for this contribution.");
    } finally {
      setLoading(false);
    }
  };

  const result = scorecard?.result;
  const navigation = result?.navigation;

  return (
    <>
      <Navigation />
      <main className="mx-auto max-w-[1440px] px-5 py-10 sm:px-8 lg:px-12">
        <header className="mb-8 flex flex-wrap items-end justify-between gap-4">
          <div>
            <p className="mb-3 text-xs font-bold uppercase tracking-[.22em] text-cyan-200">Verification scorecard</p>
            <h1 className="text-4xl text-white sm:text-5xl">AI change verification</h1>
            <p className="mt-4 max-w-3xl leading-7 text-slate-300">
              Inspect how well an AI-assisted contribution is verified: the evidence behind every dimension, what is missing, and what must happen next. The score measures evidence quality, never the volume of AI-generated code.
            </p>
          </div>
          <button className="btn btn-secondary" disabled={loadingSubjects} onClick={() => { void loadSubjects(); }} type="button">
            <RefreshCw aria-hidden="true" className="h-4 w-4" />Refresh contributions
          </button>
        </header>

        {error && (
          <div className="mb-6 flex gap-3 rounded-xl border border-rose-300/25 bg-rose-300/[.05] p-4 text-sm text-rose-100" role="alert">
            <AlertCircle aria-hidden="true" className="h-5 w-5 shrink-0" />{error}
          </div>
        )}
        {notice && <output className="mb-6 block rounded-xl border border-cyan-300/20 bg-cyan-300/[.04] p-4 text-sm text-slate-200">{notice}</output>}

        <section className="card mb-6 grid gap-4 lg:grid-cols-2">
          <div>
            <label className="mb-2 block text-sm font-semibold text-slate-200" htmlFor="artifact-select">Artifact</label>
            <select
              className="select"
              id="artifact-select"
              onChange={(event) => setSubject(event.target.value ? { kind: "artifact", id: event.target.value } : null)}
              value={subject?.kind === "artifact" ? subject.id : ""}
            >
              <option value="">Select an artifact…</option>
              {artifacts.map((artifact) => (
                <option key={artifact.id} value={artifact.id}>
                  {artifact.passport_id} · {artifact.language} · {artifact.approval_status}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="mb-2 block text-sm font-semibold text-slate-200" htmlFor="passport-select">Development passport</label>
            <select
              className="select"
              id="passport-select"
              onChange={(event) => setSubject(event.target.value ? { kind: "passport", id: event.target.value } : null)}
              value={subject?.kind === "passport" ? subject.id : ""}
            >
              <option value="">Select a development passport…</option>
              {passports.map((passport) => (
                <option key={passport.id} value={passport.id}>
                  {passport.title} · {passport.repository_identifier} · {passport.event_count} events
                </option>
              ))}
            </select>
          </div>
          {loadingSubjects && <p className="text-sm text-slate-300">Loading contributions…</p>}
          {!loadingSubjects && artifacts.length === 0 && passports.length === 0 && (
            <p className="text-sm text-slate-300">No artifacts or development passports are available yet.</p>
          )}
          {subject && subject.kind !== "scorecard" && (
            <div className="flex flex-wrap gap-3 lg:col-span-2">
              <button className="btn btn-primary disabled:opacity-50" disabled={loading} onClick={() => { void run("generate"); }} type="button">
                {loading ? "Working…" : "Generate scorecard"}
              </button>
              <button className="btn btn-secondary disabled:opacity-50" disabled={loading} onClick={() => { void run("recalculate"); }} type="button">
                Recalculate from current evidence
              </button>
            </div>
          )}
        </section>

        {loading && <div className="card mb-6 text-sm text-slate-300">Evaluating evidence…</div>}

        {subject && !loading && !scorecard && (
          <section className="card mb-6 text-sm text-slate-300">
            No scorecard has been generated for this contribution yet. Generate one to evaluate its verification evidence.
          </section>
        )}

        {scorecard && result && (
          <>
            {scorecard.evidence_changed && (
              <section className="mb-6 flex gap-3 rounded-xl border border-amber-200/25 bg-amber-200/[.05] p-4 text-sm text-amber-100" role="alert">
                <AlertTriangle aria-hidden="true" className="h-5 w-5 shrink-0" />
                <div>
                  <p className="font-semibold">The underlying evidence changed after this scorecard was generated.</p>
                  <p className="mt-1 text-slate-300">
                    This stored result is historical and is not presented as current. Recalculate to evaluate the current evidence snapshot.
                  </p>
                </div>
              </section>
            )}

            <section className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <article className="card">
                <p className="text-xs text-slate-400">Verification classification</p>
                <p className={`mt-3 text-xl font-bold ${classificationTone(result.overall.classification)}`}>
                  {result.overall.classification.replace(/_/g, " ")}
                </p>
              </article>
              <article className="card">
                <p className="text-xs text-slate-400">Overall score</p>
                <p className="mt-3 text-3xl font-semibold text-white">
                  {result.overall.score === null ? "Not scored" : `${result.overall.score}/${result.overall.max_score}`}
                </p>
              </article>
              <article className="card">
                <p className="text-xs text-slate-400">Evidence completeness</p>
                <p className="mt-3 text-3xl font-semibold text-white">
                  {Math.round(result.overall.evidence_completeness.ratio * 100)}%
                </p>
                <p className="mt-1 text-xs text-slate-400">
                  {result.overall.evidence_completeness.criteria_with_evidence}/{result.overall.evidence_completeness.criteria_total} criteria with evidence
                </p>
              </article>
              <article className="card">
                <p className="text-xs text-slate-400">Attribution claim</p>
                <p className="mt-3 text-xl font-bold text-white">{attributionLabel(result.attribution.claim)}</p>
                <p className="mt-1 text-xs text-slate-400">
                  basis {result.attribution.basis.replace(/_/g, " ")} · independently verified: {result.attribution.verified ? "yes" : "no"}
                </p>
              </article>
            </section>

            {result.overall.insufficient_evidence && (
              <section className="card mb-6 border-rose-300/25">
                <div className="flex items-start gap-3">
                  <ShieldAlert aria-hidden="true" className="mt-1 h-6 w-6 shrink-0 text-rose-200" />
                  <div>
                    <h2 className="text-xl font-semibold text-white">Insufficient evidence</h2>
                    <p className="mt-2 text-sm leading-6 text-slate-300">
                      The available evidence is too incomplete to support a meaningful score, so no numerical score is forced.
                    </p>
                    <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-slate-300">
                      {result.overall.insufficient_reasons.map((reason) => (
                        <li key={reason}>{reason}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              </section>
            )}

            <section className="card mb-6">
              <h2 className="mb-3 text-lg font-semibold text-white">Attribution evidence</h2>
              <p className="text-sm leading-6 text-slate-300">
                {attributionExplanation(result.attribution.claim, result.attribution.basis)}
              </p>
              <dl className="mt-4 grid gap-4 text-xs sm:grid-cols-2 lg:grid-cols-4">
                <div>
                  <dt className="text-slate-400">Directly observed agent events</dt>
                  <dd className="mt-1 text-lg font-semibold text-white">{result.attribution.agent_activity.direct_events}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">User-confirmed agent events</dt>
                  <dd className="mt-1 text-lg font-semibold text-white">{result.attribution.agent_activity.user_confirmed_events}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">Inferred activity events</dt>
                  <dd className="mt-1 text-lg font-semibold text-white">{result.attribution.agent_activity.inferred_events}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">Agent events linked to this artifact</dt>
                  <dd className="mt-1 text-lg font-semibold text-white">{result.attribution.agent_activity.linked_events}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">Agent events not linked</dt>
                  <dd className="mt-1 text-lg font-semibold text-white">{result.attribution.agent_activity.unlinked_events}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">Model identity</dt>
                  <dd className="mt-1 break-all text-slate-200">{result.attribution.model.known ? result.attribution.model.id : "Unknown"}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">File activity recorded</dt>
                  <dd className="mt-1 text-slate-200">{result.attribution.file_activity_recorded ? "Yes" : "No"}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">Generation record bound to this content</dt>
                  <dd className="mt-1 text-slate-200">{result.attribution.artifact_linkage.bound_generation_record ? "Yes" : "No"}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">Human authorship declared in signed statement</dt>
                  <dd className="mt-1 text-slate-200">{result.attribution.human_authorship_declared ? "Yes" : "No"}</dd>
                </div>
              </dl>
              {result.attribution.line_attribution?.present && (
                <div className="mt-5 border-t border-white/10 pt-4">
                  <h3 className="text-sm font-semibold text-white">Line-level attribution evidence</h3>
                  <p className="mt-1 text-xs leading-5 text-slate-400">
                    From hash-only attribution revisions: classification{" "}
                    {result.attribution.line_attribution.classification.replace(/_/g, " ")} with weakest provenance{" "}
                    {result.attribution.line_attribution.provenance.replace(/_/g, " ")}. Line attribution is never promoted to independently verified authorship.
                  </p>
                  <dl className="mt-3 grid gap-4 text-xs sm:grid-cols-3">
                    <div>
                      <dt className="text-slate-400">Tracked lines</dt>
                      <dd className="mt-1 text-slate-200">{result.attribution.line_attribution.coverage.total_lines}</dd>
                    </div>
                    <div>
                      <dt className="text-slate-400">Attributed lines</dt>
                      <dd className="mt-1 text-slate-200">{result.attribution.line_attribution.coverage.attributed_lines}</dd>
                    </div>
                    <div>
                      <dt className="text-slate-400">Unknown lines</dt>
                      <dd className="mt-1 text-slate-200">{result.attribution.line_attribution.coverage.unknown_lines}</dd>
                    </div>
                  </dl>
                  <ul className="mt-3 flex flex-wrap gap-2 text-xs text-slate-300">
                    {Object.entries(result.attribution.line_attribution.provenance_counts).map(([tier, lines]) => (
                      <li key={tier} className="rounded-full border border-white/10 px-2 py-1">
                        {tier.replace(/_/g, " ")}: {lines} line{lines === 1 ? "" : "s"}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </section>

            <section className="card mb-6">
              <h2 className="mb-3 text-lg font-semibold text-white">Test evidence summary</h2>
              <p className="text-sm leading-6 text-slate-300">
                Only validated test executions related to this contribution by a recorded contribution commit or an explicit artifact link earn credit. Invalid, unverifiable and unrelated runs stay visible here and in the evidence references, but they are never credited.
              </p>
              <dl className="mt-4 grid gap-4 text-xs sm:grid-cols-2 lg:grid-cols-4">
                <div>
                  <dt className="text-slate-400">Validated relevant runs</dt>
                  <dd className="mt-1 text-lg font-semibold text-white">{result.test_summary.relevant_runs}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">Invalid test evidence</dt>
                  <dd className="mt-1 text-lg font-semibold text-white">{result.test_summary.invalid_runs}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">Unverifiable test evidence</dt>
                  <dd className="mt-1 text-lg font-semibold text-white">{result.test_summary.unverifiable_runs}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">Unrelated runs (not credited)</dt>
                  <dd className="mt-1 text-lg font-semibold text-white">{result.test_summary.unrelated_runs}</dd>
                </div>
              </dl>
              {result.test_summary.untrusted_runs > 0 && (
                <p className="mt-4 text-xs leading-5 text-amber-100">
                  {result.test_summary.untrusted_runs} contribution test run(s) have invalid or unverifiable evidence and were not credited. A newer untrusted run also prevents claiming that the latest validated result is current.
                </p>
              )}
              {Object.keys(result.test_summary.unrelated_reasons).length > 0 && (
                <ul className="mt-3 list-disc space-y-1 pl-5 text-xs text-slate-300">
                  {Object.entries(result.test_summary.unrelated_reasons).map(([reason, count]) => (
                    <li key={reason}>
                      {count} run(s) not credited: {reason.replace(/_/g, " ")}.
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section className="card mb-6">
              <h2 className="mb-4 text-lg font-semibold text-white">Evaluation record</h2>
              <dl className="grid gap-4 text-xs sm:grid-cols-2">
                <div>
                  <dt className="text-slate-400">Evaluated at</dt>
                  <dd className="mt-1 text-slate-200">{new Date(result.evaluated_at).toLocaleString()}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">Scoring definition</dt>
                  <dd className="mt-1 text-slate-200">v{result.scoring_definition_version}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">Evidence snapshot digest</dt>
                  <dd className="mt-1 break-all font-mono text-cyan-100">{result.snapshot_digest}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">Result digest</dt>
                  <dd className="mt-1 break-all font-mono text-slate-200">{result.result_digest}</dd>
                </div>
              </dl>
              {result.overall.gating_failures.length > 0 && (
                <p className="mt-4 text-xs text-amber-100">
                  Unmet gating requirements: {result.overall.gating_failures.map((item) => item.replace(/_/g, " ")).join(", ")}.
                </p>
              )}
            </section>

            <section className="mb-6 grid gap-6 lg:grid-cols-2">
              <div className="card">
                <h2 className="mb-3 text-lg font-semibold text-white">Warnings</h2>
                {result.warnings.length === 0 ? (
                  <p className="flex items-center gap-2 text-sm text-emerald-100">
                    <ShieldCheck aria-hidden="true" className="h-4 w-4" />No warnings were raised for this evidence snapshot.
                  </p>
                ) : (
                  <ul className="space-y-3">
                    {result.warnings.map((warning) => (
                      <li className="rounded-xl border border-white/10 p-4" key={warning.code}>
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono text-sm text-white">{warning.code}</span>
                          <span className="rounded-full border border-white/10 px-2 py-1 text-xs uppercase text-slate-300">{warning.severity}</span>
                        </div>
                        <p className="mt-2 text-sm leading-6 text-slate-300">{warning.message}</p>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
              <div className="card">
                <h2 className="mb-3 text-lg font-semibold text-white">Recommended next actions</h2>
                {result.recommended_actions.length === 0 ? (
                  <p className="flex items-center gap-2 text-sm text-emerald-100">
                    <CheckCircle2 aria-hidden="true" className="h-4 w-4" />No remediation is suggested for the current evidence.
                  </p>
                ) : (
                  <ul className="space-y-3">
                    {result.recommended_actions.map((action) => (
                      <li className="rounded-xl border border-white/10 p-4" key={action.code}>
                        <p className="text-sm font-semibold text-white">{action.action}</p>
                        <p className="mt-1 text-xs leading-5 text-slate-300">{action.reason}</p>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </section>

            <section className="mb-6 space-y-6">
              <h2 className="text-2xl text-white">Score dimensions</h2>
              {result.dimensions.map((dimension) => (
                <DimensionCard dimension={dimension} key={dimension.key} />
              ))}
            </section>

            <section className="card mb-6">
              <h2 className="mb-3 text-lg font-semibold text-white">Underlying evidence</h2>
              <ul className="space-y-2 text-sm text-slate-300">
                {navigation?.session_ids.map((sessionId) => (
                  <li key={sessionId}>
                    <Link className="text-cyan-100 hover:text-white" href={`/verification?session=${encodeURIComponent(sessionId)}`}>
                      Development session {sessionId}
                    </Link>
                  </li>
                ))}
                {navigation?.passport_id && (
                  <li>
                    <Link className="text-cyan-100 hover:text-white" href={`/workspace?passport=${encodeURIComponent(navigation.passport_id)}`}>
                      Artifact passport {navigation.passport_id}
                    </Link>
                  </li>
                )}
                {navigation?.commit_shas.map((sha) => (
                  <li className="break-all font-mono text-xs text-slate-300" key={sha}>Git commit {sha}</li>
                ))}
                {navigation?.test_event_ids.length ? (
                  <li className="text-xs text-slate-300">Test evidence events: {navigation.test_event_ids.join(", ")}</li>
                ) : null}
                {navigation?.agent_event_ids.length ? (
                  <li className="text-xs text-slate-300">Attribution evidence events: {navigation.agent_event_ids.join(", ")}</li>
                ) : null}
                {navigation?.reviewer_id && (
                  <li className="text-xs text-slate-300">
                    Reviewer record {navigation.reviewer_id} ·{" "}
                    <Link className="text-cyan-100 hover:text-white" href="/review">review queue</Link>
                  </li>
                )}
                {navigation?.attestation_id && <li className="text-xs text-slate-300">Attestation {navigation.attestation_id}</li>}
              </ul>
            </section>

            <section className="card mb-6">
              <h2 className="mb-3 text-lg font-semibold text-white">Limitations</h2>
              <ul className="list-disc space-y-2 pl-5 text-sm leading-6 text-slate-300">
                {result.limitations.map((item) => (
                  <li key={item}>{item}</li>
                ))}
                {result.attribution.notes.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </section>

            {history.length > 0 && (
              <section className="card">
                <h2 className="mb-3 text-lg font-semibold text-white">Historical scorecards</h2>
                <ul className="space-y-2 text-xs text-slate-300">
                  {history.map((item) => (
                    <li className="rounded-lg border border-white/10 p-3" key={item.id}>
                      <span className="font-semibold text-slate-100">{item.classification.replace(/_/g, " ")}</span>
                      <span className="ml-2">{item.overall_score === null ? "not scored" : `${item.overall_score}/100`}</span>
                      <span className="ml-2">{new Date(item.created_at).toLocaleString()}</span>
                      <span className="mt-1 block break-all font-mono text-slate-400">snapshot {item.snapshot_digest}</span>
                      <Link className="mt-1 inline-block text-cyan-100 hover:text-white" href={`/scorecard?scorecard=${encodeURIComponent(item.id)}`}>
                        Open this historical result
                      </Link>
                    </li>
                  ))}
                </ul>
              </section>
            )}
          </>
        )}
      </main>
    </>
  );
}

export default function ScorecardPage() {
  return (
    <AuthGuard>
      <main className="min-h-screen">
        <Suspense fallback={null}>
          <ScorecardContent />
        </Suspense>
      </main>
    </AuthGuard>
  );
}
