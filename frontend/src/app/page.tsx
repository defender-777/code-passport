import Navigation from "@/components/Navigation";
import Link from "next/link";
import { ArrowRight, ArrowUpRight, Binary, Fingerprint, GitBranch, LockKeyhole, ScanSearch, ShieldCheck, Sparkles, Workflow, Zap } from "lucide-react";

const capabilities = [
  { icon: ScanSearch, title: "Provenance analysis", text: "Inspect code and available generation evidence. Distinguish observed signals from claims that cannot be proven from source text alone." },
  { icon: Fingerprint, title: "Cryptographic identity", text: "Bind artifact digests to signed provenance statements so later changes can be detected and verified." },
  { icon: GitBranch, title: "Traceable lifecycle", text: "Connect code, model metadata, review decisions and attestation records into an auditable chain." },
  { icon: LockKeyhole, title: "Independent verification", text: "Validate signatures and artifact integrity instead of relying on a visual status badge." },
];

const stages = [
  ["01", "Submit artifact", "Source code and optional provenance evidence"],
  ["02", "Analyze signals", "Static findings and recorded generation events"],
  ["03", "Review & attest", "Policy checks, human review and signed statements"],
  ["04", "Verify passport", "Integrity checks and portable verification"],
];

export default function Home() {
  return (
    <main className="min-h-screen overflow-hidden">
      <Navigation />
      <section className="relative isolate grid-glow">
        <div className="ambient-orb left-[8%] top-20 h-72 w-72 bg-cyan-400/10" />
        <div className="ambient-orb right-[8%] top-40 h-80 w-80 bg-violet-500/15" />
        <div className="relative mx-auto grid max-w-[1440px] items-center gap-14 px-5 pb-24 pt-20 sm:px-8 lg:grid-cols-[1.05fr_.95fr] lg:px-12 lg:pb-32 lg:pt-28">
          <div className="animate-rise relative z-10">
            <div className="mb-8 inline-flex items-center gap-2 rounded-full border border-cyan-300/20 bg-cyan-300/[.07] px-4 py-2 text-[11px] font-bold uppercase tracking-[.2em] text-cyan-100">
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-cyan-300" /> AI provenance · cryptographic trust
            </div>
            <h1 className="max-w-3xl text-white">Every line of code has a <span className="gradient-text">story.</span><br/>Make it verifiable.</h1>
            <p className="mt-7 max-w-xl text-base leading-8 text-slate-400 sm:text-lg">Code Passport connects source artifacts, provenance evidence, review decisions and cryptographic attestations into one traceable workflow.</p>
            <div className="mt-10 flex flex-wrap gap-4">
              <Link className="btn btn-primary !rounded-full !px-7" href="/workspace">Explore workspace <ArrowRight className="h-4 w-4"/></Link>
              <Link className="btn btn-secondary !rounded-full" href="#architecture">Explore the system <ArrowUpRight className="h-4 w-4"/></Link>
            </div>
            <p className="mt-6 max-w-lg text-xs leading-6 text-slate-500">Important: source-code style alone cannot prove human or AI authorship. A trustworthy passport must distinguish observed evidence, declared metadata and verified signatures.</p>
          </div>
          <div className="animate-rise-delay relative">
            <div className="glass relative overflow-hidden rounded-[28px] p-5 sm:p-7">
              <div className="absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-cyan-300/70 to-transparent"/>
              <div className="mb-8 flex items-center justify-between">
                <div><p className="text-xs font-semibold uppercase tracking-[.22em] text-slate-500">Provenance pipeline</p><p className="mt-1 text-lg font-bold text-white">Artifact intelligence</p></div>
                <span className="rounded-lg border border-violet-300/20 bg-violet-300/10 p-2 text-violet-200"><Binary className="h-5 w-5"/></span>
              </div>
              <div className="space-y-3">
                {stages.map(([n,title,desc],i)=><div className="group relative flex items-center gap-4 rounded-2xl border border-white/[.07] bg-white/[.025] p-4 transition hover:border-cyan-300/30 hover:bg-cyan-300/[.04]" key={n}>
                  <span className="font-mono text-xs text-cyan-300">{n}</span>
                  <div className="min-w-0 flex-1"><p className="font-bold text-slate-100">{title}</p><p className="mt-1 text-xs text-slate-500">{desc}</p></div>
                  {i===3?<ShieldCheck className="h-5 w-5 text-emerald-300"/>:<ArrowRight className="h-4 w-4 text-slate-600"/>}
                </div>)}
              </div>
              <div className="mt-6 flex items-center justify-between rounded-xl border border-cyan-300/15 bg-cyan-300/[.045] px-4 py-3">
                <span className="text-xs text-slate-400">Trust is built from evidence, not labels.</span><Sparkles className="h-4 w-4 text-cyan-200"/>
              </div>
            </div>
            <div className="absolute -bottom-5 -left-5 -z-10 h-36 w-36 rounded-full bg-cyan-400/15 blur-3xl"/>
          </div>
        </div>
      </section>
      <section className="mx-auto max-w-[1440px] px-5 py-20 sm:px-8 lg:px-12" id="architecture">
        <div className="mb-12 max-w-2xl"><p className="mb-4 text-xs font-bold uppercase tracking-[.24em] text-cyan-300">Built for trustworthy software</p><h2 className="text-white">From source code to <span className="gradient-text">verifiable provenance.</span></h2><p className="mt-5 leading-7 text-slate-400">A clear chain of evidence across analysis, signing, review and verification.</p></div>
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
          {capabilities.map(({icon:Icon,title,text},i)=><article className="card group" key={title}><div className="mb-7 flex h-12 w-12 items-center justify-center rounded-2xl border border-cyan-300/15 bg-cyan-300/[.07] text-cyan-200 transition group-hover:scale-105 group-hover:border-violet-300/30 group-hover:text-violet-200"><Icon className="h-6 w-6"/></div><p className="mb-3 font-mono text-xs text-slate-600">0{i+1} / CAPABILITY</p><h3 className="text-white">{title}</h3><p className="mt-3 text-sm leading-7 text-slate-400">{text}</p></article>)}
        </div>
      </section>
      <section className="mx-auto max-w-[1440px] px-5 pb-24 sm:px-8 lg:px-12">
        <div className="glass relative overflow-hidden rounded-[28px] p-8 sm:p-12">
          <div className="ambient-orb -right-20 -top-28 h-64 w-64 bg-violet-500/20"/>
          <div className="relative flex flex-col items-start justify-between gap-8 md:flex-row md:items-center"><div><p className="mb-3 text-xs font-bold uppercase tracking-[.22em] text-violet-200">Start with an artifact</p><h2 className="max-w-2xl text-white">A passport should explain what is known — and what is not.</h2><p className="mt-4 max-w-xl text-sm leading-7 text-slate-400">Open the workspace to inspect the current implementation and its connected capabilities.</p></div><Link className="btn btn-primary shrink-0 !rounded-full" href="/workspace">Open workspace <Zap className="h-4 w-4"/></Link></div>
        </div>
      </section>
      <footer className="border-t border-white/[.07]"><div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-4 px-5 py-8 text-xs text-slate-500 sm:px-8 lg:px-12"><span>CODE PASSPORT · PROVENANCE INTELLIGENCE</span><a className="transition hover:text-cyan-200" href="https://github.com/defender-777/code-passport" rel="noreferrer" target="_blank">Source repository ↗</a></div></footer>
    </main>
  );
}