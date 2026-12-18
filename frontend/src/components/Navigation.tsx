import Link from "next/link";
import { ArrowUpRight, Fingerprint } from "lucide-react";

export default function Navigation() {
  return (
    <nav aria-label="Primary navigation" className="nav-shell sticky top-0 z-50">
      <div className="mx-auto flex min-h-[76px] max-w-[1440px] flex-wrap items-center justify-between gap-4 px-5 py-3 sm:px-8 lg:px-12">
        <Link aria-label="Code Passport home" className="group flex items-center gap-3" href="/">
          <span className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-300/25 bg-cyan-300/10 text-cyan-200 shadow-[0_0_28px_rgba(87,230,255,.12)] transition group-hover:shadow-[0_0_34px_rgba(87,230,255,.25)]">
            <Fingerprint className="h-6 w-6" />
          </span>
          <span><span className="block text-[15px] font-extrabold tracking-tight text-white">CODE PASSPORT</span><span className="block text-[9px] font-semibold tracking-[.28em] text-slate-500">PROVENANCE INTELLIGENCE</span></span>
        </Link>
        <div className="flex flex-wrap items-center gap-2 sm:gap-7">
          <Link className="text-sm font-medium text-slate-400 transition hover:text-cyan-200" href="/">Overview</Link>
          <Link className="text-sm font-medium text-slate-400 transition hover:text-cyan-200" href="/dashboard">Dashboard</Link>
          <Link className="btn btn-primary !rounded-full !px-5 !py-2.5 text-sm" href="/workspace">Open workspace <ArrowUpRight className="h-4 w-4" /></Link>
        </div>
      </div>
    </nav>
  );
}