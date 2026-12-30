"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { ArrowUpRight, Fingerprint, LogOut } from "lucide-react";
import { useAuth } from "@/components/AuthProvider";
import { roleLabel } from "@/lib/api";

export default function Navigation() {
  const { session, signOut } = useAuth();
  const router = useRouter();
  const role = session?.role;
  const dashboardHref = role === "admin" ? "/admin/dashboard" : role === "reviewer" ? "/reviewer/dashboard" : "/owner/dashboard";
  const canReview = role === "reviewer";

  const logout = (): void => {
    signOut();
    router.replace("/auth");
  };

  return (
    <nav aria-label="Primary navigation" className="nav-shell sticky top-0 z-50">
      <div className="mx-auto flex min-h-[76px] max-w-[1440px] flex-wrap items-center justify-between gap-4 px-5 py-3 sm:px-8 lg:px-12">
        <Link aria-label="Code Passport home" className="group flex items-center gap-3" href="/">
          <span className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-300/25 bg-cyan-300/10 text-cyan-200 shadow-[0_0_28px_rgba(87,230,255,.12)] transition group-hover:shadow-[0_0_34px_rgba(87,230,255,.25)]">
            <Fingerprint className="h-6 w-6" />
          </span>
          <span><span className="block text-[15px] font-extrabold tracking-tight text-white">CODE PASSPORT</span><span className="block text-[9px] font-semibold tracking-[.28em] text-slate-400">PROVENANCE INTELLIGENCE</span></span>
        </Link>
        <div className="flex flex-wrap items-center gap-2 sm:gap-6">
          <Link className="text-sm font-medium text-slate-300 transition hover:text-cyan-200" href="/">Overview</Link>
          {session && <>
            <Link className="text-sm font-medium text-slate-300 transition hover:text-cyan-200" href={dashboardHref}>Dashboard</Link>
            <Link className="text-sm font-medium text-slate-300 transition hover:text-cyan-200" href="/workspace">Workspace</Link>
            <Link className="text-sm font-medium text-slate-300 transition hover:text-cyan-200" href="/verification">Verification</Link>
            <Link className="text-sm font-medium text-slate-300 transition hover:text-cyan-200" href="/scorecard">Scorecard</Link>
            <Link className="text-sm font-medium text-slate-300 transition hover:text-cyan-200" href="/investigate">Investigate</Link>
            {canReview && <Link className="text-sm font-medium text-slate-300 transition hover:text-cyan-200" href="/review">Review queue</Link>}
            {role === "admin" && <Link className="text-sm font-medium text-slate-300 transition hover:text-cyan-200" href="/admin/dashboard">Admin</Link>}
            <span className="hidden rounded-full border border-white/10 bg-white/[.04] px-3 py-1.5 text-xs text-slate-300 md:inline-flex" title={role ? `Server profile role: ${role}` : "Role profile is not available"}>
              {session.user?.username ?? "Signed in"}{role ? ` · ${roleLabel(role)}` : ""}
            </span>
            <button aria-label="Log out" className="btn btn-secondary !rounded-full !px-4 !py-2.5 text-sm" onClick={logout} type="button"><LogOut aria-hidden="true" className="h-4 w-4" /><span className="sr-only sm:not-sr-only">Log out</span></button>
          </>}
          {!session && <Link className="btn btn-primary !rounded-full !px-5 !py-2.5 text-sm" href="/auth">Sign in <ArrowUpRight aria-hidden="true" className="h-4 w-4" /></Link>}
        </div>
      </div>
    </nav>
  );
}
