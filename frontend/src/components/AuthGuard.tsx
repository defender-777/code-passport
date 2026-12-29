"use client";

import { Fragment, useEffect, type ReactNode } from "react";
import { useRouter } from "next/navigation";
import Navigation from "@/components/Navigation";
import { useAuth } from "@/components/AuthProvider";
import { roleLabel, type UserRole } from "@/lib/api";

export default function AuthGuard({ children, allowedRoles }: { readonly children: ReactNode; readonly allowedRoles?: readonly UserRole[] }) {
  const { session } = useAuth();
  const router = useRouter();

  useEffect(() => {
    if (!session) router.replace("/auth");
  }, [session, router]);

  if (!session) {
    return <main className="min-h-screen"><Navigation /><div className="mx-auto max-w-3xl px-5 py-20"><p className="text-sm text-slate-300">Sign in to open this protected workspace.</p></div></main>;
  }
  if (allowedRoles && (!session.role || !allowedRoles.includes(session.role))) {
    return <main className="min-h-screen"><Navigation /><section className="mx-auto max-w-3xl px-5 py-20"><div className="card"><h1 className="text-2xl text-white">Access restricted</h1><p className="mt-4 leading-7 text-slate-300">This account&apos;s authenticated role ({session.role ? roleLabel(session.role) : "pending"}) is not authorized for this area. Sign in through the matching login section, or contact an administrator if access is needed. API authorization remains authoritative.</p></div></section></main>;
  }
  return <Fragment key={session.id}>{children}</Fragment>;
}
