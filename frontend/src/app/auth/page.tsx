"use client";

import { FormEvent, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { AlertCircle, Fingerprint, ShieldCheck } from "lucide-react";
import Navigation from "@/components/Navigation";
import { useAuth } from "@/components/AuthProvider";

export default function AuthPage() {
  const { authenticate, isAuthenticated, register } = useAuth();
  const router = useRouter();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (isAuthenticated) router.replace("/dashboard");
  }, [isAuthenticated, router]);

  const submit = async (event: FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      if (mode === "register") await register(email, username, password);
      else await authenticate(email, password);
      router.replace("/dashboard");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to authenticate.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="min-h-screen">
      <Navigation />
      <div className="mx-auto grid max-w-6xl gap-12 px-5 py-14 sm:px-8 lg:grid-cols-[.9fr_1.1fr] lg:py-24">
        <section className="animate-rise self-center">
          <div className="mb-6 inline-flex items-center gap-2 rounded-full border border-cyan-300/20 bg-cyan-300/[.07] px-4 py-2 text-xs font-bold uppercase tracking-[.18em] text-cyan-100"><Fingerprint className="h-4 w-4" /> Evidence-first access</div>
          <h1 className="text-white">A clearer record of <span className="gradient-text">what is known.</span></h1>
          <p className="mt-6 max-w-xl leading-8 text-slate-300">Sign in to submit source, review artifacts you are authorized to access, and inspect recorded evidence. Authorship and model statements are not verified merely because someone supplies them.</p>
          <div className="mt-8 flex gap-3 rounded-2xl border border-cyan-300/15 bg-cyan-300/[.04] p-4 text-sm leading-6 text-slate-200"><ShieldCheck aria-hidden="true" className="mt-1 h-5 w-5 shrink-0 text-cyan-200" /><p>Access tokens remain in browser memory for this page session only. They are not written to browser storage and are discarded on logout, expiry, or reload.</p></div>
        </section>
        <section className="glass rounded-[28px] p-6 sm:p-9">
          <div className="mb-7 flex gap-2 rounded-xl border border-white/[.08] bg-black/20 p-1">
            <button aria-pressed={mode === "login"} className={`flex-1 rounded-lg px-4 py-3 text-sm font-semibold transition ${mode === "login" ? "bg-white/10 text-white" : "text-slate-300 hover:text-white"}`} onClick={() => { setMode("login"); setError(null); }} type="button">Sign in</button>
            <button aria-pressed={mode === "register"} className={`flex-1 rounded-lg px-4 py-3 text-sm font-semibold transition ${mode === "register" ? "bg-white/10 text-white" : "text-slate-300 hover:text-white"}`} onClick={() => { setMode("register"); setError(null); }} type="button">Create account</button>
          </div>
          <h2 className="mb-2 text-2xl text-white">{mode === "login" ? "Welcome back" : "Create your account"}</h2>
          <p className="mb-7 text-sm leading-6 text-slate-300">{mode === "login" ? "Your role and permissions are loaded from the authenticated server profile." : "New accounts receive standard user access. Reviewer access is provisioned separately by an administrator."}</p>
          {error && <div className="mb-5 flex gap-3 rounded-xl border border-rose-300/30 bg-rose-300/[.06] p-3 text-sm text-rose-100" role="alert"><AlertCircle aria-hidden="true" className="h-5 w-5 shrink-0" />{error}</div>}
          <form className="space-y-5" onSubmit={(event) => { void submit(event); }}>
            <div><label className="mb-2 block text-sm font-semibold text-slate-200" htmlFor="email">Email</label><input autoComplete="email" className="input" id="email" onChange={(event) => setEmail(event.target.value)} required type="email" value={email} /></div>
            {mode === "register" && <div><label className="mb-2 block text-sm font-semibold text-slate-200" htmlFor="username">Username</label><input autoComplete="username" className="input" id="username" maxLength={100} minLength={3} onChange={(event) => setUsername(event.target.value)} pattern="[A-Za-z0-9_.-]+" required value={username} /></div>}
            <div><label className="mb-2 block text-sm font-semibold text-slate-200" htmlFor="password">Password</label><input autoComplete={mode === "login" ? "current-password" : "new-password"} className="input" id="password" maxLength={128} minLength={mode === "register" ? 12 : 1} onChange={(event) => setPassword(event.target.value)} required type="password" value={password} /><p className="mt-2 text-xs text-slate-300">{mode === "register" ? "Use at least 12 characters." : ""}</p></div>
            <button className="btn btn-primary w-full" disabled={busy} type="submit">{busy ? "Please wait…" : mode === "login" ? "Sign in securely" : "Create account"}</button>
          </form>
        </section>
      </div>
    </main>
  );
}
