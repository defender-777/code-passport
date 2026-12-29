"use client";

import { FormEvent, useCallback, useEffect, useState } from "react";
import { AlertCircle, RefreshCw, Search, ShieldCheck } from "lucide-react";
import Navigation from "@/components/Navigation";
import AuthGuard from "@/components/AuthGuard";
import { ApiError, changeUserRole, listAdminUsers, listRoleAudit, roleLabel, type ApiAdminUser, type RoleAuditEntry, type UserRole } from "@/lib/api";

function AdminContent() {
  const [users, setUsers] = useState<ApiAdminUser[]>([]);
  const [total, setTotal] = useState(0);
  const [query, setQuery] = useState("");
  const [audit, setAudit] = useState<RoleAuditEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [pendingChange, setPendingChange] = useState<{ user: ApiAdminUser; role: "user" | "reviewer" } | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async (searchQuery: string): Promise<void> => {
    setLoading(true);
    setError(null);
    try {
      const [userPage, auditEntries] = await Promise.all([listAdminUsers(searchQuery), listRoleAudit()]);
      setUsers(userPage.items);
      setTotal(userPage.total);
      setAudit(auditEntries);
    } catch (cause) {
      setError(cause instanceof ApiError ? cause.message : "Unable to load administration data.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void load(""); }, [load]);

  const search = async (event: FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    await load(query);
  };

  const confirmChange = async (): Promise<void> => {
    if (!pendingChange) return;
    const target = pendingChange.user;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const updated = await changeUserRole(target.id, pendingChange.role, reason);
      setNotice(pendingChange.role === "reviewer"
        ? `${updated.username} was promoted to reviewer. Reviewer access is effective immediately.`
        : `Reviewer access for ${updated.username} was revoked. The change is effective immediately.`);
      setPendingChange(null);
      setReason("");
      await load(query);
    } catch (cause) {
      setError(cause instanceof ApiError ? cause.message : "Unable to update the account role.");
    } finally {
      setBusy(false);
    }
  };

  return <>
    <Navigation />
    <div className="mx-auto max-w-[1440px] px-5 py-10 sm:px-8 lg:px-12">
      <header className="mb-8 flex flex-wrap items-end justify-between gap-4"><div><p className="mb-3 text-xs font-bold uppercase tracking-[.22em] text-violet-200">Administration tools</p><h1 className="text-4xl text-white sm:text-5xl">Admin dashboard</h1><p className="mt-4 max-w-3xl leading-7 text-slate-300">Manage registered accounts and reviewer permissions. Every role change is enforced by the backend and recorded in the append-only audit history. Administrators cannot approve, reject, or attest artifacts.</p></div><button className="btn btn-secondary" disabled={loading} onClick={() => { void load(query); }} type="button"><RefreshCw aria-hidden="true" className="h-4 w-4" />Refresh</button></header>
      {error && <div className="mb-5 flex gap-3 rounded-xl border border-rose-300/25 bg-rose-300/[.05] p-4 text-sm text-rose-100" role="alert"><AlertCircle aria-hidden="true" className="h-5 w-5 shrink-0" />{error}</div>}
      {notice && <p className="mb-5 rounded-xl border border-emerald-200/20 bg-emerald-200/[.04] p-4 text-sm text-emerald-100" role="status">{notice}</p>}

      <section aria-labelledby="users-title" className="card !p-0">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[.08] px-5 py-5 sm:px-7">
          <div><h2 className="text-xl text-white" id="users-title">User management</h2><p className="mt-1 text-sm text-slate-300">{total} registered accounts with server-assigned roles</p></div>
          <form className="flex gap-2" onSubmit={(event) => { void search(event); }}>
            <input aria-label="Search users by email or username" className="input !w-64 !py-2 text-sm" maxLength={200} onChange={(event) => setQuery(event.target.value)} placeholder="Search email or username" type="search" value={query} />
            <button className="btn btn-secondary !px-3 !py-2" type="submit"><Search aria-hidden="true" className="h-4 w-4" /><span className="sr-only">Search</span></button>
          </form>
        </div>
        {loading && <p className="px-6 py-8 text-sm text-slate-300">Loading users…</p>}
        {!loading && users.length === 0 && <p className="px-6 py-10 text-sm text-slate-300">No accounts match this search.</p>}
        {!loading && users.length > 0 && <div className="overflow-x-auto" role="region" tabIndex={0}><table className="w-full min-w-[760px] text-left text-sm"><caption className="sr-only">Registered accounts with role and status.</caption><thead><tr className="border-b border-white/[.08] text-xs uppercase tracking-wider text-slate-300"><th className="px-5 py-4" scope="col">Username</th><th className="px-5 py-4" scope="col">Email</th><th className="px-5 py-4" scope="col">Role</th><th className="px-5 py-4" scope="col">Status</th><th className="px-5 py-4" scope="col">Actions</th></tr></thead><tbody>{users.map((user) => <tr className="border-b border-white/[.06] hover:bg-white/[.025]" key={user.id}><td className="px-5 py-4 font-semibold text-white">{user.username}</td><td className="px-5 py-4 text-slate-200">{user.email}</td><td className="px-5 py-4"><span className="rounded-full border border-cyan-300/20 bg-cyan-300/[.06] px-3 py-1 text-xs capitalize text-cyan-100">{roleLabel(user.role)}</span></td><td className="px-5 py-4 text-slate-200">{user.is_active ? "Active" : "Disabled"}</td><td className="px-5 py-4">{user.role === "user" && <button className="btn btn-primary !px-3 !py-2 text-xs" disabled={busy} onClick={() => { setPendingChange({ user, role: "reviewer" }); }} type="button">Promote to reviewer</button>}{user.role === "reviewer" && <button className="btn btn-secondary !px-3 !py-2 text-xs text-rose-100" disabled={busy} onClick={() => { setPendingChange({ user, role: "user" }); }} type="button">Revoke reviewer</button>}{user.role === "admin" && <span className="text-xs text-slate-400">Provisioned via CLI</span>}</td></tr>)}</tbody></table></div>}
      </section>

      {pendingChange && <section aria-labelledby="confirm-title" className="card mt-6 border-amber-200/25">
        <h2 className="text-xl text-white" id="confirm-title">Confirm role change</h2>
        <p className="mt-3 text-sm leading-6 text-slate-300">{pendingChange.role === "reviewer"
          ? `Promote ${pendingChange.user.username} (${pendingChange.user.email}) to reviewer? Reviewer access applies to the very next request the account makes.`
          : `Revoke reviewer access for ${pendingChange.user.username} (${pendingChange.user.email})? The account keeps its artifacts and standard owner access.`}</p>
        <label className="mb-2 mt-5 block text-sm font-semibold text-slate-200" htmlFor="role-reason">Reason <span className="font-normal text-slate-400">(optional, recorded in the audit history)</span></label>
        <textarea className="textarea mb-4 min-h-20" id="role-reason" maxLength={500} onChange={(event) => setReason(event.target.value)} value={reason} />
        <div className="flex flex-wrap gap-3">
          <button className="btn btn-primary disabled:opacity-50" disabled={busy} onClick={() => { void confirmChange(); }} type="button"><ShieldCheck aria-hidden="true" className="h-4 w-4" />{busy ? "Applying…" : "Confirm change"}</button>
          <button className="btn btn-secondary" disabled={busy} onClick={() => { setPendingChange(null); setReason(""); }} type="button">Cancel</button>
        </div>
      </section>}

      <section aria-labelledby="audit-title" className="card mt-6">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3"><div><h2 className="text-xl text-white" id="audit-title">Role audit history</h2><p className="mt-1 text-xs text-slate-300">Server-recorded administrator role changes (append-only)</p></div><span className="rounded-full border border-white/10 px-3 py-1 text-xs text-slate-300">{audit.length} loaded</span></div>
        {audit.length === 0 && !error && <p className="text-sm text-slate-300">No role changes have been recorded yet.</p>}
        {audit.length > 0 && <div className="overflow-x-auto"><table className="w-full min-w-[680px] text-left text-xs"><caption className="sr-only">Role change audit records.</caption><thead><tr className="border-b border-white/[.08] text-slate-300"><th className="py-3 pr-3" scope="col">Administrator</th><th className="py-3 pr-3" scope="col">Target user</th><th className="py-3 pr-3" scope="col">Previous role</th><th className="py-3 pr-3" scope="col">New role</th><th className="py-3 pr-3" scope="col">Reason</th><th className="py-3" scope="col">Time</th></tr></thead><tbody>{audit.map((event) => <tr className="border-b border-white/[.05]" key={event.id}><td className="py-3 pr-3 font-mono text-slate-300">{event.admin_id ? `${event.admin_id.slice(0, 12)}…` : "CLI bootstrap"}</td><td className="py-3 pr-3 font-mono text-slate-300">{event.target_user_id.slice(0, 12)}…</td><td className="py-3 pr-3 capitalize text-slate-200">{roleLabel(event.previous_role as UserRole)}</td><td className="py-3 pr-3 font-semibold capitalize text-cyan-100">{roleLabel(event.new_role as UserRole)}</td><td className="max-w-48 whitespace-normal py-3 pr-3 text-slate-200">{event.reason || "—"}</td><td className="py-3 text-slate-300">{new Date(event.created_at).toLocaleString()}</td></tr>)}</tbody></table></div>}
      </section>
    </div>
  </>;
}

export default function AdminDashboard() {
  return <AuthGuard allowedRoles={["admin"]}><main className="min-h-screen"><AdminContent /></main></AuthGuard>;
}
