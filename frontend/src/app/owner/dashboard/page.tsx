"use client";

import DashboardContent from "@/components/DashboardContent";
import AuthGuard from "@/components/AuthGuard";

export default function OwnerDashboard() {
  return <AuthGuard allowedRoles={["user"]}><main className="min-h-screen"><DashboardContent /></main></AuthGuard>;
}
