"use client";

import DashboardContent from "@/components/DashboardContent";
import AuthGuard from "@/components/AuthGuard";

export default function Dashboard() {
  return <AuthGuard><main className="min-h-screen"><DashboardContent /></main></AuthGuard>;
}
