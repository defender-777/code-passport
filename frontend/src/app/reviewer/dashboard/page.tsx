"use client";

import ReviewContent from "@/components/ReviewContent";
import AuthGuard from "@/components/AuthGuard";

export default function ReviewerDashboard() {
  return <AuthGuard allowedRoles={["reviewer"]}><main className="min-h-screen"><ReviewContent /></main></AuthGuard>;
}
