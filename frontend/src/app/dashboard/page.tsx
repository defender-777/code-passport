"use client";

import Navigation from "@/components/Navigation";
import StatCard from "@/components/StatCard";
import {
  BarChart3,
  CheckCircle,
  Zap,
  ExternalLink,
} from "lucide-react";
import Link from "next/link";

export default function Dashboard() {
  // Mock data
  const stats = [
    {
      label: "Total Passports",
      value: "1,247",
      icon: <Zap className="w-6 h-6" />,
      trend: "↑ 12% this week",
    },
    {
      label: "Verified Artifacts",
      value: "1,195",
      icon: <CheckCircle className="w-6 h-6" />,
      trend: "✓ 95.8% approval rate",
    },
    {
      label: "AI-Assisted",
      value: "687",
      icon: <BarChart3 className="w-6 h-6" />,
      trend: "55% of total",
    },
  ];

  const recentRecords = [
    {
      id: "passport-001",
      name: "React Component: UserProfile",
      author: "alice.dev + Claude",
      status: "Verified",
      timestamp: "2 hours ago",
      model: "Claude 3.5 Sonnet",
      hash: "0x7a2f...c4e1",
    },
    {
      id: "passport-002",
      name: "Python Utility: DataParser",
      author: "bob.dev",
      status: "Verified",
      timestamp: "5 hours ago",
      model: "Human Only",
      hash: "0x5d1e...9b2f",
    },
    {
      id: "passport-003",
      name: "SQL Query: Analytics",
      author: "carol.dev + GPT-4",
      status: "Pending Approval",
      timestamp: "12 hours ago",
      model: "GPT-4o",
      hash: "0x3c8d...2a5b",
    },
    {
      id: "passport-004",
      name: "TypeScript Interface",
      author: "dave.dev",
      status: "Verified",
      timestamp: "1 day ago",
      model: "Human Only",
      hash: "0x1b9f...7e3c",
    },
  ];

  return (
    <main className="min-h-screen bg-dark-bg">
      <Navigation />

      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-12">
        {/* Header */}
        <div className="flex justify-between items-start mb-12">
          <div>
            <h1 className="mb-2">Dashboard</h1>
            <p className="text-gray-400">Monitor your code passports and verification status.</p>
          </div>
          <Link href="/workspace" className="btn btn-primary">
            Create Passport
          </Link>
        </div>

        {/* Stats */}
        <div className="grid md:grid-cols-3 gap-6 mb-12">
          {stats.map((stat) => (
            <StatCard key={stat.label} {...stat} />
          ))}
        </div>

        {/* Recent Records */}
        <div className="card">
          <h2 className="mb-6">Recent Provenance Records</h2>

          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-dark-border">
                  <th className="text-left py-3 px-4 text-gray-400 font-semibold">Artifact</th>
                  <th className="text-left py-3 px-4 text-gray-400 font-semibold">Author</th>
                  <th className="text-left py-3 px-4 text-gray-400 font-semibold">Model</th>
                  <th className="text-left py-3 px-4 text-gray-400 font-semibold">Status</th>
                  <th className="text-left py-3 px-4 text-gray-400 font-semibold">Hash</th>
                  <th className="text-left py-3 px-4 text-gray-400 font-semibold">Time</th>
                  <th className="text-right py-3 px-4 text-gray-400 font-semibold">Actions</th>
                </tr>
              </thead>
              <tbody>
                {recentRecords.map((record) => (
                  <tr key={record.id} className="border-b border-dark-border hover:bg-dark-bg/50">
                    <td className="py-3 px-4 font-medium">{record.name}</td>
                    <td className="py-3 px-4 text-gray-400">{record.author}</td>
                    <td className="py-3 px-4 text-gray-400 text-xs">{record.model}</td>
                    <td className="py-3 px-4">
                      <span
                        className={`text-xs px-2 py-1 rounded ${
                          record.status === "Verified"
                            ? "bg-success/10 text-success"
                            : "bg-warning/10 text-warning"
                        }`}
                      >
                        {record.status}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-gray-500">{record.hash}</td>
                    <td className="py-3 px-4 text-gray-400">{record.timestamp}</td>
                    <td className="py-3 px-4 text-right">
                      <button className="text-primary hover:text-accent transition inline-flex items-center gap-1">
                        <ExternalLink className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="mt-6 text-center">
            <button
              onClick={() => {
                // TODO: Implement pagination or modal
                console.log("View all records");
              }}
              className="text-primary hover:text-accent text-sm cursor-pointer"
            >
              View All Records →
            </button>
          </div>
        </div>

        {/* Quick Links */}
        <div className="grid md:grid-cols-2 gap-6 mt-12">
          <div className="card">
            <h3 className="mb-4">Quick Actions</h3>
            <div className="space-y-3">
              <Link
                href="/workspace"
                className="block p-3 rounded bg-dark-bg hover:bg-dark-border transition text-sm"
              >
                → Generate New Passport
              </Link>
              <button
                onClick={() => {
                  // TODO: Navigate to attestations page
                  console.log("View attestations");
                }}
                className="block w-full text-left p-3 rounded bg-dark-bg hover:bg-dark-border transition text-sm"
              >
                → View All Attestations
              </button>
              <button
                onClick={() => {
                  // TODO: Trigger report download
                  console.log("Download report");
                }}
                className="block w-full text-left p-3 rounded bg-dark-bg hover:bg-dark-border transition text-sm"
              >
                → Download Verification Report
              </button>
            </div>
          </div>

          <div className="card">
            <h3 className="mb-4">Verification Status</h3>
            <div className="space-y-3">
              <div>
                <p className="text-sm text-gray-400 mb-2">Sigstore Rekor Connection</p>
                <p className="text-sm text-success flex items-center gap-2">
                  <CheckCircle className="w-4 h-4" /> Connected
                </p>
              </div>
              <div>
                <p className="text-sm text-gray-400 mb-2">Last Sync</p>
                <p className="text-sm">5 minutes ago</p>
              </div>
            </div>
          </div>
        </div>
      </div>
    </main>
  );
}
