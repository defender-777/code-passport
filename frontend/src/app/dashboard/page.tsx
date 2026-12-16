"use client";

import { useState } from "react";
import Navigation from "@/components/Navigation";
import StatCard from "@/components/StatCard";
import {
  BarChart3,
  CheckCircle,
  ExternalLink,
  FileDown,
  Zap,
  type LucideIcon,
} from "lucide-react";
import Link from "next/link";
import { DEMO_DASHBOARD_RECORDS, DEMO_DASHBOARD_STATS, type DemoPassportRecord } from "@/data/demoData";

const statIcons: Readonly<Record<string, LucideIcon>> = {
  "Sample Passports": Zap,
  "Sample Verified Artifacts": CheckCircle,
  "Sample AI-Assisted Artifacts": BarChart3,
};

export default function Dashboard() {
  const [selectedRecord, setSelectedRecord] = useState<DemoPassportRecord | null>(null);

  const downloadDemoReport = (): void => {
    const report = {
      title: "Code Passport demonstration report",
      disclaimer: "Static sample data only. No real passport, hash, signature, verification, or Rekor record is represented.",
      records: DEMO_DASHBOARD_RECORDS,
    };
    const reportBlob = new Blob([JSON.stringify(report, null, 2)], {
      type: "application/json",
    });
    const downloadUrl = URL.createObjectURL(reportBlob);
    const link = document.createElement("a");
    link.href = downloadUrl;
    link.download = "code-passport-demo-report.json";
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(downloadUrl), 0);
  };

  return (
    <main className="min-h-screen bg-dark-bg">
      <Navigation />

      <div className="mx-auto max-w-7xl px-4 py-12 sm:px-6 lg:px-8">
        <div className="mb-6 rounded-lg border border-warning/30 bg-warning/5 p-4 text-sm text-gray-200" role="note">
          <strong className="text-warning">Demo dashboard:</strong> all values and records below are local sample data. No API, verification service, or Rekor connection is used.
        </div>

        <div className="mb-12 flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="mb-2">Sample Dashboard</h1>
            <p className="text-gray-400">Illustrative records and metrics for exploring the standalone UI.</p>
          </div>
          <Link className="btn btn-primary" href="/workspace">Open Demo Workspace</Link>
        </div>

        <section aria-label="Sample dashboard metrics" className="mb-12 grid gap-6 md:grid-cols-3">
          {DEMO_DASHBOARD_STATS.map((stat) => {
            const Icon = statIcons[stat.label];
            return (
              <StatCard
                icon={<Icon aria-hidden="true" className="h-6 w-6" />}
                key={stat.label}
                label={stat.label}
                trend={stat.trend}
                value={stat.value}
              />
            );
          })}
        </section>

        <section aria-labelledby="records-title" className="card">
          <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-2xl" id="records-title">Recent Sample Records</h2>
            <p className="text-xs text-gray-400">{DEMO_DASHBOARD_RECORDS.length} static examples</p>
          </div>

          {DEMO_DASHBOARD_RECORDS.length === 0 ? (
            <p className="rounded bg-dark-bg p-6 text-sm text-gray-400">No sample records are available.</p>
          ) : (
            <div aria-label="Sample passport records" className="contain-layout overflow-x-auto" role="region" tabIndex={0}>
              <table className="w-full text-sm">
                <caption className="sr-only">Local sample passport records; values are illustrative only.</caption>
                <thead>
                  <tr className="border-b border-dark-border">
                    <th className="px-4 py-3 text-left font-semibold text-gray-400" scope="col">Artifact</th>
                    <th className="px-4 py-3 text-left font-semibold text-gray-400" scope="col">Author</th>
                    <th className="px-4 py-3 text-left font-semibold text-gray-400" scope="col">Template</th>
                    <th className="px-4 py-3 text-left font-semibold text-gray-400" scope="col">Sample status</th>
                    <th className="px-4 py-3 text-left font-semibold text-gray-400" scope="col">Hash</th>
                    <th className="px-4 py-3 text-left font-semibold text-gray-400" scope="col">Time</th>
                    <th className="px-4 py-3 text-right font-semibold text-gray-400" scope="col">Details</th>
                  </tr>
                </thead>
                <tbody>
                  {DEMO_DASHBOARD_RECORDS.map((record) => (
                    <tr className="border-b border-dark-border hover:bg-dark-bg/50" key={record.id}>
                      <td className="px-4 py-3 font-medium">{record.name}</td>
                      <td className="px-4 py-3 text-gray-400">{record.author}</td>
                      <td className="px-4 py-3 text-xs text-gray-400">{record.model}</td>
                      <td className="px-4 py-3">
                        <span className={`rounded px-2 py-1 text-xs ${record.status === "Sample verified" ? "bg-success/10 text-success" : "bg-warning/10 text-warning"}`}>
                          {record.status}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-gray-500">{record.hash}</td>
                      <td className="px-4 py-3 text-gray-400">{record.timestamp}</td>
                      <td className="px-4 py-3 text-right">
                        <button
                          aria-controls={selectedRecord ? "sample-record-details" : undefined}
                          aria-expanded={selectedRecord?.id === record.id}
                          aria-label={`Show details for ${record.name}`}
                          className="inline-flex items-center gap-1 text-primary transition-colors hover:text-accent"
                          onClick={() => setSelectedRecord(record)}
                          type="button"
                        >
                          <ExternalLink aria-hidden="true" className="h-4 w-4" />
                          <span className="sr-only">Show details</span>
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {selectedRecord && (
            <div aria-live="polite" className="mt-6 rounded-lg border border-dark-border bg-dark-bg p-4" id="sample-record-details">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <h3 className="mb-2 text-lg">Sample record details</h3>
                  <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
                    <div><dt className="text-gray-400">Record label</dt><dd>{selectedRecord.id}</dd></div>
                    <div><dt className="text-gray-400">Artifact</dt><dd>{selectedRecord.name}</dd></div>
                    <div><dt className="text-gray-400">Declared author</dt><dd>{selectedRecord.author}</dd></div>
                    <div><dt className="text-gray-400">Sample status</dt><dd>{selectedRecord.status}</dd></div>
                    <div><dt className="text-gray-400">Digest</dt><dd>{selectedRecord.hash}</dd></div>
                    <div><dt className="text-gray-400">Persistence</dt><dd>Not saved; sample only</dd></div>
                  </dl>
                </div>
                <button
                  aria-label="Close sample record details"
                  className="btn btn-secondary"
                  onClick={() => setSelectedRecord(null)}
                  type="button"
                >
                  Close
                </button>
              </div>
            </div>
          )}
        </section>

        <div className="mt-12 grid gap-6 md:grid-cols-2">
          <section aria-labelledby="actions-title" className="card">
            <h2 className="mb-4 text-xl" id="actions-title">Demo Actions</h2>
            <div className="space-y-3">
              <Link className="block rounded bg-dark-bg p-3 text-sm transition-colors hover:bg-dark-border" href="/workspace">
                → Explore the simulated approval workflow
              </Link>
              <button
                className="flex w-full items-center justify-between rounded bg-dark-bg p-3 text-left text-sm transition-colors hover:bg-dark-border"
                onClick={downloadDemoReport}
                type="button"
              >
                <span>Download sample report (JSON)</span>
                <FileDown aria-hidden="true" className="h-4 w-4 text-primary" />
              </button>
              <p className="text-xs text-gray-400">
                Attestations are not generated in this frontend demo; the report contains only the sample records shown here.
              </p>
            </div>
          </section>

          <section aria-labelledby="status-title" className="card">
            <h2 className="mb-4 text-xl" id="status-title">Demo Service Status</h2>
            <dl className="space-y-3 text-sm">
              <div>
                <dt className="mb-1 text-gray-400">Sigstore Rekor connection</dt>
                <dd className="flex items-center gap-2 text-gray-300">
                  <span aria-hidden="true" className="h-2 w-2 rounded-full bg-gray-500" />Not connected — no service call is made
                </dd>
              </div>
              <div><dt className="text-gray-400">Last sync</dt><dd>No sync; sample data is static</dd></div>
            </dl>
          </section>
        </div>
      </div>
    </main>
  );
}
