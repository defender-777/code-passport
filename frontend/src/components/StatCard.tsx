import type { ReactNode } from "react";

interface StatCardProps {
  readonly label: string;
  readonly value: string | number;
  readonly icon: ReactNode;
  readonly trend?: string;
}

export default function StatCard({ label, value, icon, trend }: StatCardProps) {
  return (
    <article className="card">
      <div className="flex items-start justify-between">
        <div>
          <p className="mb-2 text-sm text-gray-400">{label}</p>
          <p className="text-3xl font-bold">{value}</p>
          {trend && <p className="mt-2 text-xs text-gray-400">{trend}</p>}
        </div>
        <div aria-hidden="true" className="text-primary opacity-50">{icon}</div>
      </div>
    </article>
  );
}
