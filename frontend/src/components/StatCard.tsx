interface StatCardProps {
  label: string;
  value: string | number;
  icon: React.ReactNode;
  trend?: string;
}

export default function StatCard({
  label,
  value,
  icon,
  trend,
}: StatCardProps) {
  return (
    <div className="card">
      <div className="flex justify-between items-start">
        <div>
          <p className="text-sm text-gray-400 mb-2">{label}</p>
          <p className="text-3xl font-bold">{value}</p>
          {trend && <p className="text-xs text-success mt-2">{trend}</p>}
        </div>
        <div className="text-primary opacity-50">{icon}</div>
      </div>
    </div>
  );
}
