"use client";

import { useQuery } from "@tanstack/react-query";
import { FileText, ShieldAlert, AlertTriangle, Radio } from "lucide-react";
import { StatCard } from "@/components/ui/stat-card";
import { fetchHealth, fetchLogStats } from "@/lib/api";

export default function DashboardPage() {
  const { data: health } = useQuery({
    queryKey: ["health"],
    queryFn: fetchHealth,
    refetchInterval: 15_000,
  });

  const { data: stats } = useQuery({
    queryKey: ["logStats"],
    queryFn: fetchLogStats,
    refetchInterval: 10_000,
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">Security Overview</h1>
        <p className="text-sm text-slate-500">
          Real-time visibility across your log sources and detected threats.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          label="Total Logs"
          value={stats ? stats.total_logs.toLocaleString() : "—"}
          icon={FileText}
          accent="primary"
          trend={stats ? `${stats.logs_today.toLocaleString()} today` : undefined}
        />
        <StatCard
          label="Critical Alerts"
          value={stats ? stats.critical.toLocaleString() : "—"}
          icon={ShieldAlert}
          accent="critical"
        />
        <StatCard
          label="High Alerts"
          value={stats ? stats.high.toLocaleString() : "—"}
          icon={AlertTriangle}
          accent="accent"
        />
        <StatCard
          label="API Status"
          value={health?.api === "ok" ? "Online" : "Checking..."}
          icon={Radio}
          accent="cyan"
        />
      </div>

      <div className="glass-panel p-6 text-sm text-slate-500">
        Head to <span className="text-primary">Live Monitoring</span> to ingest logs (file
        upload or manual entry) and watch them appear here in real time. Alerts, threat intel,
        and analytics widgets are wired up in the steps that follow.
      </div>
    </div>
  );
}
