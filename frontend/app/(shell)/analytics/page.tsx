"use client";

import { useQuery } from "@tanstack/react-query";
import {
  AreaChart,
  Area,
  BarChart,
  Bar,
  LineChart,
  Line,
  PieChart,
  Pie,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from "recharts";
import { fetchAnalyticsOverview } from "@/lib/api";

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#3b82f6",
  info: "#64748b",
};

const CHART_PALETTE = ["#3b82f6", "#a855f7", "#22d3ee", "#f97316", "#ef4444", "#eab308", "#64748b"];

const TOOLTIP_STYLE = {
  backgroundColor: "#0f1420",
  border: "1px solid #232a3d",
  borderRadius: "8px",
  fontSize: "12px",
  color: "#e2e8f0",
};

export default function AnalyticsPage() {
  const { data, isLoading } = useQuery({
    queryKey: ["analyticsOverview"],
    queryFn: fetchAnalyticsOverview,
    refetchInterval: 30_000,
  });

  if (isLoading || !data) {
    return (
      <div className="glass-panel p-8 text-center text-sm text-slate-500">Loading analytics...</div>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">Analytics</h1>
        <p className="text-sm text-slate-500">
          Trends and distributions across logs, alerts, and detection models.
        </p>
      </div>

      {/* Logs over time */}
      <ChartCard title="Logs Over Time" subtitle="Hourly volume, last 24 hours">
        <ResponsiveContainer width="100%" height={260}>
          <AreaChart data={data.logs_over_time}>
            <defs>
              <linearGradient id="logsGradient" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#3b82f6" stopOpacity={0.4} />
                <stop offset="100%" stopColor="#3b82f6" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#232a3d" vertical={false} />
            <XAxis
              dataKey="time"
              tickFormatter={(v) => v.split("T")[1]}
              stroke="#64748b"
              fontSize={11}
              tickLine={false}
            />
            <YAxis stroke="#64748b" fontSize={11} tickLine={false} allowDecimals={false} />
            <Tooltip contentStyle={TOOLTIP_STYLE} labelFormatter={(v) => v.replace("T", " ")} />
            <Area type="monotone" dataKey="count" stroke="#3b82f6" fill="url(#logsGradient)" strokeWidth={2} />
          </AreaChart>
        </ResponsiveContainer>
      </ChartCard>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Attack timeline (stacked by severity) */}
        <ChartCard title="Attack Timeline" subtitle="Alerts by severity, last 7 days">
          <ResponsiveContainer width="100%" height={260}>
            <BarChart data={data.attack_timeline}>
              <CartesianGrid strokeDasharray="3 3" stroke="#232a3d" vertical={false} />
              <XAxis dataKey="date" stroke="#64748b" fontSize={11} tickLine={false} />
              <YAxis stroke="#64748b" fontSize={11} tickLine={false} allowDecimals={false} />
              <Tooltip contentStyle={TOOLTIP_STYLE} />
              <Legend wrapperStyle={{ fontSize: 11 }} />
              {Object.entries(SEVERITY_COLORS).map(([sev, color]) => (
                <Bar key={sev} dataKey={sev} stackId="severity" fill={color} name={sev} radius={[0, 0, 0, 0]} />
              ))}
            </BarChart>
          </ResponsiveContainer>
        </ChartCard>

        {/* Severity distribution (logs) */}
        <ChartCard title="Log Severity Distribution" subtitle="All ingested logs">
          <ResponsiveContainer width="100%" height={260}>
            <PieChart>
              <Pie
                data={data.severity_distribution}
                dataKey="count"
                nameKey="severity"
                innerRadius={55}
                outerRadius={90}
                paddingAngle={2}
              >
                {data.severity_distribution.map((entry) => (
                  <Cell key={entry.severity} fill={SEVERITY_COLORS[entry.severity] || "#64748b"} />
                ))}
              </Pie>
              <Tooltip contentStyle={TOOLTIP_STYLE} />
              <Legend wrapperStyle={{ fontSize: 11 }} />
            </PieChart>
          </ResponsiveContainer>
        </ChartCard>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Attack types */}
        <ChartCard title="Attack Types" subtitle="Top detected attack categories">
          {data.attack_type_distribution.length === 0 ? (
            <EmptyState text="No alerts yet - run detection on Detected Attacks to populate this chart." />
          ) : (
            <ResponsiveContainer width="100%" height={280}>
              <BarChart data={data.attack_type_distribution} layout="vertical" margin={{ left: 24 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#232a3d" horizontal={false} />
                <XAxis type="number" stroke="#64748b" fontSize={11} tickLine={false} allowDecimals={false} />
                <YAxis
                  type="category"
                  dataKey="attack_type"
                  stroke="#64748b"
                  fontSize={11}
                  tickLine={false}
                  width={140}
                />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Bar dataKey="count" fill="#a855f7" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </ChartCard>

        {/* Incident trends */}
        <ChartCard title="Incident Trends" subtitle="Open vs. resolved, last 14 days">
          <ResponsiveContainer width="100%" height={280}>
            <LineChart data={data.incident_trends}>
              <CartesianGrid strokeDasharray="3 3" stroke="#232a3d" vertical={false} />
              <XAxis dataKey="date" stroke="#64748b" fontSize={11} tickLine={false} />
              <YAxis stroke="#64748b" fontSize={11} tickLine={false} allowDecimals={false} />
              <Tooltip contentStyle={TOOLTIP_STYLE} />
              <Legend wrapperStyle={{ fontSize: 11 }} />
              <Line type="monotone" dataKey="open" stroke="#ef4444" strokeWidth={2} dot={false} />
              <Line type="monotone" dataKey="resolved" stroke="#3b82f6" strokeWidth={2} dot={false} />
            </LineChart>
          </ResponsiveContainer>
        </ChartCard>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <ListCard title="Top Source IPs" items={data.top_source_ips.map((i) => ({ label: i.ip, value: i.count }))} mono />
        <ListCard
          title="Country Distribution"
          items={data.country_distribution.map((i) => ({ label: i.country, value: i.count }))}
          empty="No threat intel lookups yet - search IPs on the Threat Intelligence page."
        />
        <ListCard
          title="MITRE ATT&CK Coverage"
          items={data.mitre_coverage.map((i) => ({ label: i.technique, value: i.count }))}
          empty="No MITRE-mapped alerts yet."
        />
      </div>

      {/* Model accuracy */}
      <ChartCard title="Detection Model Metrics" subtitle="Accuracy/confidence of trained models">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          {data.model_metrics.map((m) => (
            <div key={m.model_type} className="rounded-lg border border-border bg-surfaceLight/40 p-4">
              <p className="text-sm font-semibold text-slate-200">
                {m.model_type.replace("_", " ").replace(/\b\w/g, (c) => c.toUpperCase())}
              </p>
              {m.trained && m.metadata ? (
                <div className="mt-2 space-y-1 text-xs text-slate-400">
                  {Object.entries(m.metadata.metrics).map(([k, v]) => (
                    <p key={k}>
                      {k}: <span className="text-slate-200">{v}</span>
                    </p>
                  ))}
                  <p className="text-slate-500">Samples: {m.metadata.samples_used}</p>
                </div>
              ) : (
                <p className="mt-2 text-xs text-slate-500">Not trained yet</p>
              )}
            </div>
          ))}
        </div>
      </ChartCard>
    </div>
  );
}

function ChartCard({
  title,
  subtitle,
  children,
}: {
  title: string;
  subtitle?: string;
  children: React.ReactNode;
}) {
  return (
    <div className="glass-panel p-5">
      <div className="mb-4">
        <h2 className="text-sm font-semibold text-slate-200">{title}</h2>
        {subtitle && <p className="text-xs text-slate-500">{subtitle}</p>}
      </div>
      {children}
    </div>
  );
}

function ListCard({
  title,
  items,
  mono = false,
  empty = "No data yet.",
}: {
  title: string;
  items: { label: string; value: number }[];
  mono?: boolean;
  empty?: string;
}) {
  const max = Math.max(1, ...items.map((i) => i.value));
  return (
    <div className="glass-panel p-5">
      <h2 className="mb-4 text-sm font-semibold text-slate-200">{title}</h2>
      {items.length === 0 ? (
        <p className="text-xs text-slate-500">{empty}</p>
      ) : (
        <div className="space-y-2.5">
          {items.slice(0, 8).map((item, idx) => (
            <div key={item.label}>
              <div className="flex items-center justify-between text-xs">
                <span className={mono ? "font-mono text-slate-300" : "text-slate-300"}>{item.label}</span>
                <span className="text-slate-500">{item.value}</span>
              </div>
              <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-surfaceLight">
                <div
                  className="h-full rounded-full"
                  style={{
                    width: `${(item.value / max) * 100}%`,
                    backgroundColor: CHART_PALETTE[idx % CHART_PALETTE.length],
                  }}
                />
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function EmptyState({ text }: { text: string }) {
  return <p className="py-10 text-center text-xs text-slate-500">{text}</p>;
}
