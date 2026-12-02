"use client";

import { useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ChevronDown,
  ChevronUp,
  Download,
  PenLine,
  RefreshCw,
  Search,
  Upload,
} from "lucide-react";
import { fetchLogs, uploadLogFile, type LogEntry } from "@/lib/api";
import { SeverityBadge } from "@/components/ui/severity-badge";
import { ManualLogForm } from "@/components/ui/manual-log-form";

const SEVERITY_OPTIONS = ["all", "critical", "high", "medium", "low", "info"];
const SOURCE_OPTIONS = [
  "all",
  "syslog",
  "ssh",
  "apache",
  "nginx",
  "firewall",
  "application",
  "csv",
  "json",
  "evtx",
  "manual",
];

export default function LiveMonitoringPage() {
  const queryClient = useQueryClient();
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [severity, setSeverity] = useState("all");
  const [sourceType, setSourceType] = useState("all");
  const [search, setSearch] = useState("");
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [showManualForm, setShowManualForm] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [uploadMessage, setUploadMessage] = useState<string | null>(null);

  const { data, isLoading, isFetching } = useQuery({
    queryKey: ["logs", severity, sourceType, search],
    queryFn: () =>
      fetchLogs({
        severity: severity === "all" ? undefined : severity,
        source_type: sourceType === "all" ? undefined : sourceType,
        search: search || undefined,
        page_size: 100,
      }),
    refetchInterval: autoRefresh ? 5000 : false,
  });

  const uploadMutation = useMutation({
    mutationFn: uploadLogFile,
    onSuccess: (result) => {
      setUploadMessage(`Ingested ${result.created} log entries from ${result.source_type} file.`);
      queryClient.invalidateQueries({ queryKey: ["logs"] });
      queryClient.invalidateQueries({ queryKey: ["logStats"] });
    },
    onError: (err: any) => {
      setUploadMessage(err?.response?.data?.detail || "Upload failed");
    },
  });

  function handleFileSelect(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (file) uploadMutation.mutate(file);
    e.target.value = "";
  }

  function downloadVisibleLogs() {
    if (!data?.items?.length) return;
    const blob = new Blob([JSON.stringify(data.items, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `logshield-logs-${new Date().toISOString()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const logs = data?.items || [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">Live Monitoring</h1>
          <p className="text-sm text-slate-500">
            {data ? `${data.total.toLocaleString()} total logs` : "Loading..."} &middot; auto
            refresh {autoRefresh ? "on" : "off"}
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => setAutoRefresh((v) => !v)}
            className="flex items-center gap-2 rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-300 hover:bg-surface"
          >
            <RefreshCw className={`h-4 w-4 ${isFetching ? "animate-spin" : ""}`} />
            {autoRefresh ? "Pause" : "Resume"}
          </button>
          <button
            onClick={downloadVisibleLogs}
            className="flex items-center gap-2 rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-300 hover:bg-surface"
          >
            <Download className="h-4 w-4" />
            Export
          </button>
          <button
            onClick={() => fileInputRef.current?.click()}
            className="flex items-center gap-2 rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-300 hover:bg-surface"
          >
            <Upload className="h-4 w-4" />
            Upload File
          </button>
          <input
            ref={fileInputRef}
            type="file"
            accept=".csv,.json,.evtx"
            className="hidden"
            onChange={handleFileSelect}
          />
          <button
            onClick={() => setShowManualForm(true)}
            className="flex items-center gap-2 rounded-lg bg-primary px-3 py-2 text-sm font-medium text-white hover:bg-primary-dark"
          >
            <PenLine className="h-4 w-4" />
            Manual Entry
          </button>
        </div>
      </div>

      {uploadMessage && (
        <div className="glass-panel px-4 py-2 text-sm text-slate-300">{uploadMessage}</div>
      )}

      {/* Filters */}
      <div className="glass-panel flex flex-wrap items-center gap-3 p-4">
        <div className="flex min-w-[240px] flex-1 items-center gap-2 rounded-lg border border-border bg-surfaceLight px-3 py-2">
          <Search className="h-4 w-4 text-slate-500" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search raw message..."
            className="w-full bg-transparent text-sm text-slate-200 placeholder:text-slate-500 focus:outline-none"
          />
        </div>

        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-300 focus:outline-none"
        >
          {SEVERITY_OPTIONS.map((s) => (
            <option key={s} value={s}>
              {s === "all" ? "All severities" : s}
            </option>
          ))}
        </select>

        <select
          value={sourceType}
          onChange={(e) => setSourceType(e.target.value)}
          className="rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-300 focus:outline-none"
        >
          {SOURCE_OPTIONS.map((s) => (
            <option key={s} value={s}>
              {s === "all" ? "All sources" : s}
            </option>
          ))}
        </select>
      </div>

      {/* Log table */}
      <div className="glass-panel overflow-hidden">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-border bg-surfaceLight/50 text-xs uppercase text-slate-500">
            <tr>
              <th className="w-8 px-4 py-3"></th>
              <th className="px-4 py-3">Time</th>
              <th className="px-4 py-3">Severity</th>
              <th className="px-4 py-3">Source</th>
              <th className="px-4 py-3">Source IP</th>
              <th className="px-4 py-3">Event</th>
              <th className="px-4 py-3">Message</th>
            </tr>
          </thead>
          <tbody>
            {isLoading && (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                  Loading logs...
                </td>
              </tr>
            )}
            {!isLoading && logs.length === 0 && (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                  No logs yet. Upload a file or ingest logs to see them here.
                </td>
              </tr>
            )}
            {logs.map((log: LogEntry) => (
              <LogRow
                key={log.id}
                log={log}
                expanded={expandedId === log.id}
                onToggle={() => setExpandedId(expandedId === log.id ? null : log.id)}
              />
            ))}
          </tbody>
        </table>
      </div>

      {showManualForm && (
        <ManualLogForm
          onClose={() => setShowManualForm(false)}
          onCreated={() => queryClient.invalidateQueries({ queryKey: ["logs"] })}
        />
      )}
    </div>
  );
}

function LogRow({
  log,
  expanded,
  onToggle,
}: {
  log: LogEntry;
  expanded: boolean;
  onToggle: () => void;
}) {
  return (
    <>
      <tr
        onClick={onToggle}
        className="cursor-pointer border-b border-border/50 text-slate-300 transition-colors hover:bg-surfaceLight/40"
      >
        <td className="px-4 py-2.5 text-slate-500">
          {expanded ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
        </td>
        <td className="whitespace-nowrap px-4 py-2.5 text-xs text-slate-400">
          {new Date(log.timestamp).toLocaleString()}
        </td>
        <td className="px-4 py-2.5">
          <SeverityBadge severity={log.severity} />
        </td>
        <td className="px-4 py-2.5 text-xs uppercase text-slate-400">{log.source_type || "-"}</td>
        <td className="px-4 py-2.5 font-mono text-xs">{log.source_ip || "-"}</td>
        <td className="px-4 py-2.5 text-xs">{log.event_type || "-"}</td>
        <td className="max-w-md truncate px-4 py-2.5 text-xs text-slate-400">
          {log.raw_message || log.action || "-"}
        </td>
      </tr>
      {expanded && (
        <tr className="border-b border-border/50 bg-surfaceLight/20">
          <td colSpan={7} className="px-4 py-4">
            <div className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
              <Field label="Hostname" value={log.hostname} />
              <Field label="Destination IP" value={log.destination_ip} />
              <Field label="Username" value={log.username} />
              <Field label="Protocol" value={log.protocol} />
              <Field label="Status" value={log.status} />
              <Field label="Action" value={log.action} />
              <Field label="Ingested At" value={new Date(log.ingested_at).toLocaleString()} />
            </div>
            {log.parsed_fields && Object.keys(log.parsed_fields).length > 0 && (
              <div className="mt-3">
                <p className="mb-1 text-xs font-medium text-slate-500">Parsed Fields</p>
                <pre className="overflow-x-auto rounded-lg bg-background p-3 text-xs text-slate-400">
                  {JSON.stringify(log.parsed_fields, null, 2)}
                </pre>
              </div>
            )}
          </td>
        </tr>
      )}
    </>
  );
}

function Field({ label, value }: { label: string; value: string | null | undefined }) {
  return (
    <div>
      <p className="text-slate-500">{label}</p>
      <p className="text-slate-300">{value || "-"}</p>
    </div>
  );
}
