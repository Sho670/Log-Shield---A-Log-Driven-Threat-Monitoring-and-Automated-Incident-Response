"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, Loader2, Siren, Webhook, CheckCircle2, XCircle } from "lucide-react";
import { fetchAlerts, triggerIncident, updateAlertStatus, type Alert } from "@/lib/api";
import { SeverityBadge } from "@/components/ui/severity-badge";

export default function IncidentResponsePage() {
  const queryClient = useQueryClient();
  const [triggerResults, setTriggerResults] = useState<Record<string, { triggered: boolean; reason?: string }>>({});

  const { data, isLoading } = useQuery({
    queryKey: ["incidentQueue"],
    queryFn: () => fetchAlerts({ status: "open", page_size: 100 }),
    refetchInterval: 10_000,
  });

  const highPriority = (data?.items || []).filter(
    (a: Alert) => a.severity === "critical" || a.severity === "high"
  );

  const triggerMutation = useMutation({
    mutationFn: (alertId: string) => triggerIncident(alertId),
    onSuccess: (result, alertId) => {
      setTriggerResults((prev) => ({ ...prev, [alertId]: result }));
    },
    onError: (_err, alertId) => {
      setTriggerResults((prev) => ({ ...prev, [alertId]: { triggered: false, reason: "request_failed" } }));
    },
  });

  const statusMutation = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) => updateAlertStatus(id, status),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["incidentQueue"] }),
  });

  function exportIncidents(format: "json" | "csv") {
    if (highPriority.length === 0) return;
    let blob: Blob;
    let filename: string;

    if (format === "json") {
      blob = new Blob([JSON.stringify(highPriority, null, 2)], { type: "application/json" });
      filename = `logshield-incidents-${new Date().toISOString()}.json`;
    } else {
      const headers = ["id", "title", "attack_type", "severity", "risk_score", "source_ip", "status", "created_at"];
      const rows = highPriority.map((a) => headers.map((h) => JSON.stringify((a as any)[h] ?? "")).join(","));
      blob = new Blob([headers.join(",") + "\n" + rows.join("\n")], { type: "text/csv" });
      filename = `logshield-incidents-${new Date().toISOString()}.csv`;
    }

    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">Incident Response</h1>
          <p className="text-sm text-slate-500">
            Critical and high-severity alerts awaiting action. High-priority alerts are
            automatically sent to your n8n workflow when created.
          </p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={() => exportIncidents("csv")}
            className="flex items-center gap-2 rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-300 hover:bg-surface"
          >
            <Download className="h-4 w-4" /> CSV
          </button>
          <button
            onClick={() => exportIncidents("json")}
            className="flex items-center gap-2 rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-300 hover:bg-surface"
          >
            <Download className="h-4 w-4" /> JSON
          </button>
        </div>
      </div>

      <div className="glass-panel flex items-start gap-3 p-4 text-xs text-slate-400">
        <Webhook className="mt-0.5 h-4 w-4 shrink-0 text-primary" />
        <p>
          Automation runs through n8n. Import{" "}
          <code className="rounded bg-surfaceLight px-1.5 py-0.5 text-slate-300">
            n8n/workflows/logshield-incident-response.json
          </code>{" "}
          into your n8n instance at{" "}
          <a href="http://localhost:5678" target="_blank" rel="noreferrer" className="text-primary-light hover:underline">
            localhost:5678
          </a>
          , then set <code className="rounded bg-surfaceLight px-1.5 py-0.5 text-slate-300">N8N_WEBHOOK_URL</code> in
          your <code className="rounded bg-surfaceLight px-1.5 py-0.5 text-slate-300">.env</code>. See the README in
          that folder for full setup steps.
        </p>
      </div>

      <div className="space-y-3">
        {isLoading && <div className="glass-panel p-6 text-center text-sm text-slate-500">Loading incidents...</div>}
        {!isLoading && highPriority.length === 0 && (
          <div className="glass-panel p-8 text-center text-sm text-slate-500">
            <Siren className="mx-auto mb-3 h-10 w-10 text-slate-600" />
            No open critical/high alerts right now. Nice and quiet.
          </div>
        )}

        {highPriority.map((alert: Alert) => {
          const result = triggerResults[alert.id];
          const isTriggering = triggerMutation.isPending && triggerMutation.variables === alert.id;

          return (
            <div key={alert.id} className="glass-card">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={alert.severity} />
                    <span className="text-xs text-slate-500">
                      Risk Score: <span className="font-semibold text-slate-300">{alert.risk_score}</span>
                    </span>
                  </div>
                  <h3 className="mt-2 text-base font-semibold text-slate-100">{alert.title}</h3>
                  <p className="mt-1 text-sm text-slate-400">{alert.reason}</p>
                  <div className="mt-3 flex flex-wrap gap-4 text-xs text-slate-500">
                    <span>Attack Type: <span className="text-slate-300">{alert.attack_type}</span></span>
                    {alert.source_ip && (
                      <span>Source IP: <span className="font-mono text-slate-300">{alert.source_ip}</span></span>
                    )}
                    <span>{new Date(alert.created_at).toLocaleString()}</span>
                  </div>
                  {alert.suggested_mitigation && (
                    <div className="mt-3 rounded-lg border border-border bg-surfaceLight/40 p-3 text-xs text-slate-400">
                      <span className="font-medium text-slate-300">Suggested Mitigation: </span>
                      {alert.suggested_mitigation}
                    </div>
                  )}
                  {result && (
                    <div
                      className={`mt-3 flex items-center gap-2 text-xs ${
                        result.triggered ? "text-severity-low" : "text-severity-medium"
                      }`}
                    >
                      {result.triggered ? (
                        <CheckCircle2 className="h-3.5 w-3.5" />
                      ) : (
                        <XCircle className="h-3.5 w-3.5" />
                      )}
                      {result.triggered
                        ? "Sent to n8n workflow"
                        : `Not sent (${result.reason === "not_configured" ? "N8N_WEBHOOK_URL not set" : result.reason})`}
                    </div>
                  )}
                </div>

                <div className="flex shrink-0 flex-col gap-2">
                  <button
                    onClick={() => triggerMutation.mutate(alert.id)}
                    disabled={isTriggering}
                    className="flex items-center gap-2 rounded-lg bg-primary px-3 py-2 text-xs font-medium text-white hover:bg-primary-dark disabled:opacity-60"
                  >
                    {isTriggering ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Webhook className="h-3.5 w-3.5" />}
                    Trigger Incident
                  </button>
                  <button
                    onClick={() => statusMutation.mutate({ id: alert.id, status: "investigating" })}
                    className="rounded-lg border border-border bg-surfaceLight px-3 py-2 text-xs text-slate-300 hover:bg-surface"
                  >
                    Mark Investigating
                  </button>
                  <button
                    onClick={() => statusMutation.mutate({ id: alert.id, status: "resolved" })}
                    className="rounded-lg border border-border bg-surfaceLight px-3 py-2 text-xs text-slate-300 hover:bg-surface"
                  >
                    Mark Resolved
                  </button>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
