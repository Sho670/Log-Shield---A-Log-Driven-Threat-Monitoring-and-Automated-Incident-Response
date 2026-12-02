"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, FileJson, FileSpreadsheet, FileText, Loader2, Table2 } from "lucide-react";
import { fetchReports, generateReport, downloadReport, type ReportItem } from "@/lib/api";

const FORMAT_OPTIONS = [
  { value: "pdf", label: "PDF", icon: FileText },
  { value: "excel", label: "Excel", icon: FileSpreadsheet },
  { value: "csv", label: "CSV", icon: Table2 },
  { value: "json", label: "JSON", icon: FileJson },
] as const;

const PERIOD_OPTIONS = [
  { value: "weekly", label: "Last 7 days" },
  { value: "monthly", label: "Last 30 days" },
  { value: "custom", label: "Custom range" },
] as const;

export default function ReportsPage() {
  const queryClient = useQueryClient();
  const [format, setFormat] = useState<"pdf" | "csv" | "excel" | "json">("pdf");
  const [period, setPeriod] = useState<"weekly" | "monthly" | "custom">("weekly");
  const [title, setTitle] = useState("LogSHIELD Security Report");
  const [customStart, setCustomStart] = useState("");
  const [customEnd, setCustomEnd] = useState("");
  const [message, setMessage] = useState<string | null>(null);

  const { data: reports, isLoading } = useQuery({
    queryKey: ["reports"],
    queryFn: () => fetchReports(50),
  });

  const generateMutation = useMutation({
    mutationFn: () =>
      generateReport({
        format,
        period,
        title,
        start: period === "custom" ? new Date(customStart).toISOString() : undefined,
        end: period === "custom" ? new Date(customEnd).toISOString() : undefined,
      }),
    onSuccess: () => {
      setMessage("Report generated successfully.");
      queryClient.invalidateQueries({ queryKey: ["reports"] });
    },
    onError: (err: any) => {
      setMessage(err?.response?.data?.detail || "Failed to generate report");
    },
  });

  const [downloadingId, setDownloadingId] = useState<string | null>(null);

  async function handleDownload(report: ReportItem) {
    setDownloadingId(report.id);
    try {
      const ext = report.report_type === "excel" ? "xlsx" : report.report_type;
      await downloadReport(report.id, `${report.title.replace(/\s+/g, "_")}.${ext}`);
    } catch (err: any) {
      setMessage(err?.response?.data?.detail || "Download failed");
    } finally {
      setDownloadingId(null);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">Reports</h1>
        <p className="text-sm text-slate-500">
          Generate PDF, Excel, CSV, or JSON reports covering logs and alerts over a time period.
        </p>
      </div>

      <div className="glass-panel p-5">
        <h2 className="mb-4 text-sm font-semibold text-slate-200">Generate a New Report</h2>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <label className="mb-1 block text-xs text-slate-400">Title</label>
            <input
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className="w-full rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Period</label>
            <select
              value={period}
              onChange={(e) => setPeriod(e.target.value as typeof period)}
              className="w-full rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-300 focus:outline-none"
            >
              {PERIOD_OPTIONS.map((p) => (
                <option key={p.value} value={p.value}>
                  {p.label}
                </option>
              ))}
            </select>
          </div>
          {period === "custom" && (
            <>
              <div>
                <label className="mb-1 block text-xs text-slate-400">Start Date</label>
                <input
                  type="date"
                  value={customStart}
                  onChange={(e) => setCustomStart(e.target.value)}
                  className="w-full rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-400">End Date</label>
                <input
                  type="date"
                  value={customEnd}
                  onChange={(e) => setCustomEnd(e.target.value)}
                  className="w-full rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
                />
              </div>
            </>
          )}
        </div>

        <div className="mt-4">
          <label className="mb-2 block text-xs text-slate-400">Format</label>
          <div className="flex flex-wrap gap-2">
            {FORMAT_OPTIONS.map(({ value, label, icon: Icon }) => (
              <button
                key={value}
                onClick={() => setFormat(value)}
                className={`flex items-center gap-2 rounded-lg border px-4 py-2 text-sm transition-colors ${
                  format === value
                    ? "border-primary bg-primary/15 text-primary-light"
                    : "border-border bg-surfaceLight text-slate-300 hover:bg-surface"
                }`}
              >
                <Icon className="h-4 w-4" />
                {label}
              </button>
            ))}
          </div>
        </div>

        {message && <p className="mt-4 text-xs text-slate-400">{message}</p>}

        <button
          onClick={() => generateMutation.mutate()}
          disabled={
            generateMutation.isPending || (period === "custom" && (!customStart || !customEnd))
          }
          className="mt-5 flex items-center gap-2 rounded-lg bg-primary px-4 py-2.5 text-sm font-medium text-white hover:bg-primary-dark disabled:opacity-60"
        >
          {generateMutation.isPending ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <FileText className="h-4 w-4" />
          )}
          Generate Report
        </button>
      </div>

      <div className="glass-panel overflow-hidden">
        <div className="border-b border-border px-4 py-3">
          <h2 className="text-sm font-semibold text-slate-200">Report History</h2>
        </div>
        <table className="w-full text-left text-sm">
          <thead className="border-b border-border bg-surfaceLight/50 text-xs uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">Title</th>
              <th className="px-4 py-3">Format</th>
              <th className="px-4 py-3">Period</th>
              <th className="px-4 py-3">Created</th>
              <th className="px-4 py-3"></th>
            </tr>
          </thead>
          <tbody>
            {isLoading && (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                  Loading...
                </td>
              </tr>
            )}
            {!isLoading && (!reports || reports.length === 0) && (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                  No reports generated yet.
                </td>
              </tr>
            )}
            {reports?.map((report) => (
              <tr key={report.id} className="border-b border-border/50 text-slate-300">
                <td className="px-4 py-2.5">{report.title}</td>
                <td className="px-4 py-2.5 text-xs uppercase text-slate-400">{report.report_type}</td>
                <td className="px-4 py-2.5 text-xs text-slate-400">{report.period || "-"}</td>
                <td className="px-4 py-2.5 text-xs text-slate-400">
                  {new Date(report.created_at).toLocaleString()}
                </td>
                <td className="px-4 py-2.5 text-right">
                  <button
                    onClick={() => handleDownload(report)}
                    disabled={downloadingId === report.id}
                    className="flex items-center gap-1.5 rounded-lg border border-border bg-surfaceLight px-3 py-1.5 text-xs text-slate-300 hover:bg-surface disabled:opacity-60"
                  >
                    {downloadingId === report.id ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Download className="h-3.5 w-3.5" />
                    )}
                    Download
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
