"use client";

import { useState } from "react";
import { X, Loader2 } from "lucide-react";
import { createManualLog } from "@/lib/api";

const SEVERITIES = ["info", "low", "medium", "high", "critical"];

export function ManualLogForm({
  onClose,
  onCreated,
}: {
  onClose: () => void;
  onCreated: () => void;
}) {
  const [form, setForm] = useState({
    raw_message: "",
    source_ip: "",
    destination_ip: "",
    username: "",
    action: "",
    protocol: "",
    status: "",
    severity: "info",
    event_type: "",
  });
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function update(field: string, value: string) {
    setForm((prev) => ({ ...prev, [field]: value }));
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const payload = Object.fromEntries(
        Object.entries(form).filter(([, v]) => v !== "")
      );
      await createManualLog(payload);
      onCreated();
      onClose();
    } catch (err: any) {
      setError(err?.response?.data?.detail || "Failed to create log entry");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm">
      <div className="glass-panel w-full max-w-lg p-6">
        <div className="mb-4 flex items-center justify-between">
          <h2 className="text-lg font-semibold text-slate-100">Manual Log Entry</h2>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-100">
            <X className="h-5 w-5" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-3">
          <div>
            <label className="mb-1 block text-xs text-slate-400">Message *</label>
            <textarea
              required
              value={form.raw_message}
              onChange={(e) => update("raw_message", e.target.value)}
              rows={2}
              className="w-full rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="mb-1 block text-xs text-slate-400">Source IP</label>
              <input
                value={form.source_ip}
                onChange={(e) => update("source_ip", e.target.value)}
                className="w-full rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Destination IP</label>
              <input
                value={form.destination_ip}
                onChange={(e) => update("destination_ip", e.target.value)}
                className="w-full rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Username</label>
              <input
                value={form.username}
                onChange={(e) => update("username", e.target.value)}
                className="w-full rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Protocol</label>
              <input
                value={form.protocol}
                onChange={(e) => update("protocol", e.target.value)}
                className="w-full rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Status</label>
              <input
                value={form.status}
                onChange={(e) => update("status", e.target.value)}
                className="w-full rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Severity</label>
              <select
                value={form.severity}
                onChange={(e) => update("severity", e.target.value)}
                className="w-full rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
              >
                {SEVERITIES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {error && <p className="text-xs text-severity-critical">{error}</p>}

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-border px-4 py-2 text-sm text-slate-300 hover:bg-surfaceLight"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="flex items-center gap-2 rounded-lg bg-primary px-4 py-2 text-sm font-medium text-white hover:bg-primary-dark disabled:opacity-60"
            >
              {submitting && <Loader2 className="h-4 w-4 animate-spin" />}
              Create Log
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
