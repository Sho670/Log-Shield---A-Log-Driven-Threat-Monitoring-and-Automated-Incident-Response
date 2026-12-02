"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bell,
  CheckCircle2,
  Database,
  Loader2,
  Mail,
  MessageSquare,
  Plug,
  Send,
  Shield,
  ShieldOff,
  Trash2,
  XCircle,
} from "lucide-react";
import {
  fetchSettings,
  updateNotificationSettings,
  updateRetentionSettings,
  runRetentionCleanup,
  sendTestEmail,
  sendTestSms,
  testN8nWebhook,
  fetchBlockedIPs,
  addBlockedIP,
  updateBlockedIPStatus,
  deleteBlockedIP,
  type BlockedIPItem,
} from "@/lib/api";

const SEVERITY_OPTIONS = ["critical", "high", "medium", "low", "info"];

export default function SettingsPage() {
  const queryClient = useQueryClient();
  const [message, setMessage] = useState<string | null>(null);

  const { data: settings, isLoading } = useQuery({ queryKey: ["settings"], queryFn: fetchSettings });
  const { data: blockedIPs } = useQuery({ queryKey: ["blockedIPs"], queryFn: fetchBlockedIPs });

  const [severities, setSeverities] = useState<string[]>([]);
  const [emailEnabled, setEmailEnabled] = useState(false);
  const [emailRecipient, setEmailRecipient] = useState("");
  const [smsEnabled, setSmsEnabled] = useState(false);
  const [smsRecipient, setSmsRecipient] = useState("");
  const [retentionDays, setRetentionDays] = useState(90);
  const [initialized, setInitialized] = useState(false);
  const [testEmailAddr, setTestEmailAddr] = useState("");
  const [testSmsNumber, setTestSmsNumber] = useState("");
  const [newBlockIp, setNewBlockIp] = useState("");
  const [newBlockReason, setNewBlockReason] = useState("");

  // Sync local form state once settings load (only once, so user edits aren't clobbered on refetch)
  if (settings && !initialized) {
    setSeverities(settings.notify_severities);
    setEmailEnabled(settings.notify_email_enabled);
    setEmailRecipient(settings.notify_email_recipient);
    setSmsEnabled(settings.notify_sms_enabled);
    setSmsRecipient(settings.notify_sms_recipient);
    setRetentionDays(settings.retention_days);
    setInitialized(true);
  }

  const notifMutation = useMutation({
    mutationFn: () =>
      updateNotificationSettings({
        notify_severities: severities,
        notify_email_enabled: emailEnabled,
        notify_email_recipient: emailRecipient,
        notify_sms_enabled: smsEnabled,
        notify_sms_recipient: smsRecipient,
      }),
    onSuccess: () => {
      setMessage("Notification settings saved.");
      queryClient.invalidateQueries({ queryKey: ["settings"] });
    },
  });

  const retentionMutation = useMutation({
    mutationFn: () => updateRetentionSettings(retentionDays),
    onSuccess: () => {
      setMessage("Retention policy saved.");
      queryClient.invalidateQueries({ queryKey: ["settings"] });
    },
  });

  const cleanupMutation = useMutation({
    mutationFn: runRetentionCleanup,
    onSuccess: (result) =>
      setMessage(`Cleanup complete: deleted ${result.deleted_logs} log(s) older than the retention cutoff.`),
  });

  const testEmailMutation = useMutation({
    mutationFn: () => sendTestEmail(testEmailAddr),
    onSuccess: (result) =>
      setMessage(result.sent ? `Test email sent to ${testEmailAddr}.` : `Test email failed: ${result.reason}`),
  });

  const testSmsMutation = useMutation({
    mutationFn: () => sendTestSms(testSmsNumber),
    onSuccess: (result) =>
      setMessage(result.sent ? `Test SMS sent to ${testSmsNumber}.` : `Test SMS failed: ${result.reason}`),
  });

  const testN8nMutation = useMutation({
    mutationFn: testN8nWebhook,
    onSuccess: (result) =>
      setMessage(result.triggered ? "Test webhook sent to n8n successfully." : `n8n test failed: ${result.reason}`),
  });

  const addBlockMutation = useMutation({
    mutationFn: () => addBlockedIP(newBlockIp, newBlockReason || undefined),
    onSuccess: () => {
      setNewBlockIp("");
      setNewBlockReason("");
      queryClient.invalidateQueries({ queryKey: ["blockedIPs"] });
    },
    onError: (err: any) => setMessage(err?.response?.data?.detail || "Failed to add IP to block list"),
  });

  const blockStatusMutation = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) => updateBlockedIPStatus(id, status),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["blockedIPs"] }),
  });

  const deleteBlockMutation = useMutation({
    mutationFn: (id: string) => deleteBlockedIP(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["blockedIPs"] }),
  });

  function toggleSeverity(sev: string) {
    setSeverities((prev) => (prev.includes(sev) ? prev.filter((s) => s !== sev) : [...prev, sev]));
  }

  if (isLoading || !settings) {
    return <div className="glass-panel p-8 text-center text-sm text-slate-500">Loading settings...</div>;
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">Settings</h1>
        <p className="text-sm text-slate-500">
          Notifications, integrations, retention policy, and the automated block list.
        </p>
      </div>

      {message && <div className="glass-panel px-4 py-2 text-sm text-slate-300">{message}</div>}

      {/* Integration status */}
      <div className="glass-panel p-5">
        <h2 className="mb-4 flex items-center gap-2 text-sm font-semibold text-slate-200">
          <Plug className="h-4 w-4" /> Integration Status
        </h2>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          <IntegrationStatus label="SMTP (Email)" configured={settings.smtp_configured} />
          <IntegrationStatus label="SMS (Twilio)" configured={settings.sms_configured} />
          <IntegrationStatus label="n8n Webhook" configured={settings.n8n_configured} />
          <IntegrationStatus label="AbuseIPDB" configured={settings.threat_intel_keys.abuseipdb} />
          <IntegrationStatus label="AlienVault OTX" configured={settings.threat_intel_keys.alienvault_otx} />
          <IntegrationStatus label="URLHaus" configured={settings.threat_intel_keys.urlhaus} />
          <IntegrationStatus label="NVD CVE API" configured={settings.threat_intel_keys.nvd} />
          <IntegrationStatus
            label="Firewall Enforcement"
            configured={settings.firewall_available}
            trueLabel="Active"
          />
        </div>
        <p className="mt-3 text-xs text-slate-500">
          API keys and SMTP/SMS credentials are configured via your{" "}
          <code className="rounded bg-surfaceLight px-1 py-0.5">.env</code> file, not editable here, to
          keep secrets out of the database. Active ML model:{" "}
          <span className="text-slate-300">{settings.active_ml_model || "none selected"}</span> (change
          on the AI Predictions page).
        </p>
        {!settings.firewall_available && (
          <p className="mt-2 text-xs text-severity-medium">
            Firewall enforcement is unavailable in this deployment (the backend container needs the{" "}
            <code className="rounded bg-surfaceLight px-1 py-0.5">NET_ADMIN</code> capability and{" "}
            <code className="rounded bg-surfaceLight px-1 py-0.5">iptables</code> installed - see
            docker-compose.yml). Blocked IPs will be recorded but not actually enforced until this is
            available.
          </p>
        )}
      </div>

      {/* Notifications */}
      <div className="glass-panel p-5">
        <h2 className="mb-4 flex items-center gap-2 text-sm font-semibold text-slate-200">
          <Bell className="h-4 w-4" /> Alert Notifications
        </h2>
        <p className="mb-3 text-xs text-slate-500">
          Which severities trigger n8n webhook + email/SMS notifications when an alert is created.
        </p>
        <div className="flex flex-wrap gap-2">
          {SEVERITY_OPTIONS.map((sev) => (
            <button
              key={sev}
              onClick={() => toggleSeverity(sev)}
              className={`rounded-lg border px-3 py-1.5 text-xs capitalize transition-colors ${
                severities.includes(sev)
                  ? "border-primary bg-primary/15 text-primary-light"
                  : "border-border bg-surfaceLight text-slate-400"
              }`}
            >
              {sev}
            </button>
          ))}
        </div>

        <div className="mt-4 flex items-center gap-2">
          <input
            type="checkbox"
            id="email-enabled"
            checked={emailEnabled}
            onChange={(e) => setEmailEnabled(e.target.checked)}
            className="h-4 w-4 rounded border-border"
          />
          <label htmlFor="email-enabled" className="text-sm text-slate-300">
            Also send an email for matching alerts
          </label>
        </div>
        {emailEnabled && (
          <input
            value={emailRecipient}
            onChange={(e) => setEmailRecipient(e.target.value)}
            placeholder="soc-team@yourcompany.com"
            className="mt-2 w-full max-w-sm rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
          />
        )}

        <div className="mt-3 flex items-center gap-2">
          <input
            type="checkbox"
            id="sms-enabled"
            checked={smsEnabled}
            onChange={(e) => setSmsEnabled(e.target.checked)}
            className="h-4 w-4 rounded border-border"
          />
          <label htmlFor="sms-enabled" className="text-sm text-slate-300">
            Also send an SMS for matching alerts
          </label>
        </div>
        {smsEnabled && (
          <input
            value={smsRecipient}
            onChange={(e) => setSmsRecipient(e.target.value)}
            placeholder="+15551234567 (E.164 format)"
            className="mt-2 w-full max-w-sm rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
          />
        )}

        <button
          onClick={() => notifMutation.mutate()}
          disabled={notifMutation.isPending}
          className="mt-4 flex items-center gap-2 rounded-lg bg-primary px-4 py-2 text-sm font-medium text-white hover:bg-primary-dark disabled:opacity-60"
        >
          {notifMutation.isPending && <Loader2 className="h-4 w-4 animate-spin" />}
          Save Notification Settings
        </button>
      </div>

      {/* Test integrations */}
      <div className="glass-panel p-5">
        <h2 className="mb-4 flex items-center gap-2 text-sm font-semibold text-slate-200">
          <Send className="h-4 w-4" /> Test Integrations
        </h2>
        <div className="flex flex-wrap items-end gap-3">
          <div>
            <label className="mb-1 block text-xs text-slate-400">Send test email to</label>
            <input
              value={testEmailAddr}
              onChange={(e) => setTestEmailAddr(e.target.value)}
              placeholder="you@example.com"
              className="w-56 rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
            />
          </div>
          <button
            onClick={() => testEmailMutation.mutate()}
            disabled={testEmailMutation.isPending || !testEmailAddr}
            className="flex items-center gap-2 rounded-lg border border-border bg-surfaceLight px-4 py-2 text-sm text-slate-300 hover:bg-surface disabled:opacity-50"
          >
            {testEmailMutation.isPending ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <Mail className="h-4 w-4" />
            )}
            Send Test Email
          </button>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Send test SMS to</label>
            <input
              value={testSmsNumber}
              onChange={(e) => setTestSmsNumber(e.target.value)}
              placeholder="+15551234567"
              className="w-48 rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
            />
          </div>
          <button
            onClick={() => testSmsMutation.mutate()}
            disabled={testSmsMutation.isPending || !testSmsNumber}
            className="flex items-center gap-2 rounded-lg border border-border bg-surfaceLight px-4 py-2 text-sm text-slate-300 hover:bg-surface disabled:opacity-50"
          >
            {testSmsMutation.isPending ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <MessageSquare className="h-4 w-4" />
            )}
            Send Test SMS
          </button>
          <button
            onClick={() => testN8nMutation.mutate()}
            disabled={testN8nMutation.isPending}
            className="flex items-center gap-2 rounded-lg border border-border bg-surfaceLight px-4 py-2 text-sm text-slate-300 hover:bg-surface disabled:opacity-50"
          >
            {testN8nMutation.isPending ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <Send className="h-4 w-4" />
            )}
            Test n8n Webhook
          </button>
        </div>
      </div>

      {/* Retention */}
      <div className="glass-panel p-5">
        <h2 className="mb-4 flex items-center gap-2 text-sm font-semibold text-slate-200">
          <Database className="h-4 w-4" /> Log Retention Policy
        </h2>
        <div className="flex flex-wrap items-end gap-3">
          <div>
            <label className="mb-1 block text-xs text-slate-400">Retain logs for (days)</label>
            <input
              type="number"
              min={1}
              value={retentionDays}
              onChange={(e) => setRetentionDays(parseInt(e.target.value) || 1)}
              className="w-32 rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
            />
          </div>
          <button
            onClick={() => retentionMutation.mutate()}
            disabled={retentionMutation.isPending}
            className="rounded-lg bg-primary px-4 py-2 text-sm font-medium text-white hover:bg-primary-dark disabled:opacity-60"
          >
            Save
          </button>
          <button
            onClick={() => cleanupMutation.mutate()}
            disabled={cleanupMutation.isPending}
            className="flex items-center gap-2 rounded-lg border border-severity-medium/40 bg-severity-medium/10 px-4 py-2 text-sm text-severity-medium hover:bg-severity-medium/20 disabled:opacity-60"
          >
            {cleanupMutation.isPending && <Loader2 className="h-4 w-4 animate-spin" />}
            Run Cleanup Now
          </button>
        </div>
        <p className="mt-2 text-xs text-slate-500">
          Cleanup permanently deletes logs older than the retention window. This does not run
          automatically — click "Run Cleanup Now" whenever you want to apply it.
        </p>
      </div>

      {/* Blocked IPs */}
      <div className="glass-panel p-5">
        <h2 className="mb-4 flex items-center gap-2 text-sm font-semibold text-slate-200">
          <Shield className="h-4 w-4" /> Blocked IP List
        </h2>
        <p className="mb-3 text-xs text-slate-500">
          IPs added here manually, or automatically by the n8n incident-response workflow, are
          actually blocked at the kernel level on LogSHIELD's own backend server (via iptables) -
          status shows "Applied" once enforced.{" "}
          {settings.firewall_available
            ? "Real-time enforcement is active in this deployment."
            : "Enforcement is currently unavailable in this deployment (see the note above) - entries will stay Pending."}{" "}
          This protects LogSHIELD's API itself, not your broader network - see the n8n README for
          wiring blocks through to a real perimeter firewall.
        </p>

        <div className="flex flex-wrap items-end gap-3">
          <div>
            <label className="mb-1 block text-xs text-slate-400">IP Address</label>
            <input
              value={newBlockIp}
              onChange={(e) => setNewBlockIp(e.target.value)}
              placeholder="203.0.113.99"
              className="w-48 rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm font-mono text-slate-100 focus:border-primary focus:outline-none"
            />
          </div>
          <div className="flex-1">
            <label className="mb-1 block text-xs text-slate-400">Reason (optional)</label>
            <input
              value={newBlockReason}
              onChange={(e) => setNewBlockReason(e.target.value)}
              placeholder="Manual block — reason"
              className="w-full rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
            />
          </div>
          <button
            onClick={() => addBlockMutation.mutate()}
            disabled={addBlockMutation.isPending || !newBlockIp}
            className="flex items-center gap-2 rounded-lg bg-primary px-4 py-2 text-sm font-medium text-white hover:bg-primary-dark disabled:opacity-60"
          >
            {addBlockMutation.isPending ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <ShieldOff className="h-4 w-4" />
            )}
            Block IP
          </button>
        </div>

        <table className="mt-5 w-full text-left text-sm">
          <thead className="border-b border-border text-xs uppercase text-slate-500">
            <tr>
              <th className="py-2">IP Address</th>
              <th className="py-2">Reason</th>
              <th className="py-2">Status</th>
              <th className="py-2">Added</th>
              <th className="py-2"></th>
            </tr>
          </thead>
          <tbody>
            {(!blockedIPs || blockedIPs.length === 0) && (
              <tr>
                <td colSpan={5} className="py-6 text-center text-slate-500">
                  No blocked IPs yet.
                </td>
              </tr>
            )}
            {blockedIPs?.map((b: BlockedIPItem) => (
              <tr key={b.id} className="border-b border-border/50 text-slate-300">
                <td className="py-2.5 font-mono text-xs">{b.ip_address}</td>
                <td className="py-2.5 text-xs text-slate-400">{b.reason || "-"}</td>
                <td className="py-2.5">
                  <select
                    value={b.status}
                    onChange={(e) => blockStatusMutation.mutate({ id: b.id, status: e.target.value })}
                    className="rounded-lg border border-border bg-surfaceLight px-2 py-1 text-xs text-slate-300"
                  >
                    <option value="pending">Pending</option>
                    <option value="applied">Applied</option>
                    <option value="removed">Removed</option>
                  </select>
                </td>
                <td className="py-2.5 text-xs text-slate-500">
                  {new Date(b.created_at).toLocaleString()}
                </td>
                <td className="py-2.5 text-right">
                  <button
                    onClick={() => deleteBlockMutation.mutate(b.id)}
                    className="rounded-lg p-1.5 text-slate-500 hover:bg-surfaceLight hover:text-severity-critical"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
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

function IntegrationStatus({
  label,
  configured,
  trueLabel = "Configured",
}: {
  label: string;
  configured: boolean;
  trueLabel?: string;
}) {
  return (
    <div className="flex items-center gap-2 rounded-lg border border-border bg-surfaceLight/40 px-3 py-2.5">
      {configured ? (
        <CheckCircle2 className="h-4 w-4 shrink-0 text-severity-low" />
      ) : (
        <XCircle className="h-4 w-4 shrink-0 text-slate-500" />
      )}
      <span className="text-sm text-slate-300">{label}</span>
      <span className={`ml-auto text-xs ${configured ? "text-severity-low" : "text-slate-500"}`}>
        {configured ? trueLabel : "Not set"}
      </span>
    </div>
  );
}
