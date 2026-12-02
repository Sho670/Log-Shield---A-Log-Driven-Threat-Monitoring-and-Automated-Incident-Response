import axios from "axios";

export const apiClient = axios.create({
  baseURL: process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000",
  headers: { "Content-Type": "application/json" },
});

// Attach access token to every request
apiClient.interceptors.request.use((config) => {
  if (typeof window !== "undefined") {
    const token = localStorage.getItem("logshield_access_token");
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
  }
  return config;
});

// Basic 401 handling: clear tokens and redirect to login
apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401 && typeof window !== "undefined") {
      localStorage.removeItem("logshield_access_token");
      localStorage.removeItem("logshield_refresh_token");
      window.location.href = "/login";
    }
    return Promise.reject(error);
  }
);

export async function login(username: string, password: string) {
  const { data } = await apiClient.post("/api/v1/auth/login", { username, password });
  localStorage.setItem("logshield_access_token", data.access_token);
  localStorage.setItem("logshield_refresh_token", data.refresh_token);
  return data;
}

export async function fetchCurrentUser() {
  const { data } = await apiClient.get("/api/v1/auth/me");
  return data;
}

export async function fetchHealth() {
  const { data } = await apiClient.get("/api/v1/health");
  return data;
}

// --- Logs ---

export interface LogEntry {
  id: string;
  timestamp: string;
  hostname: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  username: string | null;
  action: string | null;
  protocol: string | null;
  status: string | null;
  severity: "critical" | "high" | "medium" | "low" | "info";
  event_type: string | null;
  source_type: string | null;
  raw_message: string | null;
  parsed_fields: Record<string, unknown> | null;
  ingested_at: string;
}

export interface LogListResponse {
  items: LogEntry[];
  total: number;
  page: number;
  page_size: number;
}

export interface LogStats {
  total_logs: number;
  logs_today: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  blocked_ips: number;
  top_source_ips: { ip: string; count: number }[];
}

export interface LogListParams {
  severity?: string;
  source_type?: string;
  search?: string;
  page?: number;
  page_size?: number;
}

export async function fetchLogs(params: LogListParams = {}) {
  const { data } = await apiClient.get<LogListResponse>("/api/v1/logs", { params });
  return data;
}

export async function fetchLogStats() {
  const { data } = await apiClient.get<LogStats>("/api/v1/logs/stats");
  return data;
}

export async function ingestRawLogs(source_type: string, raw_text: string) {
  const { data } = await apiClient.post("/api/v1/logs/ingest", { source_type, raw_text });
  return data;
}

export async function createManualLog(fields: Record<string, unknown>) {
  const { data } = await apiClient.post("/api/v1/logs/manual", fields);
  return data;
}

export async function uploadLogFile(file: File) {
  const formData = new FormData();
  formData.append("file", file);
  const { data } = await apiClient.post("/api/v1/logs/upload", formData, {
    headers: { "Content-Type": "multipart/form-data" },
  });
  return data;
}

// --- Alerts ---

export interface Alert {
  id: string;
  log_id: string | null;
  title: string;
  attack_type: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  confidence_score: number;
  risk_score: number;
  reason: string | null;
  suggested_mitigation: string | null;
  mitre_technique: string | null;
  source_ip: string | null;
  status: string;
  created_at: string;
  resolved_at: string | null;
}

export interface AlertListResponse {
  items: Alert[];
  total: number;
  page: number;
  page_size: number;
}

export interface AlertStats {
  total: number;
  open: number;
  investigating: number;
  resolved: number;
  false_positive: number;
  by_severity: Record<string, number>;
  by_attack_type: { attack_type: string; count: number }[];
}

export interface AlertListParams {
  severity?: string;
  attack_type?: string;
  status?: string;
  page?: number;
  page_size?: number;
}

export async function fetchAlerts(params: AlertListParams = {}) {
  const { data } = await apiClient.get<AlertListResponse>("/api/v1/alerts", { params });
  return data;
}

export async function fetchAlertStats() {
  const { data } = await apiClient.get<AlertStats>("/api/v1/alerts/stats");
  return data;
}

export async function updateAlertStatus(alertId: string, newStatus: string) {
  const { data } = await apiClient.patch(`/api/v1/alerts/${alertId}`, { status: newStatus });
  return data;
}

// --- Detection engine (ML models + Sigma rules) ---

export interface ModelInfo {
  model_type: string;
  trained: boolean;
  metadata: {
    trained_at: string;
    samples_used: number;
    metrics: Record<string, number>;
    feature_count: number;
  } | null;
}

export interface RuleInfo {
  id: string;
  title: string;
  description: string;
  attack_type: string;
  severity: string;
  mitre: string[];
  status: string;
}

export interface Prediction {
  id: string;
  log_id: string | null;
  model_name: string;
  is_anomaly: boolean;
  anomaly_score: number | null;
  predicted_class: string | null;
  probability: number | null;
  created_at: string;
}

export async function fetchModels() {
  const { data } = await apiClient.get<ModelInfo[]>("/api/v1/detection/models");
  return data;
}

export async function fetchActiveModel() {
  const { data } = await apiClient.get("/api/v1/detection/models/active");
  return data;
}

export async function setActiveModel(model_type: string) {
  const { data } = await apiClient.put("/api/v1/detection/models/active", { model_type });
  return data;
}

export async function trainModel(model_type: string, lookback_hours = 168) {
  const { data } = await apiClient.post("/api/v1/detection/train", {
    model_type,
    lookback_hours,
  });
  return data;
}

export async function runAnalysis(model_type: string | null, lookback_hours = 24) {
  const { data } = await apiClient.post("/api/v1/detection/analyze", {
    model_type,
    lookback_hours,
  });
  return data;
}

export async function fetchRules() {
  const { data } = await apiClient.get<RuleInfo[]>("/api/v1/detection/rules");
  return data;
}

export async function fetchPredictions(params: { model_name?: string; is_anomaly?: boolean; page_size?: number } = {}) {
  const { data } = await apiClient.get("/api/v1/detection/predictions", { params });
  return data as { items: Prediction[]; total: number };
}

// --- Threat Intelligence ---

export interface ThreatIntelResult {
  ip_address: string;
  country: string | null;
  isp: string | null;
  asn: string | null;
  reputation_score: number;
  is_blacklisted: boolean;
  known_malware: string[];
  related_cves: { id: string; description: string }[];
  related_mitre_techniques: { id: string; name: string }[];
  source: string | null;
  last_checked: string;
  cached: boolean;
}

export interface ThreatIntelHistoryItem {
  ip_address: string;
  country: string | null;
  reputation_score: number;
  is_blacklisted: boolean;
  last_checked: string;
}

export async function lookupThreatIntel(ip: string, forceRefresh = false) {
  const { data } = await apiClient.get<ThreatIntelResult>(`/api/v1/threat-intel/${ip}`, {
    params: { force_refresh: forceRefresh },
  });
  return data;
}

export async function fetchThreatIntelHistory(limit = 20) {
  const { data } = await apiClient.get<ThreatIntelHistoryItem[]>("/api/v1/threat-intel", {
    params: { limit },
  });
  return data;
}

// --- Analytics ---

export interface AnalyticsOverview {
  logs_over_time: { time: string; count: number }[];
  attack_timeline: { date: string; critical: number; high: number; medium: number; low: number; info: number }[];
  severity_distribution: { severity: string; count: number }[];
  attack_type_distribution: { attack_type: string; count: number }[];
  top_source_ips: { ip: string; count: number }[];
  top_target_ips: { ip: string; count: number }[];
  country_distribution: { country: string; count: number }[];
  mitre_coverage: { technique: string; count: number }[];
  incident_trends: { date: string; open: number; resolved: number }[];
  model_metrics: ModelInfo[];
}

export async function fetchAnalyticsOverview() {
  const { data } = await apiClient.get<AnalyticsOverview>("/api/v1/analytics/overview");
  return data;
}

// --- Incident Response ---

export async function triggerIncident(alertId: string) {
  const { data } = await apiClient.post(`/api/v1/alerts/${alertId}/trigger-incident`);
  return data as { triggered: boolean; reason?: string };
}

// --- Reports ---

export interface ReportItem {
  id: string;
  title: string;
  report_type: string;
  period: string | null;
  file_path: string | null;
  created_at: string;
}

export interface GenerateReportParams {
  format: "pdf" | "csv" | "excel" | "json";
  period: "weekly" | "monthly" | "custom";
  title?: string;
  start?: string;
  end?: string;
}

export async function fetchReports(limit = 50) {
  const { data } = await apiClient.get<ReportItem[]>("/api/v1/reports", { params: { limit } });
  return data;
}

export async function generateReport(params: GenerateReportParams) {
  const { data } = await apiClient.post<ReportItem>("/api/v1/reports/generate", params);
  return data;
}

export async function downloadReport(reportId: string, filename: string) {
  const response = await apiClient.get(`/api/v1/reports/${reportId}/download`, {
    responseType: "blob",
  });
  const url = URL.createObjectURL(new Blob([response.data]));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// --- Users ---

export interface AdminUser {
  id: string;
  email: string;
  username: string;
  full_name: string | null;
  role: "administrator" | "security_analyst" | "viewer";
  is_active: boolean;
  created_at: string;
}

export async function fetchUsers() {
  const { data } = await apiClient.get<AdminUser[]>("/api/v1/users");
  return data;
}

export async function createUser(params: {
  email: string;
  username: string;
  password: string;
  full_name?: string;
  role: string;
}) {
  const { data } = await apiClient.post<AdminUser>("/api/v1/users", params);
  return data;
}

export async function deleteUser(userId: string) {
  await apiClient.delete(`/api/v1/users/${userId}`);
}

export async function updateUserRole(userId: string, role: string) {
  const { data } = await apiClient.patch(`/api/v1/users/${userId}/role`, { role });
  return data as AdminUser;
}

export async function updateUserActive(userId: string, is_active: boolean) {
  const { data } = await apiClient.patch(`/api/v1/users/${userId}/active`, { is_active });
  return data as AdminUser;
}

// --- Settings ---

export interface AppSettings {
  notify_severities: string[];
  notify_email_enabled: boolean;
  notify_email_recipient: string;
  notify_sms_enabled: boolean;
  notify_sms_recipient: string;
  retention_days: number;
  active_ml_model: string | null;
  smtp_configured: boolean;
  sms_configured: boolean;
  threat_intel_keys: Record<string, boolean>;
  n8n_configured: boolean;
  firewall_available: boolean;
}

export interface BlockedIPItem {
  id: string;
  ip_address: string;
  reason: string | null;
  alert_id: string | null;
  status: "pending" | "applied" | "removed";
  created_at: string;
  applied_at: string | null;
}

export async function fetchSettings() {
  const { data } = await apiClient.get<AppSettings>("/api/v1/settings");
  return data;
}

export async function updateNotificationSettings(params: {
  notify_severities: string[];
  notify_email_enabled: boolean;
  notify_email_recipient: string;
  notify_sms_enabled: boolean;
  notify_sms_recipient: string;
}) {
  const { data } = await apiClient.put<AppSettings>("/api/v1/settings/notifications", params);
  return data;
}

export async function updateRetentionSettings(retention_days: number) {
  const { data } = await apiClient.put<AppSettings>("/api/v1/settings/retention", { retention_days });
  return data;
}

export async function runRetentionCleanup() {
  const { data } = await apiClient.post("/api/v1/settings/retention/run-cleanup");
  return data as { deleted_logs: number; cutoff_date: string };
}

export async function sendTestEmail(to: string) {
  const { data } = await apiClient.post("/api/v1/settings/test-email", { to });
  return data as { sent: boolean; reason?: string };
}

export async function sendTestSms(to: string) {
  const { data } = await apiClient.post("/api/v1/settings/test-sms", { to });
  return data as { sent: boolean; reason?: string };
}

export async function testN8nWebhook() {
  const { data } = await apiClient.post("/api/v1/settings/test-n8n-webhook");
  return data as { triggered: boolean; reason?: string };
}

export async function fetchBlockedIPs() {
  const { data } = await apiClient.get<BlockedIPItem[]>("/api/v1/settings/blocked-ips");
  return data;
}

export async function addBlockedIP(ip_address: string, reason?: string) {
  const { data } = await apiClient.post<BlockedIPItem>("/api/v1/settings/blocked-ips", {
    ip_address,
    reason,
  });
  return data;
}

export async function updateBlockedIPStatus(id: string, status: string) {
  const { data } = await apiClient.patch<BlockedIPItem>(`/api/v1/settings/blocked-ips/${id}`, {
    status,
  });
  return data;
}

export async function deleteBlockedIP(id: string) {
  await apiClient.delete(`/api/v1/settings/blocked-ips/${id}`);
}
