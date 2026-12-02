"use client";

import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  Search,
  Loader2,
  Globe2,
  ShieldAlert,
  ShieldCheck,
  RefreshCw,
  ExternalLink,
  Clock,
} from "lucide-react";
import {
  lookupThreatIntel,
  fetchThreatIntelHistory,
  type ThreatIntelResult,
} from "@/lib/api";
import { cn } from "@/lib/utils";

export default function ThreatIntelligencePage() {
  const [ipInput, setIpInput] = useState("");
  const [result, setResult] = useState<ThreatIntelResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const { data: history } = useQuery({
    queryKey: ["threatIntelHistory"],
    queryFn: () => fetchThreatIntelHistory(15),
  });

  const lookupMutation = useMutation({
    mutationFn: ({ ip, force }: { ip: string; force: boolean }) => lookupThreatIntel(ip, force),
    onSuccess: (data) => {
      setResult(data);
      setError(null);
    },
    onError: (err: any) => {
      setError(err?.response?.data?.detail || "Lookup failed. Check the IP format and try again.");
    },
  });

  function handleSearch(e: React.FormEvent) {
    e.preventDefault();
    if (!ipInput.trim()) return;
    lookupMutation.mutate({ ip: ipInput.trim(), force: false });
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">Threat Intelligence</h1>
        <p className="text-sm text-slate-500">
          Search any IP against free threat intel sources: AbuseIPDB, AlienVault OTX, URLHaus,
          and the NVD CVE database.
        </p>
      </div>

      <form onSubmit={handleSearch} className="glass-panel flex items-center gap-3 p-4">
        <div className="flex flex-1 items-center gap-2 rounded-lg border border-border bg-surfaceLight px-3 py-2">
          <Search className="h-4 w-4 text-slate-500" />
          <input
            value={ipInput}
            onChange={(e) => setIpInput(e.target.value)}
            placeholder="Enter an IPv4 address, e.g. 203.0.113.99"
            className="w-full bg-transparent text-sm text-slate-200 placeholder:text-slate-500 focus:outline-none"
          />
        </div>
        <button
          type="submit"
          disabled={lookupMutation.isPending}
          className="flex items-center gap-2 rounded-lg bg-primary px-4 py-2 text-sm font-medium text-white hover:bg-primary-dark disabled:opacity-60"
        >
          {lookupMutation.isPending ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <Search className="h-4 w-4" />
          )}
          Search
        </button>
      </form>

      {error && (
        <div className="glass-panel border-severity-critical/30 px-4 py-3 text-sm text-severity-critical">
          {error}
        </div>
      )}

      {result && (
        <ThreatIntelResultView
          result={result}
          onRefresh={() => lookupMutation.mutate({ ip: result.ip_address, force: true })}
          isRefreshing={lookupMutation.isPending}
        />
      )}

      {!result && (
        <div className="glass-panel p-8 text-center text-sm text-slate-500">
          <Globe2 className="mx-auto mb-3 h-10 w-10 text-slate-600" />
          Search an IP address above to see its reputation, geolocation, known malware
          associations, related CVEs, and MITRE ATT&amp;CK techniques.
        </div>
      )}

      {history && history.length > 0 && (
        <div className="glass-panel overflow-hidden">
          <div className="border-b border-border px-4 py-3">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-200">
              <Clock className="h-4 w-4" /> Recent Lookups
            </h2>
          </div>
          <table className="w-full text-left text-sm">
            <thead className="border-b border-border bg-surfaceLight/50 text-xs uppercase text-slate-500">
              <tr>
                <th className="px-4 py-3">IP Address</th>
                <th className="px-4 py-3">Country</th>
                <th className="px-4 py-3">Reputation</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Last Checked</th>
              </tr>
            </thead>
            <tbody>
              {history.map((item) => (
                <tr
                  key={item.ip_address}
                  onClick={() => {
                    setIpInput(item.ip_address);
                    lookupMutation.mutate({ ip: item.ip_address, force: false });
                  }}
                  className="cursor-pointer border-b border-border/50 text-slate-300 hover:bg-surfaceLight/40"
                >
                  <td className="px-4 py-2.5 font-mono text-xs">{item.ip_address}</td>
                  <td className="px-4 py-2.5 text-xs">{item.country || "-"}</td>
                  <td className="px-4 py-2.5 text-xs">{item.reputation_score}/100</td>
                  <td className="px-4 py-2.5">
                    {item.is_blacklisted ? (
                      <span className="severity-badge bg-severity-critical/15 text-severity-critical">
                        Blacklisted
                      </span>
                    ) : (
                      <span className="severity-badge bg-severity-low/15 text-severity-low">Clean</span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 text-xs text-slate-500">
                    {new Date(item.last_checked).toLocaleString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function ThreatIntelResultView({
  result,
  onRefresh,
  isRefreshing,
}: {
  result: ThreatIntelResult;
  onRefresh: () => void;
  isRefreshing: boolean;
}) {
  const isMalicious = result.is_blacklisted;

  return (
    <div className="space-y-4">
      <div className="glass-card">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-center gap-4">
            <div
              className={cn(
                "rounded-xl p-4",
                isMalicious ? "bg-severity-critical/15" : "bg-severity-low/15"
              )}
            >
              {isMalicious ? (
                <ShieldAlert className="h-8 w-8 text-severity-critical" />
              ) : (
                <ShieldCheck className="h-8 w-8 text-severity-low" />
              )}
            </div>
            <div>
              <p className="font-mono text-xl font-semibold text-slate-100">{result.ip_address}</p>
              <p
                className={cn(
                  "text-sm font-medium",
                  isMalicious ? "text-severity-critical" : "text-severity-low"
                )}
              >
                {isMalicious ? "Flagged as malicious" : "No significant threats found"}
              </p>
              {result.cached && (
                <p className="mt-0.5 text-xs text-slate-500">
                  Showing cached result (checked within the last 6h)
                </p>
              )}
            </div>
          </div>
          <button
            onClick={onRefresh}
            disabled={isRefreshing}
            className="flex items-center gap-2 rounded-lg border border-border bg-surfaceLight px-3 py-2 text-xs text-slate-300 hover:bg-surface disabled:opacity-60"
          >
            <RefreshCw className={cn("h-3.5 w-3.5", isRefreshing && "animate-spin")} />
            Force Refresh
          </button>
        </div>

        <div className="mt-6 grid grid-cols-2 gap-4 sm:grid-cols-4">
          <InfoBlock label="Country" value={result.country || "Unknown"} />
          <InfoBlock label="ISP" value={result.isp || "Unknown"} />
          <InfoBlock label="ASN" value={result.asn || "Unknown"} />
          <InfoBlock label="Reputation Score" value={`${result.reputation_score} / 100`} />
        </div>

        <div className="mt-4 text-xs text-slate-500">
          Sources queried: {result.source || "none"} &middot; Last checked:{" "}
          {new Date(result.last_checked).toLocaleString()}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="glass-card">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">Known Malware / Tags</h3>
          {result.known_malware.length === 0 ? (
            <p className="text-xs text-slate-500">No malware or campaign associations found.</p>
          ) : (
            <div className="flex flex-wrap gap-2">
              {result.known_malware.map((m) => (
                <span key={m} className="severity-badge bg-severity-high/15 text-severity-high">
                  {m}
                </span>
              ))}
            </div>
          )}
        </div>

        <div className="glass-card">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">MITRE ATT&amp;CK Techniques</h3>
          {result.related_mitre_techniques.length === 0 ? (
            <p className="text-xs text-slate-500">No technique associations found.</p>
          ) : (
            <div className="space-y-2">
              {result.related_mitre_techniques.map((t) => (
                <a
                  key={t.id}
                  href={`https://attack.mitre.org/techniques/${t.id.replace(".", "/")}/`}
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center gap-1.5 text-sm text-primary-light hover:underline"
                >
                  {t.id} - {t.name} <ExternalLink className="h-3 w-3" />
                </a>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="glass-card">
        <h3 className="mb-3 text-sm font-semibold text-slate-200">Related CVEs</h3>
        {result.related_cves.length === 0 ? (
          <p className="text-xs text-slate-500">
            No related CVEs found (this is a best-effort keyword association based on detected
            malware tags, not a direct IP-to-CVE mapping).
          </p>
        ) : (
          <div className="space-y-3">
            {result.related_cves.map((cve) => (
              <div key={cve.id} className="rounded-lg border border-border bg-surfaceLight/40 p-3">
                <a
                  href={`https://nvd.nist.gov/vuln/detail/${cve.id}`}
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center gap-1.5 text-sm font-medium text-primary-light hover:underline"
                >
                  {cve.id} <ExternalLink className="h-3 w-3" />
                </a>
                <p className="mt-1 text-xs text-slate-400">{cve.description}</p>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function InfoBlock({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <p className="text-xs text-slate-500">{label}</p>
      <p className="mt-0.5 text-sm font-medium text-slate-200">{value}</p>
    </div>
  );
}
