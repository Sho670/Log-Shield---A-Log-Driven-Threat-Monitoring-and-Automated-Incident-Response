"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BrainCircuit, Loader2, Play, Zap } from "lucide-react";
import {
  fetchModels,
  fetchActiveModel,
  fetchPredictions,
  setActiveModel,
  trainModel,
  runAnalysis,
  type ModelInfo,
} from "@/lib/api";

const MODEL_LABELS: Record<string, string> = {
  isolation_forest: "Isolation Forest",
  random_forest: "Random Forest",
  xgboost: "XGBoost",
};

const MODEL_DESCRIPTIONS: Record<string, string> = {
  isolation_forest: "Unsupervised anomaly detection. Flags events that deviate from normal patterns - good for catching novel, zero-day-style anomalies with no labeled data required.",
  random_forest: "Supervised classifier (attack vs. benign), bootstrap-trained on log severity. An ensemble of decision trees; robust and easy to interpret.",
  xgboost: "Supervised gradient-boosted classifier (attack vs. benign). Typically the strongest raw accuracy of the three, at the cost of being less interpretable.",
};

export default function AiPredictionsPage() {
  const queryClient = useQueryClient();
  const [trainingModel, setTrainingModel] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const { data: models } = useQuery({
    queryKey: ["models"],
    queryFn: fetchModels,
    refetchInterval: 10_000,
  });

  const { data: activeModelData } = useQuery({
    queryKey: ["activeModel"],
    queryFn: fetchActiveModel,
  });

  const { data: predictions } = useQuery({
    queryKey: ["predictions"],
    queryFn: () => fetchPredictions({ page_size: 50 }),
    refetchInterval: 10_000,
  });

  const trainMutation = useMutation({
    mutationFn: (modelType: string) => trainModel(modelType, 168),
    onMutate: (modelType) => setTrainingModel(modelType),
    onSuccess: (result) => {
      setMessage(
        `Trained ${MODEL_LABELS[result.model_type]} on ${result.samples_used} logs. Metrics: ${JSON.stringify(result.metrics)}`
      );
      queryClient.invalidateQueries({ queryKey: ["models"] });
    },
    onError: (err: any) => {
      setMessage(err?.response?.data?.detail || "Training failed");
    },
    onSettled: () => setTrainingModel(null),
  });

  const activateMutation = useMutation({
    mutationFn: (modelType: string) => setActiveModel(modelType),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["activeModel"] });
    },
  });

  const analyzeMutation = useMutation({
    mutationFn: (modelType: string) => runAnalysis(modelType, 24),
    onSuccess: (result) => {
      setMessage(
        `Analyzed ${result.logs_analyzed} logs with ${MODEL_LABELS[result.model_used || ""]}: ` +
          `${result.ml_predictions_created} prediction(s), ${result.ml_alerts_created} alert(s) created.`
      );
      queryClient.invalidateQueries({ queryKey: ["predictions"] });
      queryClient.invalidateQueries({ queryKey: ["alerts"] });
    },
    onError: (err: any) => {
      setMessage(err?.response?.data?.detail || "Analysis failed");
    },
  });

  const activeModel = activeModelData?.active_model;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">AI Predictions</h1>
        <p className="text-sm text-slate-500">
          Train and switch between detection models, then run them against recent logs.
        </p>
      </div>

      {message && <div className="glass-panel px-4 py-2 text-sm text-slate-300">{message}</div>}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {(["isolation_forest", "random_forest", "xgboost"] as const).map((modelType) => {
          const info = models?.find((m: ModelInfo) => m.model_type === modelType);
          const isActive = activeModel === modelType;
          const isTraining = trainingModel === modelType && trainMutation.isPending;

          return (
            <div key={modelType} className="glass-card flex flex-col">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <BrainCircuit className="h-5 w-5 text-primary" />
                  <h3 className="font-semibold text-slate-100">{MODEL_LABELS[modelType]}</h3>
                </div>
                {isActive && (
                  <span className="severity-badge bg-primary/15 text-primary">Active</span>
                )}
              </div>

              <p className="mt-2 text-xs text-slate-500">{MODEL_DESCRIPTIONS[modelType]}</p>

              <div className="mt-3 space-y-1 text-xs text-slate-400">
                <p>Status: {info?.trained ? "Trained" : "Not trained yet"}</p>
                {info?.metadata && (
                  <>
                    <p>Samples: {info.metadata.samples_used}</p>
                    <p>Trained: {new Date(info.metadata.trained_at).toLocaleString()}</p>
                    <p>
                      Metrics:{" "}
                      {Object.entries(info.metadata.metrics)
                        .map(([k, v]) => `${k}=${v}`)
                        .join(", ")}
                    </p>
                  </>
                )}
              </div>

              <div className="mt-4 flex flex-1 items-end gap-2">
                <button
                  onClick={() => trainMutation.mutate(modelType)}
                  disabled={isTraining}
                  className="flex flex-1 items-center justify-center gap-1.5 rounded-lg border border-border bg-surfaceLight px-3 py-2 text-xs font-medium text-slate-300 hover:bg-surface disabled:opacity-60"
                >
                  {isTraining ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Zap className="h-3.5 w-3.5" />}
                  {info?.trained ? "Retrain" : "Train"}
                </button>
                <button
                  onClick={() => activateMutation.mutate(modelType)}
                  disabled={!info?.trained || isActive}
                  className="flex-1 rounded-lg bg-primary px-3 py-2 text-xs font-medium text-white hover:bg-primary-dark disabled:opacity-40"
                >
                  {isActive ? "Active" : "Activate"}
                </button>
              </div>
              {info?.trained && (
                <button
                  onClick={() => analyzeMutation.mutate(modelType)}
                  disabled={analyzeMutation.isPending}
                  className="mt-2 flex items-center justify-center gap-1.5 rounded-lg border border-primary/30 bg-primary/10 px-3 py-2 text-xs font-medium text-primary-light hover:bg-primary/20 disabled:opacity-60"
                >
                  <Play className="h-3.5 w-3.5" />
                  Run on last 24h of logs
                </button>
              )}
            </div>
          );
        })}
      </div>

      <div className="glass-panel overflow-hidden">
        <div className="border-b border-border px-4 py-3">
          <h2 className="text-sm font-semibold text-slate-200">Recent Predictions</h2>
        </div>
        <table className="w-full text-left text-sm">
          <thead className="border-b border-border bg-surfaceLight/50 text-xs uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">Time</th>
              <th className="px-4 py-3">Model</th>
              <th className="px-4 py-3">Result</th>
              <th className="px-4 py-3">Predicted Class</th>
              <th className="px-4 py-3">Score</th>
            </tr>
          </thead>
          <tbody>
            {(!predictions || predictions.items.length === 0) && (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                  No predictions yet. Train a model and click &ldquo;Run on last 24h of
                  logs&rdquo; above.
                </td>
              </tr>
            )}
            {predictions?.items.map((p) => (
              <tr key={p.id} className="border-b border-border/50 text-slate-300">
                <td className="whitespace-nowrap px-4 py-2.5 text-xs text-slate-400">
                  {new Date(p.created_at).toLocaleString()}
                </td>
                <td className="px-4 py-2.5 text-xs">{MODEL_LABELS[p.model_name] || p.model_name}</td>
                <td className="px-4 py-2.5">
                  <span
                    className={`severity-badge ${
                      p.is_anomaly
                        ? "bg-severity-high/15 text-severity-high"
                        : "bg-severity-low/15 text-severity-low"
                    }`}
                  >
                    {p.is_anomaly ? "Anomaly" : "Normal"}
                  </span>
                </td>
                <td className="px-4 py-2.5 text-xs">{p.predicted_class}</td>
                <td className="px-4 py-2.5 text-xs font-mono">
                  {p.anomaly_score !== null ? p.anomaly_score.toFixed(3) : "-"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
