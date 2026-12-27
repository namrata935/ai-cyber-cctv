import { useCallback, useEffect, useState } from "react";
import { Brain, RefreshCw } from "lucide-react";
import { cn } from "@/lib/utils";
import { type MlStatus, fetchMlStatus } from "@/lib/cyber-api";

const ATTACK_LABEL: Record<string, string> = {
  OFF_HOURS_CREDENTIAL_COMPROMISE: "Off-hours login, new device",
  SCRAPING_MASS_VIDEO_EXPORT: "Mass video export",
  WEEKEND_UNAUTHORIZED_PROBE: "Weekend night probe",
  NEW_DEVICE_AND_IP_ANOMALY: "Guard account off shift, new IP",
};

const SOURCE_LABEL: Record<string, string> = {
  synthetic: "Pretrained on the synthetic dataset",
  "synthetic+live": "Synthetic dataset + your real events",
  live: "Your real events",
};

const pct = (v: number) => `${(v * 100).toFixed(1)}%`;

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-lg border bg-muted/30 px-3 py-2">
      <div className="text-sm text-muted-foreground">{label}</div>
      <div className="font-mono text-lg font-semibold">{value}</div>
    </div>
  );
}

/** Status and evaluation of the live Isolation Forest anomaly model. */
export function MlModelCard({ refreshKey }: { refreshKey?: number | undefined }) {
  const [status, setStatus] = useState<MlStatus | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setStatus(await fetchMlStatus());
      setError(null);
    } catch {
      setError("ML status unavailable (cyber backend offline?)");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, refreshKey]);

  // While the model is being trained at startup, check again shortly.
  useEffect(() => {
    if (status?.state !== "pretraining") return;
    const t = setTimeout(() => void load(), 3000);
    return () => clearTimeout(t);
  }, [status, load]);

  if (error) return <p className="text-sm text-muted-foreground">{error}</p>;
  if (!status) return <p className="text-sm text-muted-foreground">Loading…</p>;
  if (!status.available || !status.enabled) {
    return (
      <p className="text-sm text-muted-foreground">
        {status.available
          ? "ML scoring is turned off (ML_ENABLED=false)."
          : "numpy / scikit-learn are not installed in the backend environment."}
      </p>
    );
  }

  const ev = status.evaluation;
  const m = ev?.metrics;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <Brain className="size-5 text-primary" />
        <span
          className={cn(
            "rounded-full px-2.5 py-0.5 text-sm font-medium",
            status.trained
              ? "bg-success/15 text-success"
              : status.state === "pretraining"
                ? "bg-warning/15 text-warning"
                : "bg-muted text-muted-foreground",
          )}
        >
          {status.trained ? "Active" : status.state === "pretraining" ? "Training…" : "Not trained"}
        </span>
        {status.trained && (
          <span className="text-sm text-muted-foreground">
            {SOURCE_LABEL[status.source ?? ""] ?? status.source} ·{" "}
            {status.trained_on_events.toLocaleString()} events
            {status.trained_at && ` · ${new Date(status.trained_at).toLocaleString()}`}
          </span>
        )}
        <button
          type="button"
          onClick={() => void load()}
          className="ml-auto inline-flex items-center gap-1 rounded-md border px-2 py-1 text-sm hover:bg-muted"
        >
          <RefreshCw className="size-3.5" /> Refresh
        </button>
      </div>

      {ev && m && (
        <>
          <p className="text-sm text-muted-foreground">
            {ev.model.algorithm}, {ev.model.n_estimators} trees, {ev.model.features.length}{" "}
            behaviour features. Evaluated on {ev.split.test_days} unseen days (
            {ev.split.test_events.toLocaleString()} events, {ev.split.test_attacks} attacks) after
            training on {ev.split.train_days} days of normal activity of {ev.dataset.users.length}{" "}
            users.
          </p>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
            <Metric label="Precision" value={pct(m.precision)} />
            <Metric label="Recall" value={pct(m.recall)} />
            <Metric label="F1-score" value={pct(m.f1)} />
            <Metric label="Accuracy" value={pct(m.accuracy)} />
            <Metric label="False alarms" value={pct(m.false_positive_rate)} />
          </div>
          <div className="grid gap-4 md:grid-cols-2">
            <div>
              <h3 className="mb-1 text-sm font-semibold">Confusion matrix (test days)</h3>
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-muted-foreground">
                    <th />
                    <th className="px-2 text-right font-normal">Flagged</th>
                    <th className="px-2 text-right font-normal">Not flagged</th>
                  </tr>
                </thead>
                <tbody className="font-mono">
                  <tr>
                    <td className="font-sans text-muted-foreground">Attack</td>
                    <td className="px-2 text-right text-success">{m.confusion_matrix.tp}</td>
                    <td className="px-2 text-right text-critical">{m.confusion_matrix.fn}</td>
                  </tr>
                  <tr>
                    <td className="font-sans text-muted-foreground">Normal</td>
                    <td className="px-2 text-right text-warning">{m.confusion_matrix.fp}</td>
                    <td className="px-2 text-right">{m.confusion_matrix.tn}</td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div>
              <h3 className="mb-1 text-sm font-semibold">Detection by attack type</h3>
              <ul className="space-y-0.5 text-sm">
                {Object.entries(m.per_attack_type).map(([name, s]) => (
                  <li key={name} className="flex justify-between gap-2">
                    <span>{ATTACK_LABEL[name] ?? name}</span>
                    <span className="font-mono">
                      {s.detected} / {s.total}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </>
      )}

      <p className="text-sm text-muted-foreground">
        A user the model has not learned is scored once they have {status.min_user_events} events;
        at {status.min_events} real events the model is refitted on your own data as well.
      </p>
    </div>
  );
}
