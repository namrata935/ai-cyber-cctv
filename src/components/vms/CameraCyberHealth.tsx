import { useState, type FormEvent } from "react";
import {
  Cctv,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  CameraOff,
  Radio,
  Clock,
  Filter,
  Search,
  ExternalLink,
  Lock,
  Unlock,
  Plus,
  Trash2,
  EyeOff,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { type CameraCyberHealth, type CameraInput } from "@/lib/cyber-api";
import { StatusDot } from "./ui";

interface CameraCyberHealthProps {
  cameras: CameraCyberHealth[];
  isLoading?: boolean;
  onSelectCameraAlerts?: (cameraId: string) => void;
  onSelectCameraInGraph?: (cameraId: string) => void;
  /** Present when the backend is live: lets operators register cameras. */
  onSaveCamera?: ((camera: CameraInput) => Promise<void>) | undefined;
  onDeleteCamera?: ((cameraId: string) => Promise<void>) | undefined;
}

function formatAge(seconds: number | null): string {
  if (seconds === null) return "never";
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`;
  return `${Math.round(seconds / 3600)}h ago`;
}

const EMPTY_FORM: CameraInput = { camera_id: "", name: "", zone: "", stream_url: "" };

function AddCameraForm({ onSave }: { onSave: (camera: CameraInput) => Promise<void> }) {
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState<CameraInput>(EMPTY_FORM);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await onSave({ ...form, camera_id: form.camera_id.trim(), stream_url: form.stream_url.trim() });
      setForm(EMPTY_FORM);
      setOpen(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save the camera");
    } finally {
      setSaving(false);
    }
  };

  if (!open) {
    return (
      <button
        type="button"
        onClick={() => setOpen(true)}
        className="inline-flex items-center gap-1.5 rounded-md border border-primary/40 bg-primary/10 px-3 py-1.5 text-sm font-medium text-primary transition-colors hover:bg-primary hover:text-primary-foreground"
      >
        <Plus className="size-4" /> Add camera
      </button>
    );
  }

  const field = "w-full rounded-md border border-border bg-background px-2.5 py-1.5 text-sm text-foreground placeholder:text-muted-foreground focus:border-primary focus:outline-none";
  return (
    <form onSubmit={submit} className="space-y-3 rounded-lg border border-primary/30 bg-card p-3">
      <div className="grid gap-3 md:grid-cols-3">
        <label className="space-y-1 text-sm">
          <span className="font-medium text-foreground">Camera ID</span>
          <input required pattern="[A-Za-z0-9._\-]{1,64}" value={form.camera_id} placeholder="CAM-PHONE-1"
            onChange={(e) => setForm({ ...form, camera_id: e.target.value })} className={cn(field, "font-mono")} />
        </label>
        <label className="space-y-1 text-sm">
          <span className="font-medium text-foreground">Name</span>
          <input required value={form.name} placeholder="Lab entrance"
            onChange={(e) => setForm({ ...form, name: e.target.value })} className={field} />
        </label>
        <label className="space-y-1 text-sm">
          <span className="font-medium text-foreground">Zone</span>
          <input value={form.zone} placeholder="Lab"
            onChange={(e) => setForm({ ...form, zone: e.target.value })} className={field} />
        </label>
      </div>
      <label className="block space-y-1 text-sm">
        <span className="font-medium text-foreground">Stream URL</span>
        <input value={form.stream_url} placeholder="rtsp://user:password@192.168.1.50:554/stream1"
          onChange={(e) => setForm({ ...form, stream_url: e.target.value })} className={cn(field, "font-mono")} />
        <span className="block text-muted-foreground">
          RTSP or HTTP stream (a phone IP-camera app works, e.g. <code className="font-mono">http://192.168.1.20:8080/video</code>),
          a webcam number such as <code className="font-mono">0</code>, or a video file path. The password is stored by the
          backend and only shown masked. Run <code className="font-mono">npm run camera:monitor</code> to start watching it.
        </span>
      </label>
      {error && <p className="text-sm text-critical">{error}</p>}
      <div className="flex gap-2">
        <button type="submit" disabled={saving}
          className="rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-primary-foreground disabled:opacity-50">
          {saving ? "Saving..." : "Save camera"}
        </button>
        <button type="button" onClick={() => { setOpen(false); setError(null); }}
          className="rounded-md border border-border px-3 py-1.5 text-sm text-muted-foreground hover:text-foreground">
          Cancel
        </button>
      </div>
    </form>
  );
}

export function CameraCyberHealthView({
  cameras,
  isLoading = false,
  onSelectCameraAlerts,
  onSelectCameraInGraph,
  onSaveCamera,
  onDeleteCamera,
}: CameraCyberHealthProps) {
  const [filter, setFilter] = useState<string>("all");
  const [searchQuery, setSearchQuery] = useState<string>("");

  const healthyCount = cameras.filter((c) => c.status === "healthy").length;
  const warningCount = cameras.filter((c) => c.status === "warning").length;
  const tamperedCount = cameras.filter((c) => c.status === "tampered").length;
  const offlineCount = cameras.filter((c) => c.status === "offline").length;
  const unmonitoredCount = cameras.filter((c) => c.status === "unmonitored").length;

  const filteredCameras = cameras.filter((c) => {
    if (filter !== "all" && c.status !== filter) return false;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return (
        c.camera_id.toLowerCase().includes(q) ||
        c.name.toLowerCase().includes(q) ||
        c.location.toLowerCase().includes(q)
      );
    }
    return true;
  });

  return (
    <div className="space-y-4">
      {onSaveCamera && <AddCameraForm onSave={onSaveCamera} />}

      {/* KPI Overview row */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-lg border border-border bg-card p-3">
          <div className="flex items-center justify-between text-muted-foreground">
            <span className="text-sm font-semibold">Healthy</span>
            <ShieldCheck className="size-4 text-success" />
          </div>
          <p className="mt-2 text-2xl font-bold tabular-nums text-success">{healthyCount}</p>
          <p className="text-sm text-muted-foreground">Live frames, picture looks normal</p>
        </div>

        <div className="rounded-lg border border-border bg-card p-3">
          <div className="flex items-center justify-between text-muted-foreground">
            <span className="text-sm font-semibold">Warnings</span>
            <AlertTriangle className="size-4 text-warning" />
          </div>
          <p className="mt-2 text-2xl font-bold tabular-nums text-warning">{warningCount}</p>
          <p className="text-sm text-muted-foreground">Live, but with open alerts</p>
        </div>

        <div className="rounded-lg border border-border bg-card p-3">
          <div className="flex items-center justify-between text-muted-foreground">
            <span className="text-sm font-semibold">Tamper Suspected</span>
            <ShieldAlert className="size-4 text-critical" />
          </div>
          <p className="mt-2 text-2xl font-bold tabular-nums text-critical">{tamperedCount}</p>
          <p className="text-sm text-critical">Picture blacked out, blurred, moved or frozen</p>
        </div>

        <div className="rounded-lg border border-border bg-card p-3">
          <div className="flex items-center justify-between text-muted-foreground">
            <span className="text-sm font-semibold">Offline / Disconnected</span>
            <CameraOff className="size-4 text-muted-foreground" />
          </div>
          <p className="mt-2 text-2xl font-bold tabular-nums text-muted-foreground">{offlineCount}</p>
          <p className="text-sm text-muted-foreground">
            Stream down or monitor silent{unmonitoredCount > 0 ? ` · ${unmonitoredCount} not monitored` : ""}
          </p>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col gap-3 rounded-lg border border-border/70 bg-card p-3 md:flex-row md:items-center md:justify-between">
        <div className="inline-flex rounded-md border border-border/80 bg-background/50 p-0.5 text-sm">
          <button
            type="button"
            onClick={() => setFilter("all")}
            className={cn(
              "rounded px-2.5 py-1 font-medium transition-colors",
              filter === "all" ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:text-foreground"
            )}
          >
            All Cameras ({cameras.length})
          </button>
          <button
            type="button"
            onClick={() => setFilter("healthy")}
            className={cn(
              "rounded px-2.5 py-1 font-medium transition-colors",
              filter === "healthy" ? "bg-success text-white" : "text-success hover:bg-success/10"
            )}
          >
            Healthy ({healthyCount})
          </button>
          <button
            type="button"
            onClick={() => setFilter("warning")}
            className={cn(
              "rounded px-2.5 py-1 font-medium transition-colors",
              filter === "warning" ? "bg-warning text-black font-semibold" : "text-warning hover:bg-warning/10"
            )}
          >
            Warnings ({warningCount})
          </button>
          <button
            type="button"
            onClick={() => setFilter("tampered")}
            className={cn(
              "rounded px-2.5 py-1 font-medium transition-colors",
              filter === "tampered" ? "bg-critical text-destructive-foreground" : "text-critical hover:bg-critical/10"
            )}
          >
            Tampered ({tamperedCount})
          </button>
          <button
            type="button"
            onClick={() => setFilter("offline")}
            className={cn(
              "rounded px-2.5 py-1 font-medium transition-colors",
              filter === "offline" ? "bg-muted text-foreground" : "text-muted-foreground hover:bg-muted/40"
            )}
          >
            Offline ({offlineCount})
          </button>
        </div>

        <div className="relative md:w-64">
          <Search className="absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <input
            type="text"
            placeholder="Search camera ID or name..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full rounded-md border border-border bg-background py-1 pl-8 pr-3 text-sm text-foreground placeholder:text-muted-foreground focus:border-primary focus:outline-none"
          />
        </div>
      </div>

      {/* Camera Cyber Table */}
      <div className="overflow-hidden rounded-lg border border-border bg-card">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-border bg-muted/30 text-muted-foreground">
              <tr>
                <th className="px-3 py-2.5 font-medium">Camera</th>
                <th className="px-3 py-2.5 font-medium">Heartbeat Status</th>
                <th className="px-3 py-2.5 font-medium">Security Posture</th>
                <th className="px-3 py-2.5 font-medium">RTSP Security</th>
                <th className="px-3 py-2.5 font-medium">Unauth. Probes</th>
                <th className="px-3 py-2.5 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/50">
              {filteredCameras.map((cam) => {
                const isTampered = cam.status === "tampered";
                const isWarning = cam.status === "warning";
                const isOffline = cam.status === "offline";
                const isHealthy = cam.status === "healthy";
                const isUnmonitored = cam.status === "unmonitored";

                return (
                  <tr
                    key={cam.camera_id}
                    className={cn(
                      "transition-colors hover:bg-muted/20",
                      isTampered && "bg-critical/5"
                    )}
                  >
                    {/* Camera Name & ID */}
                    <td className="px-3 py-3">
                      <div className="flex items-center gap-2.5">
                        <span
                          className={cn(
                            "rounded-md p-1.5",
                            isTampered
                              ? "bg-critical/15 text-critical"
                              : isWarning
                              ? "bg-warning/15 text-warning"
                              : isOffline || isUnmonitored
                              ? "bg-muted text-muted-foreground"
                              : "bg-success/15 text-success"
                          )}
                        >
                          {isUnmonitored ? <EyeOff className="size-4" /> : <Cctv className="size-4" />}
                        </span>
                        <div>
                          <div className="flex items-center gap-1.5 font-mono text-sm font-semibold text-foreground">
                            {cam.camera_id}
                            <span className="font-sans text-sm font-normal text-muted-foreground">· {cam.name}</span>
                          </div>
                          <p className="text-sm text-muted-foreground">
                            {cam.location}
                            {cam.resolution ? ` · ${cam.resolution}` : ""}
                          </p>
                        </div>
                      </div>
                    </td>

                    {/* Heartbeat Status */}
                    <td className="px-3 py-3">
                      <div className="flex items-center gap-2">
                        <span
                          className={cn(
                            "size-2 rounded-full",
                            isHealthy && "bg-success animate-pulse",
                            isWarning && "bg-warning animate-pulse",
                            isTampered && "bg-critical animate-ping",
                            (isOffline || isUnmonitored) && "bg-muted-foreground"
                          )}
                        />
                        <div className="min-w-0 font-mono text-sm">
                          <span
                            className={cn(
                              isHealthy && "text-success",
                              isWarning && "text-warning",
                              isTampered && "text-critical font-bold",
                              (isOffline || isUnmonitored) && "text-muted-foreground"
                            )}
                          >
                            {isUnmonitored && cam.heartbeat_age_seconds === null ? "—" : `frames ${formatAge(cam.heartbeat_age_seconds)}`}
                          </span>
                          {cam.status_reason && !isHealthy && (
                            <p
                              className={cn("max-w-xs font-sans text-sm", isTampered ? "text-critical" : "text-muted-foreground")}
                              title={cam.status_reason}
                            >
                              {cam.status_reason}
                            </p>
                          )}
                        </div>
                      </div>
                    </td>

                    {/* Security Posture */}
                    <td className="px-3 py-3">
                      <span
                        className={cn(
                          "inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-sm font-semibold ",
                          isHealthy && "border-success/30 bg-success/10 text-success",
                          isWarning && "border-warning/30 bg-warning/10 text-warning",
                          isTampered && "border-critical bg-critical/15 text-critical glow-critical",
                          (isOffline || isUnmonitored) && "border-border bg-muted text-muted-foreground"
                        )}
                      >
                        {isHealthy && "HEALTHY"}
                        {isWarning && "OPEN ALERTS"}
                        {isTampered && "TAMPER SUSPECTED"}
                        {isOffline && "OFFLINE"}
                        {isUnmonitored && "NOT MONITORED"}
                      </span>
                    </td>

                    {/* RTSP Stream Security */}
                    <td className="px-3 py-3">
                      <div className="font-mono text-sm">
                        {cam.is_live && !cam.stream_url_masked ? (
                          <span className="text-muted-foreground">No stream</span>
                        ) : cam.stream_secure ? (
                          <span className="flex items-center gap-1 text-success">
                            <Lock className="size-3" /> Encrypted{cam.stream_scheme ? ` (${cam.stream_scheme})` : ""}
                          </span>
                        ) : cam.is_live && (cam.stream_scheme === "device" || cam.stream_scheme === "file") ? (
                          <span className="text-muted-foreground">Local {cam.stream_scheme}</span>
                        ) : (
                          <span className="flex items-center gap-1 text-critical">
                            <Unlock className="size-3" />
                            {cam.is_live ? `Unencrypted (${cam.stream_scheme})` : "EXPOSED (Port 554)"}
                          </span>
                        )}
                        {cam.is_live && cam.stream_url_masked && !cam.stream_credentials &&
                          (cam.stream_scheme === "rtsp" || cam.stream_scheme === "http") && (
                            <p className="font-sans text-sm text-warning">No password in URL</p>
                          )}
                      </div>
                    </td>

                    {/* Unauthorized attempts */}
                    <td className="px-3 py-3">
                      <span
                        className={cn(
                          "font-mono text-sm font-semibold tabular-nums",
                          cam.unauthorized_attempts > 5 ? "text-critical" : cam.unauthorized_attempts > 0 ? "text-warning" : "text-muted-foreground"
                        )}
                      >
                        {cam.unauthorized_attempts}
                      </span>
                    </td>

                    {/* Actions */}
                    <td className="px-3 py-3 text-right">
                      <div className="flex items-center justify-end gap-1.5">
                        {onSelectCameraAlerts && (
                          <button
                            type="button"
                            onClick={() => onSelectCameraAlerts(cam.camera_id)}
                            className="rounded border border-border bg-background px-2 py-1 text-sm text-muted-foreground transition-colors hover:border-cyan hover:text-cyan"
                          >
                            Filter Alerts ({cam.active_alerts})
                          </button>
                        )}
                        {onSelectCameraInGraph && (
                          <button
                            type="button"
                            onClick={() => onSelectCameraInGraph(cam.camera_id)}
                            className="rounded border border-cyan/40 bg-cyan/10 px-2 py-1 text-sm font-medium text-cyan transition-colors hover:bg-cyan hover:text-black"
                          >
                            Graph View
                          </button>
                        )}
                        {onDeleteCamera && cam.is_live && (
                          <button
                            type="button"
                            title={`Remove ${cam.camera_id}`}
                            onClick={() => {
                              if (window.confirm(`Remove camera ${cam.camera_id} from monitoring?`)) {
                                onDeleteCamera(cam.camera_id).catch((err) => window.alert(String(err)));
                              }
                            }}
                            className="rounded border border-border bg-background p-1.5 text-muted-foreground transition-colors hover:border-critical hover:text-critical"
                          >
                            <Trash2 className="size-3.5" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

