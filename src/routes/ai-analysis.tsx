import { useEffect, useRef, useState, useCallback } from "react";
import { createFileRoute, useNavigate } from "@tanstack/react-router";
import {
  Camera,
  Upload,
  Play,
  Square,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Loader2,
  Cpu,
  RefreshCw,
  Film,
  SlidersHorizontal,
  Info,
  Send,
  Activity,
  User,
  Package,
  AlertTriangle,
  Radio,
  Layers,
  Users,
  Vault,
  ExternalLink,
  Lock,
  Copy,
} from "lucide-react";
import { toast } from "sonner";
import { PageHeader, Panel, StatusDot, SeverityBadge } from "@/components/vms/ui";
import { Button } from "@/components/ui/button";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs";
import { Slider } from "@/components/ui/slider";
import { ViolenceTimeline } from "@/components/vms/ViolenceTimeline";
import { cn } from "@/lib/utils";
import { pageHead } from "@/lib/meta";
import {
  logViolenceEvidence,
  subscribeEvidence,
  evidence,
  type EvidenceItem,
  type Severity,
} from "@/lib/mock-data";
import {
  checkModelServer,
  runModelPrediction,
  analyzeLiveFrame,
  captureWebcamSequence,
  analyzeVideoFile,
  AnalysisError,
  WINDOW_FRAMES,
  FRAME_INTERVAL_MS,
  resetAiEngine,
  type ModelStatus,
  type PredictionResult,
  type SingleFrameResult,
} from "@/lib/threat-model";

export const Route = createFileRoute("/ai-analysis")({
  head: pageHead(
    "AI Violence Detection",
    "Violence detection for live cameras and recordings: a video transformer makes the call, YOLO-pose shows who and where.",
  ),
  component: AiAnalysis,
});

function AiAnalysis() {
  const navigate = useNavigate();
  const videoRef = useRef<HTMLVideoElement>(null);
  const uploadVideoRef = useRef<HTMLVideoElement>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const liveIntervalRef = useRef<NodeJS.Timeout | null>(null);

  const [camOn, setCamOn] = useState(false);
  const [liveStreamActive, setLiveStreamActive] = useState(false);
  // Auto Violence Monitor: a rolling 5 second window that is re-evaluated continuously.
  const [monitorOn, setMonitorOn] = useState(false);
  const [monitor, setMonitor] = useState<{ state: "warming" | "analysing" | "clear" | "alert"; score: number; note: string; latencyMs: number; windows: number; cooldownUntil: number }>(
    { state: "warming", score: 0, note: "", latencyMs: 0, windows: 0, cooldownUntil: 0 },
  );
  const [monitorHistory, setMonitorHistory] = useState<{ score: number; threat: boolean; note: string }[]>([]);
  const [, setCooldownTick] = useState(0);
  const monitorTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const bufferRef = useRef<string[]>([]);
  const monitorBusyRef = useRef(false);
  const monitorSentAtRef = useRef(0);
  const monitorCooldownRef = useRef(0);
  const monitorFailsRef = useRef(0);
  const [file, setFile] = useState<{ url: string; name: string; raw: File } | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [drag, setDrag] = useState(false);
  const [busy, setBusy] = useState(false);
  const [busyStep, setBusyStep] = useState<string>("");
  const [result, setResult] = useState<PredictionResult | null>(null);
  const [liveResult, setLiveResult] = useState<SingleFrameResult | null>(null);
  const [capturedFrames, setCapturedFrames] = useState<string[]>([]);
  const [threshold, setThreshold] = useState<number>(0.5);
  // Camera the footage belongs to; detections are sent to cyber analytics under this ID
  // so they can be linked with attacks on the same camera.
  const [cameraId, setCameraId] = useState<string>("");
  const cameraIdRef = useRef("");
  cameraIdRef.current = cameraId.trim();
  const thresholdRef = useRef(0.5);
  thresholdRef.current = threshold;
  const [activeTab, setActiveTab] = useState<string>("webcam");
  const [liveEvidenceList, setLiveEvidenceList] = useState<EvidenceItem[]>(() =>
    evidence.filter((e) => e.snapshotData || e.tags?.includes("AI Detection") || e.tags?.includes("Violence Alert"))
  );

  useEffect(() => {
    return subscribeEvidence((newItems) => {
      setLiveEvidenceList(
        newItems.filter((e) => e.snapshotData || e.tags?.includes("AI Detection") || e.tags?.includes("Violence Alert"))
      );
    });
  }, []);

  const [modelStatus, setModelStatus] = useState<ModelStatus>({
    status: "offline",
    modelName: "CCTV Multi-Detection Suite",
    ready: false,
  });
  const [checkingModel, setCheckingModel] = useState<boolean>(false);

  const refreshStatus = useCallback(async () => {
    setCheckingModel(true);
    try {
      const status = await checkModelServer();
      setModelStatus(status);
      if (status.status === "online") {
        toast.success("Connected to the AI engine");
      }
    } catch {
      setModelStatus({ status: "offline", modelName: "CCTV Multi-Detection Suite", ready: false });
    } finally {
      setCheckingModel(false);
    }
  }, []);

  useEffect(() => {
    refreshStatus();
    return () => {
      if (liveIntervalRef.current) clearInterval(liveIntervalRef.current);
      if (monitorTimerRef.current) clearInterval(monitorTimerRef.current);
      streamRef.current?.getTracks().forEach((t) => t.stop());
    };
  }, [refreshStatus]);

  /** Shows a flagged result in the evidence tab. The engine has already stored it, so its IDs are reused. */
  const archiveThreat = (pred: PredictionResult, source: string, fallbackFrame?: string) => {
    const top = pred.incidents?.[0];
    const ev = logViolenceEvidence({
      incidentId: pred.incidentId,
      source,
      snapshotData: pred.annotatedFrame || fallbackFrame,
      description: top?.description || pred.threatType,
      severity: (top?.severity || pred.severity || "High") as Severity,
    });
    setLiveEvidenceList((prev) => [ev, ...prev]);
    toast.error(pred.threatType, {
      id: "threat",
      description: `Snapshot ${ev.id} saved to the Evidence Vault.`,
      action: { label: "View in Vault", onClick: () => navigate({ to: "/evidence" }) },
    });
  };

  const startCam = async () => {
    try {
      const s = await navigator.mediaDevices.getUserMedia({
        video: { width: { ideal: 640 }, height: { ideal: 480 } },
      });
      streamRef.current = s;
      if (videoRef.current) {
        videoRef.current.srcObject = s;
      }
      setCamOn(true);
      toast.success("Webcam stream started");
    } catch {
      toast.error("Camera permission denied or camera device unavailable");
    }
  };

  const stopCam = () => {
    stopMonitor();
    if (liveIntervalRef.current) {
      clearInterval(liveIntervalRef.current);
      liveIntervalRef.current = null;
    }
    setLiveStreamActive(false);
    streamRef.current?.getTracks().forEach((t) => t.stop());
    streamRef.current = null;
    setCamOn(false);
  };

  const pick = (f?: File) => {
    if (!f) return;
    if (!f.type.startsWith("video/")) {
      toast.error("Please choose a video file (MP4, WebM, MOV)");
      return;
    }
    if (file) URL.revokeObjectURL(file.url);
    setFile({ url: URL.createObjectURL(f), name: f.name, raw: f });
    setResult(null);
    setFailure(null);
    setCapturedFrames([]);
  };

  const stopMonitor = () => {
    if (monitorTimerRef.current) clearInterval(monitorTimerRef.current);
    monitorTimerRef.current = null;
    bufferRef.current = [];
    monitorBusyRef.current = false;
    monitorCooldownRef.current = 0;
    monitorFailsRef.current = 0;
    setMonitorOn(false);
  };

  /**
   * Auto Violence Monitor.
   * The violence classifier works on sequences, so we keep a rolling buffer of the latest 16 webcam
   * frames (about 3 per second, 5 seconds in total) and keep sending the freshest window to the model, one request at a time.
   * A flagged window is archived to the vault and then paused for 20s so a long incident is one alert.
   */
  const startMonitor = () => {
    if (!camOn || !videoRef.current) {
      toast.error("Please turn on the camera first");
      return;
    }
    if (modelStatus.status !== "online") {
      toast.error("The AI engine is offline. Start it with 'npm run model:serve', then try again.");
      return;
    }
    // The per-frame overlay and the sequence monitor would compete for the same engine, so run one at a time.
    if (liveIntervalRef.current) {
      clearInterval(liveIntervalRef.current);
      liveIntervalRef.current = null;
      setLiveStreamActive(false);
    }
    bufferRef.current = [];
    monitorFailsRef.current = 0;
    setMonitorHistory([]);
    setResult(null);
    setMonitor({ state: "warming", score: 0, note: "", latencyMs: 0, windows: 0, cooldownUntil: 0 });
    setMonitorOn(true);
    toast.success("Auto Violence Monitor on: the camera is now analysed continuously");

    const canvas = document.createElement("canvas");

    monitorTimerRef.current = setInterval(() => {
      const video = videoRef.current;
      if (!video || video.readyState < 2) return;
      const now = Date.now();

      // 1. keep the rolling buffer fresh
      const w = video.videoWidth || 640;
      const h = video.videoHeight || 480;
      canvas.width = Math.min(640, w);
      canvas.height = Math.round(canvas.width * (h / w));
      const ctx = canvas.getContext("2d", { willReadFrequently: true });
      if (!ctx) return;
      ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
      bufferRef.current.push(canvas.toDataURL("image/jpeg", 0.7));
      if (bufferRef.current.length > WINDOW_FRAMES) bufferRef.current.shift();

      // 2. cooldown bookkeeping
      if (monitorCooldownRef.current) {
        if (now < monitorCooldownRef.current) { setCooldownTick((t) => t + 1); return; }
        monitorCooldownRef.current = 0;
        setMonitor((m) => ({ ...m, state: "analysing", cooldownUntil: 0 }));
      }

      // 3. evaluate the newest window, one request at a time
      if (bufferRef.current.length < WINDOW_FRAMES || monitorBusyRef.current || now - monitorSentAtRef.current < 800) return;
      monitorBusyRef.current = true;
      monitorSentAtRef.current = now;
      const frames = [...bufferRef.current];
      setMonitor((m) => (m.state === "warming" ? { ...m, state: "analysing" } : m));

      runModelPrediction(frames, thresholdRef.current, "CAM-014 Lobby (Auto Monitor)", cameraIdRef.current || undefined)
        .then((pred) => {
          monitorFailsRef.current = 0;
          if (!monitorTimerRef.current) return; // stopped while this window was being checked
          const flagged = pred.isThreat;
          setResult(pred);
          setMonitorHistory((hst) => [...hst.slice(-39), { score: pred.rawScore, threat: flagged, note: pred.threatType }]);
          setMonitor((m) => ({ ...m, state: flagged ? "alert" : "clear", score: pred.rawScore, note: pred.threatType, latencyMs: pred.processingTimeMs, windows: m.windows + 1 }));
          if (!flagged) return;

          monitorCooldownRef.current = Date.now() + 20000;
          setMonitor((m) => ({ ...m, cooldownUntil: monitorCooldownRef.current }));
          archiveThreat(pred, "CAM-014 Lobby (Auto Monitor)", frames[frames.length - 1]);
        })
        .catch(() => {
          monitorFailsRef.current += 1;
          if (monitorFailsRef.current >= 3) {
            stopMonitor();
            toast.error("Lost connection to the AI engine, so the monitor was stopped.");
          }
        })
        .finally(() => { monitorBusyRef.current = false; });
    }, FRAME_INTERVAL_MS);
  };

  // Continuous real-time webcam frame-by-frame analysis
  const toggleLiveContinuousDetection = () => {
    if (!camOn || !videoRef.current) {
      toast.error("Please turn on the camera first");
      return;
    }

    if (liveStreamActive) {
      if (liveIntervalRef.current) clearInterval(liveIntervalRef.current);
      liveIntervalRef.current = null;
      setLiveStreamActive(false);
      toast.info("Continuous live detection paused");
      return;
    }

    if (monitorOn) stopMonitor();
    setLiveStreamActive(true);
    toast.success("Live overlay on: people, skeletons, falls and removed items");

    const canvas = document.createElement("canvas");
    canvas.width = 480;
    canvas.height = 360;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });

    let inFlight = false;

    liveIntervalRef.current = setInterval(async () => {
      if (inFlight || !videoRef.current || videoRef.current.readyState < 2) return;
      inFlight = true;

      try {
        if (ctx) {
          ctx.drawImage(videoRef.current, 0, 0, canvas.width, canvas.height);
          const b64 = canvas.toDataURL("image/jpeg", 0.75);
          const liveRes = await analyzeLiveFrame(b64, 0.35);
          setLiveResult(liveRes);

          const top = liveRes.incidents?.[0];
          if (top) toast.warning(top.description, { id: "live-threat-toast" });
        }
      } catch {
        // Ignored in loop
      } finally {
        inFlight = false;
      }
      // ~150 ms between checks (about 6 per second), the same spacing the Auto Violence Monitor uses.
      // The fall rule compares consecutive frames, so don't go much faster than this.
    }, 150);
  };

  // Analyze live webcam sequence: samples 16 frames over ~5s
  const analyzeWebcam = async () => {
    if (!camOn || !videoRef.current) {
      toast.error("Please turn on the camera first");
      return;
    }

    setBusy(true);
    setResult(null);
    setCapturedFrames([]);

    try {
      setFailure(null);
      setBusyStep("Recording 5 seconds from the camera...");
      const frames = await captureWebcamSequence(videoRef.current, WINDOW_FRAMES, FRAME_INTERVAL_MS, (curr, total) => {
        setBusyStep(`Sampling sequence frame ${curr}/${total}...`);
      });
      setCapturedFrames(frames);

      setBusyStep("Checking the clip for violence...");
      showVerdict(
        await runModelPrediction(frames, threshold, "CAM-014 Lobby", cameraIdRef.current || undefined),
        "CAM-014 Lobby",
        frames[frames.length - 1],
      );
    } catch (err: unknown) {
      showFailure(err);
    } finally {
      setBusy(false);
      setBusyStep("");
    }
  };

  // The engine reads the whole file and scores every part of it, so short incidents are not skipped.
  const analyzeUploadedVideo = async () => {
    if (!file) {
      toast.error("Please upload a video file first");
      return;
    }
    setBusy(true);
    setResult(null);
    setFailure(null);
    setCapturedFrames([]);
    setBusyStep("Scanning the whole recording in 5 second windows...");
    try {
      const pred = await analyzeVideoFile(file.raw, threshold, cameraIdRef.current || undefined);
      showVerdict(pred, file.name);
      if (pred.isThreat && pred.peakWindow) seekUpload(pred.peakWindow.start);
    } catch (err: unknown) {
      showFailure(err);
    } finally {
      setBusy(false);
      setBusyStep("");
    }
  };

  const seekUpload = (seconds: number) => {
    if (uploadVideoRef.current) uploadVideoRef.current.currentTime = seconds;
  };

  const showVerdict = (pred: PredictionResult, source: string, fallbackFrame?: string) => {
    setResult(pred);
    if (pred.isThreat) archiveThreat(pred, source, fallbackFrame);
    else if (pred.level === "review") toast.warning("Close to the alarm threshold. Worth a look.");
    else toast.success("No violence detected");
  };

  // A failed check must never look like a clear one.
  const showFailure = (err: unknown) => {
    const offline = !(err instanceof AnalysisError);
    setFailure(offline ? "The AI engine is offline. Start it with 'npm run model:serve', then try again." : err.message);
    if (offline) setModelStatus((m) => ({ ...m, status: "offline", ready: false }));
    toast.error("This clip was not analysed");
  };

  const dispatchIncident = () => {
    if (!result) return;
    const snap = result.annotatedFrame || capturedFrames[capturedFrames.length - 1];
    const ev = logViolenceEvidence({
      source: file ? file.name : "CAM-014 Lobby",
      snapshotData: snap,
      description: result.threatType || "Dispatched security threat incident",
      severity: (result.severity || "High") as Severity,
    });
    setLiveEvidenceList((prev) => [ev, ...prev]);
    toast.success(`Security Incident dispatched to SOC Command Center (${ev.incident})`, {
      description: `Dispatched with severity ${result.severity || "High"} and archived to Evidence Vault (${ev.id}).`,
      action: {
        label: "View in Vault",
        onClick: () => navigate({ to: "/evidence" }),
      },
    });
  };

  return (
    <>
      <PageHeader
        title="AI Violence Detection"
        subtitle="A video model watches 5 seconds at a time and decides if it is violent. YOLO-pose shows who is involved and spots falls."
        actions={
          <div className="flex items-center gap-2">
            <div
              className={cn(
                "flex items-center gap-2 rounded-md border px-3 py-1.5 text-sm font-medium",
                modelStatus.status === "online"
                  ? "border-success/30 bg-success/10 text-success"
                  : "border-warning/30 bg-warning/10 text-warning",
              )}
            >
              <StatusDot tone={modelStatus.status === "online" ? "success" : "warning"} />
              <span>
                {modelStatus.status === "online"
                  ? "AI Engine Online"
                  : "AI Model Server Offline"}
              </span>
            </div>
            <Button
              variant="outline"
              size="sm"
              onClick={refreshStatus}
              disabled={checkingModel}
              title="Test connection to Python AI engine server on port 5005"
            >
              <RefreshCw className={cn("size-3.5", checkingModel && "animate-spin")} />
              <span className="hidden sm:inline">Refresh Engine</span>
            </Button>
          </div>
        }
      />

      {/* What each part of the engine does */}
      <div className="mb-4 grid gap-2 sm:grid-cols-3">
        {[
          {
            icon: Cpu,
            title: "Violence model",
            part: modelStatus.models?.violence,
            text: modelStatus.metrics?.accuracy
              ? `Makes the decision · ${(modelStatus.metrics.accuracy * 100).toFixed(1)}% on RWF-2000 test clips`
              : "Makes the decision",
          },
          { icon: Users, title: "YOLO-pose", part: modelStatus.models?.pose, text: "Shows who and where, and spots falls" },
          { icon: Package, title: "YOLO objects", part: modelStatus.models?.yolo, text: "Bags, laptops and phones in the live view" },
        ].map(({ icon: Icon, title, part, text }) => (
          <div key={title} className="flex items-center gap-2 rounded-md border bg-panel/70 p-2.5 text-sm">
            <div className="flex size-7 shrink-0 items-center justify-center rounded bg-primary/10 text-primary">
              <Icon className="size-4" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 font-semibold text-foreground">
                {title}
                {modelStatus.status === "online" && <StatusDot tone={part?.ready ? "success" : "critical"} />}
              </div>
              <div className="text-sm text-muted-foreground">{modelStatus.status === "online" && !part?.ready ? "Not loaded" : text}</div>
            </div>
          </div>
        ))}
      </div>

      {modelStatus.status !== "online" && (
        <div className="mb-4 flex flex-col gap-2 rounded-lg border border-warning/30 bg-warning/5 p-3.5 text-sm text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-2">
            <Cpu className="size-4 shrink-0 text-warning" />
            <span>
              <strong>The AI engine is offline.</strong> Nothing is being analysed. Start it with:
            </span>
          </div>
          <code className="shrink-0 select-all rounded bg-background px-2.5 py-1 font-mono text-sm text-primary">
            npm run model:serve
          </code>
        </div>
      )}

      <div className="grid gap-4 xl:grid-cols-3">
        {/* Left Column: Video Capture, Feed & Live Overlay */}
        <Panel className="xl:col-span-2">
          <Tabs
            value={activeTab}
            onValueChange={(val) => {
              setActiveTab(val);
              if (val !== "evidence") {
                setResult(null);
                setLiveResult(null);
              }
            }}
          >
            <TabsList>
              <TabsTrigger value="webcam">
                <Camera className="size-4" /> Live CCTV Webcam Feed
              </TabsTrigger>
              <TabsTrigger value="upload">
                <Upload className="size-4" /> Upload Surveillance Clip
              </TabsTrigger>
              <TabsTrigger value="evidence" className="relative">
                <Vault className="size-4" /> Live Evidence Tab
                {liveEvidenceList.length > 0 && (
                  <span className="ml-1.5 rounded-full bg-critical px-1.5 py-0.2 font-mono text-sm font-bold text-destructive-foreground">
                    {liveEvidenceList.length}
                  </span>
                )}
              </TabsTrigger>
            </TabsList>

            {/* Webcam Tab */}
            <TabsContent value="webcam" className="mt-4 space-y-3">
              <div className="grid-bg relative flex aspect-video items-center justify-center overflow-hidden rounded-md border bg-terminal">
                {/* Standard Video Stream */}
                <video
                  ref={videoRef}
                  autoPlay
                  muted
                  playsInline
                  className={cn(
                    "h-full w-full object-cover",
                    (!camOn || (liveStreamActive && liveResult?.annotatedFrame)) && "hidden",
                  )}
                />

                {/* AI-Annotated Frame Overlay (live boxes and skeletons) */}
                {camOn && liveStreamActive && liveResult?.annotatedFrame && (
                  <img
                    src={liveResult.annotatedFrame}
                    alt="AI Detection Overlay"
                    className="h-full w-full object-cover"
                  />
                )}

                {!camOn && (
                  <div className="relative flex size-full flex-col items-center justify-center gap-3 text-muted-foreground">
                    <img src="/img/cam-lobby.jpg" alt="" aria-hidden className="absolute inset-0 size-full object-cover opacity-20 grayscale" />
                    <Camera className="relative size-12 opacity-60" />
                    <span className="relative font-mono text-lg">
                      CAMERA OFFLINE · CLICK &apos;START CAMERA&apos;
                    </span>
                  </div>
                )}

                {camOn && (
                  <div className="absolute left-3 top-3 flex items-center gap-2 rounded bg-background/85 px-2.5 py-1 font-mono text-sm backdrop-blur">
                    <StatusDot tone={liveStreamActive || monitor.state === "alert" && monitorOn ? "critical" : "success"} />
                    <span>
                      {monitorOn
                        ? monitor.state === "alert"
                          ? `ALERT · ${(monitor.score * 100).toFixed(0)}%`
                          : monitor.state === "warming"
                            ? "AUTO MONITOR · FILLING BUFFER"
                            : "AUTO MONITOR · SCENE CLEAR"
                        : liveStreamActive
                          ? `LIVE OVERLAY · ${liveResult?.processingTimeMs || 0}ms`
                          : "LIVE CAMERA READY · 640x480"}
                    </span>
                  </div>
                )}

                {/* Live Detected Objects Counter Badge */}
                {liveStreamActive && liveResult && (
                  <div className="absolute right-3 top-3 flex items-center gap-2 rounded bg-black/80 px-2.5 py-1 text-sm text-white backdrop-blur">
                    <User className="size-3.5 text-primary" />
                    <span>{liveResult.posesCount} {liveResult.posesCount === 1 ? "person" : "people"}</span>
                  </div>
                )}
              </div>

              {monitorOn && (
                <div className="rounded-md border bg-white/[0.03] p-3">
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-sm">
                    <span className={cn("font-semibold", monitor.state === "alert" ? "text-critical" : "text-success")}>
                      {monitor.state === "alert"
                        ? `${monitor.note} Alert raised${monitor.cooldownUntil > Date.now() ? `. Resumes in ${Math.ceil((monitor.cooldownUntil - Date.now()) / 1000)}s` : ""}`
                        : monitor.state === "warming"
                          ? "Collecting the first 5 seconds…"
                          : monitor.note}
                    </span>
                    <span className="font-mono text-muted-foreground">
                      {monitor.windows} {monitor.windows === 1 ? "window" : "windows"} checked{monitor.latencyMs ? ` · ${monitor.latencyMs} ms each` : ""}
                    </span>
                  </div>
                  <div className="relative flex h-16 items-end gap-1" role="img" aria-label="Recent violence scores">
                    <div aria-hidden className="pointer-events-none absolute inset-x-0 border-t border-dashed border-foreground/40" style={{ bottom: `${threshold * 100}%` }} />
                    {monitorHistory.length === 0 && <span className="text-sm text-muted-foreground">Verdicts appear here as the camera is analysed.</span>}
                    {monitorHistory.map((m, i) => (
                      <span key={i} title={`${m.threat ? "Flagged" : "Clear"}: ${m.note} (score ${(m.score * 100).toFixed(0)}%)`} className={cn("w-2 rounded-sm", m.threat ? "bg-critical" : "bg-success/70")} style={{ height: `${Math.max(4, m.score * 100)}%` }} />
                    ))}
                  </div>
                </div>
              )}

              {/* Controls */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  {camOn ? (
                    <Button variant="secondary" onClick={stopCam}>
                      <Square className="size-4" /> Stop Camera
                    </Button>
                  ) : (
                    <Button variant="secondary" onClick={startCam}>
                      <Play className="size-4" /> Start Camera
                    </Button>
                  )}

                  <Button
                    variant={monitorOn ? "destructive" : "default"}
                    onClick={monitorOn ? stopMonitor : startMonitor}
                    disabled={!camOn}
                  >
                    <ShieldAlert className={cn("size-4", monitorOn && "animate-pulse")} />
                    {monitorOn ? "Stop Auto Monitor" : "Auto Violence Monitor"}
                  </Button>

                  <Button
                    variant={liveStreamActive ? "destructive" : "outline"}
                    onClick={toggleLiveContinuousDetection}
                    disabled={!camOn}
                  >
                    <Radio className={cn("size-4", liveStreamActive && "animate-pulse")} />
                    {liveStreamActive ? "Stop Live Overlay" : "Live Overlay (People & Falls)"}
                  </Button>

                  <Button variant="outline" onClick={analyzeWebcam} disabled={busy || !camOn || monitorOn}>
                    {busy ? (
                      <Loader2 className="size-4 animate-spin" />
                    ) : (
                      <ScanSearch className="size-4" />
                    )}
                    Check 5 Seconds
                  </Button>
                </div>

                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => resetAiEngine().then(() => toast.info("AI detector tracks reset"))}
                  title="Clear tracking states"
                >
                  Reset Tracks
                </Button>
              </div>
            </TabsContent>

            {/* Upload Tab */}
            <TabsContent value="upload" className="mt-4 space-y-3">
              {file ? (
                <div className="relative aspect-video w-full overflow-hidden rounded-md border bg-terminal">
                  <video
                    ref={uploadVideoRef}
                    src={file.url}
                    controls
                    playsInline
                    className="h-full w-full object-contain"
                  />
                </div>
              ) : (
                <label
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDrag(true);
                  }}
                  onDragLeave={() => setDrag(false)}
                  onDrop={(e) => {
                    e.preventDefault();
                    setDrag(false);
                    pick(e.dataTransfer.files[0]);
                  }}
                  className={cn(
                    "flex aspect-video cursor-pointer flex-col items-center justify-center gap-2 rounded-md border-2 border-dashed text-base text-muted-foreground transition-colors",
                    drag ? "border-primary bg-primary/10" : "hover:border-primary/60",
                  )}
                >
                  <Upload className="size-8" /> Drag & drop a CCTV recording, or click to browse
                  <span className="text-sm">
                    MP4, WebM, MOV · up to 500 MB · the first 10 minutes are scanned
                  </span>
                  <input
                    type="file"
                    accept="video/*"
                    className="hidden"
                    onChange={(e) => pick(e.target.files?.[0])}
                  />
                </label>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Button onClick={analyzeUploadedVideo} disabled={busy || !file}>
                    {busy ? (
                      <Loader2 className="size-4 animate-spin" />
                    ) : (
                      <ScanSearch className="size-4" />
                    )}
                    Scan Whole Video
                  </Button>
                  {file && (
                    <Button
                      variant="ghost"
                      onClick={() => {
                        URL.revokeObjectURL(file.url);
                        setFile(null);
                        setResult(null);
                        setCapturedFrames([]);
                      }}
                    >
                      Clear
                    </Button>
                  )}
                </div>
                {file && (
                  <span className="truncate font-mono text-sm text-muted-foreground">
                    {file.name}
                  </span>
                )}
              </div>
            </TabsContent>

            {/* Live Evidence Tab */}
            <TabsContent value="evidence" className="mt-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-3">
                <div>
                  <h3 className="text-base font-semibold flex items-center gap-1.5 text-foreground">
                    <Vault className="size-4 text-cyan" />
                    Live Forensic Evidence Vault
                  </h3>
                  <p className="text-sm text-muted-foreground">
                    Real-time evidentiary snapshots timestamped &amp; SHA-256 hashed whenever violence or altercations are identified.
                  </p>
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => navigate({ to: "/evidence" })}
                  className="text-sm gap-1.5 font-mono"
                >
                  Open Evidence Vault <ExternalLink className="size-3" />
                </Button>
              </div>

              {liveEvidenceList.length === 0 ? (
                <div className="rounded-md border border-dashed border-border/70 p-12 text-center text-muted-foreground">
                  <ShieldCheck className="mx-auto mb-2 size-8 text-cyan/60" />
                  <p className="font-medium text-foreground">No Live Violence Evidence Captured Yet</p>
                  <p className="mt-1 text-sm max-w-md mx-auto">
                    When the AI Engine flags violence, struggles, or physical altercations, evidentiary snapshots are automatically stamped with a cryptographic SHA-256 seal and archived here and in the Digital Evidence Vault.
                  </p>
                </div>
              ) : (
                <div className="grid gap-3 sm:grid-cols-2">
                  {liveEvidenceList.map((item) => (
                    <div key={item.id} className="rounded-lg border bg-panel/70 p-3 space-y-2.5">
                      <div className="relative aspect-video overflow-hidden rounded border border-border/50 bg-black">
                        {item.snapshotData ? (
                          <img src={item.snapshotData} alt={item.file} className="size-full object-contain" />
                        ) : (
                          <div className="flex size-full items-center justify-center font-mono text-sm text-muted-foreground">
                            SNAPSHOT ARCHIVED
                          </div>
                        )}
                        <span className="absolute left-1.5 top-1.5 flex items-center gap-1 rounded bg-critical/90 px-1.5 py-0.5 font-mono text-[9px] text-white font-semibold">
                          VIOLENCE DETECTED
                        </span>
                      </div>

                      <div className="flex items-center justify-between text-sm">
                        <span className="font-mono font-bold text-cyan">{item.id}</span>
                        <span className="font-mono text-sm text-muted-foreground">{item.time}</span>
                      </div>

                      <div className="text-sm text-muted-foreground truncate">
                        Linked: <span className="font-mono text-foreground">{item.incident}</span> · {item.file}
                      </div>

                      <div className="break-all rounded bg-terminal p-1.5 font-mono text-sm text-cyan border border-border/40">
                        SHA-256: {item.hash.slice(0, 24)}...
                      </div>

                      <div className="flex gap-2 pt-1">
                        <Button
                          size="sm"
                          variant="secondary"
                          className="flex-1 text-sm h-7"
                          onClick={() => navigate({ to: "/evidence" })}
                        >
                          View in Vault
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          className="h-7 text-sm"
                          onClick={() => {
                            navigator.clipboard.writeText(item.hash);
                            toast.success("SHA-256 hash copied");
                          }}
                        >
                          Copy Hash
                        </Button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </TabsContent>
          </Tabs>

          {activeTab === "upload" && result?.timeline && (
            <ViolenceTimeline windows={result.timeline} threshold={result.threshold} onSeek={seekUpload} />
          )}
          {activeTab === "upload" && result?.truncated && (
            <p className="mt-2 text-sm text-warning">Only the first 10 minutes were scanned. Split longer recordings to check the rest.</p>
          )}

          {/* Annotated key frame */}
          {result?.annotatedFrame && (
            <div className="mt-4 rounded-md border bg-panel/60 p-3">
              <div className="mb-2 flex items-center justify-between text-sm font-medium">
                <span className="flex items-center gap-1.5 text-foreground">
                  <Layers className="size-4 text-primary" />
                  Key moment{result.isThreat ? " (people involved in red)" : ""}
                </span>
                <span className="font-mono text-sm text-muted-foreground">
                  Inference: {result.processingTimeMs} ms
                </span>
              </div>
              <div className="overflow-hidden rounded border bg-black">
                <img
                  src={result.annotatedFrame}
                  alt="Annotated Threat Result"
                  className="max-h-[360px] w-full object-contain"
                />
              </div>
            </div>
          )}

          {/* Filmstrip of the frames that were checked */}
          {capturedFrames.length > 0 && (
            <div className="mt-4 rounded-md border bg-panel/50 p-3">
              <div className="mb-2 flex items-center justify-between text-sm">
                <span className="flex items-center gap-1.5 font-medium text-foreground">
                  <Film className="size-3.5 text-primary" />
                  Frames checked ({capturedFrames.length})
                </span>
              </div>
              <div className="flex gap-1.5 overflow-x-auto pb-1">
                {capturedFrames.map((frame, idx) => (
                  <div
                    key={idx}
                    className="relative shrink-0 overflow-hidden rounded border bg-black"
                  >
                    <img src={frame} alt={`Frame ${idx + 1}`} className="size-16 object-cover" />
                    <span className="absolute bottom-0.5 right-0.5 rounded bg-black/80 px-1 font-mono text-[9px] text-white">
                      F{idx + 1}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </Panel>

        {/* Right Column: AI Threat Output, Detected Objects & Controls */}
        <div className="space-y-4">
          <Panel title="Surveillance AI Intelligence">
            {busy && (
              <div className="flex flex-col items-center justify-center gap-3 py-14 text-center text-base text-muted-foreground">
                <Loader2 className="size-8 animate-spin text-primary" />
                <p className="font-medium text-foreground">
                  {busyStep || "Running multi-modal inference…"}
                </p>
                <p className="max-w-xs text-sm">
                  Long recordings can take a while without a GPU.
                </p>
              </div>
            )}

            {!busy && failure && (
              <div role="alert" className="rounded-lg border border-warning bg-warning/10 p-4 text-center">
                <AlertTriangle className="mx-auto mb-2 size-8 text-warning" />
                <p className="text-lg font-bold text-foreground">NOT ANALYSED</p>
                <p className="mt-1 text-sm text-muted-foreground">{failure}</p>
              </div>
            )}

            {!busy && !failure && !result && !liveResult && (
              <div className="py-14 text-center text-base text-muted-foreground">
                <ScanSearch className="mx-auto mb-2 size-8 opacity-40" />
                <p>No video window evaluated yet.</p>
                <p className="mt-1 text-sm">
                  Start webcam or upload clip, then click &apos;Auto Violence Monitor&apos; for
                  hands-free detection, or &apos;Check 5 Seconds&apos; for a single check.
                </p>
              </div>
            )}

            {!busy && !failure && (result || liveResult) && (
              <div className="space-y-4">
                {/* Result Status Banner */}
                {(() => {
                  const isThreat = result ? result.isThreat : Boolean(liveResult?.hasIncident);
                  const label = result
                    ? result.label
                    : isThreat
                      ? "THREAT DETECTED"
                      : "LIVE OVERLAY";
                  const threatDescription = result
                    ? result.threatType
                    : liveResult?.incidents?.[0]?.description || "No falls or removed items. Violence is only judged by the Auto Violence Monitor.";
                  const review = result?.level === "review";
                  const sev = (result?.severity || (isThreat ? "High" : "Low")) as
                    "Critical" | "High" | "Medium" | "Low";

                  return (
                    <div
                      className={cn(
                        "rounded-lg border p-4 text-center transition-all",
                        isThreat
                          ? "glow-critical border-critical bg-critical/15"
                          : review
                            ? "border-warning bg-warning/15"
                            : "glow-success border-success bg-success/15",
                      )}
                    >
                      <div className="flex items-center justify-center gap-2">
                        {isThreat ? (
                          <ShieldAlert className="size-8 text-critical" />
                        ) : (
                          <ShieldCheck className={cn("size-8", review ? "text-warning" : "text-success")} />
                        )}
                        <span
                          className={cn(
                            "text-xl font-black",
                            isThreat ? "text-critical" : review ? "text-warning" : "text-success",
                          )}
                        >
                          {label}
                        </span>
                      </div>
                      <p className="mt-1 text-sm text-muted-foreground">{threatDescription}</p>
                      {isThreat && (
                        <div className="mt-2 flex justify-center">
                          <SeverityBadge severity={sev} />
                        </div>
                      )}
                    </div>
                  );
                })()}

                {/* Incident Alerts List (Falls, Thefts, Attacks, Intrusions) */}
                {(() => {
                  const incs = result?.incidents || liveResult?.incidents || [];
                  if (incs.length === 0) return null;

                  return (
                    <div className="space-y-2">
                      <div className="flex items-center justify-between text-sm font-semibold">
                        <span className="flex items-center gap-1.5 text-foreground">
                          <AlertTriangle className="size-3.5 text-warning" />
                          Detected Security Incidents ({incs.length})
                        </span>
                      </div>
                      <div className="space-y-1.5 max-h-56 overflow-y-auto pr-1">
                        {incs.map((inc, i) => (
                          <div
                            key={i}
                            className="flex items-start justify-between gap-2 rounded-md border bg-panel p-2.5 text-sm"
                          >
                            <div className="space-y-0.5">
                              <div className="flex items-center gap-2">
                                <span className="font-semibold text-foreground text-sm">
                                  {inc.type.replace(/_/g, " ")}
                                </span>
                                <SeverityBadge severity={inc.severity} />
                              </div>
                              <p className="text-sm text-muted-foreground">{inc.description}</p>
                            </div>
                            <div className="text-right shrink-0">
                              <span className="font-mono font-bold text-foreground">
                                {inc.source === "rule" ? "Rule" : `${Math.round(inc.confidence * 100)}%`}
                              </span>
                              <div className="text-sm text-muted-foreground">{inc.source === "rule" ? "Please verify" : "Score"}</div>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })()}

                {/* Detected Objects Pills */}
                {(() => {
                  const objects = result?.objects || liveResult?.objects || [];
                  if (objects.length === 0) return null;

                  // Group by class_name
                  const counts: Record<string, number> = {};
                  for (const o of objects) {
                    counts[o.class_name] = (counts[o.class_name] || 0) + 1;
                  }

                  return (
                    <div className="space-y-1.5 rounded-md border bg-panel p-2.5 text-sm">
                      <div className="flex items-center justify-between text-sm font-medium text-muted-foreground">
                        <span className="flex items-center gap-1">
                          <Package className="size-3.5" /> Objects in Field of View (
                          {objects.length})
                        </span>
                      </div>
                      <div className="flex flex-wrap gap-1.5 pt-1">
                        {Object.entries(counts).map(([name, count]) => (
                          <span
                            key={name}
                            className="inline-flex items-center gap-1 rounded bg-muted px-2 py-0.5 font-mono text-sm text-foreground"
                          >
                            <span className="font-bold text-primary">{count}x</span> {name}
                          </span>
                        ))}
                      </div>
                    </div>
                  );
                })()}

                {/* Score Stats */}
                {result && (
                  <dl className="grid grid-cols-3 gap-2 text-center">
                    <div className="rounded-md border bg-panel p-2">
                      <dt className="text-sm text-muted-foreground">Violence score</dt>
                      <dd className="font-mono text-base font-semibold">{Math.round(result.rawScore * 100)}%</dd>
                    </div>
                    <div className="rounded-md border bg-panel p-2">
                      <dt className="text-sm text-muted-foreground">People seen</dt>
                      <dd className="font-mono text-base font-semibold">{result.evidence?.peopleMax ?? "-"}</dd>
                    </div>
                    <div className="rounded-md border bg-panel p-2">
                      <dt className="text-sm text-muted-foreground">Time taken</dt>
                      <dd className="font-mono text-base font-semibold">
                        {result.processingTimeMs} ms
                      </dd>
                    </div>
                  </dl>
                )}

                {/* Dispatch Button if Threat */}
                {(result?.isThreat || liveResult?.hasIncident) && (
                  <Button variant="destructive" className="w-full" onClick={dispatchIncident}>
                    <Send className="size-4" /> Dispatch Alert to SOC
                  </Button>
                )}
              </div>
            )}
          </Panel>

          {/* Model Controls & Configuration */}
          <Panel title="Settings">
            <div className="space-y-4 text-sm">
              <div>
                <div className="mb-2 flex items-center justify-between">
                  <span className="flex items-center gap-1.5 font-medium">
                    <SlidersHorizontal className="size-3.5 text-primary" />
                    Alarm threshold
                  </span>
                  <span className="font-mono font-bold text-foreground">
                    {(threshold * 100).toFixed(0)}%
                  </span>
                </div>
                <Slider
                  min={0.1}
                  max={0.9}
                  step={0.05}
                  value={[threshold]}
                  onValueChange={(val) => {
                    if (typeof val[0] === "number") setThreshold(val[0]);
                  }}
                  className="w-full"
                />
                <p className="mt-1 text-sm text-muted-foreground">
                  Lower catches more violence but raises more false alarms. 50% is the tested setting.
                </p>
              </div>

              <div>
                <label htmlFor="ai-camera-id" className="mb-1.5 block font-medium">
                  Camera ID
                </label>
                <input
                  id="ai-camera-id"
                  value={cameraId}
                  onChange={(e) => setCameraId(e.target.value)}
                  placeholder="e.g. CAM-MADHU"
                  className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-sm"
                />
                <p className="mt-1 text-sm text-muted-foreground">
                  Detections are reported under this camera, so Cyber Security can link them with attacks on it.
                </p>
              </div>

              <div className="rounded-md border bg-muted/40 p-2.5">
                <div className="flex items-center gap-1.5 font-medium text-foreground">
                  <Info className="size-3.5 text-primary" /> How a decision is made
                </div>
                <div className="mt-2 space-y-1 text-sm text-muted-foreground">
                  <p>1. The video model scores 5 seconds of movement.</p>
                  <p>2. At or above the threshold, an alarm is raised.</p>
                  <p>3. YOLO-pose marks the people involved. It cannot raise or cancel a violence alarm.</p>
                  <p>Scores are not proof. An operator should always check the footage.</p>
                </div>
              </div>

              <div className="pt-1">
                <Button
                  variant="outline"
                  size="sm"
                  className="w-full text-sm gap-1.5 border-critical/40 text-critical hover:bg-critical/10"
                  onClick={() => {
                    const ev = logViolenceEvidence({
                      source: "CAM-014 Lobby (Simulation)",
                      description: "Simulated alert for testing. No real footage was analysed.",
                      severity: "Critical",
                    });
                    setLiveEvidenceList((prev) => [ev, ...prev]);
                    setActiveTab("evidence");
                    toast.error("🚨 Simulated Violence Triggered & Logged to Vault", {
                      description: `${ev.id} created with SHA-256 seal.`,
                      action: {
                        label: "View in Vault",
                        onClick: () => navigate({ to: "/evidence" }),
                      },
                    });
                  }}
                >
                  <AlertTriangle className="size-3.5" /> Test Simulated Violence Alert
                </Button>
              </div>
            </div>
          </Panel>
        </div>
      </div>
    </>
  );
}
