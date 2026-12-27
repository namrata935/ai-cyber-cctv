export interface IncidentItem {
  type: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  severityScore: number;
  confidence: number;
  description: string;
  camera_id?: string;
  timestamp?: number;
  bbox?: number[];
  object_id?: string;
  /** "model" = the video transformer, "rule" = a hand-written check such as fall detection */
  source?: "model" | "rule";
}

export interface DetectedObject {
  bbox: [number, number, number, number];
  conf: number;
  class: number;
  class_name: string;
}

export interface DetectedPose {
  keypoints: [number, number, number][];
  conf: number;
  num_keypoints: number;
  bbox: [number, number, number, number];
}

export interface ModelMetrics {
  accuracy?: number;
  f1_score?: number;
  precision?: number;
  recall?: number;
  auc_roc?: number;
  normal_recall?: number;
  n?: number;
}

export interface ModelStatus {
  status: "online" | "offline" | "error";
  modelName: string;
  modelPath?: string;
  ready: boolean;
  metrics?: ModelMetrics;
  models?: {
    yolo?: { name: string; ready: boolean; classes: string; device: string };
    pose?: { name: string; ready: boolean; landmarks: number };
    violence?: { name: string; ready: boolean; role: string; device: string };
    incidentEngine?: { ready: boolean; capabilities: string[] };
  };
}

export interface VideoWindow {
  start: number;
  end: number;
  score: number;
}

export interface SceneEvidence {
  keyFrame: number;
  peopleMax: number;
  peopleInvolved: number;
  closeContactFrames: number;
  peakArmMotion: number;
}

/** The engine answered, but could not analyse the input. Not the same as "nothing found". */
export class AnalysisError extends Error {}

export interface PredictionResult {
  status: "success" | "error";
  isThreat: boolean;
  level?: "clear" | "review" | "threat";
  label: "THREAT DETECTED" | "NEEDS REVIEW" | "NORMAL / SECURE";
  threatType: string;
  confidence: number;
  rawScore: number;
  threshold: number;
  severity?: "Critical" | "High" | "Medium" | "Low";
  maxSeverityScore?: number;
  processingTimeMs: number;
  framesProcessed: number;
  sampledFrames: number;
  model: string;
  incidents?: IncidentItem[];
  incidentsCount?: number;
  objects?: DetectedObject[];
  poses?: DetectedPose[];
  annotatedFrame?: string;
  message?: string;
  evidence?: SceneEvidence;
  incidentId?: string;
  evidenceId?: string;
  /** Only for uploaded recordings */
  timeline?: VideoWindow[];
  segments?: VideoWindow[];
  peakWindow?: VideoWindow;
  durationSeconds?: number;
  truncated?: boolean;
}

export interface SingleFrameResult {
  status: "success" | "warning" | "error";
  frameNumber?: number;
  processingTimeMs: number;
  objectsCount: number;
  objects: DetectedObject[];
  posesCount: number;
  poses: DetectedPose[];
  incidents: IncidentItem[];
  hasIncident: boolean;
  annotatedFrame?: string;
  message?: string;
}

const SERVER_URLS = [
  "/api/model",
  "http://127.0.0.1:5005/api/model",
  "http://localhost:5005/api/model",
  "http://127.0.0.1:5006/api/model",
  "http://localhost:5006/api/model",
  "http://127.0.0.1:5007/api/model",
  "http://localhost:5007/api/model",
  "http://127.0.0.1:5008/api/model",
  "http://localhost:5008/api/model",
];

const AI_URLS = [
  "/api/ai",
  "http://127.0.0.1:5005/api/ai",
  "http://localhost:5005/api/ai",
  "http://127.0.0.1:5006/api/ai",
  "http://localhost:5006/api/ai",
  "http://127.0.0.1:5007/api/ai",
  "http://localhost:5007/api/ai",
  "http://127.0.0.1:5008/api/ai",
  "http://localhost:5008/api/ai",
];

export async function checkModelServer(): Promise<ModelStatus> {
  for (const baseUrl of SERVER_URLS) {
    try {
      const res = await fetch(`${baseUrl}/status`, {
        method: "GET",
        signal: AbortSignal.timeout(2000),
      });
      if (res.ok) {
        const data = await res.json();
        return {
          status: "online",
          modelName: data.modelName || "CCTV Threat Multi-Model Suite",
          modelPath: data.modelPath,
          ready: Boolean(data.ready),
          models: data.models,
          metrics: data.metrics,
        };
      }
    } catch {
      // Continue to next URL
    }
  }

  return {
    status: "offline",
    modelName: "CCTV Multi-Detection Suite",
    ready: false,
  };
}

async function postForVerdict(path: string, init: () => RequestInit, timeoutMs: number): Promise<PredictionResult> {
  for (const baseUrl of SERVER_URLS) {
    let res: Response;
    try {
      res = await fetch(`${baseUrl}${path}`, { method: "POST", ...init(), signal: AbortSignal.timeout(timeoutMs) });
    } catch (err) {
      // A timeout means the engine is there but busy, so asking another address would only add load.
      if (err instanceof DOMException && err.name === "TimeoutError") throw new AnalysisError("The AI engine took too long to answer.");
      continue;
    }
    const data = await res.json().catch(() => null);
    if (res.ok && data) return data as PredictionResult;
    if (data?.message) throw new AnalysisError(data.message);
  }
  throw new Error("The AI engine is offline.");
}

export function runModelPrediction(
  frames: string[],
  threshold = 0.5,
  source?: string,
  cameraId?: string,
): Promise<PredictionResult> {
  return postForVerdict(
    "/predict",
    () => ({
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ frames, threshold, source, ...(cameraId ? { cameraId } : {}) }),
    }),
    45000,
  );
}

/** Uploads a whole recording. The engine scans it in 5 second windows and returns a timeline. */
export function analyzeVideoFile(file: File, threshold = 0.5, cameraId?: string): Promise<PredictionResult> {
  return postForVerdict(
    "/analyze-video",
    () => {
      const body = new FormData();
      body.append("video", file);
      body.append("threshold", String(threshold));
      // Which camera recorded it, so the cyber side can correlate it with attacks on that camera.
      if (cameraId) body.append("cameraId", cameraId);
      return { body };
    },
    600000,
  );
}

export async function analyzeLiveFrame(
  frameBase64: string,
  confThreshold = 0.35,
): Promise<SingleFrameResult> {
  for (const baseUrl of AI_URLS) {
    try {
      const res = await fetch(`${baseUrl}/analyze-frame`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ frame: frameBase64, confThreshold }),
        signal: AbortSignal.timeout(5000),
      });

      if (res.ok) {
        return (await res.json()) as SingleFrameResult;
      }
    } catch {
      // Continue to next URL
    }
  }

  throw new Error("Live frame analysis unavailable");
}

export async function resetAiEngine(): Promise<void> {
  for (const baseUrl of AI_URLS) {
    try {
      await fetch(`${baseUrl}/reset`, { method: "POST" });
      return;
    } catch {
      // Continue
    }
  }
}

/**
 * Captures an array of base64 frames (640x480 or native aspect ratio) from a live webcam
 */
/** The violence model judges 16 frames spread over about 5 seconds. */
export const WINDOW_FRAMES = 16;
export const FRAME_INTERVAL_MS = 320;

export async function captureWebcamSequence(
  video: HTMLVideoElement,
  count = WINDOW_FRAMES,
  intervalMs = FRAME_INTERVAL_MS,
  onProgress?: (current: number, total: number) => void,
): Promise<string[]> {
  const canvas = document.createElement("canvas");
  const w = video.videoWidth || 640;
  const h = video.videoHeight || 480;
  canvas.width = Math.min(640, w);
  canvas.height = Math.round(canvas.width * (h / w));
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) throw new Error("Could not initialize canvas context");

  const frames: string[] = [];

  for (let i = 0; i < count; i++) {
    ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
    frames.push(canvas.toDataURL("image/jpeg", 0.85));
    if (onProgress) onProgress(i + 1, count);
    if (i < count - 1) {
      await new Promise((r) => setTimeout(r, intervalMs));
    }
  }

  return frames;
}

/**
 * Samples equidistant frames from an uploaded video file using an in-memory video element.
 */
export async function extractFramesFromVideoElement(
  video: HTMLVideoElement,
  count = 15,
  onProgress?: (current: number, total: number) => void,
): Promise<string[]> {
  const canvas = document.createElement("canvas");
  const w = video.videoWidth || 640;
  const h = video.videoHeight || 480;
  canvas.width = Math.min(640, w);
  canvas.height = Math.round(canvas.width * (h / w));
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) throw new Error("Could not initialize canvas context");

  const duration = video.duration || 1;
  const frames: string[] = [];
  const originalTime = video.currentTime;

  const seekTo = (time: number): Promise<void> =>
    new Promise((resolve) => {
      const handleSeeked = () => {
        video.removeEventListener("seeked", handleSeeked);
        resolve();
      };
      video.addEventListener("seeked", handleSeeked);
      video.currentTime = Math.min(Math.max(0, time), duration);
    });

  try {
    for (let i = 0; i < count; i++) {
      const targetTime = ((i + 0.5) / count) * duration;
      await seekTo(targetTime);
      ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
      frames.push(canvas.toDataURL("image/jpeg", 0.85));
      if (onProgress) onProgress(i + 1, count);
    }
  } finally {
    video.currentTime = originalTime;
  }

  return frames;
}
