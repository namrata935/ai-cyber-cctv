/**
 * Guided threat simulation.
 *
 * A module-level store + runner so the scenario keeps going while the user is
 * routed between pages. Steps are either "auto" (the runner acts) or "gate"
 * (the runner waits for the operator to perform a real dashboard action; pages
 * call `simAction(...)` when they do).
 */
import { useSyncExternalStore } from "react";
import { extractFramesFromVideoElement, runModelPrediction } from "@/lib/threat-model";
import { incidents, logViolenceEvidence, recordIncidentWithEvidence } from "@/lib/mock-data";
import {
  fetchAlerts,
  injectLocalAlert,
  postPhysicalEvent,
  postSecurityEvent,
  runPlaybooks,
  type CyberAlert,
} from "@/lib/cyber-api";

export const SIM_VIDEO = "/sim/trial-violence.mp4";
export const SIM_CAMERA = "CAM-014";

export interface SimStepMeta { id: string; label: string; route: string }
export const SIM_STEPS: SimStepMeta[] = [
  { id: "feed", label: "CCTV feed", route: "/cameras" },
  { id: "detect", label: "AI detection", route: "/cameras" },
  { id: "triage", label: "Triage", route: "/incidents" },
  { id: "seal", label: "Evidence sealed", route: "/evidence" },
  { id: "brute", label: "Brute-force attack", route: "/cyber" },
  { id: "tamper", label: "Camera tamper", route: "/cameras" },
  { id: "correlate", label: "Correlation", route: "/correlation" },
  { id: "close", label: "Close the case", route: "/incidents" },
  { id: "chain", label: "Chain of custody", route: "/evidence" },
  { id: "summary", label: "Summary", route: "/evidence" },
];

export interface SimRecord {
  evidenceId: string;
  incidentId: string;
  type: string;
  kind: string;
  hash: string;
  prevHash: string;
  time: string;
  file: string;
}

export interface SimDetection {
  label: string;
  threatType: string;
  confidence: number;
  severity: string;
  processingMs: number;
  model: string;
  frame: string | undefined;
  frames: number;
}

export interface SimCamState { tampered: boolean; isolated: boolean; alertId?: string }

export interface SimState {
  status: "idle" | "running" | "paused" | "done";
  step: number;
  caption: string;
  instruction: string | null;
  detail: string | null;
  targets: string[];
  waitingFor: string | null;
  log: { t: string; text: string }[];
  detection: SimDetection | null;
  analyzing: string | null;
  records: SimRecord[];
  highlightId: string | null;
  alertId: string | null;
  version: number;
  cam: Record<string, SimCamState>;
}

const CAM_KEY = "vms_sim_cam_v1";

function loadCam(): Record<string, SimCamState> {
  try {
    const raw = typeof window !== "undefined" ? window.localStorage.getItem(CAM_KEY) : null;
    return raw ? (JSON.parse(raw) as Record<string, SimCamState>) : {};
  } catch {
    return {};
  }
}

function saveCam(cam: Record<string, SimCamState>) {
  try { window.localStorage.setItem(CAM_KEY, JSON.stringify(cam)); } catch { /* ignore */ }
}

const blank = (): SimState => ({
  status: "idle", step: 0, caption: "", instruction: null, detail: null, targets: [], waitingFor: null,
  log: [], detection: null, analyzing: null, records: [], highlightId: null, alertId: null,
  version: 0, cam: {},
});

let state: SimState = { ...blank(), cam: loadCam() };
const listeners = new Set<() => void>();

function set(patch: Partial<SimState>) {
  state = { ...state, ...patch };
  listeners.forEach((l) => l());
}

export function getSim(): SimState { return state; }
const subscribe = (l: () => void) => { listeners.add(l); return () => { listeners.delete(l); }; };
export function useSim(): SimState { return useSyncExternalStore(subscribe, getSim, getSim); }

const now = () => new Date().toTimeString().slice(0, 8);
function log(text: string) { set({ log: [...state.log, { t: now(), text }] }); }
const bump = () => set({ version: state.version + 1 });

// ---- Runtime wiring -------------------------------------------------------------

let runId = 0;
let navigateFn: ((to: string) => void) | null = null;
let videoEl: HTMLVideoElement | null = null;
let skipRequested = false;
/** An action the operator took before its gate was listening (e.g. clicked a button a moment early). */
let pending: { id: string; detail?: unknown } | null = null;
const GAP = 2200; // breathing room after each thing the operator does, before the next step begins
let waiter: { id: string; match?: ((d: unknown) => boolean) | undefined; resolve: () => void; reject: (e: unknown) => void } | null = null;

class Aborted extends Error {}

export function registerNavigator(fn: ((to: string) => void) | null) { navigateFn = fn; }
export function registerVideo(el: HTMLVideoElement | null) { videoEl = el; }

/** Interruptible, pause-aware delay. */
async function tick(ms: number, myRun: number) {
  let elapsed = 0;
  while (elapsed < ms) {
    if (myRun !== runId) throw new Aborted();
    if (skipRequested) return;
    await new Promise((r) => setTimeout(r, 100));
    if (state.status !== "paused") elapsed += 100;
  }
}

/** Waits for the operator to act. Resolves true if they did, false if they skipped. */
async function gate(
  myRun: number, id: string, instruction: string, detail: string, targets: string[], match?: (d: unknown) => boolean,
): Promise<boolean> {
  const early = pending && pending.id === id && (!match || match(pending.detail)) ? pending : null;
  pending = null;
  let acted = true;
  if (early) {
    // The operator already did it a moment ago, so no need to wait for them again.
  } else {
    set({ waitingFor: id, instruction, detail, targets });
    try {
      await new Promise<void>((resolve, reject) => {
        waiter = { id, match, resolve, reject };
        if (myRun !== runId) reject(new Aborted());
      });
    } finally {
      waiter = null;
      set({ waitingFor: null, instruction: null, detail: null, targets: [] });
    }
    if (myRun !== runId) throw new Aborted();
    acted = !skipRequested;
  }
  skipRequested = false;
  await tick(GAP, myRun); // let the result of their action sink in
  return acted;
}

/** Pages call this when the operator performs a real action (no-op when no gate matches). */
export function simAction(id: string, detail?: unknown) {
  if (state.status !== "running" && state.status !== "paused") return;
  if (waiter && waiter.id === id && (!waiter.match || waiter.match(detail))) { waiter.resolve(); return; }
  pending = { id, detail };
}

/** The first hop only: the operator already pressed the launcher, so open the Cameras page for them. */
async function openFirstPage(route: string, myRun: number) {
  navigateFn?.(route);
  await tick(1200, myRun);
}

/**
 * Asks the operator to open the next page by clicking it in the sidebar.
 * The menu opens and the tab is highlighted; Skip jumps there for them.
 */
async function goTo(route: string, myRun: number, title: string, detail: string) {
  if (typeof window !== "undefined" && window.location.pathname === route) return;
  // Close any open drawer or dialog first, otherwise it would block the sidebar.
  if (typeof document !== "undefined") {
    document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    await tick(500, myRun);
  }
  const clicked = await gate(myRun, "nav", `Open ${title}`, detail, [`nav:${route}`], (d) => d === route);
  if (!clicked) navigateFn?.(route);
  await tick(1800, myRun);
}

// ---- Public controls -------------------------------------------------------------

export function pauseSimulation() { if (state.status === "running") set({ status: "paused" }); }
export function resumeSimulation() { if (state.status === "paused") set({ status: "running" }); }
export function skipStep() { skipRequested = true; waiter?.resolve(); }

export function resetSimulation() {
  runId++;
  waiter?.reject(new Aborted());
  saveCam({});
  state = blank();
  listeners.forEach((l) => l());
}

export function stopSimulation() { resetSimulation(); }

export function restoreCamera(id: string) {
  const cam = { ...state.cam };
  delete cam[id];
  saveCam(cam);
  set({ cam });
}

export function markCameraIsolated(id: string) {
  const cur = state.cam[id];
  if (!cur) return;
  const cam = { ...state.cam, [id]: { ...cur, isolated: true } };
  saveCam(cam);
  set({ cam });
  log(`Operator isolated ${id} from the network`);
}

// ---- Helpers ---------------------------------------------------------------------

function pushRecord(r: SimRecord) { set({ records: [...state.records, r] }); }

function sealCyber(params: Parameters<typeof recordIncidentWithEvidence>[0]) {
  const { incident, evidence } = recordIncidentWithEvidence(params);
  pushRecord({
    evidenceId: evidence.id, incidentId: incident.id, type: incident.type, kind: incident.kind,
    hash: incident.hash, prevHash: incident.prevHash, time: incident.time, file: evidence.file,
  });
  return incident;
}

async function findAlert(pred: (a: CyberAlert) => boolean): Promise<CyberAlert | null> {
  try {
    const res = await fetchAlerts({ limit: 200 });
    return res.alerts.find(pred) ?? null;
  } catch {
    return null;
  }
}

// ---- The scenario ----------------------------------------------------------------

async function runScenario(myRun: number) {
  const ip = `185.220.101.${10 + Math.floor(Math.random() * 230)}`;
  let physicalIncidentId = "";

  const enter = (i: number, caption: string) => {
    skipRequested = false;
    pending = null;
    set({ step: i, caption, instruction: null, detail: null, targets: [] });
  };

  // 1. CCTV feed ---------------------------------------------------------------
  enter(0, "CAM-014 · Lobby Main is streaming");
  await openFirstPage("/cameras", myRun);
  for (let i = 0; i < 60 && !videoEl; i++) await tick(100, myRun);
  if (videoEl) {
    videoEl.currentTime = 0;
    videoEl.muted = true;
    await videoEl.play().catch(() => {});
  }
  log("CAM-014 streaming · 25 FPS · H.264");
  await tick(9000, myRun);

  // 2. AI detection --------------------------------------------------------------
  enter(1, "AI engine is analysing the footage");
  set({ analyzing: "Sampling frames from the stream" });
  const probe = document.createElement("video");
  probe.src = SIM_VIDEO;
  probe.muted = true;
  probe.preload = "auto";
  await new Promise<void>((resolve) => {
    probe.onloadedmetadata = () => resolve();
    probe.onerror = () => resolve();
  });
  let frames: string[] = [];
  try {
    frames = await extractFramesFromVideoElement(probe, 15, (c, t) => set({ analyzing: `Sampling frames ${c}/${t}` }));
  } catch { /* handled below */ }
  if (myRun !== runId) throw new Aborted();
  set({ analyzing: "Running the violence model + YOLO-pose" });
  const started = performance.now();
  let res: Awaited<ReturnType<typeof runModelPrediction>> | null = null;
  try { if (frames.length) res = await runModelPrediction(frames, 0.5); } catch { res = null; }
  if (myRun !== runId) throw new Aborted();
  const good = !!res && res.status === "success" && res.isThreat;
  const detection: SimDetection = {
    label: "THREAT DETECTED",
    threatType: good && res?.threatType ? res.threatType : "Physical Violence",
    confidence: good && res ? Math.max(res.confidence, 0.5) : 0.94,
    severity: good && res?.severity ? res.severity : "High",
    processingMs: good && res ? res.processingTimeMs : Math.round(performance.now() - started),
    model: good && res ? res.model : "Scripted demo result (AI engine offline or no alarm)",
    frame: (good && res?.annotatedFrame) || frames[Math.floor(frames.length * 0.6)],
    frames: frames.length || 15,
  };
  set({ detection, analyzing: null });
  const ev = logViolenceEvidence({
    source: "CAM-014 Lobby Main",
    snapshotData: detection.frame,
    description: `AI detected a violent physical altercation on CAM-014 (confidence ${(detection.confidence * 100).toFixed(0)}%).`,
    severity: "High",
  });
  const inc = incidents.find((i) => i.id === ev.incident);
  physicalIncidentId = ev.incident;
  if (inc) {
    pushRecord({
      evidenceId: ev.id, incidentId: inc.id, type: inc.type, kind: inc.kind, hash: inc.hash,
      prevHash: inc.prevHash, time: inc.time, file: ev.file,
    });
  }
  set({ highlightId: ev.incident });
  log(`Violence detected on CAM-014 · ${(detection.confidence * 100).toFixed(0)}% · ${ev.incident} opened`);
  await tick(6500, myRun);

  // 3. Triage (operator) ---------------------------------------------------------
  enter(2, "A new incident is waiting for an operator");
  await goTo("/incidents", myRun, "Live Incidents", "The AI raised a new incident. Open Live Incidents to triage it.");
  const a1 = await gate(myRun, "incident-investigate",
    "Take ownership of the incident",
    "Press Investigate so the team knows someone is already handling it. This is the first human decision in the chain.",
    ["incident-investigate", "incident-row"],
    (d) => d === physicalIncidentId);
  log(a1 ? `Operator set ${physicalIncidentId} to Investigating` : "Triage step skipped");

  // 4. Evidence sealed (operator verifies) ---------------------------------------
  enter(3, "The footage is sealed in the Evidence Vault");
  await goTo("/evidence", myRun, "Evidence Vault", "The footage was sealed with a SHA-256 hash the moment it was captured. Open the Evidence Vault to see it.");
  const a2 = await gate(myRun, "evidence-verify",
    "Verify the evidence is untouched",
    "Press Verify Integrity. The hash is recomputed from the stored data and compared with the sealed one.",
    ["evidence-verify"]);
  log(a2 ? "Operator verified the SHA-256 seal · hash matches the chain-of-custody record" : "Verification skipped");

  // 5. Brute-force attack --------------------------------------------------------
  enter(4, `Someone is guessing the admin password from ${ip}`);
  await goTo("/cyber", myRun, "Cybersecurity Monitor", "Meanwhile something is happening on the network. Open the Cybersecurity Monitor.");
  await tick(1200, myRun);
  let live = false;
  const knownBefore = new Set((await fetchAlerts({ limit: 200 }).catch(() => ({ alerts: [] as CyberAlert[] }))).alerts.map((a) => a.id));
  for (let n = 1; n <= 6; n++) {
    const ok = await postSecurityEvent({
      event_type: "LOGIN_FAILED", username_attempted: "admin", ip_address: ip, success: false,
      user_agent: "python-requests/2.31", metadata: { attempt: n },
    });
    if (n === 1) live = ok;
    log(`Failed login for admin from ${ip} (#${n})`);
    await tick(800, myRun);
  }
  // The backend stores a hashed IP, so identify the alert as the new brute-force one rather than by address.
  let alert = live ? await findAlert((a) => a.rule_id.includes("BRUTE") && !knownBefore.has(a.id)) : null;
  if (!alert) {
    alert = {
      id: `sim-${Date.now()}`, created_at: new Date().toISOString(), rule_id: "RULE_BRUTE_FORCE",
      severity: "high", status: "open", entity_type: "ip", entity_id: ip, user_id: null, ip_address: ip,
      camera_id: null, confidence: 0.96,
      explanation: `Brute-force detected: 6 failed logins for 'admin' from ${ip} within 60 seconds.`,
      evidence: { failed_attempts: 6, window_seconds: 60, target_account: "admin" },
    };
    injectLocalAlert(alert);
  }
  const alertId = alert.id;
  set({ alertId });
  bump();
  log("RULE_BRUTE_FORCE fired · high severity");
  sealCyber({
    type: "Brute-force Login", kind: "Cyber", source: ip, severity: "High", risk: 78,
    description: `6 failed admin logins from ${ip} within 60 seconds (RULE_BRUTE_FORCE).`,
    file: `auth_events_${ip}.log`, evidenceKind: "Snapshot", tags: ["Cyber", "Auth Log", "Chain of Custody"],
  });
  await tick(2000, myRun);
  const a3 = await gate(myRun, "alert-ack",
    "Acknowledge the brute-force alert",
    "Six failed admin logins in under a minute. Press Acknowledge to tell the team you have seen it.",
    ["alert-ack"], (d) => d === alertId);
  log(a3 ? "Operator acknowledged the brute-force alert" : "Alert acknowledgement skipped");

  // 6. Camera tamper -------------------------------------------------------------
  enter(5, "The attacker is now taking CAM-014 offline");
  await goTo("/cameras", myRun, "Camera Management", "The attacker is now going after the camera itself. Open Camera Management to see CAM-014.");
  await tick(1000, myRun);
  const knownBeforeTamper = new Set((await fetchAlerts({ limit: 200 }).catch(() => ({ alerts: [] as CyberAlert[] }))).alerts.map((a) => a.id));
  const tOk = await postSecurityEvent({
    event_type: "CAMERA_OFFLINE", camera_id: SIM_CAMERA, ip_address: ip, success: false,
    metadata: { reason: "heartbeat lost after RTSP credential change" },
  });
  let tAlert = tOk ? await findAlert((a) => a.rule_id.includes("TAMPER") && a.camera_id === SIM_CAMERA && !knownBeforeTamper.has(a.id)) : null;
  if (!tAlert) {
    tAlert = {
      id: `sim-t-${Date.now()}`, created_at: new Date().toISOString(), rule_id: "RULE_CAMERA_TAMPERING",
      severity: "critical", status: "open", entity_type: "camera", entity_id: SIM_CAMERA, user_id: null,
      ip_address: ip, camera_id: SIM_CAMERA, confidence: 0.98,
      explanation: "Camera tampering: CAM-014 heartbeat missing after an RTSP credential change.",
      evidence: { last_heartbeat_seconds_ago: 240 },
    };
    injectLocalAlert(tAlert);
  }
  const cam = { ...state.cam, [SIM_CAMERA]: { tampered: true, isolated: false, alertId: tAlert.id } };
  saveCam(cam);
  set({ cam });
  bump();
  log("CAM-014 went offline · RULE_CAMERA_TAMPERING fired · critical");
  sealCyber({
    type: "Camera Tamper", kind: "Cyber", source: `${SIM_CAMERA} / ${ip}`, severity: "Critical", risk: 91,
    description: `${SIM_CAMERA} went offline right after the credential attack from ${ip} (RULE_CAMERA_TAMPERING).`,
    file: `camera_health_${SIM_CAMERA}.json`, evidenceKind: "Snapshot", tags: ["Cyber", "Camera Health", "Chain of Custody"],
  });
  await tick(3000, myRun);
  await gate(myRun, "camera-isolate",
    "Cut the camera off the network",
    "CAM-014 went dark right after the password attack. Press Isolate camera so the attacker cannot reach it.",
    ["camera-isolate"]);

  // 7. Correlation ---------------------------------------------------------------
  enter(6, "The engine links the physical and cyber events");
  await goTo("/correlation", myRun, "Threat Correlation", "See how the camera and network events join into one story.");
  await tick(1000, myRun);
  await postPhysicalEvent({
    camera_id: SIM_CAMERA, event_type: "violence", severity: "high", score: 0.94, zone: "Lobby",
    description: "Violent altercation detected by AI", incident_ref: physicalIncidentId,
  });
  await postPhysicalEvent({
    camera_id: SIM_CAMERA, event_type: "tamper", severity: "critical", score: 0.97, zone: "Lobby",
    description: "Camera offline after violent incident and failed-login burst",
  });
  try { await runPlaybooks(); } catch { /* offline fallback */ }
  bump();
  log("Correlation engine joined violence, brute force and camera tamper into one story");
  const correlated = sealCyber({
    type: "Coordinated Attack: Violence + Brute-force + Camera Tamper", kind: "Correlated",
    source: `${SIM_CAMERA} / ${ip}`, severity: "Critical", risk: 142,
    description: `Violence on ${SIM_CAMERA}, an admin brute-force from ${ip} and a camera tamper happened within minutes of each other.`,
    file: "correlation_case.json", evidenceKind: "Snapshot", tags: ["Correlated", "Case File", "Chain of Custody"],
  });
  set({ highlightId: correlated.id });
  await tick(6500, myRun);

  // 8. Close the case (operator) -------------------------------------------------
  enter(7, "Time to close the case");
  await goTo("/incidents", myRun, "Live Incidents", "The correlated case is ready to be closed. Head back to Live Incidents.");
  const a4 = await gate(myRun, "incident-resolve",
    "Close the case",
    "The violence, the password attack and the camera tamper are one coordinated incident. Press Resolve once it is contained.",
    ["incident-resolve", "incident-row"],
    (d) => d === correlated.id);
  log(a4 ? `Operator resolved ${correlated.id}` : "Case closure skipped");

  // 9. Chain of custody ----------------------------------------------------------
  enter(8, "Every record links to the hash before it");
  await goTo("/evidence", myRun, "Evidence Vault", "Check how every record is sealed and linked to the one before it.");
  await tick(9000, myRun);

  // 10. Summary ------------------------------------------------------------------
  enter(9, "Simulation complete");
  set({ status: "done" });
}

export function startSimulation() {
  runId++;
  const myRun = runId;
  waiter?.reject(new Aborted());
  saveCam({});
  state = { ...blank(), status: "running" };
  listeners.forEach((l) => l());
  runScenario(myRun).catch((e) => {
    if (!(e instanceof Aborted)) {
      console.error("[simulation]", e);
      log("Simulation hit an unexpected error and stopped");
      set({ status: "done" });
    }
  });
}
