import { computeIncidentHashSync } from "./incident-crypto";

// DEMO DATA — all values are static and simulated.
export type Severity = "Low" | "Medium" | "High" | "Critical";
export type EventKind = "Physical" | "Cyber" | "Correlated";

export const riskLevel = (score: number): Severity =>
  score >= 100 ? "Critical" : score >= 70 ? "High" : score >= 35 ? "Medium" : "Low";

const at = <T,>(a: readonly T[], i: number): T => a[((i % a.length) + a.length) % a.length]!;

export const CORRELATION_WINDOW_SECONDS = 60;
export const CORRELATION_MULTIPLIER = 1.5;
/** Combined risk: sum of both scores, multiplied by 1.5 when events fall within 60s. */
export const correlatedRisk = (physical: number, cyber: number, deltaSeconds: number) =>
  Math.round((physical + cyber) * (Math.abs(deltaSeconds) <= CORRELATION_WINDOW_SECONDS ? CORRELATION_MULTIPLIER : 1));

export interface Incident {
  id: string; time: string; type: string; kind: EventKind; source: string;
  severity: Severity; risk: number; status: "Open" | "Investigating" | "Resolved"; description: string;
  hash: string;
  prevHash: string;
  signature: string;
  evidenceRef?: string | undefined;
  tampered?: boolean | undefined;
}

const STORAGE_KEY_INCIDENTS = "vms_persisted_incidents_v1";
const STORAGE_KEY_EVIDENCE = "vms_persisted_evidence_v1";

function getLocalStorageItem(key: string): string | null {
  if (typeof window !== "undefined" && window.localStorage) {
    try {
      return window.localStorage.getItem(key);
    } catch {
      return null;
    }
  }
  return null;
}

function setLocalStorageItem(key: string, value: string): void {
  if (typeof window !== "undefined" && window.localStorage) {
    try {
      window.localStorage.setItem(key, value);
    } catch {
      // Ignore quota errors if storage full
    }
  }
}

const types: [string, EventKind, string][] = [
  ["Violence Detected", "Physical", "CAM-014 Lobby"],
  ["Brute-force Login", "Cyber", "10.0.4.22"],
  ["Perimeter Breach + Camera Tamper", "Correlated", "CAM-007 / 185.220.101.4"],
  ["Loitering", "Physical", "CAM-003 Parking B"],
  ["Port Scan", "Cyber", "45.155.205.9"],
  ["Unauthorized API Request", "Cyber", "api-gw-01"],
  ["Stream Hijack Attempt", "Correlated", "CAM-021 / 91.240.118.2"],
  ["Tailgating", "Physical", "CAM-011 Server Room"],
  ["Firmware Tamper", "Cyber", "CAM-019"],
  ["Crowd Formation", "Physical", "CAM-002 Gate 1"],
];
const risks = [92, 64, 138, 28, 55, 47, 112, 74, 81, 33];
const statuses: Incident["status"][] = ["Open", "Investigating", "Resolved"];

let runningPrevHash = "0000000000000000000000000000000000000000000000000000000000000000";

export const defaultIncidents: Incident[] = Array.from({ length: 24 }, (_, i) => {
  const [type, kind, source] = at(types, i);
  const risk = Math.max(12, at(risks, i) - Math.floor(i / 10) * 9);
  const m = 59 - i * 2;
  const id = `INC-${(2041 - i).toString()}`;
  const time = `2026-11-01 ${String(16 - Math.floor(i / 6)).padStart(2, "0")}:${String(((m % 60) + 60) % 60).padStart(2, "0")}:${String((i * 17) % 60).padStart(2, "0")}`;
  const severity = riskLevel(risk);
  const description = `${type} reported from ${source}. Automated triage assigned risk score ${risk}.`;
  
  const prevHash = runningPrevHash;
  const hash = computeIncidentHashSync({ id, time, type, source, severity, description, prevHash });
  runningPrevHash = hash;

  return {
    id,
    time,
    type,
    kind,
    source,
    risk,
    severity,
    status: at(statuses, i),
    description,
    hash,
    prevHash,
    signature: `ED25519-SIG-${hash.slice(0, 16)}...${hash.slice(-8)}`,
    evidenceRef: i < 10 ? `EV-${3381 - i}` : undefined,
    tampered: false,
  };
});

function initPersistedIncidents(): Incident[] {
  const stored = getLocalStorageItem(STORAGE_KEY_INCIDENTS);
  if (stored) {
    try {
      const parsed = JSON.parse(stored);
      if (Array.isArray(parsed) && parsed.length > 0) {
        return parsed;
      }
    } catch {
      // fallback
    }
  }
  return [...defaultIncidents];
}

export const incidents: Incident[] = initPersistedIncidents();

export interface Camera { id: string; name: string; location: string; online: boolean; source: "Webcam" | "RTSP"; fps: number }
export const cameras: Camera[] = [
  ["Lobby Main", "Building A · Ground"], ["Gate 1", "North Perimeter"], ["Parking B", "Level -1"],
  ["Server Room", "Building A · L3"], ["Loading Dock", "East Wing"], ["Corridor 4", "Building B · L2"],
  ["Perimeter West", "Fence Line"], ["Reception", "Building B · Ground"],
].map(([name = "", location = ""], i) => ({
  id: `CAM-${String(at([14, 2, 3, 11, 5, 21, 7, 19], i)).padStart(3, "0")}`,
  name, location, online: i !== 4 && i !== 6, source: i % 3 === 0 ? "Webcam" : "RTSP", fps: at([30, 25, 24, 30, 0, 25, 0, 30], i),
}));

export const threatDistribution = [
  { name: "Violence", value: 18 }, { name: "Intrusion", value: 26 }, { name: "Brute-force", value: 31 },
  { name: "Port scan", value: 14 }, { name: "Tamper", value: 11 },
];

export const hourly = Array.from({ length: 12 }, (_, i) => ({
  t: `${String(i * 2).padStart(2, "0")}:00`,
  physical: [4, 3, 2, 2, 5, 9, 12, 10, 8, 11, 7, 5][i],
  cyber: [7, 9, 12, 6, 4, 6, 8, 14, 11, 9, 13, 10][i],
}));

export const trends = {
  daily: hourly.map((h, i) => ({ label: h.t, incidents: h.physical! + h.cyber!, risk: 30 + ((i * 13) % 60), physical: h.physical!, cyber: h.cyber! })),
  weekly: ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].map((d, i) => ({
    label: d, incidents: [62, 71, 58, 84, 96, 44, 39][i], risk: [48, 55, 51, 68, 79, 42, 36][i],
    physical: [28, 30, 22, 35, 41, 20, 18][i], cyber: [34, 41, 36, 49, 55, 24, 21][i],
  })),
  monthly: ["Jun", "Jul", "Aug", "Sep", "Oct", "Nov"].map((d, i) => ({
    label: d, incidents: [310, 342, 298, 401, 455, 120][i], risk: [44, 49, 46, 58, 66, 61][i],
    physical: [140, 150, 128, 170, 192, 51][i], cyber: [170, 192, 170, 231, 263, 69][i],
  })),
};

export const severityDist = [
  { name: "Low", value: 42 }, { name: "Medium", value: 31 }, { name: "High", value: 19 }, { name: "Critical", value: 8 },
];

export const cameraStats = cameras.map((c, i) => ({ camera: c.id, events: at([34, 21, 18, 27, 4, 15, 9, 22], i) }));

export const cyberKpis = [
  { label: "Failed Logins", value: 1284, delta: "+12%" },
  { label: "Unauthorized API", value: 327, delta: "+4%" },
  { label: "Suspicious Traffic", value: 89, delta: "-7%" },
  { label: "Port Scans", value: 46, delta: "+21%" },
  { label: "Camera Compromise", value: 3, delta: "+1" },
];

export const cyberEvents = Array.from({ length: 14 }, (_, i) => {
  const ev = at(["Failed SSH login", "Unauthorized API call", "Port scan 1-1024", "RTSP auth bypass attempt", "Anomalous egress traffic", "Firmware hash mismatch", "Credential stuffing"], i);
  const sev: Severity[] = ["Medium", "High", "Medium", "Critical", "High", "Critical", "High"];
  return {
    time: `16:${String(58 - i * 3).padStart(2, "0")}:${String((i * 23) % 60).padStart(2, "0")}`,
    event: ev!, ip: at(["185.220.101.4", "45.155.205.9", "10.0.4.22", "91.240.118.2", "203.0.113.77", "198.51.100.12", "172.16.9.40"], i),
    severity: at(sev, i), status: i % 3 === 0 ? "Blocked" : i % 3 === 1 ? "Monitoring" : "Mitigated",
  };
});

export const terminalLines = [
  "[IDS] SYN scan detected from 45.155.205.9 → 10.0.2.0/24",
  "[AUTH] 14 failed logins for user 'admin' from 185.220.101.4",
  "[FW] DROP tcp 91.240.118.2:51122 → CAM-021:554",
  "[API] 401 POST /v1/cameras/CAM-019/firmware",
  "[NET] Egress spike 48 MB/s from CAM-007",
  "[CORR] CAM-007 tamper + intrusion within 23s → x1.5",
  "[AUTH] MFA challenge passed for j.mehta",
  "[IDS] Suspicious user-agent 'masscan/1.3'",
  "[FW] Geo-block applied: AS208843",
  "[HASH] Evidence EV-3381 SHA-256 verified",
];

export const correlationPairs = [
  { id: "COR-118", physical: { event: "Perimeter breach", cam: "CAM-007", t: "16:41:02", score: 48 }, cyber: { event: "Camera tamper / RTSP takeover", ip: "185.220.101.4", t: "16:41:25", score: 44 }, delta: 23 },
  { id: "COR-117", physical: { event: "Tailgating", cam: "CAM-011", t: "16:12:40", score: 30 }, cyber: { event: "Badge DB brute-force", ip: "10.0.4.22", t: "16:13:31", score: 26 }, delta: 51 },
  { id: "COR-116", physical: { event: "Loitering", cam: "CAM-003", t: "15:58:10", score: 14 }, cyber: { event: "Port scan", ip: "45.155.205.9", t: "16:00:02", score: 18 }, delta: 112 },
  { id: "COR-115", physical: { event: "Violence", cam: "CAM-014", t: "15:30:05", score: 60 }, cyber: { event: "Stream hijack", ip: "91.240.118.2", t: "15:30:47", score: 38 }, delta: 42 },
];

export const riskProgression = [
  { t: "-60s", risk: 0 }, { t: "-45s", risk: 12 }, { t: "-30s", risk: 48 }, { t: "-23s", risk: 48 },
  { t: "-15s", risk: 92 }, { t: "-5s", risk: 120 }, { t: "0s", risk: 138 },
];

const hex = (seed: number) => {
  let s = "", x = seed * 2654435761;
  for (let i = 0; i < 64; i++) { x = (x * 1103515245 + 12345) & 0x7fffffff; s += (x % 16).toString(16); }
  return s;
};
export interface EvidenceItem {
  id: string;
  incident: string;
  file: string;
  kind: "Snapshot" | "Video";
  time: string;
  hash: string;
  verified: boolean;
  snapshotData?: string | undefined;
  tags?: string[] | undefined;
}

export const defaultEvidence: EvidenceItem[] = Array.from({ length: 10 }, (_, i) => ({
  id: `EV-${3381 - i}`, incident: at(defaultIncidents, i).id,
  file: i % 2 ? `${(at(defaultIncidents, i).source.split(" ")[0] ?? "cam").toLowerCase()}_snapshot_${i}.jpg` : `clip_${at(defaultIncidents, i).id.toLowerCase()}.mp4`,
  kind: (i % 2 ? "Snapshot" : "Video") as "Snapshot" | "Video",
  time: at(defaultIncidents, i).time, hash: hex(i + 7), verified: i % 4 !== 3,
}));

function initPersistedEvidence(): EvidenceItem[] {
  const stored = getLocalStorageItem(STORAGE_KEY_EVIDENCE);
  if (stored) {
    try {
      const parsed = JSON.parse(stored);
      if (Array.isArray(parsed) && parsed.length > 0) {
        return parsed;
      }
    } catch {
      // fallback
    }
  }
  return [...defaultEvidence];
}

export const evidence: EvidenceItem[] = initPersistedEvidence();

export function saveIncidents(items: Incident[]) {
  setLocalStorageItem(STORAGE_KEY_INCIDENTS, JSON.stringify(items));
}

export function saveEvidence(items: EvidenceItem[]) {
  setLocalStorageItem(STORAGE_KEY_EVIDENCE, JSON.stringify(items));
}

export function resetToFactoryDefaults() {
  if (typeof window !== "undefined" && window.localStorage) {
    try {
      window.localStorage.removeItem(STORAGE_KEY_INCIDENTS);
      window.localStorage.removeItem(STORAGE_KEY_EVIDENCE);
    } catch {}
  }
  incidents.length = 0;
  incidents.push(...defaultIncidents);
  evidence.length = 0;
  evidence.push(...defaultEvidence);
  evidenceListeners.forEach((fn) => fn([...evidence]));
}

// Global subscription for real-time evidence updates
type EvidenceListener = (items: EvidenceItem[]) => void;
const evidenceListeners = new Set<EvidenceListener>();

export const subscribeEvidence = (listener: EvidenceListener) => {
  evidenceListeners.add(listener);
  return () => {
    evidenceListeners.delete(listener);
  };
};

export function logViolenceEvidence(params: {
  incidentId?: string | undefined;
  source?: string | undefined;
  snapshotData?: string | undefined;
  description?: string | undefined;
  severity?: Severity | undefined;
  hash?: string | undefined;
}): EvidenceItem {
  const incId = params.incidentId || `INC-${2042 + evidence.length}`;
  const now = new Date();
  const timeStr = `${now.toISOString().slice(0, 10)} ${now.toTimeString().slice(0, 8)}`;
  const id = `EV-${3382 + evidence.length}`;
  const file = `cam_violence_snapshot_${Date.now().toString().slice(-4)}.jpg`;
  
  // Calculate SHA-256 hash or deterministic fallback
  const computedHash =
    params.hash ||
    computeIncidentHashSync({
      id: incId,
      time: timeStr,
      type: "Physical Violence Detected",
      source: params.source || "CAM-014 Lobby",
      severity: params.severity || "Critical",
      description: params.description || "Automated AI detection identified violent struggle or physical altercation.",
      prevHash: incidents[0]?.hash || "0000000000000000000000000000000000000000000000000000000000000000",
    });

  const newEvidence: EvidenceItem = {
    id,
    incident: incId,
    file,
    kind: "Snapshot",
    time: timeStr,
    hash: computedHash,
    verified: true,
    snapshotData: params.snapshotData,
    tags: ["AI Detection", "Violence Alert", "Chain of Custody"],
  };

  evidence.unshift(newEvidence);
  saveEvidence(evidence);

  // Synchronize with incidents feed
  const existingInc = incidents.find((i) => i.id === incId);
  if (!existingInc) {
    const prevHash = incidents[0]?.hash || "0000000000000000000000000000000000000000000000000000000000000000";
    const newInc: Incident = {
      id: incId,
      time: timeStr,
      type: "Physical Violence Detected",
      kind: "Physical",
      source: params.source || "CAM-014 Lobby",
      risk: 96,
      severity: params.severity || "Critical",
      status: "Open",
      description: params.description || "Automated AI detection identified violent struggle or physical altercation.",
      hash: computedHash,
      prevHash,
      signature: `ED25519-SIG-${computedHash.slice(0, 16)}...${computedHash.slice(-8)}`,
      evidenceRef: id,
      tampered: false,
    };
    incidents.unshift(newInc);
    saveIncidents(incidents);
  }

  // Also sync to local SQLite vms_security.db via model_server if online
  if (typeof window !== "undefined") {
    fetch("http://localhost:5005/api/db/evidence", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(newEvidence),
    }).catch(() => {});

    if (!existingInc) {
      fetch("http://localhost:5005/api/db/incidents", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(incidents[0]),
      }).catch(() => {});
    }
  }

  // Notify active listeners
  evidenceListeners.forEach((fn) => fn([...evidence]));

  return newEvidence;
}

/**
 * Seals a new incident plus a linked evidence row into the hash chain
 * (used by the guided threat simulation for physical, cyber and correlated events).
 */
export function recordIncidentWithEvidence(params: {
  idPrefix?: string;
  type: string;
  kind: EventKind;
  source: string;
  severity: Severity;
  risk: number;
  description: string;
  file: string;
  evidenceKind: EvidenceItem["kind"];
  tags: string[];
  snapshotData?: string | undefined;
}): { incident: Incident; evidence: EvidenceItem } {
  const now = new Date();
  const timeStr = `${now.toISOString().slice(0, 10)} ${now.toTimeString().slice(0, 8)}`;
  const incId = `${params.idPrefix ?? "INC"}-${Date.now().toString().slice(-5)}`;
  const evId = `EV-${3382 + evidence.length}`;
  const prevHash = incidents[0]?.hash || "0".repeat(64);
  const hash = computeIncidentHashSync({
    id: incId, time: timeStr, type: params.type, source: params.source,
    severity: params.severity, description: params.description, prevHash,
  });
  const ev: EvidenceItem = {
    id: evId, incident: incId, file: params.file, kind: params.evidenceKind, time: timeStr,
    hash, verified: true, snapshotData: params.snapshotData, tags: params.tags,
  };
  const inc: Incident = {
    id: incId, time: timeStr, type: params.type, kind: params.kind, source: params.source,
    risk: params.risk, severity: params.severity, status: "Open", description: params.description,
    hash, prevHash, signature: `ED25519-SIG-${hash.slice(0, 16)}...${hash.slice(-8)}`,
    evidenceRef: evId, tampered: false,
  };
  evidence.unshift(ev);
  incidents.unshift(inc);
  saveEvidence(evidence);
  saveIncidents(incidents);
  if (typeof window !== "undefined") {
    fetch("http://localhost:5005/api/db/evidence", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(ev) }).catch(() => {});
    fetch("http://localhost:5005/api/db/incidents", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(inc) }).catch(() => {});
  }
  evidenceListeners.forEach((fn) => fn([...evidence]));
  return { incident: inc, evidence: ev };
}

export function syncWithBackendDb(): Promise<void> {
  if (typeof window === "undefined") return Promise.resolve();
  return Promise.all([
    fetch("http://localhost:5005/api/db/evidence")
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (Array.isArray(data) && data.length > 0) {
          data.forEach((dbItem) => {
            if (!evidence.some((e) => e.id === dbItem.id)) {
              evidence.unshift(dbItem);
            }
          });
          saveEvidence(evidence);
          evidenceListeners.forEach((fn) => fn([...evidence]));
        }
      })
      .catch(() => {}),
    fetch("http://localhost:5005/api/db/incidents")
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (Array.isArray(data) && data.length > 0) {
          data.forEach((dbInc) => {
            if (!incidents.some((i) => i.id === dbInc.id)) {
              incidents.unshift(dbInc);
            }
          });
          saveIncidents(incidents);
        }
      })
      .catch(() => {}),
  ]).then(() => {});
}

export const auditLogs = Array.from({ length: 30 }, (_, i) => ({
  time: `2026-11-01 ${String(16 - Math.floor(i / 5)).padStart(2, "0")}:${String((59 - i * 7 + 600) % 60).padStart(2, "0")}:${String((i * 31) % 60).padStart(2, "0")}`,
  user: at(["j.mehta", "a.rao", "system", "s.khan", "admin"], i),
  action: at(["Login", "Viewed camera CAM-014", "Exported evidence EV-3379", "Resolved INC-2038", "Changed RTSP config", "Failed login", "Verified hash EV-3381", "Removed camera CAM-099"], i),
  ip: at(["10.0.1.12", "10.0.1.45", "127.0.0.1", "10.0.2.8", "185.220.101.4"], i),
  result: (i % 8 === 5 || i % 11 === 4 ? "Failure" : "Success") as "Success" | "Failure",
}));
