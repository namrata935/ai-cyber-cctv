// Start the whole Secure VMS demo in ONE terminal:
//   cyber backend (8001), auth + model server (5005), frontend (8080),
//   camera monitor, syslog and Suricata collectors.
// Each line is prefixed with the service name; Ctrl+C stops everything.
//
//   npm run demo                 everything
//   npm run demo -- --no-camera  skip the camera monitor (no phone/camera to hand)
//   npm run demo -- --network    also run the network watcher (set NETWORK_CIDR first)
//
// Then trigger attacks from a second terminal with `npm run demo:attack`.
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const win = process.platform === "win32";
const args = new Set(process.argv.slice(2));
const venvPy = (dir) => join(root, dir, win ? "Scripts" : "bin", win ? "python.exe" : "python");
const backendPy = venvPy(".venv");
const modelPy = venvPy(".venv-model");
export const DEMO_DIR = join(root, ".demo");
export const EVE_FILE = join(DEMO_DIR, "eve.json");

const COLORS = {
  backend: 36,
  model: 35,
  web: 32,
  camera: 33,
  syslog: 34,
  suricata: 31,
  network: 90,
};
const tag = (name) => `\x1b[${COLORS[name] ?? 37}m${`[${name}]`.padEnd(11)}\x1b[0m`;
const say = (msg) => console.log(`\x1b[1m${msg}\x1b[0m`);

async function up(url) {
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(1500) });
    return res.ok;
  } catch {
    return false;
  }
}

function preflight() {
  const missing = [];
  if (!existsSync(backendPy))
    missing.push(".venv (cyber backend): see README, cyber_analytics setup");
  if (!existsSync(modelPy))
    missing.push(
      ".venv-model (model server): py -3.12 -m venv .venv-model && .venv-model\\Scripts\\python -m pip install -r requirements-model.txt",
    );
  if (!existsSync(join(root, "node_modules", "vite")))
    missing.push("node_modules: run npm install");
  if (missing.length) {
    console.error("Cannot start the demo; missing:\n  - " + missing.join("\n  - "));
    process.exit(1);
  }
}

const children = [];
let stopping = false;

function start(name, command, commandArgs, opts = {}) {
  const child = spawn(command, commandArgs, {
    cwd: opts.cwd ?? root,
    env: {
      ...process.env,
      PYTHONUNBUFFERED: "1",
      PYTHONIOENCODING: "utf-8",
      FORCE_COLOR: "1",
      ...opts.env,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  const relay = (stream) => {
    let buf = "";
    stream.on("data", (chunk) => {
      buf += chunk.toString();
      const lines = buf.split(/\r?\n/);
      buf = lines.pop() ?? "";
      for (const line of lines) if (line.trim()) console.log(`${tag(name)} ${line}`);
    });
  };
  relay(child.stdout);
  relay(child.stderr);
  child.on("error", (e) => console.log(`${tag(name)} could not start: ${e.message}`));
  child.on("exit", (code) => {
    if (!stopping)
      console.log(`${tag(name)} stopped (exit code ${code}). The other services keep running.`);
  });
  children.push(child);
  return child;
}

function stopAll() {
  if (stopping) return;
  stopping = true;
  say("\nStopping all demo services...");
  for (const child of children) {
    if (child.exitCode !== null || !child.pid) continue;
    if (win) spawnSync("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore" });
    else child.kill("SIGTERM");
  }
  setTimeout(() => process.exit(0), 500);
}

async function main() {
  preflight();
  const busy = [];
  if (await up("http://127.0.0.1:8001/health")) busy.push("cyber backend (8001)");
  if (await up("http://127.0.0.1:5005/health")) busy.push("model server (5005)");
  if (busy.length) {
    console.error(
      `Already running: ${busy.join(", ")}. Close those windows (Ctrl+C) first, then run npm run demo again.`,
    );
    process.exit(1);
  }

  mkdirSync(DEMO_DIR, { recursive: true });
  if (!existsSync(EVE_FILE)) writeFileSync(EVE_FILE, "");
  process.on("SIGINT", stopAll);
  process.on("SIGTERM", stopAll);

  say("Starting the Secure VMS demo (Ctrl+C stops everything)...");
  start(
    "backend",
    backendPy,
    ["-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8001"],
    {
      cwd: join(root, "cyber_analytics"),
    },
  );
  start("web", process.execPath, [join(root, "node_modules", "vite", "bin", "vite.js"), "dev"]);

  // Let the website finish its first (server-side) compile before the AI models
  // load: on a laptop short of memory the two together make Vite time out.
  say("Preparing the website before loading the AI models (up to 2 minutes)...");
  const webDeadline = Date.now() + 150000;
  while (Date.now() < webDeadline) {
    try {
      const res = await fetch("http://localhost:8080/login", {
        signal: AbortSignal.timeout(60000),
      });
      if (res.status < 500) break;
    } catch {
      /* not listening yet */
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  start("model", modelPy, ["model_server.py"], {
    env: { YOLO_CONFIG_DIR: join(tmpdir(), ".ultralytics"), MPLCONFIGDIR: tmpdir() },
  });

  // Collectors need the backend; give it a moment to come up first.
  for (let i = 0; i < 60 && !(await up("http://127.0.0.1:8001/health")); i++)
    await new Promise((r) => setTimeout(r, 1000));
  start("syslog", modelPy, ["collectors/syslog_receiver.py"]);
  start("suricata", modelPy, ["collectors/suricata_eve.py"], { env: { EVE_FILE } });
  if (!args.has("--no-camera")) start("camera", modelPy, ["collectors/camera_monitor.py"]);
  if (args.has("--network")) start("network", modelPy, ["collectors/network_watch.py"]);

  for (let i = 0; i < 90 && !(await up("http://127.0.0.1:5005/health")); i++)
    await new Promise((r) => setTimeout(r, 1000));
  const model = (await up("http://127.0.0.1:5005/health"))
    ? "ready"
    : "still starting (AI models load slowly)";
  say(
    [
      "",
      "=================================================================",
      "  Secure VMS demo is running",
      "  Open:     http://localhost:8080/cyber  (or the port [web] shows)",
      "  Backend:  ready on 8001     Model/auth server: " + model,
      "  Attacks:  open a second terminal and run  npm run demo:attack",
      "  Stop:     Ctrl+C in this window",
      "=================================================================",
      "",
    ].join("\n"),
  );
}

main();
