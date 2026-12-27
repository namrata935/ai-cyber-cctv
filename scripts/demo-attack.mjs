// Trigger demo attacks against the running demo (start it with `npm run demo`).
// Each attack goes through the same path a real one would: the real login page,
// the syslog collector, the Suricata collector's alert file, the VMS event API
// or the network watcher's API.
//
//   npm run demo:attack            interactive menu
//   npm run demo:attack -- brute   run one attack by name (see ATTACKS below)
import { createSocket } from "node:dgram";
import { appendFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline/promises";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const env = process.env;
const EVE_FILE = env.DEMO_EVE_FILE ?? join(root, ".demo", "eve.json");
const BACKEND = env.DEMO_BACKEND_URL ?? "http://127.0.0.1:8001/api/v1";
const AUTH = env.DEMO_AUTH_URL ?? "http://127.0.0.1:5005/api/auth";
const SYSLOG_PORT = Number(env.DEMO_SYSLOG_PORT ?? 5514);
const INGEST_KEY = process.env.CYBER_INGEST_API_KEY ?? "dev-ingest-key";
const ADMIN_KEY = process.env.CYBER_ADMIN_API_KEY ?? "dev-admin-key";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rand = (lo, hi) => lo + Math.floor(Math.random() * (hi - lo + 1));
const attackerIp = () => `203.0.113.${rand(2, 250)}`; // TEST-NET-3, never a real host
const hex = () => rand(0, 255).toString(16).padStart(2, "0");
const randomMac = () => `02:${hex()}:${hex()}:${hex()}:${hex()}:${hex()}`; // locally administered
const step = (msg) => console.log(`  - ${msg}`);

async function loginAttempt(ip, username) {
  // The demo runs on this machine, so the auth server trusts X-Forwarded-For
  // (as it does for the Vite proxy) and records the attacker's address.
  const res = await fetch(`${AUTH}/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Forwarded-For": ip },
    body: JSON.stringify({ username, password: `wrong-${rand(1000, 9999)}` }),
  });
  return res.status;
}

async function sendEvent(event) {
  const res = await fetch(`${BACKEND}/security-events`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Ingest-Key": INGEST_KEY },
    body: JSON.stringify(event),
  });
  if (!res.ok) throw new Error(`backend answered HTTP ${res.status}`);
}

function syslog(lines) {
  const sock = createSocket("udp4");
  return Promise.all(
    lines.map(
      (line) =>
        new Promise((resolve, reject) =>
          sock.send(Buffer.from(line), SYSLOG_PORT, "127.0.0.1", (err) =>
            err ? reject(err) : resolve(),
          ),
        ),
    ),
  ).finally(() => sock.close());
}

async function cameraIp() {
  try {
    const res = await fetch(`${BACKEND}/collector/cameras`, {
      headers: { "X-Ingest-Key": INGEST_KEY },
    });
    const cams = await res.json();
    const withIp = cams.filter((c) => c.host && /^\d+\.\d+\.\d+\.\d+$/.test(c.host));
    const cam = withIp.find((c) => c.camera_id === env.DEMO_CAMERA_ID) ?? withIp[0];
    if (cam) return { ip: cam.host, id: cam.camera_id };
  } catch {
    /* fall through */
  }
  return { ip: "192.168.1.5", id: null };
}

function idsAlert(src, dest, signature, sid) {
  mkdirSync(dirname(EVE_FILE), { recursive: true });
  const record = {
    timestamp: new Date().toISOString(),
    event_type: "alert",
    src_ip: src,
    dest_ip: dest,
    dest_port: 554,
    proto: "TCP",
    alert: { signature, signature_id: sid, category: "Attempted Login", severity: 1 },
  };
  appendFileSync(EVE_FILE, JSON.stringify(record) + "\n");
}

const ATTACKS = {
  brute: {
    title: "Brute force on the VMS login page",
    expect: "Brute force alert (high), Telegram message",
    async run(ip = attackerIp()) {
      step(`6 wrong passwords for "admin" from ${ip} on the real login page`);
      for (let i = 0; i < 6; i++) await loginAttempt(ip, "admin");
      return ip;
    },
  },
  stuffing: {
    title: "Credential stuffing (many usernames, one address)",
    expect: "Credential stuffing alert (high)",
    async run(ip = attackerIp()) {
      const users = ["root", "guest", "operator", "support"];
      step(`wrong passwords for ${users.join(", ")} from ${ip}`);
      for (const u of users) await loginAttempt(ip, u);
      return ip;
    },
  },
  camera: {
    title: "Attack on a camera's own login + settings change (syslog)",
    expect: "Brute force alert from the camera log, then Camera config change alert",
    async run(ip = attackerIp()) {
      step(`camera log: 6 failed logins for admin from ${ip}`);
      await syslog(
        Array.from({ length: 6 }, () => `<134>IPC: Login failed, user: admin, from ${ip}`),
      );
      await sleep(500);
      step("camera log: configuration changed by admin");
      await syslog(["<134>IPC: Configuration changed by user admin"]);
      return ip;
    },
  },
  ids: {
    title: "Network attack on a camera seen by the IDS (Suricata)",
    expect: "Network threat alert on the camera (raised one severity level)",
    async run(ip = attackerIp()) {
      const cam = await cameraIp();
      step(
        `IDS alert: RTSP brute force from ${ip} against ${cam.ip}${cam.id ? ` (${cam.id})` : ""}`,
      );
      idsAlert(ip, cam.ip, "ET SCAN RTSP brute force attempt", 2001);
      return ip;
    },
  },
  multistage: {
    title: "Multi-stage attack (IDS scan, brute force, credential stuffing from one address)",
    expect: "Three alerts, then a critical Multi-stage attack alert linking them",
    async run() {
      const ip = attackerIp();
      step(`attacker ${ip}`);
      await ATTACKS.ids.run(ip);
      await sleep(2500);
      await ATTACKS.brute.run(ip);
      await sleep(1000);
      await ATTACKS.stuffing.run(ip);
      return ip;
    },
  },
  ml: {
    title: "Insider data theft spotted by the ML model (Isolation Forest)",
    expect: "ML anomaly alert (critical) with its reasons",
    async run() {
      const ip = attackerIp();
      step(`operator account usr_bob downloads 5 vault videos from an unknown machine at ${ip}`);
      for (let i = 1; i <= 5; i++) {
        await sendEvent({
          event_type: "VIDEO_DOWNLOAD",
          user_id: "usr_bob",
          username_attempted: "bob_operator",
          ip_address: ip,
          user_agent: "python-requests/2.31",
          camera_id: "CAM-003-VAULT",
          video_id: `vault_archive_${String(i).padStart(2, "0")}`,
        });
      }
      return ip;
    },
  },
  rogue: {
    title: "Rogue device on the camera network + ARP spoofing",
    expect: "Rogue device alert, and a critical ARP spoofing alert",
    async run() {
      const net = `192.168.${rand(60, 250)}`;
      const camIp = `${net}.10`;
      const post = (devices) =>
        fetch(`${BACKEND}/network/observations`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Ingest-Key": INGEST_KEY },
          body: JSON.stringify({ network: `${net}.0/24`, devices }),
        }).then((r) => r.json());
      step(`network scan: camera at ${camIp} is known`);
      await post([{ ip: camIp, mac: randomMac() }]);
      await sleep(500);
      const rogue = `${net}.${rand(100, 200)}`;
      step(`network scan: unknown device at ${rogue}, and ${camIp} now answers with another MAC`);
      await post([
        { ip: rogue, mac: randomMac() },
        { ip: camIp, mac: randomMac() },
      ]);
      return rogue;
    },
  },
  cyberphysical: {
    title: "Coordinated cyber-physical attack (camera attacked + violence on it)",
    expect:
      "Network threat alert, then a critical Cyber-physical attack alert linking it to the violence",
    async run() {
      const cam = await cameraIp();
      if (!cam.id) throw new Error("register a camera with an IP address on the Cyber page first");
      const ip = attackerIp();
      step(`IDS: ${ip} attacks camera ${cam.id} (${cam.ip})`);
      idsAlert(ip, cam.ip, "ET EXPLOIT camera RTSP authentication bypass attempt", 2003);
      await sleep(3000);
      step(`AI video engine: violence detected on ${cam.id} (as the violence model reports it)`);
      const res = await fetch(`${BACKEND}/physical-events`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Admin-Key": ADMIN_KEY },
        body: JSON.stringify({
          camera_id: cam.id,
          event_type: "violence_detected",
          severity: "high",
          score: 0.9,
          description: "Violence detected: fight between two people",
        }),
      });
      if (!res.ok) throw new Error(`backend answered HTTP ${res.status}`);
      return ip;
    },
  },
};

async function checkRunning() {
  try {
    await fetch(new URL("/health", BACKEND), { signal: AbortSignal.timeout(2000) });
  } catch {
    console.error("The cyber backend is not running. Start the demo first: npm run demo");
    process.exit(1);
  }
}

async function runOne(name) {
  const attack = ATTACKS[name];
  console.log(`\n\x1b[1m${attack.title}\x1b[0m`);
  try {
    await attack.run();
    console.log(`  \x1b[32mDone.\x1b[0m Expect: ${attack.expect}. Refresh the Cyber page.\n`);
  } catch (e) {
    console.log(
      `  \x1b[31mFailed:\x1b[0m ${e.message}. Is everything from npm run demo running?\n`,
    );
  }
}

async function main() {
  await checkRunning();
  const names = Object.keys(ATTACKS);
  const direct = process.argv[2];
  if (direct) {
    if (!ATTACKS[direct]) {
      console.error(`Unknown attack "${direct}". Choose from: ${names.join(", ")}`);
      process.exit(2);
    }
    await runOne(direct);
    return;
  }
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  for (;;) {
    console.log("\x1b[1mSecure VMS demo attacks\x1b[0m");
    names.forEach((n, i) => console.log(`  ${i + 1}. ${ATTACKS[n].title}`));
    console.log("  q. Quit");
    const answer = (await rl.question("Choose an attack: ")).trim().toLowerCase();
    if (answer === "q" || answer === "quit") break;
    const name = names[Number(answer) - 1] ?? (ATTACKS[answer] ? answer : null);
    if (!name) {
      console.log("  Type a number from the list.\n");
      continue;
    }
    await runOne(name);
  }
  rl.close();
}

main();
