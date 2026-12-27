# Cybersecurity Monitor: Demo and Explanation

This guide starts the local cybersecurity backend with SQLite, generates controlled demo events, and explains what the system does. All commands below are for **PowerShell on your own computer**. They send requests only to `localhost`; they do not attack a real account, VMS, or camera.

## What the cybersecurity feature does

The feature monitors events associated with a Video Management System (VMS), such as login attempts, video views, denied actions, and camera status events.

The demo flow is:

1. A test request or event reaches the FastAPI backend.
2. The backend records a security event in the configured database.
3. Rule-based detection checks the new event against recent events.
4. When a rule matches, the backend stores an alert.
5. The React Cybersecurity Monitor fetches events, alerts, and summaries so an operator can review the activity and acknowledge or resolve alerts.

An **event** is one recorded activity, such as one failed login. An **alert** is a detection result created when one or more events match a rule. Several events can therefore produce one alert. The current backend does not deduplicate repeated alerts after a threshold has been crossed, so later matching events can create additional alert rows.

### Rule descriptions

The thresholds below are the code defaults. They can be changed in backend configuration.

| Rule | Current trigger | Demo scenario |
| --- | --- | --- |
| Brute force | More than 5 failed logins from one source IP, or against one account, within 60 seconds | 6 failed logins for one demo account |
| Credential stuffing | Failed logins from one IP across at least 3 distinct usernames within 120 seconds | 3 different demo usernames from one source IP |
| Impossible access | Successful events for one user from at least 2 distinct IPs within 300 seconds | 2 successful demo logins from different example IPs |
| Mass video access | More than 10 successful video views/downloads by one user within 600 seconds | 11 demo video-view requests |
| Privilege abuse | At least 3 permission-denied events for a user within 300 seconds | 3 requests denied by the demo video route |
| Camera tampering | A `CAMERA_OFFLINE` event triggers immediately | Submit a synthetic offline event |

The “impossible access” rule checks for distinct IP addresses in a time window; it does not calculate geographic distance or prove that travel was physically impossible.

### Identity graph

The identity graph is built from recorded events. It visualizes relationships among users, device fingerprints, IP identifiers, and cameras—for example, which user and device were associated with an event involving a camera. It helps an operator explore context around activity. It does not independently detect attacks or prove that a connected entity is compromised.

### Isolation Forest

The Isolation Forest detector scores live events (see *Smarter detection* below). It starts from a model pretrained on a synthetic dataset of four weeks of operator activity with labelled attacks, because a new installation has no history to learn from. The **ML anomaly model** panel on the Cyber page shows that model's evaluation on days it never saw. Say clearly that these numbers come from synthetic data, not from a real site.

## What is live and what is demo data

- **Backend rule processing and persistence:** real local code. Events accepted by the backend are stored in the configured database, and rule matches create stored alert records.
- **PowerShell scenarios below:** synthetic test traffic sent to local demo routes or synthetic events submitted to local ingestion. They exercise backend processing; they are not real attacks.
- **Real app logins:** signing in, failing to sign in and signing out on the app's own login page are real events. The Flask auth server (`model_server.py`) sends them to the backend with the browser's IP, so typing a wrong password 6 times within a minute raises a real `RULE_BRUTE_FORCE` alert. Try it from a phone on the same Wi-Fi using the Network URL Vite prints to see a different source IP.
- **Demo login and video endpoints (`/api/v1/auth/login`, `/api/v1/videos/...`):** demo hooks, not the authentication or video service of a real VMS. They exist only while `DEMO_MODE` is on.
- **Camera-offline scenario:** submits an offline event; it does not disconnect a camera.
- **Camera health and tampering (real):** the camera monitor (`npm run camera:monitor`) watches every camera registered with a stream URL and reports online, offline or tampered. A backend scanner marks a camera offline when the monitor stops reporting on it. See "Real camera monitoring" below. The demo heartbeat route only records a heartbeat event.
- **Identity graph:** built by the backend from stored events. If the graph API is unavailable, the frontend can fall back to mock graph data.
- **Recent platform events feed:** fetched from the backend security-events API. It refreshes with Sync and the page's 15-second refresh. It displays an empty/error state instead of invented ticker lines when the API has no data or is unavailable.
- **Camera Cyber Health panel:** reads the camera registry and live status from the backend. It shows hardcoded mock cameras only when the backend is offline. Cameras without a stream URL (such as the seeded examples) show as *not monitored*.
- **Charts and seeded records:** some charts use generated/static demo data. On an empty database the backend seeds example records. The page may also fall back to local mock alerts if its backend requests fail. A green backend health indicator confirms the health endpoint responded; it does not guarantee every panel is using live backend data.

The backend stores IPs as keyed pseudonymous values for privacy. The displayed IP identifier may therefore be a masked value or a hash rather than the original address.

## Start the demo

**Quickest way (one window):** `npm run demo` starts the cyber backend, the auth and model server, the website, the camera monitor and the syslog and Suricata collectors together (`-- --no-camera` skips the camera monitor). Then run `npm run demo:attack` in a second terminal for a menu of attacks: brute force, credential stuffing, a camera attack via syslog, an IDS alert, a multi-stage attack, insider data theft caught by the ML model, and a rogue device with ARP spoofing. Ctrl+C in the first window stops everything. The manual steps below do the same one service at a time.


Open three PowerShell windows and leave the backend and frontend windows running.

### Window 1: backend with SQLite

From the repository's `cyber_analytics` folder, select SQLite for this PowerShell session and start FastAPI:

```powershell
cd D:\7thsem\screenshot-to-soul-1078\cyber_analytics
$env:DATABASE_URL = "sqlite:///./cyber_analytics.db"
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8001 --reload
```

Keep this window open. The database file is `cyber_analytics\cyber_analytics.db`.

### Window 2: frontend

```powershell
cd D:\7thsem\screenshot-to-soul-1078
npm run dev
```

Open the local URL printed by Vite and navigate to `/cyber`. Confirm the page shows **BACKEND CONNECTED**. If it shows **OFFLINE FALLBACK MODE**, stop and fix the backend connection before presenting live backend results.

### Window 3: simulation commands

In a third PowerShell window, set the local API address and define helpers used by the scenarios:

```powershell
$api = "http://localhost:8001"
$admin = @{ "X-Admin-Key" = "dev-admin-key" }
Invoke-RestMethod "$api/health"

function Send-FailedLogin($username, $ip) {
  $body = @{ username = $username; password = "wrong-demo-password" } |
    ConvertTo-Json -Compress
  try {
    Invoke-RestMethod "$api/api/v1/auth/login" -Method Post `
      -Headers @{ "X-Forwarded-For" = $ip } `
      -ContentType "application/json" -Body $body | Out-Null
  } catch {
    # HTTP 401 is expected for these demo failures.
  }
}

function Send-SecurityEvent($body) {
  Invoke-RestMethod "$api/api/v1/security-events" -Method Post `
    -ContentType "application/json" `
    -Body ($body | ConvertTo-Json -Depth 5 -Compress)
}
```

Use the same window for all scenarios so `$api`, `$admin`, and the helper functions remain available. The `X-Forwarded-For` values below are reserved example addresses used to distinguish local scenarios. The backend currently trusts this header, so keep this setup local and do not expose it to untrusted clients.

## Run each rule-based scenario

After each scenario, click **Sync** on `/cyber`. Check both the **Security Alerts & Anomaly Feed** and the **Recent platform events** feed. Requests that are expected to fail are caught by PowerShell so the sequence continues.

### 1. Brute force

Six failed logins from one example source address for one demo account:

```powershell
1..6 | ForEach-Object {
  Send-FailedLogin "demo-brute-user" "198.51.100.10"
}
```

Look for a `RULE_BRUTE_FORCE` alert. The six requests are six events; the threshold should first be crossed on the sixth event if no earlier failures from that example IP are in the database window.

### 2. Credential stuffing

Three different usernames receive failed logins from the same example address:

```powershell
"demo-user-a", "demo-user-b", "demo-user-c" | ForEach-Object {
  Send-FailedLogin $_ "198.51.100.20"
}
```

Look for a `RULE_CREDENTIAL_STUFFING` alert.

### 3. Impossible access

The demo login accepts the password `correct`. These are successful requests to a demo endpoint, not real user authentication:

```powershell
foreach ($ip in @("198.51.100.31", "198.51.100.32")) {
  $body = @{
    username = "demo-travel-user"
    user_id = "demo-travel-user"
    password = "correct"
  } | ConvertTo-Json -Compress

  Invoke-RestMethod "$api/api/v1/auth/login" -Method Post `
    -Headers @{ "X-Forwarded-For" = $ip } `
    -ContentType "application/json" -Body $body
}
```

Look for a `RULE_IMPOSSIBLE_ACCESS` alert.

### 4. Mass video access

This calls the demo video-view route 11 times for one user. It does not retrieve video footage:

```powershell
1..11 | ForEach-Object {
  Invoke-RestMethod "$api/api/v1/videos/demo-video-$_" -Method Get `
    -Headers @{
      "X-User-Id" = "demo-export-user"
      "X-Forwarded-For" = "198.51.100.40"
    } | Out-Null
}
```

Look for a `RULE_MASS_EXPORT` alert.

### 5. Privilege abuse

The demo video route returns HTTP 403 when `X-Role` is `denied`. Three denials for the same user trigger the rule:

```powershell
1..3 | ForEach-Object {
  try {
    Invoke-RestMethod "$api/api/v1/videos/demo-restricted-video" -Method Get `
      -Headers @{
        "X-User-Id" = "demo-denied-user"
        "X-Role" = "denied"
        "X-Forwarded-For" = "198.51.100.50"
      } | Out-Null
  } catch {
    # HTTP 403 is expected and recorded by the backend middleware.
  }
}
```

Look for a `RULE_PRIVILEGE_ABUSE` alert.

### 6. Camera offline event

This directly submits an example event. It does not disconnect a physical camera:

```powershell
Send-SecurityEvent @{
  event_type = "CAMERA_OFFLINE"
  camera_id = "CAM-DEMO-01"
  ip_address = "198.51.100.60"
  success = $false
  metadata = @{ reason = "Authorized local demo event" }
}
```

Look for a `RULE_CAMERA_TAMPERING` alert associated with `CAM-DEMO-01`.

## Demonstrate heartbeat recording and the identity graph

### Record a heartbeat

This records a heartbeat event for a demo camera; it does not contact a real camera:

```powershell
Invoke-RestMethod "$api/api/v1/cameras/CAM-DEMO-02/heartbeat" `
  -Method Post -ContentType "application/json" `
  -Body '{"camera_id":"CAM-DEMO-02"}'
```

Click **Sync** and look for `CAMERA_HEARTBEAT` in **Recent platform events**. Stopping heartbeats and waiting will not automatically raise a timeout alert in the current app because the scheduled scan is not implemented.

### Add graph context

Submit an event that links a demo user to a camera:

```powershell
Send-SecurityEvent @{
  event_type = "VIDEO_VIEW"
  user_id = "demo-graph-user"
  username_attempted = "demo-graph-user"
  camera_id = "CAM-DEMO-GRAPH"
  video_id = "demo-video"
  ip_address = "198.51.100.70"
  success = $true
  metadata = @{ source = "local classroom demo" }
}
```

Click **Sync**, then open **Identity & Blast Radius Graph**. The graph should show the user, camera, and related event entities. To query the graph API directly:

```powershell
Invoke-RestMethod "$api/api/v1/graph/identity?camera_id=CAM-DEMO-GRAPH" `
  -Headers $admin
```

## Review, summarize, and triage alerts

List recent alerts and view a one-day summary directly from the backend:

```powershell
Invoke-RestMethod "$api/api/v1/alerts?limit=30" -Headers $admin
Invoke-RestMethod "$api/api/v1/alerts/stats/summary?days=1" -Headers $admin
```

To acknowledge the newest brute-force alert from this demo:

```powershell
$alert = Invoke-RestMethod `
  "$api/api/v1/alerts?rule_id=RULE_BRUTE_FORCE&limit=20" `
  -Headers $admin | Select-Object -First 1

if ($alert) {
  Invoke-RestMethod "$api/api/v1/alerts/$($alert.id)/status" -Method Patch `
    -Headers $admin `
    -ContentType "application/json" `
    -Body '{"status":"acknowledged"}'
} else {
  Write-Host "No brute-force alert found. Run the brute-force scenario first."
}
```

The frontend also has controls to acknowledge and resolve alerts. Explain that **acknowledged** means an operator is investigating; **resolved** means the operator has finished handling it.

## Train and evaluate the anomaly model

The backend does this by itself on first start (a few seconds, in the background) and saves the model in `cyber_analytics/ml_models/`. To retrain it, change the dataset, or get the report and dataset as files:

```powershell
cd D:\7thsem\screenshot-to-soul-1078\cyber_analytics
..\.venv\Scripts\python.exe scripts/train_ml_model.py --export-csv
```

It generates 28 days of activity for four users (day-shift SOC analyst, operator, night guard, sysadmin) plus four attack types, trains on the first 17 days of normal activity and scores every event of the last 11 days. It prints precision, recall, F1, accuracy, false-positive rate, the confusion matrix and detection per attack type, and writes `ml_models/anomaly_model.pkl`, `anomaly_report.json` and `synthetic_dataset.csv`. Restart the backend to load a retrained model. Options: `--days`, `--events-per-day`, `--attacks`, `--seed`.

With the default settings: precision 83.3%, recall 100%, F1 90.9%, false-positive rate 2.2%. 20 of the 29 false alarms are the targeted user's own activity within an hour of an attack on their account.

**See it flag something:** the synthetic users exist inside the model, so their accounts can be tested at once. Here the operator `usr_bob` downloads a video from a machine and address he has never used:

```powershell
Invoke-RestMethod -Method Post http://127.0.0.1:8001/api/v1/security-events -ContentType application/json -Body '{"event_type":"VIDEO_DOWNLOAD","user_id":"usr_bob","username_attempted":"bob_operator","ip_address":"185.220.101.7","user_agent":"python-requests/2.31","camera_id":"CAM-003-VAULT","video_id":"vault_archive_01"}'
```

An `ML_ANOMALY` alert appears with its reasons (never-seen device and IP, download from an untrusted device, and the hour or day if unusual). A login from a new device during the user's usual hours alone scores below the alert threshold, on purpose: people do get new laptops.

## Suggested explanation for a presentation

> “The rule-based monitor records activity such as failed logins, denied access, video views, and camera events. It checks recent event patterns against rules. When a pattern crosses a threshold, it stores an alert for an operator to review. The identity graph adds context by showing relationships among users, devices, network identifiers, and cameras. In this classroom demo, I generate controlled example events against local demo endpoints; the backend processing is real, but the activity is simulated. The anomaly model was pretrained and evaluated on synthetic activity, and it scores live events against each user's normal behaviour.”

## Real camera monitoring

Three pieces work together:

1. **Register a camera.** In `/cyber` open **Camera Cyber Health** and click **Add camera**. Give an ID, a name, a zone and a stream URL:
   - an IP camera: `rtsp://user:password@192.168.1.50:554/stream1`
   - a phone running an IP-camera app on the same Wi-Fi: `http://192.168.1.20:8080/video`
   - this computer's webcam: `0` (the browser's live webcam view cannot use it at the same time)
   - a video file path, which is played at real speed and looped
2. **Start the monitor** in its own terminal: `npm run camera:monitor`. It uses `.venv-model` and reads `CYBER_API_URL` and `CYBER_INGEST_API_KEY` (defaults: `http://127.0.0.1:8001/api/v1`, `dev-ingest-key`). New cameras are picked up within about 20 seconds.
3. **Watch the panel and alerts.** The backend records an event only when a camera's status changes:

| Status change | Event | Alert |
| --- | --- | --- |
| stream comes up or recovers | `CAMERA_HEARTBEAT` | none |
| stream cannot be opened, or no frames for 10s | `CAMERA_OFFLINE` | critical `RULE_CAMERA_TAMPERING` |
| monitor silent for `CAMERA_OFFLINE_TIMEOUT_SECONDS` (60s) | `CAMERA_OFFLINE` (scanner) | critical `RULE_CAMERA_TAMPERING` |
| picture tampered (below) | `CAMERA_TAMPER` + a physical `camera_tamper` event | critical `RULE_CAMERA_TAMPERING` |

The tamper detector (`collectors/tamper.py`) learns the normal view during the first few seconds and then flags, after the condition has lasted 3 seconds:

- **blackout:** lens covered or picture black
- **whiteout:** blinded by a torch or flood light
- **defocused:** sharpness drops below a quarter of normal (smeared or refocused lens)
- **scene_changed:** the view no longer matches the normal scene (camera pushed or rotated)
- **frozen:** identical frames for 30 seconds (stuck or replayed feed)

Noise, slow lighting changes and people walking past do not trigger it. Because tamper events are also stored as physical events, a tamper shortly after failed logins appears as one **cross-domain story** in the Cyber-Physical Correlation timeline.

**Try it with a phone:** install an IP-camera app, add its URL as a camera, start the monitor, wait until the camera is *healthy*, then cover the lens with your hand for 5 seconds. Uncover it, then close the app to see it go offline.

Limitations: stream URLs, including camera passwords, are stored in the backend database in plain text and only masked in API responses. Detection thresholds are fixed defaults in `TamperConfig` and may need tuning for very dark or very static scenes.

## Smarter detection

- **Grouped alerts:** a rule that keeps firing for the same IP, user or camera updates its open alert instead of adding rows, for `ALERT_DEDUP_WINDOW_SECONDS` (15 min) after the last repeat. The alert feed shows the count, for example **×7**. A resolved alert is never reused: the next attack opens a new one.
- **Multi-stage escalation:** when one IP, user or camera has open alerts from 3 or more different rules within an hour (`ESCALATION_MIN_RULES`, `ESCALATION_WINDOW_SECONDS`), a critical `RULE_MULTI_STAGE` alert lists them. Example: an IDS scan, then brute force, then credential stuffing from one address.
- **Live Isolation Forest:** at startup the backend loads the model pretrained on the synthetic dataset (or trains it, see *Train and evaluate the anomaly model*). Logins, video views and downloads, and permission denials are scored against the user's own baseline (usual hours, days, devices, IPs and video rate); unusual behaviour raises an `ML_ANOMALY` alert. A real user the model has not learned is scored once they have `ML_MIN_USER_EVENTS` (20) events in the last 30 days. Once `ML_MIN_EVENTS` (200) real events with a user exist, the model is refitted on the synthetic activity plus the latest 1,500 real events, and again every 30 minutes. The **ML anomaly model** panel on the Cyber page (or `GET /api/v1/ml/status`) shows its state and evaluation; `POST /api/v1/ml/train` refits immediately. `ML_PRETRAINED=false` skips the synthetic model; `ML_ENABLED=false` turns ML scoring off.

## Response actions

Open an alert's evidence in the alert feed to see **Respond** buttons. Only the actions that apply to that alert appear:

| Action | What it does |
| --- | --- |
| **Notify** | Posts the alert to `NOTIFY_WEBHOOK_URL` (Slack, Discord, Teams or any incoming webhook that accepts JSON with `text`) and/or Telegram (`TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID`). Skipped, and logged as skipped, when no channel is set. |
| **Block IP** | Adds the alert's source address to the blocklist for `RESPONSE_BLOCK_MINUTES` (60). The Flask auth server checks the list before every sign-in and answers 403 to blocked addresses. The list keeps the same keyed hash as events, never the raw IP. If the cyber backend is down, sign-ins are allowed. |
| **Lock user** | Calls the auth server (`VMS_AUTH_URL`, default `http://127.0.0.1:5005/api/auth`) to lock the account for `RESPONSE_LOCK_MINUTES` (30) and end its sessions. Guessed usernames that do not exist are logged as failed. |
| **Bookmark footage** | Marks the camera's footage from 2 minutes before to 2 minutes after the alert for preservation (`GET /api/v1/response/bookmarks`). |

Every action is logged with who or what ran it; the **Response actions** panel under the alert feed shows the recent log and the blocked addresses, with **Unblock**.

**Automatic responses** run for each *new* alert (a grouped repeat does not re-trigger them):

| Setting | Default | Effect |
| --- | --- | --- |
| `RESPONSE_AUTO_ENABLED` | `true` | Master switch. |
| `RESPONSE_AUTO_NOTIFY_MIN_SEVERITY` | `high` | Notify for alerts at or above this severity. |
| `RESPONSE_AUTO_BOOKMARK` | `true` | Bookmark footage for every alert on a camera. |
| `RESPONSE_AUTO_BLOCK` | `false` | Block the source of brute-force, credential-stuffing, IDS and multi-stage alerts. |
| `RESPONSE_AUTO_LOCK` | `false` | Lock accounts flagged by the ML model, impossible access or mass export. |

Automatic block and lock are off by default because they act on real users; turn them on once the thresholds suit your site. The auth server and the backend must share the same `CYBER_INGEST_API_KEY`.

## Network and device monitoring

Three small collectors (standard-library Python, started with npm) feed network signals to the backend with the ingest key. Each can run on the machine nearest the cameras.

| Collector | Command | What it reports | Alert |
| --- | --- | --- | --- |
| Camera syslog | `npm run collector:syslog` | Point each camera's or NVR's *remote syslog server* at this PC, UDP port `SYSLOG_PORT` (default 5514). Failed and successful web/RTSP/ONVIF logins, reboots, config, firmware and user-account changes. | Failed logins feed the brute-force and credential-stuffing rules (with the attacker's IP from the log line); changes raise `RULE_CAMERA_CONFIG_CHANGE`. |
| Suricata IDS | `npm run collector:suricata` with `EVE_FILE=/var/log/suricata/eve.json` | Suricata alerts on a mirror of the camera network (scans, RTSP/Telnet brute force, botnet traffic). Repeats within 60s are folded together. | `RULE_NETWORK_THREAT`, one level higher when the target is a registered camera. |
| Network watcher | `npm run collector:network` with `NETWORK_CIDR=192.168.1.0/24` | Every 60s it reads the ARP table (after nudging each address with one empty UDP packet; no ping or port scan) and reports the IP/MAC pairs. The first report is the baseline. | New MAC: `RULE_ROGUE_DEVICE`. Known IP answering with a new MAC: critical `RULE_ARP_SPOOF`. |

Cameras are matched to these signals through the host in their stream URL, so register cameras by IP address. Approve expected devices with `PATCH /api/v1/network/devices/{mac}` and `{"approved": true, "label": "..."}`; list them with `GET /api/v1/network/devices` (admin key).

**Try it without a camera:** run `npm run collector:syslog`, then send a fake camera log line from PowerShell six times:

```powershell
$u = New-Object System.Net.Sockets.UdpClient
$b = [Text.Encoding]::ASCII.GetBytes("<134>IPC: Login failed, user: admin, from 198.51.100.23")
1..6 | % { [void]$u.Send($b, $b.Length, "127.0.0.1", 5514) }
```

## Demo mode and real deployments

The backend reads these settings from environment variables (or `cyber_analytics/.env`):

| Setting | Default | Meaning |
| --- | --- | --- |
| `DEMO_MODE` | `true` | Enables the demo hook routes, keyless event ingestion, example seed data and `X-Forwarded-For` from localhost. Everything in this guide needs it on. |
| `SEED_DEMO_DATA` | `true` | In demo mode, fill an empty database with example events and alerts at startup. Set `false` to see only real activity. |
| `CYBER_INGEST_API_KEY` | `dev-ingest-key` | Key that collectors send as `X-Ingest-Key` when posting events. The Flask auth server reads the same variable. |
| `TRUSTED_PROXIES` | empty | Comma-separated proxy IPs allowed to set `X-Forwarded-For`. |

With `DEMO_MODE=false` the demo routes return 404, `POST /api/v1/security-events` requires the ingest key, `X-Forwarded-For` is ignored unless it comes from a trusted proxy, and the backend refuses to start while `CYBER_HMAC_SECRET`, `CYBER_ADMIN_API_KEY` or `CYBER_INGEST_API_KEY` still have their default values. Note that the in-browser guided simulation posts events without a key, so it only works in demo mode.

## Important limitations

- This project is a prototype, not a production CCTV security system. Do not point these commands at a real VMS, camera, or account.
- The demo admin key is present in frontend code. With `DEMO_MODE` on, demo routes are unauthenticated and localhost may set `X-Forwarded-For`; these are not production-safe settings (see the previous section).
- Camera health is only real for cameras registered with a stream URL while `npm run camera:monitor` runs. The PowerShell camera-offline scenario still submits a synthetic event.
