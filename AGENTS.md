<!-- LOVABLE:BEGIN -->
> [!IMPORTANT]
> This project is connected to [Lovable](https://lovable.dev). Avoid rewriting
> published git history — force pushing, or rebasing/amending/squashing commits
> that are already pushed — as it rewrites history on Lovable's side and the
> user will likely lose their project history.
>
> Commits you push to the connected branch sync back to Lovable and show up in
> the editor, so keep the branch in a working state.
<!-- LOVABLE:END -->

- Secure VMS has three parts: the React frontend (`src/`), the Flask model + auth server (`model_server.py`, `vms_db.py`, port 5005, proxied by Vite under `/api/auth`, `/api/model`, `/api/ai`) and the FastAPI cyber-analytics backend (`cyber_analytics/`, port 8001). Some panels still use `src/lib/mock-data.ts` (labelled DEMO DATA) or fall back to it when a backend is offline. Why: the project is moving from mock data to real CCTV integration phase by phase.
- Real services report security events to `POST /api/v1/security-events` with the `X-Ingest-Key` header (`CYBER_INGEST_API_KEY`). `DEMO_MODE=true` (the default) keeps the fake VMS hook routes and keyless ingestion for the classroom demo; `DEMO_MODE=false` disables them and refuses to start with default secrets. Why: demo traffic must never be possible in a real deployment.
- Shared VMS UI lives in `src/components/vms/`; the app shell wraps every route in `__root.tsx`. Why: one consistent SOC layout.
- Camera health comes from `collectors/camera_monitor.py` (run with `npm run camera:monitor`, Python from `.venv-model`), which reports to `/api/v1/cameras/{id}/status` with the ingest key; the backend turns status changes into events and alerts (`cyber_analytics/app/camera_health.py`). Why: collectors run near the cameras and need OpenCV, which the API service does not.
- New alerts go through `app/detection/alert_pipeline.py` (grouping, multi-stage escalation) and then `app/response/engine.py` (notify, bookmark, opt-in block/lock). Block and lock are enforced by the Flask auth server (`is_ip_blocked`, `/api/auth/admin/lock`), which shares `CYBER_INGEST_API_KEY` with the backend. Why: one alert per attack, and every response action is audited in `response_actions`.
- Violence verdicts come only from the video transformer (`ai_engine/models/violence_classifier.py`, 16 frames over about 5 s). YOLO-pose rules must not raise or cancel them. Why: on 400 held-out RWF-2000 clips the model alone scored 90.5%, and adding strike/struggle rules cut it to 77.5%.
- A failed or offline analysis must surface as an error, never as "NORMAL / SECURE". Why: "not checked" is not "safe".
