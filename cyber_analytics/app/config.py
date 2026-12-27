from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings. Secrets must come from env, never from source."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://vms:vms@localhost:5432/cyber_analytics"
    cyber_hmac_secret: str = "dev-hmac-change-me"
    cyber_admin_api_key: str = "dev-admin-key"
    # Shared secret that collectors (auth server, camera pollers, syslog relays) send
    # as X-Ingest-Key when posting security events.
    cyber_ingest_api_key: str = "dev-ingest-key"

    # DEMO_MODE=true keeps the classroom demo working: fake VMS hook routes
    # (/auth/login, /videos, /cameras/*/heartbeat...), keyless event ingestion and
    # X-Forwarded-For from localhost. Set DEMO_MODE=false for a real deployment.
    demo_mode: bool = True
    # Fill an empty database with example events/alerts at startup (demo mode only).
    seed_demo_data: bool = True
    # Comma-separated IPs of reverse proxies allowed to set X-Forwarded-For.
    trusted_proxies: str = ""

    # Detection rule thresholds (configurable via env / .env)
    rule_brute_force_window_seconds: int = 60
    rule_brute_force_threshold: int = 5
    rule_credential_stuffing_window_seconds: int = 120
    rule_credential_stuffing_threshold_usernames: int = 3
    rule_impossible_access_window_seconds: int = 300
    rule_mass_export_window_seconds: int = 600  # 10 minutes
    rule_mass_export_threshold: int = 10
    rule_privilege_abuse_window_seconds: int = 300
    rule_privilege_abuse_threshold: int = 3
    rule_camera_heartbeat_timeout_seconds: int = 180  # 3 minutes

    # Camera monitoring: a camera is marked offline when the monitor has not
    # reported on it for this long (the monitor itself reports every ~15s).
    camera_offline_timeout_seconds: int = 60
    camera_scan_interval_seconds: int = 15
    camera_scanner_enabled: bool = True

    # Alert grouping and escalation (Phase 5)
    alert_dedup_window_seconds: int = 900  # repeats within 15 min update the open alert
    escalation_window_seconds: int = 3600
    escalation_min_rules: int = 3
    cyber_physical_window_seconds: int = 600  # cyber alert + AI incident on one camera within 10 min  # distinct rules on one IP/user/camera -> RULE_MULTI_STAGE

    # Live Isolation Forest scoring (Phase 5)
    ml_enabled: bool = True
    ml_min_events: int = 200  # events with a user before the model is trained
    ml_training_events: int = 1500
    ml_refit_minutes: int = 30
    ml_pretrained: bool = True  # start from the model pretrained on the synthetic dataset (app/ml/pretrain.py)
    ml_min_user_events: int = 20  # a user the model has not learned is scored once they have this many events

    # Response actions (Phase 6). Automatic block/lock are opt-in.
    response_auto_enabled: bool = True
    response_auto_notify_min_severity: str = "high"  # notify on high and critical alerts
    response_auto_bookmark: bool = True  # bookmark footage for alerts on a camera
    response_auto_block: bool = False  # block the source IP of brute force / IDS / multi-stage alerts
    response_auto_lock: bool = False  # lock accounts flagged by ML / impossible access / mass export
    response_block_minutes: int = 60
    response_lock_minutes: int = 30
    response_async: bool = True  # send notifications in a background thread
    bookmark_seconds_before: int = 120
    bookmark_seconds_after: int = 120
    notify_webhook_url: str = ""  # Slack/Discord/Teams-style incoming webhook (JSON with "text")
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    display_timezone: str = "Asia/Kolkata"  # time zone for times in notifications (IANA name)
    vms_auth_url: str = "http://127.0.0.1:5005/api/auth"  # Flask auth server, for account lockout

    # Cyber-physical correlation
    correlation_window_seconds: int = 300  # cyber + physical signals this close are fused
    correlation_multiplier: float = 1.5
    risk_half_life_hours: float = 6.0
    story_gap_seconds: int = 900
    playbook_window_seconds: int = 900
    insider_mass_download_threshold: int = 3


    @property
    def trusted_proxy_set(self) -> frozenset[str]:
        return frozenset(p.strip() for p in self.trusted_proxies.split(",") if p.strip())


DEFAULT_SECRETS = {
    "cyber_hmac_secret": "dev-hmac-change-me",
    "cyber_admin_api_key": "dev-admin-key",
    "cyber_ingest_api_key": "dev-ingest-key",
}


def insecure_default_secrets(s: "Settings") -> list[str]:
    """Names of secrets still set to their public development defaults."""
    return [name for name, default in DEFAULT_SECRETS.items() if getattr(s, name) == default]


settings = Settings()
