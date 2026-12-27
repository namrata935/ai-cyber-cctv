"""Synthetic CCTV/VMS operator activity with labelled attacks.

Personas (day-shift SOC analyst, operator, night guard, sysadmin) produce normal
logins and video views on their usual days, hours, devices and IPs; attacks are
injected on top (3 a.m. compromise from a new device, mass video export, weekend
probing, a night guard's account used at noon from a VPN). Used to pretrain and
evaluate the anomaly model (app/ml/pretrain.py) and by scripts/generate_synthetic_logs.py.
"""

from __future__ import annotations

import random
import uuid
from datetime import datetime, timedelta, timezone
from typing import NamedTuple

from app.models import EventType, SecurityEvent


class SyntheticEvent(NamedTuple):
    event: SecurityEvent
    is_attack: bool
    attack_type: str | None


def generate_synthetic_dataset(
    num_normal_days: int = 7,
    events_per_day: int = 150,
    attack_count: int = 35,
    seed: int = 42,
) -> list[SyntheticEvent]:
    """Generate realistic normal logs for personas plus injected attacks."""
    rng = random.Random(seed)
    base_time = datetime(2026, 11, 1, 0, 0, 0, tzinfo=timezone.utc)

    # Personas
    personas = {
        "alice": {
            "user_id": "usr_alice",
            "name": "alice_soc",
            "hours": list(range(9, 18)),  # 09:00 - 18:00
            "days": [0, 1, 2, 3, 4],  # Mon - Fri
            "devices": ["fp_laptop_alice_corp", "fp_tablet_alice_soc"],
            "ips": ["10.0.1.15", "10.0.1.16"],
            "video_prob": 0.45,
        },
        "bob": {
            "user_id": "usr_bob",
            "name": "bob_operator",
            "hours": list(range(8, 17)),  # 08:00 - 17:00
            "days": [0, 1, 2, 3, 4],
            "devices": ["fp_desktop_bob_station1"],
            "ips": ["10.0.1.20"],
            "video_prob": 0.50,
        },
        "charlie_guard": {
            "user_id": "usr_charlie",
            "name": "charlie_security",
            "hours": [22, 23, 0, 1, 2, 3, 4, 5],  # Night shift
            "days": [0, 1, 2, 3, 4, 5, 6],
            "devices": ["fp_guard_console_main"],
            "ips": ["10.0.2.100"],
            "video_prob": 0.30,
        },
        "dave_admin": {
            "user_id": "usr_dave",
            "name": "dave_sysadmin",
            "hours": list(range(10, 19)),
            "days": [0, 1, 2, 3, 4],
            "devices": ["fp_admin_workstation_secure"],
            "ips": ["10.0.0.5"],
            "video_prob": 0.20,
        },
    }

    cameras = ["CAM-001-GATE", "CAM-002-LOBBY", "CAM-003-VAULT", "CAM-004-PERIMETER"]
    videos = [f"vid_{i:03d}" for i in range(1, 30)]

    all_synthetic: list[SyntheticEvent] = []

    # 1. Generate Normal Background Logs
    for day in range(num_normal_days):
        current_date = base_time + timedelta(days=day)
        weekday = current_date.weekday()

        # Pick the personas on duty this day; fewer staff means less activity
        # (on weekends only the night guard works).
        active_personas = [p for p in personas.values() if weekday in p["days"]]
        if not active_personas:
            active_personas = [personas["charlie_guard"]]
        day_events = max(1, round(events_per_day * len(active_personas) / len(personas)))

        for _ in range(day_events):
            p = rng.choice(active_personas)
            hour = rng.choice(p["hours"])
            minute = rng.randint(0, 59)
            second = rng.randint(0, 59)
            event_ts = current_date.replace(hour=hour, minute=minute, second=second)

            # Determine normal event type
            if rng.random() < p["video_prob"]:
                ev_type = rng.choice([EventType.VIDEO_VIEW.value, EventType.VIDEO_DOWNLOAD.value])
                vid = rng.choice(videos)
                cam = rng.choice(cameras)
            elif rng.random() < 0.15:
                ev_type = EventType.LOGIN_SUCCESS.value
                vid = None
                cam = None
            elif rng.random() < 0.08:
                ev_type = EventType.CAMERA_HEARTBEAT.value
                vid = None
                cam = rng.choice(cameras)
            else:
                ev_type = EventType.VIDEO_VIEW.value
                vid = rng.choice(videos)
                cam = rng.choice(cameras)

            ev = SecurityEvent(
                id=uuid.uuid4(),
                timestamp=event_ts,
                event_type=ev_type,
                user_id=p["user_id"],
                username_attempted=p["name"],
                ip_address=rng.choice(p["ips"]),
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) VMSClient/2.4",
                device_fingerprint=rng.choice(p["devices"]),
                camera_id=cam,
                video_id=vid,
                success=True,
                event_metadata={"session_id": str(uuid.uuid4())[:8]},
            )
            all_synthetic.append(SyntheticEvent(event=ev, is_attack=False, attack_type=None))

    # Sort normal events by timestamp
    all_synthetic.sort(key=lambda s: s.event.timestamp)

    # 2. Inject Attacks / Anomalies
    attack_types = [
        "OFF_HOURS_CREDENTIAL_COMPROMISE",
        "SCRAPING_MASS_VIDEO_EXPORT",
        "WEEKEND_UNAUTHORIZED_PROBE",
        "NEW_DEVICE_AND_IP_ANOMALY",
    ]

    for i in range(attack_count):
        atk = rng.choice(attack_types)
        # Choose target day in the second half of the time window
        target_day = rng.randint(num_normal_days // 2, num_normal_days - 1)
        day_date = base_time + timedelta(days=target_day)

        if atk == "OFF_HOURS_CREDENTIAL_COMPROMISE":
            # Alice login at 03:22 AM from a completely new foreign device + IP
            ts = day_date.replace(hour=3, minute=rng.randint(10, 45), second=rng.randint(0, 59))
            ev = SecurityEvent(
                id=uuid.uuid4(),
                timestamp=ts,
                event_type=EventType.LOGIN_SUCCESS.value,
                user_id="usr_alice",
                username_attempted="alice_soc",
                ip_address="198.51.100.77",  # external unseen IP
                user_agent="python-requests/2.31.0",
                device_fingerprint="fp_unknown_linux_kali_box",
                camera_id=None,
                video_id=None,
                success=True,
                event_metadata={"threat_tag": "off_hours_compromise"},
            )
            all_synthetic.append(SyntheticEvent(event=ev, is_attack=True, attack_type=atk))

        elif atk == "SCRAPING_MASS_VIDEO_EXPORT":
            # Bob suddenly downloading 20 videos in 10 minutes from a new IP
            ts_start = day_date.replace(hour=14, minute=rng.randint(10, 40), second=0)
            for j in range(12):
                ev = SecurityEvent(
                    id=uuid.uuid4(),
                    timestamp=ts_start + timedelta(seconds=j * 15),
                    event_type=EventType.VIDEO_DOWNLOAD.value,
                    user_id="usr_bob",
                    username_attempted="bob_operator",
                    ip_address="203.0.113.44",
                    user_agent="Curl/8.4.0 (Automation)",
                    device_fingerprint="fp_scraping_bot_id",
                    camera_id=rng.choice(cameras),
                    video_id=f"secret_vid_{j}",
                    success=True,
                    event_metadata={"threat_tag": "mass_export_spike"},
                )
                all_synthetic.append(SyntheticEvent(event=ev, is_attack=True, attack_type=atk))

        elif atk == "WEEKEND_UNAUTHORIZED_PROBE":
            # Dave active on a Sunday at 02:30 AM (a Sunday in the second half of the window)
            sundays = [d for d in range(num_normal_days // 2, num_normal_days)
                       if (base_time + timedelta(days=d)).weekday() == 6]
            sunday = sundays[rng.randrange(len(sundays))] if sundays else (6 - base_time.weekday()) % 7
            ts = (base_time + timedelta(days=sunday)).replace(hour=2, minute=rng.randint(15, 50))
            ev = SecurityEvent(
                id=uuid.uuid4(),
                timestamp=ts,
                event_type=EventType.VIDEO_VIEW.value,
                user_id="usr_dave",
                username_attempted="dave_sysadmin",
                ip_address="192.0.2.88",
                user_agent="Mozilla/5.0 (X11; Ubuntu)",
                device_fingerprint="fp_rogue_laptop",
                camera_id="CAM-003-VAULT",
                video_id="vault_cam_archive",
                success=True,
                event_metadata={"threat_tag": "weekend_probe"},
            )
            all_synthetic.append(SyntheticEvent(event=ev, is_attack=True, attack_type=atk))

        elif atk == "NEW_DEVICE_AND_IP_ANOMALY":
            # Charlie guard credentials from external IP with sudden high rate
            ts = day_date.replace(hour=12, minute=rng.randint(10, 50))  # daytime for night guard
            ev = SecurityEvent(
                id=uuid.uuid4(),
                timestamp=ts,
                event_type=EventType.LOGIN_SUCCESS.value,
                user_id="usr_charlie",
                username_attempted="charlie_security",
                ip_address="185.220.101.5",
                user_agent="Go-http-client/1.1",
                device_fingerprint="fp_anonymous_vpn_node",
                camera_id=None,
                video_id=None,
                success=True,
                event_metadata={"threat_tag": "guard_off_shift_anomaly"},
            )
            all_synthetic.append(SyntheticEvent(event=ev, is_attack=True, attack_type=atk))

    all_synthetic.sort(key=lambda s: s.event.timestamp)
    return all_synthetic
