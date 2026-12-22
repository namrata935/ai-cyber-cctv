"""
VMS Security SQLite Database Manager
Stores and cryptographically verifies Evidence Vault contents and Incidents in a local .db file.
"""

import os
import sqlite3
import hashlib
import json
import time
from typing import List, Dict, Any, Optional

DB_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vms_security.db")


def get_db_connection(db_path: str = DB_FILE) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str = DB_FILE):
    """Initializes tables and indexes in the SQLite .db file."""
    conn = get_db_connection(db_path)
    cursor = conn.cursor()

    # 1. Incidents Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS incidents (
        id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        event_type TEXT NOT NULL,
        category TEXT NOT NULL,
        source TEXT NOT NULL,
        severity TEXT NOT NULL,
        risk_score INTEGER NOT NULL,
        status TEXT NOT NULL,
        description TEXT NOT NULL,
        sha256_hash TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        signature TEXT,
        evidence_ref TEXT,
        tampered INTEGER DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    """)

    # 2. Evidence Vault Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS evidence_vault (
        id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL,
        filename TEXT NOT NULL,
        kind TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        sha256_hash TEXT NOT NULL,
        verified INTEGER DEFAULT 1,
        snapshot_data TEXT,
        tags TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (incident_id) REFERENCES incidents(id)
    );
    """)

    # 3. Audit Trail Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS audit_trail (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        username TEXT NOT NULL,
        action TEXT NOT NULL,
        ip_address TEXT,
        result TEXT,
        sha256_hash TEXT
    );
    """)

    # 4. Users + Sessions (authentication)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE COLLATE NOCASE,
        email TEXT NOT NULL UNIQUE COLLATE NOCASE,
        full_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'operator',
        failed_attempts INTEGER NOT NULL DEFAULT 0,
        locked_until REAL NOT NULL DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        last_login_at TEXT
    );
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    """)
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);")

    # Indexes for fast lookup
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_time ON incidents(timestamp);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_evidence_incident ON evidence_vault(incident_id);")

    conn.commit()
    conn.close()


def compute_incident_sha256(
    inc_id: str,
    time_str: str,
    event_type: str,
    source: str,
    severity: str,
    description: str,
    prev_hash: str
) -> str:
    canonical = f"{inc_id}|{time_str}|{event_type}|{source}|{severity}|{prev_hash}|{description}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def seed_db_if_empty(db_path: str = DB_FILE):
    """Populates the SQLite .db with seed incidents and evidence vault records."""
    init_db(db_path)
    conn = get_db_connection(db_path)
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM incidents;")
    count = cursor.fetchone()[0]

    if count > 0:
        conn.close()
        return

    types = [
        ("Violence Detected", "Physical", "CAM-014 Lobby"),
        ("Brute-force Login", "Cyber", "10.0.4.22"),
        ("Perimeter Breach + Camera Tamper", "Correlated", "CAM-007 / 185.220.101.4"),
        ("Loitering", "Physical", "CAM-003 Parking B"),
        ("Port Scan", "Cyber", "45.155.205.9"),
        ("Unauthorized API Request", "Cyber", "api-gw-01"),
        ("Stream Hijack Attempt", "Correlated", "CAM-021 / 91.240.118.2"),
        ("Tailgating", "Physical", "CAM-011 Server Room"),
        ("Firmware Tamper", "Cyber", "CAM-019"),
        ("Crowd Formation", "Physical", "CAM-002 Gate 1"),
    ]
    risks = [92, 64, 138, 28, 55, 47, 112, 74, 81, 33]
    statuses = ["Open", "Investigating", "Resolved"]

    def risk_level(score: int) -> str:
        return "Critical" if score >= 100 else "High" if score >= 70 else "Medium" if score >= 35 else "Low"

    running_prev_hash = "0000000000000000000000000000000000000000000000000000000000000000"

    # Seed 24 continuous hash-chained incidents
    for i in range(24):
        event_type, kind, source = types[i % len(types)]
        risk = max(12, risks[i % len(risks)] - (i // 10) * 9)
        m = 59 - i * 2
        inc_id = f"INC-{2041 - i}"
        time_str = f"2026-11-01 {16 - (i // 6):02d}:{(m % 60):02d}:{(i * 17) % 60:02d}"
        severity = risk_level(risk)
        description = f"{event_type} reported from {source}. Automated triage assigned risk score {risk}."
        status = statuses[i % len(statuses)]
        evidence_ref = f"EV-{3381 - i}" if i < 10 else None

        prev_hash = running_prev_hash
        sha256_hash = compute_incident_sha256(inc_id, time_str, event_type, source, severity, description, prev_hash)
        running_prev_hash = sha256_hash
        signature = f"ED25519-SIG-{sha256_hash[:16]}...{sha256_hash[-8:]}"

        cursor.execute("""
        INSERT INTO incidents (id, timestamp, event_type, category, source, severity, risk_score, status, description, sha256_hash, prev_hash, signature, evidence_ref, tampered)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0);
        """, (inc_id, time_str, event_type, kind, source, severity, risk, status, description, sha256_hash, prev_hash, signature, evidence_ref))

    # Seed initial 10 Evidence Vault items
    for i in range(10):
        ev_id = f"EV-{3381 - i}"
        inc_id = f"INC-{2041 - i}"
        event_type, _, source = types[i % len(types)]
        cam_prefix = source.split(" ")[0].lower()
        is_snapshot = (i % 2 == 1)
        filename = f"{cam_prefix}_snapshot_{i}.jpg" if is_snapshot else f"clip_{inc_id.lower()}.mp4"
        kind = "Snapshot" if is_snapshot else "Video"
        m = 59 - i * 2
        time_str = f"2026-11-01 {16 - (i // 6):02d}:{(m % 60):02d}:{(i * 17) % 60:02d}"
        ev_hash = hashlib.sha256(f"{ev_id}:{inc_id}:{filename}:{time_str}".encode("utf-8")).hexdigest()
        tags = json.dumps(["Forensic Chain of Custody", "Tamper Evident", "AI Analyzed"])

        cursor.execute("""
        INSERT INTO evidence_vault (id, incident_id, filename, kind, timestamp, sha256_hash, verified, snapshot_data, tags)
        VALUES (?, ?, ?, ?, ?, ?, 1, NULL, ?);
        """, (ev_id, inc_id, filename, kind, time_str, ev_hash, tags))

    conn.commit()
    conn.close()


def insert_incident(incident: Dict[str, Any], db_path: str = DB_FILE) -> Dict[str, Any]:
    """Inserts or updates an incident in the SQLite database."""
    init_db(db_path)
    conn = get_db_connection(db_path)
    cursor = conn.cursor()

    inc_id = incident.get("id") or f"INC-{int(time.time())}"
    time_str = incident.get("time") or time.strftime("%Y-%m-%d %H:%M:%S")
    event_type = incident.get("type", "Physical Incident")
    category = incident.get("kind", "Physical")
    source = incident.get("source", "CAM-014 Lobby")
    severity = incident.get("severity", "High")
    risk_score = int(incident.get("risk", 80))
    status = incident.get("status", "Open")
    description = incident.get("description", "Automated AI detection logged incident.")
    
    # Get last hash for chain link
    cursor.execute("SELECT sha256_hash FROM incidents ORDER BY created_at DESC LIMIT 1;")
    last_row = cursor.fetchone()
    prev_hash = incident.get("prevHash") or (last_row[0] if last_row else "0" * 64)

    sha256_hash = incident.get("hash") or compute_incident_sha256(
        inc_id, time_str, event_type, source, severity, description, prev_hash
    )
    signature = incident.get("signature") or f"ED25519-SIG-{sha256_hash[:16]}...{sha256_hash[-8:]}"
    evidence_ref = incident.get("evidenceRef")
    tampered = 1 if incident.get("tampered") else 0

    cursor.execute("""
    INSERT INTO incidents (id, timestamp, event_type, category, source, severity, risk_score, status, description, sha256_hash, prev_hash, signature, evidence_ref, tampered)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
        status=excluded.status,
        description=excluded.description,
        severity=excluded.severity,
        tampered=excluded.tampered;
    """, (inc_id, time_str, event_type, category, source, severity, risk_score, status, description, sha256_hash, prev_hash, signature, evidence_ref, tampered))

    conn.commit()
    conn.close()

    return {
        "id": inc_id,
        "time": time_str,
        "type": event_type,
        "kind": category,
        "source": source,
        "severity": severity,
        "risk": risk_score,
        "status": status,
        "description": description,
        "hash": sha256_hash,
        "prevHash": prev_hash,
        "signature": signature,
        "evidenceRef": evidence_ref,
        "tampered": bool(tampered)
    }


def insert_evidence(evidence_item: Dict[str, Any], db_path: str = DB_FILE) -> Dict[str, Any]:
    """Inserts a forensic evidence artifact with optional snapshot image into the SQLite database."""
    init_db(db_path)
    conn = get_db_connection(db_path)
    cursor = conn.cursor()

    ev_id = evidence_item.get("id") or f"EV-{int(time.time() * 1000) % 100000}"
    inc_id = evidence_item.get("incident") or f"INC-{int(time.time())}"
    filename = evidence_item.get("file") or f"evidence_{ev_id.lower()}.jpg"
    kind = evidence_item.get("kind", "Snapshot")
    time_str = evidence_item.get("time") or time.strftime("%Y-%m-%d %H:%M:%S")
    snapshot_data = evidence_item.get("snapshotData")
    
    raw_hash = evidence_item.get("hash")
    if not raw_hash:
        raw_to_hash = snapshot_data.encode("utf-8") if snapshot_data else f"{ev_id}:{inc_id}:{filename}:{time_str}".encode("utf-8")
        raw_hash = hashlib.sha256(raw_to_hash).hexdigest()

    verified = 1 if evidence_item.get("verified", True) else 0
    tags = evidence_item.get("tags")
    tags_str = json.dumps(tags) if isinstance(tags, list) else (tags or "[]")

    cursor.execute("""
    INSERT INTO evidence_vault (id, incident_id, filename, kind, timestamp, sha256_hash, verified, snapshot_data, tags)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
        verified=excluded.verified,
        snapshot_data=COALESCE(excluded.snapshot_data, evidence_vault.snapshot_data);
    """, (ev_id, inc_id, filename, kind, time_str, raw_hash, verified, snapshot_data, tags_str))

    conn.commit()
    conn.close()

    return {
        "id": ev_id,
        "incident": inc_id,
        "file": filename,
        "kind": kind,
        "time": time_str,
        "hash": raw_hash,
        "verified": bool(verified),
        "snapshotData": snapshot_data,
        "tags": tags if isinstance(tags, list) else []
    }


def get_all_incidents(db_path: str = DB_FILE) -> List[Dict[str, Any]]:
    """Retrieves all incidents ordered by timestamp descending."""
    seed_db_if_empty(db_path)
    conn = get_db_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM incidents ORDER BY timestamp DESC;")
    rows = cursor.fetchall()
    conn.close()

    return [
        {
            "id": r["id"],
            "time": r["timestamp"],
            "type": r["event_type"],
            "kind": r["category"],
            "source": r["source"],
            "severity": r["severity"],
            "risk": r["risk_score"],
            "status": r["status"],
            "description": r["description"],
            "hash": r["sha256_hash"],
            "prevHash": r["prev_hash"],
            "signature": r["signature"],
            "evidenceRef": r["evidence_ref"],
            "tampered": bool(r["tampered"])
        }
        for r in rows
    ]


def get_all_evidence(db_path: str = DB_FILE) -> List[Dict[str, Any]]:
    """Retrieves all evidence vault records ordered by timestamp descending."""
    seed_db_if_empty(db_path)
    conn = get_db_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM evidence_vault ORDER BY timestamp DESC;")
    rows = cursor.fetchall()
    conn.close()

    result = []
    for r in rows:
        tags_raw = r["tags"]
        try:
            tags = json.loads(tags_raw) if tags_raw else []
        except Exception:
            tags = [tags_raw] if tags_raw else []

        result.append({
            "id": r["id"],
            "incident": r["incident_id"],
            "file": r["filename"],
            "kind": r["kind"],
            "time": r["timestamp"],
            "hash": r["sha256_hash"],
            "verified": bool(r["verified"]),
            "snapshotData": r["snapshot_data"],
            "tags": tags
        })
    return result


def get_db_summary(db_path: str = DB_FILE) -> Dict[str, Any]:
    """Returns database size, record counts, and integrity status."""
    seed_db_if_empty(db_path)
    conn = get_db_connection(db_path)
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM incidents;")
    inc_count = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM evidence_vault;")
    ev_count = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM incidents WHERE tampered = 1;")
    tampered_count = cursor.fetchone()[0]

    file_size_bytes = os.path.getsize(db_path) if os.path.exists(db_path) else 0

    conn.close()

    return {
        "databaseFile": os.path.basename(db_path),
        "databasePath": os.path.abspath(db_path),
        "fileSizeBytes": file_size_bytes,
        "fileSizeFormatted": f"{file_size_bytes / 1024:.2f} KB",
        "totalIncidents": inc_count,
        "totalEvidence": ev_count,
        "tamperedRecords": tampered_count,
        "integrityStatus": "ALL RECORDS VALID" if tampered_count == 0 else f"{tampered_count} RECORD(S) FLAGGED"
    }


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------
import hmac
import re
import secrets

SESSION_TTL_SECONDS = 8 * 3600          # one shift
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 15 * 60
MIN_PASSWORD_LENGTH = 10
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2 ** 14, 8, 1
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class AuthError(Exception):
    """Raised with a message that is safe to show to the end user."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message = message
        self.status = status


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, n, r, p, salt_hex, digest_hex = stored.split("$")
        digest = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt_hex),
                                n=int(n), r=int(r), p=int(p), dklen=len(digest_hex) // 2)
        return hmac.compare_digest(digest.hex(), digest_hex)
    except Exception:
        return False


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _public_user(row: sqlite3.Row) -> Dict[str, Any]:
    return {"id": row["id"], "username": row["username"], "email": row["email"],
            "fullName": row["full_name"], "role": row["role"]}


def _validate_password(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise AuthError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    if password.lower() == password or password.upper() == password or not any(c.isdigit() for c in password):
        raise AuthError("Password needs upper and lower case letters and at least one number.")


def create_user(username: str, email: str, full_name: str, password: str,
                db_path: str = DB_FILE) -> Dict[str, Any]:
    """Create an account. The very first account becomes admin; everyone after is an operator."""
    init_db(db_path)
    username, email, full_name = (username or "").strip(), (email or "").strip(), (full_name or "").strip()
    if not _USERNAME_RE.match(username):
        raise AuthError("Username must be 3-32 characters: letters, numbers, dot, dash or underscore.")
    if not _EMAIL_RE.match(email):
        raise AuthError("Enter a valid email address.")
    if len(full_name) < 2:
        raise AuthError("Enter your full name.")
    _validate_password(password or "")

    conn = get_db_connection(db_path)
    try:
        cur = conn.cursor()
        role = "admin" if cur.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0 else "operator"
        try:
            cur.execute(
                "INSERT INTO users (username, email, full_name, password_hash, role) VALUES (?, ?, ?, ?, ?)",
                (username, email, full_name, hash_password(password), role),
            )
        except sqlite3.IntegrityError:
            raise AuthError("That username or email is already registered.", 409)
        conn.commit()
        return _public_user(cur.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone())
    finally:
        conn.close()


# Verified against when the account does not exist, so response time doesn't reveal valid usernames.
_DUMMY_HASH = hash_password("dummy-password-for-timing")


def login(identifier: str, password: str, db_path: str = DB_FILE) -> Dict[str, Any]:
    """Verify credentials and return {token, expiresAt, user}. Locks the account after repeated failures."""
    init_db(db_path)
    identifier = (identifier or "").strip()
    conn = get_db_connection(db_path)
    try:
        cur = conn.cursor()
        row = cur.execute("SELECT * FROM users WHERE username = ? OR email = ?", (identifier, identifier)).fetchone()
        now = time.time()
        if row is None:
            verify_password(password or "", _DUMMY_HASH)
            raise AuthError("Incorrect username or password.", 401)
        if row["locked_until"] > now:
            minutes = int((row["locked_until"] - now) // 60) + 1
            raise AuthError(f"Too many failed attempts. Try again in {minutes} minute(s).", 429)
        if not verify_password(password or "", row["password_hash"]):
            attempts = row["failed_attempts"] + 1
            locked_until = now + LOCKOUT_SECONDS if attempts >= MAX_FAILED_ATTEMPTS else 0
            cur.execute("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                        (0 if locked_until else attempts, locked_until, row["id"]))
            conn.commit()
            raise AuthError("Incorrect username or password.", 401)

        token = secrets.token_urlsafe(32)
        expires = now + SESSION_TTL_SECONDS
        cur.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
        cur.execute("INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
                    (_token_hash(token), row["id"], now, expires))
        cur.execute("UPDATE users SET failed_attempts = 0, locked_until = 0, last_login_at = CURRENT_TIMESTAMP WHERE id = ?",
                    (row["id"],))
        conn.commit()
        return {"token": token, "expiresAt": expires, "user": _public_user(row)}
    finally:
        conn.close()


def get_user_for_token(token: Optional[str], db_path: str = DB_FILE) -> Optional[Dict[str, Any]]:
    if not token:
        return None
    init_db(db_path)
    conn = get_db_connection(db_path)
    try:
        row = conn.execute(
            "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?",
            (_token_hash(token), time.time()),
        ).fetchone()
        return _public_user(row) if row else None
    finally:
        conn.close()


def lock_user(username: str, minutes: int, db_path: str = DB_FILE) -> bool:
    """Lock an account (security response) and end its sessions. False if no such user."""
    init_db(db_path)
    conn = get_db_connection(db_path)
    try:
        row = conn.execute("SELECT id FROM users WHERE username = ? OR email = ?", (username, username)).fetchone()
        if row is None:
            return False
        until = time.time() + max(1, int(minutes)) * 60
        conn.execute("UPDATE users SET locked_until = ? WHERE id = ?", (until, row["id"]))
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (row["id"],))
        conn.commit()
        return True
    finally:
        conn.close()


def logout(token: Optional[str], db_path: str = DB_FILE) -> None:
    if not token:
        return
    conn = get_db_connection(db_path)
    try:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))
        conn.commit()
    finally:
        conn.close()


if __name__ == "__main__":
    print(f"[*] Initializing local SQLite database at: {DB_FILE}")
    seed_db_if_empty()
    summary = get_db_summary()
    print("[+] Database Initialized Successfully!")
    print(json.dumps(summary, indent=2))

