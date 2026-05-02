"""
Env vars:
  SESSION_DB_DIR      (optional, default data/)
  SESSION_TTL_MINUTES (optional, default 60)
"""

import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

_DB_DIR = Path(os.environ.get("SESSION_DB_DIR", "data"))
_TTL = int(os.environ.get("SESSION_TTL_MINUTES", "60"))

_SCHEMA = """
CREATE TABLE IF NOT EXISTS results (
    step        TEXT NOT NULL PRIMARY KEY,
    data        TEXT NOT NULL,
    written_at  TEXT NOT NULL
);
"""


def _db_path(session_id: str) -> Path:
    return _DB_DIR / f"{session_id}.db"


def _connect(session_id: str) -> sqlite3.Connection:
    _DB_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(_db_path(session_id))
    conn.execute(_SCHEMA)
    conn.commit()
    return conn


def write(session_id: str, step: str, data: list | dict) -> None:
    conn = _connect(session_id)
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT OR REPLACE INTO results (step, data, written_at) VALUES (?, ?, ?)",
        (step, json.dumps(data), now),
    )
    conn.commit()
    conn.close()


def read(session_id: str, step: str) -> list | dict | None:
    path = _db_path(session_id)
    if not path.exists():
        return None
    conn = sqlite3.connect(path)
    row = conn.execute("SELECT data FROM results WHERE step = ?", (step,)).fetchone()
    conn.close()
    return json.loads(row[0]) if row else None


def delete_session(session_id: str) -> None:
    path = _db_path(session_id)
    if path.exists():
        path.unlink()


def purge_expired() -> int:
    count = 0
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=_TTL)
    for db_file in _DB_DIR.glob("*.db"):
        try:
            conn = sqlite3.connect(db_file)
            row = conn.execute("SELECT MAX(written_at) FROM results").fetchone()
            conn.close()
            if row[0] and datetime.fromisoformat(row[0]) < cutoff:
                db_file.unlink()
                count += 1
        except Exception:
            pass
    return count
