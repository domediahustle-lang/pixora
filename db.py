"""SQLite (local) or Turso LibSQL (production) database access."""
from __future__ import annotations

import os
import sqlite3
import threading
import urllib.parse
from contextlib import contextmanager
from typing import Any, List, Optional, Sequence

try:
    import libsql_client
except ImportError:
    libsql_client = None  # type: ignore

IS_VERCEL = os.getenv("VERCEL", "").strip() != ""


def _turso_prefer_http_transport() -> bool:
    """HTTP (stateless) avoids WebSocket/Hrana issues on some serverless runtimes."""
    v = os.getenv("TURSO_USE_HTTP", "").strip().lower()
    if v in ("0", "false", "no"):
        return False
    if v in ("1", "true", "yes"):
        return True
    return IS_VERCEL


def _turso_connection_url() -> str:
    """Turso dashboard often shows libsql://…; on Vercel we use https://… (SQL over HTTP)."""
    raw = os.getenv("TURSO_DATABASE_URL", "").strip()
    if not raw or not _turso_prefer_http_transport():
        return raw
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme != "libsql":
        return raw
    return urllib.parse.urlunparse(
        ("https", parsed.netloc, parsed.path or "", "", "", "")
    )


def use_turso() -> bool:
    """True when Turso env is set and the libsql client is available (read at call time)."""
    return bool(
        os.getenv("TURSO_DATABASE_URL", "").strip()
        and os.getenv("TURSO_AUTH_TOKEN", "").strip()
        and libsql_client is not None
    )


def _sqlite_db_path() -> str:
    u = os.getenv("TURSO_DATABASE_URL", "").strip()
    t = os.getenv("TURSO_AUTH_TOKEN", "").strip()
    if IS_VERCEL and not (u and t):
        return "/tmp/instantphotos.db"
    return os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "instantphotos.db"
    )


def db_health_info() -> dict:
    raw_url = os.getenv("TURSO_DATABASE_URL", "").strip()
    via_https = bool(
        raw_url.startswith("libsql://") and _turso_connection_url().startswith("https://")
    )
    return {
        "on_vercel": IS_VERCEL,
        "turso_url_set": bool(raw_url),
        "turso_token_set": bool(os.getenv("TURSO_AUTH_TOKEN", "").strip()),
        "libsql_imported": libsql_client is not None,
        "using_turso": use_turso(),
        "turso_libsql_rewritten_to_https": via_https,
    }


class SqliteBackend:
    def __init__(self, conn: sqlite3.Connection):
        self._conn = conn

    def fetchone(
        self, sql: str, params: Optional[Sequence[Any]] = None
    ) -> Optional[sqlite3.Row]:
        return self._conn.execute(sql, params or ()).fetchone()

    def fetchall(
        self, sql: str, params: Optional[Sequence[Any]] = None
    ) -> List[sqlite3.Row]:
        return self._conn.execute(sql, params or ()).fetchall()

    def execute(self, sql: str, params: Optional[Sequence[Any]] = None) -> None:
        self._conn.execute(sql, params or ())

    def commit(self) -> None:
        self._conn.commit()


class TursoBackend:
    def __init__(self, client: Any):
        self._client = client

    @staticmethod
    def _args(params: Optional[Sequence[Any]]) -> Optional[List[Any]]:
        if params is None:
            return None
        return list(params)

    def fetchone(self, sql: str, params: Optional[Sequence[Any]] = None) -> Any:
        rs = self._client.execute(sql, self._args(params))
        return rs.rows[0] if rs.rows else None

    def fetchall(self, sql: str, params: Optional[Sequence[Any]] = None) -> List[Any]:
        rs = self._client.execute(sql, self._args(params))
        return list(rs.rows)

    def execute(self, sql: str, params: Optional[Sequence[Any]] = None) -> None:
        self._client.execute(sql, self._args(params))

    def commit(self) -> None:
        pass


_schema_lock = threading.Lock()
_schema_ready = False


@contextmanager
def _db_session():
    """One DB connection; used by init_db and get_db (avoids recursion)."""
    if use_turso():
        url = _turso_connection_url()
        token = os.getenv("TURSO_AUTH_TOKEN", "").strip()
        client = libsql_client.create_client_sync(  # type: ignore
            url, auth_token=token
        )
        try:
            yield TursoBackend(client)
        finally:
            client.close()
    else:
        conn = sqlite3.connect(
            _sqlite_db_path(),
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        try:
            yield SqliteBackend(conn)
        finally:
            conn.close()


def init_db() -> None:
    statements = [
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT UNIQUE NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_active TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            total_jobs INTEGER DEFAULT 0,
            total_images INTEGER DEFAULT 0
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_session_id TEXT NOT NULL,
            image_count INTEGER DEFAULT 0,
            total_copies INTEGER DEFAULT 0,
            status TEXT DEFAULT 'pending',
            error_message TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            processing_time_ms INTEGER DEFAULT 0
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_active TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS n8n_jobs (
            id TEXT PRIMARY KEY,
            account_id INTEGER NOT NULL,
            status TEXT DEFAULT 'pending',
            input_url TEXT,
            result_url TEXT,
            outfit TEXT DEFAULT 'none',
            bg_r INTEGER DEFAULT 255,
            bg_g INTEGER DEFAULT 255,
            bg_b INTEGER DEFAULT 255,
            template TEXT DEFAULT 'passport',
            frame_w INTEGER DEFAULT 600,
            frame_h INTEGER DEFAULT 750,
            pre_cropped INTEGER DEFAULT 0,
            error_message TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            copies INTEGER DEFAULT 6,
            paper_size TEXT DEFAULT '4x6',
            spacing INTEGER DEFAULT 10,
            border_px INTEGER DEFAULT 2
        )
        """,
    ]
    with _db_session() as db:
        for stmt in statements:
            db.execute(stmt.strip())
        db.commit()
    _ensure_column_account_id()


def _table_columns(db, table: str) -> List[str]:
    rows = db.fetchall(f"PRAGMA table_info({table})")
    out = []
    for r in rows:
        if hasattr(r, "keys"):
            out.append(r["name"])
        else:
            out.append(r[1])
    return out


def _ensure_column_account_id() -> None:
    with _db_session() as db:
        cols = _table_columns(db, "jobs")
        if "account_id" not in cols:
            db.execute("ALTER TABLE jobs ADD COLUMN account_id INTEGER")
            db.commit()


@contextmanager
def get_db():
    global _schema_ready
    if not _schema_ready:
        with _schema_lock:
            if not _schema_ready:
                init_db()
                _schema_ready = True
    with _db_session() as db:
        yield db