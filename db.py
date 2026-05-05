"""Supabase PostgreSQL database access (replaces SQLite/Turso)."""
from __future__ import annotations

import os
import threading
from contextlib import contextmanager
from typing import Any, List, Optional, Sequence

import psycopg2
import psycopg2.extras

IS_VERCEL = os.getenv("VERCEL", "").strip() != ""


def _database_url() -> str:
    """Return the Supabase PostgreSQL connection string."""
    return os.getenv("SUPABASE_DATABASE_URL", "").strip()


def use_supabase() -> bool:
    """True when a Supabase database URL is configured."""
    return bool(_database_url())


def db_health_info() -> dict:
    url = _database_url()
    info = {
        "on_vercel": IS_VERCEL,
        "supabase_url_set": bool(url),
        "using_supabase": use_supabase(),
        "url_preview": url[:50] + "..." if url and len(url) > 50 else url,
    }
    # Actually try to connect
    if url:
        try:
            import re as _re
            test_url = url
            m = _re.match(
                r"postgresql://postgres:([^@]+)@db\.([a-z0-9]+)\.supabase\.co:5432/postgres",
                test_url,
            )
            if m:
                password, project_ref = m.group(1), m.group(2)
                test_url = (
                    f"postgresql://postgres.{project_ref}:{password}"
                    f"@aws-0-ap-south-1.pooler.supabase.com:6543/postgres"
                )
            if "sslmode=" not in test_url:
                sep = "&" if "?" in test_url else "?"
                test_url = test_url + sep + "sslmode=require"
            conn = psycopg2.connect(test_url, connect_timeout=10)
            conn.close()
            info["connection"] = "OK"
        except Exception as e:
            info["connection"] = f"FAILED: {e}"
    return info


class PostgresBackend:
    """Thin wrapper matching the old SqliteBackend / TursoBackend interface."""

    def __init__(self, conn):
        self._conn = conn

    def fetchone(
        self, sql: str, params: Optional[Sequence[Any]] = None
    ) -> Optional[Any]:
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(sql, params or ())
            return cur.fetchone()

    def fetchall(
        self, sql: str, params: Optional[Sequence[Any]] = None
    ) -> List[Any]:
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(sql, params or ())
            return cur.fetchall()

    def execute(self, sql: str, params: Optional[Sequence[Any]] = None) -> None:
        with self._conn.cursor() as cur:
            cur.execute(sql, params or ())

    def commit(self) -> None:
        self._conn.commit()


_schema_lock = threading.Lock()
_schema_ready = False


@contextmanager
def _db_session():
    """One DB connection; used by init_db and get_db."""
    url = _database_url()
    if not url:
        raise RuntimeError(
            "SUPABASE_DATABASE_URL is not set. "
            "Please configure it in your environment variables."
        )

    # Auto-convert direct Supabase URL to pooler URL for serverless
    # Direct: postgresql://postgres:PASS@db.XXXX.supabase.co:5432/postgres
    # Pooler: postgresql://postgres.XXXX:PASS@aws-0-ap-south-1.pooler.supabase.com:6543/postgres
    import re as _re
    m = _re.match(
        r"postgresql://postgres:([^@]+)@db\.([a-z0-9]+)\.supabase\.co:5432/postgres",
        url,
    )
    if m:
        password, project_ref = m.group(1), m.group(2)
        url = (
            f"postgresql://postgres.{project_ref}:{password}"
            f"@aws-0-ap-south-1.pooler.supabase.com:6543/postgres"
        )
        print(f"[db] Auto-converted to pooler URL for serverless", flush=True)

    # Supabase requires SSL; append sslmode if not already present
    if "sslmode=" not in url:
        sep = "&" if "?" in url else "?"
        url = url + sep + "sslmode=require"
    try:
        conn = psycopg2.connect(url, connect_timeout=10)
    except Exception as e:
        print(f"[db] Connection failed: {e}", flush=True)
        raise
    try:
        yield PostgresBackend(conn)
    finally:
        conn.close()


def init_db() -> None:
    statements = [
        """
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            session_id TEXT UNIQUE NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_active TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            total_jobs INTEGER DEFAULT 0,
            total_images INTEGER DEFAULT 0
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS jobs (
            id SERIAL PRIMARY KEY,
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
            id SERIAL PRIMARY KEY,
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
    _ensure_column_google_sub()


def _table_columns(db, table: str) -> List[str]:
    rows = db.fetchall(
        "SELECT column_name FROM information_schema.columns WHERE table_name = %s",
        (table,),
    )
    return [r["column_name"] for r in rows]


def _ensure_column_account_id() -> None:
    with _db_session() as db:
        cols = _table_columns(db, "jobs")
        if "account_id" not in cols:
            db.execute("ALTER TABLE jobs ADD COLUMN account_id INTEGER")
            db.commit()


def _ensure_column_google_sub() -> None:
    """Add google_sub column to accounts table for Google OAuth linking."""
    with _db_session() as db:
        cols = _table_columns(db, "accounts")
        if "google_sub" not in cols:
            db.execute("ALTER TABLE accounts ADD COLUMN google_sub TEXT")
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