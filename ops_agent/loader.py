"""Synthetic log loader with secret masking and suspicious line flagging."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psycopg

from ops_agent.config import AppConfig
from ops_agent.db import get_connection
from ops_agent.security import is_suspicious_line, mask_pem_blocks, mask_secrets

_LOG_LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+"
    r"(?P<level>DEBUG|INFO|WARNING|ERROR|CRITICAL|FATAL)\s+"
    r"(?P<host>\S+)\s+"
    r"\[(?P<req>[^\]]+)\]\s+"
    r"(?P<message>.*)$"
)

TEST_DB_NAME = "ops_agent_test"


class MemoryProtectedError(RuntimeError):
    """Raised when --reset is refused to protect agent.incidents or the working database."""


@dataclass(frozen=True)
class ParsedLogLine:
    job_run_id: int
    source: str
    host: str
    ts: datetime
    level: str
    request_id: str | None
    message: str
    suspicious: bool


@dataclass(frozen=True)
class ParseResult:
    rows: list[ParsedLogLine]
    continuation_lines: int
    orphan_lines: int


@dataclass
class _RawLogRow:
    job_run_id: int
    source: str
    host: str
    ts: datetime
    level: str
    request_id: str | None
    raw_message: str


def _find_first_timestamp(lines: list[str], fallback_ts: datetime | None) -> datetime:
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        match = _LOG_LINE_RE.match(line)
        if match:
            return datetime.fromisoformat(match.group("ts").replace("Z", "+00:00"))
    return fallback_ts or datetime.now(timezone.utc)


def parse_raw_log_text(
    raw_text: str,
    job_run_id: int,
    source: str,
    fallback_ts: datetime | None = None,
) -> ParseResult:
    """Parse raw log text, joining continuations before masking once (F13, F14)."""
    cleaned_text = mask_pem_blocks(raw_text)
    raw_lines = cleaned_text.splitlines()
    first_ts: datetime | None = None

    raw_rows: list[_RawLogRow] = []
    continuation_lines = 0
    orphan_lines = 0

    for raw_line in raw_lines:
        line = raw_line.strip()
        if not line:
            continue
        match = _LOG_LINE_RE.match(line)
        if not match:
            if raw_rows:
                raw_rows[-1].raw_message = f"{raw_rows[-1].raw_message} {line}"
                continuation_lines += 1
            else:
                if first_ts is None:
                    first_ts = _find_first_timestamp(raw_lines, fallback_ts)
                raw_rows.append(
                    _RawLogRow(
                        job_run_id=job_run_id,
                        source=source,
                        host="unknown",
                        ts=first_ts,
                        level="INFO",
                        request_id=None,
                        raw_message=line,
                    )
                )
                orphan_lines += 1
            continue

        ts = datetime.fromisoformat(match.group("ts").replace("Z", "+00:00"))
        if first_ts is None:
            first_ts = ts
        req = match.group("req")
        request_id = None if req == "-" else req

        raw_rows.append(
            _RawLogRow(
                job_run_id=job_run_id,
                source=source,
                host=match.group("host"),
                ts=ts,
                level=match.group("level"),
                request_id=request_id,
                raw_message=match.group("message"),
            )
        )

    rows: list[ParsedLogLine] = []
    for raw_row in raw_rows:
        masked_msg = mask_secrets(raw_row.raw_message)
        rows.append(
            ParsedLogLine(
                job_run_id=raw_row.job_run_id,
                source=raw_row.source,
                host=raw_row.host,
                ts=raw_row.ts,
                level=raw_row.level,
                request_id=raw_row.request_id,
                message=masked_msg,
                suspicious=is_suspicious_line(masked_msg),
            )
        )

    return ParseResult(
        rows=rows,
        continuation_lines=continuation_lines,
        orphan_lines=orphan_lines,
    )


def insert_log_lines(conn: psycopg.Connection, lines: list[ParsedLogLine]) -> int:
    """Bulk-insert parsed, masked log lines into ops.log_lines."""
    if not lines:
        return 0
    with conn.cursor() as cur:
        with cur.copy(
            "COPY ops.log_lines (job_run_id, source, host, ts, level, request_id, message, suspicious) FROM STDIN"
        ) as copy:
            for row in lines:
                copy.write_row(
                    (
                        row.job_run_id,
                        row.source,
                        row.host,
                        row.ts,
                        row.level,
                        row.request_id,
                        row.message,
                        row.suspicious,
                    )
                )
    return len(lines)


def load_run_logs_from_files(
    conn: psycopg.Connection,
    job_run_id: int,
    log_files: dict[str, str],
    base_dir: Path,
    fallback_ts: datetime | None = None,
) -> tuple[int, int, int]:
    """Load raw log files for a single job run into ops.log_lines.

    Returns (lines_inserted, continuation_lines, orphan_lines).
    """
    all_lines: list[ParsedLogLine] = []
    continuation_lines = 0
    orphan_lines = 0
    for source, rel_path in sorted(log_files.items()):
        path = base_dir / rel_path
        raw_text = path.read_text(encoding="utf-8")
        res = parse_raw_log_text(
            raw_text,
            job_run_id=job_run_id,
            source=source,
            fallback_ts=fallback_ts,
        )
        all_lines.extend(res.rows)
        continuation_lines += res.continuation_lines
        orphan_lines += res.orphan_lines
    inserted = insert_log_lines(conn, all_lines)
    return inserted, continuation_lines, orphan_lines


def _upsert_hosts(conn: psycopg.Connection, hosts: list[dict[str, str]]) -> None:
    with conn.cursor() as cur:
        cur.executemany(
            """
            INSERT INTO ops.hosts (name, role, environment)
            VALUES (%(name)s, %(role)s, %(environment)s)
            ON CONFLICT (name) DO UPDATE
                SET role = EXCLUDED.role,
                    environment = EXCLUDED.environment
            """,
            hosts,
        )


def _upsert_commits(conn: psycopg.Connection, commits: list[dict[str, Any]]) -> None:
    with conn.cursor() as cur:
        cur.executemany(
            """
            INSERT INTO ops.commits (commit_sha, committed_at, author, summary, changed_files)
            VALUES (%(commit_sha)s, %(committed_at)s, %(author)s, %(summary)s, %(changed_files)s)
            ON CONFLICT (commit_sha) DO UPDATE
                SET committed_at = EXCLUDED.committed_at,
                    author = EXCLUDED.author,
                    summary = EXCLUDED.summary,
                    changed_files = EXCLUDED.changed_files
            """,
            commits,
        )


def load_synthetic_dataset(
    cfg: AppConfig,
    data_dir: Path | None = None,
    reset: bool = False,
    include_memory: bool = False,
) -> dict[str, int]:
    """Load generated synthetic dataset (hosts, commits, job runs, snapshots, logs) into Postgres."""
    base_dir = data_dir or cfg.synthetic_dir
    manifest_path = base_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Manifest not found at {manifest_path}; run 'generate' first.")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    runs_inserted = 0
    runs_skipped = 0
    lines_inserted = 0
    continuation_lines = 0
    orphan_lines = 0
    suspicious_count = 0

    with get_connection(cfg, role="rw") as conn:
        if reset:
            db_name = str(conn.execute("SELECT current_database() AS db").fetchone()["db"])
            if db_name != TEST_DB_NAME:
                raise MemoryProtectedError(
                    f"Refusing --reset on database {db_name!r}: its notebook is append-only. "
                    f"--reset only works on {TEST_DB_NAME!r}."
                )
            inc_count = int(
                conn.execute("SELECT COUNT(*) AS cnt FROM agent.incidents").fetchone()["cnt"]
            )
            if inc_count > 0 and not include_memory:
                raise MemoryProtectedError(
                    f"Refusing --reset: agent.incidents contains {inc_count} confirmed row(s). "
                    "Pass --include-memory to also delete confirmed incidents and all agent state."
                )
            # The test database is owned by agent_rw, so it may lift its own triggers here.
            # On a hardened database this ALTER is refused by Postgres.
            protected = ("agent.steps", "agent.approvals", "agent.severity_changes")
            for table in protected:
                conn.execute(f"ALTER TABLE {table} DISABLE TRIGGER USER")
            conn.execute(
                "TRUNCATE TABLE agent.approvals, agent.notifications, agent.severity_changes, "
                "agent.steps, agent.incidents, agent.cases, agent.blobs, agent.provider_usage, "
                "ops.log_lines, ops.disk_usage, ops.service_status, ops.job_runs "
                "RESTART IDENTITY CASCADE"
            )
            for table in protected:
                conn.execute(f"ALTER TABLE {table} ENABLE TRIGGER USER")

        _upsert_hosts(conn, manifest["hosts"])
        _upsert_commits(conn, manifest["commits"])

        with conn.cursor() as cur:
            for run in manifest.get("succeeded_runs", []):
                cur.execute(
                    """
                    INSERT INTO ops.job_runs
                        (incident_ref, job_name, environment, playbook, commit_sha, hosts,
                         status, failed_task, started_at, finished_at)
                    VALUES
                        (%(incident_ref)s, %(job_name)s, %(environment)s, %(playbook)s, %(commit_sha)s,
                         %(hosts)s, %(status)s, %(failed_task)s, %(started_at)s, %(finished_at)s)
                    ON CONFLICT (incident_ref) DO NOTHING
                    """,
                    run,
                )

            for inc in manifest["incidents"]:
                cur.execute(
                    """
                    INSERT INTO ops.job_runs
                        (incident_ref, job_name, environment, playbook, commit_sha, hosts,
                         status, failed_task, started_at, finished_at)
                    VALUES
                        (%(incident_ref)s, %(job_name)s, %(environment)s, %(playbook)s, %(commit_sha)s,
                         %(hosts)s, %(status)s, %(failed_task)s, %(started_at)s, %(finished_at)s)
                    ON CONFLICT (incident_ref) DO NOTHING
                    RETURNING id
                    """,
                    inc,
                )
                row = cur.fetchone()
                if row is None:
                    runs_skipped += 1
                    continue

                job_run_id = int(row["id"])
                runs_inserted += 1

                if inc.get("disk_snapshots"):
                    cur.executemany(
                        "INSERT INTO ops.disk_usage (host, ts, mount, value) VALUES (%(host)s, %(ts)s, %(mount)s, %(value)s)",
                        inc["disk_snapshots"],
                    )
                if inc.get("service_snapshots"):
                    cur.executemany(
                        "INSERT INTO ops.service_status (host, ts, service, value) VALUES (%(host)s, %(ts)s, %(service)s, %(value)s)",
                        inc["service_snapshots"],
                    )

                fallback_ts = datetime.fromisoformat(inc["started_at"])
                ins, cont, orphans = load_run_logs_from_files(
                    conn, job_run_id, inc["log_files"], base_dir, fallback_ts=fallback_ts
                )
                lines_inserted += ins
                continuation_lines += cont
                orphan_lines += orphans

            cur.execute("SELECT COUNT(*) AS cnt FROM ops.log_lines WHERE suspicious = TRUE")
            suspicious_count = int(cur.fetchone()["cnt"])

    return {
        "runs_inserted": runs_inserted,
        "runs_skipped": runs_skipped,
        "lines_inserted": lines_inserted,
        "continuation_lines": continuation_lines,
        "orphan_lines": orphan_lines,
        "suspicious_lines": suspicious_count,
    }
