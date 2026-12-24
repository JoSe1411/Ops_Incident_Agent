"""The case notebook: claiming a case and adding steps to it (§4.2, §5.2, §5.3)."""

from __future__ import annotations

import hashlib
import json
import math
import threading
from contextlib import contextmanager
from typing import Any, Iterator

import psycopg
from psycopg.types.json import Jsonb

from ops_agent.config import AppConfig
from ops_agent.db import get_connection

SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")

# Kinds that use up the step budget (§7.2, §7.3).
COUNTED_KINDS = ("llm_call", "tool_call", "validation_error")


class LostCaseError(Exception):
    """Another worker owns the case now: stop at once, write nothing more (§5.3)."""


def clean(value: Any) -> Any:
    """Make model output storable: JSONB refuses NUL, lone surrogates, NaN and infinity."""
    if isinstance(value, str):
        return value.replace("\0", "").encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, dict):
        return {clean(str(k)): clean(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [clean(v) for v in value]
    return value


def _store(conn: psycopg.Connection, cfg: AppConfig, payload: Any) -> Jsonb | None:
    """Payload for a step column; anything over the threshold goes to agent.blobs (§4.2)."""
    if payload is None:
        return None
    payload = clean(payload)
    text = json.dumps(payload, sort_keys=True)
    size = len(text.encode())
    if size <= int(cfg.raw["tools"]["blob_threshold_kb"]) * 1024:
        return Jsonb(payload)
    sha = hashlib.sha256(text.encode()).hexdigest()
    conn.execute(
        "INSERT INTO agent.blobs (sha256, content, size_bytes) VALUES (%s, %s, %s) "
        "ON CONFLICT (sha256) DO NOTHING",
        (sha, text, size),
    )
    return Jsonb({"blob_sha256": sha, "size_bytes": size})


def lease_times(cfg: AppConfig) -> tuple[float, float]:
    """(lease duration, heartbeat interval) in seconds."""
    lease = cfg.raw["lease"]
    prefix = "demo_" if lease["demo_mode"] else ""
    return float(lease[prefix + "duration_s"]), float(lease[prefix + "heartbeat_s"])


def claim_case(cfg: AppConfig, worker: str, case_id: int | None = None) -> dict[str, Any] | None:
    """Take one free case: most severe first, then oldest. Two workers never get the same one.

    Free means queued, approved and not started (acting, no lease), or in progress with an
    expired lease: its worker died or froze (§5.2). An acting case stays acting.
    A person may name a case; that also retries one that is waiting_for_model or failed.
    """
    statuses = ["queued"] if case_id is None else ["queued", "waiting_for_model", "failed"]
    with get_connection(cfg) as conn:
        while True:
            case = conn.execute(
                """
                SELECT * FROM agent.cases
                WHERE (status = ANY(%(statuses)s)
                       OR (status = 'acting' AND lease_expires_at IS NULL)
                       OR (status IN ('running', 'acting') AND lease_expires_at < NOW()))
                  AND (%(id)s::bigint IS NULL OR id = %(id)s)
                ORDER BY array_position(%(order)s, severity) DESC, created_at, id
                LIMIT 1
                FOR UPDATE SKIP LOCKED
                """,
                {"statuses": statuses, "id": case_id, "order": list(SEVERITIES)},
            ).fetchone()
            if case is None:
                return None
            takeovers = case["silent_takeovers"]
            if case["lease_expires_at"] is not None:
                takeovers += 1
                interrupt_open_steps(conn, cfg, case["id"], f"worker {case['lease_owner']} stopped responding")
                if takeovers >= cfg.raw["limits"]["quarantine_after"]:
                    _quarantine(conn, cfg, case, takeovers)
                    continue
            return conn.execute(
                """
                UPDATE agent.cases
                SET status = CASE status WHEN 'acting' THEN 'acting' ELSE 'running' END,
                    attempt = attempt + 1, lease_owner = %s, silent_takeovers = %s,
                    lease_expires_at = NOW() + make_interval(secs => %s), updated_at = NOW()
                WHERE id = %s
                RETURNING *
                """,
                (worker, takeovers, lease_times(cfg)[0], case["id"]),
            ).fetchone()


def _quarantine(
    conn: psycopg.Connection, cfg: AppConfig, case: dict[str, Any], takeovers: int
) -> None:
    """This case keeps killing its worker: nobody picks it up again (D9)."""
    conn.execute(
        "UPDATE agent.cases SET silent_takeovers = %s WHERE id = %s", (takeovers, case["id"])
    )
    release_case(conn, case["id"], "quarantined")
    cut_off = [
        f"step {s['seq']} {s['tool_name'] or s['kind']} (attempt {s['attempt']})"
        for s in load_steps(conn, case["id"]) if is_interrupted(s)
    ]
    cut_off += [
        f"{s['tool_name']} (tag {s['idempotency_key']}; unsure whether it happened, please check)"
        for s in open_actions(conn, case["id"])
    ]
    notify_approvers(
        conn, cfg, case["id"], "quarantined",
        f"Case {case['id']}: its worker died {takeovers} times, so it was set aside. "
        f"In progress at the time: {', '.join(cut_off) or 'no step; it died between steps'}.",
    )


@contextmanager
def fenced(
    cfg: AppConfig, case_id: int, attempt: int
) -> Iterator[tuple[psycopg.Connection, dict[str, Any]]]:
    """One transaction that may write to the case, only while this attempt still owns it.

    The row lock holds off a takeover until the transaction ends. Every write renews the lease.
    """
    with get_connection(cfg) as conn:
        case = conn.execute(
            """
            UPDATE agent.cases
            SET lease_expires_at = NOW() + make_interval(secs => %s), updated_at = NOW()
            WHERE id = %s AND attempt = %s AND status IN ('running', 'acting')
              AND lease_owner IS NOT NULL
            RETURNING *
            """,
            (lease_times(cfg)[0], case_id, attempt),
        ).fetchone()
        if case is None:
            raise LostCaseError(f"case {case_id}: attempt {attempt} no longer owns it")
        yield conn, case


@contextmanager
def heartbeat(cfg: AppConfig, case_id: int, attempt: int) -> Iterator[None]:
    """Renew the lease on a separate thread, so slow work does not look like a crash (§5.2).

    When the case is lost the thread just ends: the worker's next write is refused by fenced().
    """
    done = threading.Event()

    def beat() -> None:
        while not done.wait(lease_times(cfg)[1]):
            try:
                with fenced(cfg, case_id, attempt):
                    pass
            except LostCaseError:
                return
            except psycopg.OperationalError:
                continue  # database briefly away; if it stays away the lease expires by itself

    thread = threading.Thread(target=beat, daemon=True, name=f"heartbeat-{case_id}")
    thread.start()
    try:
        yield
    finally:
        done.set()
        thread.join()


def add_step(
    conn: psycopg.Connection,
    cfg: AppConfig,
    case: dict[str, Any],
    kind: str,
    *,
    status: str = "completed",
    tool_name: str | None = None,
    input: Any = None,
    output: Any = None,
) -> dict[str, Any]:
    """Append a step. The caller holds the case row lock, so seq has no races.

    An action step also gets its tag, case-<case_id>-step-<seq> (§9.2).
    """
    step = conn.execute(
        """
        INSERT INTO agent.steps (case_id, seq, attempt, kind, status, tool_name, input, output,
                                 idempotency_key)
        SELECT %(case)s, next.seq, %(attempt)s, %(kind)s, %(status)s, %(tool)s, %(input)s, %(output)s,
               CASE WHEN %(kind)s = 'action' THEN format('case-%%s-step-%%s', %(case)s, next.seq) END
        FROM (SELECT COALESCE(MAX(seq), 0) + 1 AS seq FROM agent.steps WHERE case_id = %(case)s) next
        RETURNING id, seq, idempotency_key
        """,
        {
            "case": case["id"],
            "attempt": case["attempt"],
            "kind": kind,
            "status": status,
            "tool": clean(tool_name),
            "input": _store(conn, cfg, input),
            "output": _store(conn, cfg, output),
        },
    ).fetchone()
    if kind in COUNTED_KINDS:
        conn.execute(
            "UPDATE agent.cases SET steps_used = steps_used + 1 WHERE id = %s", (case["id"],)
        )
    return step


def finish_step(
    conn: psycopg.Connection,
    cfg: AppConfig,
    step_id: int,
    status: str,
    output: Any,
    *,
    model: str | None = None,
    tokens_in: int = 0,
    tokens_out: int = 0,
    latency_ms: int | None = None,
) -> None:
    """Complete or fail a started step, once, and charge its tokens to the case."""
    row = conn.execute(
        """
        UPDATE agent.steps
        SET status = %s, output = %s, model = %s, tokens_in = %s, tokens_out = %s, latency_ms = %s
        WHERE id = %s AND status = 'started'
        RETURNING case_id
        """,
        (status, _store(conn, cfg, output), model,
         tokens_in if model else None, tokens_out if model else None, latency_ms, step_id),
    ).fetchone()
    if row is None:
        raise RuntimeError(f"step {step_id} is not open")
    conn.execute(
        "UPDATE agent.cases SET tokens_used = tokens_used + %s WHERE id = %s",
        (tokens_in + tokens_out, row["case_id"]),
    )


def fail_open_steps(conn: psycopg.Connection, cfg: AppConfig, case_id: int, reason: str) -> None:
    """Close whatever was in progress when the investigation stopped on an error."""
    for step in conn.execute(
        "SELECT id FROM agent.steps WHERE case_id = %s AND status = 'started' AND kind <> 'action'",
        (case_id,),
    ).fetchall():
        finish_step(conn, cfg, step["id"], "failed", {"error": reason})


def interrupt_open_steps(
    conn: psycopg.Connection, cfg: AppConfig, case_id: int, reason: str
) -> None:
    """Close steps that were cut off. They got no result, so the next worker does them again.

    Never an action: it may have happened, so it stays open and goes through recovery (§9.3).
    """
    for step in conn.execute(
        "SELECT id FROM agent.steps WHERE case_id = %s AND status = 'started' AND kind <> 'action'",
        (case_id,),
    ).fetchall():
        finish_step(conn, cfg, step["id"], "failed", {"interrupted": True, "error": reason})


def open_actions(conn: psycopg.Connection, case_id: int) -> list[dict[str, Any]]:
    """Actions whose outcome is unknown: sent or about to be sent, no result recorded."""
    return conn.execute(
        "SELECT * FROM agent.steps WHERE case_id = %s AND kind = 'action' AND status = 'started' "
        "ORDER BY seq",
        (case_id,),
    ).fetchall()


def is_interrupted(step: dict[str, Any]) -> bool:
    return step["status"] == "failed" and step["output"].get("interrupted") is True


def load_steps(conn: psycopg.Connection, case_id: int) -> list[dict[str, Any]]:
    """All steps in order, with blob pointers replaced by their content."""
    steps = conn.execute(
        "SELECT * FROM agent.steps WHERE case_id = %s ORDER BY seq", (case_id,)
    ).fetchall()
    for step in steps:
        for column in ("input", "output"):
            value = step[column]
            if isinstance(value, dict) and set(value) == {"blob_sha256", "size_bytes"}:
                content = conn.execute(
                    "SELECT content FROM agent.blobs WHERE sha256 = %s", (value["blob_sha256"],)
                ).fetchone()["content"]
                if hashlib.sha256(content.encode()).hexdigest() != value["blob_sha256"]:
                    raise RuntimeError(f"blob for step {step['id']} does not match its hash")
                step[column] = json.loads(content)
    return steps


def release_case(conn: psycopg.Connection, case_id: int, status: str) -> None:
    conn.execute(
        "UPDATE agent.cases SET status = %s, lease_owner = NULL, lease_expires_at = NULL, "
        "updated_at = NOW() WHERE id = %s",
        (status, case_id),
    )


def record_severity(
    conn: psycopg.Connection,
    case_id: int,
    old: str | None,
    new: str,
    by_type: str,
    by: str,
    reason: str,
) -> None:
    conn.execute(
        "INSERT INTO agent.severity_changes "
        "(case_id, old_severity, new_severity, changed_by_type, changed_by, reason) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        (case_id, old, new, by_type, by, reason),
    )


def notify_approvers(
    conn: psycopg.Connection, cfg: AppConfig, case_id: int, kind: str, message: str,
    escalate: bool = False,
) -> None:
    people = [p["username"] for p in cfg.raw["people"]["approvers"]]
    if escalate:
        people.append(cfg.raw["people"]["escalation_contact"])
    for person in dict.fromkeys(people):
        conn.execute(
            "INSERT INTO agent.notifications (case_id, recipient, kind, message) "
            "VALUES (%s, %s, %s, %s)",
            (case_id, person, kind, clean(message)),
        )
