"""Read-only investigation tools with Layer 1-3 validation and output caps (§7.2, §9)."""

from __future__ import annotations

import difflib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable

import psycopg

from ops_agent.config import AppConfig
from ops_agent.db import get_connection
from ops_agent.memory import vector_literal
from ops_agent.signatures import compute_signature_hash, load_known_hosts, normalise_message

VALID_SOURCES: tuple[str, ...] = (
    "ansible",
    "nova-api",
    "nova-scheduler",
    "nova-compute",
    "libvirt",
    "rabbitmq",
    "mysql",
    "keystone",
    "neutron",
    "glance",
    "syslog",
    "ci",  # public evaluation set only: the working database holds no such lines
)

VALID_QUERY_NAMES: tuple[str, ...] = (
    "recent_runs_on_host",
    "previous_runs_of_job",
    "disk_usage",
    "service_status",
    "changes_since",
)

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

EmbedFn = Callable[[str], list[float]]

# Layer 1: tool definitions ("the handbook") in provider-neutral schema format.
TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "find_errors",
        "description": (
            "Find ERROR, CRITICAL, and FATAL log lines for the current job run, grouped by "
            "normalised message and ordered oldest first. Returns count, first/last timestamps, "
            "and one citable example_line_id per group (capped at 200 groups / ~4,000 tokens). "
            "If start_time/end_time are omitted, defaults to the job run window (or the last "
            "6 hours minus 1 second ending at finished_at if the run is >= 6 hours)."
        ),
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "required": ["source"],
            "properties": {
                "source": {
                    "type": "string",
                    "enum": list(VALID_SOURCES),
                    "description": "Log source name (e.g. 'ansible', 'rabbitmq', 'nova-compute').",
                },
                "host": {
                    "type": "string",
                    "description": "Optional host name belonging to this job run.",
                },
                "start_time": {
                    "type": "string",
                    "description": "Optional ISO-8601 UTC start time within job run range (±2h, window <6h).",
                },
                "end_time": {
                    "type": "string",
                    "description": "Optional ISO-8601 UTC end time within job run range (±2h, window <6h).",
                },
            },
        },
    },
    {
        "name": "read_around",
        "description": (
            "Read log lines from a source and host around a given timestamp for the current job run. "
            "Returns lines with citable log_lines.id values in time order."
        ),
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "required": ["source", "host", "timestamp"],
            "properties": {
                "source": {
                    "type": "string",
                    "enum": list(VALID_SOURCES),
                    "description": "Log source name.",
                },
                "host": {
                    "type": "string",
                    "description": "Host name belonging to this job run.",
                },
                "timestamp": {
                    "type": "string",
                    "description": "ISO-8601 timestamp within the job run's time range (±2h).",
                },
                "before": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 100,
                    "default": 20,
                    "description": "Number of lines at or before timestamp (0-100).",
                },
                "after": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 100,
                    "default": 20,
                    "description": "Number of lines after timestamp (0-100).",
                },
            },
        },
    },
    {
        "name": "tail",
        "description": (
            "Read the last N log lines (up to 200) from a source and host for the current job run. "
            "Returns lines in chronological order with citable log_lines.id values."
        ),
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "required": ["source", "host"],
            "properties": {
                "source": {
                    "type": "string",
                    "enum": list(VALID_SOURCES),
                    "description": "Log source name.",
                },
                "host": {
                    "type": "string",
                    "description": "Host name belonging to this job run.",
                },
                "lines": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 200,
                    "default": 50,
                    "description": "Number of trailing lines to return (1-200).",
                },
            },
        },
    },
    {
        "name": "follow_request",
        "description": (
            "Follow an OpenStack request ID (req-...) across all log sources for the current job run "
            "in chronological order, returning citable log_lines.id values."
        ),
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "required": ["request_id"],
            "properties": {
                "request_id": {
                    "type": "string",
                    "minLength": 1,
                    "description": "OpenStack request ID (e.g. 'req-0123456789abcdef') present in this job run.",
                },
            },
        },
    },
    {
        "name": "get_run",
        "description": (
            "Fetch metadata for a CI job run as of this job run (refuses runs that started after "
            "this run's finished_at + 2h): job_name, playbook, environment, hosts, commit_sha, "
            "status, failed_task, started_at, and finished_at."
        ),
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "required": ["job_run_id"],
            "properties": {
                "job_run_id": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Numeric ops.job_runs.id to inspect (as of this job run).",
                },
            },
        },
    },
    {
        "name": "query_ops",
        "description": (
            "Run one of the fixed read-only operational queries as of this job run (no records "
            "newer than this run's finished_at + 2h; previous_runs_of_job returns strictly earlier "
            "runs): recent_runs_on_host(host), previous_runs_of_job(job_name), "
            "disk_usage(host), service_status(host), or changes_since(commit)."
        ),
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "required": ["name", "params"],
            "properties": {
                "name": {
                    "type": "string",
                    "enum": list(VALID_QUERY_NAMES),
                    "description": "Named query to run.",
                },
                "params": {
                    "type": "object",
                    "description": "Parameters required by the chosen named query.",
                },
            },
        },
    },
    {
        "name": "search_incidents",
        "description": (
            "Search confirmed past incidents (as of this job run) by exact error signature or "
            "text similarity. Returns up to 5 past cases labelled as candidates to verify against "
            "this case's logs."
        ),
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "required": ["text"],
            "properties": {
                "text": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Error message, normalised signature text, or 64-char signature hash.",
                },
                "source": {
                    "type": "string",
                    "enum": list(VALID_SOURCES),
                    "description": "Optional log source used to build an exact signature hash.",
                },
            },
        },
    },
]

TOOL_SCHEMAS: dict[str, dict[str, Any]] = {t["name"]: t for t in TOOL_DEFINITIONS}


@dataclass(frozen=True)
class ToolResult:
    """Structured result returned by every read tool call."""

    ok: bool
    tool_name: str
    data: dict[str, Any] | None = None
    error: str | None = None
    suggestions: tuple[str, ...] = ()
    validation_layer: str | None = None
    line_ids: tuple[int, ...] = ()
    truncated: bool = False
    estimated_tokens: int = 0

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": self.ok,
            "tool_name": self.tool_name,
        }
        if self.ok:
            payload["data"] = self.data
            payload["line_ids"] = list(self.line_ids)
            payload["truncated"] = self.truncated
            payload["estimated_tokens"] = self.estimated_tokens
        else:
            payload["error"] = self.error
            payload["suggestions"] = list(self.suggestions)
            payload["validation_layer"] = self.validation_layer
        return payload


def serialise_tool_result(result: ToolResult) -> str:
    """Single canonical JSON serialisation of a tool result (what the model receives)."""
    return json.dumps(result.to_dict(), default=str)


def estimate_tokens(text: str) -> int:
    """Conservative ~4 chars/token estimator for tool output capping."""
    if not text:
        return 0
    return (len(text) + 3) // 4


def suggest_matches(value: str, candidates: Iterable[str], limit: int = 3) -> tuple[str, ...]:
    """Return up to `limit` closest matching candidate strings, deterministically."""
    pool = sorted({str(c) for c in candidates if c})
    if not pool:
        return ()

    def _ranked(cutoff: float) -> list[str]:
        scored: list[tuple[float, str]] = []
        matcher = difflib.SequenceMatcher()
        matcher.set_seq2(value)
        for cand in pool:
            matcher.set_seq1(cand)
            if matcher.real_quick_ratio() >= cutoff and matcher.quick_ratio() >= cutoff:
                ratio = matcher.ratio()
                if ratio >= cutoff:
                    scored.append((ratio, cand))
        scored.sort(key=lambda item: (-round(item[0], 6), item[1]))
        return [cand for _, cand in scored[:limit]]

    matches = _ranked(0.5)
    if len(matches) < limit:
        low = value.lower()
        substr = [c for c in pool if low and low in c.lower() and c not in matches]
        matches.extend(substr[: limit - len(matches)])
    if not matches:
        matches = _ranked(0.2)
    return tuple(matches[:limit])


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _parse_iso_timestamp(value: Any, field_name: str) -> tuple[datetime | None, str | None]:
    if not isinstance(value, str) or not value.strip():
        return None, f"Parameter '{field_name}' must be a non-empty ISO-8601 timestamp string."
    raw = value.strip()
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return (
            None,
            f"Parameter '{field_name}'={value!r} is not a valid ISO-8601 timestamp "
            "(expected format like '2026-12-01T10:00:00Z').",
        )
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt, None


def _fail(
    tool_name: str,
    error: str,
    *,
    layer: str,
    suggestions: Iterable[str] = (),
) -> ToolResult:
    sug = tuple(suggestions)[:3]
    if sug and "Did you mean" not in error and "Suggestions" not in error:
        error = f"{error} Suggestions: {', '.join(sug)}"
    return ToolResult(
        ok=False,
        tool_name=tool_name,
        error=error,
        suggestions=sug,
        validation_layer=layer,
    )


def validate_arguments(tool_name: str, arguments: Any) -> ToolResult | None:
    """Layer 2 validation against the tool's JSON Schema."""
    if tool_name not in TOOL_SCHEMAS:
        extra = " Approval is only available in the human CLI." if tool_name == "approve" else ""
        return _fail(
            tool_name,
            f"Unknown tool {tool_name!r}.{extra}",
            layer="schema",
            suggestions=suggest_matches(tool_name, TOOL_SCHEMAS.keys()),
        )

    if not isinstance(arguments, dict):
        return _fail(
            tool_name,
            f"Arguments for {tool_name!r} must be a JSON object/dict.",
            layer="schema",
        )

    schema = TOOL_SCHEMAS[tool_name]["parameters"]
    props: dict[str, dict[str, Any]] = schema["properties"]
    required: list[str] = schema.get("required", [])

    for key in arguments:
        if key not in props:
            return _fail(
                tool_name,
                f"Unknown parameter {key!r} for tool {tool_name!r}.",
                layer="schema",
                suggestions=suggest_matches(key, props.keys()),
            )

    missing = [req for req in required if req not in arguments or arguments[req] is None]
    if missing:
        return _fail(
            tool_name,
            f"Missing required parameter(s) for {tool_name!r}: {', '.join(missing)}.",
            layer="schema",
        )

    for key, val in arguments.items():
        if val is None:
            continue
        spec = props[key]
        expected_type = spec["type"]

        if expected_type == "string":
            if not isinstance(val, str):
                return _fail(tool_name, f"Parameter '{key}' must be a string.", layer="schema")
            if spec.get("minLength") and len(val.strip()) < int(spec["minLength"]):
                return _fail(
                    tool_name,
                    f"Parameter '{key}' must be a non-empty string.",
                    layer="schema",
                )
        elif expected_type == "integer":
            if not _is_int(val):
                return _fail(tool_name, f"Parameter '{key}' must be an integer.", layer="schema")
            if "minimum" in spec and val < int(spec["minimum"]):
                return _fail(
                    tool_name,
                    f"Parameter '{key}' must be >= {spec['minimum']} (got {val}).",
                    layer="schema",
                )
            if "maximum" in spec and val > int(spec["maximum"]):
                return _fail(
                    tool_name,
                    f"Parameter '{key}' must be <= {spec['maximum']} (got {val}).",
                    layer="schema",
                )
        elif expected_type == "object":
            if not isinstance(val, dict):
                return _fail(
                    tool_name,
                    f"Parameter '{key}' must be an object/dict.",
                    layer="schema",
                )

    return None


def _format_log_item(row: dict[str, Any]) -> dict[str, Any]:
    item: dict[str, Any] = {
        "id": int(row["id"]),
        "ts": row["ts"].astimezone(timezone.utc).isoformat(),
        "source": row["source"],
        "host": row["host"],
        "level": row["level"],
        "message": row["message"],
    }
    if row.get("request_id"):
        item["request_id"] = row["request_id"]
    if row.get("suspicious"):
        item["suspicious"] = True
    return item


def _build_capped_result(
    *,
    tool_name: str,
    items: list[dict[str, Any]],
    total_count: int,
    items_key: str,
    total_key: str,
    returned_key: str | None,
    extra_data: dict[str, Any],
    max_lines: int,
    max_tokens: int,
    keep_tail: bool = False,
    extract_line_ids: Callable[[list[dict[str, Any]]], tuple[int, ...]] | None = None,
) -> ToolResult:
    """Enforce max_lines and max_tokens on the exact serialised ToolResult JSON (G1)."""
    char_limit = max_tokens * 4
    over_line_cap = total_count > max_lines
    candidates = items[-max_lines:] if keep_tail else items[:max_lines]

    def _assemble(cur_items: list[dict[str, Any]], is_truncated: bool) -> ToolResult:
        data = dict(extra_data)
        data[items_key] = cur_items
        data[total_key] = total_count
        if returned_key is not None:
            data[returned_key] = len(cur_items)
        if is_truncated:
            data["notice"] = f"{total_count} matches; narrow the window or add a filter"
        line_ids = extract_line_ids(cur_items) if extract_line_ids else ()
        draft = ToolResult(
            ok=True,
            tool_name=tool_name,
            data=data,
            line_ids=line_ids,
            truncated=is_truncated,
            estimated_tokens=0,
        )
        tok = estimate_tokens(serialise_tool_result(draft))
        final = ToolResult(
            ok=True,
            tool_name=tool_name,
            data=data,
            line_ids=line_ids,
            truncated=is_truncated,
            estimated_tokens=tok,
        )
        final_tok = estimate_tokens(serialise_tool_result(final))
        if final_tok != tok:
            final = ToolResult(
                ok=True,
                tool_name=tool_name,
                data=data,
                line_ids=line_ids,
                truncated=is_truncated,
                estimated_tokens=final_tok,
            )
        return final

    # Quick-pack prefix/suffix using actual per-item JSON size so we rarely pop in the exact loop.
    empty_len = len(serialise_tool_result(_assemble([], over_line_cap))) + 128
    kept: list[dict[str, Any]] = []
    running_len = empty_len
    over_token_cap = False
    ordered = reversed(candidates) if keep_tail else candidates
    for item in ordered:
        item_cost = len(json.dumps(item, default=str)) + 2 + (8 if extract_line_ids else 0)
        if kept and running_len + item_cost > char_limit:
            over_token_cap = True
            break
        kept.append(item)
        running_len += item_cost

    if keep_tail:
        kept.reverse()

    truncated = over_line_cap or over_token_cap
    result = _assemble(kept, truncated)

    # Exact verification against serialise_tool_result(result)
    while len(serialise_tool_result(result)) > char_limit:
        truncated = True
        if len(kept) > 1:
            if keep_tail:
                kept.pop(0)
            else:
                kept.pop()
            result = _assemble(kept, True)
            continue

        # Single oversized item (e.g. poison line): trim its longest string field to fit.
        if len(kept) == 1:
            excess = len(serialise_tool_result(result)) - char_limit
            trimmed = dict(kept[0])
            shrank = False
            for text_key in ("message", "normalised_message", "error_excerpt", "root_cause", "summary"):
                val = trimmed.get(text_key)
                if isinstance(val, str) and len(val) > 32:
                    new_len = max(16, len(val) - excess - 24)
                    trimmed[text_key] = val[:new_len] + "... [TRUNCATED]"
                    shrank = True
                    break
            kept = [trimmed]
            result = _assemble(kept, True)
            if not shrank or len(serialise_tool_result(result)) <= char_limit:
                break
            # Fallback if a second trim is needed due to JSON escaping length
            for text_key in ("message", "normalised_message", "error_excerpt", "root_cause", "summary"):
                val = kept[0].get(text_key)
                if isinstance(val, str):
                    kept[0][text_key] = val[: max(16, len(val) // 2)] + "... [TRUNCATED]"
            result = _assemble(kept, True)
        break

    return result


def _get_run_context(conn: psycopg.Connection, job_run_id: int) -> dict[str, Any] | None:
    return conn.execute(
        """
        SELECT id, job_name, environment, playbook, commit_sha, hosts,
               status, failed_task, started_at, finished_at
        FROM ops.job_runs
        WHERE id = %s
        """,
        (job_run_id,),
    ).fetchone()


def _recent_run_ids(
    conn: psycopg.Connection,
    limit: int = 3,
    *,
    cut_off: datetime | None = None,
) -> list[str]:
    if cut_off is not None:
        rows = conn.execute(
            """
            SELECT id FROM ops.job_runs
            WHERE started_at <= %s
            ORDER BY started_at DESC, id DESC
            LIMIT %s
            """,
            (cut_off, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT id FROM ops.job_runs ORDER BY started_at DESC, id DESC LIMIT %s",
            (limit,),
        ).fetchall()
    return [str(r["id"]) for r in rows]


def _hosts_for_run(conn: psycopg.Connection, run: dict[str, Any]) -> list[str]:
    hosts = set(run.get("hosts") or [])
    extra = conn.execute(
        "SELECT DISTINCT host FROM ops.log_lines WHERE job_run_id = %s",
        (run["id"],),
    ).fetchall()
    for r in extra:
        if r["host"]:
            hosts.add(r["host"])
    return sorted(hosts)


def _validate_source(tool_name: str, source: str) -> ToolResult | None:
    if source not in VALID_SOURCES:
        return _fail(
            tool_name,
            f"Unknown log source {source!r}.",
            layer="semantic",
            suggestions=suggest_matches(source, VALID_SOURCES),
        )
    return None


def _validate_run_host(
    conn: psycopg.Connection,
    tool_name: str,
    run: dict[str, Any],
    host: str,
) -> tuple[list[str], ToolResult | None]:
    valid_hosts = _hosts_for_run(conn, run)
    if host not in valid_hosts:
        return valid_hosts, _fail(
            tool_name,
            f"Host {host!r} does not exist for job_run_id={run['id']}.",
            layer="semantic",
            suggestions=suggest_matches(host, valid_hosts),
        )
    return valid_hosts, None


def _run_time_bounds(run: dict[str, Any]) -> tuple[datetime, datetime, datetime, datetime]:
    started_at: datetime = run["started_at"]
    finished_at: datetime = run["finished_at"] or started_at
    min_allowed = started_at - timedelta(hours=2)
    max_allowed = finished_at + timedelta(hours=2)
    return started_at, finished_at, min_allowed, max_allowed


def _exec_find_errors(
    conn: psycopg.Connection,
    job_run_id: int,
    args: dict[str, Any],
    max_lines: int,
    max_tokens: int,
) -> ToolResult:
    source = args["source"]
    if err := _validate_source("find_errors", source):
        return err

    run = _get_run_context(conn, job_run_id)
    if run is None:
        return _fail(
            "find_errors",
            f"Job run {job_run_id} not found.",
            layer="semantic",
            suggestions=_recent_run_ids(conn),
        )

    host = args.get("host")
    if host is not None:
        _, err = _validate_run_host(conn, "find_errors", run, host)
        if err:
            return err

    # G3: always normalise using the full inventory ops.hosts list.
    known_hosts = load_known_hosts(conn)
    started_at, finished_at, min_allowed, max_allowed = _run_time_bounds(run)

    if "end_time" in args and args["end_time"] is not None:
        end_ts, msg = _parse_iso_timestamp(args["end_time"], "end_time")
        if msg:
            return _fail("find_errors", msg, layer="schema")
        assert end_ts is not None
    else:
        end_ts = finished_at

    if "start_time" in args and args["start_time"] is not None:
        start_ts, msg = _parse_iso_timestamp(args["start_time"], "start_time")
        if msg:
            return _fail("find_errors", msg, layer="schema")
        assert start_ts is not None
    else:
        if (end_ts - started_at) >= timedelta(hours=6):
            start_ts = end_ts - timedelta(hours=6) + timedelta(seconds=1)
        else:
            start_ts = min(started_at, end_ts)

    if start_ts > end_ts:
        return _fail(
            "find_errors",
            f"start_time ({start_ts.isoformat()}) must be <= end_time ({end_ts.isoformat()}).",
            layer="semantic",
        )

    if start_ts < min_allowed or end_ts > max_allowed:
        return _fail(
            "find_errors",
            f"Time window [{start_ts.isoformat()}, {end_ts.isoformat()}] is outside the "
            f"job run's allowed range ({min_allowed.isoformat()} to {max_allowed.isoformat()}, ±2h).",
            layer="semantic",
        )

    if (end_ts - start_ts) >= timedelta(hours=6):
        return _fail(
            "find_errors",
            f"Time window duration ({end_ts - start_ts}) must be shorter than 6 hours.",
            layer="semantic",
        )

    rows = conn.execute(
        """
        SELECT id, ts, level, host, message
        FROM ops.log_lines
        WHERE job_run_id = %s
          AND source = %s
          AND level IN ('ERROR', 'CRITICAL', 'FATAL')
          AND ts >= %s
          AND ts <= %s
          AND (%s::text IS NULL OR host = %s)
        ORDER BY ts ASC, id ASC
        """,
        (job_run_id, source, start_ts, end_ts, host, host),
    ).fetchall()

    groups_by_norm: dict[str, dict[str, Any]] = {}
    ordered_norms: list[str] = []
    for row in rows:
        norm = normalise_message(row["message"], known_hosts=known_hosts)
        ts_iso = row["ts"].astimezone(timezone.utc).isoformat()
        if norm not in groups_by_norm:
            ordered_norms.append(norm)
            groups_by_norm[norm] = {
                "normalised_message": norm,
                "level": row["level"],
                "count": 1,
                "first_ts": ts_iso,
                "last_ts": ts_iso,
                "example_line_id": int(row["id"]),
            }
        else:
            g = groups_by_norm[norm]
            g["count"] += 1
            g["last_ts"] = ts_iso

    all_groups = [groups_by_norm[k] for k in ordered_norms]
    return _build_capped_result(
        tool_name="find_errors",
        items=all_groups,
        total_count=len(all_groups),
        items_key="groups",
        total_key="total_groups",
        returned_key="returned_groups",
        extra_data={"source": source, "host": host},
        max_lines=max_lines,
        max_tokens=max_tokens,
        extract_line_ids=lambda gs: tuple(int(g["example_line_id"]) for g in gs),
    )


def _exec_read_around(
    conn: psycopg.Connection,
    job_run_id: int,
    args: dict[str, Any],
    max_lines: int,
    max_tokens: int,
) -> ToolResult:
    source = args["source"]
    if err := _validate_source("read_around", source):
        return err

    run = _get_run_context(conn, job_run_id)
    if run is None:
        return _fail(
            "read_around",
            f"Job run {job_run_id} not found.",
            layer="semantic",
            suggestions=_recent_run_ids(conn),
        )

    host = args["host"]
    _, err = _validate_run_host(conn, "read_around", run, host)
    if err:
        return err

    ts, msg = _parse_iso_timestamp(args["timestamp"], "timestamp")
    if msg:
        return _fail("read_around", msg, layer="schema")
    assert ts is not None

    _, _, min_allowed, max_allowed = _run_time_bounds(run)
    if ts < min_allowed or ts > max_allowed:
        return _fail(
            "read_around",
            f"Timestamp {ts.isoformat()} is outside the job run's allowed range "
            f"({min_allowed.isoformat()} to {max_allowed.isoformat()}, ±2h).",
            layer="semantic",
        )

    before = int(args.get("before", 20))
    after = int(args.get("after", 20))

    before_rows: list[dict[str, Any]] = []
    if before > 0:
        before_rows = conn.execute(
            """
            SELECT id, ts, source, host, level, request_id, message, suspicious
            FROM ops.log_lines
            WHERE job_run_id = %s AND source = %s AND host = %s AND ts <= %s
            ORDER BY ts DESC, id DESC
            LIMIT %s
            """,
            (job_run_id, source, host, ts, before),
        ).fetchall()
        before_rows.reverse()

    after_rows: list[dict[str, Any]] = []
    if after > 0:
        if before > 0:
            after_rows = conn.execute(
                """
                SELECT id, ts, source, host, level, request_id, message, suspicious
                FROM ops.log_lines
                WHERE job_run_id = %s AND source = %s AND host = %s AND ts > %s
                ORDER BY ts ASC, id ASC
                LIMIT %s
                """,
                (job_run_id, source, host, ts, after),
            ).fetchall()
        else:
            after_rows = conn.execute(
                """
                SELECT id, ts, source, host, level, request_id, message, suspicious
                FROM ops.log_lines
                WHERE job_run_id = %s AND source = %s AND host = %s AND ts >= %s
                ORDER BY ts ASC, id ASC
                LIMIT %s
                """,
                (job_run_id, source, host, ts, after),
            ).fetchall()

    combined = before_rows + after_rows
    items = [_format_log_item(r) for r in combined]
    return _build_capped_result(
        tool_name="read_around",
        items=items,
        total_count=len(items),
        items_key="lines",
        total_key="total_lines",
        returned_key="returned_lines",
        extra_data={
            "source": source,
            "host": host,
            "timestamp": ts.astimezone(timezone.utc).isoformat(),
        },
        max_lines=max_lines,
        max_tokens=max_tokens,
        extract_line_ids=lambda ls: tuple(int(item["id"]) for item in ls),
    )


def _exec_tail(
    conn: psycopg.Connection,
    job_run_id: int,
    args: dict[str, Any],
    max_lines: int,
    max_tokens: int,
) -> ToolResult:
    source = args["source"]
    if err := _validate_source("tail", source):
        return err

    run = _get_run_context(conn, job_run_id)
    if run is None:
        return _fail(
            "tail",
            f"Job run {job_run_id} not found.",
            layer="semantic",
            suggestions=_recent_run_ids(conn),
        )

    host = args["host"]
    _, err = _validate_run_host(conn, "tail", run, host)
    if err:
        return err

    requested_lines = min(int(args.get("lines", 50)), max_lines)
    rows = conn.execute(
        """
        SELECT id, ts, source, host, level, request_id, message, suspicious
        FROM ops.log_lines
        WHERE job_run_id = %s AND source = %s AND host = %s
        ORDER BY ts DESC, id DESC
        LIMIT %s
        """,
        (job_run_id, source, host, requested_lines),
    ).fetchall()
    rows.reverse()

    items = [_format_log_item(r) for r in rows]
    return _build_capped_result(
        tool_name="tail",
        items=items,
        total_count=len(items),
        items_key="lines",
        total_key="total_lines",
        returned_key="returned_lines",
        extra_data={"source": source, "host": host},
        max_lines=max_lines,
        max_tokens=max_tokens,
        keep_tail=True,
        extract_line_ids=lambda ls: tuple(int(item["id"]) for item in ls),
    )


def _exec_follow_request(
    conn: psycopg.Connection,
    job_run_id: int,
    args: dict[str, Any],
    max_lines: int,
    max_tokens: int,
) -> ToolResult:
    run = _get_run_context(conn, job_run_id)
    if run is None:
        return _fail(
            "follow_request",
            f"Job run {job_run_id} not found.",
            layer="semantic",
            suggestions=_recent_run_ids(conn),
        )

    request_id = args["request_id"].strip()
    rows = conn.execute(
        """
        SELECT COUNT(*) OVER() AS _total_count,
               id, ts, source, host, level, request_id, message, suspicious
        FROM ops.log_lines
        WHERE job_run_id = %s AND request_id = %s
        ORDER BY ts ASC, id ASC
        LIMIT %s
        """,
        (job_run_id, request_id, max_lines),
    ).fetchall()

    if not rows:
        req_rows = conn.execute(
            """
            SELECT DISTINCT request_id
            FROM ops.log_lines
            WHERE job_run_id = %s AND request_id IS NOT NULL
            ORDER BY request_id
            """,
            (job_run_id,),
        ).fetchall()
        candidates = [r["request_id"] for r in req_rows]
        return _fail(
            "follow_request",
            f"Request ID {request_id!r} does not exist in job_run_id={job_run_id}.",
            layer="semantic",
            suggestions=suggest_matches(request_id, candidates),
        )

    total_count = int(rows[0]["_total_count"])
    items = [_format_log_item(r) for r in rows]
    return _build_capped_result(
        tool_name="follow_request",
        items=items,
        total_count=total_count,
        items_key="lines",
        total_key="total_lines",
        returned_key="returned_lines",
        extra_data={"request_id": request_id},
        max_lines=max_lines,
        max_tokens=max_tokens,
        extract_line_ids=lambda ls: tuple(int(item["id"]) for item in ls),
    )


def _format_run_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "job_run_id": int(row["id"]),
        "job_name": row["job_name"],
        "environment": row["environment"],
        "playbook": row["playbook"],
        "commit_sha": row["commit_sha"],
        "hosts": list(row["hosts"] or []),
        "status": row["status"],
        "failed_task": row["failed_task"],
        "started_at": row["started_at"].astimezone(timezone.utc).isoformat(),
        "finished_at": (
            row["finished_at"].astimezone(timezone.utc).isoformat()
            if row["finished_at"] is not None
            else None
        ),
    }


def _exec_get_run(
    conn: psycopg.Connection,
    job_run_id: int,
    args: dict[str, Any],
) -> ToolResult:
    case_run = _get_run_context(conn, job_run_id)
    if case_run is None:
        return _fail(
            "get_run",
            f"Case job run {job_run_id} not found.",
            layer="semantic",
            suggestions=_recent_run_ids(conn),
        )
    _, _, _, cut_off = _run_time_bounds(case_run)

    target_id = int(args["job_run_id"])
    row = _get_run_context(conn, target_id)
    if row is None:
        return _fail(
            "get_run",
            f"Job run {target_id} not found.",
            layer="semantic",
            suggestions=_recent_run_ids(conn, cut_off=cut_off),
        )
    if row["started_at"] > cut_off:
        return _fail(
            "get_run",
            f"Job run {target_id} started at {row['started_at'].isoformat()}, which is after "
            f"the cut-off ({cut_off.isoformat()}) for job_run_id={job_run_id}.",
            layer="semantic",
            suggestions=_recent_run_ids(conn, cut_off=cut_off),
        )

    formatted = _format_run_row(row)
    draft = ToolResult(ok=True, tool_name="get_run", data=formatted, estimated_tokens=0)
    tok = estimate_tokens(serialise_tool_result(draft))
    final = ToolResult(ok=True, tool_name="get_run", data=formatted, estimated_tokens=tok)
    final_tok = estimate_tokens(serialise_tool_result(final))
    if final_tok != tok:
        final = ToolResult(ok=True, tool_name="get_run", data=formatted, estimated_tokens=final_tok)
    return final


def _validate_host_in_inventory(
    conn: psycopg.Connection,
    host: Any,
) -> ToolResult | None:
    if not isinstance(host, str) or not host.strip():
        return _fail(
            "query_ops",
            "query_ops parameter 'host' must be a non-empty string.",
            layer="schema",
        )
    all_hosts = load_known_hosts(conn)
    if host not in all_hosts:
        return _fail(
            "query_ops",
            f"Host {host!r} does not exist in inventory.",
            layer="semantic",
            suggestions=suggest_matches(host, all_hosts),
        )
    return None


def _exec_query_ops(
    conn: psycopg.Connection,
    job_run_id: int,
    args: dict[str, Any],
    max_lines: int,
    max_tokens: int,
) -> ToolResult:
    run = _get_run_context(conn, job_run_id)
    if run is None:
        return _fail(
            "query_ops",
            f"Job run {job_run_id} not found.",
            layer="semantic",
            suggestions=_recent_run_ids(conn),
        )
    run_started_at, _, _, cut_off = _run_time_bounds(run)

    query_name = args["name"]
    if query_name not in VALID_QUERY_NAMES:
        return _fail(
            "query_ops",
            f"Unknown named query {query_name!r}.",
            layer="semantic",
            suggestions=suggest_matches(query_name, VALID_QUERY_NAMES),
        )

    params = args["params"]
    allowed_keys: dict[str, tuple[str, ...]] = {
        "recent_runs_on_host": ("host", "limit"),
        "previous_runs_of_job": ("job_name", "limit"),
        "disk_usage": ("host", "limit"),
        "service_status": ("host", "limit"),
        "changes_since": ("commit", "limit"),
    }
    valid_keys = allowed_keys[query_name]
    for k in params:
        if k not in valid_keys:
            return _fail(
                "query_ops",
                f"Unknown param {k!r} for query {query_name!r}.",
                layer="schema",
                suggestions=suggest_matches(k, valid_keys),
            )

    limit = 20
    if "limit" in params and params["limit"] is not None:
        if not _is_int(params["limit"]) or params["limit"] < 1 or params["limit"] > max_lines:
            return _fail(
                "query_ops",
                f"Parameter 'limit' must be an integer between 1 and {max_lines}.",
                layer="schema",
            )
        limit = int(params["limit"])

    rows_out: list[dict[str, Any]] = []
    total_count = 0

    if query_name == "recent_runs_on_host":
        if "host" not in params:
            return _fail("query_ops", "recent_runs_on_host requires params.host.", layer="schema")
        host = params["host"]
        if err := _validate_host_in_inventory(conn, host):
            return err
        db_rows = conn.execute(
            """
            SELECT COUNT(*) OVER() AS _total_count,
                   id, job_name, environment, playbook, commit_sha, hosts,
                   status, failed_task, started_at, finished_at
            FROM ops.job_runs
            WHERE %s = ANY(hosts)
              AND started_at <= %s
            ORDER BY started_at DESC, id DESC
            LIMIT %s
            """,
            (host, cut_off, limit),
        ).fetchall()
        total_count = int(db_rows[0]["_total_count"]) if db_rows else 0
        rows_out = [_format_run_row(r) for r in db_rows]

    elif query_name == "previous_runs_of_job":
        if "job_name" not in params:
            return _fail("query_ops", "previous_runs_of_job requires params.job_name.", layer="schema")
        job_name = params["job_name"]
        if not isinstance(job_name, str) or not job_name.strip():
            return _fail("query_ops", "params.job_name must be a non-empty string.", layer="schema")
        known_jobs = [
            r["job_name"]
            for r in conn.execute(
                "SELECT DISTINCT job_name FROM ops.job_runs WHERE started_at <= %s ORDER BY job_name",
                (cut_off,),
            ).fetchall()
        ]
        if job_name not in known_jobs:
            return _fail(
                "query_ops",
                f"Job name {job_name!r} does not exist in ops.job_runs as of this job run.",
                layer="semantic",
                suggestions=suggest_matches(job_name, known_jobs),
            )
        db_rows = conn.execute(
            """
            SELECT COUNT(*) OVER() AS _total_count,
                   id, job_name, environment, playbook, commit_sha, hosts,
                   status, failed_task, started_at, finished_at
            FROM ops.job_runs
            WHERE job_name = %s
              AND started_at < %s
            ORDER BY started_at DESC, id DESC
            LIMIT %s
            """,
            (job_name, run_started_at, limit),
        ).fetchall()
        total_count = int(db_rows[0]["_total_count"]) if db_rows else 0
        rows_out = [_format_run_row(r) for r in db_rows]

    elif query_name == "disk_usage":
        if "host" not in params:
            return _fail("query_ops", "disk_usage requires params.host.", layer="schema")
        host = params["host"]
        if err := _validate_host_in_inventory(conn, host):
            return err
        db_rows = conn.execute(
            """
            SELECT COUNT(*) OVER() AS _total_count,
                   host, ts, mount, value
            FROM ops.disk_usage
            WHERE host = %s
              AND ts <= %s
            ORDER BY ts DESC, mount ASC, id DESC
            LIMIT %s
            """,
            (host, cut_off, limit),
        ).fetchall()
        total_count = int(db_rows[0]["_total_count"]) if db_rows else 0
        rows_out = [
            {
                "host": r["host"],
                "ts": r["ts"].astimezone(timezone.utc).isoformat(),
                "mount": r["mount"],
                "value": r["value"],
            }
            for r in db_rows
        ]

    elif query_name == "service_status":
        if "host" not in params:
            return _fail("query_ops", "service_status requires params.host.", layer="schema")
        host = params["host"]
        if err := _validate_host_in_inventory(conn, host):
            return err
        db_rows = conn.execute(
            """
            SELECT COUNT(*) OVER() AS _total_count,
                   host, ts, service, value
            FROM ops.service_status
            WHERE host = %s
              AND ts <= %s
            ORDER BY ts DESC, service ASC, id DESC
            LIMIT %s
            """,
            (host, cut_off, limit),
        ).fetchall()
        total_count = int(db_rows[0]["_total_count"]) if db_rows else 0
        rows_out = [
            {
                "host": r["host"],
                "ts": r["ts"].astimezone(timezone.utc).isoformat(),
                "service": r["service"],
                "value": r["value"],
            }
            for r in db_rows
        ]

    elif query_name == "changes_since":
        if "commit" not in params:
            return _fail("query_ops", "changes_since requires params.commit.", layer="schema")
        commit = params["commit"]
        if not isinstance(commit, str) or not commit.strip():
            return _fail("query_ops", "params.commit must be a non-empty string.", layer="schema")
        known_commits = [
            r["commit_sha"]
            for r in conn.execute(
                "SELECT commit_sha FROM ops.commits WHERE committed_at <= %s ORDER BY committed_at DESC",
                (cut_off,),
            ).fetchall()
        ]
        target = conn.execute(
            "SELECT commit_sha, committed_at FROM ops.commits WHERE commit_sha = %s",
            (commit,),
        ).fetchone()
        if target is None:
            return _fail(
                "query_ops",
                f"Commit {commit!r} does not exist in ops.commits.",
                layer="semantic",
                suggestions=suggest_matches(commit, known_commits),
            )
        if target["committed_at"] > cut_off:
            return _fail(
                "query_ops",
                f"Commit {commit!r} was committed after this job run's cut-off ({cut_off.isoformat()}).",
                layer="semantic",
                suggestions=suggest_matches(commit, known_commits),
            )
        db_rows = conn.execute(
            """
            SELECT COUNT(*) OVER() AS _total_count,
                   commit_sha, committed_at, author, summary, changed_files
            FROM ops.commits
            WHERE committed_at >= %s
              AND committed_at <= %s
            ORDER BY committed_at DESC, commit_sha ASC
            LIMIT %s
            """,
            (target["committed_at"], cut_off, limit),
        ).fetchall()
        total_count = int(db_rows[0]["_total_count"]) if db_rows else 0
        rows_out = [
            {
                "commit_sha": r["commit_sha"],
                "committed_at": r["committed_at"].astimezone(timezone.utc).isoformat(),
                "author": r["author"],
                "summary": r["summary"],
                "changed_files": list(r["changed_files"] or []),
            }
            for r in db_rows
        ]

    return _build_capped_result(
        tool_name="query_ops",
        items=rows_out,
        total_count=total_count,
        items_key="rows",
        total_key="total_rows",
        returned_key="returned_rows",
        extra_data={"query": query_name},
        max_lines=max_lines,
        max_tokens=max_tokens,
    )


def _format_incident_row(row: dict[str, Any], match_type: str, similarity: float | None = None) -> dict[str, Any]:
    item: dict[str, Any] = {
        "incident_id": int(row["id"]),
        "source": row["source"],
        "error_excerpt": row["error_excerpt"],
        "signature_text": row["signature_text"],
        "signature_hash": row["signature_hash"],
        "component": row["component"],
        "failure_type": row["failure_type"],
        "severity": row["severity"],
        "root_cause": row["root_cause"],
        "fix_applied": row["fix_applied"],
        "fix_verified": bool(row["fix_verified"]),
        "confirmed_at": row["confirmed_at"].astimezone(timezone.utc).isoformat(),
        "match_type": match_type,
    }
    if similarity is not None:
        item["similarity"] = round(float(similarity), 4)
    return item


def _exec_search_incidents(
    conn: psycopg.Connection,
    cfg: AppConfig,
    job_run_id: int,
    args: dict[str, Any],
    max_tokens: int,
    embed_fn: EmbedFn | None = None,
) -> ToolResult:
    run = _get_run_context(conn, job_run_id)
    if run is None:
        return _fail(
            "search_incidents",
            f"Job run {job_run_id} not found.",
            layer="semantic",
            suggestions=_recent_run_ids(conn),
        )
    _, _, _, cut_off = _run_time_bounds(run)

    raw_text = args["text"].strip()
    source = args.get("source")
    if source is not None:
        if err := _validate_source("search_incidents", source):
            return err

    mem_cfg = cfg.raw.get("memory", {})
    top_k = int(mem_cfg.get("top_k", 5))
    threshold = float(mem_cfg.get("similarity_threshold", 0.75))

    known_hosts = load_known_hosts(conn)
    is_hash = bool(_SHA256_RE.fullmatch(raw_text))
    normalised = raw_text if is_hash else normalise_message(raw_text, known_hosts=known_hosts)
    sig_hash = raw_text.lower() if is_hash else (
        compute_signature_hash(source, normalised) if source else None
    )

    if sig_hash is not None:
        exact_rows = conn.execute(
            """
            WITH pair_counts AS (
                SELECT component, failure_type, COUNT(*) AS pair_freq
                FROM agent.incidents
                WHERE confirmed_at <= %s
                GROUP BY component, failure_type
            )
            SELECT i.id, i.source, i.error_excerpt, i.signature_text, i.signature_hash,
                   i.component, i.failure_type, i.severity, i.root_cause, i.fix_applied,
                   i.fix_verified, i.confirmed_at
            FROM agent.incidents i
            JOIN pair_counts pc
              ON pc.component = i.component AND pc.failure_type = i.failure_type
            WHERE i.signature_hash = %s
              AND i.confirmed_at <= %s
            ORDER BY i.fix_verified DESC, pc.pair_freq DESC, i.confirmed_at DESC, i.id DESC
            LIMIT %s
            """,
            (cut_off, sig_hash, cut_off, top_k),
        ).fetchall()
    else:
        exact_rows = conn.execute(
            """
            WITH pair_counts AS (
                SELECT component, failure_type, COUNT(*) AS pair_freq
                FROM agent.incidents
                WHERE confirmed_at <= %s
                GROUP BY component, failure_type
            )
            SELECT i.id, i.source, i.error_excerpt, i.signature_text, i.signature_hash,
                   i.component, i.failure_type, i.severity, i.root_cause, i.fix_applied,
                   i.fix_verified, i.confirmed_at
            FROM agent.incidents i
            JOIN pair_counts pc
              ON pc.component = i.component AND pc.failure_type = i.failure_type
            WHERE i.signature_text = %s
              AND i.confirmed_at <= %s
            ORDER BY i.fix_verified DESC, pc.pair_freq DESC, i.confirmed_at DESC, i.id DESC
            LIMIT %s
            """,
            (cut_off, normalised, cut_off, top_k),
        ).fetchall()

    candidates: list[dict[str, Any]] = [
        _format_incident_row(r, "exact_signature") for r in exact_rows
    ]
    seen_ids = [int(r["id"]) for r in exact_rows]

    remaining = top_k - len(candidates)
    vec_literal = skipped = None
    # Loading the embedding model takes seconds, so not when there is nothing to compare with.
    if remaining > 0 and embed_fn is not None and not is_hash and conn.execute(
        "SELECT 1 FROM agent.incidents WHERE embedding IS NOT NULL AND confirmed_at <= %s "
        "AND NOT (id = ANY(%s)) LIMIT 1", (cut_off, seen_ids),
    ).fetchone():
        try:
            vec_literal = vector_literal(embed_fn(normalised))
        except Exception as exc:  # exact matches still count; the model is told what is missing
            skipped = f"similarity search did not run ({type(exc).__name__}); exact matches only"
    if vec_literal:
        # G5 / §10.2: take top `remaining` closest matches by similarity first, then rank them.
        sim_rows = conn.execute(
            """
            WITH pair_counts AS (
                SELECT component, failure_type, COUNT(*) AS pair_freq
                FROM agent.incidents
                WHERE confirmed_at <= %s
                GROUP BY component, failure_type
            ),
            top_similar AS (
                SELECT i.id, i.source, i.error_excerpt, i.signature_text, i.signature_hash,
                       i.component, i.failure_type, i.severity, i.root_cause, i.fix_applied,
                       i.fix_verified, i.confirmed_at,
                       1 - (i.embedding <=> %s::vector) AS similarity
                FROM agent.incidents i
                WHERE i.embedding IS NOT NULL
                  AND i.confirmed_at <= %s
                  AND NOT (i.id = ANY(%s))
                  AND (1 - (i.embedding <=> %s::vector)) >= %s
                ORDER BY i.embedding <=> %s::vector ASC, i.id DESC
                LIMIT %s
            )
            SELECT ts.id, ts.source, ts.error_excerpt, ts.signature_text, ts.signature_hash,
                   ts.component, ts.failure_type, ts.severity, ts.root_cause, ts.fix_applied,
                   ts.fix_verified, ts.confirmed_at, ts.similarity
            FROM top_similar ts
            JOIN pair_counts pc
              ON pc.component = ts.component AND pc.failure_type = ts.failure_type
            ORDER BY ts.fix_verified DESC, pc.pair_freq DESC, ts.confirmed_at DESC, ts.id DESC
            """,
            (cut_off, vec_literal, cut_off, seen_ids, vec_literal, threshold, vec_literal, remaining),
        ).fetchall()
        for r in sim_rows:
            candidates.append(_format_incident_row(r, "semantic_similarity", r["similarity"]))

    return _build_capped_result(
        tool_name="search_incidents",
        items=candidates,
        total_count=len(candidates),
        items_key="candidates",
        total_key="total_candidates",
        returned_key=None,
        extra_data={
            "label": "candidates to verify against this case's logs",
            "query_normalised": normalised,
        } | ({"note": skipped} if skipped else {}),
        max_lines=top_k,
        max_tokens=max_tokens,
    )


def execute_tool(
    cfg: AppConfig,
    job_run_id: int,
    tool_name: str,
    arguments: dict[str, Any],
    *,
    embed_fn: EmbedFn | None = None,
) -> ToolResult:
    """Validate and execute a read tool against Postgres as agent_tools_ro (§7.2, §9)."""
    if err := validate_arguments(tool_name, arguments):
        return err

    tools_cfg = cfg.raw.get("tools", {})
    max_lines = int(tools_cfg.get("max_lines", 200))
    max_tokens = int(tools_cfg.get("max_tokens", 4000))

    with get_connection(cfg, role="ro") as conn:
        if tool_name == "find_errors":
            return _exec_find_errors(conn, job_run_id, arguments, max_lines, max_tokens)
        if tool_name == "read_around":
            return _exec_read_around(conn, job_run_id, arguments, max_lines, max_tokens)
        if tool_name == "tail":
            return _exec_tail(conn, job_run_id, arguments, max_lines, max_tokens)
        if tool_name == "follow_request":
            return _exec_follow_request(conn, job_run_id, arguments, max_lines, max_tokens)
        if tool_name == "get_run":
            return _exec_get_run(conn, job_run_id, arguments)
        if tool_name == "query_ops":
            return _exec_query_ops(conn, job_run_id, arguments, max_lines, max_tokens)
        if tool_name == "search_incidents":
            return _exec_search_incidents(
                conn, cfg, job_run_id, arguments, max_tokens, embed_fn=embed_fn
            )

    return _fail(tool_name, f"Unknown tool {tool_name!r}.", layer="schema")
