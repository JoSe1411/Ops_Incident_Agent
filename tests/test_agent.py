"""M3: intake, the investigation loop, the notebook and report validation.

The model is always a scripted fake (§17.2); no test reaches a live provider.
"""

from __future__ import annotations

import io
import json
import os
import urllib.error
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterator

import pytest

from ops_agent import providers
from ops_agent.agent import investigate
from ops_agent.config import AppConfig, load_config
from ops_agent.db import get_connection
from ops_agent.intake import create_case
from ops_agent.notebook import LostCaseError, add_step, claim_case, fenced, load_steps
from ops_agent.providers import GeminiProvider, ModelReply, ProviderError, ProviderUnavailable
from ops_agent.report import load_taxonomy, validate_report
from ops_agent.verify_m3 import verify_m3

pytestmark = pytest.mark.skipif(
    os.environ.get("OPS_AGENT_SKIP_DB_TESTS") == "1",
    reason="OPS_AGENT_SKIP_DB_TESTS=1",
)

T0 = datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc)
REF = "test-m3-secret-ref"


@pytest.fixture()
def cfg() -> AppConfig:
    return load_config()


@pytest.fixture()
def make_run(cfg: AppConfig) -> Iterator[Callable[..., dict[str, Any]]]:
    """Create handmade failed runs; afterwards remove them and their cases."""
    run_ids: list[int] = []

    def make(environment: str = "lab", lines: list[tuple] | None = None, hosts=None) -> dict:
        lines = lines if lines is not None else [
            ("nova-api", "controller-01", 10, "INFO", "API start"),
            ("rabbitmq", "controller-01", 30, "CRITICAL", "Disk alarm (free: 12MB)"),
            ("ansible", "compute-01", 60, "FATAL", "Task failed on compute-01"),
        ]
        with get_connection(cfg) as conn:
            run_id = conn.execute(
                """
                INSERT INTO ops.job_runs (incident_ref, job_name, environment, playbook, commit_sha,
                    hosts, status, failed_task, started_at, finished_at)
                VALUES (%s, 'deploy-x', %s, 'site.yml', 'abc123', %s, 'failed',
                        'TASK [x : Verify]', %s, %s)
                RETURNING id
                """,
                (f"{REF}-{len(run_ids)}", environment, hosts or ["controller-01", "compute-01"],
                 T0, T0 + timedelta(minutes=10)),
            ).fetchone()["id"]
            run_ids.append(run_id)
            ids = [
                conn.execute(
                    "INSERT INTO ops.log_lines (job_run_id, source, host, ts, level, message) "
                    "VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
                    (run_id, source, host, T0 + timedelta(seconds=s), level, message),
                ).fetchone()["id"]
                for source, host, s, level, message in lines
            ]
        return {"run_id": run_id, "line_ids": ids}

    yield make
    assert os.environ["AGENT_DB_NAME"] == "ops_agent_test"
    tables = ("steps", "severity_changes", "approvals")
    with get_connection(cfg) as conn:
        for table in tables:
            conn.execute(f"ALTER TABLE agent.{table} DISABLE TRIGGER USER")
        conn.execute("DELETE FROM agent.incidents i USING agent.cases c "
                     "WHERE c.id = i.case_id AND c.job_run_id = ANY(%s)", (run_ids,))
        conn.execute("DELETE FROM ops.job_runs WHERE id = ANY(%s)", (run_ids,))
        conn.execute("DELETE FROM agent.blobs")
        for table in tables:
            conn.execute(f"ALTER TABLE agent.{table} ENABLE TRIGGER USER")


@pytest.fixture()
def case(cfg: AppConfig, make_run) -> dict[str, Any]:
    run = make_run()
    case_id, _ = create_case(cfg, run["run_id"])
    return {**run, "id": case_id}


class ScriptedModel:
    """Plays back replies: a list of (tool, arguments) calls, a text, or an exception."""

    name = "scripted"

    def __init__(self, *script: Any) -> None:
        self.script = list(script)
        self.seen: list[list[dict[str, Any]]] = []

    def call(self, system, messages, tools) -> ModelReply:
        self.seen.append(json.loads(json.dumps(messages)))
        item = self.script.pop(0)
        if callable(item):
            item = item()
        if isinstance(item, Exception):
            raise item
        if isinstance(item, str):
            return ModelReply("fake-1", text=item, tokens_in=100, tokens_out=10)
        calls = [{"name": n, "arguments": a, "meta": {"fake": i}} for i, (n, a) in enumerate(item)]
        return ModelReply("fake-1", tool_calls=calls, tokens_in=100, tokens_out=10)


def report_for(case: dict[str, Any], **changes: Any) -> dict[str, Any]:
    return {
        "outcome": "root_cause_found",
        "component": "rabbitmq",
        "failure_type": "disk_full",
        "confidence": "high",
        "claims": [{"statement": "RabbitMQ ran out of disk",
                    "evidence_line_ids": [case["line_ids"][1]]}],
        "ruled_out": [{"what": "network", "why": "no network errors"}],
        "proposed_fix": ["Free space on controller-01"],
        "proposed_actions": ["open_ticket"],
    } | changes


def steps_of(cfg: AppConfig, case: dict[str, Any]) -> list[dict[str, Any]]:
    with get_connection(cfg) as conn:
        return load_steps(conn, case["id"])


def shape(steps: list[dict[str, Any]]) -> list[tuple]:
    return [(s["kind"], s["status"], s["tool_name"]) for s in steps]


def query(cfg: AppConfig, sql: str, *params: Any) -> list[dict[str, Any]]:
    with get_connection(cfg) as conn:
        return conn.execute(sql, params).fetchall()


# ---------------------------------------------------------------- intake


def test_intake_queues_case_with_first_error_and_budget(cfg, case) -> None:
    row = query(cfg, "SELECT * FROM agent.cases WHERE id = %s", case["id"])[0]
    assert (row["status"], row["severity"], row["max_steps"], row["max_tokens"]) == (
        "queued", "low", 25, 200000,
    )
    [note] = steps_of(cfg, case)
    assert note["kind"] == "system_note"
    assert note["output"]["first_error"]["line_id"] == case["line_ids"][1]
    assert note["output"]["signature"] == "Disk alarm (free: <N>MB)"
    assert note["output"]["job_run"]["failed_task"] == "TASK [x : Verify]"
    assert note["output"]["past_cases"] == {
        "label": "candidates to verify, not answers", "candidates": [],
    }
    assert create_case(cfg, case["run_id"]) == (case["id"], False)


def test_intake_without_error_line_uses_the_failing_task(cfg, make_run) -> None:
    run = make_run(lines=[("nova-api", "controller-01", 1, "INFO", "fine")])
    case_id, _ = create_case(cfg, run["run_id"])
    [note] = steps_of(cfg, {"id": case_id})
    assert note["output"]["first_error"] == {
        "line_id": None, "source": "ansible", "message": "TASK [x : Verify]",
    }


@pytest.mark.parametrize("environment, error_hosts, expected", [
    ("prod", 1, "high"),
    ("lab", 1, "low"),
    ("lab", 9, "low"),
    ("lab", 10, "high"),
])
def test_severity_rules(cfg, make_run, environment, error_hosts, expected) -> None:
    hosts = [f"node-{i}" for i in range(12)]
    run = make_run(environment, hosts=hosts,
                   lines=[("ansible", h, 5, "FATAL", "failed") for h in hosts[:error_hosts]])
    case_id, _ = create_case(cfg, run["run_id"])
    rows = query(cfg, "SELECT * FROM agent.severity_changes WHERE case_id = %s", case_id)
    assert [(r["old_severity"], r["new_severity"], r["changed_by_type"]) for r in rows] == [
        (None, expected, "rule")
    ]


def test_severity_and_candidates_from_past_cases(cfg, make_run) -> None:
    from ops_agent.signatures import build_signature

    text, sig = build_signature("rabbitmq", "Disk alarm (free: 99MB)", ())
    # (set by, level, incident's own severity, days after this run). The last level a person set
    # counts. The first is hindsight; the second was only ever set by a rule.
    past = [("human", ["critical"], "critical", 5), ("rule", ["critical"], "critical", -1),
            ("human", ["critical", "high"], "low", -2), ("human", ["medium"], "critical", -3)]
    for by, levels, own, days in past:
        case_id, _ = create_case(cfg, make_run()["run_id"])
        when = T0 + timedelta(days=days)
        with get_connection(cfg) as conn:
            conn.execute("UPDATE agent.cases SET status = 'done' WHERE id = %s", (case_id,))
            conn.execute(
                "INSERT INTO agent.incidents (case_id, source, error_excerpt, signature_text,"
                " signature_hash, component, failure_type, severity, root_cause, confirmed_by, confirmed_at)"
                " VALUES (%s, 'rabbitmq', 'x', %s, %s, 'rabbitmq', 'disk_full', %s, 'logs', 'me', %s)",
                (case_id, text, sig, own, when))
            for level in levels:
                conn.execute(
                    "INSERT INTO agent.severity_changes (case_id, new_severity, changed_by_type,"
                    " changed_by, reason, created_at) VALUES (%s, %s, %s, 'me', 'r', %s)",
                    (case_id, level, by, when))
    case_id, _ = create_case(cfg, make_run("lab")["run_id"])
    [row] = query(cfg, "SELECT * FROM agent.severity_changes WHERE case_id = %s", case_id)
    assert (row["new_severity"], row["changed_by_type"]) == ("high", "past_case")
    [note] = steps_of(cfg, {"id": case_id})
    assert len(note["output"]["past_cases"]["candidates"]) == 3


# ---------------------------------------------------------------- the loop


def test_case_reaches_awaiting_approval_with_everything_recorded(cfg, case) -> None:
    model = ScriptedModel(
        [("find_errors", {"source": "rabbitmq"}), ("get_run", {"job_run_id": case["run_id"]})],
        [("submit_report", report_for(case, suggested_severity="critical"))],
    )
    result = investigate(cfg, model, "w1")
    assert (result["id"], result["status"], result["stop_reason"], result["outcome"]) == (
        case["id"], "awaiting_approval", "completed", "root_cause_found",
    )
    assert shape(steps_of(cfg, case)) == [
        ("system_note", "completed", None),
        ("llm_call", "completed", None),
        ("tool_call", "completed", "find_errors"),
        ("tool_call", "completed", "get_run"),
        ("llm_call", "completed", None),
        ("tool_call", "completed", "submit_report"),
    ]
    assert (result["steps_used"], result["tokens_used"]) == (5, 220)
    assert (result["lease_owner"], result["lease_expires_at"]) == (None, None)
    assert result["severity"] == "critical"
    changes = query(cfg, "SELECT * FROM agent.severity_changes WHERE case_id = %s ORDER BY id", case["id"])
    assert [(c["old_severity"], c["new_severity"], c["changed_by_type"]) for c in changes] == [
        (None, "low", "rule"), ("low", "critical", "agent"),
    ]
    [note] = query(cfg, "SELECT * FROM agent.notifications WHERE case_id = %s", case["id"])
    assert (note["recipient"], note["kind"]) == ("loaspoas", "new_report")

    # The second call saw the first reply, then both results matched to their calls.
    assistant, first, second = model.seen[1][-3:]
    assert [c["id"] for c in assistant["tool_calls"]] == [first["call_id"], second["call_id"]]
    assert (first["name"], second["name"]) == ("find_errors", "get_run")
    assert second["meta"] == {"fake": 1}
    assert case["line_ids"][1] in first["content"]["line_ids"]
    assert REF not in json.dumps(model.seen) and "incident_ref" not in json.dumps(model.seen)

    failures, summary = verify_m3(cfg)
    assert failures == []
    assert summary["model_reports"] == 1


def test_model_reply_is_saved_before_its_tool_runs(cfg, case, monkeypatch) -> None:
    from ops_agent import agent

    seen: list[list[tuple]] = []
    real = agent.execute_tool

    def spy(*args: Any, **kwargs: Any) -> Any:
        seen.append(shape(steps_of(cfg, case)))
        return real(*args, **kwargs)

    monkeypatch.setattr(agent, "execute_tool", spy)
    investigate(cfg, ScriptedModel([("find_errors", {"source": "rabbitmq"})], [("submit_report", report_for(case))]), "w")
    assert seen == [[
        ("system_note", "completed", None),
        ("llm_call", "completed", None),
        ("tool_call", "started", "find_errors"),
    ]]


def test_claim_citing_another_run_is_sent_back(cfg, case, make_run) -> None:
    foreign = make_run()["line_ids"][1]
    bad = report_for(case, claims=[{"statement": "x", "evidence_line_ids": [foreign]}])
    model = ScriptedModel([("submit_report", bad)], [("submit_report", report_for(case))])
    assert investigate(cfg, model, "w")["stop_reason"] == "completed"
    assert shape(steps_of(cfg, case))[2] == ("validation_error", "completed", "submit_report")
    assert str(foreign) in model.seen[1][-1]["content"]["error"]


def test_three_invalid_requests_for_one_tool_stop_with_partial_report(cfg, case) -> None:
    unknown_host = ("tail", {"host": "compute-99", "source": "nova-compute"})  # semantic
    model = ScriptedModel(
        [("find_errors", {"source": "rabbitmq"}), unknown_host],
        [("get_run", {"job_run_id": case["run_id"]}), ("tail", {"hots": "compute-01"})],  # schema; another tool in between
        [unknown_host],
    )
    result = investigate(cfg, model, "w")
    assert (result["status"], result["stop_reason"], result["outcome"]) == (
        "awaiting_approval", "invalid_tool_calls", "inconclusive",
    )
    assert result["report"]["partial"] is True
    assert [f["tool"] for f in result["report"]["findings"]] == ["find_errors", "get_run"]
    assert case["line_ids"][1] in result["report"]["findings"][0]["line_ids"]
    assert result["steps_used"] == 8
    failures, _ = verify_m3(cfg)
    assert failures == ["no case has a report submitted by the model yet: run intake and investigate"]


def test_valid_request_resets_the_invalid_count(cfg, case) -> None:
    bad, good = ("tail", {"hots": "x"}), ("tail", {"host": "compute-01", "source": "ansible"})
    model = ScriptedModel([bad], [bad], [good], [bad], [bad], [("submit_report", report_for(case))])
    assert investigate(cfg, model, "w")["stop_reason"] == "completed"


def test_replies_without_a_tool_call_are_invalid(cfg, case) -> None:
    model = ScriptedModel("I think it is the disk", "really", "")
    assert investigate(cfg, model, "w")["stop_reason"] == "invalid_tool_calls"
    assert model.seen[1][-1]["role"] == "user"
    assert "submit_report" in model.seen[1][-1]["text"]


@pytest.mark.parametrize("column, limit, calls", [("max_steps", 6, 3), ("max_tokens", 220, 2)])
def test_hard_limit_builds_report_from_notebook(cfg, case, column, limit, calls) -> None:
    query(cfg, f"UPDATE agent.cases SET {column} = %s WHERE id = %s RETURNING id", limit, case["id"])
    model = ScriptedModel(*[[("find_errors", {"source": "rabbitmq"})]] * 10)
    result = investigate(cfg, model, "w")
    assert (result["stop_reason"], result["outcome"]) == ("hard_limit", "inconclusive")
    assert len(model.seen) == calls
    assert result["steps_used"] == calls * 2 <= result["max_steps"]


def test_approve_is_not_a_tool(cfg, case) -> None:
    model = ScriptedModel([("approve", {"case": case["id"]})], [("submit_report", report_for(case))])
    investigate(cfg, model, "w")
    assert shape(steps_of(cfg, case))[2] == ("validation_error", "completed", "approve")
    assert "human CLI" in model.seen[1][-1]["content"]["error"]


def test_unstorable_model_output_does_not_crash(cfg, case) -> None:
    nasty = report_for(case, claims=[
        {"statement": "nul\0 surrogate\ud800", "evidence_line_ids": [case["line_ids"][0]]}
    ])
    model = ScriptedModel(
        [("search_incidents", {"text": "a\0b", "source": "rabbitmq"}), ("get_run", {"job_run_id": 10**30})],
        [("submit_report", nasty)],
    )
    result = investigate(cfg, model, "w")
    # Both odd requests really reached their tools.
    assert [(st["tool_name"], st["kind"], st["status"]) for st in steps_of(cfg, case)[2:4]] == [
        ("search_incidents", "tool_call", "completed"), ("get_run", "tool_call", "failed"),
    ]
    assert result["report"]["claims"][0]["statement"] == "nul surrogate?"


def test_unavailable_model_waits_and_can_be_retried(cfg, case) -> None:
    result = investigate(
        cfg, ScriptedModel([("find_errors", {"source": "rabbitmq"})], ProviderUnavailable("HTTP 429")), "w"
    )
    assert (result["status"], result["lease_owner"]) == ("waiting_for_model", None)
    last = steps_of(cfg, case)[-1]
    assert (last["kind"], last["status"]) == ("llm_call", "failed")
    assert "429" in last["output"]["error"]

    model = ScriptedModel([("submit_report", report_for(case))])
    assert investigate(cfg, model, "w") is None  # only when a person names it
    result = investigate(cfg, model, "w", case["id"])
    assert (result["status"], result["attempt"]) == ("awaiting_approval", 2)
    assert model.seen[0][-1]["name"] == "find_errors"  # earlier work was kept


def test_provider_refusal_fails_the_case_and_notifies(cfg, case) -> None:
    result = investigate(cfg, ScriptedModel(ProviderError("HTTP 400")), "w")
    assert result["status"] == "failed"
    [note] = query(cfg, "SELECT * FROM agent.notifications WHERE case_id = %s", case["id"])
    assert note["kind"] == "failed"


# ---------------------------------------------------------------- claiming, fencing, storage


def test_claim_order_is_severity_then_age(cfg, make_run) -> None:
    ids = {}
    for name, environment in (("medium", "lab"), ("high-1", "prod"), ("low", "lab"), ("high-2", "prod")):
        case_id, _ = create_case(cfg, make_run(environment)["run_id"])
        ids[case_id] = name
        if name == "medium":
            query(cfg, "UPDATE agent.cases SET severity = 'medium' WHERE id = %s RETURNING id", case_id)
    claimed = [ids[claim_case(cfg, "w")["id"]] for _ in range(4)]
    assert claimed == ["high-1", "high-2", "medium", "low"]
    assert claim_case(cfg, "w") is None


def test_claim_skips_a_case_locked_by_another_worker(cfg, case) -> None:
    with get_connection(cfg) as other:
        other.execute("SELECT 1 FROM agent.cases WHERE id = %s FOR UPDATE", (case["id"],))
        assert claim_case(cfg, "w") is None
    assert claim_case(cfg, "w")["id"] == case["id"]


def test_worker_that_lost_the_case_writes_nothing(cfg, case) -> None:
    def takeover() -> list:
        query(cfg, "UPDATE agent.cases SET attempt = attempt + 1 WHERE id = %s RETURNING id", case["id"])
        return [("submit_report", report_for(case))]

    with pytest.raises(LostCaseError):
        investigate(cfg, ScriptedModel(takeover), "w")
    assert shape(steps_of(cfg, case)) == [
        ("system_note", "completed", None), ("llm_call", "started", None),
    ]
    row = query(cfg, "SELECT * FROM agent.cases WHERE id = %s", case["id"])[0]
    assert (row["status"], row["report"]) == ("running", None)


def test_large_output_goes_to_blobs_and_comes_back(cfg, case) -> None:
    claimed = claim_case(cfg, "w")
    limit = 64 * 1024
    for size, in_blob in ((limit - len('{"t": ""}'), False), (limit - len('{"t": ""}') + 1, True)):
        payload = {"t": "a" * size}
        with fenced(cfg, case["id"], claimed["attempt"]) as (conn, row):
            step = add_step(conn, cfg, row, "system_note", output=payload)
            raw = conn.execute("SELECT output FROM agent.steps WHERE id = %s", (step["id"],)).fetchone()
            assert ("blob_sha256" in raw["output"]) is in_blob
            assert load_steps(conn, case["id"])[-1]["output"] == payload


# ---------------------------------------------------------------- report validation


@pytest.mark.parametrize("changes, expected", [
    ({"outcome": "solved"}, "'outcome'='solved' is not allowed"),
    ({"outcome": None}, "'outcome' is required"),
    ({"confidence": 0.9}, "'confidence'=0.9 is not allowed"),
    ({"component": "rabbit"}, "Suggestions: rabbitmq"),
    ({"component": None}, "'component' is required"),
    ({"component": ["rabbitmq"]}, "is not allowed"),
    ({"failure_type": "other"}, "'other' needs 'other_description'"),
    ({"claims": []}, "needs at least one claim"),
    ({"claims": "disk"}, "'claims' must be a list"),
    ({"claims": ["disk"]}, "claims[0] must be an object"),
    ({"claims": [{"statement": "x", "evidence_line_ids": []}]}, "claims[0] must cite at least one"),
    ({"claims": [{"statement": "x"}]}, "claims[0] must cite at least one"),
    ({"claims": [{"statement": " ", "evidence_line_ids": [1]}]}, "claims[0].statement"),
    ({"claims": [{"statement": "x", "evidence_line_ids": ["1"]}]}, "list of integers"),
    ({"claims": [{"statement": "x", "evidence_line_ids": [True]}]}, "list of integers"),
    ({"claims": [{"statement": "x", "evidence_line_ids": [10**30]}]}, "not log lines of this job run"),
    ({"ruled_out": [{"what": "x", "why": "y", "evidence_line_ids": [-1]}]}, "not log lines of this"),
    ({"ruled_out": [{"what": "x"}]}, "ruled_out[0].why"),
    ({"proposed_actions": ["rm -rf /"]}, "may only contain: rerun_job, open_ticket"),
    ({"proposed_actions": ["open_ticket", "open_ticket"]}, "twice"),
    ({"proposed_fix": "reboot"}, "'proposed_fix' must be a list"),
    ({"suggested_severity": "medium"}, "may only be higher"),
    ({"suggested_severity": "low"}, "may only be higher"),
    ({"approved": True}, "Unknown field 'approved'"),
])
def test_bad_reports_are_refused(cfg, case, changes, expected) -> None:
    with get_connection(cfg) as conn:
        _, errors = validate_report(
            conn, case["run_id"], "medium", load_taxonomy(conn), report_for(case, **changes)
        )
    assert expected in " ".join(errors)


def test_good_reports_are_accepted(cfg, case) -> None:
    with get_connection(cfg) as conn:
        taxonomy = load_taxonomy(conn)
        for args in (
            report_for(case),
            report_for(case, component="other", other_description="load balancer"),
            report_for(case, suggested_severity="high"),
            {"outcome": "inconclusive", "confidence": "low", "claims": [], "missing": ["db logs"]},
        ):
            assert validate_report(conn, case["run_id"], "medium", taxonomy, args)[1] == []
        assert validate_report(conn, case["run_id"], "medium", taxonomy, "done")[1]


# ---------------------------------------------------------------- Gemini adapter (no network)


def test_gemini_returns_call_id_and_signature_unchanged() -> None:
    gemini = GeminiProvider("gemini-x", "key")
    reply = gemini.parse_reply({
        "modelVersion": "gemini-x-001",
        "candidates": [{"content": {"parts": [
            {"text": "private reasoning", "thought": True},
            {"functionCall": {"id": "abc", "name": "tail", "args": {"host": "h"}}, "thoughtSignature": "SIG"},
            {"functionCall": {"id": "def", "name": "get_run"}},
        ]}}],
        "usageMetadata": {"promptTokenCount": 7, "candidatesTokenCount": 2, "thoughtsTokenCount": 3},
    })
    assert (reply.model, reply.text, reply.tokens_in, reply.tokens_out) == ("gemini-x-001", "", 7, 5)

    calls = [{**c, "id": f"s2c{i}"} for i, c in enumerate(reply.tool_calls)]
    body = gemini.build_body("sys", [
        {"role": "user", "text": "facts"},
        {"role": "assistant", "text": "", "tool_calls": calls},
        *({"role": "tool", "call_id": c["id"], "name": c["name"], "content": {"ok": True},
           "meta": c["meta"]} for c in calls),
    ], [{"name": "tail", "description": "d", "parameters": {"type": "object"}}])
    assert body["contents"] == [
        {"role": "user", "parts": [{"text": "facts"}]},
        {"role": "model", "parts": [
            {"functionCall": {"id": "abc", "name": "tail", "args": {"host": "h"}}, "thoughtSignature": "SIG"},
            {"functionCall": {"id": "def", "name": "get_run", "args": {}}},
        ]},
        {"role": "user", "parts": [
            {"functionResponse": {"id": "abc", "name": "tail", "response": {"ok": True}}},
            {"functionResponse": {"id": "def", "name": "get_run", "response": {"ok": True}}},
        ]},
    ]


def test_gemini_blocked_or_empty_reply_is_an_empty_reply() -> None:
    reply = GeminiProvider("m", "k").parse_reply({"promptFeedback": {"blockReason": "SAFETY"}})
    assert (reply.text, reply.tool_calls) == ("", [])


@pytest.mark.parametrize("failure, kind", [
    (429, ProviderUnavailable), (503, ProviderUnavailable), (400, ProviderError), (403, ProviderError),
    (TimeoutError("slow"), ProviderUnavailable),
    (urllib.error.URLError("no route"), ProviderUnavailable),
])
def test_gemini_errors_are_sorted_and_never_show_the_key(monkeypatch, failure, kind) -> None:
    def urlopen(request, timeout):
        assert "SECRETKEY" not in request.full_url
        if isinstance(failure, int):
            raise urllib.error.HTTPError(request.full_url, failure, "x", {}, io.BytesIO(b"bad SECRETKEY"))
        raise failure

    monkeypatch.setattr(providers.urllib.request, "urlopen", urlopen)
    with pytest.raises(ProviderError) as caught:
        GeminiProvider("m", "SECRETKEY").call("s", [{"role": "user", "text": "x"}], [])
    assert type(caught.value) is kind
    assert "SECRETKEY" not in str(caught.value)
