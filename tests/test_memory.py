"""M6: past cases. Only what a person confirmed is stored, and a repeat incident finds it."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import pytest

from ops_agent import intake, memory
from ops_agent.agent import investigate
from ops_agent.approval import DecisionError, change_severity, decide
from ops_agent.cli import main as cli_main
from ops_agent.db import get_connection
from ops_agent.poller import open_cases, tick
from ops_agent.tools import execute_tool
from ops_agent.verify_m6 import verify_m6
from test_actions import ME, approve, reported, row, services, work  # noqa: F401  (fixtures)
from test_agent import (  # noqa: F401  (fixtures)
    ScriptedModel, case, cfg, make_run, query, report_for, steps_of,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("OPS_AGENT_SKIP_DB_TESTS") == "1", reason="OPS_AGENT_SKIP_DB_TESTS=1"
)


def learned(cfg) -> list[dict]:
    return query(cfg, "SELECT * FROM agent.incidents ORDER BY id")


@pytest.fixture()
def recent_run(cfg, make_run):
    """A failed run that finished a minute ago, so cases confirmed by now are not hindsight."""
    def make(message="Disk alarm (free: 7MB)", minutes_ago=1, source="rabbitmq"):
        run = make_run(lines=[(source, "controller-01", 30, "CRITICAL", message)])
        at = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
        query(cfg, "UPDATE ops.job_runs SET started_at = %s, finished_at = %s WHERE id = %s RETURNING id",
              at - timedelta(minutes=5), at, run["run_id"])
        return run
    return make


def test_repeat_incident_finds_the_confirmed_case(cfg, reported, recent_run) -> None:
    assert learned(cfg) == []  # a report alone teaches nothing
    approve(cfg, reported, "ticket")
    [past] = learned(cfg)
    assert {k: past[k] for k in ("case_id", "source", "error_excerpt", "signature_text", "component",
                                 "failure_type", "severity", "root_cause", "fix_applied",
                                 "fix_verified", "confirmed_by")} == {
        "case_id": reported["id"], "source": "rabbitmq", "error_excerpt": "Disk alarm (free: 12MB)",
        "signature_text": "Disk alarm (free: <N>MB)", "component": "rabbitmq",
        "failure_type": "disk_full", "severity": "low", "root_cause": "RabbitMQ ran out of disk",
        "fix_applied": "open_ticket", "fix_verified": False, "confirmed_by": ME}

    repeat, _ = intake.create_case(cfg, recent_run()["run_id"])
    [found] = steps_of(cfg, {"id": repeat})[0]["output"]["past_cases"]["candidates"]
    assert (found["incident_id"], found["match_type"]) == (past["id"], "exact_signature")
    work(cfg)
    assert verify_m6(cfg) == ([], {"past_cases": 1, "repeats_that_found_one": 1})


def test_a_similar_message_is_found_by_the_real_embedding_model(cfg, reported, recent_run) -> None:
    approve(cfg, reported)
    [past] = learned(cfg)
    close = recent_run("Disk alarm on node, free: 9MB")
    [found] = steps_of(cfg, {"id": intake.create_case(cfg, close["run_id"])[0]})[0]["output"]["past_cases"][
        "candidates"]
    assert (found["incident_id"], found["match_type"]) == (past["id"], "semantic_similarity")
    far = recent_run("certificate verify failed: unable to get local issuer", source="keystone")
    note = steps_of(cfg, {"id": intake.create_case(cfg, far["run_id"])[0]})[0]["output"]
    assert note["past_cases"]["candidates"] == []


def test_search_survives_a_broken_embedding_model_and_says_so(cfg, reported, recent_run) -> None:
    approve(cfg, reported)

    def broken(text):
        raise OSError("/secret/path")

    found = execute_tool(cfg, recent_run()["run_id"], "search_incidents",
                         {"text": "something else", "source": "rabbitmq"}, embed_fn=broken)
    assert found.ok
    assert found.data["candidates"] == []
    assert found.data["note"] == "similarity search did not run (OSError); exact matches only"


def test_rejected_and_undecided_cases_teach_nothing(cfg, reported) -> None:
    with get_connection(cfg) as conn:
        decide(conn, cfg, row(cfg, reported), ME, reject_reason="wrong")
    assert learned(cfg) == []


def test_unknown_or_half_a_diagnosis_is_not_learned(cfg, case, services) -> None:
    investigate(cfg, ScriptedModel([("submit_report", report_for(
        case, outcome="inconclusive", component=None, failure_type=None, confidence="low",
        claims=[],
        proposed_actions=[], missing=["no logs"]))]), "w")
    assert row(cfg, case)["status"] == "awaiting_approval"
    with pytest.raises(DecisionError, match="half a diagnosis"):
        approve(cfg, case, component="mysql", cause="x")
    assert approve(cfg, case) == "done"
    assert learned(cfg) == []


def test_correction_stores_the_persons_words_without_secrets(cfg, reported) -> None:
    approve(cfg, reported, component="mysql", cause="MySQL binlogs, password=hunter2secret")
    [past] = learned(cfg)
    assert (past["component"], past["failure_type"]) == ("mysql", "disk_full")
    assert past["root_cause"].startswith("MySQL binlogs") and "hunter2secret" not in past["root_cause"]
    [approval] = query(cfg, "SELECT * FROM agent.approvals WHERE case_id = %s", reported["id"])
    assert approval["reason"].startswith("MySQL binlogs") and "hunter2secret" not in approval["reason"]


def send_back(cfg, case) -> None:
    query(cfg, "UPDATE agent.cases SET status = 'awaiting_approval' WHERE id = %s RETURNING id", case["id"])


def test_a_later_decision_replaces_or_removes_the_past_case(cfg, reported) -> None:
    approve(cfg, reported)
    send_back(cfg, reported)
    approve(cfg, reported, component="mysql", cause="MySQL did it")
    [past] = learned(cfg)
    assert (past["component"], past["root_cause"]) == ("mysql", "MySQL did it")
    send_back(cfg, reported)
    with get_connection(cfg) as conn:
        decide(conn, cfg, row(cfg, reported), ME, reject_reason="all wrong")
    assert learned(cfg) == []
    assert len(query(cfg, "SELECT 1 FROM agent.approvals WHERE case_id = %s", reported["id"])) == 3


def test_severity_set_by_a_person_is_copied_but_a_rules_is_not(cfg, reported, recent_run) -> None:
    approve(cfg, reported)
    first, _ = intake.create_case(cfg, recent_run()["run_id"])
    assert row(cfg, {"id": first})["severity"] == "low"
    with get_connection(cfg) as conn:
        change_severity(conn, cfg, reported["id"], "critical", ME, "customer facing")
    second, _ = intake.create_case(cfg, recent_run()["run_id"])
    assert row(cfg, {"id": second})["severity"] == "critical"


@pytest.mark.parametrize("result, verified", [("succeeded", True), ("failed", False)])
def test_fix_is_verified_only_by_a_successful_rerun(cfg, reported, services, result, verified) -> None:
    services["ci"].result = result
    approve(cfg, reported, "rerun")
    memory_before = tick(cfg, 0)["fix verified"]
    work(cfg)
    while services["ci"]._running():
        pass
    assert memory_before == []
    assert tick(cfg, 0)["fix verified"] == ([reported["id"]] if verified else [])
    assert [p["fix_verified"] for p in learned(cfg)] == [verified]


def test_poller_opens_only_new_failed_runs_and_one_bad_run_does_not_stop_it(
    cfg, recent_run, make_run, monkeypatch, capsys,
) -> None:
    old = make_run()  # failed days ago
    bad, good, edge, late = (recent_run(minutes_ago=m) for m in (4, 3, 59, 61))
    real = intake.create_case

    def create(cfg, run_id):
        if run_id == bad["run_id"]:
            raise RuntimeError("password=abc")
        return real(cfg, run_id)

    monkeypatch.setattr("ops_agent.poller.create_case", create)
    opened = open_cases(cfg, since_hours=1)
    cases = {c["job_run_id"]: c["id"] for c in query(cfg, "SELECT id, job_run_id FROM agent.cases")}
    assert set(cases) == {good["run_id"], edge["run_id"]}
    assert old["run_id"] not in cases and late["run_id"] not in cases
    assert opened == [cases[edge["run_id"]], cases[good["run_id"]]]
    err = capsys.readouterr().err
    assert f"no case for run {bad['run_id']}: RuntimeError" in err and "abc" not in err
    monkeypatch.undo()
    os.environ["AGENT_DB_NAME"] = "ops_agent_test"
    assert len(open_cases(cfg, since_hours=1)) == 1  # the bad one is retried, the others are not repeated


def test_verify_m6_catches_a_past_case_nobody_confirmed(cfg, reported) -> None:
    approve(cfg, reported)
    query(cfg, "UPDATE agent.incidents SET component = 'nova', confirmed_by = 'agent', "
               "fix_verified = TRUE, embedding = NULL RETURNING id")
    [past] = learned(cfg)
    failures, _ = verify_m6(cfg)
    assert failures == [
        f"past case {past['id']}: not the diagnosis that was approved",
        f"past case {past['id']}: no embedding",
        f"past case {past['id']}: marked verified without a successful re-run",
        "no repeat incident has found an earlier confirmed case yet"]


def test_poller_once_command(capsys) -> None:
    assert cli_main(["poller", "--once", "--since-hours", "0"]) == 0
