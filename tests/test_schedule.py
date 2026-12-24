"""M8: the approval schedule (§12.2) and the ticket flood limits (D22)."""

from __future__ import annotations

import json
import os
from collections import Counter
from datetime import datetime

import pytest

from ops_agent.agent import investigate
from ops_agent.approval import DecisionError
from ops_agent.intake import create_case
from ops_agent.poller import tick
from ops_agent.schedule import chase_approvals, due_times, file_tickets
from ops_agent.verify_m5 import verify_m5
from ops_agent.verify_m8 import verify_m8
from test_actions import ME, approve, reported, services, work  # noqa: F401
from test_agent import (  # noqa: F401  (fixtures)
    ScriptedModel, case, cfg, make_run, query, report_for, steps_of,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("OPS_AGENT_SKIP_DB_TESTS") == "1", reason="OPS_AGENT_SKIP_DB_TESTS=1"
)


def local(text: str) -> datetime:
    return datetime.fromisoformat(text).astimezone()


@pytest.mark.parametrize("severity, since, reminder, escalation, expired", [
    ("critical", "2026-12-12 02:00", "2026-12-12 02:15", "2026-12-12 02:30", "2026-12-12 06:00"),
    ("high", "2026-12-16 10:00", "2026-12-16 10:15", "2026-12-16 10:30", "2026-12-16 14:00"),
    # Wednesday afternoon
    ("medium", "2026-12-16 15:00", "2026-12-17 09:00", "2026-12-17 15:00", "2026-12-19 15:00"),
    # 02:00: this same morning is the next working morning
    ("low", "2026-12-16 02:00", "2026-12-16 09:00", "2026-12-17 02:00", "2026-12-19 02:00"),
    # exactly 09:00 is not "next"
    ("low", "2026-12-16 09:00", "2026-12-17 09:00", "2026-12-17 09:00", "2026-12-19 09:00"),
    # Friday: Monday, and expiry leaves a day after the escalation
    ("medium", "2026-12-18 15:00", "2026-12-21 09:00", "2026-12-21 15:00", "2026-12-22 15:00"),
    # Saturday
    ("medium", "2026-12-19 12:00", "2026-12-21 09:00", "2026-12-21 12:00", "2026-12-22 12:00"),
])
def test_due_times(cfg, severity, since, reminder, escalation, expired) -> None:
    assert due_times(cfg, severity, local(since)) == {
        "reminder": local(reminder), "escalation": local(escalation), "expired": local(expired)}


def age(cfg, case_id: int, minutes: float) -> None:
    """As if everything said about the case so far was said `minutes` earlier."""
    query(cfg, "UPDATE agent.notifications SET created_at = created_at - %s * INTERVAL '1 minute' "
               "WHERE case_id = %s RETURNING id", minutes, case_id)


def inbox(cfg, case_id: int) -> list[tuple[str, str]]:
    return [(n["recipient"], n["kind"]) for n in query(
        cfg, "SELECT recipient, kind FROM agent.notifications WHERE case_id = %s ORDER BY id", case_id)]


def status(cfg, case_id: int) -> str:
    return query(cfg, "SELECT status FROM agent.cases WHERE id = %s", case_id)[0]["status"]


def severity(cfg, case_id: int, value: str) -> None:
    query(cfg, "UPDATE agent.cases SET severity = %s WHERE id = %s RETURNING id", value, case_id)


def test_reminder_escalation_and_expiry_each_happen_once(cfg, reported, services) -> None:
    case_id = reported["id"]
    severity(cfg, case_id, "high")
    report, lead = [(ME, "new_report")], "oncall-lead"
    steps = [
        (14, []),
        (2, [(ME, "reminder")]),                                # 16 minutes
        (13, []),                                               # 29
        (2, [(ME, "escalation"), (lead, "escalation")]),        # 31
        (208, []),                                              # 239
        (2, [(ME, "expired"), (lead, "expired")]),              # 241 = 4 h
    ]
    expected = report
    for minutes, new in steps:
        age(cfg, case_id, minutes)
        expected = expected + new
        chase_approvals(cfg)
        chase_approvals(cfg)
        assert inbox(cfg, case_id) == expected
    assert status(cfg, case_id) == "expired"
    assert services["ci"].records == []


def test_expired_case_gets_one_ticket_with_the_report_and_nothing_runs(cfg, reported, services) -> None:
    case_id = reported["id"]
    age(cfg, case_id, 10 * 24 * 60)
    for _ in range(3):
        assert None not in tick(cfg, 0).values()
    assert status(cfg, case_id) == "expired"
    [ticket] = services["tickets"].records
    assert f"case {case_id}" in ticket["body"] and "RabbitMQ ran out of disk" in ticket["body"]
    assert services["ci"].records == []
    with pytest.raises(DecisionError, match="expired"):
        approve(cfg, reported, "rerun")
    assert investigate(cfg, ScriptedModel(), "w", case_id) is None
    failures, _ = verify_m5(cfg)
    assert [f for f in failures if f"case-{case_id}-" in f] == []


def test_verify_m5_rejects_a_system_ticket_for_a_live_case(cfg, reported, services) -> None:
    age(cfg, reported["id"], 10 * 24 * 60)
    tick(cfg, 0)
    query(cfg, "UPDATE agent.cases SET status = 'done' WHERE id = %s RETURNING id", reported["id"])
    assert any("only open tickets for expired cases" in f for f in verify_m5(cfg)[0])


def test_decided_case_is_left_alone(cfg, reported, services) -> None:
    approve(cfg, reported, "ticket")
    age(cfg, reported["id"], 10 * 24 * 60)
    chase_approvals(cfg)
    assert inbox(cfg, reported["id"]) == [(ME, "new_report")]
    assert status(cfg, reported["id"]) == "queued" or status(cfg, reported["id"]) == "acting"


def test_clock_restarts_when_a_case_comes_back(cfg, reported, services) -> None:
    case_id = reported["id"]
    severity(cfg, case_id, "high")
    age(cfg, case_id, 100)
    chase_approvals(cfg)
    query(cfg, "INSERT INTO agent.notifications (case_id, recipient, kind, message) "
               "VALUES (%s, %s, 'changed_since_report', 'x') RETURNING id", case_id, ME)
    age(cfg, case_id, 16)
    chase_approvals(cfg)
    assert [k for _, k in inbox(cfg, case_id)] == [
        "new_report", "escalation", "escalation", "changed_since_report", "reminder"]


@pytest.fixture()
def expired(cfg, make_run, services):
    """Make cases that expired: one (signature, severity) each, in that order."""
    def make(*specs: tuple[str, str]) -> list[int]:
        ids = []
        for signature, level in specs:
            run = make_run()
            case_id, _ = create_case(cfg, run["run_id"])
            investigate(cfg, ScriptedModel([("submit_report", report_for(run))]), "w", case_id)
            query(cfg, "UPDATE agent.cases SET status = 'expired', severity = %s, signature_hash = %s "
                       "WHERE id = %s RETURNING id", level, signature, case_id)
            ids.append(case_id)
        return ids
    return make


def tickets(services) -> list[tuple[int, bool]]:
    return [(t["id"], t["added"]) for t in services["tickets"].records]


def kinds(cfg, ids: list[int]) -> list[list[str]]:
    return [[s["input"]["system"] for s in steps_of(cfg, {"id": i}) if s["kind"] == "action"] for i in ids]


def test_exactly_at_the_cap_there_is_no_summary(cfg, expired, services) -> None:
    cfg.raw["tickets"]["max_auto_per_hour"] = 2
    ids = expired(("a", "low"), ("b", "low"))
    file_tickets(cfg)
    assert tickets(services) == [(1, False), (2, False)]
    assert kinds(cfg, ids) == [["single"], ["single"]]


def test_past_the_cap_one_summary_lists_every_remaining_case(cfg, expired, services) -> None:
    cfg.raw["tickets"]["max_auto_per_hour"] = 2
    ids = expired(("a", "low"), ("b", "low"), ("c", "low"), ("d", "low"), ("e", "critical"))
    file_tickets(cfg)
    assert kinds(cfg, ids) == [["single"], ["single"], ["summary"], ["summary"], ["critical"]]
    assert tickets(services) == [(1, False), (2, False), (3, False), (4, False)]
    [summary] = [t for t in services["tickets"].records if t["summary"].startswith("2 more")]
    listed = [i for i in ids if f"case {i} " in summary["body"]]
    assert listed == ids[2:4]

    later = expired(("f", "medium"), ("g", "critical"))  # the same hour: no second summary
    file_tickets(cfg)
    file_tickets(cfg)
    assert kinds(cfg, later) == [["summary"], ["critical"]]
    assert tickets(services)[4:] == [(5, False), (summary["id"], True)]
    assert f"case {later[0]} " in services["tickets"].records[5]["body"]


def test_next_hour_has_room_again(cfg, expired, services) -> None:
    cfg.raw["tickets"]["max_auto_per_hour"] = 1
    expired(("a", "low"))
    file_tickets(cfg)
    with_triggers = "ALTER TABLE agent.steps {} TRIGGER USER"
    from ops_agent.db import get_connection
    with get_connection(cfg) as conn:  # test database only: move the first ticket an hour back
        conn.execute(with_triggers.format("DISABLE"))
        conn.execute("UPDATE agent.steps SET created_at = created_at - INTERVAL '61 minutes' "
                     "WHERE kind = 'action'")
        conn.execute(with_triggers.format("ENABLE"))
    ids = expired(("b", "low"))
    file_tickets(cfg)
    assert kinds(cfg, ids) == [["single"]]


def test_same_error_shares_one_ticket(cfg, expired, services) -> None:
    cfg.raw["tickets"]["max_auto_per_hour"] = 1
    first = expired(("a", "low"), ("a", "medium"))
    file_tickets(cfg)
    assert tickets(services) == [(1, False)]
    assert all(f"case {i}" in services["tickets"].records[0]["body"] for i in first)
    [later, urgent] = expired(("a", "low"), ("a", "critical"))
    file_tickets(cfg)
    assert sorted(tickets(services)[1:]) == [(1, True), (2, False)]
    assert kinds(cfg, [later, urgent]) == [["added"], ["critical"]]


def test_lost_reply_does_not_open_a_second_ticket(cfg, expired, services) -> None:
    ids = expired(("a", "low"), ("a", "low"))
    services["tickets"].fault = "lost_reply"
    with pytest.raises(RuntimeError, match="not sent yet"):
        file_tickets(cfg)
    services["tickets"].fault = None
    file_tickets(cfg)
    assert tickets(services) == [(1, False)]
    for i in ids:
        [step] = [s for s in steps_of(cfg, {"id": i}) if s["kind"] == "action"]
        assert (step["status"], step["output"]) == ("completed", {"id": 1, "found_by_tag": True})


def test_service_down_loses_nothing(cfg, expired, services) -> None:
    cfg.raw["tickets"]["max_auto_per_hour"] = 1
    ids = expired(("a", "low"), ("b", "low"))
    services["tickets"].fault = "down"
    for _ in range(2):
        with pytest.raises(RuntimeError):
            file_tickets(cfg)
    ids += expired(("a", "low"), ("c", "low"))  # both depend on tickets that have no number yet
    with pytest.raises(RuntimeError):
        file_tickets(cfg)
    services["tickets"].fault = None
    for _ in range(2):
        file_tickets(cfg)
    assert kinds(cfg, ids) == [["single"], ["summary"], ["added"], ["summary"]]
    assert Counter(added for _, added in tickets(services)) == {False: 2, True: 2}


def test_one_refused_ticket_does_not_stop_the_others(cfg, expired, services, monkeypatch) -> None:
    real = services["tickets"].create
    monkeypatch.setattr(services["tickets"], "create", lambda r: (400, {"error": "no"})
                        if "critical" in r["summary"] else real(r))
    expired(("a", "critical"), ("b", "low"))
    with pytest.raises(RuntimeError, match="not sent yet"):
        file_tickets(cfg)
    assert tickets(services) == [(1, False)]
    assert "critical" not in json.dumps(services["tickets"].records[0]["summary"])


def test_ticket_number_that_does_not_exist_is_refused(services) -> None:
    body = {"tag": "t", "summary": "s", "body": "b", "ticket": 99}
    assert services["tickets"].create(body)[0] == 404
    assert services["tickets"].records == []


def test_verify_m8(cfg, expired, services) -> None:
    cfg.raw["tickets"]["max_auto_per_hour"] = 1
    ids = expired(("a", "low"), ("b", "low"))
    for i in ids:
        query(cfg, "INSERT INTO agent.notifications (case_id, recipient, kind, message) "
                   "VALUES (%s, 'x', 'expired', 'x') RETURNING id", i)
    assert [f for f in verify_m8(cfg)[0] if f"case {ids[0]}:" in f] == [
        f"case {ids[0]}: expired with 0 tickets instead of one"]
    file_tickets(cfg)
    failures, summary = verify_m8(cfg)
    assert failures == [] and (summary["expired"], summary["system_tickets"]) == (2, 1)
    cfg.raw["tickets"]["max_auto_per_hour"] = 0
    assert verify_m8(cfg)[0] == ["1 system tickets within an hour; the limit is 0"]
