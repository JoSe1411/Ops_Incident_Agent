"""M4: leases, heartbeat, takeover, resume, fencing, quarantine. Workers here are real processes."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Iterator

import pytest

from ops_agent.agent import investigate
from ops_agent.config import load_config
from ops_agent.intake import create_case
from ops_agent.notebook import claim_case, lease_times
from ops_agent.verify_m3 import verify_m3
from ops_agent.verify_m4 import verify_m4
from test_agent import (  # noqa: F401  (fixtures)
    ScriptedModel, case, cfg, make_run, query, report_for, shape, steps_of,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("OPS_AGENT_SKIP_DB_TESTS") == "1", reason="OPS_AGENT_SKIP_DB_TESTS=1"
)

CHILD = Path(__file__).with_name("child_worker.py")


@pytest.fixture()
def start() -> Iterator[Any]:
    """Start a worker process and wait until it is in the middle of a step."""
    children: list[subprocess.Popen] = []

    def run(mode: str, lease: float = 1.0, beat: float = 0.25, config: str = "{}") -> subprocess.Popen:
        child = subprocess.Popen(
            [sys.executable, CHILD, mode, str(lease), str(beat), config], cwd=CHILD.parent.parent,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        children.append(child)
        assert (line := child.stdout.readline()) == "ready\n", line + child.stdout.read()
        return child

    yield run
    for child in children:
        child.kill()
        child.communicate()


def wait_for_expiry(cfg, case) -> None:
    for _ in range(100):
        if query(cfg, "SELECT lease_expires_at < NOW() AS x FROM agent.cases WHERE id = %s", case["id"])[0]["x"]:
            return
        time.sleep(0.05)
    pytest.fail("the lease never expired")


def row(cfg, case) -> dict[str, Any]:
    return query(cfg, "SELECT * FROM agent.cases WHERE id = %s", case["id"])[0]


def test_killed_during_a_tool_call_resumes_without_asking_the_model_again(cfg, case, start) -> None:
    start("tool").kill()  # SIGKILL, like kill -9
    assert claim_case(cfg, "early") is None  # the lease still protects the case
    wait_for_expiry(cfg, case)

    model = ScriptedModel([("submit_report", report_for(case))])
    result = investigate(cfg, model, "second")
    assert (result["status"], result["attempt"], result["silent_takeovers"]) == ("awaiting_approval", 2, 1)
    steps = steps_of(cfg, case)
    assert [(s["attempt"], *shape([s])[0]) for s in steps[1:]] == [
        (1, "llm_call", "completed", None),
        (1, "tool_call", "completed", "find_errors"),   # kept, not repeated
        (1, "tool_call", "failed", "find_errors"),      # cut off by the kill
        (2, "tool_call", "completed", "find_errors"),   # done again from the saved plan
        (2, "llm_call", "completed", None),
        (2, "tool_call", "completed", "submit_report"),
    ]
    assert steps[3]["output"]["interrupted"] is True
    assert steps[3]["input"] == steps[4]["input"]
    # The model sees each request answered once, with no trace of the crash.
    assert [m["role"] for m in model.seen[0]] == ["user", "assistant", "tool", "tool"]
    assert verify_m4(cfg) == ([], {"cases_checked": 1, "resumed_after_takeover": 1, "quarantined": 0})
    assert verify_m3(cfg)[0] == []


def test_killed_during_a_model_call_asks_again(cfg, case, start) -> None:
    start("llm").kill()
    wait_for_expiry(cfg, case)
    model = ScriptedModel([("submit_report", report_for(case))])
    assert investigate(cfg, model, "second")["status"] == "awaiting_approval"
    assert shape(steps_of(cfg, case))[1:3] == [("llm_call", "failed", None), ("llm_call", "completed", None)]
    assert [m["role"] for m in model.seen[0]] == ["user"]


def test_frozen_worker_that_wakes_up_changes_nothing(cfg, case, start) -> None:
    frozen = start("llm")
    frozen.send_signal(signal.SIGSTOP)
    wait_for_expiry(cfg, case)
    assert claim_case(cfg, "second")["attempt"] == 2
    before = (row(cfg, case), steps_of(cfg, case))

    frozen.send_signal(signal.SIGCONT)
    out, _ = frozen.communicate("\n", timeout=15)  # its model call returns; now it tries to save
    assert "attempt 1 no longer owns it" in out
    assert (row(cfg, case), steps_of(cfg, case)) == before


def test_heartbeat_keeps_a_slow_worker_alive(cfg, case, start) -> None:
    start("llm", lease=1.0, beat=0.25)
    for _ in range(12):  # three seconds inside one model call, three times the lease
        time.sleep(0.25)
        assert claim_case(cfg, "thief") is None
    assert (row(cfg, case)["attempt"], row(cfg, case)["silent_takeovers"]) == (1, 0)


def test_third_silent_takeover_quarantines(cfg, case, make_run, start) -> None:
    other = make_run()
    for mode in ("llm", "tool", "llm"):
        start(mode).kill()
        wait_for_expiry(cfg, case)
    other_id, _ = create_case(cfg, other["run_id"])
    # The worker that finds it sets it aside and goes on to the next case.
    assert claim_case(cfg, "w")["id"] == other_id
    stuck = row(cfg, case)
    assert (stuck["status"], stuck["silent_takeovers"], stuck["lease_owner"]) == ("quarantined", 3, None)
    assert claim_case(cfg, "w") is None and claim_case(cfg, "w", case["id"]) is None
    [note] = query(cfg, "SELECT * FROM agent.notifications WHERE case_id = %s", case["id"])
    assert note["kind"] == "quarantined"
    for attempt in (1, 2, 3):
        assert f"(attempt {attempt})" in note["message"]
    assert verify_m4(cfg)[0] == ["no case was finished after a takeover yet: kill -9 a worker mid-case"]


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_planned_stop_hands_the_case_back(cfg, case, start, sig) -> None:
    child = start("tool")
    child.send_signal(sig)
    child.communicate(timeout=15)
    stopped = row(cfg, case)
    assert (stopped["status"], stopped["silent_takeovers"], stopped["lease_owner"]) == ("queued", 0, None)
    model = ScriptedModel([("submit_report", report_for(case))])
    result = investigate(cfg, model, "second")
    assert (result["status"], result["silent_takeovers"]) == ("awaiting_approval", 0)
    assert len(model.seen) == 1


def test_demo_mode_uses_the_short_lease() -> None:
    cfg = load_config()
    assert lease_times(cfg) == (60, 15)
    cfg.raw["lease"]["demo_mode"] = True
    assert lease_times(cfg) == (10, 3)
