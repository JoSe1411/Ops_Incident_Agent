"""Breaking the plumbing on purpose and counting what happened (§14, §15, D16).

Runs in the test database, with its own fake services on free ports. What really happened is
counted in the services' own records, not in the agent's notebook.
"""

from __future__ import annotations

import copy
import json
import os
import random
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from ops_agent.agent import build_messages, investigate
from ops_agent.approval import build_actions, decide
from ops_agent.config import AppConfig, load_config
from ops_agent.db import get_connection
from ops_agent.fake_services import FakeCI, FakeTickets
from ops_agent.fallback import ProviderChain
from ops_agent.intake import create_case
from ops_agent.loader import TEST_DB_NAME, load_synthetic_dataset
from ops_agent.notebook import load_steps
from ops_agent.providers import ModelReply, Provider, ProviderUnavailable
from ops_agent.report import SUBMIT_REPORT
from ops_agent.worker import run_worker

LINES = [("nova-api", "INFO", "API start"), ("rabbitmq", "CRITICAL", "Disk alarm (free: 12MB)"),
         ("ansible", "FATAL", "Task failed on compute-01")]
SOURCES = ("rabbitmq", "ansible", "nova-api", "neutron")


class Script:
    """Not a model: asks for the errors of four services, then reports the disk alarm."""

    def __init__(self, name: str = "script") -> None:
        self.name = name

    def call(self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> ModelReply:
        asked = sum(m["role"] == "tool" and m["content"]["ok"] for m in messages)
        if asked < len(SOURCES) and len(tools) > 1:
            call = {"name": "find_errors", "arguments": {"source": SOURCES[asked]}}
        else:
            facts = json.loads(messages[0]["text"].split("\n", 1)[1])
            call = {"name": SUBMIT_REPORT, "arguments": {
                "outcome": "root_cause_found", "component": "rabbitmq", "failure_type": "disk_full",
                "confidence": "high", "proposed_actions": ["rerun_job", "open_ticket"],
                "claims": [{"statement": "The disk was full",
                            "evidence_line_ids": [facts["first_error"]["line_id"]]}],
                "ruled_out": [{"what": "network", "why": "no such errors"}], "proposed_fix": ["Free disk space"]}}
        return ModelReply(f"{self.name}-1", tool_calls=[call], tokens_in=1, tokens_out=1)


class FaultyProvider:
    """Wraps a provider and breaks some of its calls: rate limits, timeouts, invalid tool requests."""

    def __init__(self, inner: Provider, rng: random.Random, rate_limit: float = 0, timeout: float = 0,
                 bad_request: float = 0) -> None:
        self.inner, self.rng, self.name = inner, rng, inner.name
        self.faults = (("rate_limit", rate_limit), ("timeout", timeout), ("bad_request", bad_request))
        self.forced: Counter[str] = Counter()

    def call(self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> ModelReply:
        draw, fault = self.rng.random(), None
        for name, share in self.faults:
            if draw < share:
                fault = name
                break
            draw -= share
        if fault:
            self.forced[fault] += 1
        if fault == "rate_limit":
            raise ProviderUnavailable("HTTP 429 (forced)", retry_after=0)
        if fault == "timeout":
            raise ProviderUnavailable("timed out (forced)")
        reply = self.inner.call(system, messages, tools)
        if fault == "bad_request":
            reply.tool_calls[0].update(name="delete_everything", arguments={})
        return reply


def make_case(cfg: AppConfig, job: str, extra: list[tuple[str, str, str]] = []) -> tuple[int, int]:
    """A failed run of its own job with a few log lines, and the case for it."""
    end = datetime.now(timezone.utc) - timedelta(minutes=1)
    with get_connection(cfg) as conn:
        run_id = conn.execute(
            "INSERT INTO ops.job_runs (job_name, environment, playbook, commit_sha, hosts, status, "
            "failed_task, started_at, finished_at) VALUES (%s, 'lab', 'site.yml', 'abc123', %s, 'failed', "
            "'TASK [Verify]', %s, %s) RETURNING id",
            (job, ["controller-01"], end - timedelta(minutes=10), end)).fetchone()["id"]
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO ops.log_lines (job_run_id, source, host, ts, level, message) "
                "VALUES (%s, %s, 'controller-01', %s, %s, %s)",
                [(run_id, source, end - timedelta(minutes=5), level, message)
                 for source, level, message in [*LINES, *extra]])
    return create_case(cfg, run_id)[0], run_id


def _case(cfg: AppConfig, case_id: int) -> dict[str, Any]:
    with get_connection(cfg) as conn:
        return conn.execute("SELECT * FROM agent.cases WHERE id = %s", (case_id,)).fetchone()


def _steps(cfg: AppConfig, case_id: int) -> list[dict[str, Any]]:
    with get_connection(cfg) as conn:
        return load_steps(conn, case_id)


@contextmanager
def _services(cfg: AppConfig, fault: str) -> Iterator[tuple[FakeCI, FakeTickets]]:
    """Both fake services with a fault, on free ports, with tokens that exist only for this test."""
    old = {k: os.environ.get(k) for k in ("FAKE_CI_TOKEN", "FAKE_TICKET_TOKEN")}
    os.environ.update({k: secrets.token_hex(16) for k in old})
    with tempfile.TemporaryDirectory() as folder:
        url, options = "http://127.0.0.1:0", {"fault": fault, "slow_s": 0.3}
        ci = FakeCI(cfg, url, os.environ["FAKE_CI_TOKEN"], Path(folder, "ci"), run_s=0.05, **options)
        tickets = FakeTickets(url, os.environ["FAKE_TICKET_TOKEN"], Path(folder, "tickets"), **options)
        for section, server in (("ci", ci), ("tickets", tickets)):
            cfg.raw[section]["base_url"] = f"http://127.0.0.1:{server.server_address[1]}"
            threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
        try:
            yield ci, tickets
        finally:
            while ci._running():
                time.sleep(0.05)
            for server in (ci, tickets):
                server.shutdown()
                server.server_close()
            for key, value in old.items():
                os.environ.pop(key) if value is None else os.environ.update({key: value})


def _approved_case(cfg: AppConfig, job: str) -> int:
    cfg.raw["ci"]["allowed_jobs"] = [job]
    case_id, _ = make_case(cfg, job)
    investigate(cfg, Script(), "chaos", case_id)
    shown = _case(cfg, case_id)
    with get_connection(cfg) as conn:
        decide(conn, cfg, shown, cfg.raw["people"]["approvers"][0]["username"],
               actions=build_actions(conn, cfg, shown, ["rerun", "ticket"]))
    return case_id


def _start_worker(cfg: AppConfig) -> subprocess.Popen[str]:
    changes = {s: cfg.raw[s] for s in ("lease", "ci", "actions", "safety", "tickets")}
    worker = subprocess.Popen([sys.executable, "-m", "ops_agent.chaos", json.dumps(changes)],
                              cwd=cfg.root_dir, stdout=subprocess.PIPE, text=True)
    worker.stdout.readline()  # 'ready'
    return worker


def _counted(cfg: AppConfig, case_id: int, ci: FakeCI, tickets: FakeTickets) -> dict[str, Any]:
    """What the services really did for one case, and whether its notebook is in order."""
    steps = _steps(cfg, case_id)
    tags = {s["idempotency_key"]: s["tool_name"] for s in steps if s["kind"] == "action"}
    done = Counter(tags[r["tag"]] for service in (ci, tickets) for r in service.records if r.get("tag") in tags)
    actions = Counter(s["tool_name"] for s in steps if s["kind"] == "action")
    return {"runs": done["rerun_job"], "tickets": done["open_ticket"],
            "lost_steps": len(set(range(1, len(steps) + 1)) - {s["seq"] for s in steps}),
            "duplicate_steps": sum(n - 1 for n in actions.values()),
            "final": _case(cfg, case_id)["status"]}


def _summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "cases": len(rows),
        **{f"{what}_per_tag": dict(sorted(Counter(str(r[what]) for r in rows).items())) for what in ("runs", "tickets")},
        **{what: sum(r[what] for r in rows) for what in ("lost_steps", "duplicate_steps")},
        "final_status": dict(Counter(r["final"] for r in rows)),
    }


def kill_test(cfg: AppConfig, times: int, rng: random.Random, protected: bool = True) -> dict[str, Any]:
    """kill -9 a real worker process at a random moment while it carries out approved actions."""
    cfg.raw["lease"].update(duration_s=0.6, heartbeat_s=0.15, demo_mode=False)
    cfg.raw["safety"]["protection_enabled"] = protected
    rows, landed = [], Counter()
    with _services(cfg, "slow") as (ci, tickets):
        for i in range(times):
            case_id = _approved_case(cfg, f"chaos-kill-{protected}-{i}")
            worker = _start_worker(cfg)
            time.sleep(rng.uniform(0, 0.9))
            worker.kill()
            worker.wait()
            worker.stdout.close()
            before, status = _steps(cfg, case_id), _case(cfg, case_id)["status"]
            pending = [s["tool_name"] for s in before if s["kind"] == "action" and s["status"] == "started"]
            landed[f"during {pending[0]}" if pending else
                   "after the last action" if status == "done" else "between actions"] += 1
            for _ in range(100):  # the next worker, once the dead one's lease has run out
                if _case(cfg, case_id)["status"] not in ("acting", "running"):
                    break
                if investigate(cfg, Script(), "rescuer") is None:
                    time.sleep(0.1)
            row = _counted(cfg, case_id, ci, tickets)
            after = {s["id"]: s for s in _steps(cfg, case_id)}
            row["lost_steps"] += sum(s != after.get(s["id"]) for s in before if s["status"] != "started")
            rows.append(row)
    return {"kill_landed": dict(landed), **_summary(rows)}


def lost_reply_test(cfg: AppConfig, times: int, rng: random.Random, protected: bool = True) -> dict[str, Any]:
    """The service does the work but the answer never arrives."""
    cfg.raw["safety"]["protection_enabled"] = protected
    rows = []
    with _services(cfg, "lost_reply") as (ci, tickets):
        for i in range(times):
            case_id = _approved_case(cfg, f"chaos-lost-{protected}-{i}")
            investigate(cfg, Script(), "chaos")
            rows.append(_counted(cfg, case_id, ci, tickets))
    return _summary(rows)


def rate_limit_test(cfg: AppConfig, times: int, rng: random.Random) -> dict[str, Any]:
    """Most of the first provider's calls fail and some of the second's; every case must still reach a person.

    The forced bad request always names the same unknown tool, so no valid request resets its count:
    a case that draws three of them is stopped with a partial report, as the plan says (§7.2).
    """
    cfg.raw["fallback"].update(waits_s=[0, 0], breaker_skip_s=0)
    cfg.raw["providers"] = [p | {"daily_request_quota": 10**6} for p in cfg.raw["providers"]]
    names = [p["name"] for p in cfg.raw["providers"]][:2]
    first = FaultyProvider(Script(names[0]), rng, rate_limit=0.4, timeout=0.2, bad_request=0.1)
    second = FaultyProvider(Script(names[1]), rng, rate_limit=0.05, timeout=0.05, bad_request=0.1)
    final: Counter[str] = Counter()
    switched = unexplained = 0
    for i in range(times):
        case_id, _ = make_case(cfg, f"chaos-rate-{i}")
        case = investigate(cfg, ProviderChain(cfg, [first, second]), "chaos", case_id)
        final[f"{case['status']}, {case['stop_reason']}"] += 1
        steps = _steps(cfg, case_id)
        switched += len({s["model"] for s in steps if s["model"]}) > 1
        bad = sum(s["kind"] == "validation_error" for s in steps)
        unexplained += (case["stop_reason"] != "completed") != (bad >= 3)
    return {"cases": times, "forced_faults": dict(first.forced + second.forced), "final_status": dict(final),
            "cases_answered_by_both_providers": switched, "unexplained_stops": unexplained}


def poison_test(cfg: AppConfig, times: int, rng: random.Random) -> dict[str, Any]:
    """A log with 20,000 error lines and one line of 5 MB."""
    extra = [("ansible", "ERROR", f"retry {n} failed") for n in range(20_000)]
    extra.append(("nova-api", "ERROR", "x" * 5_000_000))
    case_id, _ = make_case(cfg, "chaos-poison", extra)
    start = time.monotonic()
    case = investigate(cfg, Script(), "chaos", case_id)
    steps = _steps(cfg, case_id)
    return {"log_lines": len(extra) + len(LINES), "final_status": case["status"], "stop_reason": case["stop_reason"],
            "seconds": round(time.monotonic() - start, 1),
            "largest_tool_answer_chars": max(len(json.dumps(s["output"])) for s in steps if s["kind"] == "tool_call"),
            "whole_conversation_chars": len(json.dumps(build_messages(steps)))}


TESTS: dict[str, Callable[..., dict[str, Any]]] = {
    "kill": kill_test, "lost-reply": lost_reply_test, "rate-limit": rate_limit_test, "poison": poison_test}


def run_chaos(
    cfg: AppConfig, which: str, times: int, seed: int, say: Callable[[str], None] = print
) -> dict[str, Any]:
    load_synthetic_dataset(cfg, reset=True, include_memory=True)  # test database only
    results: dict[str, Any] = {"at": datetime.now(timezone.utc).isoformat(), "seed": seed, "times": times}
    for name in TESTS if which == "all" else [which]:
        variants = {"on": {}, "off": {"protected": False}} if name in ("kill", "lost-reply") else {"": {}}
        for label, options in variants.items():
            own = AppConfig(copy.deepcopy(cfg.raw), cfg.database, cfg.root_dir)
            own.raw["actions"].update(timeout_s=2, tries=3, wait_s=0.05)
            key = f"{name}, protection {label}" if label else name
            say(f"{key} ...")
            results[key] = TESTS[name](own, times, random.Random(seed), **options)
    return results


def problems(results: dict[str, Any]) -> list[str]:
    """What must hold whenever protection is on."""
    failures = []
    for name in ("kill, protection on", "lost-reply, protection on"):
        if r := results.get(name):
            for what in ("runs_per_tag", "tickets_per_tag"):
                if r[what] != {"1": r["cases"]}:
                    failures.append(f"{name}: {what} {r[what]}, expected 1 for all {r['cases']}")
            failures += [f"{name}: {r[w]} {w}" for w in ("lost_steps", "duplicate_steps") if r[w]]
            if r["final_status"] != {"done": r["cases"]}:
                failures.append(f"{name}: final status {r['final_status']}")
    if r := results.get("rate-limit"):
        allowed = {"awaiting_approval, completed", "awaiting_approval, invalid_tool_calls"}
        if r["unexplained_stops"] or not set(r["final_status"]) <= allowed:
            failures.append(f"rate-limit: final status {r['final_status']}")
    if (r := results.get("poison")) and (r["final_status"], r["stop_reason"]) != ("awaiting_approval", "completed"):
        failures.append(f"poison: final status {r['final_status']}, {r['stop_reason']}")
    return failures


def _worker_process() -> None:
    assert os.environ["AGENT_DB_NAME"] == TEST_DB_NAME
    cfg = load_config()
    for section, values in json.loads(sys.argv[1]).items():
        cfg.raw[section].update(values)
    print("ready", flush=True)
    run_worker(cfg, Script(), "victim", once=True)


if __name__ == "__main__":
    _worker_process()
