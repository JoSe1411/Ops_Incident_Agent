"""Kubernetes: the kubectl tool, the loop, cited reports, approval, applied, and the watcher (§19).

A small script stands in for kubectl; its answers come from a JSON file that a test can change.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from test_agent import ScriptedModel

from ops_agent import cli, kube, kube_setup
from ops_agent.agent import investigate
from ops_agent.approval import DecisionError, decide
from ops_agent.config import load_config
from ops_agent.db import get_connection
from ops_agent.kube import KubeUnavailable, check_fields, execute, for_model, shown_lines
from ops_agent.kube_agent import (
    _bad_command, _same, applied, baseline, check_report, create_kube_case, fix_state, recheck,
    step_budget,
)
from ops_agent.kube_watch import Watcher, app_name
from ops_agent.notebook import load_steps
from ops_agent.view import case_text

pytestmark = pytest.mark.skipif(
    os.environ.get("OPS_AGENT_SKIP_DB_TESTS") == "1", reason="OPS_AGENT_SKIP_DB_TESTS=1")

POD = "cartservice-5d8f7c9b64-x2x4z"
PODS = f"""NAME READY STATUS RESTARTS AGE IP NODE
frontend-7c9b64d5f8-abcde 1/1 Running 0 5m 10.0.0.2 shop
{POD} 0/1 CrashLoopBackOff 7 (2m ago) 12m 10.0.0.3 shop
"""
HEALTHY = PODS.replace("0/1 CrashLoopBackOff 7 (2m ago)", "1/1 Running 0")
DESCRIBE = """Name: cartservice
Command:
  /app/cartservice --verbose
Last State: Terminated
  Message: exec: "/app/cartservice --verbose": no such file or directory
Restart Count: 7
Environment:
  DB_PASSWORD: hunter2secret
"""
DEPLOY = "deployment.apps/cartservice\n"
BROKEN = "Replicas: 1 desired | 0 available\n"
FAKE = """#!{python}
import json, sys
args = [a for a in sys.argv[1:] if not a.startswith(("--kubeconfig=", "--context=", "--request-timeout="))]
with open({log!r}, "a") as f: f.write(json.dumps(sys.argv[1:]) + "\\n")
code, out, err = json.load(open({state!r})).get(" ".join(args), [1, "", "Error from server: no answer for " + " ".join(args)])
sys.stdout.write(out); sys.stderr.write(err); sys.exit(code)
"""


class Cluster:
    def __init__(self, tmp_path) -> None:
        self.state, self.log = tmp_path / "state.json", tmp_path / "log"
        self.answers: dict[str, list] = {}

    def set(self, command: str, out: str = "", err: str = "") -> None:
        self.answers[command] = [1 if err else 0, out, err]
        self.state.write_text(json.dumps(self.answers))

    def calls(self) -> list[list[str]]:
        return [json.loads(line) for line in self.log.read_text().splitlines()]


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    for name in ("AGENT_MAX_STEPS", "AGENT_WEBHOOK_URL", "AGENT_APPROVER"):
        monkeypatch.delenv(name, raising=False)
    cfg = load_config()
    for name in ("AGENT_MAX_STEPS", "AGENT_WEBHOOK_URL", "AGENT_APPROVER"):
        monkeypatch.delenv(name, raising=False)  # .env may have set them
    login = tmp_path / "kubeconfig"
    login.write_text("{}")
    cfg.raw["kubernetes"]["kubeconfig"] = str(login)
    return cfg


@pytest.fixture()
def cluster(cfg, tmp_path, monkeypatch):
    cluster = Cluster(tmp_path)
    script = tmp_path / "kubectl"
    script.write_text(FAKE.format(python=sys.executable, log=str(cluster.log), state=str(cluster.state)))
    script.chmod(0o755)
    monkeypatch.setattr(kube, "KUBECTL", str(script))
    cluster.set("get pod -n boutique -o wide", PODS)
    cluster.set("get pod -n default -o wide", "", "")
    cluster.set("get pod -n boutique -o name", f"pod/{POD}\npod/frontend-7c9b64d5f8-abcde\n")
    cluster.set(f"describe pod {POD} -n boutique", DESCRIBE)
    cluster.set("get deployment -n boutique -o name", DEPLOY)
    cluster.set("describe deployment cartservice -n boutique", BROKEN)
    cluster.set("get events -n boutique --sort-by=.lastTimestamp",
                "LAST TYPE REASON OBJECT MESSAGE\n1m Normal Pulled pod/x ok\n2m Warning BackOff pod/y restarting\n")
    yield cluster
    with get_connection(cfg) as conn:
        assert conn.execute("SELECT current_database() AS db").fetchone()["db"] == "ops_agent_test"
        for table in ("steps", "severity_changes", "approvals"):
            conn.execute(f"ALTER TABLE agent.{table} DISABLE TRIGGER USER")
        conn.execute("DELETE FROM ops.job_runs WHERE playbook = 'kubernetes'")
        conn.execute("DELETE FROM agent.blobs")
        for table in ("steps", "severity_changes", "approvals"):
            conn.execute(f"ALTER TABLE agent.{table} ENABLE TRIGGER USER")


def ask(verb: str, kind: str | None = None, name: str | None = None, **more: Any) -> tuple[str, dict]:
    args = {"verb": verb, "kind": kind, "name": name, "reason": "to see"} | more
    return "kubectl", {k: v for k, v in args.items() if v is not None}


FIX = {"yaml_diff": "- command: [\"/app/cartservice --verbose\"]\n+ command: [\"/app/cartservice\"]",
       "patch_command": "kubectl -n boutique patch deployment cartservice -p '{\"spec\":{}}'",
       "rollback_command": "kubectl -n boutique rollout undo deployment cartservice",
       "success_check": {"verb": "describe", "kind": "deployment", "name": "cartservice",
                         "contains": "1 available"}}


def answer(step: int = 5, line: int = 5, **changes: Any) -> tuple[str, dict]:
    return "submit_report", {
        "outcome": "root_cause_found", "object": "deployment/cartservice",
        "cause": "The command is one string, so no such program exists.", "confidence": "high",
        "claims": [{"statement": "The program was not found", "evidence": [{"step": step, "line": line}]}],
        "fix": FIX} | changes


GOOD = ([ask("get", "pod")], [ask("describe", "pod", POD)], [answer()])


def solve(cfg, *script, **case_options):
    model = ScriptedModel(*(script or GOOD))
    case_id = create_kube_case(cfg, "The cart shows an error page.", **case_options)
    return investigate(cfg, model, "test", case_id), model


def steps_of(cfg, case):
    with get_connection(cfg) as conn:
        return load_steps(conn, case["id"])


def reload(cfg, case):
    with get_connection(cfg) as conn:
        return conn.execute("SELECT * FROM agent.cases WHERE id = %s", (case["id"],)).fetchone()


# --- the tool ---


@pytest.mark.parametrize("args, error", [
    ({"verb": "delete", "kind": "pod"}, "verb must be one of"),
    ({"verb": "get", "kind": "secret"}, "cannot be read"),
    ({"verb": "get", "kind": "pod", "name": "--all"}, "not a valid object name"),
    ({"verb": "get", "kind": "pod", "name": "a; rm -rf /"}, "not a valid object name"),
    ({"verb": "get", "kind": "pod", "namespace": "kube-system"}, "cannot be read"),
    ({"verb": "get", "kind": "pod", "command": "delete"}, "Unknown fields"),
    ({"verb": "logs", "kind": "deployment", "name": "x"}, "only on kind pod"),
    ({"verb": "logs", "kind": "pod", "name": "x", "container": "-f"}, "not a valid container"),
    ({"verb": "logs", "kind": "pod", "name": "x", "tail": 5000}, "tail must be"),
    ({"verb": "get", "kind": "pod", "tail": 5}, "only with logs"),
    ({"verb": "describe", "kind": "pod"}, "needs a name"),
    ("get pods", "must be an object"),
])
def test_bad_requests_never_reach_the_cluster(cfg, args, error) -> None:
    if isinstance(args, dict):
        args["reason"] = "x"
    assert error in check_fields(cfg, args, "boutique")[1]


def test_a_request_needs_a_reason_that_never_reaches_kubectl(cfg, cluster) -> None:
    assert "reason is required" in check_fields(cfg, {"verb": "get", "kind": "pod"}, "boutique")[1]
    call, error = check_fields(cfg, {"verb": "get", "kind": "Pods", "reason": "SPECIAL"}, "boutique")
    assert error is None and "reason" not in call
    assert execute(cfg, call)["lines"][1].startswith(POD)  # the unhealthy pod comes first
    assert "SPECIAL" not in cluster.log.read_text()


def test_only_the_agents_own_login_is_used(cfg, cluster) -> None:
    execute(cfg, check_fields(cfg, ask("get", "pod")[1], "boutique")[0])
    [call] = cluster.calls()
    assert call[0] == f"--kubeconfig={cfg.raw['kubernetes']['kubeconfig']}" and call[1] == "--context=ops-agent"
    os.unlink(cfg.raw["kubernetes"]["kubeconfig"])
    with pytest.raises(KubeUnavailable):
        execute(cfg, check_fields(cfg, ask("get", "pod")[1], "boutique")[0])


def test_output_is_masked_and_a_wrong_name_gets_the_closest(cfg, cluster) -> None:
    out = execute(cfg, check_fields(cfg, ask("describe", "pod", POD)[1], "boutique")[0])
    assert "hunter2secret" not in json.dumps(out)
    out = execute(cfg, check_fields(cfg, ask("describe", "pod", POD[:-1] + "q")[1], "boutique")[0])
    assert not out["ok"] and POD in out["error"]


def test_long_output_hides_the_middle_but_keeps_line_numbers(cfg) -> None:
    lines = [f"line {n}" for n in range(1, 1001)]
    shown = shown_lines(cfg, lines)
    assert shown[0] == 1 and shown[-1] == 1000 and len(shown) < 200 and 500 not in shown
    text = for_model(cfg, 3, {"ok": True, "lines": lines})["output"]
    assert "1000| line 1000" in text and "lines hidden" in text


# --- the loop ---


def test_a_case_is_solved_with_quoted_evidence(cfg, cluster) -> None:
    case, model = solve(cfg)
    assert (case["status"], case["outcome"], case["severity"]) == ("awaiting_approval", "root_cause_found", "medium")
    [evidence] = case["report"]["claims"][0]["evidence"]
    assert "no such file or directory" in evidence["text"] and evidence["read_at"]
    with get_connection(cfg) as conn:
        text = case_text(conn, case)
    assert "no such file or directory" in text and "Rollback: kubectl" in text and "of 15" in text
    everything = json.dumps(model.seen) + text + json.dumps(steps_of(cfg, case), default=str)
    assert "hunter2secret" not in everything


def test_a_wrong_citation_goes_back_to_the_agent(cfg, cluster) -> None:
    case, model = solve(cfg, *GOOD[:2], [answer(line=99)], [answer()])
    assert case["outcome"] == "root_cause_found"
    assert "did not show you a line 99" in json.dumps(model.seen[-1])


def test_a_repeated_request_runs_again_with_a_note(cfg, cluster) -> None:
    case, _ = solve(cfg, [ask("get", "pod", reason="find bad pods")], [ask("get", "pod", reason="again")],
                    [answer(3, 2, fix=None)])
    outputs = [s["output"] for s in steps_of(cfg, case) if s["tool_name"] == "kubectl"]
    assert "note" not in outputs[0]
    assert outputs[1]["note"] == "You ran this same request at step 3. Your reason then: find bad pods"
    assert sum(c[3:5] == ["get", "pod"] for c in cluster.calls()) == 2


def test_the_budget_is_configurable_and_the_last_report_is_kept(cfg, cluster, monkeypatch) -> None:
    monkeypatch.setenv("AGENT_MAX_STEPS", "9")
    assert step_budget(cfg) == 9 and step_budget(cfg, 20) == 20
    # Refused with no steps left: two report-only corrections (2 steps each), then it is kept as it is.
    case, model = solve(cfg, *GOOD[:2], [answer(line=99)], [answer(line=99)], [answer(line=99)], max_steps=6)
    assert case["max_steps"] == 6 + 2 * 2 and case["steps_used"] <= case["max_steps"]
    assert case["outcome"] == "inconclusive" and any("line 99" in m for m in case["report"]["missing"])
    assert not model.script and "correction 2 of 2" in json.dumps(model.seen[-1])


def test_a_refused_last_report_can_be_corrected_without_looking_further(cfg, cluster) -> None:
    case, model = solve(cfg, *GOOD[:2], [answer(line=99)], [answer()], max_steps=6)
    assert case["outcome"] == "root_cause_found" and case["max_steps"] == 8
    assert "did not show you a line 99" in json.dumps(model.seen[-1])
    assert "correction 1 of 2" in json.dumps(model.seen[-1])
    notes = [s for s in steps_of(cfg, case) if s["kind"] == "system_note" and "report_correction" in s["output"]]
    assert len(notes) == 1


def test_a_correction_cannot_ask_the_cluster_again(cfg, cluster) -> None:
    case, _ = solve(cfg, *GOOD[:2], [answer(line=99)], [ask("get", "pod", reason="once more")], max_steps=6)
    assert case["outcome"] == "inconclusive"
    assert sum(c[3:5] == ["get", "pod"] and "wide" in c for c in cluster.calls()) == 1
    errors = [s["output"]["error"] for s in steps_of(cfg, case) if s["kind"] == "validation_error"]
    assert any("Only submit_report" in e for e in errors)


def test_no_corrections_when_they_are_turned_off(cfg, cluster) -> None:
    cfg.raw["limits"]["report_corrections"] = 0
    case, _ = solve(cfg, *GOOD[:2], [answer(line=99)], max_steps=6)
    assert case["max_steps"] == 6 and case["outcome"] == "inconclusive"


def test_a_cluster_that_is_gone_fails_the_case(cfg, cluster) -> None:
    cluster.set("get pod -n boutique -o wide", "", "The connection to the server was refused")
    case, _ = solve(cfg)
    assert case["status"] == "failed"


# --- the report ---


def _steps(lines):
    from datetime import datetime, timezone
    call = {"verb": "get", "kind": "pod", "name": None, "namespace": "boutique"}
    return [{"seq": 3, "kind": "tool_call", "status": "completed", "tool_name": "kubectl",
             "input": {"call": call}, "output": {"ok": True, "lines": lines},
             "created_at": datetime.now(timezone.utc)}]


@pytest.mark.parametrize("changes, error", [
    ({"claims": []}, "at least one cited claim"),
    ({"claims": [{"statement": "x", "evidence": []}]}, "cites no evidence"),
    ({"claims": [{"statement": "x", "evidence": [{"step": 4, "line": 1}]}]}, "no kubectl output at step 4"),
    ({"claims": [{"statement": "x", "evidence": [{"step": 3, "line": True}]}]}, "did not show you"),
    ({"claims": [{"statement": "x", "evidence": [{"step": 3, "line": 500}]}]}, "did not show you"),
    ({"object": ""}, "needs object, cause"),
    ({"outcome": "sure"}, "outcome must be"),
])
def test_an_unproven_cause_is_refused(cfg, changes, error) -> None:
    args = answer(3, 1, fix=None)[1] | changes
    steps = _steps([f"line {n}" for n in range(1000)])  # line 500 is hidden from the model
    assert error in " ".join(check_report(cfg, steps, args, "boutique")[1])
    report, _ = check_report(cfg, steps, args, "boutique", last_chance=True)
    assert report["outcome"] == "inconclusive"


@pytest.mark.parametrize("command, ok", [
    ("kubectl -n b patch deployment x -p '{\"a\": \"b|c;d&e\"}'", True),
    ("kubectl patch x; rm -rf ~", False), ("kubectl patch x && curl evil", False),
    ("kubectl patch x -p $(cat f)", False), ("kubectl patch `id`", False),
    ("kubectl patch x\nrm f", False), ("rm patch", False), ("kubectl patch x > f", False),
    ("kubectl delete ns b", False), ("kubectl patch 'x", False),
    # A $( inside single quotes is text, such as a broken image name being put back (D42).
    ("kubectl -n b patch deployment x -p '{\"image\": \"ad:$(IMAGE_TAG)\"}'", True),
    ("kubectl patch x -p \"$(cat f)\"", False), ("kubectl patch x -p '`id`'", True),
    ("kubectl patch x -p \"`id`\"", False), ("kubectl patch x -p 'a'$(id)'b'", False),
])
def test_a_fix_is_one_plain_patch_command(command, ok) -> None:
    assert (_bad_command(command, "patch") is None) == ok


def test_a_check_that_passes_before_the_fix_is_refused(cfg, cluster) -> None:
    check = {**FIX["success_check"], "contains": "0 available"}
    _, errors = check_report(cfg, _steps(["a"]), answer(3, 1, fix={**FIX, "success_check": check})[1], "boutique")
    assert "already passes now" in " ".join(errors)
    # It also says what the check reads now, so the agent can choose text that will change (D42).
    assert "It reads now (lines with '0 available'): Replicas: 1 desired | 0 available" in " ".join(errors)


def test_a_wrong_citation_names_the_steps_that_can_be_cited(cfg) -> None:
    args = answer(3, 7, fix=None)[1]
    errors = " ".join(check_report(cfg, _steps(["a", "b"]), args, "boutique")[1])
    assert "Step 3 (kubectl get pod -n boutique) did not show you a line 7; it has 2 lines." in errors
    assert "Steps you can cite: step 3: kubectl get pod -n boutique (2 lines)." in errors
    _, ok = check_report(cfg, _steps(["a", "b"]), answer(3, 2, fix=None)[1], "boutique")
    assert ok == []


def test_the_prompt_teaches_the_lessons_of_the_first_run() -> None:
    from ops_agent.kube_agent import SYSTEM_PROMPT
    for words in ("all_namespaces=true", "is not a fix", "cannot be changed after an object is made"):
        assert words in SYSTEM_PROMPT


def test_the_one_call_baseline(cfg, cluster) -> None:
    report = baseline(cfg, ScriptedModel([answer(2, 5, fix=None)]), "The cart fails.", "boutique")
    assert report["outcome"] == "root_cause_found" and "no such file" in report["claims"][0]["evidence"][0]["text"]


# --- after the report ---


@pytest.mark.parametrize("verb, a, b, same", [
    ("get", "x 0/1 CrashLoopBackOff 7 (2m ago) 12m", "x 0/1 Error 8 (5s ago) 13m", True),
    ("get", "x 0/1 Running 0 12m", "x 1/1 Running 0 13m", False),
    ("describe", "Restart Count: 7", "Restart Count: 9", True),
    ("describe", "Image: redis:7.1", "Image: redis:7.2", False),
    ("describe", "Port: 8080/TCP", "Port: 7070/TCP", False),
    ("describe", "memory: 64Mi", "memory: 128Mi", False),
    ("logs", "2026-12-21T10:00:01Z failed after 12 tries", "2026-12-21T10:09:09Z failed after 14 tries", True),
    ("logs", "connection refused", "connected", False),
])
def test_what_counts_as_a_change(verb, a, b, same) -> None:
    assert (_same(verb, a) == _same(verb, b)) == same


def approve(cfg, case):
    who = cfg.raw["people"]["approvers"][0]["username"]
    with get_connection(cfg) as conn:
        return decide(conn, cfg, case, who)


def test_a_changed_cluster_sends_the_case_back_and_it_can_be_solved_again(cfg, cluster) -> None:
    case, _ = solve(cfg)
    used = case["steps_used"]
    cluster.set("get pod -n boutique -o name", "pod/other\n")  # the cited pod is gone
    assert recheck(cfg, case)
    case = reload(cfg, case)
    assert case["status"] == "queued" and case["max_steps"] == used + 15 and case["steps_used"] == used + 1
    cluster.set("get pod -n boutique -o name", f"pod/{POD}\n")
    model = ScriptedModel([ask("describe", "pod", POD)], lambda: [answer(steps_of(cfg, case)[-1]["seq"] - 1)])
    model.script[1] = lambda: [answer(max(
        s["seq"] for s in steps_of(cfg, case) if s["tool_name"] == "kubectl" and s["status"] == "completed"))]
    case = investigate(cfg, model, "test", case["id"])
    assert case["status"] == "awaiting_approval" and case["outcome"] == "root_cause_found"
    assert "The cluster changed" in json.dumps(model.seen[0])


def test_approve_then_applied_closes_or_reopens(cfg, cluster, capsys) -> None:
    case, _ = solve(cfg)
    with pytest.raises(DecisionError):
        applied(cfg, case["id"], 0)  # not approved yet
    assert recheck(cfg, case) == []
    assert approve(cfg, case) == "done" and fix_state(steps_of(cfg, case)) == "approved"
    assert applied(cfg, case["id"], 0) is False
    assert "Roll back first: kubectl -n boutique rollout undo" in capsys.readouterr().err
    assert reload(cfg, case)["status"] == "queued" and fix_state(steps_of(cfg, case)) is None

    case, _ = solve(cfg)
    approve(cfg, case)
    cluster.set("describe deployment cartservice -n boutique", "Replicas: 1 desired | 1 available\n")
    assert applied(cfg, case["id"], 0) is True
    assert fix_state(steps_of(cfg, case)) == "worked"
    with pytest.raises(DecisionError):
        applied(cfg, case["id"], 0)


def test_the_commands(cfg, cluster, monkeypatch, capsys) -> None:
    monkeypatch.setattr(cli, "load_config", lambda **_: cfg)
    monkeypatch.setattr(cli, "get_provider", lambda _: ScriptedModel(*GOOD))
    monkeypatch.setattr(cli, "get_reader", lambda _: None)
    monkeypatch.setattr(cli, "_approver_connection", get_connection)
    monkeypatch.setattr(cli, "current_user", lambda: cfg.raw["people"]["approvers"][0]["username"])
    assert cli.main(["investigate", "The cart shows an error page.", "--max-steps", "12"]) == 0
    out = capsys.readouterr().out
    assert "of 12" in out and "no such file or directory" in out
    case_id = out.split("Case ")[1].split(":")[0]
    assert cli.main(["approve", case_id, "--actions", "ticket"]) == 1
    assert cli.main(["approve", case_id]) == 0
    assert f"ops-agent applied {case_id}" in capsys.readouterr().out
    assert cli.main(["investigate", "x", "--namespace", "kube-system"]) == 1


# --- the watcher ---


def test_app_names() -> None:
    assert [app_name(p) for p in (POD, "redis-0", "backup-x2x4z", "frontend")] == [
        "cartservice", "redis", "backup", "frontend"]


def test_the_watcher_waits_joins_and_does_not_repeat(cfg, cluster) -> None:
    now = [0.0]
    watcher = Watcher(cfg, clock=lambda: now[0])

    def look(at: float) -> list[int]:
        now[0] = at
        return watcher.look()

    assert look(0) == [] and look(60) == []
    cluster.set("get pod -n boutique -o wide", HEALTHY)  # up for a moment between two crashes
    assert look(90) == []
    cluster.set("get pod -n boutique -o wide", PODS)
    [case_id] = look(120)
    assert look(135) == [] and look(400) == []
    cluster.set("get pod -n boutique -o wide", PODS + "adservice-7c9b64d5f8-bcdfg 0/1 Error 3 5m ip shop\n")
    assert look(410) == [] and look(540) == []
    notes = [s["output"] for s in steps_of(cfg, {"id": case_id})]
    assert notes[0]["failures"] == ["cartservice"] and list(notes[1]["also_failing"]) == ["adservice"]
    case = investigate(cfg, model := ScriptedModel(*GOOD[:2], [answer(6)]), "test", case_id)
    assert case["outcome"] == "root_cause_found" and "adservice" not in json.dumps(model.seen[0])


# --- the account ---


def test_the_account_can_only_read(cfg) -> None:
    items = kube_setup.rbac(["boutique", "default"])
    rules = [r for i in items if i["kind"] == "ClusterRole" for r in i["rules"]]
    assert {v for r in rules for v in r["verbs"]} == {"get", "list"}
    assert "secrets" not in json.dumps(items)
    assert {i["roleRef"]["name"] for i in items if "roleRef" in i} == {"view", "ops-agent-cluster-read"}


@pytest.mark.parametrize("app", ["boutique", "bookinfo", "astronomy"])
def test_every_scenario_file_can_be_run(cfg, monkeypatch, app) -> None:
    monkeypatch.setenv("KUBE_APP", app)
    scenarios = kube_setup.load_scenarios(cfg, [])
    assert len(scenarios) == {"boutique": 37, "bookinfo": 10, "astronomy": 12}[app]
    for scenario in scenarios:
        for step in scenario["steps"] + scenario.get("cleanup", []):
            assert set(step) in ({"patch", "body"}, {"apply"}, {"outage"}, {"run"})
            assert "run" not in step or step["run"][0] in ("kubectl", "docker", "kind")
        for check in scenario.get("shows", []):
            assert set(check) in ({"page", "has"}, {"page", "lacks"}, {"kubectl", "has"}, {"kubectl", "lacks"})


def test_a_practice_app_brings_its_own_namespaces(cfg, monkeypatch) -> None:
    from ops_agent.kube import practice_app, settings
    monkeypatch.setenv("KUBE_APP", "bookinfo")
    assert settings(cfg)["namespace"] == "bookinfo" and settings(cfg)["namespaces"] == ["bookinfo", "default"]
    assert kube_setup.rbac(settings(cfg)["namespaces"])[0]["metadata"]["namespace"] == "bookinfo"
    monkeypatch.setenv("KUBE_APP", "nope")
    with pytest.raises(kube_setup.KubeUnavailable, match="no practice app 'nope'"):
        practice_app(cfg)
    monkeypatch.delenv("KUBE_APP")
    assert settings(cfg)["namespace"] == "boutique"


def test_the_agent_knows_no_second_app_names() -> None:
    """K4 is a fair test only if nothing the agent reads was written for the new apps (§19.10)."""
    from ops_agent import kube_agent
    words = ("bookinfo", "productpage", "ratings", "reviews", "details-v1",
             "astronomy", "otel-demo", "valkey", "flagd", "product-catalog", "image-provider", "locust")
    text = Path(kube_agent.__file__).read_text().lower()
    assert not [w for w in words if w in text]


def test_an_outage_can_name_a_label() -> None:
    calls = []
    kube_setup._do(lambda *a, **k: calls.append(a), {"outage": "opentelemetry.io/name=cart"}, "otel-demo")
    kube_setup._do(lambda *a, **k: calls.append(a), {"outage": "details"}, "bookinfo")
    assert calls == [("-n", "otel-demo", "delete", "replicaset", "-l", "opentelemetry.io/name=cart"),
                     ("-n", "bookinfo", "delete", "replicaset", "-l", "app=details")]


def test_an_app_manifest_stays_in_its_own_namespace(cfg, monkeypatch) -> None:
    """kubectl -n refuses objects that name another namespace, so a manifest must match its app."""
    import re
    from ops_agent.kube import settings
    for app in ("boutique", "bookinfo", "astronomy"):
        monkeypatch.setenv("KUBE_APP", app)
        text = (cfg.root_dir / cfg.raw["kubernetes"]["apps"][app]["manifest"]).read_text()
        named = set(re.findall(r"^  namespace: (\S+)$", text, re.M))  # an object's own metadata.namespace
        assert named <= {settings(cfg)["namespace"]}, (app, named)


def test_a_fault_must_be_new_to_count(monkeypatch) -> None:
    pages = {"before": "<html>All good</html>", "after": "Sorry, product reviews are currently unavailable"}
    state = ["before"]

    def admin(*args, **_):
        if args[0] == "get" and args[1] == "--raw":
            assert args[2] == "/api/v1/namespaces/bookinfo/services/productpage:9080/proxy/productpage"
            return pages[state[0]]
        if "pods" in args:
            return "details-v1-1 0/1 Pending" if state[0] == "after" else "details-v1-1 1/1 Running"
        raise kube_setup.KubeUnavailable('no endpoints available for service "productpage"')

    checks = [{"page": "productpage:9080/productpage", "has": "product reviews are currently unavailable"},
              {"kubectl": ["get", "pods"], "has": "Pending"}, {"kubectl": ["get", "pods"], "lacks": "Running"}]
    assert kube_setup.fault_shows(admin, "bookinfo", checks) == [False, False, False]
    state[0] = "after"
    assert kube_setup.fault_shows(admin, "bookinfo", checks) == [True, True, True]
    down = [{"page": "productpage:9080/productpage", "has": "no endpoints available"}]
    assert kube_setup.fault_shows(lambda *a, **k: (_ for _ in ()).throw(
        kube_setup.KubeUnavailable('no endpoints available for service "productpage"')), "bookinfo", down) == [True]


def test_only_one_command_uses_the_shop_at_a_time(cfg, tmp_path):
    from dataclasses import replace
    cfg = replace(cfg, root_dir=tmp_path)
    first = kube_setup.claim_shop(cfg)
    with pytest.raises(KubeUnavailable, match="another ops-agent command"):
        kube_setup.claim_shop(cfg)
    first.close()
    kube_setup.claim_shop(cfg).close()


def test_practice_runs_wait_out_an_outage_and_stop_at_the_quota(cfg, monkeypatch, tmp_path, capsys):
    from dataclasses import replace

    from ops_agent import kube_setup
    from ops_agent.providers import ProviderUnavailable

    skip: list[str | None] = [None]
    asked: list[str] = []
    naps: list[float] = []

    def look(*args):
        asked.append("x")
        if len(asked) == 1:
            raise ProviderUnavailable("busy")  # an outage: ask again
        if len(asked) == 3:
            skip[0] = "daily request quota used"
            raise ProviderUnavailable("quota")
        return {"outcome": "inconclusive", "object": None, "cause": None}

    scenarios = [{"id": i, "symptom": "s", "cause": "c", "proof": [], "steps": []} for i in ("a", "b", "c")]
    case = {"status": "awaiting_approval", "stop_reason": "completed", "steps_used": 1, "tokens_used": 1,
            "report": None}
    monkeypatch.setattr(kube_setup, "load_scenarios", lambda *a: scenarios)
    monkeypatch.setattr(kube_setup, "reset_shop", lambda *a: lambda *b, **k: "pods")
    monkeypatch.setattr(kube_setup, "why_skip", lambda *a: skip[0])
    monkeypatch.setattr(kube_setup, "baseline", look)
    monkeypatch.setattr(kube_setup, "create_kube_case", lambda *a: 0)
    monkeypatch.setattr(kube_setup, "investigate", lambda *a: case)
    monkeypatch.setattr(kube_setup, "load_steps", lambda *a: [])
    monkeypatch.setattr(kube_setup.time, "sleep", naps.append)

    class Model:
        name = "gemini"

    out = kube_setup.run_scenarios(replace(cfg, root_dir=tmp_path), Model(), "w", [], True, 0)
    assert len(asked) == 3 and naps.count(300) == 1
    assert "k8s-run --baseline b c" in capsys.readouterr().out
    assert sorted(p.stem for p in out.glob("*.json")) == ["a", "b"]


def test_cleanup_frees_the_shop_first_and_never_waits_long(capsys) -> None:
    calls: list[tuple] = []

    def admin(*args, timeout=900, **_):
        calls.append((args, timeout))
        if "pv" in args:
            raise kube_setup.KubeUnavailable("timed out")

    scenario = {"id": "place-07", "cleanup": [{"run": ["kubectl", "delete", "pv", "redis-pv", "--ignore-not-found"]}]}
    kube_setup.clean_up(admin, scenario, "boutique")
    assert calls[0][0][:3] == ("delete", "namespace", "boutique")
    assert calls[1][0] == ("-n", "boutique", "delete", "pv", "redis-pv", "--ignore-not-found")
    assert {t for _, t in calls} == {kube_setup.CLEANUP_TIMEOUT_S}
    assert "cleanup of place-07 (step) failed" in capsys.readouterr().out
    calls.clear()
    kube_setup.clean_up(admin, {"id": "crash-01"}, "boutique")
    assert calls == []


def test_a_big_manifest_is_applied_on_the_server(cfg, monkeypatch) -> None:
    calls = []

    class Fake:
        def __call__(self, *args, **_):
            calls.append(args)
            return ""

    monkeypatch.setattr(kube_setup, "_shop_admin", lambda c: Fake())
    monkeypatch.setattr(kube_setup, "make_account", lambda *a: None)
    for app, extra in (("astronomy", ["--server-side", "--force-conflicts"]), ("bookinfo", [])):
        monkeypatch.setenv("KUBE_APP", app)
        calls.clear()
        kube_setup.reset_shop(cfg)
        applied = next(c for c in calls if "apply" in c)
        assert list(applied[3:-2]) == extra, applied


# --- D45: a fix is tried on a copy of the live object before it is accepted ---

LIVE = {"kind": "Deployment", "metadata": {"name": "cartservice"}, "spec": {"template": {"spec": {"containers": [
    {"name": "server", "image": "cart:1", "env": [{"name": "PORT", "value": "7070"}, {"name": "REDIS_ADDR", "value": "redis:6379"}],
     "ports": [{"containerPort": 7070}]}]}}}}


@pytest.mark.parametrize("patch, said, error", [
    # The first three apps: the right cause, but a JSON patch that hits the wrong list entry ...
    ('--type=json -p \'[{"op":"replace","path":"/spec/template/spec/containers/0/env/0/value","value":"redis-cart:6379"}]\'',
     "REDIS_ADDR points at redis", "is the env entry PORT, which your report does not mention"),
    # ... or sets a field to the value it already has.
    ('--type=json -p \'[{"op":"replace","path":"/spec/template/spec/containers/0/ports/0/containerPort","value":7070}]\'',
     "port 7070", "changes nothing in deployment/cartservice"),
    ('-p \'{"spec":{"template":{"spec":{"containers":[{"name":"server","image":"cart:1"}]}}}}\'', "image", "changes nothing"),
    ('--type merge -p \'{"spec":{"template":{"spec":{"containers":[{"name":"server","image":"cart:1","env":[]}]}}}}\'',
     "x", None),  # a merge patch replaces the whole list, so this one does change something
    ('--type=json -p \'[{"op":"replace","path":"/spec/template/spec/containers/0/livenessProbe/tcpSocket/port","value":1}]\'',
     "x", "would fail on deployment/cartservice as it is now: /spec/template/spec/containers/0/livenessProbe/tcpSocket/port"),
    # Right entry, said in the report: accepted.
    ('--type=json -p \'[{"op":"replace","path":"/spec/template/spec/containers/0/env/1/value","value":"redis-cart:6379"}]\'',
     "REDIS_ADDR points at redis", None),
    # A test op on the entry's name makes the position safe.
    ('--type=json -p \'[{"op":"test","path":"/spec/template/spec/containers/0/env/0/name","value":"PORT"},'
     '{"op":"replace","path":"/spec/template/spec/containers/0/env/0/value","value":"8080"}]\'', "x", None),
    ('-p \'{"spec":{"template":{"spec":{"containers":[{"name":"server","env":[{"name":"REDIS_ADDR","value":"redis-cart:6379"}]}]}}}}\'',
     "x", None),
])
def test_a_patch_is_tried_on_a_copy_of_the_live_object(patch, said, error) -> None:
    from ops_agent.fix_check import check_patch, parse_patch
    parsed = parse_patch(f"kubectl -n boutique patch deployment cartservice {patch}")
    assert parsed and parsed["kind"] == "deployment" and parsed["name"] == "cartservice"
    errors = " ".join(check_patch(LIVE, parsed, said))
    assert (error in errors) if error else not errors, errors


def test_a_refused_patch_says_what_it_would_change(cfg, cluster) -> None:
    cluster.set("get deployment cartservice -n boutique -o json", json.dumps(LIVE))
    fix = {**FIX, "patch_command": "kubectl -n boutique patch deployment cartservice --type=json -p "
           "'[{\"op\":\"replace\",\"path\":\"/spec/template/spec/containers/0/env/0/value\",\"value\":\"x\"}]'"}
    _, errors = check_report(cfg, _steps(["a"]), answer(3, 1, fix=fix)[1], "boutique")
    text = " ".join(errors)
    assert "is the env entry PORT" in text
    assert 'It would change: spec.template.spec.containers[0].env[0].value: "7070" -> "x"' in text


def test_a_patch_is_not_judged_when_the_object_cannot_be_read(cfg, cluster) -> None:
    fix = {**FIX, "patch_command": "kubectl -n boutique patch deployment cartservice --type=json -p "
           "'[{\"op\":\"replace\",\"path\":\"/spec/x\",\"value\":1}]'"}
    _, errors = check_report(cfg, _steps(["a"]), answer(3, 1, fix=fix)[1], "boutique")
    assert not any("patch_command" in e for e in errors)
