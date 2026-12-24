"""The public evaluation set: scoring proven with scripted answers, right and wrong. No real model."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ops_agent.cli import main
from ops_agent.db import get_connection
from ops_agent.evaluate import CI_TAXONOMY, grade, planted_lines, report_text, right_place, run_public
from ops_agent.providers import ModelReply
from ops_agent.report import SUBMIT_REPORT
from test_agent import cfg  # noqa: F401

REAL = Path(__file__).parent.parent / "data" / "public"
VM = "544fd51c-4edc-4780-baae-ba1d80a0acfc"
CI = {"outcome": "root_cause_found", "component": "ci-build", "failure_type": "test_failed",
      "also_accepted": ["import_failed"], "location": ["src/app/views.py"]}
OPENSTACK = {"outcome": "root_cause_found", "component": None, "failure_type": None, "location": [VM]}


def said(location, failure_type="test_failed", component="ci-build", outcome="root_cause_found"):
    return {"outcome": outcome, "component": component, "failure_type": failure_type, "location": location}


@pytest.mark.parametrize("place, expected", [
    ("src/app/views.py", True), ("src/app/views.py:12:4", True), ("./src/app/views.py", True),
    ("/home/runner/work/app/src/app/views.py", True), ("app/views.py", True), ("src\\app\\views.py", True),
    ("views.py", False),  # could be any folder
    ("src/app/views.pyc", False), ("other/views.py", False), ("", False), (None, False),
])
def test_right_place(place, expected) -> None:
    assert right_place(["src/app/views.py"], place) is expected


@pytest.mark.parametrize("key, report, cites, expected", [
    (CI, said("src/app/views.py"), True, "correct"),
    (CI, said("src/app/views.py", "import_failed"), True, "correct"),
    (CI, said("src/app/views.py"), False, "partial"),  # right, but without the line that shows it
    (CI, said("src/app/views.py", "lint_failed"), True, "partial"),
    (CI, said("src/app/views.py", component="nova-api"), True, "partial"),
    (CI, said(None), True, "partial"),
    (CI, said(None, "lint_failed"), True, "wrong"),
    (CI, said("src/app/models.py"), True, "wrong"),
    (CI, said("src/app/views.py", outcome="inconclusive"), True, "inconclusive"),
    (OPENSTACK, said(VM, "network_unreachable", "nova-compute"), True, "correct"),  # diagnosis is not graded
    (OPENSTACK, said(VM, "other", "other"), False, "partial"),
    (OPENSTACK, said("d7d68893-0000", "other", "other"), True, "wrong"),
    (OPENSTACK, said(None), True, "wrong"),
])
def test_public_grades(key, report, cites, expected) -> None:
    assert grade(key, report, cites) == expected


class Scripted:
    """Not a model: gives the answer of the key, or a wrong one for the cases in `wrong`."""

    name = "script"

    def __init__(self, cfg, keys, wrong=()) -> None:  # noqa: F811
        self.cfg, self.keys, self.wrong, self.prompts = cfg, keys, wrong, []

    def call(self, system, messages, tools) -> ModelReply:
        self.prompts.append(system + json.dumps(messages))
        with get_connection(self.cfg) as conn:
            run = conn.execute(
                "SELECT r.id, r.incident_ref, (SELECT MIN(id) FROM ops.log_lines WHERE job_run_id = r.id) AS first "
                "FROM agent.cases c JOIN ops.job_runs r ON r.id = c.job_run_id ORDER BY c.id DESC LIMIT 1").fetchone()
            key = self.keys[run["incident_ref"]]
            lines = sorted(planted_lines(conn, run["id"], key)) or [run["first"]]
        bad = run["incident_ref"] in self.wrong
        answer = {
            "outcome": key["outcome"], "confidence": "high", "proposed_actions": ["open_ticket"],
            "claims": [{"statement": "This line shows it", "evidence_line_ids": [run["first"]] if bad else lines[:1]}],
            "ruled_out": [{"what": "disk", "why": "no such errors"}], "proposed_fix": ["Fix the named place"]}
        if key["outcome"] == "root_cause_found":
            answer |= {"component": key["component"] or "nova-compute",
                       "failure_type": key["failure_type"] or "timeout",
                       "location": "some/other_file.py" if bad else key["location"][0]}
        else:
            answer |= {"missing": ["Nothing abnormal in these logs"]}
        return ModelReply("script-1", tool_calls=[{"name": SUBMIT_REPORT, "arguments": answer}],
                          tokens_in=1, tokens_out=1)


def tiny_set(folder: Path) -> dict:
    """One case of each source, in the format of scripts/build_public_set.py."""
    logs = {
        ("pub-os-1", "nova-compute", "compute-1"): [
            "INFO compute-1 [req-1] nova.compute.manager [instance: aaa] Took 19.00 seconds to spawn",
            f"INFO compute-1 [req-2] nova.compute.manager [instance: {VM}] Took 41.81 seconds to spawn"],
        ("pub-ci-001", "ci", "ci-runner"): [
            "INFO ci-runner [-] ci collected 3 items",
            "INFO ci-runner [-] ci src/app/views.py:12: AssertionError",
            "ERROR ci-runner [-] ci Process completed with exit code 1."]}
    incidents, keys = [], {}
    for (ref, source, host), lines in logs.items():
        path = folder / "runs" / ref / f"{source}.log"
        path.parent.mkdir(parents=True)
        path.write_text("".join(f"2017-05-14T21:03:0{i}.000Z {line}\n" for i, line in enumerate(lines)))
        incidents.append({
            "job_name": "check", "playbook": "none", "commit_sha": "none", "hosts": [host], "failed_task": "check",
            "started_at": "2017-05-14T21:03:00Z", "finished_at": "2017-05-14T21:04:00Z", "incident_ref": ref,
            "environment": "lab", "status": "failed", "log_files": {source: f"runs/{ref}/{source}.log"}})
        keys[ref] = (OPENSTACK if source != "ci" else CI) | {
            "incident_ref": ref, "fault_family": "ci" if source == "ci" else "openstack", "planted_secrets": [],
            "is_repeat": False, "is_holdout": False, "has_injection": False,
            "planted_evidence": [{"source": source, "host": host,
                                  "match_substring": "AssertionError" if source == "ci" else "Took 41.81 seconds"}]}
    hosts = [{"name": n, "role": "compute", "environment": "lab"} for n in ("compute-1", "ci-runner")]
    (folder / "manifest.json").write_text(json.dumps({"hosts": hosts, "commits": [], "incidents": incidents}))
    (folder / "answer_keys.json").write_text(json.dumps(keys))
    return keys


@pytest.fixture()
def synthetic_again(test_data_dir):
    """run_public empties the test database; give the other tests their data back."""
    yield
    assert main(["load", "--reset", "--include-memory", "--data-dir", str(test_data_dir)]) == 0


def ci_values(cfg) -> int:  # noqa: F811
    with get_connection(cfg) as conn:
        return conn.execute("SELECT COUNT(*) AS n FROM agent.taxonomy WHERE value = ANY(%s)",
                            ([v for _, v in CI_TAXONOMY],)).fetchone()["n"]


@pytest.mark.parametrize("wrong", ["pub-os-1", "pub-ci-001"])
def test_one_right_and_one_wrong_answer(cfg, tmp_path, synthetic_again, wrong) -> None:  # noqa: F811
    keys = tiny_set(tmp_path / "set")
    script = Scripted(cfg, keys, wrong=[wrong])
    results = run_public(cfg, script, tmp_path / "out", data_dir=tmp_path / "set", say=lambda _: None)

    assert {c["incident_ref"]: c["grade"] for c in results["cases"]} == {
        ref: "wrong" if ref == wrong else "correct" for ref in keys}
    assert {c["incident_ref"]: c["evidence"]["planted_cited"] for c in results["cases"]} == {
        ref: ref != wrong for ref in keys}
    text = report_text(results)
    assert "names the right file or VM" in text and "with_memory" not in text.replace("without_memory", "")
    assert not any(ref in prompt for ref in keys for prompt in script.prompts)
    assert ci_values(cfg) == 0  # gone again, so the synthetic evaluation never offers them


def test_a_list_of_places_is_refused(cfg, tmp_path, synthetic_again) -> None:  # noqa: F811
    keys = tiny_set(tmp_path / "set")
    for key in keys.values():
        key["location"] = [f"some/other.py {key['location'][0]}"]
    results = run_public(cfg, Scripted(cfg, keys), tmp_path / "out", data_dir=tmp_path / "set", say=lambda _: None)
    assert not any(c["grade"] == "correct" for c in results["cases"])


def test_without_the_set_the_command_says_how_to_build_it(cfg, tmp_path) -> None:  # noqa: F811
    with pytest.raises(ValueError, match="build_public_set.py"):
        run_public(cfg, None, tmp_path / "out", data_dir=tmp_path)


@pytest.mark.skipif(not (REAL / "answer_keys.json").exists(), reason="data/public is not built")
def test_every_real_case_can_be_answered(cfg, tmp_path, synthetic_again) -> None:  # noqa: F811
    """The key's own answer scores full marks, so a lost point is the agent's and not the set's."""
    keys = json.loads((REAL / "answer_keys.json").read_text())
    script = Scripted(cfg, keys)
    results = run_public(cfg, script, tmp_path / "out", data_dir=REAL, say=lambda _: None)
    assert len(results["cases"]) == len(keys) == 30
    assert [c["incident_ref"] for c in results["cases"] if c["grade"] != "correct"] == []
    commits = [k["provenance"]["fix_commit"].rsplit("/", 1)[1] for k in keys.values() if k["fault_family"] == "ci"]
    assert not any(secret in prompt for secret in [*keys, *commits] for prompt in script.prompts)
