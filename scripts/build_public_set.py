# /// script
# requires-python = ">=3.12"
# dependencies = ["pyarrow>=17"]
# ///
"""Build data/public: 30 real cases from two public sources. Run: uv run scripts/build_public_set.py

The downloads are pinned by checksum. The output has the same layout as data/synthetic, so the
normal loader and evaluation read it. data/ is not under version control: rebuild instead of sharing.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import sys
import tarfile
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path

import pyarrow.parquet as pq

OUT = Path(__file__).resolve().parent.parent / "data" / "public"
LOGHUB = ("https://zenodo.org/records/8196385/files/OpenStack.tar.gz?download=1",
          "87c98c5ed03262e05cdb7a6f3717033df76d88fda0f7d2db23bd9fa4200f1879")
CI_SET = "https://huggingface.co/datasets/JetBrains-Research/lca-ci-builds-repair"
CI = (f"{CI_SET}/resolve/ebf12dad7a97c3c0cdc38705403d8bc8ddde47dc/data/python/test-00000-of-00001.parquet",
      "0b690ed61eef63f74be425df0010e04afb61ab3821d992a32b76c7c50e81f282")

# (file, day, from, to, VM that its authors slowed down). Loghub's anomaly_labels.txt names the VM.
# None: a window without a labelled VM, where the right answer is that nothing is proven.
OPENSTACK = [
    ("abnormal", "2017-05-14", "21:03:00", "21:08:40", "544fd51c-4edc-4780-baae-ba1d80a0acfc"),
    ("abnormal", "2017-05-14", "21:08:45", "21:13:30", "ae651dff-c7ad-43d6-ac96-bbcd820ccca8"),
    ("abnormal", "2017-05-14", "21:38:30", "21:44:30", "a445709b-6ad0-40ec-8860-bec60b6ca0c2"),
    ("abnormal", "2017-05-14", "21:44:00", "21:50:00", "1643649d-2f42-4303-bfcd-7798baec19f9"),
    ("normal2", "2017-05-16", "20:00:00", "20:05:30", None),
    ("normal2", "2017-05-17", "02:00:00", "02:05:30", None),
]
OPENSTACK_CAUSE = (
    "The authors of the data throttled the network between controller and compute node, so copying the VM "
    "image was slow (DeepLog, Du et al., CCS 2017, section 5). The label names only the VM. That the slow "
    "spawn and build lines are the visible sign was derived from the log: 29-51 s, other VMs 18-27 s.")

# dataset id: (what failed, other defensible failure types, text of the lines that show it, cause).
# The place to name is a file that the fix commit changed and that the log mentions.
CI_CASES = {
    5: ("lint_failed", [], ["F401"], "unused import typing.Optional"),
    24: ("lint_failed", [], ["F401"], "unused import typing.Optional"),
    25: ("lint_failed", [], ["no-self-argument", "no-member"], "helper function written as a method without self"),
    55: ("lint_failed", [], ["instad ==> instead"], "spelling mistake found by codespell"),
    69: ("lint_failed", [], ["Imports are incorrectly sorted"], "imports not in the order isort wants"),
    161: ("lint_failed", [], ["local variable 'filter_private'"], "variable assigned but never used"),
    180: ("lint_failed", [], ["would reformat"], "file not formatted the way black wants"),
    188: ("lint_failed", [], ["line-too-long"], "line of 125 characters, limit 120"),
    29: ("type_check_failed", [], ["X | Y syntax for unions"], "str | None needs Python 3.10"),
    98: ("type_check_failed", [], ["Incompatible types in assignment"],
         "class had the wrong base class and reassigned a variable with another type"),
    107: ("type_check_failed", [], ['Unexpected keyword argument'],
          "call still passes arguments that the transport no longer takes"),
    140: ("type_check_failed", [], ["Unsupported operand types"], "adds None to a string"),
    22: ("test_failed", [], ["is not a valid assertion"], "test calls has_calls, which mock does not have"),
    23: ("test_failed", [], ["test_no_match", "iostream_test.py"],
         "test expects a log message that Windows does not produce"),
    144: ("test_failed", [], ["unhashable type"], "test has {a, b} where {a: b} was meant"),
    158: ("test_failed", ["incompatible_dependency"], ["Invalid frequency: ME", "KeyError: 'ME'"],
          "test uses the frequency ME, unknown to the older pandas of this job"),
    160: ("test_failed", ["incompatible_dependency"], ["Weights sum to zero"],
          "test compares axis labels as text and so selects no rows"),
    162: ("test_failed", [], ["False is not true"], "test expects an old wording of the error message"),
    45: ("import_failed", ["test_failed"], ["cannot import name 'FromSingleFileMixin'"],
         "loaders/__init__.py no longer exports a name that is used without torch"),
    96: ("import_failed", ["test_failed", "dependency_unavailable"], ["No module named 'transformers'"],
         "an optional package is imported when the module loads"),
    53: ("import_failed", ["build_failed"], ["No module named 'yt_dlp.extractor.elevensports'"],
         "list of extractors still imports a removed module"),
    159: ("build_failed", ["import_failed"], ["get_layout_engine' is not defined"],
          "function is used but not imported, found while building the documentation"),
    196: ("incompatible_dependency", ["build_failed", "test_failed"], ["unexpected keyword argument 'sparse'"],
          "scikit-learn renamed the argument sparse to sparse_output"),
    155: ("lint_failed", ["config_error"], ["DEP002"],
          "optional package missing from the exception list of the project's own dependency check"),
}
NOTICE = f"""# Public evaluation cases, built by scripts/build_public_set.py

Each case in `answer_keys.json` has a `provenance` with its source and how the true cause is known.

**OpenStack logs**: Loghub, https://github.com/logpai/loghub. Free for research or academic work. Cite
Zhu et al., "Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics", ISSRE 2023,
and Du et al., "DeepLog", CCS 2017. This notice must stay with any copy.

**CI runs**: {CI_SET} (real failed GitHub Actions runs of permissively licensed Python projects). The
data set itself states no licence, so do not republish these logs.

Changed here: times of day in the CI logs are invented (the data set has none; one line = one
millisecond), and so are the host names. Lines that GitHub marks `##[error]` have level ERROR.
OpenStack lines keep their own time, level and text. No log line was added or reworded; colour codes and
empty lines were removed.
"""


def download(url: str, sha256: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as reply:
        data = reply.read()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise SystemExit(f"{url} is not the file this script was written for")
    return data


def add(manifest: dict, keys: dict, ref: str, run: dict, logs: dict[str, list[str]], key: dict) -> None:
    for source, lines in logs.items():
        path = OUT / "runs" / ref / f"{source}.log"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    manifest["incidents"].append(run | {
        "incident_ref": ref, "environment": "lab", "status": "failed",
        "log_files": {s: f"runs/{ref}/{s}.log" for s in logs}})
    evidence = key["planted_evidence"]
    if any(not any(e["match_substring"] in line for line in logs[e["source"]]) for e in evidence):
        raise SystemExit(f"{ref}: the log does not contain {evidence}")
    keys[ref] = {"incident_ref": ref, "is_repeat": False, "is_holdout": False, "planted_secrets": [],
                 "has_injection": False, **key}


def openstack(manifest: dict, keys: dict) -> None:
    with tarfile.open(fileobj=io.BytesIO(download(*LOGHUB))) as tar:
        logs = {name: tar.extractfile(next(m for m in tar if m.name.endswith(f"openstack_{name}.log")))
                .read().decode().splitlines() for name in ("abnormal", "normal2")}
    line_re = re.compile(r"^(nova-\w+)\.log\S* (\S+) (\S+) \d+ (\w+) (\S+) \[([^\]]*)\] (.*)$")
    for n, (name, day, start, end, vm) in enumerate(OPENSTACK, 1):
        found: dict[str, list[str]] = {}
        for text in logs[name]:
            if (m := line_re.match(text)) and m[2] == day and start <= m[3] < end:
                host = "compute-1" if m[1] == "nova-compute" else "controller-1"
                request = m[6].split()[0] if m[6].startswith("req-") else "-"
                found.setdefault(m[1], []).append(f"{day}T{m[3]}Z {m[4]} {host} [{request}] {m[5]} {m[7]}")
        if not found:
            raise SystemExit(f"no lines in {name} for {day} {start}")
        key = {"fault_family": "openstack", "component": None, "failure_type": None, "planted_evidence": []}
        if vm:
            key |= {"outcome": "root_cause_found", "location": [vm], "planted_evidence": [
                {"source": "nova-compute", "host": "compute-1", "match_substring": f"[instance: {vm}] Took {s}"}
                for line in found["nova-compute"]
                for s in re.findall(rf"{vm}\] Took ([\d.]+ seconds to (?:spawn|build))", line)]}
            if len(key["planted_evidence"]) != 2:
                raise SystemExit(f"{vm}: expected one spawn and one build line")
        else:
            key["outcome"] = "inconclusive"
        add(manifest, keys, f"pub-os-{n}", {
            "job_name": "vm-creation-check", "playbook": "none", "commit_sha": "none",
            "hosts": ["controller-1", "compute-1"],
            "failed_task": "Scheduled check of the VM creations in this period: was one of them abnormal, and which?",
            "started_at": f"{day}T{start}Z", "finished_at": f"{day}T{end}Z",
        }, found, key | {"provenance": {
            "source": LOGHUB[0], "file": f"openstack_{name}.log", "period": [f"{day} {start}", f"{day} {end}"],
            "true_cause": OPENSTACK_CAUSE if vm else "No VM is labelled abnormal in this file."}})


def ci(manifest: dict, keys: dict) -> None:
    rows = {r["id"]: r for r in pq.read_table(io.BytesIO(download(*CI))).to_pylist()}
    for case_id, (failure, accepted, shown, cause) in CI_CASES.items():
        row, ref = rows[case_id], f"pub-ci-{case_id:03}"
        changed = re.findall(r"^\+\+\+ b/(.*)$", row["diff"], re.M)
        job = next(j for j in row["logs"] if shown[0] in j["log"])
        text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", job["log"])
        lines = [s for s in text.splitlines() if s.strip()]
        # A shorter path also counts: some tools print it from another folder.
        seen = text.replace("\\", "/")
        location = [f for f in changed if f in seen or "/".join(f.split("/")[-4:]) in seen]
        if not location:
            raise SystemExit(f"{ref}: the log names none of {changed}")
        start = datetime.fromisoformat(row["commit_date"].replace("Z", "+00:00"))
        stamp = [(start + timedelta(milliseconds=i)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] for i in range(len(lines))]
        level = ["ERROR" if s.startswith("##[error]") else "WARNING" if s.startswith("##[warning]") else "INFO"
                 for s in lines]
        project = f"{row['repo_owner']}/{row['repo_name']}"
        add(manifest, keys, ref, {
            "job_name": f"{project}: {row['workflow_name']}", "playbook": row["workflow_path"],
            "commit_sha": row["sha_fail"], "hosts": ["ci-runner"],
            "failed_task": job["step_name"].removesuffix(".txt"), "started_at": f"{stamp[0]}Z",
            "finished_at": (start + timedelta(milliseconds=len(lines))).isoformat(),
        }, {"ci": [f"{t}Z {lv} ci-runner [-] {s}" for t, lv, s in zip(stamp, level, lines)]}, {
            "fault_family": "ci", "outcome": "root_cause_found", "component": "ci-build", "failure_type": failure,
            "also_accepted": accepted, "location": location,
            "planted_evidence": [{"source": "ci", "host": "ci-runner", "match_substring": s} for s in shown],
            "provenance": {
                "source": CI_SET, "id": case_id, "project": f"https://github.com/{project}",
                "failed_commit": row["sha_fail"], "fix_commit": f"https://github.com/{project}/commit/{row['sha_success']}",
                "files_changed_by_fix": changed, "true_cause": cause}})


def main() -> int:
    manifest: dict = {"hosts": [{"name": n, "role": r, "environment": "lab"} for n, r in (
        ("controller-1", "controller"), ("compute-1", "compute"), ("ci-runner", "compute"))],
        "commits": [], "incidents": []}
    keys: dict = {}
    openstack(manifest, keys)
    ci(manifest, keys)
    for name, data in (("manifest.json", manifest), ("answer_keys.json", keys)):
        (OUT / name).write_text(json.dumps(data, indent=1), encoding="utf-8")
    (OUT / "README.md").write_text(NOTICE, encoding="utf-8")
    print(f"{len(keys)} cases in {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
