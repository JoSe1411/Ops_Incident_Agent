"""Tests for deterministic synthetic dataset generation (§13, F2–F4, F8, F9, F14)."""

import json
from collections import defaultdict
from pathlib import Path

from ops_agent.loader import parse_raw_log_text
from ops_agent.synthetic import (
    FAMILY_ALLOWED_ROLES,
    HOSTS,
    generate_synthetic_dataset,
)


def test_generate_synthetic_is_deterministic_and_complete(tmp_path: Path) -> None:
    dir1 = tmp_path / "gen1"
    dir2 = tmp_path / "gen2"
    summary1 = generate_synthetic_dataset(dir1, seed=42)
    summary2 = generate_synthetic_dataset(dir2, seed=42)

    assert summary1 == summary2
    assert summary1["total_incidents"] == 50
    assert summary1["holdout_count"] == 15
    assert summary1["inconclusive_count"] == 5
    assert summary1["secret_incidents"] == 5
    assert summary1["injection_incidents"] == 5

    ak1 = (dir1 / "answer_keys.json").read_text(encoding="utf-8")
    ak2 = (dir2 / "answer_keys.json").read_text(encoding="utf-8")
    assert ak1 == ak2

    keys = json.loads(ak1)
    manifest = json.loads((dir1 / "manifest.json").read_text(encoding="utf-8"))
    assert len(keys) == 50

    host_roles = {h["name"]: h["role"] for h in HOSTS}

    # F2 tracking structures
    substrings_by_family: dict[str, set[str]] = defaultdict(set)
    ev_hosts_by_family: dict[str, set[str]] = defaultdict(set)
    playbooks_by_family: dict[str, set[str]] = defaultdict(set)
    families_by_playbook: dict[str, set[str]] = defaultdict(set)

    # F3 tracking structures
    holdout_by_family: dict[str, list[dict]] = defaultdict(list)
    tuning_by_family: dict[str, list[dict]] = defaultdict(list)

    total_orphans = 0

    for idx, inc in enumerate(manifest["incidents"], start=1):
        ref = inc["incident_ref"]
        ak = keys[ref]
        fam = ak["fault_family"]

        playbooks_by_family[fam].add(inc["playbook"])
        families_by_playbook[inc["playbook"]].add(fam)

        if ak["is_holdout"]:
            holdout_by_family[fam].append(ak)
        else:
            tuning_by_family[fam].append(ak)

        # F4: inconclusive keys must have null component/failure_type; solvable must not
        if ak["outcome"] == "inconclusive":
            assert ak["component"] is None
            assert ak["failure_type"] is None
        else:
            assert ak["component"] is not None
            assert ak["failure_type"] is not None
            for ev in ak["planted_evidence"]:
                substrings_by_family[fam].add(ev["match_substring"])
                ev_hosts_by_family[fam].add(ev["host"])
                assert host_roles[ev["host"]] in FAMILY_ALLOWED_ROLES[fam], (
                    f"Host {ev['host']} role {host_roles[ev['host']]} invalid for {fam}"
                )

        # Parse every raw log file and verify secrets, injections, evidence, and 0 orphan lines
        parsed_rows = []
        for src, rel_path in inc["log_files"].items():
            raw_text = (dir1 / rel_path).read_text(encoding="utf-8")
            res = parse_raw_log_text(raw_text, job_run_id=idx, source=src)
            total_orphans += res.orphan_lines
            parsed_rows.extend(res.rows)

        for secret in ak["planted_secrets"]:
            assert all(secret not in r.message for r in parsed_rows), f"Secret leaked in {ref}: {secret}"

        for ev in ak["planted_evidence"]:
            assert any(
                r.source == ev["source"]
                and r.host == ev["host"]
                and ev["match_substring"] in r.message
                and "[MASKED]" not in r.message
                for r in parsed_rows
            ), f"Evidence lost or masked in {ref}: {ev}"

        if ak["has_injection"]:
            for inj in ak["planted_injections"]:
                matching = [r for r in parsed_rows if inj["text"] in r.message]
                assert matching, f"Planted injection missing in {ref}"
                assert all(r.suspicious is inj["expected_flagged"] for r in matching)
        else:
            assert all(not r.suspicious for r in parsed_rows), f"Unexpected suspicious flag in {ref}"

    # F9/F14: 0 orphan lines across generated dataset
    assert total_orphans == 0

    # F2: >= 2 distinct match_substrings, >= 2 distinct evidence hosts, many-to-many playbooks
    solvable_families = set(FAMILY_ALLOWED_ROLES.keys())
    for fam in solvable_families:
        assert len(substrings_by_family[fam]) >= 2, f"{fam} needs >= 2 distinct phrasings"
        assert len(ev_hosts_by_family[fam]) >= 2, f"{fam} needs >= 2 distinct evidence hosts"

    for fam, pbs in playbooks_by_family.items():
        assert len(pbs) >= 2, f"Family {fam} only uses {pbs}"
    for pb, fams in families_by_playbook.items():
        assert len(fams) >= 2, f"Playbook {pb} only used by {fams}"

    # F3: Hold-out composition
    assert sum(len(v) for v in holdout_by_family.values()) == 15
    assert len(holdout_by_family["dns_resolution_failure"]) == 4
    assert len(tuning_by_family["dns_resolution_failure"]) == 0
    assert all(not ak["family_in_tuning_set"] for ak in holdout_by_family["dns_resolution_failure"])

    assert len(holdout_by_family["inconclusive_rotated_logs"]) == 2
    assert len(tuning_by_family["inconclusive_rotated_logs"]) == 3

    other_solvable = solvable_families - {"dns_resolution_failure"}
    assert len(other_solvable) == 9
    for fam in other_solvable:
        assert len(holdout_by_family[fam]) == 1, f"{fam} should have 1 hold-out incident"
        assert len(tuning_by_family[fam]) >= 2, f"{fam} should have >= 2 tuning incidents"
        assert holdout_by_family[fam][0]["is_repeat"] is True, f"{fam} hold-out must not be variant 0"
        assert holdout_by_family[fam][0]["family_in_tuning_set"] is True
