"""Say whether each scenario's fault showed, after `ops-agent k8s-run --break-only` (no model).

A scenario passes when its `shows` checks were all false on the healthy app and all true once broken.
On GitHub Actions each failure becomes an error note on the run, and a table goes to the run's summary.
Exit code 1 when any scenario failed.

Usage: uv run python scripts/scenario_check.py data/eval/k8s/<run>
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def verdict(result: dict) -> tuple[bool, str]:
    if result.get("error"):
        return False, f"setup failed: {result['error'][:300]}"
    if "fault_shows" not in result:
        return True, "no check (nothing should break)"
    if result["fault_shows"]:
        return True, "fault shows"
    bad = [s for s in result["shows_result"] if s["before"] or not s["after"]]
    return False, "; ".join(
        f"{'seen on the healthy app' if s['before'] else 'not seen after breaking'}: {json.dumps(s['check'])}"
        for s in bad)


def main(argv: list[str]) -> int:
    if len(argv) != 1 or not Path(argv[0]).is_dir():
        print(__doc__, file=sys.stderr)
        return 2
    results = [json.loads(p.read_text()) for p in sorted(Path(argv[0]).glob("*.json"))]
    rows, failed = ["| Scenario | Result |", "|---|---|"], 0
    for r in results:
        ok, why = verdict(r)
        failed += not ok
        rows.append(f"| {r['id']} | {'ok' if ok else 'FAILED'}: {why.replace('|', '/')} |")
        if not ok:  # GitHub keeps only 10 notes of each kind per step, so only failures get their own
            print(f"::error title=Scenario check::{r['id']}: {why}".replace("%", "%25").replace("\n", " "))
    print(f"::notice title=Scenario check::{len(results) - failed} of {len(results)} scenarios ok")
    text = "\n".join([f"# Scenario check, {Path(argv[0]).name}", "",
                      f"{len(results) - failed} of {len(results)} scenarios ok.", "", *rows, ""])
    print(text)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as f:
            f.write(text)
    return 1 if failed or not results else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
