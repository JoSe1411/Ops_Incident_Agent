"""Write grading.md for one practice run: what broke, what the agent said, and a line for your grade.

Usage: uv run python scripts/grading_sheet.py data/eval/k8s/<run>
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def _answer(report: dict[str, Any] | None) -> str:
    if not report:
        return "no answer"
    found = report.get("outcome") == "root_cause_found"
    text = f"{report.get('object')}: {report.get('cause')}" if found else "not sure"
    if report.get("confidence"):
        text += f" ({report['confidence']} confidence)"
    missing = [m for m in report.get("missing") or [] if m]
    if missing:
        text += " Missing: " + "; ".join(missing)
    return text


def _fix(report: dict[str, Any] | None) -> str:
    fix = (report or {}).get("fix") or {}
    return f"`{fix['patch_command']}`" if fix.get("patch_command") else "none"


def sheet(run: Path) -> str:
    results = [json.loads(p.read_text()) for p in sorted(run.glob("*.json"))]
    done = [r for r in results if r.get("report")]
    lines = [f"# Grading sheet, run {run.name}", "",
             f"{len(done)} of {len(results)} cases have a report. Compare **Real cause** with **Agent**, "
             "then write right / wrong / not sure on the last line of each case. Add \"bad fix\" if the "
             "cause is right but the fix would not work.", ""]
    for r in results:
        lines += [f"## {r['id']}", "",
                  f"- Problem: {r.get('symptom')}",
                  f"- Real cause: {r.get('cause')}"]
        if r.get("fault_shows") is False:
            lines.append("- Warning: the check that this fault shows did not pass in this run")
        if r.get("error"):
            lines.append(f"- Not finished: {r['error']}")
        else:
            lines += [f"- Agent: {_answer(r.get('report'))}",
                      f"- Agent's fix: {_fix(r.get('report'))}",
                      f"- Real fix: {r.get('fix')}",
                      f"- Steps used: {r.get('steps_used')}, stopped: {r.get('stop_reason')}"]
            if "baseline" in r:
                lines.append(f"- One-call model: {_answer(r.get('baseline'))}")
        lines += ["- **Your grade:** ", ""]
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    if len(argv) != 1 or not Path(argv[0]).is_dir():
        print(__doc__, file=sys.stderr)
        return 2
    run = Path(argv[0])
    (run / "grading.md").write_text(sheet(run))
    print(f"Wrote {run / 'grading.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
