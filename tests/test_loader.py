"""Tests for log parsing, line counting, and idempotent continuation masking (F9, F13, F14)."""

from datetime import datetime, timezone

from ops_agent.loader import parse_raw_log_text


def test_leading_unparseable_line_is_kept_and_counted() -> None:
    raw = (
        "unparseable banner before first timestamp\n"
        "2026-12-01T10:00:00Z INFO controller-01 [-] Normal start line\n"
        "continuation line without timestamp\n"
    )
    res = parse_raw_log_text(raw, job_run_id=1, source="ansible")
    assert res.orphan_lines == 1
    assert res.continuation_lines == 1
    assert len(res.rows) == 2

    leading = res.rows[0]
    assert leading.source == "ansible"
    assert leading.host == "unknown"
    assert leading.level == "INFO"
    assert leading.ts == datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    assert leading.message == "unparseable banner before first timestamp"

    normal = res.rows[1]
    assert normal.message == "Normal start line continuation line without timestamp"


def test_unparseable_only_file_uses_fallback_ts() -> None:
    fallback = datetime(2026, 12, 1, 9, 30, 0, tzinfo=timezone.utc)
    res = parse_raw_log_text("orphan line\n", job_run_id=2, source="syslog", fallback_ts=fallback)
    assert res.orphan_lines == 1
    assert len(res.rows) == 1
    assert res.rows[0].ts == fallback
    assert res.rows[0].host == "unknown"


def test_f13_key_secret_with_two_continuations_produces_single_clean_mask() -> None:
    raw = (
        "2026-12-01T10:00:00Z DEBUG controller-01 [-] export DB_PASSWORD=SuperSecretValue123\n"
        "continuation detail one\n"
        "continuation detail two\n"
    )
    res = parse_raw_log_text(raw, job_run_id=3, source="ansible")
    assert res.continuation_lines == 2
    assert len(res.rows) == 1
    msg = res.rows[0].message
    assert "SuperSecretValue123" not in msg
    assert msg.count("[MASKED]") == 1
    assert "[MASKED]]" not in msg
    assert msg == "export DB_PASSWORD=[MASKED] continuation detail one continuation detail two"
