"""Past cases: the embedding model, and what a person's decision teaches (§10.2, §10.5)."""

from __future__ import annotations

from functools import lru_cache
from typing import Any

import psycopg

from ops_agent.config import AppConfig
from ops_agent.notebook import clean, load_steps
from ops_agent.security import mask_secrets

EXCERPT_MAX_CHARS = 2000


@lru_cache(maxsize=1)
def _model(name: str):
    from sentence_transformers import SentenceTransformer  # slow import: only when needed

    try:
        return SentenceTransformer(name, device="cpu", local_files_only=True)
    except Exception:  # not downloaded yet
        return SentenceTransformer(name, device="cpu")


def embed(cfg: AppConfig, text: str) -> list[float]:
    """384 numbers for the text. Runs on this machine: no log text leaves it."""
    return _model(cfg.raw["memory"]["embedding_model"]).encode(text, normalize_embeddings=True).tolist()


def vector_literal(vector: list[float]) -> str:
    return "[" + ",".join(f"{float(x):.8f}" for x in vector) + "]"


def prepare_past_case(
    conn: psycopg.Connection, cfg: AppConfig, case: dict[str, Any], root_cause: str,
    actions: list[dict[str, Any]],
) -> dict[str, Any]:
    """Everything a past case needs except the confirmed cause. Slow (embedding), so call it
    before locking the case; the first step it reads never changes."""
    facts = load_steps(conn, case["id"])[0]["output"]
    return {
        "case_id": case["id"],
        "source": facts["first_error"]["source"],
        "error_excerpt": clean(mask_secrets(facts["first_error"]["message"]))[:EXCERPT_MAX_CHARS],
        "signature_text": facts["signature"],
        "signature_hash": case["signature_hash"],
        "embedding": vector_literal(embed(cfg, facts["signature"])),
        "root_cause": clean(mask_secrets(root_cause))[:EXCERPT_MAX_CHARS],
        "fix_applied": ", ".join(a["action"] for a in actions) or None,
    }


def store_past_case(conn: psycopg.Connection, past: dict[str, Any]) -> None:
    """One past case per case: a later decision replaces the earlier one."""
    updated = conn.execute(
        """
        UPDATE agent.incidents
        SET component = %(component)s, failure_type = %(failure_type)s, severity = %(severity)s,
            root_cause = %(root_cause)s, fix_applied = %(fix_applied)s, fix_verified = FALSE,
            confirmed_by = %(confirmed_by)s, confirmed_at = NOW()
        WHERE case_id = %(case_id)s
        """, past).rowcount
    if not updated:
        conn.execute(
            """
            INSERT INTO agent.incidents
                (case_id, source, error_excerpt, signature_text, signature_hash, embedding, component,
                 failure_type, severity, root_cause, fix_applied, confirmed_by)
            VALUES (%(case_id)s, %(source)s, %(error_excerpt)s, %(signature_text)s,
                    %(signature_hash)s, %(embedding)s::vector, %(component)s, %(failure_type)s,
                    %(severity)s, %(root_cause)s, %(fix_applied)s, %(confirmed_by)s)
            """, past)


def forget_past_case(conn: psycopg.Connection, case_id: int) -> None:
    """The person rejected a diagnosis they had confirmed before. agent.approvals keeps both."""
    conn.execute("DELETE FROM agent.incidents WHERE case_id = %s", (case_id,))


def mark_verified_fixes(conn: psycopg.Connection) -> list[int]:
    """fix_verified = true once the approved re-run has succeeded. Returns the case ids."""
    return [r["case_id"] for r in conn.execute(
        """
        UPDATE agent.incidents i SET fix_verified = TRUE
        WHERE NOT i.fix_verified AND EXISTS (
            SELECT 1 FROM agent.steps s JOIN ops.job_runs r ON r.tag = s.idempotency_key
            WHERE s.case_id = i.case_id AND s.kind = 'action' AND s.tool_name = 'rerun_job'
              AND r.status = 'succeeded')
        RETURNING i.case_id
        """).fetchall()]
