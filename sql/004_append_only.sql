-- Append-only enforcement (D20). Safe to run again.
--
-- Triggers stop accidental and casual tampering by any login that does not own the tables.
-- A table's owner can drop its triggers, so on the working database ownership is moved to
-- agent_owner by sql/005_harden.sql. Both parts are needed.

-- The approval is tied to the exact report the person saw.
ALTER TABLE agent.approvals ADD COLUMN IF NOT EXISTS report_sha256 TEXT NOT NULL;

-- A step may change exactly once: started -> completed/failed. That change may fill in the
-- result (output, model, tokens, latency) but not rewrite what was asked.
CREATE OR REPLACE FUNCTION agent.guard_steps() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE'
       AND OLD.status = 'started'
       AND NEW.status IN ('completed', 'failed')
       AND ROW(NEW.id, NEW.case_id, NEW.seq, NEW.attempt, NEW.kind, NEW.tool_name,
               NEW.input, NEW.idempotency_key, NEW.created_at)
           IS NOT DISTINCT FROM
           ROW(OLD.id, OLD.case_id, OLD.seq, OLD.attempt, OLD.kind, OLD.tool_name,
               OLD.input, OLD.idempotency_key, OLD.created_at)
    THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'agent.steps is append-only: % refused on step id %', TG_OP, OLD.id;
END $$;

CREATE OR REPLACE FUNCTION agent.refuse_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '%.% is append-only: % refused', TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP;
END $$;

CREATE OR REPLACE TRIGGER append_only_rows
    BEFORE UPDATE OR DELETE ON agent.steps
    FOR EACH ROW EXECUTE FUNCTION agent.guard_steps();
CREATE OR REPLACE TRIGGER append_only_rows
    BEFORE UPDATE OR DELETE ON agent.approvals
    FOR EACH ROW EXECUTE FUNCTION agent.refuse_change();
CREATE OR REPLACE TRIGGER append_only_rows
    BEFORE UPDATE OR DELETE ON agent.severity_changes
    FOR EACH ROW EXECUTE FUNCTION agent.refuse_change();

-- Row triggers do not fire on TRUNCATE, so it needs its own statement-level trigger.
CREATE OR REPLACE TRIGGER append_only_truncate
    BEFORE TRUNCATE ON agent.steps
    FOR EACH STATEMENT EXECUTE FUNCTION agent.refuse_change();
CREATE OR REPLACE TRIGGER append_only_truncate
    BEFORE TRUNCATE ON agent.approvals
    FOR EACH STATEMENT EXECUTE FUNCTION agent.refuse_change();
CREATE OR REPLACE TRIGGER append_only_truncate
    BEFORE TRUNCATE ON agent.severity_changes
    FOR EACH STATEMENT EXECUTE FUNCTION agent.refuse_change();
