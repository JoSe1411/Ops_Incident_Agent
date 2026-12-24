-- Run as PostgreSQL superuser, connected to the database to protect (scripts/harden_db.sh).
-- Safe to run again; keeps all data. The script runs everything in one transaction, so the wider
-- rights that 002_schema.sql grants are never visible to another session.
--
--   agent_owner     owns the database, schemas and tables. NOLOGIN: nobody can connect as it.
--   agent_rw        the agent's own code: adds steps, cannot approve, alter, drop or truncate.
--   agent_approver  the person's login: the only one that can write approvals and past cases.
--   agent_tools_ro  read tools (unchanged).

SELECT 'CREATE ROLE agent_owner'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_owner')\gexec
SELECT 'CREATE ROLE agent_approver'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_approver')\gexec

ALTER ROLE agent_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
ALTER ROLE agent_approver LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
ALTER ROLE agent_rw NOSUPERUSER NOCREATEDB NOCREATEROLE;

-- Membership in agent_owner would hand all of its rights back.
REVOKE agent_owner FROM agent_rw, agent_approver, agent_tools_ro;

ALTER DATABASE :"DBNAME" OWNER TO agent_owner;
REVOKE ALL ON DATABASE :"DBNAME" FROM agent_rw, agent_approver, agent_tools_ro;
GRANT CONNECT ON DATABASE :"DBNAME" TO agent_rw, agent_approver, agent_tools_ro;

ALTER SCHEMA ops OWNER TO agent_owner;
ALTER SCHEMA agent OWNER TO agent_owner;

DO $$
DECLARE obj text;
BEGIN
    FOR obj IN
        SELECT format('%I.%I', schemaname, tablename) FROM pg_tables
        WHERE schemaname IN ('ops', 'agent')
    LOOP
        EXECUTE 'ALTER TABLE ' || obj || ' OWNER TO agent_owner';  -- its sequences follow
    END LOOP;
    FOR obj IN
        SELECT p.oid::regprocedure::text FROM pg_proc p
        WHERE p.pronamespace IN ('ops'::regnamespace, 'agent'::regnamespace)
    LOOP
        EXECUTE 'ALTER FUNCTION ' || obj || ' OWNER TO agent_owner';
    END LOOP;
END $$;

-- A disabled trigger would survive re-creation, so switch them on explicitly.
ALTER TABLE agent.steps ENABLE TRIGGER USER;
ALTER TABLE agent.approvals ENABLE TRIGGER USER;
ALTER TABLE agent.severity_changes ENABLE TRIGGER USER;

-- Start from nothing, then grant only what each login needs.
REVOKE ALL ON SCHEMA ops, agent FROM agent_rw, agent_approver, agent_tools_ro;
REVOKE ALL ON ALL TABLES IN SCHEMA ops, agent FROM agent_rw, agent_approver, agent_tools_ro;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA ops, agent FROM agent_rw, agent_approver, agent_tools_ro;
REVOKE UPDATE (fix_verified) ON agent.incidents FROM agent_rw;

GRANT USAGE ON SCHEMA ops, agent TO agent_rw, agent_approver, agent_tools_ro;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA ops, agent TO agent_rw;
GRANT SELECT ON ALL TABLES IN SCHEMA ops, agent TO agent_rw, agent_approver;

GRANT INSERT ON ALL TABLES IN SCHEMA ops TO agent_rw;
GRANT UPDATE ON ops.job_runs, ops.hosts, ops.commits TO agent_rw;  -- not log_lines: evidence
GRANT INSERT, UPDATE ON agent.cases, agent.steps, agent.notifications,
                        agent.provider_usage, agent.taxonomy TO agent_rw;
GRANT INSERT ON agent.blobs, agent.severity_changes TO agent_rw;
GRANT UPDATE (fix_verified) ON agent.incidents TO agent_rw;        -- after a successful re-run

GRANT INSERT ON agent.approvals, agent.incidents, agent.severity_changes, agent.steps
    TO agent_approver;
GRANT UPDATE (status, severity, updated_at) ON agent.cases TO agent_approver;
GRANT UPDATE, DELETE ON agent.incidents TO agent_approver;  -- a later decision on the same case
GRANT USAGE ON SEQUENCE agent.approvals_id_seq, agent.incidents_id_seq,
                        agent.severity_changes_id_seq, agent.steps_id_seq TO agent_approver;

GRANT SELECT ON ALL TABLES IN SCHEMA ops TO agent_tools_ro;
GRANT SELECT ON agent.incidents, agent.taxonomy TO agent_tools_ro;
