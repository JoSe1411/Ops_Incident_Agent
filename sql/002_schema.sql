-- Schemas, tables, indexes, and role permissions for Ops Incident Agent.
-- Runnable by agent_rw (or superuser) inside database ops_agent.

CREATE SCHEMA IF NOT EXISTS ops;
CREATE SCHEMA IF NOT EXISTS agent;

-- ============================================================================
-- Schema: ops (the world: hosts, job runs, logs, snapshots)
-- ============================================================================

CREATE TABLE IF NOT EXISTS ops.hosts (
    name        TEXT PRIMARY KEY,
    role        TEXT NOT NULL CHECK (role IN ('controller', 'compute', 'network')),
    environment TEXT NOT NULL CHECK (environment IN ('prod', 'lab'))
);

CREATE TABLE IF NOT EXISTS ops.commits (
    commit_sha    TEXT PRIMARY KEY,
    committed_at  TIMESTAMPTZ NOT NULL,
    author        TEXT NOT NULL,
    summary       TEXT NOT NULL,
    changed_files TEXT[] NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS ops.job_runs (
    id           BIGSERIAL PRIMARY KEY,
    incident_ref TEXT UNIQUE,
    job_name     TEXT NOT NULL,
    environment  TEXT NOT NULL CHECK (environment IN ('prod', 'lab')),
    playbook     TEXT NOT NULL,
    commit_sha   TEXT NOT NULL,
    hosts        TEXT[] NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('running', 'succeeded', 'failed')),
    failed_task  TEXT,
    started_at   TIMESTAMPTZ NOT NULL,
    finished_at  TIMESTAMPTZ,
    tag          TEXT UNIQUE
);

CREATE INDEX IF NOT EXISTS idx_job_runs_job_started
    ON ops.job_runs (job_name, started_at DESC);

CREATE INDEX IF NOT EXISTS idx_job_runs_status
    ON ops.job_runs (status, started_at);

CREATE TABLE IF NOT EXISTS ops.log_lines (
    id          BIGSERIAL PRIMARY KEY,
    job_run_id  BIGINT NOT NULL REFERENCES ops.job_runs(id) ON DELETE CASCADE,
    source      TEXT NOT NULL CHECK (source IN (
                    'ansible', 'nova-api', 'nova-scheduler', 'nova-compute',
                    'libvirt', 'rabbitmq', 'mysql', 'keystone',
                    'neutron', 'glance', 'syslog'
                )),
    host        TEXT NOT NULL,
    ts          TIMESTAMPTZ NOT NULL,
    level       TEXT NOT NULL CHECK (level IN ('DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL', 'FATAL')),
    request_id  TEXT,
    message     TEXT NOT NULL,
    suspicious  BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_log_lines_run_source_host_ts
    ON ops.log_lines (job_run_id, source, host, ts);

CREATE INDEX IF NOT EXISTS idx_log_lines_request_id
    ON ops.log_lines (request_id)
    WHERE request_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_log_lines_run_level_ts
    ON ops.log_lines (job_run_id, level, ts);

CREATE TABLE IF NOT EXISTS ops.disk_usage (
    id         BIGSERIAL PRIMARY KEY,
    host       TEXT NOT NULL,
    ts         TIMESTAMPTZ NOT NULL,
    mount      TEXT NOT NULL,
    value      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_disk_usage_host_ts
    ON ops.disk_usage (host, ts DESC);

CREATE TABLE IF NOT EXISTS ops.service_status (
    id         BIGSERIAL PRIMARY KEY,
    host       TEXT NOT NULL,
    ts         TIMESTAMPTZ NOT NULL,
    service    TEXT NOT NULL,
    value      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_service_status_host_ts
    ON ops.service_status (host, ts DESC);

-- ============================================================================
-- Schema: agent (cases, notebook steps, blobs, memory, approvals, inbox)
-- ============================================================================

CREATE TABLE IF NOT EXISTS agent.cases (
    id               BIGSERIAL PRIMARY KEY,
    job_run_id       BIGINT NOT NULL UNIQUE REFERENCES ops.job_runs(id) ON DELETE CASCADE,
    status           TEXT NOT NULL CHECK (status IN (
                         'queued', 'running', 'waiting_for_model',
                         'awaiting_approval', 'acting', 'done',
                         'expired', 'quarantined', 'failed'
                     )),
    stop_reason      TEXT CHECK (stop_reason IS NULL OR stop_reason IN (
                         'completed', 'wrap_up_budget', 'stuck',
                         'invalid_tool_calls', 'hard_limit'
                     )),
    severity         TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    signature_hash   TEXT,
    steps_used       INTEGER NOT NULL DEFAULT 0,
    tokens_used      INTEGER NOT NULL DEFAULT 0,
    max_steps        INTEGER NOT NULL,
    max_tokens       INTEGER NOT NULL,
    lease_owner      TEXT,
    lease_expires_at TIMESTAMPTZ,
    attempt          INTEGER NOT NULL DEFAULT 0,
    silent_takeovers INTEGER NOT NULL DEFAULT 0,
    report           JSONB,
    outcome          TEXT CHECK (outcome IS NULL OR outcome IN ('root_cause_found', 'inconclusive')),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cases_claim
    ON agent.cases (status, severity, created_at);

CREATE TABLE IF NOT EXISTS agent.steps (
    id              BIGSERIAL PRIMARY KEY,
    case_id         BIGINT NOT NULL REFERENCES agent.cases(id) ON DELETE CASCADE,
    seq             INTEGER NOT NULL,
    attempt         INTEGER NOT NULL,
    kind            TEXT NOT NULL CHECK (kind IN (
                        'llm_call', 'tool_call', 'validation_error',
                        'action', 'approval', 'system_note'
                    )),
    status          TEXT NOT NULL CHECK (status IN ('started', 'completed', 'failed')),
    tool_name       TEXT,
    input           JSONB,
    output          JSONB,
    idempotency_key TEXT,
    model           TEXT,
    tokens_in       INTEGER,
    tokens_out      INTEGER,
    latency_ms      INTEGER,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (case_id, seq)
);

CREATE TABLE IF NOT EXISTS agent.blobs (
    sha256     TEXT PRIMARY KEY,
    content    TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS agent.incidents (
    id             BIGSERIAL PRIMARY KEY,
    case_id        BIGINT REFERENCES agent.cases(id) ON DELETE SET NULL,
    source         TEXT NOT NULL,
    error_excerpt  TEXT NOT NULL,
    signature_text TEXT NOT NULL,
    signature_hash TEXT NOT NULL,
    embedding      vector(384),
    component      TEXT NOT NULL,
    failure_type   TEXT NOT NULL,
    severity       TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    root_cause     TEXT NOT NULL,
    fix_applied    TEXT,
    fix_verified   BOOLEAN NOT NULL DEFAULT FALSE,
    confirmed_by   TEXT NOT NULL,
    confirmed_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_incidents_signature_hash
    ON agent.incidents (signature_hash);

CREATE TABLE IF NOT EXISTS agent.severity_changes (
    id              BIGSERIAL PRIMARY KEY,
    case_id         BIGINT NOT NULL REFERENCES agent.cases(id) ON DELETE CASCADE,
    old_severity    TEXT,
    new_severity    TEXT NOT NULL CHECK (new_severity IN ('low', 'medium', 'high', 'critical')),
    changed_by_type TEXT NOT NULL CHECK (changed_by_type IN ('rule', 'agent', 'human', 'past_case')),
    changed_by      TEXT NOT NULL,
    reason          TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS agent.approvals (
    id               BIGSERIAL PRIMARY KEY,
    case_id          BIGINT NOT NULL REFERENCES agent.cases(id) ON DELETE CASCADE,
    decision         TEXT NOT NULL CHECK (decision IN ('approve', 'correct', 'reject')),
    component        TEXT,
    failure_type     TEXT,
    approved_actions JSONB NOT NULL DEFAULT '[]'::jsonb,
    reason           TEXT,
    approver         TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS agent.notifications (
    id         BIGSERIAL PRIMARY KEY,
    case_id    BIGINT REFERENCES agent.cases(id) ON DELETE CASCADE,
    recipient  TEXT NOT NULL,
    kind       TEXT NOT NULL CHECK (kind IN (
                   'new_report', 'reminder', 'escalation', 'expired',
                   'quarantined', 'changed_since_report', 'action_uncertain', 'failed'
               )),
    message    TEXT NOT NULL,
    read_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS agent.taxonomy (
    list_name   TEXT NOT NULL CHECK (list_name IN ('component', 'failure_type')),
    value       TEXT NOT NULL,
    description TEXT NOT NULL,
    active      BOOLEAN NOT NULL DEFAULT TRUE,
    PRIMARY KEY (list_name, value)
);

CREATE TABLE IF NOT EXISTS agent.provider_usage (
    provider             TEXT NOT NULL,
    day                  DATE NOT NULL,
    requests             INTEGER NOT NULL DEFAULT 0,
    tokens               INTEGER NOT NULL DEFAULT 0,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    skip_until           TIMESTAMPTZ,
    PRIMARY KEY (provider, day)
);

-- ============================================================================
-- Role permissions (§11.3):
--   agent_rw: full read/write on ops and agent schemas
--   agent_tools_ro: read-only on ops.* and agent.incidents (plus agent.taxonomy)
-- ============================================================================

GRANT USAGE, CREATE ON SCHEMA ops, agent TO agent_rw;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA ops, agent TO agent_rw;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA ops, agent TO agent_rw;

REVOKE ALL ON SCHEMA ops, agent FROM agent_tools_ro;
REVOKE ALL ON ALL TABLES IN SCHEMA ops, agent FROM agent_tools_ro;
GRANT USAGE ON SCHEMA ops, agent TO agent_tools_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA ops TO agent_tools_ro;
GRANT SELECT ON agent.incidents, agent.taxonomy TO agent_tools_ro;
