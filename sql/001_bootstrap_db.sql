-- Run once as PostgreSQL superuser via stdin (so passwords are not exposed on the command line).
-- Requires psql variables rw_password and ro_password to be set and non-empty.

\if :{?rw_password}
\else
\echo ERROR: rw_password must be set
DO $$ BEGIN RAISE EXCEPTION 'rw_password is required'; END $$;
\endif

\if :{?ro_password}
\else
\echo ERROR: ro_password must be set
DO $$ BEGIN RAISE EXCEPTION 'ro_password is required'; END $$;
\endif

SELECT (trim(:'rw_password') = '' OR trim(:'ro_password') = '') AS any_empty \gset

\if :any_empty
\echo ERROR: rw_password and ro_password must be non-empty
DO $$ BEGIN RAISE EXCEPTION 'rw_password and ro_password must be non-empty'; END $$;
\endif

SELECT format('CREATE ROLE agent_rw LOGIN PASSWORD %L', :'rw_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_rw')\gexec

SELECT format('ALTER ROLE agent_rw WITH PASSWORD %L', :'rw_password')\gexec

SELECT format('CREATE ROLE agent_tools_ro LOGIN PASSWORD %L', :'ro_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_tools_ro')\gexec

SELECT format('ALTER ROLE agent_tools_ro WITH PASSWORD %L', :'ro_password')\gexec

SELECT 'CREATE DATABASE ops_agent OWNER agent_rw'
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'ops_agent')\gexec

\connect ops_agent

CREATE EXTENSION IF NOT EXISTS vector;

GRANT ALL PRIVILEGES ON DATABASE ops_agent TO agent_rw;
GRANT CONNECT ON DATABASE ops_agent TO agent_tools_ro;

SELECT 'CREATE DATABASE ops_agent_test OWNER agent_rw'
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'ops_agent_test')\gexec

\connect ops_agent_test

CREATE EXTENSION IF NOT EXISTS vector;

GRANT ALL PRIVILEGES ON DATABASE ops_agent_test TO agent_rw;
GRANT CONNECT ON DATABASE ops_agent_test TO agent_tools_ro;
