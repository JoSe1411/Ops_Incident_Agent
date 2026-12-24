#!/usr/bin/env bash
# Move ownership of the working database to agent_owner and set up the approver login (D20).
# Needs a Postgres admin (sudo). Safe to run again; keeps all data. Run it after any schema change:
# once agent_rw is no longer the owner, db-init can no longer change tables.
set -euo pipefail

cd "$(dirname "$0")/.."

{
    echo "SET client_min_messages = warning;"
    cat sql/002_schema.sql sql/003_seed_taxonomy.sql sql/004_append_only.sql sql/005_harden.sql
} | sudo -u postgres psql -q -v ON_ERROR_STOP=1 --single-transaction -d ops_agent -f -

has_password=$(sudo -u postgres psql -XAt -d ops_agent \
    -c "SELECT rolpassword IS NOT NULL FROM pg_authid WHERE rolname = 'agent_approver'")
if [[ "$has_password" != "t" ]]; then
    echo "Choose the approver password. You type it when approving a case; do NOT put it in .env."
    # \password hashes on the client, so the password reaches neither the server log nor 'ps'.
    sudo -u postgres psql -X -d ops_agent -c '\password agent_approver'
fi

echo "Database ops_agent is now owned by agent_owner."
