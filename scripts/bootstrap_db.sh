#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ ! -f .env ]]; then
    echo "ERROR: .env not found. Copy .env.example to .env and set passwords first." >&2
    exit 1
fi

chmod 600 .env

set -a
source .env
set +a

if [[ -z "${AGENT_RW_PASSWORD:-}" || -z "${AGENT_RO_PASSWORD:-}" ]]; then
    echo "ERROR: AGENT_RW_PASSWORD and AGENT_RO_PASSWORD must be set in .env." >&2
    exit 1
fi

check_password_safe() {
    local name="$1"
    local val="$2"
    if [[ "$val" == *'\'* || "$val" == *$'\n'* ]]; then
        echo "ERROR: $name must not contain a backslash or newline." >&2
        exit 1
    fi
}

check_password_safe "AGENT_RW_PASSWORD" "$AGENT_RW_PASSWORD"
check_password_safe "AGENT_RO_PASSWORD" "$AGENT_RO_PASSWORD"

# Escape single quotes for psql \set string literals and send via stdin (never CLI args).
sql_escape() {
    printf "%s" "$1" | sed "s/'/''/g"
}

{
    printf "\\set rw_password '%s'\n" "$(sql_escape "$AGENT_RW_PASSWORD")"
    printf "\\set ro_password '%s'\n" "$(sql_escape "$AGENT_RO_PASSWORD")"
    cat sql/001_bootstrap_db.sql
} | sudo -u postgres psql -v ON_ERROR_STOP=1 -f -

.venv/bin/python -m ops_agent.cli db-init
AGENT_DB_NAME=ops_agent_test .venv/bin/python -m ops_agent.cli db-init
scripts/harden_db.sh
.venv/bin/python -m ops_agent.cli load
.venv/bin/python -m ops_agent.cli verify-m1
