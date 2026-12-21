#!/bin/sh
# Configure env-driven distinct passwords on least-privilege PostgreSQL LOGIN roles (zero hardcoded secrets, zero superuser reuse).
set -eu

ENFORCER_PW="${ENFORCER_DB_PASSWORD:-}"
TOOL_PW="${TOOL_DB_PASSWORD:-}"
VERIFIER_PW="${VERIFIER_DB_PASSWORD:-}"

if [ -z "$ENFORCER_PW" ] || [ -z "$TOOL_PW" ] || [ -z "$VERIFIER_PW" ]; then
    echo "ERROR: Distinct ENFORCER_DB_PASSWORD, TOOL_DB_PASSWORD, and VERIFIER_DB_PASSWORD must be provided via environment" >&2
    exit 1
fi

if [ "$ENFORCER_PW" = "${POSTGRES_PASSWORD:-}" ] || [ "$TOOL_PW" = "${POSTGRES_PASSWORD:-}" ] || [ "$VERIFIER_PW" = "${POSTGRES_PASSWORD:-}" ]; then
    echo "ERROR: Service role passwords must not reuse superuser POSTGRES_PASSWORD" >&2
    exit 1
fi

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -v enforcer_pw="$ENFORCER_PW" \
    -v tool_pw="$TOOL_PW" \
    -v verifier_pw="$VERIFIER_PW" <<'EOSQL'
ALTER ROLE enforcer_role WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'enforcer_pw';
ALTER ROLE tool_role WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'tool_pw';
ALTER ROLE verifier_role WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'verifier_pw';
EOSQL
