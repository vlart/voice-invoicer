#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
exec docker compose exec -T db sh -c '
  export PGPASSWORD="$POSTGRES_PASSWORD"
  exec psql -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 "$@"
' sh "$@"
