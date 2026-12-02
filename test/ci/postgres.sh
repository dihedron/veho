#!/usr/bin/env bash
# The integration tests' database without the lab: PostgreSQL in a container,
# with TLS (veho connects only with sslmode=verify-full), the roles, database
# and schemas of packaging/postgres/roles.sql, and the tests' DSNs.
#
#   test/ci/postgres.sh up DIR     start it; DIR/env.sh has the export lines
#   test/ci/postgres.sh down DIR   remove it
#
# The container itself is test/lib/postgres.sh's, shared with test/dev/dev.sh.
# CI runs the integration tests with it (.github/workflows/ci.yml); the lab
# (test/lab) covers what it does not: Patroni and the failover, the WAN, the
# S3 backends and the nodes. Those tests skip here.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cmd="${1:-}" dir="${2:-}"
[[ -n "$dir" ]] || {
	echo "usage: postgres.sh up|down DIR" >&2
	exit 2
}
name="${VEHO_CI_PG_NAME:-veho-ci-postgres}"
port="${VEHO_CI_PG_PORT:-55432}"
image="${VEHO_CI_PG_IMAGE:-postgres:16}" # the lab's major version
# shellcheck source=test/lib/postgres.sh
source "$repo/test/lib/postgres.sh"

case "$cmd" in
down)
	"$container" rm -f "$name" >/dev/null 2>&1 || true
	rm -rf "$dir"
	exit 0
	;;
up) ;;
*)
	echo "usage: postgres.sh up|down DIR" >&2
	exit 2
	;;
esac

mkdir -p "$dir"
dir="$(cd "$dir" && pwd)"
umask 077

pg_tls "$dir" 2
pg_run "$name" "$port" "$dir" "$image"
pg_roles "$name" "$repo/packaging/postgres/roles.sql" "$dir"
# a second database, for the development mode's tests, which mark it
pg_database "$name" "$repo/packaging/postgres/roles.sql" veho_dev
# shellcheck source=/dev/null
source "$dir/passwords.sh"

dsn() { pg_dsn "$1" "$2" "$port" "${3:-veho}" "$dir/ca.crt"; }
{
	printf 'export VEHO_TEST_DATABASE_URL=%q\n' "$(dsn migrator "$PG_MIGRATOR")"
	printf 'export VEHO_TEST_DBOS_DATABASE_URL=%q\n' "$(dsn dbos "$PG_DBOS")"
	printf 'export VEHO_TEST_API_DATABASE_URL=%q\n' "$(dsn api "$PG_API")"
	printf 'export VEHO_TEST_WORKER_DATABASE_URL=%q\n' "$(dsn worker "$PG_WORKER")"
	# the development database (veho-deployment-modes.md §3)
	printf 'export VEHO_TEST_DEV_DATABASE_URL=%q\n' "$(dsn migrator "$PG_MIGRATOR" veho_dev)"
	printf 'export VEHO_TEST_DEV_DBOS_DATABASE_URL=%q\n' "$(dsn dbos "$PG_DBOS" veho_dev)"
	printf 'export VEHO_TEST_DEV_API_DATABASE_URL=%q\n' "$(dsn api "$PG_API" veho_dev)"
	printf 'export VEHO_TEST_DEV_WORKER_DATABASE_URL=%q\n' "$(dsn worker "$PG_WORKER" veho_dev)"
	# one PostgreSQL, no synchronous standby: the tests relax STO-C3 (quorum)
	echo 'export VEHO_TEST_STANDALONE=1'
} >"$dir/env.sh"
echo "PostgreSQL ($image) on localhost:$port with TLS; the DSNs in $dir/env.sh" >&2
