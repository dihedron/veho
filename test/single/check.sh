#!/usr/bin/env bash
# The single mode's end-to-end check (.specs/veho-deployment-modes.md §9,
# SM-T1, SM-T2, SM-T6), on containers of its own, removed at the end:
#
#   1. one node in mode single, PostgreSQL and OpenLDAP (test/lib), signs a
#      person of the directory in through the CLI and REST, and copies a file
#   2. a second node in mode single is refused while the first runs
#   3. the first node switches to mode full, by configuration alone, and a
#      second node in mode full joins the same database
#   4. the job and the token of the single node carry over: the token lists
#      the job and submits another on the second node
#
#   test/single/check.sh [DIR]
#
# Needs Docker (or CONTAINER=podman), Go, curl, jq and openssl.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=test/lib/postgres.sh
source "$repo/test/lib/postgres.sh"
# shellcheck source=test/lib/ldap.sh
source "$repo/test/lib/ldap.sh"

dir="${1:-$(mktemp -d)/single}"
pg=veho-single-postgres ld=veho-single-ldap pg_port=55435 ldaps_port=55637 ldap_port=55390
p1=9450 p2=9451
pids=()
mkdir -p "$dir/data/src" "$dir/data/dst"
dir="$(cd "$dir" && pwd)"
cleanup() {
	local p
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	"$container" rm -f "$pg" "$ld" >/dev/null 2>&1 || true
}
trap cleanup EXIT
fail() {
	echo "FAIL: $*" >&2
	tail -20 "$dir"/node-*.log >&2 2>/dev/null || true
	exit 1
}
step() { echo "--- $*" >&2; }

step "PostgreSQL, OpenLDAP, veho"
pg_tls "$dir" 2
pg_run "$pg" "$pg_port" "$dir" "${VEHO_SINGLE_PG_IMAGE:-postgres:16}"
pg_roles "$pg" "$repo/packaging/postgres/roles.sql" "$dir"
ldap_run "$ld" "$ldaps_port" "$ldap_port" "$dir"
# shellcheck source=/dev/null
source "$dir/passwords.sh"
ca="$dir/ca.crt"
export VEHO_MIGRATOR_DATABASE_URL VEHO_API_DATABASE_URL VEHO_WORKER_DATABASE_URL VEHO_DBOS_DATABASE_URL
VEHO_MIGRATOR_DATABASE_URL="$(pg_dsn migrator "$PG_MIGRATOR" "$pg_port" veho "$ca")"
VEHO_API_DATABASE_URL="$(pg_dsn api "$PG_API" "$pg_port" veho "$ca")"
VEHO_WORKER_DATABASE_URL="$(pg_dsn worker "$PG_WORKER" "$pg_port" veho "$ca")"
VEHO_DBOS_DATABASE_URL="$(pg_dsn dbos "$PG_DBOS" "$pg_port" veho "$ca")"
veho="$dir/veho"
(cd "$repo" && go build -o "$veho" ./cmd/veho)
audit=(--audit-sink stderr)
"$veho" migrate >/dev/null
(
	umask 077
	openssl rand 32 >"$dir/unwrap.key"
)
"$veho" kek init --unwrap-key "file:$dir/unwrap.key" "${audit[@]}" 2>/dev/null >/dev/null
for x in a b; do
	"$container" exec "$pg" psql -X -q -U veho_migrator -d veho -v ON_ERROR_STOP=1 -c "select veho.put_location('site-$x', 'region', null)" >/dev/null
done
"$veho" bootstrap tenant acme "${audit[@]}" >/dev/null 2>&1
"$veho" bootstrap entitlement --kind ldap --issuer corp --group storage-admins --tenant acme --role tenant-admin "${audit[@]}" >/dev/null 2>&1

# yaml MODE ID REGION PORT: a node's configuration
yaml() {
	cat >"$dir/$2.yaml" <<YAML
mode: $1
# one PostgreSQL, no standby: full's quorum check relaxed, as the Setup Guide
# allows for a PostgreSQL that others manage (a real growth adds the standby)
checks: {quorum: warn}
node: {id: $2, region: $3}
secrets: {unwrap_key: "file:$dir/unwrap.key"}
audit: {sink: stderr}
metrics: {listen: "off"}
drivers: [{name: file, settings: {roots: ["$dir/data"]}}]
api:
  listen: "127.0.0.1:$4"
  tls: {cert_file: "$dir/server.crt", key_file: "$dir/server.key"}
  ldap: [{name: corp, url: "ldaps://localhost:$ldaps_port", ca_file: "$ca", bind_dn: "cn=readonly,dc=example,dc=org",
    bind_password_file: "$dir/ldap-readonly.password", user_base: "dc=example,dc=org",
    user_filter: "(&(objectClass=inetOrgPerson)(uid={username}))", group_base: "ou=groups,dc=example,dc=org"}]
ui: {enabled: true, external_origin: "https://localhost:$4"}
YAML
}
# start ID PORT: the node, in the background, until it is ready
start() {
	"$veho" serve --config "$dir/$1.yaml" >>"$dir/node-$1.log" 2>&1 &
	pids+=($!)
	local _
	for _ in $(seq 60); do
		curl -sf --cacert "$ca" "https://localhost:$2/readyz" >/dev/null && return 0
		kill -0 "${pids[-1]}" 2>/dev/null || fail "node $1 exited"
		sleep 1
	done
	fail "node $1 is not ready"
}
# login PORT: an access token of alice, of the directory, through REST
login() {
	curl -sf --cacert "$ca" -H 'Content-Type: application/json' "https://localhost:$1/v1/auth/password:login" \
		-d "$(jq -n --arg p alice-password '{username: "alice", password: $p}')" | jq -r .access_token
}
# cli PORT ARGS: the CLI as alice's token on the node at PORT
cli() {
	local port="$1"
	shift
	VEHO_API_URL="https://localhost:$port" VEHO_CA_FILE="$ca" VEHO_TENANT=acme VEHO_TOKEN="$token" XDG_CONFIG_HOME="$dir/cli" "$veho" "$@"
}

step "SM-T2: a single node signs alice in, from the directory, and copies"
yaml single one site-a "$p1"
start one "$p1"
printf 'alice\nalice-password\n' | VEHO_API_URL="https://localhost:$p1" VEHO_CA_FILE="$ca" VEHO_TENANT=acme XDG_CONFIG_HOME="$dir/cli" \
	"$veho" auth login >/dev/null 2>&1 || fail "auth login as alice"
token="$(login "$p1")"
[[ "$token" == vehol_* ]] || fail "no token from the REST sign-in"
for e in src dst; do
	printf '{"root": "%s"}' "$dir/data/$e" >"$dir/$e.json"
	cli "$p1" endpoint create "$e" --driver file --location site-a --config-file "$dir/$e.json" >/dev/null
done
head -c 8M /dev/urandom >"$dir/data/src/a.bin"
printf '{"destinations": [{"endpoint": "dst", "path": "copy/a.bin"}], "completion": {"min_copies": 1}}' >"$dir/policy.json"
cli "$p1" policy create copy --file "$dir/policy.json" >/dev/null
job="$(cli "$p1" job submit --source src:a.bin --policy copy -F json | jq -r .id)"
cli "$p1" job wait "$job" --max-wait 2m >/dev/null || fail "the job on the single node"
cmp -s "$dir/data/src/a.bin" "$dir/data/dst/copy/a.bin" || fail "the copy differs"

step "SM-T1: a second node in mode single is refused"
yaml single two site-b "$p2"
if "$veho" serve --config "$dir/two.yaml" >"$dir/node-two-refused.log" 2>&1; then
	fail "a second single node started"
fi
grep -q 'runs one node' "$dir/node-two-refused.log" || fail "the refusal: $(tail -3 "$dir/node-two-refused.log")"

step "SM-T6: single grows into full; a second node joins"
kill "${pids[0]}"
wait "${pids[0]}" 2>/dev/null || true
yaml full one site-a "$p1"
start one "$p1"
yaml full two site-b "$p2"
start two "$p2"
[[ "$(cli "$p2" job show "$job" -F json | jq -r .state)" == SUCCEEDED ]] || fail "the single node's job, on the second node"
cli "$p2" job list >/dev/null || fail "the single node's token on the second node"
printf '{"destinations": [{"endpoint": "dst", "path": "copy/b.bin"}], "completion": {"min_copies": 1}}' >"$dir/policy2.json"
cli "$p2" policy create copy2 --file "$dir/policy2.json" >/dev/null
job2="$(cli "$p2" job submit --source src:a.bin --policy copy2 -F json | jq -r .id)"
cli "$p2" job wait "$job2" --max-wait 2m >/dev/null || fail "a job submitted on the second node: $(cli "$p2" job show "$job2" -F json | jq -c '{state, destinations}')"
cmp -s "$dir/data/src/a.bin" "$dir/data/dst/copy/b.bin" || fail "the second copy differs"
trap - EXIT
cleanup
rm -rf -- "$dir"
echo "PASS: SM-T1, SM-T2, SM-T6" >&2
