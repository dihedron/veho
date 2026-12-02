#!/usr/bin/env bash
# The development mode's end-to-end checks (.specs/veho-deployment-modes.md
# §9), on a dev.sh instance of their own (its own directory, container,
# volume and ports), removed at the end:
#
#   DM-T8  dev.sh up from nothing to a job that succeeds; down, then up,
#          keeps the data; reset leaves nothing
#   DM-T7  one node and one PostgreSQL: the node is killed (SIGKILL) during a
#          transfer, then PostgreSQL is; after each restart the job ends and
#          its copy is intact
#
#   test/dev/check.sh [DIR]
#
# Needs Docker (or CONTAINER=podman), Go, curl, jq and about 2 GiB of disk.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export VEHO_DEV_NAME=veho-devcheck VEHO_DEV_PG_PORT=55434 VEHO_DEV_PORT=9444 VEHO_DEV_YES=yes
dir="${1:-$(mktemp -d)/devcheck}"
container="${CONTAINER:-docker}"
dev() { "$here/dev.sh" "$1" "$dir"; }
fail() {
	echo "FAIL: $*" >&2
	tail -30 "$dir/veho.log" >&2 || true
	cp "$dir/veho.log" "$dir.log" 2>/dev/null && echo "the node's log: $dir.log" >&2
	exit 1
}
step() { echo "--- $*" >&2; }
trap 'dev reset >/dev/null 2>&1 || true' EXIT

step "DM-T8: up from nothing"
out="$(dev up 2>&1)" || fail "dev.sh up: $out"
password="$(sed -nE 's/^  dev +([A-Za-z0-9_-]{20,}) .*/\1/p' <<<"$out")"
[[ -n "$password" ]] || fail "no password for dev in: $out"

export XDG_CONFIG_HOME="$dir/cli" VEHO_API_URL="https://localhost:$VEHO_DEV_PORT" VEHO_CA_FILE="$dir/ca.crt" VEHO_TENANT=dev
veho="$dir/bin/veho"
printf 'dev\n%s\n' "$password" | "$veho" auth login >/dev/null 2>&1 || fail "auth login as dev"
mkdir -p "$dir/data/src" "$dir/data/dst"
for e in src dst; do
	printf '{"root": "%s"}' "$dir/data/$e" >"$dir/$e.json"
	"$veho" endpoint create "$e" --driver file --location local --config-file "$dir/$e.json" >/dev/null
done

# copy SRC: submits the copy of src:SRC to dst:copy/SRC, through a policy
# of its own, and prints the job's id.
copy() {
	printf '{"destinations": [{"endpoint": "dst", "path": "copy/%s"}], "completion": {"min_copies": 1}}' "$1" >"$dir/policy.json"
	"$veho" policy create "${1%.bin}" --file "$dir/policy.json" >/dev/null
	"$veho" job submit --source "src:$1" --policy "${1%.bin}" -F json | jq -r .id
}
# done_bytes JOB: the bytes copied so far.
done_bytes() { "$veho" job show "$1" -F json 2>/dev/null | jq -r '.destinations[0].bytes_done // 0' || echo 0; }
# intact SRC: the copy is the source's, byte for byte.
intact() { cmp -s "$dir/data/src/$1" "$dir/data/dst/copy/$1" || fail "the copy of $1 differs"; }
# finish JOB: it succeeds within 5 minutes.
finish() { "$veho" job wait "$1" --max-wait 5m >/dev/null || fail "job $1 did not succeed: $("$veho" job show "$1" -F json | jq -c '{state, error}')"; }
# midway JOB: until some bytes, not all, are copied.
midway() {
	local size="$2" n
	for _ in $(seq 600); do
		n="$(done_bytes "$1")"
		((n > 0 && n < size)) && return 0
		((n >= size)) && fail "job $1 ended before the fault: make the file bigger"
		sleep 0.1
	done
	fail "job $1 copied nothing in a minute"
}

head -c 8M /dev/urandom >"$dir/data/src/small.bin"
job="$(copy small.bin)"
finish "$job"
intact small.bin

step "DM-T8: down, then up, keeps the data"
dev down >/dev/null 2>&1
dev up >/dev/null 2>&1 || fail "dev.sh up after down"
[[ "$("$veho" job show "$job" -F json | jq -r .state)" == SUCCEEDED ]] || fail "the job is gone after down and up"

# small parts, one at a time: a transfer of many steps, long enough to hit
echo 'engine: {part_size_mib: 5, parts_in_flight: 1, worker_concurrency: 1, tenant_concurrency: 1}' >>"$dir/veho.yaml"
dev up >/dev/null 2>&1 || fail "dev.sh up with small parts"
size=$((1024 * 1024 * 1024))
head -c "$size" /dev/urandom >"$dir/data/src/big1.bin"
cp "$dir/data/src/big1.bin" "$dir/data/src/big2.bin"

step "DM-T7: the node killed mid-transfer"
job="$(copy big1.bin)"
midway "$job" "$size"
kill -9 "$(cat "$dir/veho.pid")"
dev up >/dev/null 2>&1 || fail "dev.sh up after the kill"
finish "$job"
intact big1.bin

step "DM-T7: PostgreSQL killed mid-transfer"
job="$(copy big2.bin)"
midway "$job" "$size"
"$container" kill "$VEHO_DEV_NAME-postgres" >/dev/null
sleep 5
"$container" start "$VEHO_DEV_NAME-postgres" >/dev/null
# the same node, not restarted, serves again once it reaches the database
ready=no
for _ in $(seq 120); do
	curl -sf --cacert "$dir/ca.crt" "$VEHO_API_URL/readyz" >/dev/null && ready=yes && break
	sleep 1
done
[[ "$ready" == yes ]] || fail "the node is not ready 2 minutes after PostgreSQL came back"
finish "$job"
intact big2.bin

step "DM-T8: reset leaves nothing"
trap - EXIT
dev reset >/dev/null 2>&1
[[ ! -e "$dir" ]] || fail "$dir remains"
! "$container" container inspect "$VEHO_DEV_NAME-postgres" >/dev/null 2>&1 || fail "the container remains"
! "$container" volume inspect "$VEHO_DEV_NAME-pgdata" >/dev/null 2>&1 || fail "the volume remains"
echo "PASS: DM-T7, DM-T8" >&2
