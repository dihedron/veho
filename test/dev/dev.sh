#!/usr/bin/env bash
# veho in the development mode, on this host (.specs/veho-deployment-modes.md
# §7): one node, one PostgreSQL in a container, local users.
#
#   test/dev/dev.sh up [DIR]       build veho, start PostgreSQL and the node
#   test/dev/dev.sh down [DIR]     stop both; the data stay
#   test/dev/dev.sh reset [DIR]    remove everything, after a confirmation
#   test/dev/dev.sh status [DIR]   what runs
#
# DIR (default ~/.local/state/veho-dev) holds the certificates, the unwrap
# key, veho.yaml, veho.env, the log and the file driver's root. The first
# "up" prepares the database (marked as a development one, for good), the
# KEK, the location "local", the tenant "dev" and two local users, whose
# passwords it prints once: "admin", a platform administrator, and "dev",
# the tenant's administrator.
#
# CONTAINER (docker or podman), VEHO_DEV_NAME (veho-dev: the container
# and volume names), VEHO_DEV_PG_PORT (55433) and VEHO_DEV_PORT (9443)
# change the defaults; VEHO_DEV_YES=yes skips the confirmation of reset. Nothing here is for production: a single node
# for production is the "single" mode (the Setup Guide).
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=test/lib/postgres.sh
source "$repo/test/lib/postgres.sh"

cmd="${1:-}"
dir="${2:-${XDG_STATE_HOME:-$HOME/.local/state}/veho-dev}"
prefix="${VEHO_DEV_NAME:-veho-dev}"
name="$prefix-postgres" volume="$prefix-pgdata"
pg_port="${VEHO_DEV_PG_PORT:-55433}" port="${VEHO_DEV_PORT:-9443}"
image="${VEHO_DEV_PG_IMAGE:-postgres:16}"
marker="$dir/.veho-dev" # what reset removes must carry it; .prepared ends the first up
url="https://localhost:$port"

usage() {
	echo "usage: dev.sh up|down|reset|status [DIR]" >&2
	exit 2
}

# env: the DSNs of veho_migrator (for the commands here) and of the node.
env_load() {
	# shellcheck source=/dev/null
	source "$dir/passwords.sh"
	local ca="$dir/ca.crt"
	VEHO_MIGRATOR_DATABASE_URL="$(pg_dsn migrator "$PG_MIGRATOR" "$pg_port" veho "$ca")"
	export VEHO_MIGRATOR_DATABASE_URL
}

node_pid() {
	local pid
	pid="$(cat "$dir/veho.pid" 2>/dev/null)" || return 1
	kill -0 "$pid" 2>/dev/null && [[ "$(cat "/proc/$pid/comm" 2>/dev/null)" == veho ]] && echo "$pid"
}

pg_up() {
	if "$container" container inspect "$name" >/dev/null 2>&1; then
		"$container" start "$name" >/dev/null
		pg_wait "$name"
	else
		pg_run "$name" "$pg_port" "$dir" "$image" "$volume"
	fi
}

# first: the database and everything the node needs, once.
first() {
	echo "Preparing $dir" >&2
	mkdir -p "$dir/data"
	: >"$marker"
	pg_tls "$dir" 825
	"$container" volume rm "$volume" >/dev/null 2>&1 || true
	pg_up
	pg_roles "$name" "$repo/packaging/postgres/roles.sql" "$dir"
	env_load
	local veho="$dir/bin/veho" audit=(--audit-sink stderr)
	"$veho" migrate --development
	(
		umask 077
		openssl rand 32 >"$dir/unwrap.key"
	)
	"$veho" kek init --unwrap-key "file:$dir/unwrap.key" "${audit[@]}" 2>>"$dir/setup.log"
	"$container" exec "$name" psql -X -q -U veho_migrator -d veho -v ON_ERROR_STOP=1 \
		-c "select veho.put_location('local', 'region', null)" >/dev/null
	"$veho" bootstrap tenant dev "${audit[@]}" >/dev/null 2>>"$dir/setup.log"
	local admin dev
	admin="$("$veho" bootstrap localuser admin --platform-admin "${audit[@]}" 2>>"$dir/setup.log")"
	dev="$("$veho" bootstrap localuser dev --tenant dev --role tenant-admin "${audit[@]}" 2>>"$dir/setup.log")"
	{
		printf 'database:\n'
		for role in api worker dbos; do
			printf '  %s: {dsn_env: VEHO_DEV_%s_DATABASE_URL}\n' "$role" "$(tr '[:lower:]' '[:upper:]' <<<"$role")"
		done
	} >"$dir/database.yaml"
	cat >"$dir/veho.yaml" <<YAML
# veho in the development mode (test/dev/dev.sh): never for production
mode: development
node: {id: dev, region: local}
$(cat "$dir/database.yaml")
secrets: {unwrap_key: "file:$dir/unwrap.key"}
audit: {sink: stderr}
drivers: [{name: file, settings: {roots: ["$dir/data"]}}]
metrics: {listen: "off"}
api:
  listen: "127.0.0.1:$port"
  tls: {cert_file: "$dir/server.crt", key_file: "$dir/server.key"}
ui: {enabled: true, external_origin: "$url"}
YAML
	rm -f "$dir/database.yaml"
	: >"$dir/.prepared"
	(
		umask 077
		printf 'export VEHO_DEV_%s_DATABASE_URL=%q\n' \
			API "$(pg_dsn api "$PG_API" "$pg_port" veho "$dir/ca.crt")" \
			WORKER "$(pg_dsn worker "$PG_WORKER" "$pg_port" veho "$dir/ca.crt")" \
			DBOS "$(pg_dsn dbos "$PG_DBOS" "$pg_port" veho "$dir/ca.crt")" >"$dir/veho.env"
	)
	cat <<EOF

The local users, whose passwords are shown only now:
  admin  $admin   (platform administrator: tenants, local users)
  dev    $dev   (administrator of the tenant "dev")
EOF
}

up() {
	command -v "$container" >/dev/null || {
		echo "dev.sh: $container is not installed (CONTAINER=podman chooses Podman)" >&2
		exit 1
	}
	mkdir -p "$dir/bin"
	echo "Building veho" >&2
	(cd "$repo" && go build -o "$dir/bin/veho" ./cmd/veho)
	if [[ -f "$dir/.prepared" ]]; then
		pg_up
		env_load
		"$dir/bin/veho" migrate >/dev/null
	elif [[ -f "$marker" ]]; then
		echo "dev.sh: an earlier first \"up\" failed (see $dir/setup.log): run dev.sh reset, then up" >&2
		exit 1
	else
		first
	fi
	local pid=""
	if pid="$(node_pid)"; then
		echo "The node runs (pid $pid): restarting it on the new build" >&2
		stop_node
	fi
	# shellcheck source=/dev/null
	(source "$dir/veho.env" && exec setsid "$dir/bin/veho" serve --config "$dir/veho.yaml" >>"$dir/veho.log" 2>&1 </dev/null) &
	# setsid forks when it leads its process group: the node's own pid
	local _
	pid=""
	for _ in $(seq 50); do
		pid="$(pgrep -n -f -x -- "$dir/bin/veho serve --config $dir/veho.yaml")" && break
		sleep 0.1
	done
	[[ -n "$pid" ]] || {
		echo "dev.sh: the node did not start; the end of $dir/veho.log:" >&2
		tail -20 "$dir/veho.log" >&2
		exit 1
	}
	echo "$pid" >"$dir/veho.pid"
	for _ in $(seq 60); do
		if curl -sf --cacert "$dir/ca.crt" "$url/readyz" >/dev/null; then
			cat <<EOF

veho runs at $url (the Web UI at $url/ui/)
  CA:   $dir/ca.crt (trust it in the browser, or accept the warning)
  log:  $dir/veho.log
  CLI:  export VEHO_API_URL=$url VEHO_CA_FILE=$dir/ca.crt; $dir/bin/veho auth login
  file endpoints: roots under $dir/data
EOF
			return 0
		fi
		node_pid >/dev/null || break
		sleep 1
	done
	echo "dev.sh: the node did not become ready; the end of $dir/veho.log:" >&2
	tail -20 "$dir/veho.log" >&2
	exit 1
}

stop_node() {
	local pid
	pid="$(node_pid)" || return 0
	kill "$pid"
	for _ in $(seq 40); do
		kill -0 "$pid" 2>/dev/null || return 0
		sleep 1
	done
	kill -9 "$pid" 2>/dev/null || true
}

down() {
	stop_node
	rm -f "$dir/veho.pid"
	"$container" stop "$name" >/dev/null 2>&1 || true
	echo "Stopped; the data stay in $dir and the volume $volume" >&2
}

reset() {
	if [[ -e "$dir" && ! -f "$marker" ]]; then
		echo "dev.sh: $dir was not made by dev.sh: not removed" >&2
		exit 1
	fi
	if [[ "${VEHO_DEV_YES:-}" != yes ]]; then
		read -r -p "Remove the node, the database and $dir for good? Type yes: " answer
		[[ "$answer" == yes ]] || exit 1
	fi
	stop_node
	"$container" rm -f "$name" >/dev/null 2>&1 || true
	"$container" volume rm "$volume" >/dev/null 2>&1 || true
	rm -rf -- "$dir"
	echo "Removed" >&2
}

status() {
	local pg node
	pg="$("$container" container inspect -f '{{.State.Status}}' "$name" 2>/dev/null || echo absent)"
	if pid="$(node_pid)"; then
		node="running (pid $pid)"
		curl -sf --cacert "$dir/ca.crt" "$url/readyz" >/dev/null && node+=", ready at $url" || node+=", not ready"
	else
		node=stopped
	fi
	printf 'directory:  %s%s\nPostgreSQL: %s\nveho:       %s\n' "$dir" "$([[ -f "$marker" ]] || echo ' (absent)')" "$pg" "$node"
}

case "$cmd" in
up) up ;;
down) down ;;
reset) reset ;;
status) status ;;
*) usage ;;
esac
