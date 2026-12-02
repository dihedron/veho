# shellcheck shell=bash
# PostgreSQL in a container, with TLS (veho connects only with
# sslmode=verify-full) and the roles, database and schemas of
# packaging/postgres/roles.sql. Sourced by test/ci/postgres.sh (CI's
# database) and test/dev/dev.sh (the development mode,
# .specs/veho-deployment-modes.md §7); each passes its own name, port and
# directory, so neither touches the other's.
#
# CONTAINER chooses the engine: docker (the default) or podman.

container="${CONTAINER:-docker}"

# pg_tls DIR DAYS: a CA of its own in DIR, and a server certificate for
# localhost, which veho's API may use too; kept when they exist.
pg_tls() {
	local dir="$1" days="$2"
	[[ -s "$dir/server.crt" ]] && return 0
	(
		umask 077
		openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days "$days" -subj "/CN=veho test CA" \
			-keyout "$dir/ca.key" -out "$dir/ca.crt" 2>/dev/null
		openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=localhost" \
			-keyout "$dir/server.key" -out "$dir/server.csr" 2>/dev/null
		openssl x509 -req -in "$dir/server.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -days "$days" \
			-extfile <(printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n') \
			-out "$dir/server.crt" 2>/dev/null
	)
	chmod 0644 "$dir/ca.crt" "$dir/server.crt"
	# the postgres user of the image (uid 999) gets its own copy of the key
	chmod 0600 "$dir/server.key"
}

# pg_run NAME PORT DIR IMAGE [VOLUME]: a new container on 127.0.0.1:PORT
# with DIR's certificate; with VOLUME, its data live in that named volume and
# survive the container. It waits until PostgreSQL answers.
pg_run() {
	local name="$1" port="$2" dir="$3" image="$4" volume="${5:-}" data=()
	[[ -n "$volume" ]] && data=(-v "$volume:/var/lib/postgresql/data")
	"$container" rm -f "$name" >/dev/null 2>&1 || true
	"$container" run -d --name "$name" -p "127.0.0.1:$port:5432" "${data[@]}" \
		-e POSTGRES_PASSWORD="$(openssl rand -hex 16)" \
		-v "$dir/server.crt:/tls/server.crt:ro" -v "$dir/server.key:/tls/server.key.in:ro" \
		--entrypoint sh "$image" -c 'install -o postgres -m 0600 /tls/server.key.in /tmp/server.key &&
			exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tls/server.crt -c ssl_key_file=/tmp/server.key \
				-c max_connections=300' >/dev/null
	pg_wait "$name"
}

# pg_wait NAME: until the container's PostgreSQL answers, for a minute.
pg_wait() {
	local name="$1"
	for _ in $(seq 60); do
		"$container" exec "$name" pg_isready -q -U postgres -h localhost && return 0
		sleep 1
	done
	"$container" logs "$name" >&2
	return 1
}

# pg_roles NAME ROLES_SQL DIR: veho's roles and database, with new random
# passwords, which DIR/passwords.sh keeps (mode 0600) as PG_MIGRATOR,
# PG_DBOS, PG_API and PG_WORKER.
pg_roles() {
	local name="$1" sql="$2" dir="$3" migrator dbos api worker
	migrator="$(openssl rand -hex 16)" dbos="$(openssl rand -hex 16)" api="$(openssl rand -hex 16)" worker="$(openssl rand -hex 16)"
	"$container" exec -i "$name" psql -X -q -U postgres -h localhost -d postgres -v ON_ERROR_STOP=1 \
		-v migrator_password="$migrator" -v dbos_password="$dbos" -v api_password="$api" -v worker_password="$worker" \
		-f - <"$sql" >&2
	(
		umask 077
		printf 'PG_MIGRATOR=%q\nPG_DBOS=%q\nPG_API=%q\nPG_WORKER=%q\n' "$migrator" "$dbos" "$api" "$worker" >"$dir/passwords.sh"
	)
}

# pg_database NAME ROLES_SQL DB: one more database, for the roles that exist.
pg_database() {
	"$container" exec -i "$1" psql -X -q -U postgres -h localhost -d postgres -v ON_ERROR_STOP=1 \
		-v dbname="$3" -v database_only=1 -f - <"$2" >&2
}

# pg_dsn ROLE PASSWORD PORT DB CA: a DSN of veho_ROLE.
pg_dsn() {
	printf 'postgres://veho_%s:%s@localhost:%s/%s?sslmode=verify-full&sslrootcert=%s' "$1" "$2" "$3" "$4" "$5"
}
