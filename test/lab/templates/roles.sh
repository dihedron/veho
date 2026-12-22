# check: the roles and the databases veho and veho_dev exist
# (packaging/postgres/roles.sql, staged by lab.sh). The passwords come in the
# environment. $1: roles.sql.
q() { runuser -u postgres -- psql -X -tAc "$1"; }

check() {
	[ "$(q "select 1 from pg_roles where rolname = 'veho_worker'")" = 1 ] &&
		[ "$(q "select 1 from pg_database where datname = 'veho_dev'")" = 1 ]
}

apply() {
	if [ "$(q "select 1 from pg_roles where rolname = 'veho_worker'")" != 1 ]; then
		runuser -u postgres -- psql -X -q -v migrator_password="$MIGRATOR" -v dbos_password="$DBOS" \
			-v api_password="$API" -v worker_password="$WORKER" -f "$1"
	fi
	if [ "$(q "select 1 from pg_database where datname = 'veho_dev'")" != 1 ]; then
		runuser -u postgres -- psql -X -q -v dbname=veho_dev -v database_only=1 -f "$1"
	fi
}
