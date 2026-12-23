# shellcheck shell=bash
# The baseline of the lab, and stopping and starting it, through the courses
# (.specs/veho-lab-courses.md §3): the baseline is a snapshot of each inner
# container, taken stopped. The checks before a snapshot stay here; the WAN is
# applied again on start.

SNAPSHOT=baseline

# inner_names: the inner instances of the baseline (the veho nodes are not in
# it), sorted, space separated.
inner_names() { inner list -c n -f csv 2>/dev/null | grep -v '^veho-' | sort | tr '\n' ' ' | sed 's/ $//'; }

# has_snapshot: true when the lab has its baseline: snapshots of the inner
# containers (courses/snapshot.star).
has_snapshot() { vm_running lxd && inner query "/1.0/instances/db-b/snapshots/$SNAPSHOT" >/dev/null 2>&1; }

lab_snapshot() {
	section "Snapshot"
	local names tables
	[[ -z "$(env_get '.nodes // ""')" ]] || die "the veho nodes are not part of the baseline: run lab.sh nodes down first"
	# the baseline's database is empty: a reset must not bring back an old schema
	tables="$(db_superuser -d veho -tAc "select count(*) from pg_tables where schemaname not in ('pg_catalog', 'information_schema')")" ||
		die "cannot count the tables of the database veho"
	[[ "$tables" == 0 ]] || die "the database veho has $tables tables: recreate it empty before the snapshot"
	names="$(inner_names)"
	lab_course snapshot.star
	env_set .snapshot_at "$(jq -n --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '$at')"
	env_set .snapshot_instances "$(jq -n --arg s "$names" '$s')"
	info "inner containers: snapshot $SNAPSHOT taken"
	lab_start
}

lab_reset() {
	section "Reset"
	lab_course reset.star
	info "inner containers: restored to $SNAPSHOT"
	env_set .wan '{}'
	env_set .nodes '""'
	env_set .kek '""'
	env_set .keycloak '""'
	env_set .ldap '""'
	lab_start
}

# lab_stop stops the inner instances, then the lab VM, cleanly.
lab_stop() {
	lab_course stop.star
	info "lab stopped"
}

# lab_start boots the lab VM with the settings' size, starts the inner
# instances, waits until every server answers, and applies the WAN.
lab_start() {
	lab_course start.star
	wan_restore
	info "lab started"
}
