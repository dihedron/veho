# shellcheck shell=bash
# The lab's courses (.specs/veho-lab-courses.md): what they need that a
# course cannot make (random values, keys, the PKI, files outside the
# project), and how lab.sh runs them.

# courses_state makes what the courses read from the state directory: the
# SSH key, the client certificate of the inner LXD, the passwords and the
# Garage keys, the certificates of the database members, and the files of
# the repository they install. Each is made once.
courses_state() {
	local x name dir="$LAB_STATE_DIR"
	mkdir -p "$dir/stage" && chmod 0700 "$dir"
	# LXD makes a pool in a directory that exists and is empty
	[[ -z "$LAB_STORAGE_SOURCE" || "$LAB_STORAGE_DRIVER" != dir ]] || lxc storage show "$LAB_STORAGE_POOL" >/dev/null 2>&1 || mkdir -p "$LAB_STORAGE_SOURCE"
	[[ -f "$dir/id_ed25519" ]] || ssh-keygen -q -t ed25519 -N '' -C veho-lab -f "$dir/id_ed25519"
	: >"$dir/known_hosts"
	if [[ ! -f "$dir/inner-client.crt" ]]; then
		openssl req -x509 -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 3650 \
			-keyout "$dir/inner-client.key" -out "$dir/inner-client.crt" -subj "/CN=veho-lab courses" 2>/dev/null
		chmod 0600 "$dir/inner-client.key"
	fi
	for name in postgres replicator veho_migrator veho_dbos veho_api veho_worker; do password "$name" >/dev/null; done
	for x in "${REGIONS[@]}"; do
		name="s3-$x"
		s3_secret "$name-rpc" 32 >/dev/null
		s3_secret "$name-admin" 32 >/dev/null
		# the key veho-lab, which the course imports: Garage's formats
		[[ -s "$dir/passwords/$name-access" ]] || (umask 077 && printf 'GK%s\n' "$(openssl rand -hex 12)" >"$dir/passwords/$name-access")
		[[ -s "$dir/passwords/$name-secret" ]] || (umask 077 && openssl rand -hex 32 >"$dir/passwords/$name-secret")
		pki_issue "db-$x" "$(db_sans "db-$x")"
	done
	cp "$REPO_DIR/packaging/postgres/roles.sql" "$dir/stage/roles.sql"
}

# lab_course COURSE [ARGS]: one of the lab's courses, with the settings of
# lab.env, by LAB_SIDEREAL.
lab_course() {
	local course="$1"
	shift
	(cd "$LAB_DIR" && "$LAB_SIDEREAL" course apply -o human "courses/$course" \
		-p project="$LAB_PROJECT" -p network="$LAB_NETWORK" -p subnet="$(prefix24 "$LAB_SUBNET")" \
		-p pool="$LAB_STORAGE_POOL" -p pool_driver="$LAB_STORAGE_DRIVER" -p pool_size="$LAB_STORAGE_SIZE" \
		-p storage="$LAB_STORAGE_SOURCE" -p image="$LAB_IMAGE" \
		-p cpus="$LAB_LXD_CPUS" -p memory="$LAB_LXD_MEMORY" -p disk="$LAB_LXD_DISK" -p lxd_host="$LAB_LXD_HOST" \
		-p inner_channel="$LAB_INNER_LXD_CHANNEL" -p inner_port="$LAB_INNER_LXD_PORT" -p region_prefix="$LAB_REGION_PREFIX" \
		-p db_memory="$LAB_DB_MEMORY" -p s3_memory="$LAB_S3_MEMORY" \
		-p pg_port_base="$LAB_PG_PORT_BASE" -p patroni_port_base="$LAB_PATRONI_PORT_BASE" -p s3_port_base="$LAB_S3_PORT_BASE" \
		-p etcd_version="$LAB_ETCD_VERSION" -p pg_major="$LAB_PG_MAJOR" -p patroni_version="$LAB_PATRONI_VERSION" \
		-p pgdg_fingerprint="$LAB_PGDG_KEY_FINGERPRINT" -p garage_version="$LAB_GARAGE_VERSION" -p garage_sha256="$LAB_GARAGE_SHA256" \
		-p etcd_heartbeat="$LAB_ETCD_HEARTBEAT" -p etcd_election="$LAB_ETCD_ELECTION" \
		-p patroni_ttl="$LAB_PATRONI_TTL" -p patroni_loop_wait="$LAB_PATRONI_LOOP_WAIT" -p patroni_retry_timeout="$LAB_PATRONI_RETRY_TIMEOUT" \
		"$@") || die "course $course failed"
}

# addons_course ADDON STATE: courses/addons.star with the add-ons' settings.
addons_course() {
	lab_course addons.star -p addon="$1" -p state="$2" -p api_port_base="$LAB_API_PORT_BASE" \
		-p nexus_version="$LAB_NEXUS_VERSION" -p nexus_sha256="$LAB_NEXUS_SHA256" -p nexus_memory="$LAB_NEXUS_MEMORY" -p nexus_port="$LAB_NEXUS_PORT" \
		-p zot_version="$LAB_ZOT_VERSION" -p zot_sha256="$LAB_ZOT_SHA256" -p dist_version="$LAB_DIST_VERSION" -p dist_sha256="$LAB_DIST_SHA256" \
		-p oci_memory="$LAB_OCI_MEMORY" -p zot_port="$LAB_ZOT_PORT" -p dist_port="$LAB_DIST_PORT" \
		-p kc_version="$LAB_KC_VERSION" -p kc_sha256="$LAB_KC_SHA256" -p kc_memory="$LAB_KC_MEMORY" -p kc_port="$LAB_KC_PORT" \
		-p ldap_memory="$LAB_LDAP_MEMORY" -p ldap_port="$LAB_LDAP_PORT" -p proxy_memory="$LAB_PROXY_MEMORY"
}
