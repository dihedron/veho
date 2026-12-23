# shellcheck shell=bash
# The veho nodes of lab L3 (.specs/veho-lab-l3.md §2): veho-X1 and veho-X2 in
# each region, under the shipped systemd unit, and the fault-injecting proxy
# in front of each region's Garage. The nodes are not in the baseline
# snapshot: "nodes up" builds them, "nodes down" removes them.

FAULT_CONTROL=127.0.0.1:3911

# node_names: veho-a1 veho-a2 veho-b1 ... veho-c2.
node_names() {
	local x
	for x in "${REGIONS[@]}"; do printf 'veho-%s1 veho-%s2 ' "$x" "$x"; done
}

# node_check NAME: dies unless NAME is one of the nodes.
node_check() { [[ " $(node_names) " == *" ${1:-} "* ]] || die "no node \"${1:-}\": veho-a1 to veho-c2"; }

# node_port NAME: the port of NAME's API on the lab VM's address: base + 2 x
# (region - 1) + index, so veho-a1 is 8441 and veho-c2 8446.
node_port() { echo $((LAB_API_PORT_BASE + 2 * ($(region_num "${1:5:1}") - 1) + ${1:6:1})); }

# node_dsn ROLE: a node's DSN of veho_ROLE, over the three members' region
# addresses: the node's database traffic crosses the WAN.
node_dsn() {
	local x hosts=""
	for x in "${REGIONS[@]}"; do hosts+="${hosts:+,}$(inner_ip "db-$x"):5432"; done
	db_dsn "$1" "$hosts" /etc/veho/tls/ca.crt
}

# unwrap_key: the lab's unwrap key, 32 random bytes, created once.
unwrap_key() {
	local file="$LAB_STATE_DIR/unwrap.key"
	[[ -f "$file" ]] || (umask 077 && openssl rand 32 >"$file")
	echo "$file"
}

cmd_nodes() {
	require_lab
	case "${1:-}" in
	up) nodes_up ;;
	down) nodes_down ;;
	deploy)
		shift
		nodes_deploy "$@"
		;;
	*) die "usage: lab.sh nodes up|down|deploy" ;;
	esac
}

# nodes_up creates the six containers and everything a node needs except the
# binary, which "nodes deploy" installs (courses/nodes.star).
nodes_up() {
	section "veho nodes"
	local name
	for name in $(node_names); do
		pki_issue "$name" "DNS:$name.veho.lab,IP:$(inner_ip "$name"),IP:$(lxd_ip)"
	done
	unwrap_key >/dev/null
	nodes_stage
	nodes_course up
	env_set .nodes "$(jq -n --arg s "$(node_names)" '$s')"
	info "nodes up: lab.sh nodes deploy builds veho and starts them"
}

# nodes_stage copies the repository's files the nodes get into the state
# directory, where the course reads them.
nodes_stage() {
	mkdir -p "$LAB_STATE_DIR/stage"
	cp "$REPO_DIR/packaging/postinstall.sh" "$LAB_STATE_DIR/stage/postinstall.sh"
	cp "$REPO_DIR/packaging/veho.service" "$LAB_STATE_DIR/stage/veho.service"
	cp "$REPO_DIR/packaging/apparmor/veho" "$LAB_STATE_DIR/stage/apparmor-veho"
}

# nodes_course ACTION [ARGS]: courses/nodes.star with the nodes' settings.
nodes_course() {
	local action="$1"
	shift
	lab_course nodes.star -p action="$action" -p veho_memory="$LAB_VEHO_MEMORY" -p api_port_base="$LAB_API_PORT_BASE" \
		-p fault_port_base="$LAB_FAULT_PORT_BASE" -p kc_port="$LAB_KC_PORT" -p ldap_port="$LAB_LDAP_PORT" \
		-p forward="$([[ "${LAB_FORWARD:-on}" == off ]] && echo false || echo true)" "$@"
}

# nodes_down removes the nodes; the course removes only those with the lab's
# owner key.
nodes_down() {
	section "veho nodes"
	nodes_course down
	env_set .nodes '""'
}

# nodes_deploy builds veho and the fault proxy, prepares the database
# (schema, topology, KEK) and restarts the nodes one at a time.
nodes_deploy() {
	section "Deploy"
	[[ "$(env_get '.nodes // ""')" == "$(node_names)" ]] || die "no nodes: run lab.sh nodes up"
	local bin="$LAB_STATE_DIR/bin" wf="" binary targets=()
	while (($#)); do
		case "$1" in
		--workflow-version) wf="${2:?--workflow-version: a version}" && shift 2 ;;
		*) node_check "$1" && targets+=("$1") && shift ;;
		esac
	done
	((${#targets[@]})) || read -r -a targets <<<"$(node_names)"
	mkdir -p "$bin"
	make -C "$REPO_DIR" compile >"$LAB_STATE_DIR/build.log" 2>&1 || die "make compile failed: see $LAB_STATE_DIR/build.log"
	cp "$REPO_DIR/dist/veho_linux_amd64_v1/veho" "$bin/veho"
	cp "$REPO_DIR/dist/veho-plugin-s3_linux_amd64_v1/veho-plugin-s3" "$bin/veho-plugin-s3"
	cp "$REPO_DIR/dist/veho-plugin-oci_linux_amd64_v1/veho-plugin-oci" "$bin/veho-plugin-oci"
	binary="$bin/veho"
	if [[ -n "$wf" ]]; then
		# AC-20: a build whose workflows DBOS takes for another version
		binary="$bin/veho-wf$wf"
		(cd "$REPO_DIR" && CGO_ENABLED=0 go build -trimpath -ldflags "-X github.com/dihedron/veho/internal/engine.WorkflowVersion=$wf" \
			-o "$binary" ./cmd/veho) || die "cannot build veho with workflow version $wf"
	fi
	(cd "$REPO_DIR" && CGO_ENABLED=0 go build -trimpath -o "$bin/faultproxy" ./test/lab/faultproxy) || die "cannot build the fault proxy"
	info "built $("$bin/veho" version | tr -s '\n' ' ')${wf:+, workflow version $wf}"
	nodes_stage
	nodes_database
	nodes_course deploy -p targets="$(printf '%s\n' "${targets[@]}" | jq -Rsc 'split("\n") | map(select(. != ""))')" \
		-p binary="${binary##*/}"
	info "nodes deployed: ${targets[*]}"
}

# nodes_database migrates the schema, creates the regions of the topology and
# initializes the KEK with the lab's unwrap key, again when the integration
# tests (which use their own key) have replaced it.
nodes_database() {
	local veho="$LAB_STATE_DIR/bin/veho" x current
	export VEHO_MIGRATOR_DATABASE_URL
	VEHO_MIGRATOR_DATABASE_URL="$(db_dsn migrator)"
	"$veho" migrate >/dev/null || die "veho migrate failed"
	for x in "${REGIONS[@]}"; do
		db_psql -qtAc "select veho.put_location('region-$x', 'region', null)" >/dev/null
	done
	current="$(db_psql -tAc "select coalesce(md5(string_agg(wrapped::text, ',' order by version)), '') from veho.kek")"
	if [[ -z "$current" || "$current" != "$(env_get '.kek // ""')" ]]; then
		db_psql -qc "update veho.endpoints set credential_ref = null where credential_ref like 'db://%'" \
			-c "delete from veho.secrets" -c "delete from veho.ui_sessions" -c "delete from veho.ui_keys" -c "delete from veho.kek" >/dev/null
		"$veho" kek init --unwrap-key "file:$(unwrap_key)" --audit-sink stderr 2>/dev/null || die "veho kek init failed"
		env_set .kek "$(jq -n --arg v "$(db_psql -tAc "select md5(string_agg(wrapped::text, ',' order by version)) from veho.kek")" '$v')"
		info "KEK initialized with the lab's unwrap key (secrets and Web UI sessions cleared)"
	fi
}

# node_wait NAME: waits until NAME's API answers /readyz through its
# published port, verifying the lab CA.
node_wait() {
	for _ in $(seq 1 60); do
		curl -fsS --cacert "$LAB_STATE_DIR/pki/ca.crt" "https://$(lxd_ip):$(node_port "$1")/readyz" >/dev/null 2>&1 && return
		sleep 2
	done
	die "$1 is not ready (lab.sh logs $1 veho)"
}

# node_unblock NAME: removes the drop-in of "node kill --stay-down".
node_unblock() {
	inner_exec "$1" sh -c 'if [ -e /run/systemd/system/veho.service.d/stay-down.conf ]; then rm -f /run/systemd/system/veho.service.d/stay-down.conf && systemctl daemon-reload; fi'
}

cmd_node() {
	require_lab
	local verb="${1:-}" name="${2:-}"
	node_check "$name"
	case "$verb" in
	start)
		node_unblock "$name"
		inner_exec "$name" systemctl start veho
		node_wait "$name"
		;;
	stop) inner_exec "$name" systemctl stop veho ;;
	restart)
		node_unblock "$name"
		inner_exec "$name" systemctl restart veho
		node_wait "$name"
		;;
	kill)
		if [[ "${3:-}" == --stay-down ]]; then
			inner_exec "$name" sh -c 'mkdir -p /run/systemd/system/veho.service.d && printf "[Service]\nRestart=no\n" >/run/systemd/system/veho.service.d/stay-down.conf && systemctl daemon-reload'
		fi
		inner_exec "$name" systemctl kill --kill-whom=main --signal=SIGKILL veho
		;;
	pause) inner_exec "$name" systemctl kill --kill-whom=main --signal=SIGSTOP veho ;;
	resume) inner_exec "$name" systemctl kill --kill-whom=main --signal=SIGCONT veho ;;
	*) die "usage: lab.sh node start|stop|restart|kill [--stay-down]|pause|resume NAME" ;;
	esac
}

cmd_db() {
	require_lab
	local verb="${1:-}" x="${2:-}"
	if [[ "$verb" == profile ]]; then
		db_profile "$x" # a round trip in ms, or the lab's defaults
		return
	fi
	region_check "$x"
	case "$verb" in
	kill) inner stop "db-$x" --force ;;
	start)
		inner_start "db-$x"
		inner_wait "db-$x"
		db_rejoin "db-$x"
		;;
	*) die "usage: lab.sh db kill|start X | profile [RTT_MS]" ;;
	esac
}

# db_rejoin NAME: waits until a restarted member streams on the leader's
# timeline, or leads; a former primary killed with WAL the others never
# received diverges, and Patroni does not always rewind it (found by the
# soak), so after two minutes it is reinitialized from the leader.
db_rejoin() {
	local name="$1" ok
	# 2 minutes an attempt by default; a slow or lossy WAN (the AC-24
	# campaign) makes pg_rewind and a base backup take longer
	for attempt in 1 2; do
		for _ in $(seq 1 $((${LAB_DB_REJOIN_WAIT:-120} / 5))); do
			ok="$(db_members | jq -r --arg m "$name" '(map(select(.Role == "Leader"))[0].TL) as $tl
				| map(select(.Member == $m and (.Role == "Leader" or (.State == "streaming" and .TL == $tl)))) | length')"
			[[ "$ok" == 1 ]] && return 0
			sleep 5
		done
		((attempt == 1)) || break
		warn "$name does not stream on the leader's timeline: reinitializing it"
		db_patronictl reinit veho "$name" --force >/dev/null
	done
	die "$name did not rejoin the cluster"
}

# cmd_fault X MODE [ARGS]: sets, shows or clears the fault of region X's
# proxy (.specs/veho-lab-l3.md §2.2).
cmd_fault() {
	require_lab
	local x="${1:-}" mode="${2:-}" json
	region_check "$x"
	shift 2 || true
	local code=0 for="" count=0 delay="" bucket=""
	case "$mode" in
	status) code="${1:?status: CODE}" && shift ;;
	delay) delay="${1:?delay: DURATION}" && shift ;;
	corrupt) count=1 ;;
	clear)
		inner_exec "s3-$x" curl -fsS -X DELETE "http://$FAULT_CONTROL/fault"
		return
		;;
	show)
		inner_exec "s3-$x" curl -fsS "http://$FAULT_CONTROL/fault"
		return
		;;
	*) die "usage: lab.sh fault X status CODE [--for D] | corrupt [--count N] | delay D | clear | show [--bucket B]" ;;
	esac
	while (($#)); do
		case "$1" in
		--for) for="$2" && shift 2 ;;
		--count) count="$2" && shift 2 ;;
		--bucket) bucket="$2" && shift 2 ;;
		*) die "fault: unknown option $1" ;;
		esac
	done
	json="$(jq -cn --arg mode "$mode" --argjson code "$code" --arg for "$for" --argjson count "$count" \
		--arg delay "$delay" --arg bucket "$bucket" \
		'{mode: $mode, code: $code, for: $for, count: $count, delay: $delay, bucket: $bucket}
		| with_entries(select(.value != "" and .value != 0))')"
	inner_exec "s3-$x" curl -fsS -X POST -H 'Content-Type: application/json' --data "$json" "http://$FAULT_CONTROL/fault"
}

# nodes_env: the nodes' environment of the acceptance tests, when deployed.
nodes_env() {
	[[ -n "$(env_get '.nodes // ""')" && -x "$LAB_STATE_DIR/bin/veho" ]] || return 0
	local name list=""
	for name in $(node_names); do list+="${list:+ }$name=$(lxd_ip):$(node_port "$name")"; done
	printf 'export VEHO_TEST_LAB_NODES=%q\n' "$list"
	printf 'export VEHO_TEST_LAB_CA=%q\n' "$LAB_STATE_DIR/pki/ca.crt"
	printf 'export VEHO_TEST_LAB_VEHO=%q\n' "$LAB_STATE_DIR/bin/veho"
}

# cmd_acceptance [-run R] [--no-deploy]: the daytime acceptance suite
# (.specs/veho-lab-l3.md §4), after a deploy, with the WAN at fiber1.
cmd_acceptance() {
	require_lab
	local args=() deploy=1
	while (($#)); do
		case "$1" in
		-run) args+=(-run "$2") && shift 2 ;;
		--no-deploy) deploy=0 && shift ;;
		*) die "acceptance: unknown option $1" ;;
		esac
	done
	if ((deploy)); then nodes_deploy; else nodes_start; fi
	wan_set fiber1 >/dev/null
	eval "$(cmd_env)"
	cd "$REPO_DIR" || die "cannot enter $REPO_DIR"
	go test -count=1 -p 1 -v -timeout 90m -tags acceptance "${args[@]}" ./test/acceptance
}

# nodes_stop stops veho on the nodes, if any: the integration tests share the
# database with them, and the nodes would adopt and repair the tests' jobs and
# take the housekeeping lock.
nodes_stop() {
	[[ -n "$(env_get '.nodes // ""')" ]] || return 0
	local name
	for name in $(node_names); do inner_exec "$name" systemctl stop veho 2>/dev/null || true; done
	info "veho nodes stopped for the integration tests (lab.sh acceptance starts them again)"
}

# nodes_start starts veho on the nodes and waits until they answer; the
# KEK first, which the integration tests replace with their own.
nodes_start() {
	local name
	nodes_database
	for name in $(node_names); do
		node_unblock "$name"
		inner_exec "$name" systemctl start veho
	done
	for name in $(node_names); do node_wait "$name"; done
}
