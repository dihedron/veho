# shellcheck shell=bash
# The Nexus node (.specs/veho-nexus.md §6): Sonatype Nexus Repository
# Community Edition on nexus-a, from Sonatype's archive with its own Java,
# behind nginx with a certificate of the lab CA; raw hosted repositories
# veho-raw (redeploy allowed) and veho-raw-once (refused), a user veho with
# the rights on raw repositories only, and anonymous reading. Optional:
# "lab.sh nexus up" adds it, "lab.sh nexus down" removes it, so the rest of
# the lab does not carry its memory.

NEXUS=nexus-a

nexus_up() {
	section "Nexus ($LAB_NEXUS_VERSION)"
	password nexus-admin >/dev/null && password nexus-veho >/dev/null
	pki_issue "$NEXUS" "DNS:$NEXUS.veho.lab,IP:$(lxd_ip),IP:$(inner_ip "$NEXUS")"
	addons_course nexus up
	info "Nexus published on https://$(lxd_ip):$LAB_NEXUS_PORT (user veho)"
}

nexus_down() {
	addons_course nexus down
	rm -f "$LAB_STATE_DIR/passwords/nexus-admin" "$LAB_STATE_DIR/passwords/nexus-veho"
	info "$NEXUS removed"
}

# nexus_env: the tests' environment, when the node is up.
nexus_env() {
	inner_running "$NEXUS" || return 0
	printf 'export VEHO_TEST_NEXUS_URL=%q\n' "https://$(lxd_ip):$LAB_NEXUS_PORT"
	printf 'export VEHO_TEST_NEXUS_USER=veho\n'
	printf 'export VEHO_TEST_NEXUS_PASSWORD=%q\n' "$(password nexus-veho)"
	printf 'export VEHO_TEST_NEXUS_CA=%q\n' "$LAB_STATE_DIR/pki/ca.crt"
	printf 'export VEHO_TEST_NEXUS_ALLOW=%q\n' "$(lxd_ip)/32"
}
