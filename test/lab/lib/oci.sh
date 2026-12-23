# shellcheck shell=bash
# The OCI registries (.specs/veho-oci.md §7): zot on zot-a (region a, with
# the Referrers API) and CNCF distribution on dist-c (region c, without it:
# the fallback tags), each a release binary checked by its SHA-256, serving
# TLS with a certificate of the lab CA, a user veho (htpasswd, bcrypt), and
# published on the lab VM's address. Optional: "lab.sh oci up" adds them,
# "lab.sh oci down" removes them.

ZOT=zot-a
DIST=dist-c

oci_up() {
	section "OCI registries (zot $LAB_ZOT_VERSION, distribution $LAB_DIST_VERSION)"
	local name
	for name in "$ZOT" "$DIST"; do
		password "$name-veho" >/dev/null
		pki_issue "$name" "DNS:$name.veho.lab,IP:$(lxd_ip),IP:$(inner_ip "$name")"
	done
	addons_course oci up
	mkdir -p "$LAB_STATE_DIR/bin"
	install -m 0755 "$(fetch "https://github.com/sigstore/cosign/releases/download/v$LAB_COSIGN_VERSION/cosign-linux-amd64" "$LAB_COSIGN_SHA256")" "$LAB_STATE_DIR/bin/cosign"
	info "zot on https://$(lxd_ip):$LAB_ZOT_PORT, distribution on https://$(lxd_ip):$LAB_DIST_PORT (user veho)"
}

oci_down() {
	addons_course oci down
	rm -f "$LAB_STATE_DIR/passwords/$ZOT-veho" "$LAB_STATE_DIR/passwords/$DIST-veho"
	info "$ZOT and $DIST removed"
}

# oci_env: the tests' environment, when the registries are up: their
# addresses inside the lab (for the nodes) and on the lab VM (for the host).
oci_env() {
	inner_running "$ZOT" || return 0
	printf 'export VEHO_TEST_ZOT_URL=%q\n' "https://$(inner_ip "$ZOT")"
	printf 'export VEHO_TEST_ZOT_HOST=%q\n' "$(lxd_ip):$LAB_ZOT_PORT"
	printf 'export VEHO_TEST_ZOT_PASSWORD=%q\n' "$(password "$ZOT-veho")"
	printf 'export VEHO_TEST_DIST_URL=%q\n' "https://$(inner_ip "$DIST")"
	printf 'export VEHO_TEST_DIST_HOST=%q\n' "$(lxd_ip):$LAB_DIST_PORT"
	printf 'export VEHO_TEST_DIST_PASSWORD=%q\n' "$(password "$DIST-veho")"
	printf 'export VEHO_TEST_OCI_CA=%q\n' "$LAB_STATE_DIR/pki/ca.crt"
	printf 'export VEHO_TEST_COSIGN=%q\n' "$LAB_STATE_DIR/bin/cosign"
}
