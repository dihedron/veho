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
		inner_create "$name" "$LAB_OCI_MEMORY"
		inner_start "$name"
		inner_wait "$name"
		inner_exec "$name" sh -c 'export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1; command -v htpasswd >/dev/null || { apt-get update -q && apt-get install -y -q apache2-utils; } >/dev/null'
		pki_issue "$name" "DNS:$name.veho.lab,IP:$(lxd_ip),IP:$(inner_ip "$name")"
		inner_exec "$name" install -d -m 0755 /etc/registry /var/lib/registry
		inner_push "$LAB_STATE_DIR/pki/$name.crt" "$name" /etc/registry/tls.crt 0644
		inner_push "$LAB_STATE_DIR/pki/$name.key" "$name" /etc/registry/tls.key 0600
		printf '%s' "$(password "$name-veho")" | inner_exec "$name" htpasswd -iBc /etc/registry/htpasswd veho 2>/dev/null
	done
	oci_zot
	oci_dist
	install -m 0755 "$(fetch "https://github.com/sigstore/cosign/releases/download/v$LAB_COSIGN_VERSION/cosign-linux-amd64" "$LAB_COSIGN_SHA256")" "$LAB_STATE_DIR/bin/cosign"
	inner_proxy "$ZOT" zot "$LAB_ZOT_PORT" 443
	inner_proxy "$DIST" dist "$LAB_DIST_PORT" 443
	info "zot on https://$(lxd_ip):$LAB_ZOT_PORT, distribution on https://$(lxd_ip):$LAB_DIST_PORT (user veho)"
}

oci_zot() {
	inner_exec "$ZOT" systemctl stop registry 2>/dev/null || true # its binary replaced, again
	inner_push "$(fetch "https://github.com/project-zot/zot/releases/download/v$LAB_ZOT_VERSION/zot-linux-amd64" "$LAB_ZOT_SHA256")" "$ZOT" /usr/local/bin/zot 0755
	inner_write "$ZOT" /etc/registry/config.json 0644 <<'JSON'
{
	"distSpecVersion": "1.1.1",
	"storage": {"rootDirectory": "/var/lib/registry", "gc": true},
	"http": {
		"address": "0.0.0.0", "port": "443",
		"tls": {"cert": "/etc/registry/tls.crt", "key": "/etc/registry/tls.key"},
		"auth": {"htpasswd": {"path": "/etc/registry/htpasswd"}}
	},
	"log": {"level": "info"}
}
JSON
	oci_unit "$ZOT" "/usr/local/bin/zot serve /etc/registry/config.json"
}

oci_dist() {
	local tgz
	tgz="$(fetch "https://github.com/distribution/distribution/releases/download/v$LAB_DIST_VERSION/registry_${LAB_DIST_VERSION}_linux_amd64.tar.gz" "$LAB_DIST_SHA256")"
	inner_exec "$DIST" systemctl stop registry 2>/dev/null || true
	inner_push "$tgz" "$DIST" /root/registry.tar.gz 0600
	inner_exec "$DIST" sh -c 'tar -xzf /root/registry.tar.gz -C /usr/local/bin registry && rm /root/registry.tar.gz'
	inner_write "$DIST" /etc/registry/config.yml 0644 <<'YAML'
version: 0.1
storage:
  filesystem: {rootdirectory: /var/lib/registry}
  delete: {enabled: true}
http:
  addr: ":443"
  tls: {certificate: /etc/registry/tls.crt, key: /etc/registry/tls.key}
auth:
  htpasswd: {realm: veho-lab, path: /etc/registry/htpasswd}
YAML
	oci_unit "$DIST" "/usr/local/bin/registry serve /etc/registry/config.yml"
}

# oci_unit NAME COMMAND: the registry's service, started, and its TLS port
# answering.
oci_unit() {
	inner_write "$1" /etc/systemd/system/registry.service 0644 <<UNIT
[Unit]
Description=OCI registry (veho lab)
After=network.target

[Service]
ExecStart=$2
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT
	inner_exec "$1" systemctl daemon-reload
	inner_exec "$1" systemctl enable --now registry >/dev/null 2>&1
	inner_exec "$1" systemctl restart registry
	local i
	for i in $(seq 1 30); do
		inner_exec "$1" sh -c 'curl -sk -o /dev/null https://127.0.0.1/v2/' 2>/dev/null && return
		sleep 2
	done
	die "the registry on $1 does not answer (lab.sh logs $1 registry)"
}

oci_down() {
	local name
	for name in "$ZOT" "$DIST"; do
		inner_exists "$name" || continue
		inner delete "$name" --force >/dev/null
		rm -f "$LAB_STATE_DIR/passwords/$name-veho"
		info "$name removed"
	done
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
