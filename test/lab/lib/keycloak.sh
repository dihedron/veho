# shellcheck shell=bash
# Keycloak (.specs/veho-authentication.md, step A4b): the identity provider
# people sign in with, on kc-a, from Keycloak's release archive (checked by
# its SHA-256) on Ubuntu's OpenJDK 21, serving TLS with a certificate of the
# lab CA, published on the lab VM's address so that the nodes and the host's
# tests see one issuer URL. Its realm, veho (test/lab/keycloak/realm.json),
# has the clients veho-cli and veho-web, the audience veho-api, a password
# for level 1 and a one-time code more for level 2 (step-up), and the users
# alice, bob, carol and root with fixed IDs, their passwords and their TOTP
# secrets in the state directory. Optional: "lab.sh keycloak up" adds it and
# gives the nodes api.oidc and the Web UI at their next deploy; "lab.sh
# keycloak down" removes it.

KC=kc-a
KC_REALM=veho
# the users, by name: their IDs are their OIDC subjects
declare -A KC_USERS=([alice]=a11ce000-0000-4000-8000-000000000001 [bob]=b0b00000-0000-4000-8000-000000000002
	[carol]=ca401000-0000-4000-8000-000000000003 [root]=f0000000-0000-4000-8000-000000000004)

# kc_issuer: the realm's issuer URL, the same for the nodes and the host.
kc_issuer() { printf 'https://%s:%s/realms/%s' "$(lxd_ip)" "$LAB_KC_PORT" "$KC_REALM"; }

keycloak_up() {
	section "Keycloak ($LAB_KC_VERSION)"
	inner_create "$KC" "$LAB_KC_MEMORY"
	inner_start "$KC"
	inner_wait "$KC"
	inner_exec "$KC" sh -c 'export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1; command -v java >/dev/null || { apt-get update -q && apt-get install -y -q openjdk-21-jre-headless; } >/dev/null'
	if ! inner_exec "$KC" test -x /opt/keycloak/bin/kc.sh; then
		inner_push "$(fetch "https://github.com/keycloak/keycloak/releases/download/$LAB_KC_VERSION/keycloak-$LAB_KC_VERSION.tar.gz" "$LAB_KC_SHA256")" "$KC" /root/keycloak.tar.gz 0600
		inner_exec "$KC" sh -c 'set -e
			id keycloak >/dev/null 2>&1 || useradd --system --home-dir /opt/keycloak --shell /usr/sbin/nologin keycloak
			mkdir -p /opt/keycloak && tar -xzf /root/keycloak.tar.gz -C /opt/keycloak --strip-components=1 && rm /root/keycloak.tar.gz
			chown -R keycloak:keycloak /opt/keycloak'
	fi
	pki_issue "$KC" "DNS:$KC.veho.lab,IP:$(lxd_ip),IP:$(inner_ip "$KC")"
	inner_exec "$KC" install -d -o keycloak -g keycloak -m 0750 /etc/keycloak /opt/keycloak/data /opt/keycloak/data/import
	inner_push "$LAB_STATE_DIR/pki/$KC.crt" "$KC" /etc/keycloak/tls.crt 0644
	inner_push "$LAB_STATE_DIR/pki/$KC.key" "$KC" /etc/keycloak/tls.key 0600
	# the lab CA, for the back-channel logout to veho's TLS
	inner_push "$LAB_STATE_DIR/pki/ca.crt" "$KC" /etc/keycloak/ca.crt 0644
	inner_exec "$KC" chown keycloak /etc/keycloak/tls.key
	kc_realm | inner_write "$KC" /opt/keycloak/data/import/veho.json 0600
	inner_exec "$KC" chown keycloak /opt/keycloak/data/import/veho.json
	printf 'KC_BOOTSTRAP_ADMIN_USERNAME=admin\nKC_BOOTSTRAP_ADMIN_PASSWORD=%s\n' "$(password kc-admin)" | inner_write "$KC" /etc/keycloak/keycloak.env 0600
	inner_write "$KC" /etc/systemd/system/keycloak.service 0644 <<UNIT
[Unit]
Description=Keycloak (veho lab)
After=network.target

[Service]
User=keycloak
EnvironmentFile=/etc/keycloak/keycloak.env
ExecStart=/opt/keycloak/bin/kc.sh start --db=dev-file --import-realm --hostname=https://$(lxd_ip):$LAB_KC_PORT \\
	--https-port=8443 --http-enabled=false --health-enabled=true \\
	--https-certificate-file=/etc/keycloak/tls.crt --https-certificate-key-file=/etc/keycloak/tls.key \\
	--truststore-paths=/etc/keycloak/ca.crt
Environment=JAVA_OPTS_KC_HEAP=-Xmx768m
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT
	# the realm is imported at the first start only: a new one replaces it
	inner_exec "$KC" systemctl stop keycloak 2>/dev/null || true
	inner_exec "$KC" rm -rf /opt/keycloak/data/h2
	inner_exec "$KC" systemctl daemon-reload
	inner_exec "$KC" systemctl enable --now keycloak >/dev/null 2>&1
	# a userspace proxy, not NAT: the nodes of region a, on kc-a's own bridge,
	# would get the answers straight from kc-a, past the NAT (a hairpin)
	inner config device get "$KC" keycloak type >/dev/null 2>&1 ||
		inner config device add "$KC" keycloak proxy listen="tcp:$(lxd_ip):$LAB_KC_PORT" connect="tcp:127.0.0.1:8443" >/dev/null
	kc_wait
	env_set .keycloak '"up"'
	info "Keycloak on $(kc_issuer) (users ${!KC_USERS[*]}); lab.sh nodes deploy gives the nodes the Web UI"
}

# kc_wait: the realm's discovery answers through the published port,
# verifying the lab CA.
kc_wait() {
	for _ in $(seq 1 90); do
		curl -fsS --cacert "$LAB_STATE_DIR/pki/ca.crt" "$(kc_issuer)/.well-known/openid-configuration" >/dev/null 2>&1 && return
		sleep 2
	done
	die "Keycloak does not answer on $(kc_issuer) (lab.sh logs $KC keycloak)"
}

# kc_realm: the realm, with the lab's addresses, the UI client's secret and
# the users. The back-channel logout goes to veho-b1: any node serves it,
# and kc-a cannot reach the NAT-published ports of region a's nodes (a
# hairpin).
kc_realm() {
	local origins=() name user users="[]"
	for name in $(node_names); do origins+=("https://$(lxd_ip):$(node_port "$name")"); done
	for user in "${!KC_USERS[@]}"; do
		users="$(jq --arg u "$user" --arg id "${KC_USERS[$user]}" --arg pw "$(password "kc-$user")" --arg otp "$(password "kc-$user-totp")" '. + [{
			id: $id, username: $u, enabled: true, realmRoles: ["default-roles-veho"], emailVerified: true, email: ($u + "@veho.lab"), firstName: $u, lastName: "Lab",
			credentials: [{type: "password", value: $pw, temporary: false},
				{type: "otp", userLabel: "lab", secretData: ({value: $otp} | tojson),
				 credentialData: ({subType: "totp", digits: 6, counter: 0, period: 30, algorithm: "HmacSHA1"} | tojson)}]}]' <<<"$users")"
	done
	jq --arg secret "$(password kc-veho-web)" --argjson origins "$(printf '%s\n' "${origins[@]}" | jq -R . | jq -s .)" --argjson users "$users" '
		.clients |= map(if .clientId == "veho-web" then
			.secret = $secret
			| .redirectUris = [$origins[] + "/ui/callback/lab"]
			| .attributes["post.logout.redirect.uris"] = ([$origins[] + "/ui/login"] | join("##"))
			| .attributes["backchannel.logout.url"] = $origins[2] + "/ui/backchannel-logout/lab"
			else . end)
		| .users = $users' "$REPO_DIR/test/lab/keycloak/realm.json"
}

keycloak_down() {
	inner_exists "$KC" || return 0
	inner delete "$KC" --force >/dev/null
	local user
	for user in admin veho-web "${!KC_USERS[@]}"; do rm -f "$LAB_STATE_DIR/passwords/kc-$user" "$LAB_STATE_DIR/passwords/kc-$user-totp"; done
	env_set .keycloak '""'
	info "$KC removed; lab.sh nodes deploy takes the Web UI off the nodes"
}

# kc_on: Keycloak is part of the lab (the nodes get api.oidc and the UI).
kc_on() { [[ "$(env_get '.keycloak // ""')" == up ]]; }

# kc_node_oidc: the api.oidc entry of a node's configuration (under api:),
# and kc_node_ui NAME its top-level ui section, when Keycloak is on.
kc_node_oidc() {
	kc_on || return 0
	printf '  oidc: [{name: lab, issuer: "%s", audience: veho-api, ca_file: /etc/veho/tls/ca.crt, cli_client_id: veho-cli, step_up: {acr_values: ["2"], max_age: 10m}}]\n' "$(kc_issuer)"
}

# scopes openid only: with offline_access, Keycloak moves the UI's session to
# an offline one, which its logout neither ends nor tells veho about
kc_node_ui() {
	if ! kc_on; then
		# a directory alone: the UI offers its form, no OIDC client
		ldap_on && printf 'ui: {enabled: true, external_origin: "https://%s:%s"}\n' "$(lxd_ip)" "$(node_port "$1")"
		return 0
	fi
	printf 'ui: {enabled: true, external_origin: "https://%s:%s", issuers: [{name: lab, client_id: veho-web, client_secret_file: /etc/veho/ui-lab.secret, scopes: [openid]}]}\n' \
		"$(lxd_ip)" "$(node_port "$1")"
}

# kc_node_secret NAME: the UI client's secret on NAME, veho's only.
kc_node_secret() {
	if kc_on; then
		password kc-veho-web | inner_write "$1" /etc/veho/ui-lab.secret 0600
		inner_exec "$1" chown veho:veho /etc/veho/ui-lab.secret
	else
		inner_exec "$1" rm -f /etc/veho/ui-lab.secret
	fi
}

# keycloak_env: the tests' environment, when Keycloak is up.
keycloak_env() {
	kc_on && inner_running "$KC" || return 0
	printf 'export VEHO_TEST_KC_ISSUER=%q\n' "$(kc_issuer)"
	local user
	for user in "${!KC_USERS[@]}"; do
		printf 'export VEHO_TEST_KC_%s=%q\n' "${user^^}" "${KC_USERS[$user]} $(password "kc-$user") $(password "kc-$user-totp")"
	done
	printf 'export VEHO_TEST_KC_ADMIN_PASSWORD=%q\n' "$(password kc-admin)"
}
