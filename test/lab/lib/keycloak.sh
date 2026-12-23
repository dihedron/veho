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
	local user
	for user in admin veho-web; do password "kc-$user" >/dev/null; done
	for user in "${!KC_USERS[@]}"; do password "kc-$user" >/dev/null && password "kc-$user-totp" >/dev/null; done
	pki_issue "$KC" "DNS:$KC.veho.lab,IP:$(lxd_ip),IP:$(inner_ip "$KC")"
	addons_course keycloak up
	env_set .keycloak '"up"'
	info "Keycloak on $(kc_issuer) (users ${!KC_USERS[*]}); lab.sh nodes deploy gives the nodes the Web UI"
}

keycloak_down() {
	addons_course keycloak down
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
