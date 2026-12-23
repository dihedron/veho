# shellcheck shell=bash
# OpenLDAP (.specs/veho-deployment-modes.md §6): the directory people sign in
# to by password, on ldap-b, slapd from Ubuntu's archive, serving ldaps:// with
# a certificate of the lab CA, published on the lab VM's address so that the
# nodes and the host's tests see one URL. Its tree, dc=veho,dc=lab, has the
# service account cn=veho,ou=services (it searches), the people alice, bob
# and carol (ou=people), and the groups storage-admins (alice) and auditors
# (alice, bob) (ou=groups); the passwords are in the state directory.
# Optional: "lab.sh ldap up" adds it and gives the nodes api.ldap (the
# directory "dir") and the Web UI at their next deploy; "lab.sh ldap down"
# removes it.

LDAP=ldap-b
LDAP_BASE=dc=veho,dc=lab
LDAP_USERS=(alice bob carol)

# ldap_url: the directory's URL, the same for the nodes and the host.
ldap_url() { printf 'ldaps://%s:%s' "$(lxd_ip)" "$LAB_LDAP_PORT"; }

ldap_up() {
	section "OpenLDAP"
	local u
	for u in admin veho "${LDAP_USERS[@]}"; do password "ldap-$u" >/dev/null; done
	pki_issue "$LDAP" "DNS:$LDAP.veho.lab,IP:$(lxd_ip),IP:$(inner_ip "$LDAP")"
	addons_course ldap up
	env_set .ldap '"up"'
	info "OpenLDAP on $(ldap_url) (people ${LDAP_USERS[*]}); lab.sh nodes deploy gives the nodes api.ldap"
}

ldap_down() {
	addons_course ldap down
	local u
	for u in admin veho "${LDAP_USERS[@]}"; do rm -f "$LAB_STATE_DIR/passwords/ldap-$u"; done
	env_set .ldap '""'
	info "$LDAP removed; lab.sh nodes deploy takes api.ldap off the nodes"
}

# ldap_on: OpenLDAP is part of the lab (the nodes get api.ldap).
ldap_on() { [[ "$(env_get '.ldap // ""')" == up ]]; }

# ldap_node_conf: the api.ldap entry of a node's configuration (under api:).
ldap_node_conf() {
	ldap_on || return 0
	printf '  ldap: [{name: dir, url: "%s", ca_file: /etc/veho/tls/ca.crt, bind_dn: "cn=veho,ou=services,%s", bind_password_file: /etc/veho/ldap-dir.secret, user_base: "ou=people,%s", user_filter: "(&(objectClass=inetOrgPerson)(uid={username}))", group_base: "ou=groups,%s"}]\n' \
		"$(ldap_url)" "$LDAP_BASE" "$LDAP_BASE" "$LDAP_BASE"
}

# ldap_node_secret NAME: the service account's password on NAME, veho's only.
ldap_node_secret() {
	if ldap_on; then
		password ldap-veho | inner_write "$1" /etc/veho/ldap-dir.secret 0600
		inner_exec "$1" chown veho:veho /etc/veho/ldap-dir.secret
	else
		inner_exec "$1" rm -f /etc/veho/ldap-dir.secret
	fi
}

# ldap_env: the tests' environment, when OpenLDAP is up.
ldap_env() {
	ldap_on && inner_running "$LDAP" || return 0
	printf 'export VEHO_TEST_LAB_LDAP_URL=%q\n' "$(ldap_url)"
	printf 'export VEHO_TEST_LAB_LDAP_BASE=%q\n' "$LDAP_BASE"
	printf 'export VEHO_TEST_LAB_LDAP_ADMIN_PASSWORD=%q\n' "$(password ldap-admin)"
	local u
	for u in "${LDAP_USERS[@]}"; do
		printf 'export VEHO_TEST_LAB_LDAP_%s=%q\n' "${u^^}" "$(password "ldap-$u")"
	done
}
