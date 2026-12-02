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
	inner_create "$LDAP" "$LAB_LDAP_MEMORY"
	inner_start "$LDAP"
	inner_wait "$LDAP"
	printf 'slapd slapd/password1 password %s\nslapd slapd/password2 password %s\nslapd slapd/domain string veho.lab\nslapd shared/organization string veho lab\nslapd slapd/no_configuration boolean false\nslapd slapd/purge_database boolean true\n' \
		"$(password ldap-admin)" "$(password ldap-admin)" | inner_write "$LDAP" /root/slapd.debconf 0600
	inner_exec "$LDAP" sh -c 'export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
		command -v slapd >/dev/null || { debconf-set-selections /root/slapd.debconf && apt-get update -q && apt-get install -y -q slapd ldap-utils; } >/dev/null'
	pki_issue "$LDAP" "DNS:$LDAP.veho.lab,IP:$(lxd_ip),IP:$(inner_ip "$LDAP")"
	inner_exec "$LDAP" install -d -o root -g openldap -m 0750 /etc/ldap/tls
	inner_push "$LAB_STATE_DIR/pki/$LDAP.crt" "$LDAP" /etc/ldap/tls/server.crt 0644
	inner_push "$LAB_STATE_DIR/pki/$LDAP.key" "$LDAP" /etc/ldap/tls/server.key 0640
	inner_push "$LAB_STATE_DIR/pki/ca.crt" "$LDAP" /etc/ldap/tls/ca.crt 0644
	inner_exec "$LDAP" chgrp openldap /etc/ldap/tls/server.key
	inner_exec "$LDAP" ldapmodify -Q -Y EXTERNAL -H ldapi:/// >/dev/null <<'LDIF'
dn: cn=config
changetype: modify
replace: olcTLSCACertificateFile
olcTLSCACertificateFile: /etc/ldap/tls/ca.crt
-
replace: olcTLSCertificateFile
olcTLSCertificateFile: /etc/ldap/tls/server.crt
-
replace: olcTLSCertificateKeyFile
olcTLSCertificateKeyFile: /etc/ldap/tls/server.key
LDIF
	inner_exec "$LDAP" sh -c "sed -i 's|^SLAPD_SERVICES=.*|SLAPD_SERVICES=\"ldap:/// ldaps:/// ldapi:///\"|' /etc/default/slapd && systemctl restart slapd"
	ldap_tree
	# a userspace proxy, not NAT: ldap-b's own region would get the answers
	# straight from ldap-b, past the NAT (a hairpin)
	inner config device get "$LDAP" ldaps type >/dev/null 2>&1 ||
		inner config device add "$LDAP" ldaps proxy listen="tcp:$(lxd_ip):$LAB_LDAP_PORT" connect="tcp:127.0.0.1:636" >/dev/null
	ldap_wait
	env_set .ldap '"up"'
	info "OpenLDAP on $(ldap_url) (people ${LDAP_USERS[*]}); lab.sh nodes deploy gives the nodes api.ldap"
}

# ldap_tree: the people, groups and service account, once.
ldap_tree() {
	if inner_exec "$LDAP" ldapsearch -Q -Y EXTERNAL -H ldapi:/// -b "ou=people,$LDAP_BASE" -s base >/dev/null 2>&1; then
		return
	fi
	{
		printf 'dn: ou=people,%s\nobjectClass: organizationalUnit\nou: people\n\n' "$LDAP_BASE"
		printf 'dn: ou=groups,%s\nobjectClass: organizationalUnit\nou: groups\n\n' "$LDAP_BASE"
		printf 'dn: ou=services,%s\nobjectClass: organizationalUnit\nou: services\n\n' "$LDAP_BASE"
		printf 'dn: cn=veho,ou=services,%s\nobjectClass: organizationalRole\nobjectClass: simpleSecurityObject\ncn: veho\nuserPassword: %s\n\n' "$LDAP_BASE" "$(password ldap-veho)"
		local u
		for u in "${LDAP_USERS[@]}"; do
			printf 'dn: uid=%s,ou=people,%s\nobjectClass: inetOrgPerson\nuid: %s\ncn: %s\nsn: Lab\nmail: %s@veho.lab\nuserPassword: %s\n\n' \
				"$u" "$LDAP_BASE" "$u" "$u" "$u" "$(password "ldap-$u")"
		done
		printf 'dn: cn=storage-admins,ou=groups,%s\nobjectClass: groupOfNames\ncn: storage-admins\nmember: uid=alice,ou=people,%s\n\n' "$LDAP_BASE" "$LDAP_BASE"
		printf 'dn: cn=auditors,ou=groups,%s\nobjectClass: groupOfNames\ncn: auditors\nmember: uid=alice,ou=people,%s\nmember: uid=bob,ou=people,%s\n' "$LDAP_BASE" "$LDAP_BASE" "$LDAP_BASE"
	} | inner_write "$LDAP" /root/tree.ldif 0600
	printf '%s' "$(password ldap-admin)" | inner_write "$LDAP" /root/admin.pw 0600
	inner_exec "$LDAP" ldapadd -x -H ldapi:/// -D "cn=admin,$LDAP_BASE" -y /root/admin.pw -f /root/tree.ldif >/dev/null
	inner_exec "$LDAP" rm -f /root/tree.ldif /root/admin.pw /root/slapd.debconf
}

# ldap_wait: the directory answers through the published port, over TLS
# verified with the lab CA.
ldap_wait() {
	for _ in $(seq 1 30); do
		echo | openssl s_client -connect "$(lxd_ip):$LAB_LDAP_PORT" -CAfile "$LAB_STATE_DIR/pki/ca.crt" -verify_return_error 2>/dev/null |
			grep -q 'Verify return code: 0' && return
		sleep 2
	done
	die "OpenLDAP does not answer on $(ldap_url) (lab.sh logs $LDAP slapd)"
}

ldap_down() {
	inner_exists "$LDAP" || return 0
	inner delete "$LDAP" --force >/dev/null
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
