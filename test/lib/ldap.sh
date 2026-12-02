# shellcheck shell=bash
# An OpenLDAP directory in a container, with TLS (ldaps:// and StartTLS) and
# the people and groups the LDAP tests expect (.specs/veho-deployment-modes.md
# §9, SM-T2 to SM-T5). Sourced by test/ci/ldap.sh.
#
#   dc=example,dc=org
#     cn=admin               the directory's administrator (the tests modify)
#     cn=readonly            veho's service account: it searches, nothing more
#     ou=people: alice, bob (passwords alice-password, bob-password), carol
#                (disabled by the tests), and twin, also in ou=others
#     ou=groups: storage-admins (alice), auditors (alice, bob)
#
# CONTAINER chooses the engine: docker (the default) or podman.

container="${CONTAINER:-docker}"
ldap_image="${VEHO_LDAP_IMAGE:-osixia/openldap:1.5.0}"

# ldap_run NAME LDAPS_PORT LDAP_PORT DIR: DIR has ca.crt, ca.key; the
# directory's certificate for localhost goes there too. The image's own DH
# parameters stay (made at start, they would take minutes). It writes
# DIR/ldap-admin.password and DIR/ldap-readonly.password (mode 0600).
ldap_run() {
	local name="$1" ldaps="$2" plain="$3" dir="$4" admin readonly
	(
		umask 077
		openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=localhost" \
			-keyout "$dir/ldap.key" -out "$dir/ldap.csr" 2>/dev/null
		openssl x509 -req -in "$dir/ldap.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -days 2 \
			-extfile <(printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n') \
			-out "$dir/ldap.crt" 2>/dev/null
		openssl rand -hex 16 | tr -d '\n' >"$dir/ldap-admin.password"
		openssl rand -hex 16 | tr -d '\n' >"$dir/ldap-readonly.password"
	)
	admin="$(cat "$dir/ldap-admin.password")" readonly="$(cat "$dir/ldap-readonly.password")"
	"$container" rm -f "$name" >/dev/null 2>&1 || true
	# copied in, not mounted: the image takes the ownership of its certificates
	"$container" create --name "$name" -p "127.0.0.1:$ldaps:636" -p "127.0.0.1:$plain:389" \
		-e LDAP_ORGANISATION=example -e LDAP_DOMAIN=example.org -e LDAP_ADMIN_PASSWORD="$admin" \
		-e LDAP_READONLY_USER=true -e LDAP_READONLY_USER_PASSWORD="$readonly" \
		-e LDAP_TLS=true -e LDAP_TLS_CRT_FILENAME=ldap.crt -e LDAP_TLS_KEY_FILENAME=ldap.key \
		-e LDAP_TLS_CA_CRT_FILENAME=ca.crt -e LDAP_TLS_VERIFY_CLIENT=never -e LDAP_TLS_ENFORCE=false \
		"$ldap_image" >/dev/null
	local f
	for f in ldap.crt ldap.key ca.crt; do
		"$container" cp "$dir/$f" "$name:/container/service/slapd/assets/certs/$f"
	done
	"$container" start "$name" >/dev/null
	# ready once TLS is: the image configures it last
	local ready=no
	for _ in $(seq 90); do
		"$container" exec -e LDAPTLS_CACERT=/container/service/slapd/assets/certs/ca.crt "$name" \
			ldapsearch -x -H ldaps://localhost -b dc=example,dc=org -D cn=admin,dc=example,dc=org \
			-w "$admin" -s base >/dev/null 2>&1 && ready=yes && break
		sleep 1
	done
	[[ "$ready" == yes ]] || {
		"$container" logs "$name" >&2
		return 1
	}
	"$container" exec -i "$name" ldapadd -x -H ldap://localhost -D cn=admin,dc=example,dc=org -w "$admin" >/dev/null <<'LDIF'
dn: ou=people,dc=example,dc=org
objectClass: organizationalUnit
ou: people

dn: ou=others,dc=example,dc=org
objectClass: organizationalUnit
ou: others

dn: ou=groups,dc=example,dc=org
objectClass: organizationalUnit
ou: groups

dn: uid=alice,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: alice
cn: Alice
sn: A
userPassword: alice-password

dn: uid=bob,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: bob
cn: Bob
sn: B
userPassword: bob-password

dn: uid=carol,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: carol
cn: Carol
sn: C
userPassword: carol-password

dn: uid=twin,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: twin
cn: Twin
sn: T
userPassword: twin-password

dn: uid=twin,ou=others,dc=example,dc=org
objectClass: inetOrgPerson
uid: twin
cn: Twin
sn: T
userPassword: twin-password

dn: cn=storage-admins,ou=groups,dc=example,dc=org
objectClass: groupOfNames
cn: storage-admins
member: uid=alice,ou=people,dc=example,dc=org

dn: cn=auditors,ou=groups,dc=example,dc=org
objectClass: groupOfNames
cn: auditors
member: uid=alice,ou=people,dc=example,dc=org
member: uid=bob,ou=people,dc=example,dc=org
LDIF
}
