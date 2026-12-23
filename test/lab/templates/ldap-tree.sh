# check: the tree of the lab's directory: the service account veho, the
# people alice, bob and carol, the groups storage-admins and auditors. The
# passwords come in the environment (ADMIN, VEHO, ALICE, BOB, CAROL). $1: the base.
check() {
	ldapsearch -Q -Y EXTERNAL -H ldapi:/// -b "ou=people,$1" -s base >/dev/null 2>&1
}

apply() {
	b=$1
	printf %s "$ADMIN" >/root/admin.pw
	trap 'rm -f /root/admin.pw' EXIT
	{
		printf 'dn: ou=people,%s\nobjectClass: organizationalUnit\nou: people\n\n' "$b"
		printf 'dn: ou=groups,%s\nobjectClass: organizationalUnit\nou: groups\n\n' "$b"
		printf 'dn: ou=services,%s\nobjectClass: organizationalUnit\nou: services\n\n' "$b"
		printf 'dn: cn=veho,ou=services,%s\nobjectClass: organizationalRole\nobjectClass: simpleSecurityObject\ncn: veho\nuserPassword: %s\n\n' "$b" "$VEHO"
		for u in alice bob carol; do
			case $u in alice) pw=$ALICE ;; bob) pw=$BOB ;; carol) pw=$CAROL ;; esac
			printf 'dn: uid=%s,ou=people,%s\nobjectClass: inetOrgPerson\nuid: %s\ncn: %s\nsn: Lab\nmail: %s@veho.lab\nuserPassword: %s\n\n' "$u" "$b" "$u" "$u" "$u" "$pw"
		done
		printf 'dn: cn=storage-admins,ou=groups,%s\nobjectClass: groupOfNames\ncn: storage-admins\nmember: uid=alice,ou=people,%s\n\n' "$b" "$b"
		printf 'dn: cn=auditors,ou=groups,%s\nobjectClass: groupOfNames\ncn: auditors\nmember: uid=alice,ou=people,%s\nmember: uid=bob,ou=people,%s\n' "$b" "$b" "$b"
	} | ldapadd -x -H ldapi:/// -D "cn=admin,$b" -y /root/admin.pw >/dev/null
}
