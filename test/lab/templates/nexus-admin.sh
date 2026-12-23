# check: the admin's first password, which Nexus writes to a file, is
# replaced with the lab's (ADMIN).
check() {
	! test -f /opt/sonatype-work/nexus3/admin.password
}

apply() {
	first=$(cat /opt/sonatype-work/nexus3/admin.password)
	printf 'user = "admin:%s"\ndata-binary = "%s"\n' "$first" "$ADMIN" |
		curl -fsS -K - -X PUT -H 'Content-Type: text/plain' http://127.0.0.1:8081/service/rest/v1/security/users/admin/change-password
	rm -f /opt/sonatype-work/nexus3/admin.password
}
