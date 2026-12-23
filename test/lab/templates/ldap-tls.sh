# check: slapd serves TLS with the lab's certificate, and ldaps://
cfg() { ldapsearch -Q -LLL -Y EXTERNAL -H ldapi:/// -b cn=config -s base "$1" 2>/dev/null; }

check() {
	cfg olcTLSCertificateFile | grep -q /etc/ldap/tls/server.crt &&
		grep -q '^SLAPD_SERVICES="ldap:/// ldaps:/// ldapi:///"' /etc/default/slapd &&
		ss -ltn | grep -q ':636 '
}

apply() {
	ldapmodify -Q -Y EXTERNAL -H ldapi:/// >/dev/null <<'LDIF'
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
	sed -i 's|^SLAPD_SERVICES=.*|SLAPD_SERVICES="ldap:/// ldaps:/// ldapi:///"|' /etc/default/slapd
	systemctl restart slapd
	sleep 1
}
