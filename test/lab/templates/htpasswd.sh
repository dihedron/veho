# check: the registry's htpasswd has the user veho with the password PW.
check() {
	printf %s "$PW" | htpasswd -vi /etc/registry/htpasswd veho 2>/dev/null
}

apply() {
	printf %s "$PW" | htpasswd -iBc /etc/registry/htpasswd veho 2>/dev/null
}
