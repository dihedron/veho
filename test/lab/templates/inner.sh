# check: the inner LXD is initialized, listens on HTTPS and trusts the
# courses' client certificate. $1: the preseed, $2: the certificate.
check() {
	[ -n "$(lxc config get core.https_address 2>/dev/null)" ] || return 1
	fp=$(openssl x509 -in "$2" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr 'A-F' 'a-f')
	lxc config trust list -f csv | grep -q "$(printf %.12s "$fp")"
}

apply() {
	[ -n "$(lxc config get core.https_address 2>/dev/null)" ] || lxd init --preseed <"$1"
	lxc config trust add "$2"
}
