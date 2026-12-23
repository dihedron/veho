# check: the one-node layout, the key veho-lab (made by lab.sh: its id and
# secret come in KEY_ID and KEY_SECRET) and the buckets, which the key owns.
# $1: the zone, $2...: the buckets.
g() { /usr/local/bin/garage -c /etc/garage.toml "$@"; }

check() {
	g layout show 2>/dev/null | grep -q 'Current cluster layout version: [1-9]' || return 1
	g key info veho-lab 2>/dev/null | grep -q "$KEY_ID" || return 1
	shift
	for b in "$@"; do
		g bucket info "$b" 2>/dev/null | grep -q "$KEY_ID" || return 1
	done
}

apply() {
	zone=$1
	shift
	if ! g layout show 2>/dev/null | grep -q 'Current cluster layout version: [1-9]'; then
		id=$(g node id -q | cut -d@ -f1)
		g layout assign -z "$zone" -c 20G "$id" >/dev/null
		g layout apply --version 1 >/dev/null
	fi
	g key info veho-lab >/dev/null 2>&1 || g key import --yes -n veho-lab "$KEY_ID" "$KEY_SECRET" >/dev/null
	for b in "$@"; do
		g bucket info "$b" >/dev/null 2>&1 || g bucket create "$b" >/dev/null
		g bucket allow --read --write --owner "$b" --key veho-lab >/dev/null
	done
}
