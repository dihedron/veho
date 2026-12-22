# check: no isolation of the bridge "outside" (lab.sh proxy up) is left in
# the lab VM's firewall
check() {
	! nft list table inet veho_outside >/dev/null 2>&1
}

apply() {
	nft delete table inet veho_outside
}
