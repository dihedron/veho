# check: the lab VM forwards nothing between the bridge "outside" and the
# regions: only Squid, on both, reaches it.
check() {
	nft list chain inet veho_outside forward 2>/dev/null | grep -q 'iifname "outside" drop' &&
		nft list chain inet veho_outside forward 2>/dev/null | grep -q 'oifname "outside" drop'
}

apply() {
	nft delete table inet veho_outside 2>/dev/null || true
	nft add table inet veho_outside
	nft add chain inet veho_outside forward '{ type filter hook forward priority -20; policy accept; }'
	nft add rule inet veho_outside forward iifname outside drop
	nft add rule inet veho_outside forward oifname outside drop
}
