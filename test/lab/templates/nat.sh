# check: the regions' traffic that leaves the lab VM is masqueraded
# (.specs/veho-lab.md §3); the bridges do not NAT, so that the WAN sees the
# regions' addresses. $1: the regions' /16.
check() {
	nft list chain ip veho_nat postrouting 2>/dev/null | grep -q "ip saddr $1 masquerade"
}

apply() {
	uplink=$(ip -4 route show default | awk '{print $5; exit}')
	nft delete table ip veho_nat 2>/dev/null || true
	nft add table ip veho_nat
	nft add chain ip veho_nat postrouting '{ type nat hook postrouting priority srcnat; policy accept; }'
	nft add rule ip veho_nat postrouting oifname "$uplink" ip saddr "$1" masquerade
}
