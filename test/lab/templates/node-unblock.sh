# check: no drop-in of "lab.sh node kill --stay-down" keeps veho down
check() {
	[ ! -e /run/systemd/system/veho.service.d/stay-down.conf ]
}

apply() {
	rm -f /run/systemd/system/veho.service.d/stay-down.conf
	systemctl daemon-reload
}
