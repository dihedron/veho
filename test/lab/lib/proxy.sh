# shellcheck shell=bash
# The proxy node (.specs/veho-proxy.md §7): Squid on proxy-a, in region a,
# with a second interface on the bridge "outside", and its own dnsmasq that
# alone resolves s3.outside.veho.lab; a Garage on out-s3, behind nginx with a
# certificate of the lab CA for that name, on "outside" only. The regions
# have no route to "outside" (table inet veho_outside of the lab VM), and
# their DNS does not know the name: the veho nodes reach it only through
# Squid. Optional: "lab.sh proxy up" adds it, "lab.sh proxy down" removes it.

PROXY=proxy-a
OUTSIDE=out-s3
OUTSIDE_NAME=s3.outside.veho.lab
OUTSIDE_S3_IP=10.70.0.20
PROXY_PORT=3128

proxy_up() {
	section "Proxy (Squid) and the outside S3"
	s3_secret "$OUTSIDE-rpc" 32 >/dev/null
	s3_secret "$OUTSIDE-admin" 32 >/dev/null
	[[ -s "$LAB_STATE_DIR/passwords/$OUTSIDE-access" ]] || (umask 077 && printf 'GK%s\n' "$(openssl rand -hex 12)" >"$LAB_STATE_DIR/passwords/$OUTSIDE-access")
	[[ -s "$LAB_STATE_DIR/passwords/$OUTSIDE-secret" ]] || (umask 077 && openssl rand -hex 32 >"$LAB_STATE_DIR/passwords/$OUTSIDE-secret")
	pki_issue "$OUTSIDE" "DNS:$OUTSIDE_NAME"
	addons_course proxy up
	info "Squid on $(inner_ip "$PROXY"):$PROXY_PORT; $OUTSIDE_NAME ($OUTSIDE_S3_IP) only through it"
	info "redeploy the nodes to give them the proxy: lab.sh nodes deploy"
}

proxy_down() {
	addons_course proxy down
	rm -f "$LAB_STATE_DIR/passwords/$OUTSIDE"-*
	info "proxy and outside S3 removed"
}

# proxy_settings: the s3 driver's proxy, for the nodes' configuration,
# when the node is up (lib/nodes.sh).
proxy_settings() {
	inner_running "$PROXY" || return 0
	printf ', proxy: {url: "http://%s:%s", hosts: [%s]}' "$(inner_ip "$PROXY")" "$PROXY_PORT" "$OUTSIDE_NAME"
}

# proxy_requests: how many CONNECTs Squid has logged.
proxy_requests() { inner_exec "$PROXY" sh -c 'grep -c CONNECT /var/log/squid/access.log || true'; }

# proxy_env: the tests' environment, when the node is up.
proxy_env() {
	inner_running "$PROXY" || return 0
	printf 'export VEHO_TEST_OUTSIDE_ENDPOINT=%q\n' "https://$OUTSIDE_NAME"
	printf 'export VEHO_TEST_OUTSIDE_IP_ENDPOINT=%q\n' "https://$OUTSIDE_S3_IP"
	printf 'export VEHO_TEST_OUTSIDE_ACCESS_KEY=%q\n' "$(cat "$LAB_STATE_DIR/passwords/$OUTSIDE-access")"
	printf 'export VEHO_TEST_OUTSIDE_SECRET_KEY=%q\n' "$(cat "$LAB_STATE_DIR/passwords/$OUTSIDE-secret")"
}
