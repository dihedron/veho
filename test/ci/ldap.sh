#!/usr/bin/env bash
# The LDAP tests' directory without the lab: OpenLDAP in a container
# (test/lib/ldap.sh), with ldaps:// and StartTLS, and the tests' settings.
#
#   test/ci/ldap.sh up DIR     start it; DIR/ldap-env.sh has the export lines
#   test/ci/ldap.sh down DIR   remove it
#
# DIR may be test/ci/postgres.sh's: the directory's certificate is signed by
# the CA there, made when missing.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=test/lib/ldap.sh
source "$repo/test/lib/ldap.sh"
cmd="${1:-}" dir="${2:-}"
[[ -n "$dir" ]] || {
	echo "usage: ldap.sh up|down DIR" >&2
	exit 2
}
name="${VEHO_CI_LDAP_NAME:-veho-ci-ldap}"
ldaps="${VEHO_CI_LDAPS_PORT:-55636}" plain="${VEHO_CI_LDAP_PORT:-55389}"

case "$cmd" in
down)
	"$container" rm -f "$name" >/dev/null 2>&1 || true
	rm -f "$dir"/ldap*
	exit 0
	;;
up) ;;
*)
	echo "usage: ldap.sh up|down DIR" >&2
	exit 2
	;;
esac

mkdir -p "$dir"
dir="$(cd "$dir" && pwd)"
if [[ ! -s "$dir/ca.key" ]]; then
	(
		umask 077
		openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=veho test CA" \
			-keyout "$dir/ca.key" -out "$dir/ca.crt" 2>/dev/null
	)
	chmod 0644 "$dir/ca.crt"
fi
ldap_run "$name" "$ldaps" "$plain" "$dir"
{
	printf 'export VEHO_TEST_LDAP_URL=%q\n' "ldaps://localhost:$ldaps"
	printf 'export VEHO_TEST_LDAP_STARTTLS_URL=%q\n' "ldap://localhost:$plain"
	printf 'export VEHO_TEST_LDAP_CA=%q\n' "$dir/ca.crt"
	printf 'export VEHO_TEST_LDAP_BIND_DN=%q\n' "cn=readonly,dc=example,dc=org"
	printf 'export VEHO_TEST_LDAP_BIND_PASSWORD_FILE=%q\n' "$dir/ldap-readonly.password"
	printf 'export VEHO_TEST_LDAP_ADMIN_PASSWORD_FILE=%q\n' "$dir/ldap-admin.password"
} >"$dir/ldap-env.sh"
echo "OpenLDAP on ldaps://localhost:$ldaps and ldap://localhost:$plain (StartTLS); the settings in $dir/ldap-env.sh" >&2
