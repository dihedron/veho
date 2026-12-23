"""OpenLDAP (.specs/veho-deployment-modes.md §6): the directory people sign in
to by password, on ldap-b, slapd from Ubuntu's archive, serving ldaps:// with a
certificate of the lab CA, published on the lab VM's address. Its tree,
dc=veho,dc=lab: the service account cn=veho,ou=services, the people alice,
bob and carol, the groups storage-admins (alice) and auditors (alice, bob)."""

load("@op//cmd", "cmd")
load("@op//file", "file")
load("@op//lxd", "lxd")
load("@op//pkg", "pkg")
load("@op//service", "service")
load("//courses/settings.star", "CA", "container", "ct_host", "publish", "vm_ip")

LDAP = "ldap-b"
BASE = "dc=veho,dc=lab"

def pw(name):
    return secret("file:.state/passwords/" + name)

def ldap(p, nl, il, vm, state):
    if state == "down":
        lxd.instance(nl, name = LDAP, state = "absent")
        return
    container(nl, p, LDAP, p.ldap_memory, devices = {"ldaps": publish(p, LDAP, p.ldap_port, 636, nat = False)})
    h = ct_host(il, p, vm, LDAP)
    cmd.ensure(h, src = "templates/slapd.sh", secret_env = {"ADMIN": pw("ldap-admin")}, _become = True)
    pkg.package(h, name = "ldap-utils", _become = True)
    file.directory(h, path = "/etc/ldap/tls", owner = "root", group = "openldap", mode = "0750", _become = True)
    file.copy(h, src = ".state/pki/%s.crt" % LDAP, dest = "/etc/ldap/tls/server.crt", mode = "0644", _become = True)
    file.copy(h, src = ".state/pki/%s.key" % LDAP, dest = "/etc/ldap/tls/server.key", mode = "0640", group = "openldap", _become = True)
    file.copy(h, src = CA, dest = "/etc/ldap/tls/ca.crt", mode = "0644", _become = True)
    cmd.ensure(h, src = "templates/ldap-tls.sh", _become = True)
    service.service(h, name = "slapd", state = "started", enabled = True, _become = True)
    cmd.ensure(h, src = "templates/ldap-tree.sh", args = [BASE], _become = True, secret_env = {
        "ADMIN": pw("ldap-admin"), "VEHO": pw("ldap-veho"), "ALICE": pw("ldap-alice"), "BOB": pw("ldap-bob"), "CAROL": pw("ldap-carol"),
    })
    # through the published port, verified with the lab CA
    file.copy(vm, src = CA, dest = "/etc/veho-lab/ca.crt", mode = "0644", _become = True)
    retry(lambda: cmd.query(vm, script = 'openssl s_client -connect "$1" -CAfile /etc/veho-lab/ca.crt -verify_return_error </dev/null 2>&1 | grep -q "Verify return code: 0"',
                            args = ["%s:%d" % (vm_ip(p), p.ldap_port)]), attempts = 30, delay = "2s")
