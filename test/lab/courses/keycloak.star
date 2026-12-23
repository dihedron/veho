"""Keycloak, the lab's OIDC issuer (.specs/veho-deployment-modes.md): on kc-a,
the realm veho imported at the first start, with the Web UI's client and the
users alice, bob, carol and root, each with a password and a TOTP; published on
the lab VM's address."""

load("@op//file", "file")
load("@op//http", "http")
load("@op//local", "local")
load("@op//lxd", "lxd")
load("@op//pkg", "pkg")
load("@op//service", "service")
load("@op//user", "user")
load("//courses/settings.star", "CA", "REGIONS", "container", "ct_host", "publish", "vm_ip")

KC = "kc-a"
USERS = {
    "alice": "a11ce000-0000-4000-8000-000000000001",
    "bob": "b0b00000-0000-4000-8000-000000000002",
    "carol": "ca401000-0000-4000-8000-000000000003",
    "root": "f0000000-0000-4000-8000-000000000004",
}

def pw(name):
    return secret("file:.state/passwords/" + name)

def keycloak(p, nl, il, vm, state):
    if state == "down":
        lxd.instance(nl, name = KC, state = "absent")
        return
    container(nl, p, KC, p.kc_memory, devices = {"keycloak": publish(p, KC, p.kc_port, 8443, nat = False)})
    h = ct_host(il, p, vm, KC)
    pkg.package(h, name = "openjdk-21-jre-headless", update_cache = True, _become = True)
    user.user(h, name = "keycloak", system = True, home = "/opt/keycloak", shell = "/usr/sbin/nologin", create_home = False, _become = True)
    file.directory(h, path = "/opt/keycloak", owner = "keycloak", group = "keycloak", mode = "0755", _become = True)
    file.directory(h, path = "/var/cache/veho-lab", mode = "0755", _become = True)
    archive = "/var/cache/veho-lab/keycloak-%s.tar.gz" % p.kc_version
    file.download(h, url = "https://github.com/keycloak/keycloak/releases/download/%s/keycloak-%s.tar.gz" % (p.kc_version, p.kc_version),
                  sha256 = p.kc_sha256, dest = archive, mode = "0644", _become = True)
    # unpacked as keycloak: its build at start writes into /opt/keycloak
    file.unpack(h, host_src = archive, dest = "/opt/keycloak", creates = "/opt/keycloak/bin/kc.sh", strip = 1, _become = "keycloak")
    file.directory(h, path = "/etc/keycloak", owner = "keycloak", group = "keycloak", mode = "0750", _become = True)
    for d in ["/opt/keycloak/data", "/opt/keycloak/data/import"]:
        file.directory(h, path = d, mode = "0750", _become = "keycloak")
    file.copy(h, src = ".state/pki/%s.crt" % KC, dest = "/etc/keycloak/tls.crt", mode = "0644", _become = True)
    file.copy(h, src = ".state/pki/%s.key" % KC, dest = "/etc/keycloak/tls.key", mode = "0600", owner = "keycloak", _become = True)
    # the lab CA, for the back-channel logout to veho's TLS
    file.copy(h, src = CA, dest = "/etc/keycloak/ca.crt", mode = "0644", _become = True)
    realm_file = file.content(h, path = "/opt/keycloak/data/import/veho.json", mode = "0600", owner = "keycloak", _become = True,
                              secret_data = realm(p))
    env = file.content(h, path = "/etc/keycloak/keycloak.env", mode = "0600", _become = True,
                       secret_data = template.render("KC_BOOTSTRAP_ADMIN_USERNAME=admin\nKC_BOOTSTRAP_ADMIN_PASSWORD={{.pw}}\n", pw = pw("kc-admin")))
    unit = file.content(h, path = "/etc/systemd/system/keycloak.service", mode = "0644", _become = True,
                        data = template.render(local.read(src = "templates/keycloak.service").out.content,
                                               hostname = "https://%s:%d" % (vm_ip(p), p.kc_port)))
    if realm_file.changed or env.changed or unit.changed:
        # the realm is imported at the first start only: a new one replaces it
        service.service(h, name = "keycloak", state = "stopped", daemon_reload = True, _become = True)
        file.absent(h, path = "/opt/keycloak/data/h2", recurse = True, _become = True)
    service.service(h, name = "keycloak", state = "started", enabled = True, daemon_reload = True, _become = True)
    issuer = "https://%s:%d/realms/veho" % (vm_ip(p), p.kc_port)
    retry(lambda: http.get(url = issuer + "/.well-known/openid-configuration", ca = CA), attempts = 90, delay = "2s")

def realm(p):
    """The realm, with the lab's addresses, the UI client's secret and the
    users, as a secret. The back-channel logout goes to veho-b1: any node
    serves it, and kc-a cannot reach the NAT-published ports of region a's
    nodes (a hairpin)."""
    origins = ["https://%s:%d" % (vm_ip(p), p.api_port_base + 2 * r + i) for r in range(len(REGIONS)) for i in (1, 2)]
    r = json.decode(local.read(src = "keycloak/realm.json").out.content)
    for c in r["clients"]:
        if c["clientId"] == "veho-web":
            c["secret"] = "{{.web}}"
            c["redirectUris"] = [o + "/ui/callback/lab" for o in origins]
            c["attributes"]["post.logout.redirect.uris"] = "##".join([o + "/ui/login" for o in origins])
            c["attributes"]["backchannel.logout.url"] = origins[2] + "/ui/backchannel-logout/lab"
    r["users"] = [{
        "id": uid, "username": u, "enabled": True, "realmRoles": ["default-roles-veho"], "emailVerified": True,
        "email": u + "@veho.lab", "firstName": u, "lastName": "Lab",
        "credentials": [
            {"type": "password", "value": "{{.pw_%s}}" % u, "temporary": False},
            {"type": "otp", "userLabel": "lab", "secretData": json.encode({"value": "{{.otp_%s}}" % u}),
             "credentialData": json.encode({"subType": "totp", "digits": 6, "counter": 0, "period": 30, "algorithm": "HmacSHA1"})},
        ],
    } for u, uid in sorted(USERS.items())]
    data = {"web": pw("kc-veho-web")}
    for u in USERS:
        data["pw_" + u] = pw("kc-" + u)
        data["otp_" + u] = pw("kc-%s-totp" % u)
    return template.render(json.encode(r), **data)
