"""Sonatype Nexus Repository CE (.specs/veho-nexus.md §6): on nexus-a, behind
nginx with a certificate of the lab CA, published on the lab VM's address;
the hosted repositories veho-raw, veho-raw-once, veho-maven, veho-npm and
veho-pypi, and the user veho, configured through its REST API."""

load("@op//cmd", "cmd")
load("@op//file", "file")
load("@op//http", "http")
load("@op//local", "local")
load("@op//lxd", "lxd")
load("@op//pkg", "pkg")
load("@op//service", "service")
load("@op//user", "user")
load("//courses/settings.star", "CA", "container", "ct_host", "nginx_site", "publish", "vm_ip")

NEXUS = "nexus-a"
REPOS = [("veho-raw", "raw", "allow"), ("veho-raw-once", "raw", "allow_once"), ("veho-maven", "maven2", "allow"),
         ("veho-npm", "npm", "allow_once"), ("veho-pypi", "pypi", "allow_once")]
ROLE = {"id": "veho-writer", "name": "veho-writer", "description": "veho lab: raw, maven2, npm and pypi repositories",
        "privileges": ["nx-repository-view-raw-*-*", "nx-repository-view-maven2-*-*", "nx-repository-view-npm-*-*", "nx-repository-view-pypi-*-*", "nx-search-read"],
        "roles": []}

def pw(name):
    return secret("file:.state/passwords/" + name)

def nexus(p, nl, il, vm, state):
    if state == "down":
        lxd.instance(nl, name = NEXUS, state = "absent")
        return
    container(nl, p, NEXUS, p.nexus_memory, devices = {"nexus": publish(p, NEXUS, p.nexus_port, 443)})
    h = ct_host(il, p, vm, NEXUS)
    user.user(h, name = "nexus", system = True, home = "/opt/sonatype-work", shell = "/usr/sbin/nologin", create_home = False, _become = True)
    file.directory(h, path = "/opt/sonatype-work", owner = "nexus", group = "nexus", _become = True)
    file.directory(h, path = "/var/cache/veho-lab", mode = "0755", _become = True)
    archive = "/var/cache/veho-lab/nexus-%s.tar.gz" % p.nexus_version
    file.download(h, url = "https://download.sonatype.com/nexus/3/nexus-%s-linux-x86_64.tar.gz" % p.nexus_version,
                  sha256 = p.nexus_sha256, dest = archive, mode = "0600", _become = True)
    file.unpack(h, host_src = archive, dest = "/opt/nexus", creates = "/opt/nexus/bin/nexus", strip = 1, _become = True)
    # a heap of 1 GiB (.specs/veho-nexus.md §6)
    vm_opts = [file.line(h, path = "/opt/nexus/bin/nexus.vmoptions", match = "^-Xm%s" % x, line = "-Xm%s1024m" % x, _become = True) for x in ("s", "x")]
    unit = file.content(h, path = "/etc/systemd/system/nexus.service", mode = "0644", _become = True,
                        data = local.read(src = "templates/nexus.service").out.content)
    service.service(h, name = "nexus", state = "started", enabled = True, daemon_reload = True, _become = True)
    if unit.changed or vm_opts[0].changed or vm_opts[1].changed:
        service.restart(h, name = "nexus", _become = True)

    pkg.package(h, name = "nginx", update_cache = True, _become = True)
    file.copy(h, src = ".state/pki/%s.crt" % NEXUS, dest = "/etc/nginx/nexus.crt", mode = "0644", _become = True)
    file.copy(h, src = ".state/pki/%s.key" % NEXUS, dest = "/etc/nginx/nexus.key", mode = "0600", _become = True)
    nginx_site(h, "nexus", "templates/nexus-nginx.conf")

    base = "https://%s:%d/service/rest/v1/" % (vm_ip(p), p.nexus_port)
    retry(lambda: http.get(url = base + "status", ca = CA), attempts = 100, delay = "6s")
    cmd.ensure(h, src = "templates/nexus-admin.sh", secret_env = {"ADMIN": pw("nexus-admin")}, _become = True)
    configure(base, pw("nexus-admin"))

def differs(have, want):
    """Whether have differs from want in a key of want; lists in any order, as Nexus reorders them."""
    for k, v in want.items():
        h = have.get(k)
        if type(v) == "list":
            if type(h) != "list" or sorted(h) != sorted(v):
                return True
        elif h != v:
            return True
    return False

def configure(base, admin):
    """The EULA, anonymous access, the repositories, the role and the user, each
    changed only if it differs."""
    def get(path, ok = [200]):
        return http.get(url = base + path, ca = CA, user = "admin", password = admin, ok_codes = ok).out

    def send(method, path, body = None, secret_body = None):
        args = {"url": base + path, "method": method, "ca": CA, "user": "admin", "password": admin,
                "headers": {"Content-Type": "application/json"}}
        if secret_body:
            args["secret_body"] = secret_body
        else:
            args["body"] = json.encode(body)
        http.request(**args)

    eula = json.decode(get("system/eula").body)
    if not eula.get("accepted"):
        eula["accepted"] = True
        send("POST", "system/eula", eula)
    anonymous = {"enabled": True, "userId": "anonymous", "realmName": "NexusAuthorizingRealm"}
    have = json.decode(get("security/anonymous").body)
    if differs(have, anonymous):
        send("PUT", "security/anonymous", anonymous)
    for name, format, policy in REPOS:
        if get("repositories/" + name, ok = [200, 404]).status == 200:
            continue
        repo = {"name": name, "online": True, "storage": {"blobStoreName": "default", "strictContentTypeValidation": False, "writePolicy": policy}}
        if format == "maven2":
            repo["maven"] = {"versionPolicy": "RELEASE", "layoutPolicy": "STRICT", "contentDisposition": "ATTACHMENT"}
        send("POST", "repositories/%s/hosted" % ("maven" if format == "maven2" else format), repo)
    role = get("security/roles/veho-writer", ok = [200, 404])
    if role.status == 404:
        send("POST", "security/roles", ROLE)
    elif differs(json.decode(role.body), ROLE):
        send("PUT", "security/roles/veho-writer", ROLE)
    if not json.decode(get("security/users?userId=veho").body):
        send("POST", "security/users", secret_body = template.render(json.encode(
            {"userId": "veho", "firstName": "veho", "lastName": "lab", "emailAddress": "veho@lab.invalid", "password": "{{.pw}}",
             "status": "active", "roles": ["veho-writer"]}), pw = pw("nexus-veho")))
