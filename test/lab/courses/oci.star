"""The OCI registries (.specs/veho-oci.md §7): zot on zot-a and CNCF
distribution on dist-c, each with htpasswd authentication (the user veho) and
a certificate of the lab CA, published on the lab VM's address. cosign, which
the tests run on the host, is lab.sh's."""

load("@op//cmd", "cmd")
load("@op//file", "file")
load("@op//http", "http")
load("@op//local", "local")
load("@op//lxd", "lxd")
load("@op//pkg", "pkg")
load("@op//service", "service")
load("//courses/settings.star", "CA", "container", "ct_host", "publish", "vm_ip")

ZOT = "zot-a"
DIST = "dist-c"

def oci(p, nl, il, vm, state):
    if state == "down":
        for n in [ZOT, DIST]:
            lxd.instance(nl, name = n, state = "absent")
        return
    join([spawn(registry, p, nl, il, vm, n) for n in [ZOT, DIST]])

def registry(p, nl, il, vm, name):
    port = p.zot_port if name == ZOT else p.dist_port
    container(nl, p, name, p.oci_memory, devices = {"registry": publish(p, name, port, 443)})
    h = ct_host(il, p, vm, name)
    pkg.package(h, name = "apache2-utils", update_cache = True, _become = True)
    for d in ["/etc/registry", "/var/lib/registry", "/var/cache/veho-lab"]:
        file.directory(h, path = d, mode = "0755", _become = True)
    file.copy(h, src = ".state/pki/%s.crt" % name, dest = "/etc/registry/tls.crt", mode = "0644", _become = True)
    file.copy(h, src = ".state/pki/%s.key" % name, dest = "/etc/registry/tls.key", mode = "0600", _become = True)
    cmd.ensure(h, src = "templates/htpasswd.sh", secret_env = {"PW": secret("file:.state/passwords/%s-veho" % name)}, _become = True)
    if name == ZOT:
        changes = [
            file.download(h, url = "https://github.com/project-zot/zot/releases/download/v%s/zot-linux-amd64" % p.zot_version,
                          sha256 = p.zot_sha256, dest = "/usr/local/bin/zot", mode = "0755", _become = True),
            file.content(h, path = "/etc/registry/config.json", mode = "0644", _become = True, data = local.read(src = "templates/zot.json").out.content),
        ]
        run = "/usr/local/bin/zot serve /etc/registry/config.json"
    else:
        archive = "/var/cache/veho-lab/registry_%s_linux_amd64.tar.gz" % p.dist_version
        opt = "/opt/registry-" + p.dist_version
        file.download(h, url = "https://github.com/distribution/distribution/releases/download/v%s/registry_%s_linux_amd64.tar.gz" % (p.dist_version, p.dist_version),
                      sha256 = p.dist_sha256, dest = archive, mode = "0600", _become = True)
        changes = [
            file.unpack(h, host_src = archive, dest = opt, creates = opt + "/registry", _become = True),
            file.link(h, path = "/usr/local/bin/registry", target = opt + "/registry", force = True, _become = True),
            file.content(h, path = "/etc/registry/config.yml", mode = "0644", _become = True, data = local.read(src = "templates/distribution.yml").out.content),
        ]
        run = "/usr/local/bin/registry serve /etc/registry/config.yml"
    changes.append(file.content(h, path = "/etc/systemd/system/registry.service", mode = "0644", _become = True,
                                data = template.render(local.read(src = "templates/registry.service").out.content, exec = run)))
    service.service(h, name = "registry", state = "started", enabled = True, daemon_reload = True, _become = True)
    if any([c.changed for c in changes]):
        service.restart(h, name = "registry", _become = True)
    retry(lambda: http.get(url = "https://%s:%d/v2/" % (vm_ip(p), port), ca = CA, ok_codes = [200, 401]), attempts = 30, delay = "2s")
