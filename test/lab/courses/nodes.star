"""The veho nodes of lab L3 (.specs/veho-lab-l3.md §2): veho-X1 and veho-X2
in each region, under the shipped systemd unit, and the fault-injecting
proxy in front of each region's Garage. Not in the baseline snapshot.

action = "up" makes the containers and what a node needs but its binaries;
"deploy" installs what lab.sh built into .state/bin and staged into
.state/stage, and restarts the nodes (or targets) one at a time; "down"
removes the nodes. lab.sh prepares the database between up and deploy."""

load("@op//cmd", "cmd")
load("@op//file", "file")
load("@op//http", "http")
load("@op//local", "local")
load("@op//lxd", "lxd")
load("@op//service", "service")
load("//courses/settings.star", "CA", "OWNER", "REGIONS", "cloud_init_done", "ct_host", "inner", "inner_ip", "lab_params",
     "outer", "published_port", "region_num", "vm_host", "vm_ip")

PARAMS = lab_params(
    action = param.string(default = "up"),
    targets = param.list(of = "string", default = []),  # some nodes; empty: all
    veho_memory = param.string(default = "1536MiB"),
    api_port_base = param.int(default = 8440),
    fault_port_base = param.int(default = 9010),
    kc_port = param.int(default = 9446),
    ldap_port = param.int(default = 9447),
    forward = param.bool(default = True),
    binary = param.string(default = "veho"),  # in .state/bin: another build, such as veho-wf2
)

NODES = ["veho-%s%d" % (x, i) for x in REGIONS for i in (1, 2)]

def main(ctx):
    p = ctx.params
    for t in p.targets:
        if t not in NODES:
            fail("no node %s: %s" % (t, ", ".join(NODES)))
    # the nodes carry the owner key, so that down removes only them
    nl = inner_owned(p)
    if p.action == "down":
        join([spawn(lambda n: lxd.instance(nl, name = n, state = "absent"), n) for n in NODES])
        return
    lp = outer(p)
    vm = vm_host(lp, p)
    il = inner(p)
    if p.action == "up":
        key = local.read(src = ".state/id_ed25519.pub").out.content.strip()
        join([spawn(container, nl, p, key, n) for n in NODES])
        join([spawn(configure, p, ct_host(il, p, vm, n)) for n in NODES])
    elif p.action == "deploy":
        join([spawn(fault, il, p, ct_host(il, p, vm, "s3-" + x)) for x in REGIONS])
        running = [i["name"] for i in json.decode(lxd.query(il, path = "/1.0/instances?recursion=1").out.json) if i["status"] == "Running"]
        addons = struct(
            kc = "https://%s:%d/realms/veho" % (vm_ip(p), p.kc_port) if "kc-a" in running else "",
            ldap = "ldaps://%s:%d" % (vm_ip(p), p.ldap_port) if "ldap-b" in running else "",
            proxy = "http://%s:3128" % inner_ip(p, "proxy-a") if "proxy-a" in running else "",
        )
        for n in (p.targets or NODES):
            deploy(p, ct_host(il, p, vm, n), addons)
    else:
        fail("action = %r: up, deploy or down" % p.action)

def inner_owned(p):
    return lxd.connect(url = "https://%s:8443" % vm_ip(p), owner = OWNER,
                       client_cert = secret("file:.state/inner-client.crt"),
                       client_key = secret("file:.state/inner-client.key"),
                       server_cert = secret("file:.state/inner-server.crt"))

def node_port(p, name):
    """veho-a1 8441 ... veho-c2 8446."""
    return p.api_port_base + 2 * (region_num(name[5]) - 1) + int(name[6])

def container(nl, p, key, name):
    x = name[5]
    lxd.instance(nl, name = name, image = p.image, state = "running", profiles = ["region-" + x],
        config = {
            "limits.memory": p.veho_memory,
            "boot.autostart": "true",
            "cloud-init.user-data": template.render(local.read(src = "templates/ct-user-data.yaml").out.content, key = key, nocluster = False),
        },
        devices = {
            "eth0": {"type": "nic", "network": "region-" + x, "name": "eth0", "ipv4.address": inner_ip(p, name)},
            "api": {"type": "proxy", "nat": "true", "listen": "tcp:%s:%d" % (vm_ip(p), node_port(p, name)), "connect": "tcp:%s:8443" % inner_ip(p, name)},
        })
    cloud_init_done(nl, name)

def configure(p, h):
    """The user and directories (the package's postinstall), the TLS files, the
    database environment and the unwrap key as a systemd credential."""
    name = h.name
    file.copy(h, src = ".state/stage/postinstall.sh", dest = "/root/postinstall.sh", mode = "0700", _become = True)
    cmd.ensure(h, check = "getent passwd veho >/dev/null && test -d /etc/veho", script = "/root/postinstall.sh", _become = True)
    file.directory(h, path = "/etc/veho/tls", owner = "root", group = "veho", mode = "0750", _become = True)
    file.copy(h, src = CA, dest = "/etc/veho/tls/ca.crt", mode = "0644", _become = True)
    file.copy(h, src = ".state/pki/%s.crt" % name, dest = "/etc/veho/tls/server.crt", mode = "0644", _become = True)
    file.copy(h, src = ".state/pki/%s.key" % name, dest = "/etc/veho/tls/server.key", mode = "0640", group = "veho", _become = True)
    file.copy(h, src = ".state/unwrap.key", dest = "/etc/veho/unwrap.key", mode = "0600", _become = True)
    hosts = ",".join(["%s:5432" % inner_ip(p, "db-" + y) for y in REGIONS])
    file.content(h, path = "/etc/veho/veho.env", mode = "0640", group = "veho", _become = True,
        secret_data = template.render(local.read(src = "templates/veho.env").out.content, hosts = hosts,
            api = secret("file:.state/passwords/veho_api"), worker = secret("file:.state/passwords/veho_worker"),
            dbos = secret("file:.state/passwords/veho_dbos")))
    file.directory(h, path = "/etc/systemd/system/veho.service.d", _become = True)
    file.content(h, path = "/etc/systemd/system/veho.service.d/lab.conf", mode = "0644", _become = True,
        data = local.read(src = "templates/veho-lab.conf").out.content)

def fault(il, p, h):
    """The fault proxy in front of a region's Garage, under systemd, published."""
    x = h.name[-1]
    bin = file.copy(h, src = ".state/bin/faultproxy", dest = "/usr/local/bin/faultproxy", mode = "0755", _become = True)
    unit = file.content(h, path = "/etc/systemd/system/faultproxy.service", mode = "0644", _become = True,
        data = local.read(src = "templates/faultproxy.service").out.content)
    service.service(h, name = "faultproxy", state = "started", enabled = True, daemon_reload = True, _become = True)
    if bin.changed or unit.changed:
        service.restart(h, name = "faultproxy", _become = True)
    lxd.instance(il, name = h.name, devices = {
        "fault": {"type": "proxy", "nat": "true", "listen": "tcp:%s:%d" % (vm_ip(p), published_port(p.fault_port_base, x)), "connect": "tcp:%s:3910" % inner_ip(p, h.name)},
        "eth0": {"type": "nic", "network": "region-" + x, "name": "eth0", "ipv4.address": inner_ip(p, h.name)},
    })

def deploy(p, h, addons):
    """One node: stopped, its files installed, started, ready."""
    name = h.name
    attempt(service.service, h, name = "veho", state = "stopped", _become = True)  # none before the first deploy
    file.copy(h, src = ".state/bin/" + p.binary, dest = "/usr/bin/veho", mode = "0755", _become = True)
    file.directory(h, path = "/usr/libexec/veho/plugins", parents = True, _become = True)
    s3 = file.copy(h, src = ".state/bin/veho-plugin-s3", dest = "/usr/libexec/veho/plugins/veho-plugin-s3", mode = "0755", _become = True).out.sha256
    oci = file.copy(h, src = ".state/bin/veho-plugin-oci", dest = "/usr/libexec/veho/plugins/veho-plugin-oci", mode = "0755", _become = True).out.sha256
    # the lab CA in the system's roots: S3 has no ca_cert (the outside S3)
    if file.copy(h, src = CA, dest = "/usr/local/share/ca-certificates/veho-lab.crt", mode = "0644", _become = True).changed:
        cmd.run(h, argv = ["update-ca-certificates"], _become = True)
    file.copy(h, src = ".state/pki/%s.crt" % name, dest = "/etc/veho/tls/server.crt", mode = "0644", _become = True)
    file.copy(h, src = ".state/pki/%s.key" % name, dest = "/etc/veho/tls/server.key", mode = "0640", group = "veho", _become = True)
    origin = "https://%s:%d" % (vm_ip(p), node_port(p, name))
    file.content(h, path = "/etc/veho/veho.yaml", mode = "0640", group = "veho", _become = True,
        data = template.render(local.read(src = "templates/veho.yaml").out.content, name = name, x = name[5], ip = inner_ip(p, name),
            s3sum = s3, ocisum = oci, forward = p.forward, kc = addons.kc, ldap = addons.ldap, proxy = addons.proxy, origin = origin))
    secrets = {"/etc/veho/ui-lab.secret": ("kc-veho-web", addons.kc), "/etc/veho/ldap-dir.secret": ("ldap-veho", addons.ldap)}
    for path, (pw, on) in secrets.items():
        if on:
            file.content(h, path = path, secret_data = secret("file:.state/passwords/" + pw), mode = "0600", owner = "veho", group = "veho", _become = True)
        else:
            file.absent(h, path = path, _become = True)
    file.copy(h, src = ".state/stage/veho.service", dest = "/usr/lib/systemd/system/veho.service", mode = "0644", _become = True)
    # the AppArmor profiles, enforced, as the deb's postinstall loads them
    # (.specs/veho-packaging.md, PK-T3)
    if file.copy(h, src = ".state/stage/apparmor-veho", dest = "/etc/apparmor.d/veho", mode = "0644", _become = True).changed:
        cmd.run(h, argv = ["apparmor_parser", "-r", "-W", "/etc/apparmor.d/veho"], _become = True)
    cmd.ensure(h, src = "templates/node-unblock.sh", _become = True)
    service.service(h, name = "veho", state = "started", enabled = True, daemon_reload = True, _become = True)
    retry(lambda: http.get(url = origin + "/readyz", ca = CA), attempts = 60, delay = "2s")
