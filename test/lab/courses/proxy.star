"""The proxy node (.specs/veho-proxy.md §7): Squid on proxy-a, in region a,
with a second interface on the bridge "outside" and its own dnsmasq that alone
resolves s3.outside.veho.lab; a Garage on out-s3, behind nginx with a
certificate of the lab CA for that name, on "outside" only. The regions have
no route to "outside" (table inet veho_outside of the lab VM): the veho nodes
reach it only through Squid."""

load("@op//cmd", "cmd")
load("@op//file", "file")
load("@op//local", "local")
load("@op//lxd", "lxd")
load("@op//pkg", "pkg")
load("@op//service", "service")
load("//courses/s3.star", "node")
load("//courses/settings.star", "container", "ct_host")

PROXY = "proxy-a"
OUTSIDE = "out-s3"

def proxy(p, nl, il, vm, state):
    if state == "down":
        for n in [OUTSIDE, PROXY]:
            lxd.instance(nl, name = n, state = "absent")
        lxd.network(il, name = "outside", state = "absent")
        cmd.ensure(vm, src = "templates/outside-absent.sh", _become = True)
        return
    lxd.network(il, name = "outside", config = {"ipv4.address": "10.70.0.1/24", "ipv4.nat": "false", "ipv6.address": "none", "dns.domain": "outside.veho.lab"})
    cmd.ensure(vm, src = "templates/outside.sh", _become = True)

    container(nl, p, PROXY, p.proxy_memory, devices = {"eth1": {"type": "nic", "network": "outside", "name": "eth1", "ipv4.address": "10.70.0.10"}})
    h = ct_host(il, p, vm, PROXY)
    if file.content(h, path = "/etc/netplan/60-outside.yaml", mode = "0600", _become = True,
                    data = local.read(src = "templates/netplan-outside.yaml").out.content).changed:
        cmd.run(h, argv = ["netplan", "apply"], _become = True)
    pkg.package(h, name = "squid", update_cache = True, _become = True)
    pkg.package(h, name = "dnsmasq", _become = True)
    confs = [
        file.content(h, path = "/etc/dnsmasq.d/veho-outside.conf", mode = "0644", _become = True, data = local.read(src = "templates/dnsmasq-outside.conf").out.content),
        file.content(h, path = "/etc/squid/squid.conf", mode = "0644", _become = True,
                     data = template.render(local.read(src = "templates/squid.conf").out.content, regions = p.region_prefix + ".0.0/16")),
    ]
    for i, svc in enumerate(["dnsmasq", "squid"]):
        conf = confs[i]
        service.service(h, name = svc, state = "started", enabled = True, _become = True)
        if conf.changed:
            service.restart(h, name = svc, _become = True)
    outside_s3(p, nl, il, vm)

def outside_s3(p, nl, il, vm):
    """Garage and nginx on out-s3, installed while it is on region a (for the
    packages), then moved to "outside" only."""
    info = lxd.info(nl, kind = "instance", name = OUTSIDE).out
    moved = info.exists and json.decode(info.json)["devices"]["eth0"].get("network") == "outside"
    if not moved:
        container(nl, p, OUTSIDE, p.s3_memory, network = "region-a", address = p.region_prefix + ".1.60", region = "a")
        h = ct_host(il, p, vm, OUTSIDE)
        install(p, h)
        lxd.instance(nl, name = OUTSIDE, state = "stopped")
    container(nl, p, OUTSIDE, p.s3_memory, network = "outside", address = "10.70.0.20", region = "a")
    install(p, ct_host(il, p, vm, OUTSIDE))

def install(p, h):
    # one node, no peers: its RPC stays local
    node(p, h, address = "127.0.0.1", region = "outside", zone = "outside1")
    pkg.package(h, name = "nginx", update_cache = True, _become = True)
    file.copy(h, src = ".state/pki/%s.crt" % OUTSIDE, dest = "/etc/nginx/nginx-s3.crt", mode = "0644", _become = True)
    file.copy(h, src = ".state/pki/%s.key" % OUTSIDE, dest = "/etc/nginx/nginx-s3.key", mode = "0600", _become = True)
    site = file.content(h, path = "/etc/nginx/sites-enabled/default", mode = "0644", _become = True,
                        data = local.read(src = "templates/outside-nginx.conf").out.content)
    service.service(h, name = "nginx", state = "started", enabled = True, _become = True)
    if site.changed:
        service.reload(h, name = "nginx", _become = True)
