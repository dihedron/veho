"""Builds the lab, or completes a partial one (.specs/veho-lab-courses.md §3):
the host's LXD objects and the lab VM, the inner LXD with its regions and
containers, then the state store and the S3 destinations."""

load("@op//cmd", "cmd")
load("@op//file", "file")
load("@op//local", "local")
load("@op//lxd", "lxd")
load("//courses/settings.star", "OWNER", "REGIONS", "cloud_init_done", "ct_host", "inner", "inner_ip", "lab_params",
     "outer", "published_port", "region_gateway", "vm_host", "vm_ip")
load("//courses/db.star", "db_up")
load("//courses/s3.star", "s3_up")

PARAMS = lab_params()

def main(ctx):
    p = ctx.params
    key = local.read(src = ".state/id_ed25519.pub").out.content.strip()
    lp = host_lxd(p, key)
    vm = vm_host(lp, p)
    il = inner_lxd(p, lp, vm)
    regions(p, il)
    cmd.ensure(vm, src = "templates/nat.sh", args = [p.region_prefix + ".0.0/16"], _become = True)

    containers = [("db-" + x, p.db_memory, True) for x in REGIONS] + [("s3-" + x, p.s3_memory, False) for x in REGIONS]
    join([spawn(container, il, p, key, c[0], c[1], c[2]) for c in containers])
    hosts = {c[0]: ct_host(il, p, vm, c[0]) for c in containers}
    for x in REGIONS:
        proxies(il, p, x)
    db_up(p, [hosts["db-" + x] for x in REGIONS])
    s3_up(p, [hosts["s3-" + x] for x in REGIONS])

def host_lxd(p, key):
    """The storage pool, network and project of the host's LXD, and the lab VM."""
    lx = lxd.connect(owner = OWNER)
    pool = {"name": p.pool, "driver": p.pool_driver}
    if p.storage:
        pool["source"] = p.storage
    if p.pool_driver != "dir" and not p.storage:  # a loop file; a source has its own size
        pool["config"] = {"size": p.pool_size}
    lxd.storage_pool(lx, **pool)
    # IPv6 too: the snap store can be reachable only over IPv6 (2026-11-11)
    lxd.network(lx, name = p.network, config = {
        "ipv4.address": p.subnet + ".1/24",
        "ipv4.nat": "true",
        "ipv6.address": "auto",
        "ipv6.nat": "true",
        "dns.domain": "veho.lab",
    })
    lxd.project(lx, name = p.project, features = {"images": False, "profiles": True})

    lp = outer(p)
    lxd.instance(lp, name = "lxd", type = "virtual-machine", image = p.image, state = "running", wait_agent = True,
        config = {
            "limits.cpu": p.cpus,
            "limits.memory": p.memory,
            "cloud-init.user-data": template.render(local.read(src = "templates/vm-user-data.yaml").out.content,
                                                    key = key, channel = p.inner_channel),
        },
        devices = {
            "root": {"type": "disk", "path": "/", "pool": p.pool, "size": p.disk},
            "eth0": {"type": "nic", "network": p.network, "name": "eth0", "ipv4.address": vm_ip(p)},
        })
    cloud_init_done(lp, "lxd")
    return lp

def inner_lxd(p, lp, vm):
    """The inner LXD's bootstrap, the one imperative step: the preseed and the
    trust of the client certificate; then its server certificate, pinned."""
    file.directory(vm, path = "/etc/veho-lab", mode = "0755", _become = True)
    file.content(vm, path = "/etc/veho-lab/preseed.yaml", mode = "0644", _become = True,
                 data = local.read(src = "templates/preseed.yaml").out.content)
    file.copy(vm, src = ".state/inner-client.crt", dest = "/etc/veho-lab/inner-client.crt", mode = "0644", _become = True)
    cmd.ensure(vm, src = "templates/inner.sh", _become = True,
               args = ["/etc/veho-lab/preseed.yaml", "/etc/veho-lab/inner-client.crt", "%s:%d" % (vm_ip(p), p.inner_port)])
    crt = lxd.file_get(lp, instance = "lxd", path = "/var/snap/lxd/common/lxd/server.crt").out.content
    local.write(dest = ".state/inner-server.crt", content = crt, mode = "0600", overwrite = True)
    return inner(p)

def regions(p, il):
    """A bridge and a profile per region. The bridges do not NAT: the WAN
    classifies the traffic by its source address; nat.sh masquerades only
    what leaves the lab VM."""
    for x in REGIONS:
        lxd.network(il, name = "region-" + x, config = {
            "ipv4.address": region_gateway(p, x) + "/24",
            "ipv4.nat": "false",
            "ipv6.address": "none",
            "dns.domain": x + ".veho.lab",
        })
        lxd.profile(il, name = "region-" + x, devices = {
            "root": {"type": "disk", "path": "/", "pool": "default"},
            "eth0": {"type": "nic", "network": "region-" + x, "name": "eth0"},
        })

def container(il, p, key, name, memory, nocluster):
    """An inner container in its region, with its address, running, cloud-init done."""
    x = name[-1]
    lxd.instance(il, name = name, image = p.image, state = "running", profiles = ["region-" + x],
        config = {
            "limits.memory": memory,
            "boot.autostart": "true",
            "cloud-init.user-data": template.render(local.read(src = "templates/ct-user-data.yaml").out.content,
                                                    key = key, nocluster = nocluster),
        },
        devices = {"eth0": {"type": "nic", "network": "region-" + x, "name": "eth0", "ipv4.address": inner_ip(p, name)}})
    cloud_init_done(il, name)

def proxy(p, name, port, target):
    """A proxy device: the container's port on the lab VM's lab address; nat
    mode keeps the client's address."""
    return {"type": "proxy", "nat": "true", "listen": "tcp:%s:%d" % (vm_ip(p), port), "connect": "tcp:%s:%d" % (inner_ip(p, name), target)}

def proxies(il, p, x):
    """PostgreSQL, Patroni and S3 of region x, published on the lab VM."""
    db = "db-" + x
    s3 = "s3-" + x
    eth0 = lambda name: {"type": "nic", "network": "region-" + x, "name": "eth0", "ipv4.address": inner_ip(p, name)}
    lxd.instance(il, name = db, profiles = ["region-" + x], devices = {
        "eth0": eth0(db),
        "postgres": proxy(p, db, published_port(p.pg_port_base, x), 5432),
        "patroni": proxy(p, db, published_port(p.patroni_port_base, x), 8008),
    })
    lxd.instance(il, name = s3, profiles = ["region-" + x], devices = {
        "eth0": eth0(s3),
        "s3": proxy(p, s3, published_port(p.s3_port_base, x), 3900),
    })
