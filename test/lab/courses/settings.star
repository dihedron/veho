"""The settings of the lab's courses, as lab.env has them (lab.sh passes them
as parameters), and what the courses share: the addresses, the endpoints and
the hosts (.specs/veho-lab-courses.md)."""

load("@op//file", "file")
load("@op//local", "local")
load("@op//lxd", "lxd")
load("@op//service", "service")

OWNER = "user.veho-lab"
REGIONS = ["a", "b", "c"]
SNAPSHOT = "baseline"
CA = ".state/pki/ca.crt"

def lab_params(**more):
    """The parameters of the lab's courses: lab.sh passes those of lab.env."""
    return params(
        project = param.string(default = "veho-lab"),
        network = param.string(default = "veho-lab"),
        subnet = param.string(default = "10.254.0"),  # the first three parts of LAB_SUBNET
        pool = param.string(default = "veho-lab"),
        pool_driver = param.string(default = "dir"),
        pool_size = param.string(default = "60GiB"),
        storage = param.string(default = ""),  # the pool's directory; empty: where LXD keeps its own
        image = param.string(default = "ubuntu:24.04"),
        cpus = param.string(default = "8"),
        memory = param.string(default = "20GiB"),
        disk = param.string(default = "80GiB"),
        lxd_host = param.int(default = 20),
        inner_channel = param.string(default = "5.21/stable"),
        inner_port = param.int(default = 8400),  # the inner LXD's HTTPS listener on the lab VM's address
        region_prefix = param.string(default = "10.60"),
        db_memory = param.string(default = "1GiB"),
        s3_memory = param.string(default = "512MiB"),
        pg_port_base = param.int(default = 5440),
        patroni_port_base = param.int(default = 8000),
        s3_port_base = param.int(default = 9000),
        etcd_version = param.string(default = "3.6.16"),
        pg_major = param.string(default = "16"),
        patroni_version = param.string(default = "4.1.5"),
        pgdg_fingerprint = param.string(default = "B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8"),
        garage_version = param.string(default = "2.5.0"),
        garage_sha256 = param.string(default = "2ff667286217cd73ebcb1c03af993822365000441dfe31a80cb64c5189a9dea8"),
        etcd_heartbeat = param.string(default = "100"),
        etcd_election = param.string(default = "1000"),
        patroni_ttl = param.string(default = "30"),
        patroni_loop_wait = param.string(default = "10"),
        patroni_retry_timeout = param.string(default = "10"),
        **more
    )

def region_num(x):
    return REGIONS.index(x) + 1

def vm_ip(p):
    return "%s.%d" % (p.subnet, p.lxd_host)

def region_gateway(p, x):
    return "%s.%d.1" % (p.region_prefix, region_num(x))

HOSTS = {"db": 10, "s3": 20, "nexus": 40, "proxy": 50, "zot": 60, "dist": 61, "kc": 70, "ldap": 80}

def inner_ip(p, name):
    """An inner instance's address: db-X .10, s3-X .20, veho-X1 .31 ... in region X."""
    kind, _, rest = name.partition("-")
    if kind == "veho":
        return "%s.%d.3%s" % (p.region_prefix, region_num(rest[0]), rest[1])
    return "%s.%d.%d" % (p.region_prefix, region_num(rest), HOSTS[kind])

def published_port(base, x):
    return base + region_num(x)

def outer(p):
    """The host's LXD, in the lab's project."""
    return lxd.connect(project = p.project, owner = OWNER)

def inner(p):
    """The LXD of the lab VM, over HTTPS: the client certificate lab.sh made,
    the server certificate up.star read. No owner: all of it is the lab's."""
    return lxd.connect(url = "https://%s:%d" % (vm_ip(p), p.inner_port),
                       client_cert = secret("file:.state/inner-client.crt"),
                       client_key = secret("file:.state/inner-client.key"),
                       server_cert = secret("file:.state/inner-server.crt"))

def inner_owned(p):
    """The inner LXD, for what comes and goes on top of the baseline (the veho
    nodes, the add-ons): what it makes carries the owner key, and it removes
    nothing without it."""
    return lxd.connect(url = "https://%s:%d" % (vm_ip(p), p.inner_port), owner = OWNER,
                       client_cert = secret("file:.state/inner-client.crt"),
                       client_key = secret("file:.state/inner-client.key"),
                       server_cert = secret("file:.state/inner-server.crt"))

def container(lx, p, name, memory, devices = {}, network = None, address = None, region = None):
    """An inner container in its region (or on network, at address), with
    the user deploy, running, cloud-init done."""
    x = region or name.partition("-")[2][0]
    net = network or "region-" + x
    devs = {"eth0": {"type": "nic", "network": net, "name": "eth0", "ipv4.address": address or inner_ip(p, name)}}
    devs.update(devices)
    key = local.read(src = ".state/id_ed25519.pub").out.content.strip()
    lxd.instance(lx, name = name, image = p.image, state = "running", profiles = ["region-" + x],
        config = {
            "limits.memory": memory,
            "boot.autostart": "true",
            "cloud-init.user-data": template.render(local.read(src = "templates/ct-user-data.yaml").out.content, key = key, nocluster = False),
        },
        devices = devs)
    cloud_init_done(lx, name)

def publish(p, name, port, target, nat = True):
    """A proxy device: a container's port on the lab VM's lab address. NAT keeps
    the client's address; a userspace proxy (nat = False) serves the
    container's own region too, which NAT answers past (a hairpin)."""
    if nat:
        return {"type": "proxy", "nat": "true", "listen": "tcp:%s:%d" % (vm_ip(p), port), "connect": "tcp:%s:%d" % (inner_ip(p, name), target)}
    return {"type": "proxy", "listen": "tcp:%s:%d" % (vm_ip(p), port), "connect": "tcp:127.0.0.1:%d" % target}

def host_key(lx, name):
    return lxd.file_get(lx, instance = name, path = "/etc/ssh/ssh_host_ed25519_key.pub").out.content

def vm_host(lp, p):
    """The lab VM, by SSH, as deploy."""
    return host("lxd", address = vm_ip(p), user = "deploy", become = "sudo", host_key = host_key(lp, "lxd"))

def ct_host(il, p, vm, name, address = None):
    """An inner container, by SSH through the lab VM, as deploy."""
    return host(name, address = address or inner_ip(p, name), user = "deploy", become = "sudo",
                host_key = host_key(il, name), jump = vm)

def cloud_init_done(lx, name):
    """Waits for cloud-init in an instance; 2 is done, with warnings."""
    r = lxd.exec_query(lx, instance = name, argv = ["cloud-init", "status", "--wait"]).out
    if r.rc not in (0, 2):
        fail("%s: cloud-init status --wait exited %d: %s (lab.sh logs %s)" % (name, r.rc, r.stdout.strip(), name))

def running(lx, name):
    return json.decode(lxd.info(lx, kind = "instance", name = name).out.json).get("status") == "Running"

def inner_names(il):
    return [i["name"] for i in json.decode(lxd.query(il, path = "/1.0/instances?recursion=1").out.json)]

def stop_lab(p):
    """The inner containers, then the lab VM, stopped cleanly."""
    lp = outer(p)
    if not running(lp, "lxd"):
        return
    stop_inner(p, lp, inner(p))
    lxd.instance(lp, name = "lxd", type = "virtual-machine", state = "stopped")

def stop_inner(p, lp, il):
    """The inner containers, stopped: Patroni first, on every member at once,
    while etcd, which runs on the same containers, keeps its quorum. Stopped
    together with etcd, a leader waits for etcd past LXD's stop timeout."""
    names = inner_names(il)
    dbs = [n for n in names if n.startswith("db-") and running(il, n)]
    if dbs:
        v = vm_host(lp, p)
        join([spawn(lambda n: service.service(ct_host(il, p, v, n), name = "veho-patroni", state = "stopped", _become = True), n)
              for n in dbs])
    join([spawn(lambda n: lxd.instance(il, name = n, state = "stopped"), n) for n in names])

def nginx_site(h, name, src):
    """An nginx site of the project in place of Debian's default one; reloads nginx when it changed."""
    site = file.content(h, path = "/etc/nginx/sites-available/" + name, mode = "0644", _become = True,
                        data = local.read(src = src).out.content)
    enabled = file.link(h, path = "/etc/nginx/sites-enabled/" + name, target = "/etc/nginx/sites-available/" + name, _become = True)
    default = file.absent(h, path = "/etc/nginx/sites-enabled/default", _become = True)
    service.service(h, name = "nginx", state = "started", enabled = True, _become = True)
    if site.changed or enabled.changed or default.changed:
        service.reload(h, name = "nginx", _become = True)
