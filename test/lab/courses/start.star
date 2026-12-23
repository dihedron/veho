"""Starts the lab as it was: the lab VM with the settings' size (a stopped VM
takes it), the inner containers, then waits until every server answers:
Patroni with a leader and two streaming standbys, Garage. lab.sh applies the
WAN after."""

load("@op//cmd", "cmd")
load("@op//lxd", "lxd")
load("//courses/settings.star", "REGIONS", "cloud_init_done", "ct_host", "inner", "inner_names", "lab_params", "outer",
     "running", "vm_host")
load("//courses/db.star", "ready")

PARAMS = lab_params()

def main(ctx):
    p = ctx.params
    lp = outer(p)
    vm = {"name": "lxd", "type": "virtual-machine", "state": "running", "wait_agent": True}
    if not running(lp, "lxd"):
        # grown only; cloud-init grows the file system
        vm["config"] = {"limits.cpu": p.cpus, "limits.memory": p.memory}
        root = json.decode(lxd.info(lp, kind = "instance", name = "lxd").out.json)["devices"]["root"]
        vm["devices"] = {"root": dict(root, size = p.disk)}
    lxd.instance(lp, **vm)
    cloud_init_done(lp, "lxd")
    il = inner(p)
    names = inner_names(il)
    join([spawn(lambda n: lxd.instance(il, name = n, state = "running"), n) for n in names])
    join([spawn(cloud_init_done, il, n) for n in names])
    v = vm_host(lp, p)
    db = [ct_host(il, p, v, "db-" + x) for x in REGIONS]
    retry(lambda: ready(db[1]), attempts = 80, delay = "3s")
    for x in REGIONS:
        if "s3-" + x in names:
            h = ct_host(il, p, v, "s3-" + x)
            retry(lambda: cmd.query(h, script = "/usr/local/bin/garage -c /etc/garage.toml status", _become = True), attempts = 30, delay = "1s")
