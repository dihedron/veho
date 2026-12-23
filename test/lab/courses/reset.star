"""Returns the lab to its baseline: each inner container with a baseline
snapshot restored to it, stopped; the others (the veho nodes, the add-ons)
and the networks the add-ons made removed. lab.sh then starts the lab."""

load("@op//cmd", "cmd")
load("@op//lxd", "lxd")
load("//courses/settings.star", "REGIONS", "SNAPSHOT", "cloud_init_done", "inner", "lab_params", "outer", "vm_host")

PARAMS = lab_params()

def main(ctx):
    p = ctx.params
    lp = outer(p)
    lxd.instance(lp, name = "lxd", type = "virtual-machine", state = "running", wait_agent = True)
    cloud_init_done(lp, "lxd")
    il = inner(p)
    names = [i["name"] for i in json.decode(lxd.query(il, path = "/1.0/instances?recursion=1").out.json)]
    kept = [n for n in names if lxd.query(il, path = "/1.0/instances/%s/snapshots/%s" % (n, SNAPSHOT)).out.exists]
    if not kept:
        fail("no inner container has the snapshot %s: run lab.sh snapshot" % SNAPSHOT)
    join([spawn(restore, il, n, n in kept) for n in names])
    for n in json.decode(lxd.query(il, path = "/1.0/networks?recursion=1").out.json):
        if n["managed"] and n["name"] not in ["region-" + x for x in REGIONS]:
            lxd.network(il, name = n["name"], state = "absent")
    cmd.ensure(vm_host(lp, p), src = "templates/outside-absent.sh", _become = True)

def restore(il, name, kept):
    if not kept:
        lxd.instance(il, name = name, state = "absent")
        return
    lxd.instance(il, name = name, state = "stopped")
    lxd.restore(il, instance = name, snapshot = SNAPSHOT)
