"""The S3 destinations (.specs/veho-lab.md §5): on s3-a, s3-b and s3-c, one
Garage node each, every one its own cluster, with the buckets source,
dest-1, dest-2 and dest-3 and the key veho-lab, which lab.sh made."""

load("@op//cmd", "cmd")
load("@op//file", "file")
load("@op//local", "local")
load("@op//service", "service")
load("//courses/settings.star", "inner_ip")

BUCKETS = ["source", "dest-1", "dest-2", "dest-3"]

def s3_up(p, hosts):
    join([spawn(node, p, h) for h in hosts])

def node(p, h, address = None, region = None, zone = None):
    """A Garage node on h, its own cluster, with the buckets and the key
    veho-lab; by default, those of the region of h."""
    name = h.name
    x = name[-1]
    url = "https://garagehq.deuxfleurs.fr/_releases/v%s/x86_64-unknown-linux-musl/garage" % p.garage_version
    file.download(h, url = url, sha256 = p.garage_sha256, dest = "/usr/local/bin/garage", mode = "0755", _become = True)
    file.directory(h, path = "/var/lib/garage/meta", parents = True, _become = True)
    file.directory(h, path = "/var/lib/garage/data", _become = True)
    conf = file.content(h, path = "/etc/garage.toml", mode = "0600", _become = True,
        secret_data = template.render(local.read(src = "templates/garage.toml").out.content,
            address = address or inner_ip(p, name), region = region or "region-" + x,
            rpc_secret = secret("file:.state/passwords/%s-rpc" % name),
            admin_token = secret("file:.state/passwords/%s-admin" % name)))
    unit = file.content(h, path = "/etc/systemd/system/garage.service", mode = "0644", _become = True,
        data = local.read(src = "templates/garage.service").out.content)
    service.service(h, name = "garage", state = "started", enabled = True, daemon_reload = True, _become = True)
    if conf.changed or unit.changed:
        service.restart(h, name = "garage", _become = True)
    retry(lambda: cmd.query(h, script = "/usr/local/bin/garage -c /etc/garage.toml status", _become = True), attempts = 30, delay = "1s")
    cmd.ensure(h, src = "templates/garage.sh", args = [zone or x + "1"] + BUCKETS, _become = True, secret_env = {
        "KEY_ID": secret("file:.state/passwords/%s-access" % name),
        "KEY_SECRET": secret("file:.state/passwords/%s-secret" % name),
    })
