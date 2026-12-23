"""The state store (.specs/veho-lab.md §4): on db-a, db-b and db-c, one etcd
member, Patroni and PostgreSQL each, PostgreSQL and Patroni from PGDG, etcd
upstream. db-b bootstraps the cluster; failover prefers b and c."""

load("@op//cmd", "cmd")
load("@op//file", "file")
load("@op//http", "http")
load("@op//local", "local")
load("@op//pkg", "pkg")
load("@op//service", "service")
load("//courses/settings.star", "CA", "REGIONS", "inner_ip")

PGDG_KEY = "https://www.postgresql.org/media/keys/ACCC4CF8.asc"

def db_up(p, hosts):
    """hosts: db-a, db-b, db-c, in the order of REGIONS."""
    base = "https://github.com/etcd-io/etcd/releases/download/v%s" % p.etcd_version
    tarball = "etcd-v%s-linux-amd64.tar.gz" % p.etcd_version
    sha = ""
    for line in http.get(url = base + "/SHA256SUMS").out.body.splitlines():
        f = line.split()
        if len(f) == 2 and f[1] == tarball:
            sha = f[0]
    if len(sha) != 64:
        fail("no published SHA-256 for %s" % tarball)
    key = http.get(url = PGDG_KEY).out.body
    etcd = {"url": base + "/" + tarball, "sha256": sha, "file": tarball}
    join([spawn(member, p, h, key, etcd) for h in hosts])

    # the members start together: each waits for the quorum
    join([spawn(lambda h: service.service(h, name = "veho-etcd", state = "started", _become = True), h) for h in hosts])
    b = hosts[1]
    retry(lambda: etcdctl(p, b, ["endpoint", "health", "--cluster"]), attempts = 60, delay = "2s")

    service.service(b, name = "veho-patroni", state = "started", _become = True)
    retry(lambda: leader(b), attempts = 90, delay = "2s")
    join([spawn(lambda h: service.service(h, name = "veho-patroni", state = "started", _become = True), h) for h in hosts])
    retry(lambda: ready(b), attempts = 80, delay = "3s")
    database(hosts)

def member(p, h, key, etcd):
    """The packages, etcd, the certificates, the units and Patroni's configuration of one member."""
    name = h.name
    x = name[-1]
    ip = inner_ip(p, name)

    # the PGDG key, checked against its pinned fingerprint before apt trusts it
    file.content(h, path = "/etc/apt/keyrings/pgdg.asc", data = key, mode = "0644", _become = True)
    fpr = cmd.query(h, script = "gpg --show-keys --with-colons /etc/apt/keyrings/pgdg.asc | awk -F: '$1 == \"fpr\" {print $10; exit}'").out.stdout.strip()
    if fpr != p.pgdg_fingerprint:
        fail("%s: the PGDG signing key is %s, not the pinned %s" % (name, fpr, p.pgdg_fingerprint))
    file.content(h, path = "/etc/apt/sources.list.d/pgdg.sources", data = local.read(src = "templates/pgdg.sources").out.content, mode = "0644", _become = True)
    pkg.package(h, name = "postgresql-" + p.pg_major, update_cache = True, _become = True)
    pkg.package(h, name = "patroni", version = p.patroni_version, _become = True)
    pkg.package(h, name = "python3-psycopg2", _become = True)
    service.service(h, name = "patroni", state = "stopped", enabled = False, _become = True)

    # etcd, upstream, verified against the release's SHA256SUMS
    opt = "/opt/etcd-v" + p.etcd_version
    file.download(h, url = etcd["url"], sha256 = etcd["sha256"], dest = "/root/" + etcd["file"], mode = "0600", _become = True)
    file.unpack(h, host_src = "/root/" + etcd["file"], dest = opt, creates = opt + "/etcd", strip = 1, _become = True)
    for tool in ["etcd", "etcdctl", "etcdutl"]:
        file.link(h, path = "/usr/local/bin/" + tool, target = opt + "/" + tool, force = True, _become = True)

    for d in ["/etc/veho-lab", "/etc/patroni", "/var/lib/etcd"]:
        file.directory(h, path = d, _become = True)
    file.directory(h, path = "/var/lib/postgresql/" + p.pg_major, _become = "postgres")
    file.copy(h, src = CA, dest = "/etc/veho-lab/ca.crt", mode = "0644", _become = True)
    file.copy(h, src = ".state/pki/%s.crt" % name, dest = "/etc/veho-lab/server.crt", mode = "0644", owner = "postgres", group = "postgres", _become = True)
    file.content(h, path = "/etc/veho-lab/server.key", secret_data = secret("file:.state/pki/%s.key" % name), mode = "0600", owner = "postgres", group = "postgres", _become = True)

    cluster = ",".join(["db-%s=http://%s:2380" % (y, inner_ip(p, "db-" + y)) for y in REGIONS])
    etcd_hosts = ",".join(["%s:2379" % inner_ip(p, "db-" + y) for y in REGIONS])
    file.content(h, path = "/etc/systemd/system/veho-etcd.service", mode = "0644", _become = True,
        data = template.render(local.read(src = "templates/veho-etcd.service").out.content, name = name, ip = ip, cluster = cluster,
                               heartbeat = p.etcd_heartbeat, election = p.etcd_election))
    file.content(h, path = "/etc/systemd/system/veho-patroni.service", mode = "0644", _become = True,
        data = local.read(src = "templates/veho-patroni.service").out.content)
    file.content(h, path = "/etc/patroni/veho.yml", mode = "0600", owner = "postgres", group = "postgres", _become = True,
        secret_data = template.render(local.read(src = "templates/patroni.yml").out.content,
            name = name, ip = ip, etcd_hosts = etcd_hosts, pg_major = p.pg_major,
            ttl = p.patroni_ttl, loop_wait = p.patroni_loop_wait, retry_timeout = p.patroni_retry_timeout,
            regions = p.region_prefix + ".0.0/16", subnet = p.subnet + ".0/24", priority = 1 if x == "a" else 2,
            postgres = secret("file:.state/passwords/postgres"), replicator = secret("file:.state/passwords/replicator")))
    service.service(h, name = "veho-etcd", enabled = True, daemon_reload = True, _become = True)
    service.service(h, name = "veho-patroni", enabled = True, daemon_reload = True, _become = True)

def etcdctl(p, h, args):
    endpoints = ",".join(["%s:2379" % inner_ip(p, "db-" + y) for y in REGIONS])
    return cmd.query(h, script = 'e=$1; shift; /usr/local/bin/etcdctl --endpoints "$e" "$@"', args = [endpoints] + args, _become = True)

def members(h):
    out = cmd.query(h, script = "runuser -u postgres -- patronictl -c /etc/patroni/veho.yml list -f json", _become = True).out.stdout
    return json.decode(out or "[]")

def leader(h):
    """The leader's name; fails when there is none."""
    for m in members(h):
        if m["Role"] == "Leader":
            return m["Member"]
    fail("patroni: no leader yet")

def ready(h):
    """A running leader and two streaming quorum standbys; fails otherwise."""
    ms = members(h)
    leaders = [m for m in ms if m["Role"] == "Leader" and m["State"] == "running"]
    standbys = [m for m in ms if m["Role"] == "Quorum Standby" and m["State"] == "streaming"]
    if len(leaders) != 1 or len(standbys) != 2:
        fail("patroni: not ready: %s" % ", ".join(["%s %s %s" % (m["Member"], m["Role"], m["State"]) for m in ms]))
    return leaders[0]["Member"]

def database(hosts):
    """The roles, the database veho and its schemas, and veho_dev, with
    packaging/postgres/roles.sql (staged by lab.sh), on the leader."""
    for m in hosts:  # on every member: the leader changes
        file.copy(m, src = ".state/stage/roles.sql", dest = "/etc/veho-lab/roles.sql", mode = "0644", _become = True)
    name = leader(hosts[1])
    h = [h for h in hosts if h.name == name][0]
    cmd.ensure(h, src = "templates/roles.sh", args = ["/etc/veho-lab/roles.sql"], _become = True, secret_env = {
        "MIGRATOR": secret("file:.state/passwords/veho_migrator"),
        "DBOS": secret("file:.state/passwords/veho_dbos"),
        "API": secret("file:.state/passwords/veho_api"),
        "WORKER": secret("file:.state/passwords/veho_worker"),
    })
