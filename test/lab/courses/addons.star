"""The lab's optional servers (.specs/veho-lab-courses.md §3): -p addon=
nexus, oci, keycloak, ldap or proxy, and -p state=up or down. lab.sh makes
their passwords and certificates first, and redeploys the nodes after."""

load("@op//lxd", "lxd")
load("//courses/keycloak.star", "keycloak")
load("//courses/ldap.star", "ldap")
load("//courses/nexus.star", "nexus")
load("//courses/oci.star", "oci")
load("//courses/proxy.star", "proxy")
load("//courses/settings.star", "inner", "inner_owned", "lab_params", "outer", "vm_host")

PARAMS = lab_params(
    addon = param.string(),
    state = param.string(default = "up"),
    api_port_base = param.int(default = 8440),
    nexus_version = param.string(default = ""),
    nexus_sha256 = param.string(default = ""),
    nexus_memory = param.string(default = "3GiB"),
    nexus_port = param.int(default = 9443),
    zot_version = param.string(default = ""),
    zot_sha256 = param.string(default = ""),
    dist_version = param.string(default = ""),
    dist_sha256 = param.string(default = ""),
    oci_memory = param.string(default = "512MiB"),
    zot_port = param.int(default = 9444),
    dist_port = param.int(default = 9445),
    kc_version = param.string(default = ""),
    kc_sha256 = param.string(default = ""),
    kc_memory = param.string(default = "1536MiB"),
    kc_port = param.int(default = 9446),
    ldap_memory = param.string(default = "256MiB"),
    ldap_port = param.int(default = 9447),
    proxy_memory = param.string(default = "512MiB"),
)

ADDONS = {"nexus": nexus, "oci": oci, "keycloak": keycloak, "ldap": ldap, "proxy": proxy}

def main(ctx):
    p = ctx.params
    if p.addon not in ADDONS:
        fail("addon = %r: %s" % (p.addon, ", ".join(sorted(ADDONS))))
    if p.state not in ("up", "down"):
        fail("state = %r: up or down" % p.state)
    lp = outer(p)
    ADDONS[p.addon](p, inner_owned(p), inner(p), vm_host(lp, p), p.state)
