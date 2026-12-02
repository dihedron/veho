# A single node

Mode `single` is a productive deployment of one node and one PostgreSQL: for a small organisation, a branch office or a lab that keeps real data. It runs the same veho as a deployment over three regions, without the cluster: no Patroni, no etcd, no synchronous standby.

What changes from the full deployment:

- **One node.** A second live node refuses to start, because nothing in this mode guards the work of two nodes against a lost database.
- **No quorum.** The quorum check of chapter *The state store* only warns, whatever `checks.quorum` says: one PostgreSQL has no standby. The other checks apply as configured.
- **Availability.** When the host or PostgreSQL stops, veho stops, and resumes where it was when both are back: the copies in flight go on from their last completed part.

People sign in with an OIDC identity provider, an LDAP directory, or both; programs with API keys or SPIFFE identities. Local users are the development mode's only.

## The host and the database

The prerequisites of chapter *Prerequisites* apply, for one host. PostgreSQL may run on the same host as veho or on another one; veho connects to it over TLS in either case (`sslmode=verify-full`).

1. Install PostgreSQL 16 or later, with TLS, and create the roles, the database and the schemas with `packaging/postgres/roles.sql` (chapter *The state store*). Give it no `synchronous_standby_names`.
2. `veho migrate`, as `veho_migrator`; then the unwrap key and the KEK (chapter *The unwrap key*), and one location:

   ```sql
   select veho.put_location('site-a', 'region', null);
   ```

3. Configure the node as in chapter *Configuring and starting veho*, with `mode: single` and the location:

   ```yaml
   mode: single
   node: {id: veho-1, region: site-a}
   secrets: {unwrap_key: "systemd-credential:unwrap-key"}
   drivers: [{name: file, settings: {roots: [/srv/replicas]}}]
   api:
     listen: ":8443"
     tls: {cert_file: /etc/veho/tls/server.crt, key_file: /etc/veho/tls/server.key}
   ```

4. Start it, and check `/readyz`. The node logs its mode at start, and the metric `veho_mode{mode="single"}` is 1.

## Signing in with an LDAP directory

veho checks a person's password against the directory: it searches the person's entry as a service account, binds as that entry with the password, and reads the person's groups. It talks to the directory over TLS only.

1. Create a service account in the directory that may search people and groups, and nothing more.
2. Put its password in a file only veho reads: `install -m 0600 -o veho -g veho /dev/stdin /etc/veho/ldap.secret`.
3. Describe the directory in `veho.yaml`:

   ```yaml
   api:
     ldap:
       - name: corp                                    # the issuer of its identities
         url: ldaps://ldap.example:636                 # or ldap://ldap.example:389 with start_tls: true
         ca_file: /etc/veho/tls/ldap-ca.crt
         bind_dn: cn=veho,ou=services,dc=example,dc=org
         bind_password_file: /etc/veho/ldap.secret
         user_base: ou=people,dc=example,dc=org
         user_filter: "(&(objectClass=person)(uid={username}))"
         group_base: ou=groups,dc=example,dc=org       # groups: (member={dn}), named by cn
   ```

   For Active Directory: `user_filter: "(&(objectClass=user)(sAMAccountName={username}))"`, `id_attribute: objectGUID`, and `group_filter: "(member:1.2.840.113556.1.4.1941:={dn})"` for nested groups.

4. Entitle the directory's groups, as `veho_migrator` for the first one:

   ```bash
   veho bootstrap tenant acme
   veho bootstrap entitlement --kind ldap --issuer corp --group storage-admins --tenant acme --role tenant-admin
   veho bootstrap entitlement --kind ldap --issuer corp --group platform-admins --platform-admin
   ```

5. Sign in: `veho auth login` (with `--issuer corp` when the API offers several sign-ins), or the Web UI, which offers the directory on its sign-in page. With `ui.enabled` and no OIDC issuer, `ui.issuers` stays empty.

Several directories may be listed, each under its own name. A person is `ldap:<name>#<entryUUID>` in the audit, in grants and in entitlements of one person; the username may change in the directory without changing who the person is to veho.

## Backups

The database holds everything but the unwrap key: tenants, endpoints, policies, jobs, the encrypted secrets and the KEK. Back it up with PostgreSQL's own tools, for example a nightly `pg_basebackup` and continuous WAL archiving, to storage on another host. Keep the unwrap key apart from the backups, offline: a backup is useless without it, and so is the key without a backup.

To restore: restore PostgreSQL, start the node with the same unwrap key. The jobs that were running go on.

## Growing into a full deployment

A single node grows into the full deployment of chapters *Prerequisites* to *Configuring and starting veho* on the same database, without moving the data:

1. Turn the PostgreSQL server into the primary of a Patroni cluster over three regions, with a synchronous quorum standby (chapter *The state store*), and point the node's DSNs at the cluster.
2. Create the other regions' locations.
3. Change the node's `mode` to `full` (or remove the key: `full` is the default) and restart it.
4. Add the nodes of the other regions. They share the database, the unwrap key, the configured directories and the tokens already given.

A database made with `veho migrate --development` cannot grow this way: the development mode marks it for good, and the other modes refuse it.
