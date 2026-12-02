# The development mode

The development mode runs veho on one host, with one PostgreSQL, for trying veho out, developing it or testing against it. It is **not for real data**. People sign in as **local users**, with a username and a password kept in veho's database, instead of through an identity provider. API keys and SPIFFE identities work as in the other modes.

The mode guards itself, so that it never ends up in production by mistake:

- the database is marked as a development one when the schema is created (`veho migrate --development`), for good; a node in another mode refuses it, and a development node refuses an unmarked one;
- one node only: a second live node refuses to start;
- no OIDC and no LDAP;
- the API listens on a loopback address only, unless `development.allow_remote` is `true`;
- the node logs a warning every hour, every Web UI page shows a banner, and the metric `veho_mode{mode="development"}` is 1.

A deployment that must keep its data runs in mode `single` (one node and one PostgreSQL, productive) or `full`; neither can take over a development database.

## With dev.sh

From a checkout of the source, with Go, Docker (or Podman, `CONTAINER=podman`), `openssl` and `curl`:

```bash
test/dev/dev.sh up
```

The first `up`:

1. builds veho;
2. starts PostgreSQL 16 in the container `veho-dev-postgres`, its data in the volume `veho-dev-pgdata`, with TLS from a CA of its own;
3. creates the roles and the database, the marked schema, the KEK, the location `local`, the tenant `dev`, and two local users: `admin`, a platform administrator, and `dev`, the administrator of the tenant `dev`;
4. writes `veho.yaml` and `veho.env`, starts the node on `https://localhost:9443`, and prints the two passwords, once.

Everything else lives in `~/.local/state/veho-dev` (another directory as the second argument): the CA (`ca.crt`, to trust in the browser), the unwrap key, the configuration, the log (`veho.log`) and `data/`, the root a `file` endpoint may use.

```bash
export VEHO_API_URL=https://localhost:9443 VEHO_CA_FILE=~/.local/state/veho-dev/ca.crt VEHO_TENANT=dev
~/.local/state/veho-dev/bin/veho auth login          # dev, and its password
mkdir -p ~/.local/state/veho-dev/data/{src,dst}
echo '{"root": "'$HOME'/.local/state/veho-dev/data/src"}' > src.json
~/.local/state/veho-dev/bin/veho endpoint create src --driver file --location local --config-file src.json
```

and so on as in chapter *A first replication*. The Web UI is at `https://localhost:9443/ui/`.

| Command | What it does |
| :--- | :--- |
| `dev.sh up` | Builds veho and starts PostgreSQL and the node; after the first time it keeps the data, applies the migrations and restarts the node on the new build |
| `dev.sh down` | Stops the node and PostgreSQL; the data stay |
| `dev.sh status` | Shows whether PostgreSQL and the node run, and whether the node is ready |
| `dev.sh reset` | Removes the node's directory, the container and the volume, after typing `yes` |

`VEHO_DEV_PORT` (9443) and `VEHO_DEV_PG_PORT` (55433) change the ports, `VEHO_DEV_NAME` (`veho-dev`) the names of the container and the volume. Until version 1.0.0 the schema changes in place: when `up` says that the schema is not its own, run `reset`, then `up`.

`test/dev/check.sh` runs `dev.sh` from nothing to a job, kills the node and then PostgreSQL in the middle of a copy, and checks that the job still succeeds with an intact copy; CI runs it on every push, with `test/single/check.sh`, the same for a single node with a directory that grows into a full deployment.

## With a PostgreSQL that exists

Without a container engine, or with a PostgreSQL of your own:

1. Create the roles, the database and the schemas with `packaging/postgres/roles.sql` (chapter *The state store*). The database must be new and empty.
2. Mark it and create the schema: `veho migrate --development`, as `veho_migrator`.
3. Make the unwrap key and the KEK (chapter *The unwrap key*), and the location: `select veho.put_location('local', 'region', null);`.
4. The first tenant and the first local users, as `veho_migrator`; each prints its password once:

   ```bash
   veho bootstrap tenant dev
   veho bootstrap localuser admin --platform-admin
   veho bootstrap localuser dev --tenant dev --role tenant-admin
   ```

5. Configure the node with `mode: development` and a loopback address:

   ```yaml
   mode: development
   node: {id: dev, region: local}
   secrets: {unwrap_key: "file:/home/me/veho/unwrap.key"}
   audit: {sink: stderr}
   drivers: [{name: file, settings: {roots: [/home/me/veho/data]}}]
   api:
     listen: "127.0.0.1:9443"
     tls: {cert_file: /home/me/veho/server.crt, key_file: /home/me/veho/server.key}
   ui: {enabled: true, external_origin: "https://localhost:9443"}
   ```

6. Start it: `veho serve --config veho.yaml`, with the three DSNs in the environment (chapter *Configuring and starting veho*).

The administrators create more local users in the Web UI (*Operator's Guide*, Web UI) or with `veho localuser create`. A new user, or one whose password was reset, changes the password at the first sign-in.
