-- 001_core: the whole schema until a first deployment exists; until then it
-- is edited in place, never extended by new migrations. The core tables of
-- .specs/veho-store.md §3, their row-level security (§4) and the privileges
-- of veho_api and veho_worker (§2); then the secrets (veho-secrets.md §2),
-- the engine's lease renewal and the housekeeping's cross-tenant functions
-- (veho-engine.md §7). Runs as veho_migrator, which owns the schema veho
-- (packaging/postgres/roles.sql).

GRANT USAGE ON SCHEMA veho TO veho_api, veho_worker;
-- the start-up check of the schema version (STO-C4)
GRANT SELECT ON veho.schema_migrations TO veho_api, veho_worker;

-- The tenant of the transaction (§4.1): NULL when unset or empty, so that a
-- statement without a tenant sees and changes nothing.
CREATE FUNCTION veho.current_tenant() RETURNS uuid
LANGUAGE sql STABLE
AS $$ SELECT nullif(current_setting('veho.tenant_id', true), '')::uuid $$;

CREATE TABLE veho.tenants (
	id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	-- 'platform' names the platform administrators' calls (veho-authentication.md §4)
	name       text NOT NULL UNIQUE CHECK (name NOT IN ('', 'platform')),
	state      text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'suspended')),
	quotas     jsonb NOT NULL DEFAULT '{}',
	-- the tenant's own settings, such as inline_policies (veho-api-server.md §5.1)
	settings   jsonb NOT NULL DEFAULT '{}',
	created_at timestamptz NOT NULL DEFAULT now()
);

-- The topology (veho-distribution-policy.md §2): platform configuration.
CREATE TABLE veho.locations (
	id         text PRIMARY KEY CHECK (id <> ''),
	level      text NOT NULL CHECK (level <> ''),
	parent_id  text REFERENCES veho.locations (id),
	created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE veho.endpoints (
	id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id      uuid NOT NULL REFERENCES veho.tenants (id),
	name           text NOT NULL CHECK (name <> ''),
	location_id    text NOT NULL REFERENCES veho.locations (id),
	driver         text NOT NULL CHECK (driver <> ''),
	config         jsonb NOT NULL DEFAULT '{}',
	credential_ref text,
	created_at     timestamptz NOT NULL DEFAULT now(),
	UNIQUE (tenant_id, id),
	UNIQUE (tenant_id, name)
);

CREATE TABLE veho.policies (
	id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id  uuid NOT NULL REFERENCES veho.tenants (id),
	name       text NOT NULL CHECK (name <> ''),
	version    int NOT NULL CHECK (version > 0),
	spec       jsonb NOT NULL,
	created_at timestamptz NOT NULL DEFAULT now(),
	-- a deleted policy's versions stay, for the jobs that used them
	deleted_at timestamptz,
	UNIQUE (tenant_id, id),
	UNIQUE (tenant_id, name, version)
);

CREATE TABLE veho.jobs (
	id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id          uuid NOT NULL,
	-- the creator's identity name (veho-authentication.md §3.1)
	created_by         text NOT NULL CHECK (created_by <> ''),
	idempotency_key    text,
	source_endpoint_id uuid NOT NULL,
	source_path        text NOT NULL,
	-- the base of every read of the source once resolved: the source path,
	-- or what the source's expansion pinned it to (veho-multi-object.md §2.1)
	source_pinned      text,
	-- how the source is read (veho-oci.md §4.3) and its options (§3.1)
	source_format      text NOT NULL DEFAULT '' CHECK (source_format IN ('', 'oci-layout')),
	source_options     jsonb NOT NULL DEFAULT '{}',
	objects_total      int NOT NULL DEFAULT 0 CHECK (objects_total >= 0),
	bytes_total        bigint NOT NULL DEFAULT 0 CHECK (bytes_total >= 0),
	policy             jsonb NOT NULL,
	policy_ref         uuid,
	state              text NOT NULL DEFAULT 'ACCEPTED'
		CHECK (state IN ('ACCEPTED', 'RUNNING', 'SUCCEEDED', 'FAILED', 'CANCELLED')),
	copies_done        int NOT NULL DEFAULT 0 CHECK (copies_done >= 0),
	satisfied_at       timestamptz,
	completed_at       timestamptz,
	settled_at         timestamptz,
	deadline_at        timestamptz,
	cancel_requested   boolean NOT NULL DEFAULT false,
	created_at         timestamptz NOT NULL DEFAULT now(),
	updated_at         timestamptz NOT NULL DEFAULT now(),
	finished_at        timestamptz,
	last_error         jsonb,
	labels             jsonb NOT NULL DEFAULT '{}',
	-- the hash of the request, so that an idempotency key reused with
	-- another request is refused (API-4)
	request_sha256     bytea,
	UNIQUE (tenant_id, id),
	UNIQUE (tenant_id, created_by, idempotency_key),
	FOREIGN KEY (tenant_id, source_endpoint_id) REFERENCES veho.endpoints (tenant_id, id),
	FOREIGN KEY (tenant_id, policy_ref) REFERENCES veho.policies (tenant_id, id)
);
CREATE INDEX jobs_tenant_state ON veho.jobs (tenant_id, state, created_at);

-- The objects of a job (veho-multi-object.md §3): one for a single object,
-- with an empty key; set by resolve, immutable but for the digest.
CREATE TABLE veho.job_objects (
	tenant_id    uuid NOT NULL,
	job_id       uuid NOT NULL,
	object_no    int NOT NULL CHECK (object_no >= 0),
	key          text NOT NULL CHECK (length(key) <= 1024),
	phase        int NOT NULL DEFAULT 0 CHECK (phase >= 0),
	size         bigint NOT NULL CHECK (size >= 0),
	version      text NOT NULL DEFAULT '',
	part_size    bigint NOT NULL CHECK (part_size > 0),
	content_type text NOT NULL DEFAULT '',
	sha256       text NOT NULL DEFAULT '' CHECK (sha256 ~ '^([0-9a-f]{64})?$'),
	-- the veho digest of the parts, set by the first verified copy (§4.4)
	digest       text,
	-- an object the expansion made (veho-oci.md §12), read from here
	data         bytea CHECK (data IS NULL OR length(data) = size),
	PRIMARY KEY (job_id, object_no),
	UNIQUE (job_id, key),
	FOREIGN KEY (tenant_id, job_id) REFERENCES veho.jobs (tenant_id, id) ON DELETE CASCADE
);

-- The destinations of a job (veho-multi-object.md §3), one per entry of its
-- policy, made at submission: the counters are kept by transfers_count, the
-- state follows from them, and the job's rule is evaluated over these rows.
CREATE TABLE veho.job_destinations (
	tenant_id         uuid NOT NULL,
	job_id            uuid NOT NULL,
	dest_no           int NOT NULL CHECK (dest_no >= 0),
	endpoint_id       uuid NOT NULL,
	path              text NOT NULL,
	position          jsonb NOT NULL,
	objects_total     int NOT NULL DEFAULT 0 CHECK (objects_total >= 0),
	objects_succeeded int NOT NULL DEFAULT 0 CHECK (objects_succeeded >= 0),
	objects_failed    int NOT NULL DEFAULT 0 CHECK (objects_failed >= 0),
	objects_cancelled int NOT NULL DEFAULT 0 CHECK (objects_cancelled >= 0),
	-- stopped by a cancel, a deadline or the rule: what is not done is cancelled
	stopped           boolean NOT NULL DEFAULT false,
	state             text NOT NULL GENERATED ALWAYS AS (CASE
		WHEN objects_failed > 0 THEN 'FAILED'
		WHEN objects_total > 0 AND objects_succeeded = objects_total THEN 'SUCCEEDED'
		WHEN stopped AND objects_succeeded + objects_failed + objects_cancelled = objects_total THEN 'CANCELLED'
		WHEN objects_total = 0 THEN 'PENDING'
		ELSE 'RUNNING' END) STORED,
	PRIMARY KEY (job_id, dest_no),
	FOREIGN KEY (tenant_id, job_id) REFERENCES veho.jobs (tenant_id, id) ON DELETE CASCADE,
	FOREIGN KEY (tenant_id, endpoint_id) REFERENCES veho.endpoints (tenant_id, id)
);

CREATE TABLE veho.transfers (
	id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id               uuid NOT NULL,
	job_id                  uuid NOT NULL,
	dest_no                 int NOT NULL,
	object_no               int NOT NULL,
	destination_endpoint_id uuid NOT NULL,
	position                jsonb NOT NULL,
	-- the destination's path: the object's own, or the base of its key
	dest_path               text NOT NULL,
	-- '' when veho wrote the object, else why it did not (§2.3)
	skipped                 text NOT NULL DEFAULT '' CHECK (skipped IN ('', 'content', 'overwrite')),
	state                   text NOT NULL DEFAULT 'PENDING'
		CHECK (state IN ('PENDING', 'COPYING', 'VERIFYING', 'RETRY_WAIT', 'SUCCEEDED', 'FAILED', 'CANCELLED')),
	attempt                 int NOT NULL DEFAULT 0 CHECK (attempt >= 0),
	adoptions               int NOT NULL DEFAULT 0 CHECK (adoptions >= 0),
	-- the times housekeeping rewound the transfer's ended workflow (§7)
	rewinds                 int NOT NULL DEFAULT 0 CHECK (rewinds >= 0),
	bytes_done              bigint NOT NULL DEFAULT 0 CHECK (bytes_done >= 0),
	bytes_total             bigint CHECK (bytes_total >= 0),
	resume_token            jsonb,
	lease_owner             text,
	lease_expires_at        timestamptz,
	fence                   bigint NOT NULL DEFAULT 0,
	last_error              jsonb,
	started_at              timestamptz,
	finished_at             timestamptz,
	UNIQUE (tenant_id, id),
	UNIQUE (job_id, dest_no, object_no),
	FOREIGN KEY (tenant_id, job_id) REFERENCES veho.jobs (tenant_id, id) ON DELETE CASCADE,
	FOREIGN KEY (job_id, dest_no) REFERENCES veho.job_destinations (job_id, dest_no) ON DELETE CASCADE,
	FOREIGN KEY (job_id, object_no) REFERENCES veho.job_objects (job_id, object_no) ON DELETE CASCADE,
	FOREIGN KEY (tenant_id, destination_endpoint_id) REFERENCES veho.endpoints (tenant_id, id)
);
CREATE INDEX transfers_tenant_state ON veho.transfers (tenant_id, state);
CREATE INDEX transfers_job_dest_state ON veho.transfers (job_id, dest_no, state);
CREATE INDEX transfers_lease ON veho.transfers (lease_expires_at) WHERE state IN ('COPYING', 'VERIFYING');

CREATE TABLE veho.parts (
	tenant_id   uuid NOT NULL,
	transfer_id uuid NOT NULL,
	part_no     int NOT NULL CHECK (part_no >= 0),
	"offset"    bigint NOT NULL CHECK ("offset" >= 0),
	length      bigint NOT NULL CHECK (length >= 0),
	sha256      bytea NOT NULL CHECK (length(sha256) = 32),
	etag        text,
	state       text NOT NULL DEFAULT 'committed' CHECK (state IN ('committed')),
	PRIMARY KEY (transfer_id, part_no),
	FOREIGN KEY (tenant_id, transfer_id) REFERENCES veho.transfers (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE veho.executors (
	id          text PRIMARY KEY CHECK (id <> ''),
	region      text NOT NULL,
	app_version text NOT NULL,
	started_at  timestamptz NOT NULL DEFAULT now(),
	last_seen   timestamptz NOT NULL DEFAULT now(),
	-- how peers reach the node's API, and its round trip to the database:
	-- the API forwards its calls to the nearest (veho-forwarding.md §2.1)
	api_url     text CHECK (api_url LIKE 'https://%'),
	db_rtt_us   integer CHECK (db_rtt_us >= 0)
);

-- Immutable columns (DP-9, STO-6): a job's identity, source and policy, a
-- transfer's identity, destination and position never change.
CREATE FUNCTION veho.jobs_immutable() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
	IF (NEW.id, NEW.tenant_id, NEW.created_by, NEW.idempotency_key, NEW.source_endpoint_id, NEW.source_path, NEW.source_format, NEW.source_options,
	    NEW.policy, NEW.policy_ref, NEW.created_at, NEW.labels, NEW.request_sha256)
		IS DISTINCT FROM
		(OLD.id, OLD.tenant_id, OLD.created_by, OLD.idempotency_key, OLD.source_endpoint_id, OLD.source_path, OLD.source_format, OLD.source_options,
		 OLD.policy, OLD.policy_ref, OLD.created_at, OLD.labels, OLD.request_sha256) THEN
		RAISE EXCEPTION 'jobs: identity, source and policy are immutable' USING ERRCODE = 'integrity_constraint_violation';
	END IF;
	RETURN NEW;
END $$;
CREATE TRIGGER jobs_immutable BEFORE UPDATE ON veho.jobs FOR EACH ROW EXECUTE FUNCTION veho.jobs_immutable();

CREATE FUNCTION veho.transfers_immutable() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
	IF (NEW.id, NEW.tenant_id, NEW.job_id, NEW.dest_no, NEW.object_no, NEW.destination_endpoint_id, NEW.position, NEW.dest_path)
		IS DISTINCT FROM
		(OLD.id, OLD.tenant_id, OLD.job_id, OLD.dest_no, OLD.object_no, OLD.destination_endpoint_id, OLD.position, OLD.dest_path) THEN
		RAISE EXCEPTION 'transfers: identity, destination and position are immutable' USING ERRCODE = 'integrity_constraint_violation';
	END IF;
	RETURN NEW;
END $$;
CREATE TRIGGER transfers_immutable BEFORE UPDATE ON veho.transfers FOR EACH ROW EXECUTE FUNCTION veho.transfers_immutable();

CREATE FUNCTION veho.job_objects_immutable() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
	IF (NEW.tenant_id, NEW.job_id, NEW.object_no, NEW.key, NEW.phase, NEW.size, NEW.version, NEW.part_size, NEW.content_type, NEW.sha256)
		IS DISTINCT FROM
		(OLD.tenant_id, OLD.job_id, OLD.object_no, OLD.key, OLD.phase, OLD.size, OLD.version, OLD.part_size, OLD.content_type, OLD.sha256)
		OR (OLD.digest IS NOT NULL AND NEW.digest IS DISTINCT FROM OLD.digest) THEN
		RAISE EXCEPTION 'job_objects: an object is immutable, and its digest is set once' USING ERRCODE = 'integrity_constraint_violation';
	END IF;
	RETURN NEW;
END $$;
CREATE TRIGGER job_objects_immutable BEFORE UPDATE ON veho.job_objects FOR EACH ROW EXECUTE FUNCTION veho.job_objects_immutable();

CREATE FUNCTION veho.job_destinations_immutable() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
	IF (NEW.tenant_id, NEW.job_id, NEW.dest_no, NEW.endpoint_id, NEW.path, NEW.position)
		IS DISTINCT FROM
		(OLD.tenant_id, OLD.job_id, OLD.dest_no, OLD.endpoint_id, OLD.path, OLD.position) THEN
		RAISE EXCEPTION 'job_destinations: a destination is immutable' USING ERRCODE = 'integrity_constraint_violation';
	END IF;
	RETURN NEW;
END $$;
CREATE TRIGGER job_destinations_immutable BEFORE UPDATE ON veho.job_destinations FOR EACH ROW EXECUTE FUNCTION veho.job_destinations_immutable();

-- The destination's counters follow its transfers' terminal states, whoever
-- moves them (an end, a cancel, a retry, housekeeping): decide reads at most
-- one row per destination, never every transfer (veho-multi-object.md §3).
CREATE FUNCTION veho.transfers_count() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
	UPDATE veho.job_destinations SET
		objects_succeeded = objects_succeeded + (NEW.state = 'SUCCEEDED')::int - (OLD.state = 'SUCCEEDED')::int,
		objects_failed    = objects_failed    + (NEW.state = 'FAILED')::int    - (OLD.state = 'FAILED')::int,
		objects_cancelled = objects_cancelled + (NEW.state = 'CANCELLED')::int - (OLD.state = 'CANCELLED')::int
	 WHERE job_id = NEW.job_id AND dest_no = NEW.dest_no;
	RETURN NULL;
END $$;
CREATE TRIGGER transfers_count AFTER UPDATE OF state ON veho.transfers
	FOR EACH ROW WHEN (OLD.state IS DISTINCT FROM NEW.state) EXECUTE FUNCTION veho.transfers_count();

-- Row-level security (§4.2). The owner, veho_migrator, is exempt (no FORCE):
-- that is what lets the SECURITY DEFINER functions below cross tenants, and
-- the owner is not used at run time otherwise.
ALTER TABLE veho.tenants ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON veho.tenants
	USING (id = veho.current_tenant());

ALTER TABLE veho.endpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE veho.policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE veho.jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE veho.transfers ENABLE ROW LEVEL SECURITY;
ALTER TABLE veho.job_objects ENABLE ROW LEVEL SECURITY;
ALTER TABLE veho.job_destinations ENABLE ROW LEVEL SECURITY;
ALTER TABLE veho.parts ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON veho.endpoints
	USING (tenant_id = veho.current_tenant()) WITH CHECK (tenant_id = veho.current_tenant());
CREATE POLICY tenant_isolation ON veho.policies
	USING (tenant_id = veho.current_tenant()) WITH CHECK (tenant_id = veho.current_tenant());
CREATE POLICY tenant_isolation ON veho.jobs
	USING (tenant_id = veho.current_tenant()) WITH CHECK (tenant_id = veho.current_tenant());
CREATE POLICY tenant_isolation ON veho.transfers
	USING (tenant_id = veho.current_tenant()) WITH CHECK (tenant_id = veho.current_tenant());
CREATE POLICY tenant_isolation ON veho.parts
	USING (tenant_id = veho.current_tenant()) WITH CHECK (tenant_id = veho.current_tenant());
CREATE POLICY tenant_isolation ON veho.job_objects
	USING (tenant_id = veho.current_tenant()) WITH CHECK (tenant_id = veho.current_tenant());
CREATE POLICY tenant_isolation ON veho.job_destinations
	USING (tenant_id = veho.current_tenant()) WITH CHECK (tenant_id = veho.current_tenant());

-- Platform operations (§4.2), for the API's platform-admin calls.
CREATE FUNCTION veho.create_tenant(p_name text) RETURNS uuid
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$ INSERT INTO veho.tenants (name) VALUES (p_name) RETURNING id $$;

CREATE FUNCTION veho.put_location(p_id text, p_level text, p_parent text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	INSERT INTO veho.locations (id, level, parent_id) VALUES (p_id, p_level, p_parent)
	ON CONFLICT (id) DO UPDATE SET level = EXCLUDED.level, parent_id = EXCLUDED.parent_id
$$;

-- What crosses tenants (§4.3): identifiers and tenants only.
CREATE FUNCTION veho.expired_transfers(p_limit int) RETURNS TABLE (tenant_id uuid, transfer_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	SELECT t.tenant_id, t.id FROM veho.transfers t
	WHERE t.state IN ('COPYING', 'VERIFYING') AND t.lease_expires_at < now()
	ORDER BY t.lease_expires_at
	LIMIT p_limit
$$;

CREATE FUNCTION veho.settled_jobs_before(p_before timestamptz, p_limit int) RETURNS TABLE (tenant_id uuid, job_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	SELECT j.tenant_id, j.id FROM veho.jobs j
	WHERE j.settled_at < p_before
	ORDER BY j.settled_at
	LIMIT p_limit
$$;

REVOKE ALL ON FUNCTION veho.create_tenant(text), veho.put_location(text, text, text),
	veho.expired_transfers(int), veho.settled_jobs_before(timestamptz, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION veho.create_tenant(text), veho.put_location(text, text, text) TO veho_api;
GRANT EXECUTE ON FUNCTION veho.expired_transfers(int), veho.settled_jobs_before(timestamptz, int) TO veho_worker;

-- Privileges (§2).
GRANT SELECT ON veho.tenants, veho.locations TO veho_api, veho_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON veho.endpoints, veho.policies TO veho_api;
GRANT SELECT, INSERT, UPDATE ON veho.jobs, veho.transfers, veho.parts, veho.job_objects, veho.job_destinations TO veho_api;
GRANT SELECT ON veho.executors TO veho_api;

-- The deployment's mark (veho-deployment-modes.md §3): one row in a
-- development database, written by `veho migrate --development` on an empty
-- database and kept for good; no row in a full or single one.
CREATE TABLE veho.deployment (
	mode      text PRIMARY KEY CHECK (mode = 'development'),
	marked_at timestamptz NOT NULL DEFAULT now()
);
CREATE FUNCTION veho.deployment_kept() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
	RAISE EXCEPTION 'the deployment''s mark is kept for good (veho-deployment-modes.md §3)';
END $$;
CREATE TRIGGER deployment_kept BEFORE UPDATE OR DELETE OR TRUNCATE ON veho.deployment
	FOR EACH STATEMENT EXECUTE FUNCTION veho.deployment_kept();
CREATE FUNCTION veho.is_development() RETURNS boolean
LANGUAGE sql STABLE
AS $$ SELECT exists (SELECT 1 FROM veho.deployment) $$;
GRANT SELECT ON veho.deployment TO veho_api, veho_worker;
GRANT SELECT ON veho.endpoints, veho.policies TO veho_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON veho.jobs, veho.transfers, veho.parts, veho.job_objects, veho.job_destinations, veho.executors TO veho_worker;

-- ---------------------------------------------------------------------------
-- the tables of .specs/veho-secrets.md §2. The KEKs are stored
-- wrapped by an unwrap key that is never in the database (SEC-25); a secret
-- is a value encrypted under its own data key, wrapped by a KEK (SEC-24).

CREATE TABLE veho.kek (
	version       int PRIMARY KEY CHECK (version > 0),
	wrapped       bytea NOT NULL,
	unwrap_key_id text NOT NULL CHECK (unwrap_key_id <> ''),
	state         text NOT NULL CHECK (state IN ('active', 'retiring', 'retired')),
	created_at    timestamptz NOT NULL DEFAULT now(),
	retired_at    timestamptz
);
-- at most one active version
CREATE UNIQUE INDEX kek_one_active ON veho.kek ((true)) WHERE state = 'active';

CREATE TABLE veho.secrets (
	tenant_id   uuid NOT NULL REFERENCES veho.tenants (id),
	name        text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
	version     int NOT NULL CHECK (version > 0),
	kek_version int NOT NULL REFERENCES veho.kek (version),
	wrapped_dek bytea NOT NULL,
	ciphertext  bytea NOT NULL,
	created_at  timestamptz NOT NULL DEFAULT now(),
	updated_at  timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (tenant_id, name)
);
CREATE INDEX secrets_kek_version ON veho.secrets (kek_version);

ALTER TABLE veho.secrets ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON veho.secrets
	USING (tenant_id = veho.current_tenant()) WITH CHECK (tenant_id = veho.current_tenant());

-- A secret an endpoint references cannot be deleted (§2). credential_ref is
-- text, so this trigger stands in for a foreign key; it runs as the caller,
-- whose row-level security shows the endpoints of the secret's own tenant.
CREATE FUNCTION veho.secrets_in_use() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
	IF EXISTS (SELECT 1 FROM veho.endpoints
	           WHERE tenant_id = OLD.tenant_id AND credential_ref = 'db://' || OLD.name) THEN
		RAISE EXCEPTION 'secret % is used by an endpoint', OLD.name USING ERRCODE = '23503';
	END IF;
	RETURN OLD;
END $$;
CREATE TRIGGER secrets_in_use BEFORE DELETE ON veho.secrets
	FOR EACH ROW EXECUTE FUNCTION veho.secrets_in_use();

GRANT SELECT ON veho.kek TO veho_api, veho_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON veho.secrets TO veho_api;
GRANT SELECT ON veho.secrets TO veho_worker;

-- The background re-wrap after a KEK rotation (veho-secrets.md §6, backlog
-- 24): housekeeping, as veho_worker, reads the DEKs not under the active
-- KEK across tenants, re-wraps each one, and retires the versions left
-- unused. It sees wrapped DEKs, never a value; an update applies only if
-- the row and the active KEK are as read.
CREATE FUNCTION veho.deks_to_rewrap(p_limit int)
RETURNS TABLE (tenant_id uuid, name text, version int, kek_version int, wrapped_dek bytea, active int)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	SELECT s.tenant_id, s.name, s.version, s.kek_version, s.wrapped_dek, k.version
	FROM veho.secrets s, veho.kek k
	WHERE k.state = 'active' AND s.kek_version <> k.version
	ORDER BY s.tenant_id, s.name
	LIMIT p_limit
$$;

CREATE FUNCTION veho.rewrap_dek(p_tenant uuid, p_name text, p_version int, p_from int, p_to int, p_wrapped bytea) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	WITH u AS (
		UPDATE veho.secrets SET kek_version = p_to, wrapped_dek = p_wrapped
		WHERE tenant_id = p_tenant AND name = p_name AND version = p_version AND kek_version = p_from
			AND p_to = (SELECT version FROM veho.kek WHERE state = 'active')
		RETURNING 1)
	SELECT EXISTS (SELECT 1 FROM u)
$$;

-- The Web UI's (.specs/veho-authentication.md §6, veho-webui.md §4), here
-- because they use the KEK too, which is not retired while they do. A
-- session precedes its tenant, so it is no tenant's: the tables are reached
-- only through the functions at the end of this file. The cookie is kept as
-- its SHA-256, the tokens envelope-encrypted (SEC-24), bound to the session.
-- ui_keys holds the cluster's key of the sealed login cookie, wrapped by
-- the KEK; the first node that needs it creates it.
CREATE TABLE veho.ui_keys (
	id          int PRIMARY KEY CHECK (id = 1),
	kek_version int NOT NULL,
	wrapped     bytea NOT NULL,
	created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE veho.ui_sessions (
	id_sha256    bytea PRIMARY KEY CHECK (length(id_sha256) = 32),
	issuer       text NOT NULL,           -- the name of the api.oidc issuer
	identity     text NOT NULL,           -- oidc:<issuer>#<sub>
	subject      text NOT NULL,
	sid          text,                    -- the issuer's session, for back-channel logout
	tokens       bytea NOT NULL,
	wrapped_dek  bytea NOT NULL,
	kek_version  int NOT NULL,
	tenant       text,                    -- chosen after the login
	role         text,                    -- chosen with the tenant (veho-authentication.md §4)
	remote       text NOT NULL DEFAULT '',
	user_agent   text NOT NULL DEFAULT '',
	created_at   timestamptz NOT NULL DEFAULT now(),
	last_seen_at timestamptz NOT NULL DEFAULT now(),
	refreshed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ui_sessions_identity ON veho.ui_sessions (identity);
CREATE INDEX ui_sessions_sid ON veho.ui_sessions (issuer, sid);

CREATE FUNCTION veho.retire_keks() RETURNS SETOF int
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	UPDATE veho.kek k SET state = 'retired', retired_at = now()
	WHERE state = 'retiring' AND NOT EXISTS (SELECT 1 FROM veho.secrets s WHERE s.kek_version = k.version)
	  AND NOT EXISTS (SELECT 1 FROM veho.ui_keys u WHERE u.kek_version = k.version)
	  AND NOT EXISTS (SELECT 1 FROM veho.ui_sessions u WHERE u.kek_version = k.version)
	RETURNING version
$$;

REVOKE ALL ON FUNCTION veho.deks_to_rewrap(int), veho.rewrap_dek(uuid, text, int, int, int, bytea), veho.retire_keks() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION veho.deks_to_rewrap(int), veho.rewrap_dek(uuid, text, int, int, int, bytea), veho.retire_keks() TO veho_worker;

-- ---------------------------------------------------------------------------
-- what the engine needs across tenants (.specs/veho-engine.md
-- §7). The heartbeat renews the leases of its executor's transfers, of every
-- tenant, which row-level security would hide from veho_worker.

CREATE FUNCTION veho.renew_leases(p_executor text, p_ttl interval) RETURNS int
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	WITH renewed AS (
		UPDATE veho.transfers SET lease_expires_at = now() + p_ttl
		 WHERE lease_owner = p_executor AND state IN ('COPYING', 'VERIFYING')
		RETURNING 1
	)
	SELECT count(*)::int FROM renewed
$$;
REVOKE ALL ON FUNCTION veho.renew_leases(text, interval) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION veho.renew_leases(text, interval) TO veho_worker;

-- ---------------------------------------------------------------------------
-- the cross-tenant reads and repairs of the housekeeping
-- loop (.specs/veho-engine.md §7, veho-audit-housekeeping.md §3), as
-- SECURITY DEFINER functions for veho_worker; each returns the tenant of
-- what it found, so that the loop acts in that tenant's transaction.

-- Jobs not terminal, quiet for p_stale: their workflow is checked.
CREATE FUNCTION veho.quiet_jobs(p_stale interval, p_limit int) RETURNS TABLE (tenant_id uuid, job_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	SELECT j.tenant_id, j.id FROM veho.jobs j
	WHERE j.state IN ('ACCEPTED', 'RUNNING') AND j.updated_at < now() - p_stale
	ORDER BY j.updated_at
	LIMIT p_limit
$$;

-- Jobs not terminal past their deadline.
CREATE FUNCTION veho.expired_jobs(p_limit int) RETURNS TABLE (tenant_id uuid, job_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	SELECT j.tenant_id, j.id FROM veho.jobs j
	WHERE j.state IN ('ACCEPTED', 'RUNNING') AND j.deadline_at < now()
	ORDER BY j.deadline_at
	LIMIT p_limit
$$;

-- Counts an adoption of a transfer (the reconciler's own counter, since
-- ResumeWorkflows resets DBOS's: EXT-2d) and returns it with the tenant.
CREATE FUNCTION veho.adopted(p_transfer uuid) RETURNS TABLE (tenant_id uuid, adoptions int)
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	UPDATE veho.transfers SET adoptions = adoptions + 1 WHERE id = p_transfer
	RETURNING tenant_id, adoptions
$$;

-- The tenant of a job, for a workflow found by ID.
CREATE FUNCTION veho.job_tenant(p_job uuid) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$ SELECT tenant_id FROM veho.jobs WHERE id = p_job $$;

-- Jobs and transfers by state, for the metrics; no tenant (T-19).
CREATE FUNCTION veho.state_counts() RETURNS TABLE (kind text, state text, n bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	SELECT 'job', state, count(*) FROM veho.jobs GROUP BY state
	UNION ALL
	SELECT 'transfer', state, count(*) FROM veho.transfers GROUP BY state
$$;

REVOKE ALL ON FUNCTION veho.quiet_jobs(interval, int), veho.expired_jobs(int), veho.adopted(uuid),
	veho.job_tenant(uuid), veho.state_counts() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION veho.quiet_jobs(interval, int), veho.expired_jobs(int), veho.adopted(uuid),
	veho.job_tenant(uuid), veho.state_counts() TO veho_worker;

-- ---------------------------------------------------------------------------
-- A tenant's own roles (veho-authentication.md §3.4): sets of permissions,
-- entity.action:scope, which the API checks against its catalogue. The
-- built-in roles are in the code (internal/authz), not here.

CREATE TABLE veho.roles (
	tenant_id   uuid NOT NULL REFERENCES veho.tenants (id),
	name        text NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{0,62}$'
	              AND name NOT IN ('tenant-admin', 'operator', 'reader', 'submitter', 'integrator', 'platform-admin')),
	permissions text[] NOT NULL CHECK (cardinality(permissions) <= 256),
	created_at  timestamptz NOT NULL DEFAULT now(),
	updated_at  timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (tenant_id, name)
);

ALTER TABLE veho.roles ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON veho.roles
	USING (tenant_id = veho.current_tenant()) WITH CHECK (tenant_id = veho.current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON veho.roles TO veho_api;

-- check_roles refuses roles that are neither built in nor the tenant's own,
-- and platform-admin anywhere but alone and without a tenant. A custom
-- role's row is locked (KEY SHARE) until the end of the transaction, so that
-- a concurrent deletion waits and then finds it in use. SQLSTATE VHR02 is
-- the API's invalid_request.
CREATE FUNCTION veho.check_roles(p_tenant uuid, p_roles text[]) RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
	r text;
BEGIN
	FOREACH r IN ARRAY p_roles LOOP
		IF r = 'platform-admin' THEN
			IF p_tenant IS NOT NULL OR cardinality(p_roles) <> 1 THEN
				RAISE EXCEPTION 'platform-admin is a role of the platform, alone' USING ERRCODE = 'VHR02';
			END IF;
		ELSIF p_tenant IS NULL THEN
			RAISE EXCEPTION 'the platform has the role platform-admin only' USING ERRCODE = 'VHR02';
		ELSIF r NOT IN ('tenant-admin', 'operator', 'reader', 'submitter', 'integrator') THEN
			PERFORM 1 FROM veho.roles WHERE tenant_id = p_tenant AND name = r FOR KEY SHARE;
			IF NOT FOUND THEN
				RAISE EXCEPTION 'no role % in the tenant', r USING ERRCODE = 'VHR02';
			END IF;
		END IF;
	END LOOP;
END
$$;

-- entitlements_roles also bounds a tenant's patterns, at 1000 (AU-10):
-- counted under a lock of the tenant, so that patterns created at once are
-- counted one after the other. SQLSTATE VHP01 is the API's quota_exceeded.
CREATE FUNCTION veho.entitlements_roles() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
	PERFORM veho.check_roles(NEW.tenant_id, NEW.roles);
	IF NEW.subject_pattern IS NOT NULL THEN
		PERFORM pg_advisory_xact_lock(hashtextextended('veho.patterns:' || NEW.tenant_id::text, 0));
		IF (SELECT count(*) FROM veho.entitlements WHERE tenant_id = NEW.tenant_id AND subject_pattern IS NOT NULL) >= 1000 THEN
			RAISE EXCEPTION 'tenant % has 1000 patterns', NEW.tenant_id USING ERRCODE = 'VHP01';
		END IF;
	END IF;
	RETURN NEW;
END
$$;

CREATE FUNCTION veho.service_accounts_role() RETURNS trigger
LANGUAGE plpgsql
AS $$ BEGIN PERFORM veho.check_roles(NEW.tenant_id, ARRAY[NEW.role]); RETURN NEW; END $$;

-- ---------------------------------------------------------------------------
-- The API's service accounts and their keys (.specs/veho-api-server.md §4,
-- veho-authentication.md §8.3). A platform service account has no tenant;
-- every other one has. Grants name the account (key:<name>), so that its
-- keys rotate under them.

CREATE TABLE veho.service_accounts (
	id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id   uuid REFERENCES veho.tenants (id),
	name        text NOT NULL CHECK (name <> ''),
	-- a built-in role or the tenant's own (veho-authentication.md §3.3, §3.4)
	role        text NOT NULL,
	created_at  timestamptz NOT NULL DEFAULT now(),
	disabled_at timestamptz,
	CHECK ((role = 'platform-admin') = (tenant_id IS NULL))
);
CREATE TRIGGER service_accounts_role BEFORE INSERT OR UPDATE OF role ON veho.service_accounts
	FOR EACH ROW EXECUTE FUNCTION veho.service_accounts_role();
CREATE UNIQUE INDEX service_accounts_name ON veho.service_accounts (coalesce(tenant_id, '00000000-0000-0000-0000-000000000000'), name);

-- A key's expiry is mandatory (AU-14).
CREATE TABLE veho.api_keys (
	id                 text PRIMARY KEY CHECK (id ~ '^[a-z0-9]{12}$'),
	service_account_id uuid NOT NULL REFERENCES veho.service_accounts (id) ON DELETE CASCADE,
	tenant_id          uuid REFERENCES veho.tenants (id),
	sha256             bytea NOT NULL CHECK (length(sha256) = 32),
	created_at         timestamptz NOT NULL DEFAULT now(),
	expires_at         timestamptz NOT NULL,
	revoked_at         timestamptz,
	last_used_at       timestamptz
);
CREATE INDEX api_keys_account ON veho.api_keys (service_account_id);

-- in_platform is true in the transactions of the platform's scope
-- (store.InScope without a tenant): only they see the platform's accounts.
CREATE FUNCTION veho.in_platform() RETURNS boolean
LANGUAGE sql STABLE
AS $$ SELECT coalesce(current_setting('veho.platform', true), '') = 'on' $$;

ALTER TABLE veho.service_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE veho.api_keys ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON veho.service_accounts
	USING (tenant_id = veho.current_tenant() OR (tenant_id IS NULL AND veho.in_platform()))
	WITH CHECK (tenant_id = veho.current_tenant() OR (tenant_id IS NULL AND veho.in_platform()));
CREATE POLICY tenant_isolation ON veho.api_keys
	USING (tenant_id = veho.current_tenant() OR (tenant_id IS NULL AND veho.in_platform()))
	WITH CHECK (tenant_id = veho.current_tenant() OR (tenant_id IS NULL AND veho.in_platform()));

-- At most 3 active keys an account: the account's row is locked, so that
-- keys created at once are counted one after the other. SQLSTATE VHK03
-- is the API's too_many_keys.
CREATE FUNCTION veho.api_keys_limit() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
	PERFORM 1 FROM veho.service_accounts WHERE id = NEW.service_account_id FOR UPDATE;
	IF (SELECT count(*) FROM veho.api_keys
	     WHERE service_account_id = NEW.service_account_id AND revoked_at IS NULL AND expires_at > now()) >= 3 THEN
		RAISE EXCEPTION 'service account % has 3 active keys', NEW.service_account_id USING ERRCODE = 'VHK03';
	END IF;
	RETURN NEW;
END
$$;
CREATE TRIGGER api_keys_limit BEFORE INSERT ON veho.api_keys
	FOR EACH ROW EXECUTE FUNCTION veho.api_keys_limit();

-- authenticate_key returns the service account of a key, before the tenant
-- is known; the caller compares the hash. It records the use at most once
-- a minute.
CREATE FUNCTION veho.authenticate_key(p_id text)
RETURNS TABLE (tenant_id uuid, tenant text, name text, role text, permissions text[], sha256 bytea, valid boolean)
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	WITH k AS (
		UPDATE veho.api_keys SET last_used_at = now()
		 WHERE id = p_id AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')
		RETURNING id
	)
	SELECT s.tenant_id, coalesce((SELECT t.name FROM veho.tenants t WHERE t.id = s.tenant_id), 'platform'), s.name, s.role,
	       (SELECT r.permissions FROM veho.roles r WHERE r.tenant_id = s.tenant_id AND r.name = s.role), a.sha256,
	       a.revoked_at IS NULL AND a.expires_at > now() AND s.disabled_at IS NULL
	         AND (s.tenant_id IS NULL OR (SELECT t.state = 'active' FROM veho.tenants t WHERE t.id = s.tenant_id))
	  FROM veho.api_keys a JOIN veho.service_accounts s ON s.id = a.service_account_id
	 WHERE a.id = p_id
$$;
REVOKE ALL ON FUNCTION veho.authenticate_key(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION veho.authenticate_key(text) TO veho_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON veho.service_accounts TO veho_api;
GRANT SELECT, INSERT, UPDATE ON veho.api_keys TO veho_api;

-- ---------------------------------------------------------------------------
-- OIDC and SPIFFE identities (.specs/veho-api-server.md §4.4): an
-- entitlement gives one subject, or the members of one group, of an issuer
-- (an OIDC issuer or a SPIFFE trust domain) a role in a tenant, or the
-- platform-admin role.

-- Managed access (veho-authentication.md §9): what ligo's plugin, an
-- integrator, keeps in step with its bindings: an entitlement of a pattern
-- with the role submitter, and its grants on one policy. external_ref is
-- unique per owner, the identity that created it; a suspended one matches
-- nobody, and a put does not lift that.
CREATE TABLE veho.managed_access (
	id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id    uuid NOT NULL REFERENCES veho.tenants (id),
	owner        text NOT NULL CHECK (owner <> ''),
	external_ref text NOT NULL CHECK (external_ref ~ '^[A-Za-z0-9._:-]{1,128}$'),
	trust_domain text NOT NULL CHECK (trust_domain <> ''),
	pattern      text NOT NULL CHECK (pattern <> '' AND octet_length(pattern) <= 512),
	policy       text NOT NULL CHECK (policy <> ''),
	permissions  text[] NOT NULL CHECK (cardinality(permissions) >= 1 AND permissions <@ ARRAY['submit', 'view']),
	suspended_at timestamptz,
	created_at   timestamptz NOT NULL DEFAULT now(),
	updated_at   timestamptz NOT NULL DEFAULT now(),
	UNIQUE (tenant_id, owner, external_ref)
);

ALTER TABLE veho.managed_access ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON veho.managed_access
	USING (tenant_id = veho.current_tenant()) WITH CHECK (tenant_id = veho.current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON veho.managed_access TO veho_api;

CREATE TABLE veho.entitlements (
	id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id  uuid REFERENCES veho.tenants (id),
	-- local: a local user of a development database, whose issuer is 'local';
	-- ldap: a person of a directory, whose issuer is the directory's name
	kind       text NOT NULL CHECK (kind IN ('oidc', 'spiffe', 'local', 'ldap')),
	issuer     text NOT NULL CHECK (issuer <> ''),
	subject    text CHECK (subject <> ''),
	"group"    text CHECK ("group" <> ''),
	-- an RE2 pattern of SPIFFE IDs, matched whole by the API (§8.1)
	subject_pattern text CHECK (subject_pattern <> '' AND octet_length(subject_pattern) <= 512),
	-- the managed access it belongs to, if any: it goes with it (§9)
	managed_access_id uuid REFERENCES veho.managed_access (id) ON DELETE CASCADE,
	-- the roles it makes available; a call activates one (veho-authentication.md §4)
	-- built in or the tenant's own (check_roles)
	roles      text[] NOT NULL CHECK (cardinality(roles) BETWEEN 1 AND 16),
	CHECK (kind <> 'local' OR (issuer = 'local' AND subject_pattern IS NULL)),
	CHECK (kind <> 'ldap' OR (issuer <> 'local' AND subject_pattern IS NULL)),
	created_at timestamptz NOT NULL DEFAULT now(),
	CHECK (num_nonnulls(subject, "group", subject_pattern) = 1),
	CHECK (subject_pattern IS NULL OR (kind = 'spiffe' AND tenant_id IS NOT NULL)),
	CHECK ((tenant_id IS NULL) = (roles = ARRAY['platform-admin']))
);
CREATE INDEX entitlements_lookup ON veho.entitlements (kind, issuer);
CREATE TRIGGER entitlements_roles BEFORE INSERT OR UPDATE OF roles ON veho.entitlements
	FOR EACH ROW EXECUTE FUNCTION veho.entitlements_roles();

ALTER TABLE veho.entitlements ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON veho.entitlements
	USING (tenant_id = veho.current_tenant()) WITH CHECK (tenant_id = veho.current_tenant());

-- entitlements_for returns the entitlements of an identity in the active tenant
-- that the caller named, or its platform-admin ones for 'platform'; another
-- tenant's can change nothing (veho-authentication.md §4). It returns the issuer's
-- patterns in that tenant too, which the caller matches (RE2, §8.1).
CREATE FUNCTION veho.entitlements_for(p_tenant text, p_kind text, p_issuer text, p_subject text, p_groups text[])
RETURNS TABLE (id uuid, tenant_id uuid, roles text[], custom jsonb, pattern text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	SELECT e.id, e.tenant_id, e.roles,
	       (SELECT jsonb_object_agg(r.name, r.permissions) FROM veho.roles r WHERE r.tenant_id = e.tenant_id AND r.name = ANY (e.roles)),
	       e.subject_pattern
	  FROM veho.entitlements e
	 WHERE e.kind = p_kind AND e.issuer = p_issuer
	   AND (e.subject = p_subject OR e."group" = ANY (p_groups) OR e.subject_pattern IS NOT NULL)
	   -- a suspended managed access matches nobody (§9)
	   AND NOT EXISTS (SELECT 1 FROM veho.managed_access m WHERE m.id = e.managed_access_id AND m.suspended_at IS NOT NULL)
	   AND CASE WHEN p_tenant = 'platform' THEN e.tenant_id IS NULL
	            ELSE e.tenant_id = (SELECT t.id FROM veho.tenants t WHERE t.name = p_tenant AND t.state = 'active') END
$$;
REVOKE ALL ON FUNCTION veho.entitlements_for(text, text, text, text, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION veho.entitlements_for(text, text, text, text, text[]) TO veho_api;
GRANT SELECT, INSERT, DELETE ON veho.entitlements TO veho_api;

-- entitlements_of returns an identity's entitlements in every active tenant,
-- by the tenant's name, 'platform' for its platform-admin ones: what WhoAmI
-- answers (veho-authentication.md §4). The caller unions each tenant's
-- roles of all of them, as the roles available there.
CREATE FUNCTION veho.entitlements_of(p_kind text, p_issuer text, p_subject text, p_groups text[])
RETURNS TABLE (tenant text, roles text[])
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	SELECT coalesce(t.name, 'platform'), e.roles FROM veho.entitlements e LEFT JOIN veho.tenants t ON t.id = e.tenant_id
	 WHERE e.kind = p_kind AND e.issuer = p_issuer
	   AND (e.subject = p_subject OR e."group" = ANY (p_groups))
	   AND (e.tenant_id IS NULL OR t.state = 'active')
	 ORDER BY 1
$$;
REVOKE ALL ON FUNCTION veho.entitlements_of(text, text, text, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION veho.entitlements_of(text, text, text, text[]) TO veho_api;

-- ---------------------------------------------------------------------------
-- Grants on named policies (.specs/veho-api-server.md §5.1, SEC-21): a
-- grantee (an identity name or a group, veho-authentication.md §3.1) gets submit,
-- view, read or manage on a policy, or the tenant-wide submit_inline.

CREATE TABLE veho.policy_grants (
	tenant_id  uuid NOT NULL REFERENCES veho.tenants (id),
	policy     text CHECK (policy <> ''),
	grantee    text NOT NULL CHECK (grantee ~ '^(key:.+|(oidc|group):[^#]+#.+|spiffe://.+|entitlement:[0-9a-f-]{36})$'),
	-- an entitlement:<id> grant goes with its entitlement (§3.1)
	entitlement_id uuid REFERENCES veho.entitlements (id) ON DELETE CASCADE,
	CHECK ((entitlement_id IS NOT NULL) = (grantee LIKE 'entitlement:%')),
	permission text NOT NULL CHECK (permission IN ('submit', 'view', 'read', 'manage', 'submit_inline')),
	created_at timestamptz NOT NULL DEFAULT now(),
	CHECK ((permission = 'submit_inline') = (policy IS NULL))
);
CREATE UNIQUE INDEX policy_grants_unique ON veho.policy_grants (tenant_id, coalesce(policy, ''), grantee, permission);

ALTER TABLE veho.policy_grants ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON veho.policy_grants
	USING (tenant_id = veho.current_tenant()) WITH CHECK (tenant_id = veho.current_tenant());
GRANT SELECT, INSERT, DELETE ON veho.policy_grants TO veho_api;

-- ---------------------------------------------------------------------------
-- Administration (.specs/veho-api-server.md §5.2): a platform administrator
-- has no tenant, so its reads and changes of tenants cross them; a tenant
-- admin changes its own tenant's settings.

CREATE FUNCTION veho.list_tenants() RETURNS TABLE (id uuid, name text, state text, quotas jsonb, settings jsonb, created_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$ SELECT id, name, state, quotas, settings, created_at FROM veho.tenants ORDER BY name $$;

CREATE FUNCTION veho.update_tenant(p_id uuid, p_state text, p_quotas jsonb)
RETURNS TABLE (id uuid, name text, state text, quotas jsonb, settings jsonb, created_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	UPDATE veho.tenants t SET state = coalesce(p_state, t.state), quotas = coalesce(p_quotas, t.quotas)
	 WHERE t.id = p_id
	RETURNING t.id, t.name, t.state, t.quotas, t.settings, t.created_at
$$;

CREATE FUNCTION veho.set_tenant_settings(p_settings jsonb) RETURNS jsonb
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$ UPDATE veho.tenants SET settings = p_settings WHERE id = veho.current_tenant() RETURNING settings $$;

REVOKE ALL ON FUNCTION veho.list_tenants(), veho.update_tenant(uuid, text, jsonb), veho.set_tenant_settings(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION veho.list_tenants(), veho.update_tenant(uuid, text, jsonb), veho.set_tenant_settings(jsonb) TO veho_api;

-- ---------------------------------------------------------------------------
-- Webhooks (.specs/veho-webhooks.md): a tenant's HTTPS URLs, and the outbox
-- of the events they receive. An event is written by a trigger, in the
-- transaction that moves a job to a terminal state (INV-1), whichever code
-- path does it. The secret of a webhook is in the secret store, under
-- webhook.<id> (and webhook.<id>.prev during a rotation): never here.

CREATE TABLE veho.webhooks (
	id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id            uuid NOT NULL REFERENCES veho.tenants (id),
	name                 text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
	url                  text NOT NULL CHECK (url ~ '^https://' AND length(url) <= 2048),
	events               text[] NOT NULL CHECK (events <> '{}' AND events <@ ARRAY['job.succeeded', 'job.failed', 'job.cancelled']),
	enabled              boolean NOT NULL DEFAULT true,
	disabled_reason      text,
	-- while set and in the future, deliveries are signed with the previous
	-- secret too
	prev_secret_until    timestamptz,
	consecutive_failures int NOT NULL DEFAULT 0,
	created_at           timestamptz NOT NULL DEFAULT now(),
	last_success_at      timestamptz,
	last_failure_at      timestamptz,
	UNIQUE (tenant_id, name),
	UNIQUE (tenant_id, id)
);

CREATE TABLE veho.webhook_outbox (
	id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id       uuid NOT NULL,
	webhook_id      uuid NOT NULL,
	event_type      text NOT NULL,
	payload         jsonb NOT NULL,
	created_at      timestamptz NOT NULL DEFAULT now(),
	state           text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'delivered', 'abandoned')),
	attempts        int NOT NULL DEFAULT 0,
	next_attempt_at timestamptz NOT NULL DEFAULT now(),
	finished_at     timestamptz,
	last_class      text,
	FOREIGN KEY (tenant_id, webhook_id) REFERENCES veho.webhooks (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX webhook_outbox_pending ON veho.webhook_outbox (webhook_id, created_at) WHERE state = 'pending';
CREATE INDEX webhook_outbox_finished ON veho.webhook_outbox (finished_at) WHERE state <> 'pending';

ALTER TABLE veho.webhooks ENABLE ROW LEVEL SECURITY;
ALTER TABLE veho.webhook_outbox ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON veho.webhooks
	USING (tenant_id = veho.current_tenant()) WITH CHECK (tenant_id = veho.current_tenant());
CREATE POLICY tenant_isolation ON veho.webhook_outbox
	USING (tenant_id = veho.current_tenant()) WITH CHECK (tenant_id = veho.current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON veho.webhooks TO veho_api;
GRANT SELECT ON veho.webhook_outbox TO veho_api;
GRANT SELECT ON veho.webhooks TO veho_worker;

-- The event of a job that reaches a terminal state. A job that is reopened
-- (retry) and settles again is announced again, with its own event id.
CREATE FUNCTION veho.job_settled_event() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
DECLARE
	ev text := CASE NEW.state WHEN 'SUCCEEDED' THEN 'job.succeeded' WHEN 'FAILED' THEN 'job.failed' ELSE 'job.cancelled' END;
	done int;
	failed int;
BEGIN
	IF NOT EXISTS (SELECT 1 FROM veho.webhooks w WHERE w.tenant_id = NEW.tenant_id AND w.enabled AND ev = ANY (w.events)) THEN
		RETURN NEW;
	END IF;
	SELECT count(*) FILTER (WHERE d.state = 'SUCCEEDED'), count(*) FILTER (WHERE d.state = 'FAILED')
	  INTO done, failed FROM veho.job_destinations d WHERE d.job_id = NEW.id;
	INSERT INTO veho.webhook_outbox (tenant_id, webhook_id, event_type, payload)
	SELECT w.tenant_id, w.id, ev, jsonb_build_object(
		'tenant_id', NEW.tenant_id,
		'job', jsonb_build_object('id', NEW.id, 'state', NEW.state,
			'settled_at', coalesce(NEW.settled_at, NEW.finished_at, now()),
			'destinations', jsonb_build_object('succeeded', done, 'failed', failed)))
	FROM veho.webhooks w WHERE w.tenant_id = NEW.tenant_id AND w.enabled AND ev = ANY (w.events);
	RETURN NEW;
END $$;
CREATE TRIGGER jobs_settled_event AFTER UPDATE OF state ON veho.jobs
	FOR EACH ROW WHEN (NEW.state IN ('SUCCEEDED', 'FAILED', 'CANCELLED') AND OLD.state IS DISTINCT FROM NEW.state)
	EXECUTE FUNCTION veho.job_settled_event();

-- What the dispatcher (veho_worker) does across tenants: the head of each
-- webhook's queue when it is due, the outcome of a delivery, and the
-- retention. Per-webhook queues: a stuck webhook delays only itself (W-6).
CREATE FUNCTION veho.due_webhook_events(p_limit int)
RETURNS TABLE (id uuid, tenant_id uuid, webhook_id uuid, event_type text, payload jsonb, created_at timestamptz, attempts int,
               url text, prev_secret_until timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	SELECT h.id, h.tenant_id, h.webhook_id, h.event_type, h.payload, h.created_at, h.attempts, w.url, w.prev_secret_until
	  FROM (SELECT DISTINCT ON (o.webhook_id) o.* FROM veho.webhook_outbox o WHERE o.state = 'pending'
	         ORDER BY o.webhook_id, o.created_at) h
	  JOIN veho.webhooks w ON w.id = h.webhook_id AND w.enabled
	 WHERE h.next_attempt_at <= now()
	 ORDER BY h.next_attempt_at
	 LIMIT p_limit
$$;

-- p_ok: delivered; otherwise the event waits p_wait, or is abandoned after
-- p_max attempts, and a webhook that fails p_disable times in a row is
-- disabled. Returns the event's new state and whether the webhook was
-- disabled by this call.
CREATE FUNCTION veho.webhook_delivered(p_id uuid, p_ok boolean, p_class text, p_wait interval, p_max int, p_disable int)
RETURNS TABLE (state text, disabled boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
DECLARE
	wh uuid;
	n int;
	st text;
	dis boolean := false;
BEGIN
	IF p_ok THEN
		UPDATE veho.webhook_outbox o SET state = 'delivered', attempts = o.attempts + 1, finished_at = now(), last_class = p_class
		 WHERE o.id = p_id AND o.state = 'pending' RETURNING o.webhook_id INTO wh;
		UPDATE veho.webhooks w SET consecutive_failures = 0, last_success_at = now() WHERE w.id = wh;
		RETURN QUERY SELECT 'delivered'::text, false;
		RETURN;
	END IF;
	UPDATE veho.webhook_outbox o
	   SET attempts = o.attempts + 1, last_class = p_class,
	       state = CASE WHEN o.attempts + 1 >= p_max THEN 'abandoned' ELSE 'pending' END,
	       finished_at = CASE WHEN o.attempts + 1 >= p_max THEN now() END,
	       next_attempt_at = now() + p_wait
	 WHERE o.id = p_id AND o.state = 'pending' RETURNING o.webhook_id, o.state INTO wh, st;
	UPDATE veho.webhooks w SET consecutive_failures = w.consecutive_failures + 1, last_failure_at = now() WHERE w.id = wh
	RETURNING w.consecutive_failures INTO n;
	IF n >= p_disable THEN
		UPDATE veho.webhooks w SET enabled = false, disabled_reason = n || ' consecutive failed deliveries'
		 WHERE w.id = wh AND w.enabled;
		dis := FOUND;
	END IF;
	RETURN QUERY SELECT coalesce(st, 'pending'), dis;
END $$;

-- Retention (§3.4): delivered and abandoned events after their own times,
-- anything older than the abandoned time, and the oldest pending events of
-- a webhook beyond p_cap, abandoned. Returns the events abandoned for the cap.
CREATE FUNCTION veho.purge_webhook_outbox(p_delivered interval, p_abandoned interval, p_cap int) RETURNS int
LANGUAGE plpgsql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
DECLARE capped int;
BEGIN
	DELETE FROM veho.webhook_outbox o WHERE
		(o.state = 'delivered' AND o.finished_at < now() - p_delivered)
		OR (o.state = 'abandoned' AND o.finished_at < now() - p_abandoned)
		OR (o.state = 'pending' AND o.created_at < now() - p_abandoned);
	WITH ranked AS (
		SELECT o.id, row_number() OVER (PARTITION BY o.webhook_id ORDER BY o.created_at DESC) AS r
		  FROM veho.webhook_outbox o WHERE o.state = 'pending')
	UPDATE veho.webhook_outbox o SET state = 'abandoned', finished_at = now(), last_class = 'capped'
	  FROM ranked WHERE ranked.id = o.id AND ranked.r > p_cap;
	GET DIAGNOSTICS capped = ROW_COUNT;
	RETURN capped;
END $$;

-- Pending events across tenants, for the metric (no tenant is named).
CREATE FUNCTION veho.webhook_outbox_pending() RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$ SELECT count(*) FROM veho.webhook_outbox WHERE state = 'pending' $$;

REVOKE ALL ON FUNCTION veho.job_settled_event(), veho.due_webhook_events(int),
	veho.webhook_delivered(uuid, boolean, text, interval, int, int), veho.purge_webhook_outbox(interval, interval, int),
	veho.webhook_outbox_pending() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION veho.due_webhook_events(int), veho.webhook_delivered(uuid, boolean, text, interval, int, int),
	veho.purge_webhook_outbox(interval, interval, int), veho.webhook_outbox_pending() TO veho_worker;

-- ---------------------------------------------------------------------------
-- The endpoints' network checks (.specs/veho-network-checks.md §4): the
-- flows, found by the API node, and each executor's results.

CREATE TABLE veho.endpoint_checks (
	id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id   uuid NOT NULL,
	endpoint_id uuid NOT NULL,
	flows       jsonb NOT NULL DEFAULT '[]',
	error       text,
	nodes       text[] NOT NULL,
	created_at  timestamptz NOT NULL DEFAULT now(),
	UNIQUE (tenant_id, id),
	FOREIGN KEY (tenant_id, endpoint_id) REFERENCES veho.endpoints (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX endpoint_checks_endpoint ON veho.endpoint_checks (endpoint_id, created_at DESC);

CREATE TABLE veho.endpoint_check_results (
	check_id   uuid NOT NULL,
	tenant_id  uuid NOT NULL,
	node_id    text NOT NULL,
	region     text NOT NULL,
	results    jsonb NOT NULL,
	checked_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (check_id, node_id),
	FOREIGN KEY (tenant_id, check_id) REFERENCES veho.endpoint_checks (tenant_id, id) ON DELETE CASCADE
);

ALTER TABLE veho.endpoint_checks ENABLE ROW LEVEL SECURITY;
ALTER TABLE veho.endpoint_check_results ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON veho.endpoint_checks
	USING (tenant_id = veho.current_tenant()) WITH CHECK (tenant_id = veho.current_tenant());
CREATE POLICY tenant_isolation ON veho.endpoint_check_results
	USING (tenant_id = veho.current_tenant()) WITH CHECK (tenant_id = veho.current_tenant());
GRANT SELECT, INSERT, DELETE ON veho.endpoint_checks TO veho_api;
GRANT SELECT ON veho.endpoint_check_results TO veho_api;
GRANT SELECT ON veho.endpoint_checks TO veho_worker;
GRANT SELECT, INSERT ON veho.endpoint_check_results TO veho_worker;

-- The checks this executor has to answer, across tenants: it names it, the
-- check is not older than p_within, and it has not answered.
CREATE FUNCTION veho.pending_endpoint_checks(p_node text, p_within interval) RETURNS TABLE (tenant_id uuid, check_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	SELECT c.tenant_id, c.id FROM veho.endpoint_checks c
	WHERE p_node = ANY (c.nodes) AND c.created_at > now() - p_within
	  AND NOT EXISTS (SELECT 1 FROM veho.endpoint_check_results r WHERE r.check_id = c.id AND r.node_id = p_node)
	ORDER BY c.created_at
	LIMIT 16
$$;
REVOKE ALL ON FUNCTION veho.pending_endpoint_checks(text, interval) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION veho.pending_endpoint_checks(text, interval) TO veho_worker;

-- The endpoints due for a periodic network check (veho-network-checks.md
-- §11), across tenants: identifiers only; never checked first, then the
-- oldest check.
CREATE FUNCTION veho.due_endpoint_checks(p_interval interval, p_limit int) RETURNS TABLE (tenant_id uuid, endpoint_name text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	SELECT e.tenant_id, e.name FROM veho.endpoints e
	LEFT JOIN LATERAL (SELECT max(c.created_at) AS last FROM veho.endpoint_checks c WHERE c.endpoint_id = e.id) l ON true
	WHERE l.last IS NULL OR l.last < now() - p_interval
	ORDER BY l.last NULLS FIRST, e.created_at
	LIMIT p_limit
$$;

-- The endpoints whose latest complete check has a flow unreachable from
-- some node, across tenants, for the metric (no tenant is named).
CREATE FUNCTION veho.unreachable_endpoints() RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	SELECT count(*) FROM veho.endpoints e
	CROSS JOIN LATERAL (
		SELECT c.id FROM veho.endpoint_checks c
		WHERE c.endpoint_id = e.id
		  AND (SELECT count(*) FROM veho.endpoint_check_results r WHERE r.check_id = c.id) >= cardinality(c.nodes)
		ORDER BY c.created_at DESC LIMIT 1) last
	WHERE EXISTS (SELECT 1 FROM veho.endpoint_check_results r, jsonb_array_elements(r.results) x
	              WHERE r.check_id = last.id AND x->>'status' = 'unreachable')
$$;
REVOKE ALL ON FUNCTION veho.due_endpoint_checks(interval, int), veho.unreachable_endpoints() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION veho.due_endpoint_checks(interval, int), veho.unreachable_endpoints() TO veho_worker;

-- ---------------------------------------------------------------------------
-- Web UI sessions (.specs/veho-authentication.md §6, veho-webui.md §4): the
-- tables are with the secrets', above; reached only through these functions.

CREATE FUNCTION veho.ui_key() RETURNS TABLE (kek_version int, wrapped bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$ SELECT k.kek_version, k.wrapped FROM veho.ui_keys k $$;

-- ui_key_rewrap re-wraps the key under the active KEK, unless another node
-- did first.
CREATE FUNCTION veho.ui_key_rewrap(p_old int, p_new int, p_wrapped bytea) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$ UPDATE veho.ui_keys SET kek_version = p_new, wrapped = p_wrapped WHERE id = 1 AND kek_version = p_old $$;

-- ui_key_put stores the key unless another node stored one first.
CREATE FUNCTION veho.ui_key_put(p_kek_version int, p_wrapped bytea) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$ INSERT INTO veho.ui_keys (id, kek_version, wrapped) VALUES (1, p_kek_version, p_wrapped) ON CONFLICT (id) DO NOTHING $$;

CREATE FUNCTION veho.ui_session_create(p_id bytea, p_issuer text, p_identity text, p_subject text, p_sid text,
	p_tokens bytea, p_wrapped_dek bytea, p_kek_version int, p_remote text, p_user_agent text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	INSERT INTO veho.ui_sessions (id_sha256, issuer, identity, subject, sid, tokens, wrapped_dek, kek_version, remote, user_agent)
	VALUES (p_id, p_issuer, p_identity, p_subject, nullif(p_sid, ''), p_tokens, p_wrapped_dek, p_kek_version, left(p_remote, 64), left(p_user_agent, 256))
$$;

-- ui_session_use returns a live session and records its use; a session past
-- its idle or absolute timeout is deleted and returns nothing.
CREATE FUNCTION veho.ui_session_use(p_id bytea, p_idle interval, p_absolute interval)
RETURNS TABLE (issuer text, identity text, tenant text, role text, tokens bytea, wrapped_dek bytea, kek_version int)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
BEGIN
	DELETE FROM veho.ui_sessions s
	 WHERE s.id_sha256 = p_id AND (s.last_seen_at < now() - p_idle OR s.created_at < now() - p_absolute);
	RETURN QUERY UPDATE veho.ui_sessions s SET last_seen_at = now() WHERE s.id_sha256 = p_id
		RETURNING s.issuer, s.identity, s.tenant, s.role, s.tokens, s.wrapped_dek, s.kek_version;
END
$$;

-- ui_session_lock locks a session for the refresh of its tokens, in the
-- caller's transaction, since nodes share sessions and refresh tokens may
-- rotate.
CREATE FUNCTION veho.ui_session_lock(p_id bytea)
RETURNS TABLE (tokens bytea, wrapped_dek bytea, kek_version int)
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$ SELECT s.tokens, s.wrapped_dek, s.kek_version FROM veho.ui_sessions s WHERE s.id_sha256 = p_id FOR UPDATE $$;

CREATE FUNCTION veho.ui_session_tokens(p_id bytea, p_tokens bytea, p_wrapped_dek bytea, p_kek_version int) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	UPDATE veho.ui_sessions SET tokens = p_tokens, wrapped_dek = p_wrapped_dek, kek_version = p_kek_version, refreshed_at = now()
	 WHERE id_sha256 = p_id
$$;

CREATE FUNCTION veho.ui_session_tenant(p_id bytea, p_tenant text, p_role text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$ UPDATE veho.ui_sessions SET tenant = p_tenant, role = p_role WHERE id_sha256 = p_id $$;

-- ui_session_end deletes a session of identity (any identity's when it is
-- null: the platform admin's), returning whether there was one.
CREATE FUNCTION veho.ui_session_end(p_id bytea, p_identity text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	WITH d AS (DELETE FROM veho.ui_sessions WHERE id_sha256 = p_id AND (p_identity IS NULL OR identity = p_identity) RETURNING 1)
	SELECT EXISTS (SELECT 1 FROM d)
$$;

-- ui_session_logout deletes the sessions of an issuer's back-channel logout:
-- by sid, else every session of the subject.
CREATE FUNCTION veho.ui_session_logout(p_issuer text, p_sid text, p_subject text) RETURNS bigint
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	WITH d AS (DELETE FROM veho.ui_sessions
	            WHERE issuer = p_issuer AND (CASE WHEN p_sid <> '' THEN sid = p_sid ELSE subject = p_subject END) RETURNING 1)
	SELECT count(*) FROM d
$$;

-- ui_sessions_of lists the live sessions of identity, or everyone's when it
-- is null.
CREATE FUNCTION veho.ui_sessions_of(p_identity text, p_idle interval, p_absolute interval)
RETURNS TABLE (id_sha256 bytea, identity text, tenant text, remote text, user_agent text, created_at timestamptz, last_seen_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	SELECT s.id_sha256, s.identity, s.tenant, s.remote, s.user_agent, s.created_at, s.last_seen_at FROM veho.ui_sessions s
	 WHERE (p_identity IS NULL OR s.identity = p_identity)
	   AND s.last_seen_at >= now() - p_idle AND s.created_at >= now() - p_absolute
	 ORDER BY s.last_seen_at DESC
$$;

CREATE FUNCTION veho.ui_sessions_prune(p_idle interval, p_absolute interval) RETURNS bigint
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	WITH d AS (DELETE FROM veho.ui_sessions WHERE last_seen_at < now() - p_idle OR created_at < now() - p_absolute RETURNING 1)
	SELECT count(*) FROM d
$$;

REVOKE ALL ON FUNCTION veho.ui_key(), veho.ui_key_put(int, bytea), veho.ui_key_rewrap(int, int, bytea),
	veho.ui_session_create(bytea, text, text, text, text, bytea, bytea, int, text, text),
	veho.ui_session_use(bytea, interval, interval), veho.ui_session_lock(bytea),
	veho.ui_session_tokens(bytea, bytea, bytea, int), veho.ui_session_tenant(bytea, text, text),
	veho.ui_session_end(bytea, text), veho.ui_session_logout(text, text, text),
	veho.ui_sessions_of(text, interval, interval), veho.ui_sessions_prune(interval, interval) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION veho.ui_key(), veho.ui_key_put(int, bytea), veho.ui_key_rewrap(int, int, bytea),
	veho.ui_session_create(bytea, text, text, text, text, bytea, bytea, int, text, text),
	veho.ui_session_use(bytea, interval, interval), veho.ui_session_lock(bytea),
	veho.ui_session_tokens(bytea, bytea, bytea, int), veho.ui_session_tenant(bytea, text, text),
	veho.ui_session_end(bytea, text), veho.ui_session_logout(text, text, text),
	veho.ui_sessions_of(text, interval, interval), veho.ui_sessions_prune(interval, interval) TO veho_api;

-- Sign-in by password (veho-deployment-modes.md §4, §5). Local users exist
-- in a development database only; the tokens serve local users and, later,
-- LDAP. No role has a grant on either table: the functions below are the
-- only way in, and those of local users refuse outside development (DM-7).
CREATE TABLE veho.local_users (
	username      text PRIMARY KEY CHECK (username ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
	password_hash text NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
	must_change   boolean NOT NULL DEFAULT true,
	disabled_at   timestamptz,
	created_at    timestamptz NOT NULL DEFAULT now(),
	changed_at    timestamptz NOT NULL DEFAULT now()
);
-- an access token: the SHA-256 of its secret, never the secret (DM-5)
CREATE TABLE veho.password_tokens (
	sha256     bytea PRIMARY KEY CHECK (length(sha256) = 32),
	kind       text NOT NULL CHECK (kind IN ('local', 'ldap')),
	issuer     text NOT NULL,
	subject    text NOT NULL,
	username   text NOT NULL,
	groups     text[] NOT NULL DEFAULT '{}',
	created_at timestamptz NOT NULL DEFAULT now(),
	checked_at timestamptz NOT NULL DEFAULT now(),
	expires_at timestamptz NOT NULL,
	revoked_at timestamptz
);
CREATE INDEX password_tokens_subject ON veho.password_tokens (kind, issuer, subject);

CREATE FUNCTION veho.require_development() RETURNS void
LANGUAGE plpgsql STABLE SET search_path = veho, pg_temp
AS $$
BEGIN
	IF NOT veho.is_development() THEN
		RAISE EXCEPTION 'local users exist in a development database only' USING ERRCODE = 'insufficient_privilege';
	END IF;
END $$;

-- local_user_end revokes a local user's tokens and ends its Web UI
-- sessions, but the token and the session kept (a change of one's own
-- password keeps the session it is made from).
CREATE FUNCTION veho.local_user_end(p_username text, p_keep_token bytea, p_keep_session bytea) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	UPDATE veho.password_tokens SET revoked_at = now()
	 WHERE kind = 'local' AND subject = p_username AND revoked_at IS NULL AND sha256 IS DISTINCT FROM p_keep_token;
	DELETE FROM veho.ui_sessions WHERE identity = 'local:' || p_username AND id_sha256 IS DISTINCT FROM p_keep_session;
$$;
REVOKE ALL ON FUNCTION veho.local_user_end(text, bytea, bytea) FROM PUBLIC;

-- local_user_login is what a sign-in checks; no row for an unknown user
CREATE FUNCTION veho.local_user_login(p_username text)
RETURNS TABLE (password_hash text, must_change boolean, disabled boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
BEGIN
	PERFORM veho.require_development();
	RETURN QUERY SELECT u.password_hash, u.must_change, u.disabled_at IS NOT NULL FROM veho.local_users u WHERE u.username = p_username;
END $$;

CREATE FUNCTION veho.local_user_create(p_username text, p_hash text, p_must_change boolean) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
BEGIN
	PERFORM veho.require_development();
	INSERT INTO veho.local_users (username, password_hash, must_change) VALUES (p_username, p_hash, p_must_change);
END $$;

CREATE FUNCTION veho.local_user_list()
RETURNS TABLE (username text, must_change boolean, disabled_at timestamptz, created_at timestamptz, changed_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
BEGIN
	PERFORM veho.require_development();
	RETURN QUERY SELECT u.username, u.must_change, u.disabled_at, u.created_at, u.changed_at FROM veho.local_users u ORDER BY u.username;
END $$;

-- local_user_set_password sets a password and ends the user's other tokens
-- and sessions; false for an unknown user
CREATE FUNCTION veho.local_user_set_password(p_username text, p_hash text, p_must_change boolean, p_keep_token bytea, p_keep_session bytea)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
BEGIN
	PERFORM veho.require_development();
	UPDATE veho.local_users SET password_hash = p_hash, must_change = p_must_change, changed_at = now() WHERE username = p_username;
	IF NOT FOUND THEN
		RETURN false;
	END IF;
	PERFORM veho.local_user_end(p_username, p_keep_token, p_keep_session);
	RETURN true;
END $$;

-- local_user_disable disables (or enables) a user, ending its tokens and
-- sessions when it disables; false for an unknown user
CREATE FUNCTION veho.local_user_disable(p_username text, p_disabled boolean) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
BEGIN
	PERFORM veho.require_development();
	UPDATE veho.local_users SET disabled_at = CASE WHEN p_disabled THEN coalesce(disabled_at, now()) END WHERE username = p_username;
	IF NOT FOUND THEN
		RETURN false;
	END IF;
	IF p_disabled THEN
		PERFORM veho.local_user_end(p_username, NULL, NULL);
	END IF;
	RETURN true;
END $$;

CREATE FUNCTION veho.local_user_delete(p_username text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
BEGIN
	PERFORM veho.require_development();
	PERFORM veho.local_user_end(p_username, NULL, NULL);
	DELETE FROM veho.local_users WHERE username = p_username;
	RETURN FOUND;
END $$;

-- password_token_create records a token, pruning the subject's expired ones
CREATE FUNCTION veho.password_token_create(p_sha256 bytea, p_kind text, p_issuer text, p_subject text, p_username text,
	p_groups text[], p_ttl interval) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
BEGIN
	IF p_kind = 'local' THEN
		PERFORM veho.require_development();
	END IF;
	DELETE FROM veho.password_tokens WHERE kind = p_kind AND issuer = p_issuer AND subject = p_subject AND expires_at < now() - interval '1 day';
	INSERT INTO veho.password_tokens (sha256, kind, issuer, subject, username, groups, expires_at)
	VALUES (p_sha256, p_kind, p_issuer, p_subject, p_username, p_groups, now() + p_ttl);
END $$;

-- password_token_use is a live token's identity; no row for one revoked,
-- expired, of a disabled local user, or local outside development
CREATE FUNCTION veho.password_token_use(p_sha256 bytea)
RETURNS TABLE (kind text, issuer text, subject text, username text, groups text[], checked_at timestamptz, must_change boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = veho, pg_temp
AS $$
	SELECT t.kind, t.issuer, t.subject, t.username, t.groups, t.checked_at, coalesce(u.must_change, false)
	  FROM veho.password_tokens t LEFT JOIN veho.local_users u ON t.kind = 'local' AND u.username = t.subject
	 WHERE t.sha256 = p_sha256 AND t.revoked_at IS NULL AND t.expires_at > now()
	   AND (t.kind <> 'local' OR (veho.is_development() AND u.username IS NOT NULL AND u.disabled_at IS NULL))
$$;

CREATE FUNCTION veho.password_token_revoke(p_sha256 bytea) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$ UPDATE veho.password_tokens SET revoked_at = coalesce(revoked_at, now()) WHERE sha256 = p_sha256 $$;

-- password_token_checked records a directory's re-check of a token: its
-- person's groups now (veho-deployment-modes.md §6)
CREATE FUNCTION veho.password_token_checked(p_sha256 bytea, p_groups text[]) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = veho, pg_temp
AS $$ UPDATE veho.password_tokens SET groups = p_groups, checked_at = now() WHERE sha256 = p_sha256 AND kind = 'ldap' $$;

REVOKE ALL ON FUNCTION veho.local_user_login(text), veho.local_user_create(text, text, boolean), veho.local_user_list(),
	veho.local_user_set_password(text, text, boolean, bytea, bytea), veho.local_user_disable(text, boolean), veho.local_user_delete(text),
	veho.password_token_create(bytea, text, text, text, text, text[], interval), veho.password_token_use(bytea),
	veho.password_token_revoke(bytea), veho.password_token_checked(bytea, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION veho.local_user_login(text), veho.local_user_create(text, text, boolean), veho.local_user_list(),
	veho.local_user_set_password(text, text, boolean, bytea, bytea), veho.local_user_disable(text, boolean), veho.local_user_delete(text),
	veho.password_token_create(bytea, text, text, text, text, text[], interval), veho.password_token_use(bytea),
	veho.password_token_revoke(bytea), veho.password_token_checked(bytea, text[]) TO veho_api;

