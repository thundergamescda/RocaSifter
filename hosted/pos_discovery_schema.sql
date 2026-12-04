-- Explicit component-local installation. Never a core migration.
CREATE UNIQUE INDEX ss_discovery_jobs_tenant_event_uq
 ON __SS_DISC_SCHEMA__.ss_square_jobs(tenant_id,event_id);
CREATE TABLE __SS_DISC_SCHEMA__.ss_discovery_installation (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 component_key text NOT NULL CHECK(component_key='pos-resource-discovery'),
 component_version integer NOT NULL CHECK(component_version=1),
 ddl_sha256 text NOT NULL CHECK(ddl_sha256 ~ '^[a-f0-9]{64}$'),
 catalog_sha256 text NOT NULL CHECK(catalog_sha256 ~ '^[a-f0-9]{64}$'),
 installer_role text NOT NULL, worker_role text NOT NULL,
 provider_contract_reference text NOT NULL CHECK(length(provider_contract_reference) BETWEEN 8 AND 200),
 installed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE __SS_DISC_SCHEMA__.ss_discovery_runs (
 tenant_id uuid NOT NULL REFERENCES __SS_DISC_SCHEMA__.ss_tenants(id), id uuid NOT NULL,
 request_key text NOT NULL CHECK(length(request_key) BETWEEN 1 AND 100),
 owner_staff_id uuid NOT NULL REFERENCES __SS_DISC_SCHEMA__.ss_staff(id),
 owner_session_hash text NOT NULL CHECK(owner_session_hash ~ '^[a-f0-9]{64}$'),
 plan jsonb NOT NULL CHECK(jsonb_typeof(plan)='object'),
 plan_hash text NOT NULL CHECK(plan_hash ~ '^[a-f0-9]{64}$'),
 query_hash text NOT NULL CHECK(query_hash ~ '^[a-f0-9]{64}$'),
 policy_version bigint NOT NULL, followup_of uuid,
 state text NOT NULL DEFAULT 'approved'
  CHECK(state IN ('approved','traversing','partial','drained','cancelled')),
 control_revision bigint NOT NULL DEFAULT 1 CHECK(control_revision>0),
 lease_token uuid, lease_until timestamptz,
 epoch integer NOT NULL DEFAULT 1 CHECK(epoch BETWEEN 1 AND 51),
 cursor_ciphertext text, cursor_issued_at timestamptz,
 scan_attempts integer NOT NULL DEFAULT 0 CHECK(scan_attempts BETWEEN 0 AND 8),
 page_count integer NOT NULL DEFAULT 0 CHECK(page_count BETWEEN 0 AND 50),
 resource_count integer NOT NULL DEFAULT 0 CHECK(resource_count BETWEEN 0 AND 5000),
 response_bytes bigint NOT NULL DEFAULT 0 CHECK(response_bytes BETWEEN 0 AND 16777216),
 last_code text, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,request_key),
 FOREIGN KEY(tenant_id,policy_version)
  REFERENCES __SS_DISC_SCHEMA__.ss_pos_credit_policies(tenant_id,version),
 FOREIGN KEY(tenant_id,followup_of)
  REFERENCES __SS_DISC_SCHEMA__.ss_discovery_runs(tenant_id,id),
 CHECK((lease_token IS NULL)=(lease_until IS NULL)),
 CHECK((cursor_ciphertext IS NULL)=(cursor_issued_at IS NULL))
);
CREATE TABLE __SS_DISC_SCHEMA__.ss_discovery_pages (
 tenant_id uuid NOT NULL, id uuid NOT NULL, run_id uuid NOT NULL, epoch integer NOT NULL,
 ordinal integer NOT NULL CHECK(ordinal BETWEEN 1 AND 50),
 request_cursor_hash text NOT NULL CHECK(request_cursor_hash ~ '^[a-f0-9]{64}$'),
 response_cursor_hash text CHECK(response_cursor_hash ~ '^[a-f0-9]{64}$'),
 request_sha256 text NOT NULL CHECK(request_sha256 ~ '^[a-f0-9]{64}$'),
 response_sha256 text NOT NULL CHECK(response_sha256 ~ '^[a-f0-9]{64}$'),
 response_bytes integer NOT NULL CHECK(response_bytes BETWEEN 1 AND 1048576),
 resources integer NOT NULL CHECK(resources BETWEEN 0 AND 100),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,run_id,epoch,request_cursor_hash),
 UNIQUE(tenant_id,run_id,ordinal),
 CONSTRAINT ss_discovery_pages_run_scope_fk FOREIGN KEY(tenant_id,run_id)
  REFERENCES __SS_DISC_SCHEMA__.ss_discovery_runs(tenant_id,id)
);
CREATE TABLE __SS_DISC_SCHEMA__.ss_discovery_items (
 tenant_id uuid NOT NULL, id uuid NOT NULL, run_id uuid NOT NULL, epoch integer NOT NULL,
 kind text NOT NULL CHECK(kind IN ('order','refund')),
 resource_id text NOT NULL CHECK(length(resource_id) BETWEEN 1 AND 200),
 hint_sha256 text NOT NULL CHECK(hint_sha256 ~ '^[a-f0-9]{64}$'),
 latest_hint_sha256 text NOT NULL CHECK(latest_hint_sha256 ~ '^[a-f0-9]{64}$'),
 event_id text NOT NULL, provenance_sha256 text NOT NULL CHECK(provenance_sha256 ~ '^[a-f0-9]{64}$'),
 dirty boolean NOT NULL DEFAULT false,
 result_state text NOT NULL DEFAULT 'queued'
  CHECK(result_state IN ('queued','pending','review','processed')),
 result_code text, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,run_id,epoch,kind,resource_id),
 UNIQUE(tenant_id,run_id,id,event_id), UNIQUE(tenant_id,event_id),
 CONSTRAINT ss_discovery_items_run_scope_fk FOREIGN KEY(tenant_id,run_id)
  REFERENCES __SS_DISC_SCHEMA__.ss_discovery_runs(tenant_id,id),
 CONSTRAINT ss_discovery_items_job_scope_fk FOREIGN KEY(tenant_id,event_id)
  REFERENCES __SS_DISC_SCHEMA__.ss_square_jobs(tenant_id,event_id)
);
CREATE TABLE __SS_DISC_SCHEMA__.ss_discovery_dispatches (
 tenant_id uuid NOT NULL, id uuid NOT NULL, run_id uuid NOT NULL, item_id uuid NOT NULL,
 event_id text NOT NULL, lease_token uuid NOT NULL, attempt integer NOT NULL CHECK(attempt>0),
 control_revision bigint NOT NULL CHECK(control_revision>0),
 authority_sha256 text NOT NULL CHECK(authority_sha256 ~ '^[a-f0-9]{64}$'),
 authorized_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,event_id,lease_token),
 CONSTRAINT ss_discovery_dispatch_item_scope_fk FOREIGN KEY(tenant_id,run_id,item_id,event_id)
  REFERENCES __SS_DISC_SCHEMA__.ss_discovery_items(tenant_id,run_id,id,event_id),
 CONSTRAINT ss_discovery_dispatch_job_scope_fk FOREIGN KEY(tenant_id,event_id)
  REFERENCES __SS_DISC_SCHEMA__.ss_square_jobs(tenant_id,event_id)
);
CREATE FUNCTION __SS_DISC_SCHEMA__.ss_discovery_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF TG_TABLE_NAME IN ('ss_discovery_installation','ss_discovery_pages','ss_discovery_dispatches') THEN
  RAISE EXCEPTION 'Immutable discovery evidence';
 END IF;
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Discovery retention review required'; END IF;
 IF TG_TABLE_NAME='ss_discovery_runs' THEN
  IF to_jsonb(NEW)-ARRAY['state','control_revision','lease_token','lease_until','epoch',
      'cursor_ciphertext','cursor_issued_at','scan_attempts','page_count','resource_count','response_bytes','last_code']
    IS DISTINCT FROM
     to_jsonb(OLD)-ARRAY['state','control_revision','lease_token','lease_until','epoch',
      'cursor_ciphertext','cursor_issued_at','scan_attempts','page_count','resource_count','response_bytes','last_code']
   OR NEW.control_revision<OLD.control_revision OR NEW.epoch<OLD.epoch
   OR NEW.scan_attempts<OLD.scan_attempts OR NEW.page_count<OLD.page_count OR NEW.resource_count<OLD.resource_count
   OR NEW.response_bytes<OLD.response_bytes
   OR (OLD.state='cancelled' AND NEW.state<>'cancelled')
   OR (OLD.state='drained' AND NEW.state NOT IN ('drained','cancelled')) THEN
   RAISE EXCEPTION 'Immutable discovery plan or terminal state';
  END IF;
 ELSE
  IF to_jsonb(NEW)-ARRAY['latest_hint_sha256','dirty','result_state','result_code']
    IS DISTINCT FROM to_jsonb(OLD)-ARRAY['latest_hint_sha256','dirty','result_state','result_code']
   OR (OLD.dirty AND NOT NEW.dirty) THEN
   RAISE EXCEPTION 'Immutable discovery work identity';
  END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER ss_discovery_installation_guard BEFORE UPDATE OR DELETE
 ON __SS_DISC_SCHEMA__.ss_discovery_installation FOR EACH ROW
 EXECUTE FUNCTION __SS_DISC_SCHEMA__.ss_discovery_guard();
CREATE TRIGGER ss_discovery_runs_guard BEFORE UPDATE OR DELETE
 ON __SS_DISC_SCHEMA__.ss_discovery_runs FOR EACH ROW
 EXECUTE FUNCTION __SS_DISC_SCHEMA__.ss_discovery_guard();
CREATE TRIGGER ss_discovery_pages_guard BEFORE UPDATE OR DELETE
 ON __SS_DISC_SCHEMA__.ss_discovery_pages FOR EACH ROW
 EXECUTE FUNCTION __SS_DISC_SCHEMA__.ss_discovery_guard();
CREATE TRIGGER ss_discovery_items_guard BEFORE UPDATE OR DELETE
 ON __SS_DISC_SCHEMA__.ss_discovery_items FOR EACH ROW
 EXECUTE FUNCTION __SS_DISC_SCHEMA__.ss_discovery_guard();
CREATE TRIGGER ss_discovery_dispatches_guard BEFORE UPDATE OR DELETE
 ON __SS_DISC_SCHEMA__.ss_discovery_dispatches FOR EACH ROW
 EXECUTE FUNCTION __SS_DISC_SCHEMA__.ss_discovery_guard();
REVOKE ALL ON __SS_DISC_SCHEMA__.ss_discovery_installation,
 __SS_DISC_SCHEMA__.ss_discovery_runs,__SS_DISC_SCHEMA__.ss_discovery_pages,
 __SS_DISC_SCHEMA__.ss_discovery_items,__SS_DISC_SCHEMA__.ss_discovery_dispatches FROM PUBLIC;
REVOKE ALL ON FUNCTION __SS_DISC_SCHEMA__.ss_discovery_guard() FROM PUBLIC;
