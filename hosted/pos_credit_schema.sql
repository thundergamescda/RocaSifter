-- Explicit POS-credit component17. Never run by Database.migrate or app startup.
CREATE TABLE __SS_POS_SCHEMA__.ss_pos_credit_installation (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton), ddl_sha256 text NOT NULL CHECK(length(ddl_sha256)=64),
 catalog_sha256 text NOT NULL CHECK(length(catalog_sha256)=64), installer_role text NOT NULL, worker_role text,
 installed_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX ss_pos_entry_customer ON __SS_POS_SCHEMA__.ss_credit_entries(tenant_id,id,customer_id);
CREATE UNIQUE INDEX ss_pos_lot_customer ON __SS_POS_SCHEMA__.ss_credit_lots(tenant_id,id,customer_id);
CREATE TABLE __SS_POS_SCHEMA__.ss_pos_credit_policies (
 tenant_id uuid NOT NULL REFERENCES __SS_POS_SCHEMA__.ss_tenants(id), version bigint NOT NULL CHECK(version>0),
 enabled boolean NOT NULL DEFAULT false, environment text NOT NULL CHECK(environment IN ('sandbox','production')),
 merchant_id text NOT NULL, location_id text NOT NULL, discount_id text NOT NULL,
 discount_catalog_version bigint NOT NULL CHECK(discount_catalog_version>0),
 discount_tax_basis text NOT NULL CHECK(discount_tax_basis IN ('MODIFY_TAX_BASIS','DO_NOT_MODIFY_TAX_BASIS')),
 currency text NOT NULL CHECK(currency='USD'), policy_reference text NOT NULL CHECK(length(trim(policy_reference))>0),
 effective_at timestamptz NOT NULL, approved_by uuid NOT NULL, approval_reference text NOT NULL CHECK(length(trim(approval_reference))>0),
 created_at timestamptz NOT NULL DEFAULT now(), lock_guard boolean NOT NULL DEFAULT false, PRIMARY KEY(tenant_id,version),
 FOREIGN KEY(tenant_id,approved_by) REFERENCES __SS_POS_SCHEMA__.ss_staff(tenant_id,id)
);
CREATE TABLE __SS_POS_SCHEMA__.ss_pos_credit_controls (
 tenant_id uuid PRIMARY KEY REFERENCES __SS_POS_SCHEMA__.ss_tenants(id), active_version bigint NOT NULL, lock_guard boolean NOT NULL DEFAULT false,
 FOREIGN KEY(tenant_id,active_version) REFERENCES __SS_POS_SCHEMA__.ss_pos_credit_policies(tenant_id,version)
);
CREATE TABLE __SS_POS_SCHEMA__.ss_pos_credit_effects (
 tenant_id uuid NOT NULL REFERENCES __SS_POS_SCHEMA__.ss_tenants(id), id uuid NOT NULL,
 environment text NOT NULL CHECK(environment IN ('sandbox','production')), merchant_id text NOT NULL, order_id text NOT NULL,
 customer_id uuid, square_customer_id text, financial_hash text NOT NULL CHECK(length(financial_hash)=64),
 financial jsonb NOT NULL CHECK(jsonb_typeof(financial)='object'), outcome text NOT NULL CHECK(outcome IN ('APPLIED','BLOCKED')),
 code text NOT NULL, observed_cents bigint NOT NULL CHECK(observed_cents>0 AND observed_cents<=100000000),
 posted_cents bigint NOT NULL CHECK(posted_cents>=0), entry_id uuid, policy_version bigint NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(tenant_id,id),
 UNIQUE(tenant_id,environment,merchant_id,order_id), UNIQUE(tenant_id,id,customer_id),
 FOREIGN KEY(tenant_id,customer_id) REFERENCES __SS_POS_SCHEMA__.ss_customers(tenant_id,id),
 FOREIGN KEY(tenant_id,entry_id,customer_id) REFERENCES __SS_POS_SCHEMA__.ss_credit_entries(tenant_id,id,customer_id),
 FOREIGN KEY(tenant_id,policy_version) REFERENCES __SS_POS_SCHEMA__.ss_pos_credit_policies(tenant_id,version),
 CHECK((outcome='APPLIED' AND posted_cents=observed_cents AND entry_id IS NOT NULL AND customer_id IS NOT NULL AND square_customer_id IS NOT NULL)
    OR (outcome='BLOCKED' AND posted_cents=0 AND entry_id IS NULL))
);
CREATE TABLE __SS_POS_SCHEMA__.ss_credit_order_owners (
 tenant_id uuid NOT NULL REFERENCES __SS_POS_SCHEMA__.ss_tenants(id), environment text NOT NULL CHECK(environment IN ('sandbox','production')),
 merchant_id text NOT NULL, order_id text NOT NULL, domain text NOT NULL CHECK(domain IN ('RESERVED','POS')),
 owner_id uuid NOT NULL, customer_id uuid, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,environment,merchant_id,order_id), UNIQUE(tenant_id,domain,owner_id),
 FOREIGN KEY(tenant_id,customer_id) REFERENCES __SS_POS_SCHEMA__.ss_customers(tenant_id,id)
);
CREATE TABLE __SS_POS_SCHEMA__.ss_pos_credit_observations (
 tenant_id uuid NOT NULL REFERENCES __SS_POS_SCHEMA__.ss_tenants(id), id uuid NOT NULL,
 effect_id uuid, customer_id uuid, environment text NOT NULL, merchant_id text NOT NULL, order_id text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('PENDING','REVIEW','APPLIED','BLOCKED','DUPLICATE','CONFLICT','RETURN')),
 code text NOT NULL, financial_hash text, facts jsonb NOT NULL CHECK(jsonb_typeof(facts)='object'),
 created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(tenant_id,id),
 FOREIGN KEY(tenant_id,effect_id) REFERENCES __SS_POS_SCHEMA__.ss_pos_credit_effects(tenant_id,id),
 CONSTRAINT ss_pos_observation_effect_customer_fk FOREIGN KEY(tenant_id,effect_id,customer_id) REFERENCES __SS_POS_SCHEMA__.ss_pos_credit_effects(tenant_id,id,customer_id),
 FOREIGN KEY(tenant_id,customer_id) REFERENCES __SS_POS_SCHEMA__.ss_customers(tenant_id,id)
);
CREATE TABLE __SS_POS_SCHEMA__.ss_pos_credit_allocations (
 tenant_id uuid NOT NULL, effect_id uuid NOT NULL, customer_id uuid NOT NULL, lot_id uuid NOT NULL,
 amount_cents bigint NOT NULL CHECK(amount_cents>0), restored_cents bigint NOT NULL DEFAULT 0 CHECK(restored_cents>=0 AND restored_cents<=amount_cents),
 PRIMARY KEY(tenant_id,effect_id,lot_id),
 FOREIGN KEY(tenant_id,effect_id,customer_id) REFERENCES __SS_POS_SCHEMA__.ss_pos_credit_effects(tenant_id,id,customer_id) DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(tenant_id,lot_id,customer_id) REFERENCES __SS_POS_SCHEMA__.ss_credit_lots(tenant_id,id,customer_id)
);
CREATE TABLE __SS_POS_SCHEMA__.ss_pos_credit_returns (
 tenant_id uuid NOT NULL, id uuid NOT NULL, effect_id uuid NOT NULL, customer_id uuid,
 return_order_id text NOT NULL, return_key text NOT NULL CHECK(length(return_key)=64),
 financial_hash text NOT NULL CHECK(length(financial_hash)=64), financial jsonb NOT NULL CHECK(jsonb_typeof(financial)='object'),
 restored_cents bigint NOT NULL CHECK(restored_cents>=0), entry_id uuid, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,effect_id,return_order_id,return_key),
 FOREIGN KEY(tenant_id,effect_id) REFERENCES __SS_POS_SCHEMA__.ss_pos_credit_effects(tenant_id,id),
 CONSTRAINT ss_pos_return_effect_customer_fk FOREIGN KEY(tenant_id,effect_id,customer_id) REFERENCES __SS_POS_SCHEMA__.ss_pos_credit_effects(tenant_id,id,customer_id),
 FOREIGN KEY(tenant_id,customer_id) REFERENCES __SS_POS_SCHEMA__.ss_customers(tenant_id,id),
 FOREIGN KEY(tenant_id,entry_id,customer_id) REFERENCES __SS_POS_SCHEMA__.ss_credit_entries(tenant_id,id,customer_id),
 CHECK((restored_cents=0 AND entry_id IS NULL) OR (restored_cents>0 AND entry_id IS NOT NULL AND customer_id IS NOT NULL))
);
CREATE TABLE __SS_POS_SCHEMA__.ss_pos_credit_resolutions (
 tenant_id uuid NOT NULL, id uuid NOT NULL, effect_id uuid NOT NULL, customer_id uuid NOT NULL,
 staff_id uuid NOT NULL, reason text NOT NULL CHECK(length(trim(reason))>=3), reference text NOT NULL CHECK(length(trim(reference))>0),
 observed_conflicts uuid[] NOT NULL DEFAULT '{}',
 created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(tenant_id,id),
 FOREIGN KEY(tenant_id,effect_id,customer_id) REFERENCES __SS_POS_SCHEMA__.ss_pos_credit_effects(tenant_id,id,customer_id),
 FOREIGN KEY(tenant_id,staff_id) REFERENCES __SS_POS_SCHEMA__.ss_staff(tenant_id,id)
);
CREATE FUNCTION __SS_POS_SCHEMA__.ss_pos_credit_immutable() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $body$
BEGIN
 RAISE EXCEPTION 'Immutable POS credit evidence cannot be changed';
END
$body$;
CREATE FUNCTION __SS_POS_SCHEMA__.ss_pos_credit_allocation_guard() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $body$
BEGIN
 IF ROW(NEW.tenant_id,NEW.effect_id,NEW.customer_id,NEW.lot_id,NEW.amount_cents) IS DISTINCT FROM
    ROW(OLD.tenant_id,OLD.effect_id,OLD.customer_id,OLD.lot_id,OLD.amount_cents) OR NEW.restored_cents<OLD.restored_cents THEN
  RAISE EXCEPTION 'POS credit allocation provenance cannot be changed';
 END IF;
 RETURN NEW;
END
$body$;
CREATE FUNCTION __SS_POS_SCHEMA__.ss_pos_credit_lot_guard() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $body$
BEGIN
 IF ROW(NEW.origin_code,NEW.policy_id,NEW.policy_version,NEW.source_entry_id,NEW.issued_cents,NEW.parent_lot_id,NEW.customer_id,NEW.tenant_id,NEW.id)
 IS DISTINCT FROM ROW(OLD.origin_code,OLD.policy_id,OLD.policy_version,OLD.source_entry_id,OLD.issued_cents,OLD.parent_lot_id,OLD.customer_id,OLD.tenant_id,OLD.id)
 AND EXISTS(SELECT 1 FROM __SS_POS_SCHEMA__.ss_pos_credit_allocations WHERE tenant_id=OLD.tenant_id AND lot_id=OLD.id) THEN
  RAISE EXCEPTION 'Allocated POS credit origin cannot be changed';
 END IF;
 RETURN NEW;
END
$body$;
CREATE TRIGGER ss_pos_policy_immutable BEFORE UPDATE OR DELETE ON __SS_POS_SCHEMA__.ss_pos_credit_policies FOR EACH ROW EXECUTE FUNCTION __SS_POS_SCHEMA__.ss_pos_credit_immutable();
-- The worker has UPDATE(lock_guard) solely to acquire PostgreSQL FOR SHARE.
-- Every actual update of that lock-only column fails, including same-value writes.
CREATE TRIGGER ss_pos_control_lock_immutable BEFORE UPDATE OF lock_guard ON __SS_POS_SCHEMA__.ss_pos_credit_controls FOR EACH ROW EXECUTE FUNCTION __SS_POS_SCHEMA__.ss_pos_credit_immutable();
CREATE FUNCTION __SS_POS_SCHEMA__.ss_pos_credit_owner_guard() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $body$
BEGIN
 IF TG_TABLE_NAME='ss_pos_credit_effects' THEN
  IF NOT EXISTS(SELECT 1 FROM __SS_POS_SCHEMA__.ss_credit_order_owners o WHERE o.tenant_id=NEW.tenant_id
   AND o.environment=NEW.environment AND o.merchant_id=NEW.merchant_id AND o.order_id=NEW.order_id
   AND o.domain='POS' AND o.owner_id=NEW.id AND o.customer_id IS NOT DISTINCT FROM NEW.customer_id) THEN
   RAISE EXCEPTION 'POS effect has no matching durable order owner';
  END IF;
 ELSIF NEW.domain='POS' THEN
  IF NOT EXISTS(SELECT 1 FROM __SS_POS_SCHEMA__.ss_pos_credit_effects e WHERE e.tenant_id=NEW.tenant_id AND e.id=NEW.owner_id
   AND e.environment=NEW.environment AND e.merchant_id=NEW.merchant_id AND e.order_id=NEW.order_id
   AND e.customer_id IS NOT DISTINCT FROM NEW.customer_id) THEN
   RAISE EXCEPTION 'POS order owner has no matching immutable outcome';
  END IF;
 ELSE
  IF NOT EXISTS(SELECT 1 FROM __SS_POS_SCHEMA__.ss_reservations r JOIN __SS_POS_SCHEMA__.ss_reservation_terms t
   ON t.tenant_id=r.tenant_id AND t.reservation_id=r.id WHERE r.tenant_id=NEW.tenant_id AND r.id=NEW.owner_id
   AND r.order_id=NEW.order_id AND r.customer_id IS NOT DISTINCT FROM NEW.customer_id
   AND t.terms->>'environment'=NEW.environment AND t.terms->>'merchant_id'=NEW.merchant_id) THEN
   RAISE EXCEPTION 'Reserved owner has no matching immutable reservation scope';
  END IF;
 END IF;
 RETURN NULL;
END
$body$;
CREATE CONSTRAINT TRIGGER ss_pos_owner_consistency AFTER INSERT ON __SS_POS_SCHEMA__.ss_credit_order_owners DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION __SS_POS_SCHEMA__.ss_pos_credit_owner_guard();
CREATE CONSTRAINT TRIGGER ss_pos_effect_consistency AFTER INSERT ON __SS_POS_SCHEMA__.ss_pos_credit_effects DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION __SS_POS_SCHEMA__.ss_pos_credit_owner_guard();
CREATE TRIGGER ss_pos_owner_immutable BEFORE UPDATE OR DELETE ON __SS_POS_SCHEMA__.ss_credit_order_owners FOR EACH ROW EXECUTE FUNCTION __SS_POS_SCHEMA__.ss_pos_credit_immutable();
CREATE TRIGGER ss_pos_effect_immutable BEFORE UPDATE OR DELETE ON __SS_POS_SCHEMA__.ss_pos_credit_effects FOR EACH ROW EXECUTE FUNCTION __SS_POS_SCHEMA__.ss_pos_credit_immutable();
CREATE TRIGGER ss_pos_observation_immutable BEFORE UPDATE OR DELETE ON __SS_POS_SCHEMA__.ss_pos_credit_observations FOR EACH ROW EXECUTE FUNCTION __SS_POS_SCHEMA__.ss_pos_credit_immutable();
CREATE TRIGGER ss_pos_return_immutable BEFORE UPDATE OR DELETE ON __SS_POS_SCHEMA__.ss_pos_credit_returns FOR EACH ROW EXECUTE FUNCTION __SS_POS_SCHEMA__.ss_pos_credit_immutable();
CREATE TRIGGER ss_pos_resolution_immutable BEFORE UPDATE OR DELETE ON __SS_POS_SCHEMA__.ss_pos_credit_resolutions FOR EACH ROW EXECUTE FUNCTION __SS_POS_SCHEMA__.ss_pos_credit_immutable();
CREATE TRIGGER ss_pos_allocation_delete BEFORE DELETE ON __SS_POS_SCHEMA__.ss_pos_credit_allocations FOR EACH ROW EXECUTE FUNCTION __SS_POS_SCHEMA__.ss_pos_credit_immutable();
CREATE TRIGGER ss_pos_allocation_update BEFORE UPDATE ON __SS_POS_SCHEMA__.ss_pos_credit_allocations FOR EACH ROW EXECUTE FUNCTION __SS_POS_SCHEMA__.ss_pos_credit_allocation_guard();
CREATE TRIGGER ss_pos_lot_update BEFORE UPDATE ON __SS_POS_SCHEMA__.ss_credit_lots FOR EACH ROW EXECUTE FUNCTION __SS_POS_SCHEMA__.ss_pos_credit_lot_guard();
CREATE TRIGGER ss_pos_marker_immutable BEFORE UPDATE OR DELETE ON __SS_POS_SCHEMA__.ss_schema_versions FOR EACH ROW WHEN (OLD.version=17) EXECUTE FUNCTION __SS_POS_SCHEMA__.ss_pos_credit_immutable();
CREATE TRIGGER ss_pos_installation_immutable BEFORE UPDATE OR DELETE ON __SS_POS_SCHEMA__.ss_pos_credit_installation FOR EACH ROW EXECUTE FUNCTION __SS_POS_SCHEMA__.ss_pos_credit_immutable();
INSERT INTO __SS_POS_SCHEMA__.ss_schema_versions(version) VALUES (17);
