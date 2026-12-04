"""Real isolated PostgreSQL POS acceptance; source-only UNRUN.

Missing DATABASE_URL is a failed selected fixture, never successful skip evidence.
Only native provider transport is fictional. Production transactions, authority,
jobs, money, constraints and rollback remain real PostgreSQL components.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
import os
import re
import threading
import time
import unittest
from unittest.mock import patch
import uuid
import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg.types.json import Jsonb
from hosted.database import Database, _tls_mode
from hosted.ledger import Ledger
from hosted.pos_credit import PostSaleCredit
from hosted.pos_credit_schema import install, readiness, MIGRATION_VERSION
from hosted.reconciliation import Reconciler
from hosted.security import ServiceError
from hosted.settlement import Settlement, record_reservation_terms, ReservationTerms, evidence_hash, plan_order
from hosted.test_fixtures import approved_checkout_fixture
from test_hosted_reconciliation import FakeSquare
from test_hosted_settlement import catalog_discount, order
from test_hosted_settlement_postgres import _PostgreSQLSettlementFixture
from test_intake_fixtures import fresh_mfa_actor, claim_draft
from hosted.trades import Trades
from test_hosted_trades import draft_data, acceptance_data
from test_hosted_pos_credit import native_sale, native_payments, native_return


class _BoundedTransactions:
    """Real caller transaction with local fixture time ceilings, no result mock."""
    def __init__(self, database):
        self.original = database

    def __getattr__(self, name):
        return getattr(self.original, name)

    @contextmanager
    def transaction(self):
        try:
            with self.original.transaction() as db:
                db.execute("SET LOCAL statement_timeout='10s'")
                db.execute("SET LOCAL lock_timeout='8s'")
                yield db
        except psycopg.OperationalError:
            raise RuntimeError('POS_FIXTURE_DATABASE_OR_TIMEOUT_FAILURE') from None


class _PinnedConnection:
    """Use an already owned real transaction to test transaction-start ordering."""
    def __init__(self, connection):
        self.connection = connection

    @contextmanager
    def transaction(self):
        with self.connection.transaction():
            yield self.connection

class _PostgreSQLPOSCreditFixture(_PostgreSQLSettlementFixture):
    install_component = True

    @classmethod
    def setUpClass(cls):
        if not os.environ.get('DATABASE_URL'):
            raise RuntimeError('Selected POS PostgreSQL acceptance requires isolated DATABASE_URL.')
        cls.fixture_cleanup_finished = False
        cls.worker_created = False
        cls.worker_database = None
        cls.worker_role = 'ss_pos_app_' + uuid.uuid4().hex
        cls.addClassCleanup(cls.tearDownClass)
        setup_failure = 'POS_ROLE_FIXTURE_SETUP_FAILURE'
        try:
            # Preserve the base fixture's owned schema + real core migration,
            # but its initial connection must retain production TLS precedence.
            cls.url = os.environ['DATABASE_URL']
            cls.schema = 'ss_test_' + uuid.uuid4().hex
            cls.database = None
            with psycopg.connect(cls.url, sslmode=_tls_mode(cls.url), connect_timeout=10) as db:
                db.execute("SET LOCAL statement_timeout='15s'")
                db.execute("SET LOCAL lock_timeout='10s'")
                db.execute(sql.SQL('CREATE SCHEMA {}').format(sql.Identifier(cls.schema)))
            cls.database = Database(cls.url, schema=cls.schema)
            cls.database.migrate()
            # The evaluated worker is a separate real LOGIN, never SET ROLE.
            with cls.database.transaction() as db:
                owner = db.execute('SELECT current_user AS name,current_database() AS database').fetchone()
                cls.operator_role, cls.fixture_database_name = owner['name'], owner['database']
                permitted = db.execute('SELECT rolcreaterole OR rolsuper AS permitted FROM pg_roles '
                                       'WHERE rolname=current_user').fetchone()['permitted']
                if not permitted:
                    setup_failure = 'POS_ROLE_FIXTURE_CREATEROLE_REQUIRED'
                    raise RuntimeError(setup_failure)
                secret = uuid.uuid4().hex + uuid.uuid4().hex
                ident = sql.Identifier(cls.worker_role)
                db.execute(sql.SQL('CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE '
                                   'NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD {}')
                           .format(ident, sql.Literal(secret)))
                db.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}')
                           .format(sql.Identifier(cls.fixture_database_name), ident))
                db.execute(sql.SQL('GRANT USAGE ON SCHEMA {} TO {}').format(sql.Identifier(cls.schema), ident))
                # Existing app reads include all baseline privacy datasets.
                # Component tables do not exist yet: installer owns their grants.
                db.execute(sql.SQL('GRANT SELECT ON ALL TABLES IN SCHEMA {} TO {}')
                           .format(sql.Identifier(cls.schema), ident))
                db.execute(sql.SQL('GRANT USAGE ON ALL SEQUENCES IN SCHEMA {} TO {}')
                           .format(sql.Identifier(cls.schema), ident))
                for table in ('ss_customers','ss_credit_entries','ss_credit_lots','ss_credit_lot_mutations',
                              'ss_credit_lot_reservations','ss_reservations','ss_reservation_terms',
                              'ss_square_settlements','ss_credit_returns','ss_reconciliation_exceptions',
                              'ss_requests','ss_audit','ss_sessions','ss_login_attempts','ss_square_jobs'):
                    db.execute(sql.SQL('GRANT INSERT ON {}.{} TO {}')
                               .format(sql.Identifier(cls.schema), sql.Identifier(table), ident))
                db.execute(sql.SQL('GRANT DELETE ON {}.{} TO {}')
                           .format(sql.Identifier(cls.schema), sql.Identifier('ss_login_attempts'), ident))
                db.execute(sql.SQL('GRANT DELETE ON {}.{} TO {}')
                           .format(sql.Identifier(cls.schema), sql.Identifier('ss_sessions'), ident))
                updates = {
                    'ss_tenants': ('name',),
                    'ss_customers': ('balance_cents','version'),
                    'ss_credit_lots': ('remaining_cents',),
                    'ss_credit_lot_reservations': ('consumed_cents','restored_cents'),
                    'ss_reservations': ('state','updated_at','last_order_version','last_order_state'),
                    'ss_reconciliation_exceptions': ('code','event_id','details','last_seen_at','occurrences',
                                                     'status','resolved_at','resolved_by'),
                    'ss_sessions': ('expires_at',),
                    'ss_login_attempts': ('failures','window_start'),
                    'ss_square_jobs': ('state','attempts','lease_token','lease_until','finished_at',
                                       'available_at','last_error_code'),
                    'ss_square_connections': ('expires_at',),
                    'ss_staff': ('enabled',),
                    'ss_staff_mfa': ('version',),
                }
                for table, columns in updates.items():
                    db.execute(sql.SQL('GRANT UPDATE ({}) ON {}.{} TO {}')
                               .format(sql.SQL(',').join(map(sql.Identifier, columns)),
                                       sql.Identifier(cls.schema), sql.Identifier(table), ident))
            cls.worker_created = True  # The role + every grant committed above.
            worker_url = make_conninfo(cls.url, user=cls.worker_role, password=secret)
            cls.worker_database = Database(worker_url, schema=cls.schema)
            secret = worker_url = None
            with cls.worker_database.transaction() as db:
                actual = db.execute('SELECT current_user AS current,session_user AS session').fetchone()
                if actual['current'] != cls.worker_role or actual['session'] != cls.worker_role:
                    raise RuntimeError('POS fixture requires a genuinely separate worker LOGIN.')
        except Exception:
            # Never render DSN, generated password or a SQL exception containing
            # the private CREATE ROLE statement, including setup failures.
            try:
                cls.tearDownClass()
            except Exception:
                raise RuntimeError('POS_ROLE_FIXTURE_SETUP_AND_CLEANUP_FAILURE') from None
            raise RuntimeError(setup_failure) from None

    @classmethod
    def tearDownClass(cls):
        if cls.__dict__.get('fixture_cleanup_finished'):
            return
        failed = False
        worker = cls.__dict__.get('worker_database')
        operator = cls.__dict__.get('database')
        for database in (worker, operator):
            if database is not None:
                try:
                    database.close()
                except Exception:
                    failed = True
        url, schema = cls.__dict__.get('url'), cls.__dict__.get('schema')
        role = cls.__dict__.get('worker_role')
        owned_names = (isinstance(schema, str) and re.fullmatch(r'ss_test_[a-f0-9]{32}', schema)
                       and isinstance(role, str) and re.fullmatch(r'ss_pos_app_[a-f0-9]{32}', role))
        if url and schema and not owned_names:
            failed = True
        if url and owned_names:
            try:
                # Commit the owned schema deletion independently. A rolled-back
                # role creation, REVOKE failure or DROP ROLE failure cannot undo it.
                with psycopg.connect(url, sslmode=_tls_mode(url), connect_timeout=10) as db:
                    db.execute("SET LOCAL statement_timeout='15s'")
                    db.execute("SET LOCAL lock_timeout='10s'")
                    db.execute(sql.SQL('DROP SCHEMA IF EXISTS {} CASCADE').format(sql.Identifier(schema)))
            except Exception:
                failed = True
            try:
                # Query actual exact-name existence even if the commit reply was
                # lost before worker_created could be set. Never DROP OWNED.
                with psycopg.connect(url, sslmode=_tls_mode(url), connect_timeout=10) as db:
                    db.execute("SET LOCAL statement_timeout='15s'")
                    db.execute("SET LOCAL lock_timeout='10s'")
                    exists = db.execute('SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=%s', (role,)).fetchone()
                    if exists:
                        database_name = db.execute('SELECT current_database()').fetchone()[0]
                        db.execute(sql.SQL('REVOKE CONNECT ON DATABASE {} FROM {}').format(
                            sql.Identifier(database_name), sql.Identifier(role)))
                        db.execute(sql.SQL('DROP ROLE {}').format(sql.Identifier(role)))
                cls.worker_created = False
            except Exception:
                failed = True
        cls.worker_database = None
        if failed:
            raise RuntimeError('POS_ROLE_FIXTURE_CLEANUP_FAILURE')
        cls.fixture_cleanup_finished = True

    def setUp(self):
        if self._testMethodName in (
                'test_R3POS10_existing_legacy_reservation_without_fence_and_direct_settlement_are_owned',
                'test_R3POS08_direct_legacy_settlement_races_POS_before_customer_locks'):
            self.seed_historical_unfenced_checkout()
        else:
            super().setUp()
        self.operator_database = _BoundedTransactions(self.database)
        if self.install_component:
            install(self.operator_database, operator_role=self.operator_role, worker_role=self.worker_role)
        self.database = _BoundedTransactions(self.worker_database)
        self.ledger = Ledger(self.database)
        self.settlement = Settlement(self.database)
        self.pos = PostSaleCredit(self.database, enabled=True)
        self.app_id = 'fictional-pos-app-A'
        with self.operator_database.transaction() as db:
            owner = db.execute("SELECT id FROM ss_staff WHERE tenant_id=%s AND role='owner'",
                               (self.tenant,)).fetchone()['id']
            self.actor = fresh_mfa_actor(db, {'tenant_id': self.tenant, 'staff_id': owner, 'role': 'owner'})
            db.execute('UPDATE ss_square_connections SET oauth_application_id=%s WHERE tenant_id=%s',
                       (self.app_id, self.tenant))
            self.authority = self.read_authority(db)
            if self.install_component:
                self.policy(db, version=1, enabled=True)
        self.original_hold = self.holds()
        no_network = patch('requests.sessions.Session.request',
                           side_effect=AssertionError('Provider HTTP is forbidden in POS acceptance.'))
        no_network.start()
        self.addCleanup(no_network.stop)

    def seed_historical_unfenced_checkout(self):
        """Owned pre-component reservation/terms/hold, not a current reserve call."""
        self.tenant, self.customer, self.reservation = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        with self.database.transaction() as db:
            db.execute('INSERT INTO ss_tenants(id,slug,name) VALUES (%s,%s,%s)',
                       (self.tenant, 'fixture-' + self.tenant.hex, 'Fictional historical POS store'))
            db.execute('''INSERT INTO ss_customers
                (id,tenant_id,display_name,square_customer_id,privacy_basis,balance_cents)
                VALUES (%s,%s,'Fictional historical customer','customer-1','fixture-only',5000)''',
                (self.customer, self.tenant))
            db.execute('''INSERT INTO ss_reservations
                (id,tenant_id,customer_id,amount_cents,state,order_id,request_key)
                VALUES (%s,%s,%s,2000,'reserved','sale-1','fixture-legacy-reserve')''',
                (self.reservation, self.tenant, self.customer))
            self.binding = approved_checkout_fixture(db, self.tenant, self.customer)
            policy = db.execute('SELECT tax_policy_reference,tax_policy_version FROM ss_tenants WHERE id=%s',
                                (self.tenant,)).fetchone()
            lots = db.execute('''SELECT l.*,p.policy_reference FROM ss_credit_lots l
                JOIN ss_credit_origin_policies p ON p.tenant_id=l.tenant_id
                    AND p.policy_id=l.policy_id AND p.version=l.policy_version
                WHERE l.tenant_id=%s AND l.customer_id=%s ORDER BY l.created_at,l.id''',
                (self.tenant, self.customer)).fetchall()
            self.assertEqual(len(lots), 1)
            lot = lots[0]
            self.assertEqual((lot['issued_cents'], lot['remaining_cents'], lot['origin_code']),
                             (5000, 5000, 'fixture-verified-origin'))
            validated = ReservationTerms(
                order_id=self.binding['order_id'], square_customer_id=self.binding['square_customer_id'],
                location_id=self.binding['location_id'], discount_id=self.binding['discount_id'],
                reserved_cents=2000, policy_reference=policy['tax_policy_reference'],
                currency=self.binding['currency'], minimum_order_version=self.binding['order_version'],
                discount_uid=self.binding['discount_uid'],
                discount_catalog_version=self.binding['discount_catalog_version'],
                discount_tax_basis=self.binding['discount_tax_basis'])
            planned = plan_order(validated, order(), catalog_discount=catalog_discount())
            self.assertEqual((planned.action, planned.amount_cents), ('consume', 1500))
            allocation = {key: lot[key] for key in
                          ('origin_code', 'policy_id', 'policy_version', 'policy_reference')}
            allocation.update(lot_id=str(lot['id']), source_entry_id=str(lot['source_entry_id']), amount_cents=2000)
            self.legacy_terms = vars(validated) | {
                'environment': self.binding['environment'], 'merchant_id': self.binding['merchant_id'],
                'policy_version': policy['tax_policy_version'], 'credit_origin_allocations': [allocation]}
            self.legacy_terms_hash = evidence_hash(self.legacy_terms)
            db.execute('''INSERT INTO ss_credit_lot_reservations
                (tenant_id,reservation_id,lot_id,reserved_cents) VALUES (%s,%s,%s,2000)''',
                (self.tenant, self.reservation, lot['id']))
            db.execute('''INSERT INTO ss_reservation_terms
                (tenant_id,reservation_id,terms_version,terms,terms_hash) VALUES (%s,%s,1,%s,%s)''',
                (self.tenant, self.reservation, Jsonb(self.legacy_terms), self.legacy_terms_hash))
        # No record_reservation_terms/reserve_lots/new owner writer was called.

    def assert_historical_checkout(self, *, consumed):
        with self.database.transaction() as db:
            owner = db.execute('SELECT domain,owner_id,customer_id FROM ss_credit_order_owners '
                               'WHERE tenant_id=%s AND environment=%s AND merchant_id=%s AND order_id=%s',
                (self.tenant, self.binding['environment'], self.binding['merchant_id'], 'sale-1')).fetchone()
            terms = db.execute('SELECT terms_version,terms,terms_hash FROM ss_reservation_terms '
                               'WHERE tenant_id=%s AND reservation_id=%s',
                               (self.tenant, self.reservation)).fetchone()
        if consumed:
            self.assertEqual(owner, {'domain': 'RESERVED', 'owner_id': self.reservation, 'customer_id': self.customer})
        else:
            self.assertIsNone(owner)  # Checked every method, irrespective of class install order.
        self.assertEqual(terms, {'terms_version': 1, 'terms': self.legacy_terms, 'terms_hash': self.legacy_terms_hash})
        held = self.holds()
        self.assertEqual(len(held), 1)
        self.assertEqual((held[0]['reservation_id'], held[0]['reserved_cents'],
                          held[0]['consumed_cents'], held[0]['restored_cents']),
                         (self.reservation, 2000, 1500 if consumed else 0, 0))

    def read_authority(self, db):
        row = dict(db.execute('SELECT oauth_application_id AS application_id,environment,merchant_id,'
                              'authorization_generation FROM ss_square_connections WHERE tenant_id=%s',
                              (self.tenant,)).fetchone())
        row['authorization_generation'] = str(row['authorization_generation'])
        return row

    def policy(self, db, *, version, enabled):
        db.execute('''INSERT INTO ss_pos_credit_policies
            (tenant_id,version,enabled,environment,merchant_id,location_id,discount_id,
             discount_catalog_version,discount_tax_basis,currency,policy_reference,effective_at,
             approved_by,approval_reference)
            VALUES (%s,%s,%s,'sandbox',%s,'location-1','discount-credit',123,
                    'DO_NOT_MODIFY_TAX_BASIS','USD','FICTIONAL POS POLICY ONLY',%s,%s,
                    'FICTIONAL OWNER APPROVAL ONLY')''',
            (self.tenant, version, enabled, self.authority['merchant_id'],
             datetime(2026, 1, 1, tzinfo=timezone.utc), self.actor['staff_id']))
        db.execute('''INSERT INTO ss_pos_credit_controls(tenant_id,active_version) VALUES (%s,%s)
            ON CONFLICT(tenant_id) DO UPDATE SET active_version=EXCLUDED.active_version''',
            (self.tenant, version))

    def lease(self, resource='pos-sale-1', *, kind='order.updated', pending=False):
        event, token = 'pos-event-' + uuid.uuid4().hex, uuid.uuid4()
        with self.database.transaction() as db:
            db.execute('''INSERT INTO ss_square_jobs
                (event_id,tenant_id,event_type,resource_id,body_hash,state,attempts,lease_token,lease_until)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,CASE WHEN %s THEN NULL ELSE now()+interval '60 seconds' END)''',
                (event, self.tenant, kind, resource, '0' * 64,
                 'pending' if pending else 'processing', 0 if pending else 1,
                 None if pending else token, pending))
            return dict(db.execute('SELECT * FROM ss_square_jobs WHERE event_id=%s', (event,)).fetchone())

    def settle(self, value=None, *, payments=None, authority=None, job=None, enabled=True):
        value = native_sale() if value is None else value
        return PostSaleCredit(self.database, enabled=enabled).reconcile_order(
            self.tenant, value, payments=native_payments(value) if payments is None else payments,
            catalog_discount=catalog_discount(), authority=self.authority if authority is None else authority,
            job=self.lease(value['id']) if job is None else job)

    def return_credit(self, returned, refunds, *, payments=None):
        return self.pos.reconcile_return(self.tenant, 'pos-sale-1', returned, refunds,
            payments=native_payments(native_sale()) if payments is None else payments,
            authority=self.authority, job=self.lease(refunds[0]['id'] if refunds else returned['id'],
                                                   kind='refund.updated' if refunds else 'order.updated'))

    def holds(self):
        with self.database.transaction() as db:
            return db.execute('''SELECT reservation_id,lot_id,reserved_cents,consumed_cents,restored_cents
                FROM ss_credit_lot_reservations WHERE tenant_id=%s ORDER BY reservation_id,lot_id''',
                (self.tenant,)).fetchall()

    def money(self, *, database=None):
        specs = (('ss_customers', 'id'), ('ss_credit_entries', 'id'), ('ss_credit_lots', 'id'),
            ('ss_credit_lot_mutations', 'entry_id,lot_id'), ('ss_credit_lot_reservations', 'reservation_id,lot_id'),
            ('ss_credit_order_owners', 'environment,merchant_id,order_id'),
            ('ss_pos_credit_effects', 'id'), ('ss_pos_credit_allocations', 'effect_id,lot_id'),
            ('ss_pos_credit_returns', 'id'))
        with (self.database if database is None else database).transaction() as db:
            return {table: db.execute('SELECT * FROM ' + table + ' WHERE tenant_id=%s ORDER BY ' + sort,
                                     (self.tenant,)).fetchall() for table, sort in specs}

    def effects(self):
        with self.database.transaction() as db:
            return db.execute('SELECT * FROM ss_pos_credit_effects WHERE tenant_id=%s ORDER BY order_id',
                              (self.tenant,)).fetchall()

    def assert_conserved(self, *, balance=None, keep_holds=True):
        with self.database.transaction() as db:
            rows = db.execute('''SELECT c.id,c.balance_cents,COALESCE(SUM(l.remaining_cents),0) AS lots
                FROM ss_customers c LEFT JOIN ss_credit_lots l ON l.tenant_id=c.tenant_id AND l.customer_id=c.id
                WHERE c.tenant_id=%s GROUP BY c.tenant_id,c.id ORDER BY c.id''', (self.tenant,)).fetchall()
        for row in rows:
            self.assertGreaterEqual(row['balance_cents'], 0)
            self.assertEqual(row['balance_cents'], row['lots'])
            if row['id'] == self.customer and balance is not None:
                self.assertEqual(row['balance_cents'], balance)
        if keep_holds:
            self.assertEqual(self.holds(), self.original_hold)

    def worker(self, value=None, *, master=True, pos=True, square=None):
        value = native_sale() if value is None else value
        square = FakeSquare() if square is None else square
        square.environment, square.config = 'sandbox', {'SQUARE_APPLICATION_ID': self.app_id}
        square.resources[('orders', value['id'])] = {'order': deepcopy(value)}
        for payment in native_payments(value):
            square.resources[('payments', payment['id'])] = {'payment': payment}
        job = self.lease(value['id'], pending=True)
        return Reconciler(self.database, square, enabled=master, pos_enabled=pos), square, job

    def assert_worker_observation(self, value, *, status, code, observation_kind, observation_code=None):
        """Actual worker/lease/PG exception or done receipt; no private-method mock."""
        before, original_effects = self.money(), self.effects()
        with self.database.transaction() as db:
            old_ids = {row['id'] for row in db.execute(
                'SELECT id FROM ss_pos_credit_observations WHERE tenant_id=%s', (self.tenant,)).fetchall()}
        worker, square, queued = self.worker(value)
        result = worker.run_once(tenant_id=self.tenant)
        self.assertEqual((result['status'], result['code'], result['event_id'], result['processed']),
                         (status, code, queued['event_id'], True))
        self.assertIn((self.tenant, 'orders', value['id']), square.calls)
        with self.database.transaction() as db:
            job = db.execute('SELECT state,last_error_code,lease_token,lease_until,finished_at,attempts '
                             'FROM ss_square_jobs WHERE tenant_id=%s AND event_id=%s',
                             (self.tenant, queued['event_id'])).fetchone()
            exceptions = db.execute('SELECT code,event_id,resource_id,status FROM ss_reconciliation_exceptions '
                                    'WHERE tenant_id=%s AND source_key=%s',
                                    (self.tenant, 'job:' + queued['event_id'])).fetchall()
            observations = db.execute('SELECT id,kind,code,effect_id,facts FROM ss_pos_credit_observations '
                                      'WHERE tenant_id=%s', (self.tenant,)).fetchall()
        self.assertEqual((job['state'], job['last_error_code'], job['lease_token'], job['lease_until'], job['attempts']),
                         (status, code if status == 'exception' else None, None, None, 1))
        self.assertIsNotNone(job['finished_at'])
        self.assertEqual(exceptions, [{'code': code, 'event_id': queued['event_id'],
                         'resource_id': value['id'], 'status': 'open'}] if status == 'exception' else [])
        added = [row for row in observations if row['id'] not in old_ids]
        self.assertEqual(len(added), 1)
        self.assertEqual((added[0]['kind'], added[0]['code'], added[0]['facts']['event_id']),
                         (observation_kind, code if observation_code is None else observation_code, queued['event_id']))
        self.assertEqual(added[0]['effect_id'], original_effects[0]['id'])
        self.assertEqual(self.effects(), original_effects)
        self.assertEqual(self.money(), before)
        return result

    def reserve_pos_order(self, value=None, *, customer=None):
        value = native_sale() if value is None else value
        binding = self.binding | {'order_id': value['id'], 'square_customer_id': value.get('customer_id')}
        return self.ledger.reserve(self.actor, self.customer if customer is None else customer,
            {'request_key': 'reserve-pos-' + uuid.uuid4().hex, 'order_id': value['id'], 'amount_cents': 1500},
            checkout_binding=binding)

    def migrate_app(self):
        self.app_id = 'fictional-pos-app-B'
        with self.operator_database.transaction() as db:
            db.execute('UPDATE ss_square_connections SET oauth_application_id=%s,authorization_generation=%s '
                       'WHERE tenant_id=%s', (self.app_id, uuid.uuid4(), self.tenant))
            self.authority = self.read_authority(db)

    def top_up_approved_fixture(self, cents=6000):
        account = self.ledger.account(self.actor, self.customer)['customer']
        result = self.ledger.adjust(self.actor, self.customer,
            {'request_key': 'pos-topup-' + uuid.uuid4().hex, 'amount_cents': cents, 'kind': 'adjust_add',
             'version': account['version'], 'reference': 'FICTIONAL TOPUP', 'reason': 'Fixture topup provenance'})
        with self.operator_database.transaction() as db:
            # Hypothetical approval affects only this actual new adjustment lot,
            # never trade_unreviewed or a production provisioning path.
            db.execute('''UPDATE ss_credit_lots SET origin_code='fixture-verified-origin',
                policy_id='fixture-origin-policy',policy_version=1
                WHERE tenant_id=%s AND customer_id=%s AND source_entry_id=%s''',
                (self.tenant, self.customer, result['entry_id']))
        return result

    def add_customer(self, square='customer-2'):
        value = self.ledger.create_customer(self.actor,
            {'request_key': 'create-pos-' + uuid.uuid4().hex, 'display_name': 'OTHER-POS-CUSTOMER',
             'square_customer_id': square, 'permission_confirmed': True})
        ident = uuid.UUID(value['customer_id'])
        self.ledger.adjust(self.actor, ident,
            {'request_key': 'fund-pos-' + uuid.uuid4().hex, 'amount_cents': 5000, 'kind': 'adjust_add',
             'version': 0, 'reference': 'FICTIONAL OTHER ACCOUNT', 'reason': 'Fictional opening lot evidence'})
        with self.operator_database.transaction() as db:
            approved_checkout_fixture(db, self.tenant, ident)
        return ident

    def race(self, left, right):
        barrier = threading.Barrier(2, timeout=5)
        def call(fn):
            barrier.wait()
            try:
                return ('ok', fn())
            except ServiceError as error:
                return ('denied', error.status)
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(call, left), pool.submit(call, right)]
            return [future.result(timeout=15) for future in futures]


class PostgreSQLPOSUninstalledCompatibility(_PostgreSQLPOSCreditFixture):
    install_component = False

    def test_R3POS01_master_off_pos_on_never_claims_or_reads_provider(self):
        worker, square, job = self.worker(master=False)
        self.assertEqual(worker.run_once(tenant_id=self.tenant)['status'], 'disabled')
        self.assertEqual(square.calls, [])
        with self.database.transaction() as db:
            self.assertEqual(db.execute('SELECT state FROM ss_square_jobs WHERE event_id=%s',
                                       (job['event_id'],)).fetchone()['state'], 'pending')
            self.assertEqual(readiness(db), 'uninstalled')

    def test_R3POS01_disabled_uninstalled_keeps_account_customer_reserve_and_direct_settlement(self):
        self.assertEqual(self.ledger.account(self.actor, self.customer)['customer']['balance_cents'], 5000)
        self.assertEqual(len(self.ledger.customers(self.actor)), 1)
        value = native_sale('uninstalled-reserve')
        self.assertEqual(self.reserve_pos_order(value)['state'], 'reserved')
        self.assertEqual(self.reconcile()['state'], 'consumed')
        with self.database.transaction() as db:
            self.assertEqual(readiness(db), 'uninstalled')

    def test_R3POS01_pos_flag_never_installs_or_weakens_reserved_default(self):
        worker, _, _ = self.worker(pos=True)
        result = worker.run_once(tenant_id=self.tenant)
        self.assertNotEqual(result.get('code'), 'unexpected_reconciliation_failure')
        self.assertEqual(self.snapshot()[0]['balance_cents'], 5000)
        with self.database.transaction() as db:
            self.assertEqual(readiness(db), 'uninstalled')
        self.assertEqual(self.reconcile()['state'], 'consumed')

    def test_R3POS22_default_unreserved_tracked_discount_remains_review(self):
        worker, _, _ = self.worker(pos=False)
        self.assertEqual(worker.run_once(tenant_id=self.tenant)['code'], 'unreserved_credit_discount')
        self.assertEqual(self.snapshot()[0]['balance_cents'], 5000)


    def test_R3POS01_uninstalled_multi_customer_list_never_queries_missing_component_tables(self):
        other = self.add_customer()
        rows = {str(row['id']): row for row in self.ledger.customers(self.actor)}
        self.assertEqual(set(rows), {str(self.customer), str(other)})
        self.assertTrue(all(not row['pos_credit_review_required'] and row['credit_spendable_confirmed']
                            for row in rows.values()))
        with self.database.transaction() as db:
            self.assertEqual(readiness(db), 'uninstalled')

class PostgreSQLPOSCreditAcceptance(_PostgreSQLPOSCreditFixture):
    def test_R3POS02_conflict_gate_survives_OFF_policy_and_new_service_instance(self):
        self.assertEqual(self.settle(native_sale(cents=4500))['state'], 'blocked')
        original = self.effects()
        with self.operator_database.transaction() as db:
            self.policy(db, version=2, enabled=False)
        self.assertEqual(self.settle(enabled=False)['state'], 'disabled')
        account = Ledger(self.database).account(self.actor, self.customer)['customer']
        self.assertTrue(account['pos_credit_review_required'])
        self.assertFalse(account['credit_spendable_confirmed'])
        self.assertEqual(self.effects(), original)
        with self.assertRaises(ServiceError):
            self.reserve_pos_order(native_sale('after-pos-off'))
        self.assert_conserved(balance=5000)

    def test_R3POS03_real_card_cash_split_transactions_post_one_amount_per_order(self):
        for index, options in enumerate(({}, {'tender': 'CASH'}, {'payment_ids': ('split-a', 'split-b')})):
            if index:
                self.top_up_approved_fixture(3000)
            result = self.settle(native_sale('pos-final-' + str(index), **options))
            self.assertEqual((result['state'], result['posted_cents']), ('applied', 1500))
        self.assertEqual(len(self.effects()), 3)
        self.assert_conserved(balance=6500)

    def test_R3POS04_zero_total_and_each_nonfinal_payment_leave_all_money_unchanged(self):
        before = self.money()
        zero = native_sale('pos-zero', total=0, tender='CASH');zero['tenders'] = []
        self.assertEqual(self.settle(zero, payments=())['state'], 'review')
        for index, status in enumerate(('FAILED', 'APPROVED', 'PENDING', 'CANCELED')):
            value = native_sale('pos-nonfinal-' + str(index))
            with self.subTest(status=status):
                result = self.settle(value, payments=native_payments(value, status=status))
                self.assertIn(result['state'], ('pending', 'review'))
                self.assertEqual(self.money(), before)

    def test_R3POS04_completed_but_refunded_payment_without_original_history_cannot_post(self):
        value = native_sale()
        payments = native_payments(value)
        payments[0]['refunded_money']['amount'] = 1000
        result = self.settle(value, payments=payments)
        self.assertIn(result['state'], ('pending', 'review'))
        self.assertEqual(self.effects(), [])
        self.assert_conserved(balance=5000)

    def test_R3POS05_same_ORIGINAL_order_different_payment_events_and_concurrent_replay(self):
        first = self.settle(native_sale(payment_ids=('first-a', 'first-b')))
        before = self.money()
        later = native_sale(payment_ids=('later-a', 'later-b'))
        results = self.race(lambda: self.settle(later), lambda: self.settle(later))
        self.assertEqual(first['state'], 'applied')
        self.assertTrue(all(kind == 'ok' and row['state'] == 'applied' and row['duplicate']
                            for kind, row in results))
        self.assertEqual(self.money(), before)
        self.assertEqual(len(self.effects()), 1)
        self.assert_conserved(balance=3500)

    def test_R3POS06_valid_app_A_to_B_recovers_APPLIED_same_original_sale(self):
        first = self.settle();before = self.money()
        self.migrate_app()
        later = native_sale();later.update(version=100, metadata={'secret': 'DO-NOT-EXPORT-POS-METADATA'})
        second = self.settle(later)
        self.assertEqual((second['state'], second['duplicate'], second['effect_id']),
                         ('applied', True, first['effect_id']))
        self.assertEqual(self.money(), before)
        self.assertFalse(self.ledger.account(self.actor, self.customer)['customer']['pos_credit_review_required'])

    def test_R3POS07_financial_change_appends_conflict_but_never_rewrites_original_APPLIED(self):
        self.settle();before = self.money()
        # Positive control: a financial duplicate finishes DONE with no job
        # exception, then a genuinely changed READY amount must enter review.
        self.assert_worker_observation(native_sale(), status='done', code='verified_pos_credit_applied',
                                       observation_kind='DUPLICATE', observation_code='same_financial_effect')
        for kind in ('amount', 'uid', 'line', 'location', 'currency', 'catalog'):
            value = native_sale()
            if kind == 'amount':
                value = native_sale(cents=1200)
            elif kind == 'uid':
                value['discounts'][0]['uid'] = 'new-credit-uid'
                value['line_items'][0]['applied_discounts'][0]['discount_uid'] = 'new-credit-uid'
            elif kind == 'line':
                value['line_items'][0]['uid'] = 'new-source-line'
            elif kind == 'location':
                value['location_id'] = 'another-location'
            elif kind == 'currency':
                value['discounts'][0]['applied_money']['currency'] = 'CAD'
            else:
                value['discounts'][0]['catalog_version'] = 124
            with self.subTest(kind=kind):
                result = self.settle(value)
                self.assertNotEqual(result['code'], 'verified_pos_credit_applied')
                self.assertFalse(result.get('duplicate', False))
                self.assertEqual(self.money(), before)
                if kind == 'amount':
                    self.assert_worker_observation(value, status='exception', code='terminal_financial_conflict',
                                                   observation_kind='CONFLICT')
        self.assertTrue(self.ledger.account(self.actor, self.customer)['customer']['pos_credit_review_required'])
        self.assert_conserved(balance=3500)

    def test_R3POS08_reserved_owner_blocks_POS_across_app_A_to_B(self):
        self.migrate_app()
        self.assertEqual(self.settle(native_sale('sale-1'))['state'], 'reserved')
        self.assertEqual(self.effects(), [])
        self.assertEqual(self.reconcile()['state'], 'consumed')
        self.assert_conserved(balance=3500, keep_holds=False)

    def test_R3POS08_POS_owner_blocks_reverse_reserve_across_app_A_to_B(self):
        self.settle();self.migrate_app()
        with self.assertRaises(ServiceError) as error:
            self.reserve_pos_order()
        self.assertEqual(error.exception.status, 409)
        with self.operator_database.transaction() as db:
            owner = db.execute('SELECT domain,customer_id FROM ss_credit_order_owners '
                               'WHERE tenant_id=%s AND order_id=%s', (self.tenant, 'pos-sale-1')).fetchone()
        self.assertEqual((owner['domain'], owner['customer_id']), ('POS', self.customer))
        self.assert_conserved(balance=3500)

    def test_R3POS08_bilateral_new_reserve_POS_race_has_one_owner_and_financial_domain(self):
        results = self.race(lambda: self.settle(), lambda: self.reserve_pos_order())
        with self.database.transaction() as db:
            owners = db.execute('SELECT domain FROM ss_credit_order_owners WHERE tenant_id=%s AND order_id=%s',
                                (self.tenant, 'pos-sale-1')).fetchall()
            reservations = db.execute('SELECT id FROM ss_reservations WHERE tenant_id=%s AND order_id=%s',
                                     (self.tenant, 'pos-sale-1')).fetchall()
        self.assertEqual(len(owners), 1)
        self.assertEqual(bool(reservations), owners[0]['domain'] == 'RESERVED')
        self.assertEqual(bool(self.effects()), owners[0]['domain'] == 'POS')
        self.assertEqual(sum(kind == 'denied' for kind, _ in results), int(owners[0]['domain'] == 'POS'))
        self.assert_conserved(balance=3500 if owners[0]['domain'] == 'POS' else 5000, keep_holds=False)

    def test_R3POS09_BLOCKED_owner_stays_zero_across_app_funds_policy_and_reserve(self):
        self.assertEqual(self.settle(native_sale(cents=4500))['state'], 'blocked')
        original = self.effects()
        self.top_up_approved_fixture();self.migrate_app()
        with self.operator_database.transaction() as db:
            self.policy(db, version=2, enabled=True)
        result = self.settle(native_sale(cents=4500))
        self.assertEqual((result['state'], result['posted_cents'], result['duplicate']), ('blocked', 0, True))
        with self.assertRaises(ServiceError):
            self.reserve_pos_order()
        self.assertEqual(self.effects(), original)
        self.assert_conserved(balance=11000)

    def test_R3POS09_owner_resolution_does_not_rewrite_collect_or_mint_original_money(self):
        blocked = self.settle(native_sale(cents=4500))
        original = self.effects();before = self.money()
        body = {'request_key': 'resolve-pos-review', 'reason': 'Fictional owner review',
                'reference': 'FICTIONAL-REVIEW'}
        result = self.pos.resolve(self.actor, blocked['effect_id'], body)
        self.assertTrue(result['review_resolved'])
        self.assertEqual((result['financial_outcome'], result['posted_cents']), ('BLOCKED', 0))
        self.assertEqual(self.effects(), original)
        self.assertEqual(self.money(), before)
        self.top_up_approved_fixture()
        self.assertEqual(self.settle(native_sale(cents=4500))['posted_cents'], 0)
        self.assert_conserved(balance=11000)

    def test_R3POS10_existing_legacy_reservation_without_fence_and_direct_settlement_are_owned(self):
        self.assert_historical_checkout(consumed=False)
        self.assertEqual(self.reconcile()['state'], 'consumed')
        self.assertEqual(self.settle(native_sale('sale-1'))['state'], 'reserved')
        self.assert_historical_checkout(consumed=True)
        self.assert_conserved(balance=3500, keep_holds=False)

    def test_R3POS10_legacy_missing_immutable_terms_cannot_open_POS_ownership(self):
        ident = uuid.uuid4()
        with self.database.transaction() as db:
            db.execute('''INSERT INTO ss_reservations
                (id,tenant_id,customer_id,amount_cents,state,order_id,request_key)
                VALUES (%s,%s,%s,500,'reserved','legacy-no-terms','legacy-no-terms')''',
                (ident, self.tenant, self.customer))
        try:
            result = self.settle(native_sale('legacy-no-terms'))
        except ServiceError as error:
            self.assertEqual(error.status, 409)
        else:
            self.assertNotEqual(result['state'], 'applied')
        self.assertEqual(self.effects(), [])
        self.assertEqual(self.snapshot()[0]['balance_cents'], 5000)

    def test_R3POS11_distinct_original_sale_IDs_compete_for_unheld_eligible_funds(self):
        results = self.race(lambda: self.settle(native_sale('pos-sale-a', cents=2400)),
                            lambda: self.settle(native_sale('pos-sale-b', cents=2400)))
        self.assertEqual(sorted(row['state'] for kind, row in results if kind == 'ok'), ['applied', 'blocked'])
        self.assertEqual(len(self.effects()), 2)
        self.assert_conserved(balance=2600)

    def test_R3POS12_actual_accepted_trade_unreviewed_does_not_fund_POS_or_consume_holds(self):
        trades = Trades(self.operator_database)
        draft, _ = claim_draft(self.operator_database, self.actor,
                               draft_data(customer_id=self.customer, request_key='pos-trade-create'))
        created = trades.create(self.actor, draft)
        trades.accept(self.actor, created['trade_id'],
                      acceptance_data(self.customer, request_key='pos-trade-accept') | {'claim_reviewed': True})
        with self.database.transaction() as db:
            trade = db.execute("""SELECT e.amount_cents,l.origin_code FROM ss_credit_entries e
                JOIN ss_credit_lots l ON l.tenant_id=e.tenant_id AND l.source_entry_id=e.id
                WHERE e.tenant_id=%s AND e.customer_id=%s AND e.kind='trade_credit'""",
                (self.tenant, self.customer)).fetchone()
        self.assertEqual(trade['origin_code'], 'trade_unreviewed')
        self.assertEqual(trade['amount_cents'], 1000)
        self.ledger.reserve(self.actor, self.customer,
            {'request_key': 'hold-approved-before-pos', 'order_id': 'hold-approved', 'amount_cents': 3000},
            checkout_binding=self.binding | {'order_id': 'hold-approved'})
        self.original_hold = self.holds()

        result = self.settle(native_sale(cents=600))
        self.assertEqual((result['state'], result['posted_cents']), ('blocked', 0))
        self.assert_conserved(balance=6000)

    def test_R3POS12_revoked_origin_policy_cannot_fund_new_POS(self):
        with self.operator_database.transaction() as db:
            db.execute('''INSERT INTO ss_credit_policy_revocations
                (tenant_id,policy_id,policy_version,revoked_by,reason)
                VALUES (%s,'fixture-origin-policy',1,%s,'Fictional policy withdrawal')''',
                (self.tenant, self.actor['staff_id']))
        self.assertEqual(self.settle()['state'], 'blocked')
        self.assert_conserved(balance=5000)

    def test_R3POS13_unattributed_usage_NULL_customer_no_entry_no_arbitrary_account_gate(self):
        result = self.settle(native_sale(customer=None))
        self.assertEqual((result['state'], result['posted_cents']), ('blocked', 0))
        effect = self.effects()[0]
        self.assertIsNone(effect['customer_id']);self.assertIsNone(effect['entry_id'])
        with self.database.transaction() as db:
            self.assertEqual(db.execute('SELECT count(*) AS n FROM ss_pos_credit_allocations WHERE tenant_id=%s',
                                        (self.tenant,)).fetchone()['n'], 0)
        customer = self.ledger.account(self.actor, self.customer)['customer']
        self.assertFalse(customer['pos_credit_review_required'])
        self.assertTrue(customer['credit_spendable_confirmed'])
        self.assert_conserved(balance=5000)

    def test_R3POS13_contradictory_payment_customer_cannot_choose_or_block_account(self):
        value = native_sale();payments = native_payments(value);payments[0]['customer_id'] = 'different'
        self.assertIn(self.settle(value, payments=payments)['state'], ('pending', 'review'))
        self.assertEqual(self.effects(), [])
        self.assertFalse(self.ledger.account(self.actor, self.customer)['customer']['pos_credit_review_required'])
        self.assert_conserved(balance=5000)

    def test_R3POS15_missing_catalog_proof_never_creates_money_or_owner(self):
        result = self.pos.reconcile_order(self.tenant, native_sale(), payments=native_payments(native_sale()),
            authority=self.authority, job=self.lease())
        self.assertIn(result['state'], ('pending', 'review'))
        self.assertEqual(self.effects(), [])
        self.assert_conserved(balance=5000)

    def test_R3POS16_changes_after_actual_provider_retrieval_prevent_new_effect_and_foreign_ack(self):
        for index, changed in enumerate(('generation', 'revocation', 'pending-notice', 'lease', 'policy')):
            with self.subTest(changed=changed):
                with self.operator_database.transaction() as db:
                    db.execute("UPDATE ss_square_jobs SET state='canceled' WHERE tenant_id=%s AND state='pending'",
                               (self.tenant,))
                    db.execute('UPDATE ss_square_connections SET revoked_at=NULL,pending_notice_cursor=NULL '
                               'WHERE tenant_id=%s', (self.tenant,))
                    self.authority = self.read_authority(db)
                value = native_sale('stale-proof-' + str(index))
                worker, square, job = self.worker(value)
                original = square.retrieve
                fired, replacement = [], uuid.uuid4()
                def mutate_after_read(tenant, kind, ident, **kwargs):
                    reply = original(tenant, kind, ident, **kwargs)
                    if kind == 'catalog' and not fired:
                        fired.append(kind)
                        with self.operator_database.transaction() as db:
                            if changed == 'generation':
                                db.execute('UPDATE ss_square_connections SET authorization_generation=%s WHERE tenant_id=%s',
                                           (uuid.uuid4(), self.tenant))
                            elif changed == 'revocation':
                                db.execute('UPDATE ss_square_connections SET revoked_at=now() WHERE tenant_id=%s',
                                           (self.tenant,))
                            elif changed == 'pending-notice':
                                notice = db.execute('''INSERT INTO ss_square_revocation_receipts
                                    (application_id,environment,event_id,merchant_id,body_hash,outcome)
                                    VALUES (%s,'sandbox',%s,%s,%s,'{"fixture_only":true}'::jsonb)
                                    RETURNING notice_cursor''', (self.app_id, uuid.uuid4().hex,
                                    self.authority['merchant_id'], '0' * 64)).fetchone()['notice_cursor']
                                db.execute('UPDATE ss_square_connections SET pending_notice_cursor=%s WHERE tenant_id=%s',
                                           (notice, self.tenant))
                            elif changed == 'lease':
                                db.execute('UPDATE ss_square_jobs SET lease_token=%s WHERE event_id=%s',
                                           (replacement, job['event_id']))
                            else:
                                self.policy(db, version=2, enabled=False)
                    return reply
                square.retrieve = mutate_after_read
                result = worker.run_once(tenant_id=self.tenant)
                self.assertEqual(fired, ['catalog'])
                self.assertNotEqual(result.get('code'), 'unexpected_reconciliation_failure')
                self.assertEqual(self.effects(), [])
                self.assert_conserved(balance=5000)
                if changed == 'lease':
                    with self.database.transaction() as db:
                        current = db.execute('SELECT lease_token,state FROM ss_square_jobs WHERE event_id=%s',
                                             (job['event_id'],)).fetchone()
                    self.assertEqual((current['lease_token'], current['state']), (replacement, 'processing'))

    def test_R3POS17_native_entry_and_final_audit_failures_roll_back_all_financial_rows(self):
        before = self.money()
        # Audit is last: its real failure follows receipt/allocation/lot writes.
        # A nontransactional owned sequence proves the fault actually executed,
        # rather than letting a schema-attestation denial masquerade as rollback.
        for table in ('ss_credit_entries', 'ss_audit'):
            with self.subTest(table=table):
                with self.operator_database.transaction() as db:
                    db.execute('CREATE SEQUENCE pos_fixture_failure_hits')
                    db.execute(sql.SQL('GRANT USAGE,SELECT ON SEQUENCE pos_fixture_failure_hits TO {}')
                               .format(sql.Identifier(self.worker_role)))
                    db.execute("""CREATE FUNCTION pos_fixture_fail_insert() RETURNS trigger
                        LANGUAGE plpgsql AS $$ BEGIN
                        PERFORM nextval('pos_fixture_failure_hits');
                        RAISE EXCEPTION 'owned fixture insertion failure'; END $$""")
                    db.execute(sql.SQL('CREATE TRIGGER pos_fixture_fail BEFORE INSERT ON {} '
                                       'FOR EACH ROW EXECUTE FUNCTION pos_fixture_fail_insert()').format(sql.Identifier(table)))
                try:
                    try:
                        result = self.settle()
                    except (psycopg.Error, ServiceError):
                        result = None
                    self.assertTrue(result is None or result['state'] != 'applied')
                    with self.operator_database.transaction() as db:
                        self.assertTrue(db.execute('SELECT is_called FROM pos_fixture_failure_hits').fetchone()['is_called'])
                    self.assertEqual(self.money(), before)
                finally:
                    with self.operator_database.transaction() as db:
                        db.execute(sql.SQL('DROP TRIGGER pos_fixture_fail ON {}').format(sql.Identifier(table)))
                        db.execute('DROP FUNCTION pos_fixture_fail_insert()')
                        db.execute('DROP SEQUENCE pos_fixture_failure_hits')
        self.assertEqual(self.settle()['state'], 'applied')
        self.assert_conserved(balance=3500)

    def test_R3POS17_actual_worker_commit_before_lost_ack_replays_without_second_debit(self):
        worker, _, job = self.worker()
        original_finish = worker._finish
        class OwnedAfterCommitCrash(BaseException):
            pass
        def lost_ack(*args, **kwargs):
            raise OwnedAfterCommitCrash()
        worker._finish = lost_ack
        try:
            with self.assertRaises(OwnedAfterCommitCrash):
                worker.run_once(tenant_id=self.tenant)
        finally:
            worker._finish = original_finish
        self.assertEqual(len(self.effects()), 1)
        before = self.money()
        with self.database.transaction() as db:
            db.execute("UPDATE ss_square_jobs SET lease_until=now()-interval '1 second' WHERE event_id=%s",
                       (job['event_id'],))
        self.assertEqual(worker.run_once(tenant_id=self.tenant)['status'], 'done')
        self.assertEqual(self.money(), before)

    def test_R3POS18_distinct_RETURN_ORDER_IDs_reusing_local_UID_restore_each_once(self):
        self.settle()
        one, refunds_one = native_return(ident='return-order-A', refund='refund-A')
        two, refunds_two = native_return(ident='return-order-B', refund='refund-B')
        first = self.return_credit(one, refunds_one)
        second = self.return_credit(two, refunds_two)
        self.assertEqual((first['state'], second['state']), ('restored', 'restored'))
        self.assertEqual(first['restored_cents'] + second['restored_cents'], 1000)
        before = self.money()
        self.assertTrue(self.return_credit(one, refunds_one)['duplicate'])
        self.assertTrue(self.return_credit(two, refunds_two)['duplicate'])
        self.assertEqual(self.money(), before)
        self.assert_conserved(balance=4500)

    def test_R3POS18_concurrent_distinct_returns_never_restore_above_original_debit(self):
        self.settle()
        one, refunds_one = native_return(ident='return-cap-A', cents=1000, refund='refund-cap-A')
        two, refunds_two = native_return(ident='return-cap-B', cents=1000, refund='refund-cap-B')
        self.race(lambda: self.return_credit(one, refunds_one), lambda: self.return_credit(two, refunds_two))
        with self.database.transaction() as db:
            total = db.execute('SELECT COALESCE(SUM(restored_cents),0) AS cents '
                               'FROM ss_pos_credit_returns WHERE tenant_id=%s', (self.tenant,)).fetchone()['cents']
        self.assertEqual(total, 1000)
        self.assertLessEqual(total, 1500)
        self.assert_conserved(balance=4500)

    def test_R3POS19_each_wrong_refund_payment_sale_return_discount_chain_restores_zero(self):
        self.settle();before = self.money()
        for link in ('refund-payment', 'payment-sale', 'refund-return-order', 'return-source', 'discount', 'allocation', 'customer'):
            returned, refunds = native_return(ident='wrong-' + link)
            payments = native_payments(native_sale())
            if link == 'refund-payment':
                refunds[0]['payment_id'] = 'not-original-payment'
            elif link == 'payment-sale':
                payments[0]['order_id'] = 'not-original-sale'
            elif link == 'refund-return-order':
                refunds[0]['order_id'] = 'not-containing-return'
            elif link == 'return-source':
                returned['returns'][0]['source_order_id'] = 'not-source-sale'
            elif link == 'allocation':
                returned['returns'][0]['return_line_items'][0]['source_line_item_uid'] = 'not-an-original-allocation'
            elif link == 'customer':
                returned['customer_id'] = 'not-original-customer'
            else:
                returned['returns'][0]['return_discounts'][0]['source_discount_uid'] = 'not-tracked'
            with self.subTest(link=link):
                result = self.return_credit(returned, refunds, payments=payments)
                self.assertIn(result['state'], ('review', 'pending', 'blocked'))
                self.assertEqual(self.money(), before)

    def test_R3POS19_return_before_sale_does_not_mint_credit(self):
        returned, refunds = native_return()
        self.assertIn(self.return_credit(returned, refunds)['state'], ('review', 'pending'))
        self.assertEqual(self.effects(), [])
        self.assert_conserved(balance=5000)

    def test_R3POS20_blocked_source_cannot_mint_refund_or_collect_new_funds(self):
        self.settle(native_sale(cents=4500));self.top_up_approved_fixture()
        returned, refunds = native_return()
        self.assertNotEqual(self.return_credit(returned, refunds)['state'], 'restored')
        self.assertEqual(self.effects()[0]['posted_cents'], 0)
        self.assert_conserved(balance=11000)

    def test_R3POS20_benign_return_version_replays_and_changed_financial_return_conflicts(self):
        self.settle()
        returned, refunds = native_return()
        self.return_credit(returned, refunds)
        before = self.money()
        self.migrate_app()
        later = deepcopy(returned);later.update(version=99, metadata={'raw': 'DO-NOT-EXPORT-RETURN'})
        self.assertTrue(self.return_credit(later, refunds)['duplicate'])
        self.assertEqual(self.money(), before)
        later['returns'][0]['return_discounts'][0]['applied_money']['amount'] = 600
        self.assertIn(self.return_credit(later, refunds)['state'], ('blocked', 'review'))
        self.assertEqual(self.money(), before)

    def test_R3POS20_pending_custom_unlinked_excess_refund_proofs_restore_zero(self):
        self.settle();before = self.money()
        for kind in ('pending', 'custom', 'excess'):
            returned, refunds = native_return(ident='unsupported-' + kind)
            if kind == 'pending':
                refunds[0]['status'] = 'PENDING'
            elif kind == 'custom':
                returned['returns'] = []
            else:
                returned['returns'][0]['return_discounts'][0]['applied_money']['amount'] = 1501
            with self.subTest(kind=kind):
                self.assertNotEqual(self.return_credit(returned, refunds)['state'], 'restored')
                self.assertEqual(self.money(), before)

    def test_R3POS21_explicit_install_idempotency_retains_core15_and_component17(self):
        self.assertEqual(MIGRATION_VERSION, 17)
        install(self.operator_database, operator_role=self.operator_role, worker_role=self.worker_role)
        with self.database.transaction() as db:
            self.assertEqual(readiness(db), 'installed')
            self.assertEqual(db.execute('SELECT count(*) AS n FROM ss_schema_versions WHERE version=17').fetchone()['n'], 1)
            self.assertIsNotNone(db.execute('SELECT version FROM ss_schema_versions WHERE version=15').fetchone())

    def test_R3POS21_effect_owner_and_installation_markers_reject_update_delete(self):
        self.settle();before = self.money()
        statements = (
            "UPDATE ss_pos_credit_effects SET posted_cents=posted_cents+1 WHERE tenant_id=%s",
            "DELETE FROM ss_pos_credit_effects WHERE tenant_id=%s",
            "UPDATE ss_credit_order_owners SET domain='RESERVED' WHERE tenant_id=%s",
            "DELETE FROM ss_credit_order_owners WHERE tenant_id=%s",
        )
        for statement in statements:
            with self.subTest(statement=statement), self.assertRaises(psycopg.Error):
                with self.operator_database.transaction() as db:
                    db.execute(statement, (self.tenant,))
        for table in ('ss_pos_credit_installation', 'ss_schema_versions'):
            with self.assertRaises(psycopg.Error):
                with self.operator_database.transaction() as db:
                    db.execute('DELETE FROM ' + table + (' WHERE version=17' if table == 'ss_schema_versions' else ''))
        self.assertEqual(self.money(), before)

    def test_R3POS21_installed_missing_table_or_wrong_marker_is_damage(self):
        with self.operator_database.transaction() as db:
            db.execute('SAVEPOINT pos_fixture_catalog_damage')
            try:
                db.execute('ALTER TABLE ss_pos_credit_observations RENAME TO fixture_missing_observations')
                with self.assertRaises(ServiceError):
                    readiness(db)
            finally:
                db.execute('ROLLBACK TO SAVEPOINT pos_fixture_catalog_damage')
                db.execute('RELEASE SAVEPOINT pos_fixture_catalog_damage')
        self.assertEqual(self.settle()['state'], 'applied')

    def test_R3POS01_installed_master_POS_truth_table_preserves_precedence(self):
        for master, pos in ((False, False), (False, True), (True, False)):
            with self.subTest(master=master, pos=pos):
                worker, square, job = self.worker(native_sale('flags-' + str(master) + str(pos)),
                                                   master=master, pos=pos)
                result = worker.run_once(tenant_id=self.tenant)
                if not master:
                    self.assertEqual(result['status'], 'disabled')
                    self.assertEqual(square.calls, [])
                else:
                    self.assertEqual(result['code'], 'unreserved_credit_discount')
                self.assertEqual(self.effects(), [])
                with self.database.transaction() as db:
                    db.execute("UPDATE ss_square_jobs SET state='canceled' WHERE event_id=%s", (job['event_id'],))
        self.assertEqual(self.settle()['state'], 'applied')

    def test_R3POS08_direct_legacy_settlement_races_POS_before_customer_locks(self):
        self.assert_historical_checkout(consumed=False)
        results = self.race(lambda: self.reconcile(), lambda: self.settle(native_sale('sale-1')))
        self.assertTrue(all(kind == 'ok' for kind, _ in results))
        self.assertEqual(self.effects(), [])
        with self.database.transaction() as db:
            rows = db.execute('SELECT domain,owner_id FROM ss_credit_order_owners WHERE tenant_id=%s AND order_id=%s',
                              (self.tenant, 'sale-1')).fetchall()
        self.assertEqual([(row['domain'], row['owner_id']) for row in rows], [('RESERVED', self.reservation)])
        self.assert_historical_checkout(consumed=True)
        self.assert_conserved(balance=3500, keep_holds=False)

    def test_R3POS08_different_customer_cannot_take_same_original_order_or_its_money(self):
        other = self.add_customer()
        self.settle();before = self.money()
        changed = native_sale(customer='customer-2')
        result = self.settle(changed)
        self.assertEqual(result['code'], 'terminal_financial_conflict')
        with self.assertRaises(ServiceError):
            self.reserve_pos_order(changed, customer=other)
        self.assertEqual(self.money(), before)
        self.assertEqual(self.ledger.account(self.actor, other)['customer']['balance_cents'], 5000)
        self.assertFalse(self.ledger.account(self.actor, other)['customer']['pos_credit_review_required'])
        self.assert_conserved(balance=3500)

    def test_R3POS09_missing_current_owner_session_cannot_resolve_blocked_money(self):
        blocked = self.settle(native_sale(cents=4500));before = self.money()
        with self.operator_database.transaction() as db:
            db.execute('DELETE FROM ss_sessions WHERE token_hash=%s', (self.actor['session_hash'],))
        with self.assertRaises(ServiceError):
            self.pos.resolve(self.actor, blocked['effect_id'],
                {'request_key': 'stale-pos-resolution', 'reason': 'Fictional stale owner', 'reference': 'STALE'})
        with self.operator_database.transaction() as db:
            self.assertEqual(db.execute('SELECT count(*) AS n FROM ss_pos_credit_resolutions WHERE tenant_id=%s',
                                        (self.tenant,)).fetchone()['n'], 0)
        self.assertEqual(self.money(), before)

    def test_R3POS13_later_mapping_cannot_reassign_unattributed_terminal_usage(self):
        value = native_sale(customer='previously-unmapped')
        first = self.settle(value)
        self.assertEqual((first['state'], first['customer_id']), ('blocked', None))
        other = self.add_customer(square='previously-unmapped')
        before = self.money()
        later = self.settle(value)
        self.assertEqual((later['state'], later['customer_id'], later['posted_cents']), ('blocked', None, 0))
        self.assertEqual(self.money(), before)
        self.assertFalse(self.ledger.account(self.actor, other)['customer']['pos_credit_review_required'])

    def test_R3POS20_cash_return_without_supported_PaymentRefund_stays_review(self):
        self.settle(native_sale(tender='CASH'), payments=())
        before = self.money()
        returned, _ = native_return()
        self.assertIn(self.return_credit(returned, [], payments=())['state'], ('review', 'pending'))
        self.assertEqual(self.money(), before)

    def test_R3POS21_wrong_operator_role_cannot_install_or_change_existing_component(self):
        before = self.money()
        with self.assertRaises(ServiceError) as error:
            install(self.operator_database, operator_role='not-the-actual-schema-owner', worker_role=self.worker_role)
        self.assertEqual(error.exception.status, 403)
        self.assertEqual(self.money(), before)


    def test_R3POS21_actual_worker_LOGIN_has_no_owner_DDL_or_protected_record_authority(self):
        with self.database.transaction() as db:
            row = db.execute('''SELECT current_user AS role_current,session_user AS role_session,
                pg_has_role(current_user,%s,'MEMBER') AS owner_member,
                has_schema_privilege(current_user,current_schema(),'CREATE') AS schema_create,
                has_database_privilege(current_user,current_database(),'CREATE') AS database_create,
                has_column_privilege(current_user,'ss_pos_credit_policies','enabled','UPDATE') AS policy_write,
                has_column_privilege(current_user,'ss_pos_credit_controls','active_version','UPDATE') AS control_write,
                has_table_privilege(current_user,'ss_pos_credit_installation','INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER') AS install_write''',
                (self.operator_role,)).fetchone()
            self.assertEqual((row['role_current'], row['role_session']), (self.worker_role, self.worker_role))
            self.assertFalse(any(row[key] for key in ('owner_member','schema_create','database_create',
                                                     'policy_write','control_write','install_write')))
        with self.assertRaises(psycopg.Error):
            with self.database.transaction() as db:
                db.execute(sql.SQL('SET LOCAL ROLE {}').format(sql.Identifier(self.operator_role)))
        with self.assertRaises(ServiceError) as error:
            PostSaleCredit(self.operator_database, enabled=True).reconcile_order(
                self.tenant, native_sale(), payments=native_payments(native_sale()),
                catalog_discount=catalog_discount(), authority=self.authority, job=self.lease())
        self.assertEqual(error.exception.status, 403)
        self.assertEqual(self.effects(), [])
        self.assertEqual(self.settle()['state'], 'applied')

    def test_R3POS09_explicitly_observed_conflict_ids_clear_gate_without_money_rewrite(self):
        applied = self.settle()
        self.settle(native_sale(cents=1200))
        before = self.money()
        with self.database.transaction() as db:
            observed = {str(row['id']) for row in db.execute(
                "SELECT id FROM ss_pos_credit_observations WHERE tenant_id=%s AND kind='CONFLICT'",
                (self.tenant,)).fetchall()}
        self.assertEqual(len(observed), 1)
        self.pos.resolve(self.actor, applied['effect_id'],
            {'request_key': 'resolve-explicit-conflict', 'reason': 'Fictional reviewed conflict', 'reference': 'ACK-ID'})
        with self.database.transaction() as db:
            acknowledged = db.execute('SELECT observed_conflicts FROM ss_pos_credit_resolutions '
                                      'WHERE tenant_id=%s', (self.tenant,)).fetchone()['observed_conflicts']
        self.assertEqual(set(map(str, acknowledged)), observed)
        self.assertFalse(self.ledger.account(self.actor, self.customer)['customer']['pos_credit_review_required'])
        self.assertTrue(self.settle()['duplicate'])
        self.assertFalse(self.ledger.account(self.actor, self.customer)['customer']['pos_credit_review_required'])
        self.assertEqual(self.money(), before)

    def test_R3POS09_prior_start_conflict_appended_after_resolution_remains_unacknowledged_and_gated(self):
        applied = self.settle()
        self.settle(native_sale(cents=1200))
        before = self.money()
        with self.database.transaction() as db:
            old_ids = {str(row['id']) for row in db.execute(
                "SELECT id FROM ss_pos_credit_observations WHERE tenant_id=%s AND kind='CONFLICT'",
                (self.tenant,)).fetchall()}
        new_order, job = native_sale(cents=900), self.lease()
        started, shared = threading.Event(), {}

        def wait_for_blocker(waiter, blocker):
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                with self.operator_database.transaction() as db:
                    actual = db.execute('SELECT pg_blocking_pids(%s) AS pids', (waiter,)).fetchone()['pids']
                if blocker in actual:
                    return
                # Time alone is not evidence: only pg_blocking_pids satisfies it.
                threading.Event().wait(0.01)
            self.fail('Owned PostgreSQL blocking edge was not observed.')

        def resolve_on_separate_worker():
            try:
                with self.worker_database.pool.connection() as connection:
                    connection.execute("SET LOCAL statement_timeout='10s'")
                    connection.execute("SET LOCAL lock_timeout='8s'")
                    facts = connection.execute('SELECT pg_backend_pid() AS pid,transaction_timestamp() AS at').fetchone()
                    shared.update(facts)
                    started.set()
                    return PostSaleCredit(_PinnedConnection(connection), enabled=True).resolve(
                        self.actor, applied['effect_id'],
                        {'request_key': 'resolve-overlapped-conflict', 'reason': 'Fictional observed conflicts',
                         'reference': 'REAL-PG-ORDERING'})
            except Exception:
                started.set()
                raise RuntimeError('OWNED_POS_RESOLUTION_WORKER_FAILURE') from None

        with self.worker_database.pool.connection() as held, self.worker_database.pool.connection() as earlier:
            held.execute("SET LOCAL statement_timeout='10s'")
            held_pid = held.execute('SELECT pg_backend_pid() AS pid').fetchone()['pid']
            held.execute('SELECT id FROM ss_customers WHERE tenant_id=%s AND id=%s FOR UPDATE',
                         (self.tenant, self.customer))
            earlier.execute("SET LOCAL statement_timeout='10s'")
            earlier.execute("SET LOCAL lock_timeout='8s'")
            old = earlier.execute('SELECT pg_backend_pid() AS pid,transaction_timestamp() AS at').fetchone()
            try:
                with ThreadPoolExecutor(max_workers=2) as pool:
                    resolving = pool.submit(resolve_on_separate_worker)
                    self.assertTrue(started.wait(5))
                    self.assertIn('pid', shared)
                    self.assertLess(old['at'], shared['at'])
                    # Resolution has the order fence and waits for the held customer.
                    wait_for_blocker(shared['pid'], held_pid)
                    conflicting = pool.submit(lambda: PostSaleCredit(_PinnedConnection(earlier), enabled=True)
                        .reconcile_order(self.tenant, new_order, payments=native_payments(new_order),
                            catalog_discount=catalog_discount(), authority=self.authority, job=job))
                    # The older transaction now waits on the real resolution's fence.
                    wait_for_blocker(old['pid'], shared['pid'])
                    held.commit()
                    self.assertTrue(resolving.result(timeout=12)['review_resolved'])
                    self.assertEqual(conflicting.result(timeout=12)['code'], 'terminal_financial_conflict')
                    earlier.commit()
            finally:
                held.rollback()
                earlier.rollback()
        with self.database.transaction() as db:
            conflicts = db.execute("SELECT id,created_at FROM ss_pos_credit_observations "
                                   "WHERE tenant_id=%s AND kind='CONFLICT'", (self.tenant,)).fetchall()
            resolution = db.execute('SELECT observed_conflicts,created_at FROM ss_pos_credit_resolutions '
                                    'WHERE tenant_id=%s', (self.tenant,)).fetchone()
        new = [row for row in conflicts if str(row['id']) not in old_ids]
        self.assertEqual(len(new), 1)
        self.assertEqual(set(map(str, resolution['observed_conflicts'])), old_ids)
        self.assertNotIn(str(new[0]['id']), set(map(str, resolution['observed_conflicts'])))
        self.assertLess(new[0]['created_at'], resolution['created_at'])
        self.assertTrue(self.ledger.account(self.actor, self.customer)['customer']['pos_credit_review_required'])
        self.assertEqual(self.money(), before)

    def test_R3POS02_multi_customer_list_preserves_exact_attributed_gate_only(self):
        other = self.add_customer()
        self.settle(native_sale(cents=4500))
        self.settle(native_sale('list-tenant-only', customer=None))
        rows = {str(row['id']): row for row in self.ledger.customers(self.actor)}
        self.assertEqual(set(rows), {str(self.customer), str(other)})
        self.assertTrue(rows[str(self.customer)]['pos_credit_review_required'])
        self.assertFalse(rows[str(self.customer)]['credit_spendable_confirmed'])
        self.assertFalse(rows[str(other)]['pos_credit_review_required'])
        self.assertTrue(rows[str(other)]['credit_spendable_confirmed'])
        self.assertEqual(rows[str(other)]['balance_cents'], 5000)

    def test_R3POS02_damaged_installed_list_fails_closed_then_restores_exact_catalog(self):
        self.add_customer()
        with self.operator_database.transaction() as db:
            db.execute('ALTER TABLE ss_pos_credit_observations RENAME TO fixture_missing_list_observations')
        try:
            with self.assertRaises(ServiceError):
                self.ledger.customers(self.actor)
        finally:
            with self.operator_database.transaction() as db:
                db.execute('ALTER TABLE fixture_missing_list_observations RENAME TO ss_pos_credit_observations')
        self.assertEqual(len(self.ledger.customers(self.actor)), 2)

    def test_R3POS05_concurrent_FIRST_observations_create_one_effect_and_one_debit(self):
        other_payment_observation = native_sale(payment_ids=('second-native-payment',))
        results = self.race(lambda: self.settle(), lambda: self.settle(other_payment_observation))
        self.assertTrue(all(kind == 'ok' and value['state'] == 'applied' for kind, value in results))
        self.assertEqual(sum(value['duplicate'] for _, value in results), 1)
        self.assertEqual(len(self.effects()), 1)
        self.assert_conserved(balance=3500)

    def test_R3POS11_POS_and_real_manual_correction_serialize_without_spending_held_credit(self):
        version = self.ledger.account(self.actor, self.customer)['customer']['version']
        results = self.race(lambda: self.settle(native_sale(cents=2400)),
            lambda: self.ledger.adjust(self.actor, self.customer,
                {'request_key': 'simultaneous-correction', 'amount_cents': 1000, 'kind': 'adjust_remove',
                 'version': version, 'reason': 'Fictional simultaneous correction', 'reference': 'FIXTURE'}))
        self.assertEqual(results[0][0], 'ok')
        pos = results[0][1]
        self.assertIn(pos['state'], ('applied', 'blocked'))
        if pos['state'] == 'applied':
            self.assertEqual(results[1][0], 'denied')
            self.assert_conserved(balance=2600)
        else:
            self.assertEqual(results[1][0], 'ok')
            self.assert_conserved(balance=4000)

    def test_R3POS13_ambiguous_duplicate_mapping_is_rejected_natively_not_chosen(self):
        with self.assertRaises(psycopg.Error):
            self.ledger.create_customer(self.actor,
                {'request_key': 'duplicate-provider-customer', 'display_name': 'Fictional duplicate',
                 'square_customer_id': 'customer-1', 'permission_confirmed': True})
        self.assertEqual(self.effects(), [])
        self.assertEqual(self.settle()['customer_id'], str(self.customer))

    def test_R3POS19_actual_refund_worker_uses_original_APPLIED_receipt_without_second_debit(self):
        self.settle()
        returned, refunds = native_return()
        sale = native_sale()
        payment = native_payments(sale)[0]
        payment['refunded_money']['amount'] = refunds[0]['amount_money']['amount']
        square = FakeSquare({('orders', sale['id']): {'order': sale},
                             ('orders', returned['id']): {'order': returned},
                             ('payments', payment['id']): {'payment': payment},
                             ('refunds', refunds[0]['id']): {'refund': refunds[0]}})
        square.environment, square.config = 'sandbox', {'SQUARE_APPLICATION_ID': self.app_id}
        self.lease(refunds[0]['id'], kind='refund.updated', pending=True)
        result = Reconciler(self.database, square, enabled=True, pos_enabled=True).run_once(tenant_id=self.tenant)
        self.assertEqual(result['status'], 'done')
        self.assertEqual(len(self.effects()), 1)
        with self.database.transaction() as db:
            self.assertEqual(db.execute('SELECT sum(restored_cents) AS restored FROM ss_pos_credit_returns '
                                       'WHERE tenant_id=%s', (self.tenant,)).fetchone()['restored'], 500)
        self.assertTrue(any(call[1] == 'refunds' for call in square.calls))
        self.assertTrue(all(call[1] in ('orders','payments','refunds','catalog') for call in square.calls))
        self.assert_conserved(balance=4000)

    def test_R3POS21_reserved_temp_relations_on_actual_worker_session_deny_before_money(self):
        before = self.money(database=self.operator_database)
        for table in ('ss_pos_credit_installation', 'ss_customers'):
            with self.subTest(table=table), self.worker_database.pool.connection() as connection:
                connection.execute("SET LOCAL statement_timeout='10s'")
                connection.execute("SET LOCAL lock_timeout='8s'")
                actual = connection.execute('SELECT current_user AS current,session_user AS session').fetchone()
                self.assertEqual((actual['current'], actual['session']), (self.worker_role, self.worker_role))
                connection.execute(sql.SQL('CREATE TEMP TABLE {} AS TABLE {}.{} WITH DATA')
                    .format(sql.Identifier(table), sql.Identifier(self.schema), sql.Identifier(table)))
                try:
                    if table == 'ss_customers':
                        connection.execute(sql.SQL('UPDATE pg_temp.{} SET balance_cents=999999999')
                                           .format(sql.Identifier(table)))
                    pinned = _PinnedConnection(connection)
                    with self.assertRaises(ServiceError):
                        readiness(connection)
                    with self.assertRaises(ServiceError):
                        PostSaleCredit(pinned, enabled=True).reconcile_order(
                            self.tenant, native_sale(), payments=native_payments(native_sale()),
                            catalog_discount=catalog_discount(), authority=self.authority, job=self.lease())
                    with self.assertRaises(ServiceError):
                        Ledger(pinned).account(self.actor, self.customer)
                    self.assertEqual(self.money(database=self.operator_database), before)
                finally:
                    connection.execute(sql.SQL('DROP TABLE pg_temp.{}').format(sql.Identifier(table)))
        self.assertEqual(self.settle()['state'], 'applied')

    def assert_terminal_no_use_is_conflict(self, *, blocked):
        initial = native_sale(cents=4500) if blocked else native_sale()
        effect = self.settle(initial)
        self.assertEqual(effect['state'], 'blocked' if blocked else 'applied')
        before = self.money()
        for kind in ('missing', 'zero', 'canceled'):
            with self.database.transaction() as db:
                old_ids = {str(row['id']) for row in db.execute(
                    'SELECT id FROM ss_pos_credit_observations WHERE tenant_id=%s AND effect_id=%s',
                    (self.tenant, effect['effect_id'])).fetchall()}
            value = deepcopy(initial)
            if kind == 'missing':
                value['discounts'] = []
            elif kind == 'zero':
                value['discounts'][0]['applied_money']['amount'] = 0
                value['line_items'][0]['applied_discounts'][0]['applied_money']['amount'] = 0
                value['total_discount_money']['amount'] = 0
            else:
                value['state'] = 'CANCELED'
            with self.subTest(kind=kind):
                code = {'missing': 'no_tracked_discount', 'zero': 'completed_without_credit_use',
                        'canceled': 'order_canceled'}[kind]
                self.assert_worker_observation(value, status='exception', code=code, observation_kind='CONFLICT')
                with self.database.transaction() as db:
                    rows = db.execute('SELECT id,kind FROM ss_pos_credit_observations '
                                      'WHERE tenant_id=%s AND effect_id=%s',
                                      (self.tenant, effect['effect_id'])).fetchall()
                new = [row for row in rows if str(row['id']) not in old_ids]
                self.assertEqual([row['kind'] for row in new], ['CONFLICT'])
                self.assertTrue(self.ledger.account(self.actor, self.customer)['customer']['pos_credit_review_required'])
                self.assertEqual(self.money(), before)

    def test_R3POS07_prior_APPLIED_missing_zero_canceled_observation_cannot_be_ignored(self):
        self.assert_terminal_no_use_is_conflict(blocked=False)

    def test_R3POS07_prior_BLOCKED_missing_zero_canceled_observation_cannot_be_ignored(self):
        self.assert_terminal_no_use_is_conflict(blocked=True)

if __name__ == '__main__':
    unittest.main()
