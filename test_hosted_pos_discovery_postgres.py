"""Sixteen owned PostgreSQL discovery families; all source-only UNRUN.

Only Square transport/resources are fictional. Auth login+TOTP, restricted LOGIN,
current sessions, SQL/native constraints, queues/leases, POS money and export
streams use production components. New MFA grants are confined to this subclass's
own generated role/schema; no reusable fixture, current824 or production grant
changes occur. Provider support, tax/legal and browser/download acceptance remain
separate external gates.
"""
import base64
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timezone, timedelta
import hashlib
import hmac
import json
import threading
import unittest
from unittest.mock import patch
import uuid

import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
from hosted.app import create_app
from hosted.mfa import SeedCipher, totp, secret_bytes
from hosted.security import ServiceError, password_hash
from hosted.pos_discovery import Discovery, DiscoveryError
from hosted.pos_discovery_square import fingerprint, canonical, API_VERSION
from hosted.pos_discovery_schema import (install, readiness, uninstall_empty)
from hosted.pos_credit_schema import readiness as pos_readiness
from hosted.privacy_test_fixtures import request as export_request
from hosted.reconciliation import Reconciler
import test_hosted_pos_credit_postgres as pos_fixture
from test_hosted_pos_credit import native_sale, native_payments, native_return
from test_hosted_settlement import catalog_discount
from test_hosted_pos_discovery import _Transport, _Response


class _Undo(Exception):
    pass


class PostgreSQLDiscoveryAcceptance(pos_fixture._PostgreSQLPOSCreditFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # Same actual LOGIN, no new role or owner fallback. These rights are a
        # future-native-scope proposal, never SQL executed by source authoring.
        with cls.database.transaction() as db:
            role = sql.Identifier(cls.worker_role)
            for table, columns, action in (
                ('ss_mfa_challenges', ('token_hash', 'tenant_id', 'staff_id', 'mfa_version',
                    'password_fingerprint', 'client_hash', 'expires_at'), 'INSERT'),
                ('ss_mfa_challenges', ('attempts', 'used_at', 'issued_session_hash', 'cancelled_at'), 'UPDATE'),
                ('ss_staff_mfa', ('last_totp_step', 'updated_at'), 'UPDATE'),
            ):
                db.execute(sql.SQL('GRANT {} ({}) ON {}.{} TO {}').format(
                    sql.SQL(action), sql.SQL(',').join(map(sql.Identifier, columns)),
                    sql.Identifier(cls.schema), sql.Identifier(table), role))
        # No enrollment/seed/version/role/password or recovery-code write rights
        # are added to the worker. A valid encrypted owned-fixture seed is
        # prepared through the trusted fixture owner, then real Auth+TOTP runs
        # only through the restricted app connection.

    def policy(self, db, *, version, enabled):
        db.execute("UPDATE ss_square_connections SET environment='production' WHERE tenant_id=%s", (self.tenant,))
        self.authority = self.read_authority(db)
        db.execute('''INSERT INTO ss_pos_credit_policies
            (tenant_id,version,enabled,environment,merchant_id,location_id,discount_id,
             discount_catalog_version,discount_tax_basis,currency,policy_reference,effective_at,
             approved_by,approval_reference)
            VALUES (%s,%s,%s,'production',%s,'location-1','discount-credit',123,
                    'DO_NOT_MODIFY_TAX_BASIS','USD','FICTIONAL DISCOVERY POLICY ONLY',%s,%s,
                    'FICTIONAL OWNER POLICY APPROVAL ONLY')''',
            (self.tenant, version, enabled, self.authority['merchant_id'],
             datetime(2026, 1, 1, tzinfo=timezone.utc), self.actor['staff_id']))
        db.execute('''INSERT INTO ss_pos_credit_controls(tenant_id,active_version) VALUES (%s,%s)
            ON CONFLICT(tenant_id) DO UPDATE SET active_version=EXCLUDED.active_version''',
            (self.tenant, version))

    def setUp(self):
        super().setUp()
        self.origin = 'https://fictional-discovery.invalid'
        self._keys = 'fictional-discovery-encryption-key-for-owned-tests-only'
        self._password = 'fictional Discovery password 8741!'
        self._seed = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
        self.transport = _Transport(app_id=self.app_id, merchant=self.authority['merchant_id'])
        self.app = create_app({'TESTING': True, 'PUBLIC_BASE_URL': self.origin,
            'APP_ENCRYPTION_KEYS': self._keys, 'SQUARE_APPLICATION_ID': self.app_id,
            'SQUARE_APPLICATION_SECRET': 'fictional-application-secret',
            'SQUARE_WEBHOOK_SIGNATURE_KEY': 'fictional-signature-key',
            'SQUARE_ENVIRONMENT': 'production', 'POS_CREDIT_DISCOVERY_ENABLED': True,
            'RECONCILIATION_ENABLED': True, 'POS_CREDIT_RECONCILIATION_ENABLED': True},
            database=self.database, square_transport=self.transport)
        self.square = self.app.extensions['ss_square']
        with self.operator_database.transaction() as db:
            staff = db.execute('''SELECT s.id,s.email,t.slug FROM ss_staff s JOIN ss_tenants t ON t.id=s.tenant_id
                WHERE s.tenant_id=%s AND s.role='owner' ''', (self.tenant,)).fetchone()
            self.owner_id, self.email, self.slug = staff['id'], staff['email'], staff['slug']
            db.execute('UPDATE ss_staff SET password_hash=%s WHERE tenant_id=%s AND id=%s',
                       (password_hash(self._password), self.tenant, self.owner_id))
            sealed = SeedCipher(self._keys).encrypt(self._seed, self.tenant, self.owner_id, 'active', 1)
            db.execute('''UPDATE ss_staff_mfa SET encrypted_seed=%s,last_totp_step=-1
                WHERE tenant_id=%s AND staff_id=%s AND enabled=true AND version=1''',
                (sealed, self.tenant, self.owner_id))
            tokens = self.square.cipher.encrypt(canonical({'access_token': self.transport.token,
                'refresh_token': 'fictional-refresh-token', 'merchant_id': self.transport.merchant})).decode()
            db.execute('''UPDATE ss_square_connections SET encrypted_tokens=%s,expires_at=clock_timestamp()+interval '30 days',
                token_obtained_at=clock_timestamp(),oauth_application_id=%s,revoked_at=NULL,pending_notice_cursor=NULL
                WHERE tenant_id=%s''', (tokens, self.app_id, self.tenant))
        install(self.operator_database, operator_role=self.operator_role, worker_role=self.worker_role,
                maintenance_approved=True, provider_contract_reference='FICTIONAL-PROVIDER-CONTRACT-NOT-REAL-ACCEPTANCE')
        self.client = self.app.test_client()
        login = self.client.post('/api/auth/login', base_url=self.origin, json={
            'store_slug': self.slug, 'email': self.email, 'password': self._password, 'mfa_supported': True})
        self.assertEqual(login.status_code, 200, 'Real owner login failed')
        challenge = login.get_json()
        self.assertTrue(challenge.get('mfa_required'), 'A real MFA challenge is required')
        verified = self.client.post('/api/auth/mfa/challenge', base_url=self.origin, json={
            'challenge_token': challenge['challenge_token'],
            'code': totp(secret_bytes(self._seed), datetime.now(timezone.utc).timestamp())})
        self.assertEqual(verified.status_code, 200, 'Real owner MFA proof failed')
        info = verified.get_json()
        self.assertTrue(info.get('mfa_authenticated'), 'MFA-authenticated owner session required')
        self._token, self.csrf = info['access_token'], info['csrf_token']
        self.actor = self.app.extensions['ss_auth'].resolve(self._token)
        self.assertTrue(self.actor['mfa_fresh'])
        self.discovery = Discovery(self.database, self.square, flag_reader=lambda:(
            self.app.config['POS_CREDIT_DISCOVERY_ENABLED'], self.app.config['RECONCILIATION_ENABLED'],
            self.app.config['POS_CREDIT_RECONCILIATION_ENABLED']))
        self.app.extensions['ss_pos_discovery'] = self.discovery

    def _post(self, path, data, *, csrf=True, client=None):
        headers = {'Origin': self.origin}
        if csrf:
            headers['X-SS-CSRF'] = self.csrf
        return (client or self.client).post(path, base_url=self.origin, headers=headers, json=data)

    def _data(self, **changes):
        return {'request_key': 'discovery-' + uuid.uuid4().hex, 'location_id': 'location-1',
                'start_at': '2026-01-01T00:00:00Z', 'end_at': '2026-12-01T00:00:00Z',
                'facet': 'order_created'} | changes

    def _approve(self, **changes):
        response = self._post('/api/pos-discovery/plans', self._data(**changes))
        self.assertEqual(response.status_code, 201, 'Genuine owner plan approval failed')
        return response.get_json()['run_id']

    def _scan(self, run, rows, *, refund=False):
        if refund:
            self.transport.refund_pages = list(rows)
        else:
            self.transport.pages = list(rows)
        return self.discovery.run_once(tenant_id=self.tenant, run_id=run)

    def _stop_before_next_page(self, label, stop):
        # The first real page commits. The second actual authorization is held
        # BEFORE it acquires any authority/run locks, never inside provider I/O.
        entered, release = threading.Event(), threading.Event()
        original = self.discovery._authorize_page
        authorizations = []
        before_jobs, before_money = self._count('ss_square_jobs'), self._economic()
        run = self._approve()
        searches = sum(path in ('/v2/orders/search', '/v2/refunds') for _, path, _ in self.transport.calls)

        def hold_next(snapshot, access, cursor):
            authorizations.append((snapshot['page_count'], cursor))
            if len(authorizations) == 2:
                self.assertEqual(snapshot['page_count'], 1)
                self.assertIsNotNone(cursor)
                entered.set()
                self._wait(release)
            return original(snapshot, access, cursor)

        self.transport.pages = [
            {'order_entries': [self._entry('committed-first-' + label)], 'cursor': 'owned-next-' + label},
            {'order_entries': [self._entry('must-not-request-' + label)]},
        ]
        with patch.object(self.discovery, '_authorize_page', side_effect=hold_next):
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(self.discovery.run_once, tenant_id=self.tenant, run_id=run)
                try:
                    self._wait(entered)
                    at = self._read_run(run)
                    self.assertEqual((at['state'], at['page_count'], at['resource_count']), ('traversing', 1, 1))
                    self.assertIsNotNone(at['lease_token'])
                    stop(run)
                finally:
                    release.set()
                result = future.result(12)
        self.assertEqual(len(authorizations), 2)
        self.assertEqual(sum(path in ('/v2/orders/search', '/v2/refunds')
                             for _, path, _ in self.transport.calls) - searches, 1)
        self.assertEqual(len(self.transport.pages), 1)
        self.assertEqual((self._read_run(run)['page_count'], self._read_run(run)['resource_count']), (1, 1))
        self.assertEqual(self._count('ss_discovery_pages', run), 1)
        self.assertEqual(self._count('ss_discovery_items', run), 1)
        self.assertEqual(self._count('ss_square_jobs'), before_jobs + 1)
        self.assertEqual(self._economic(), before_money)
        return run, result

    def _entry(self, ident):
        return {'order_id': ident, 'location_id': 'location-1'}

    def _read_run(self, run):
        with self.database.transaction() as db:
            return dict(db.execute('SELECT * FROM ss_discovery_runs WHERE tenant_id=%s AND id=%s',
                                   (self.tenant, uuid.UUID(run))).fetchone())

    def _count(self, table, run=None):
        allowed = {'ss_discovery_runs', 'ss_discovery_pages', 'ss_discovery_items',
                   'ss_discovery_dispatches', 'ss_square_jobs'}
        self.assertTrue(table in allowed)
        with self.database.transaction() as db:
            statement = sql.SQL('SELECT count(*) AS n FROM {} WHERE tenant_id=%s').format(sql.Identifier(table))
            args = [self.tenant]
            if run is not None:
                statement += sql.SQL(' AND run_id=%s')
                args.append(uuid.UUID(run))
            return db.execute(statement, args).fetchone()['n']

    def _resources(self, sale):
        self.transport.resources[('orders', sale['id'])] = deepcopy(sale)
        self.transport.resources[('catalog', 'discount-credit')] = catalog_discount()
        for payment in native_payments(sale):
            self.transport.resources[('payments', payment['id'])] = payment

    def _worker(self, **options):
        return Reconciler(self.database, self.square, enabled=True, pos_enabled=True,
                          discovery_enabled=True, **options)

    def _work(self, worker=None):
        return (worker or self._worker()).run_once(tenant_id=self.tenant)

    def _economic(self):
        # Snapshot every intended economic table, including the actual reservations.
        specs = (('ss_customers', 'id'), ('ss_credit_entries', 'id'), ('ss_credit_lots', 'id'),
                 ('ss_credit_lot_mutations', 'entry_id,lot_id'),
                 ('ss_credit_lot_reservations', 'reservation_id,lot_id'), ('ss_reservations', 'id'))
        with self.database.transaction() as db:
            return {table: db.execute('SELECT * FROM ' + table + ' WHERE tenant_id=%s ORDER BY ' + sort,
                                     (self.tenant,)).fetchall() for table, sort in specs}

    def _balance(self, expected):
        with self.database.transaction() as db:
            row = db.execute('''SELECT c.balance_cents,COALESCE(sum(l.remaining_cents),0) AS lots
                FROM ss_customers c LEFT JOIN ss_credit_lots l
                 ON l.tenant_id=c.tenant_id AND l.customer_id=c.id
                WHERE c.tenant_id=%s AND c.id=%s GROUP BY c.tenant_id,c.id''',
                (self.tenant, self.customer)).fetchone()
            negative = db.execute('SELECT 1 FROM ss_credit_lots WHERE tenant_id=%s AND remaining_cents<0 LIMIT 1',
                                  (self.tenant,)).fetchone()
        self.assertEqual(row['balance_cents'], expected)
        self.assertEqual(row['balance_cents'], row['lots'])
        self.assertIsNone(negative)
        self.assertEqual(self.holds(), self.original_hold)

    def _ready(self, event=None):
        with self.database.transaction() as db:
            db.execute("UPDATE ss_square_jobs SET available_at=clock_timestamp() WHERE tenant_id=%s "
                       "AND state='pending'" + (" AND event_id=%s" if event else ''),
                       [self.tenant] + ([event] if event else []))

    def _signed(self, resource, *, kind='order.updated'):
        raw = canonical({'event_id': 'fictional-live-' + uuid.uuid4().hex,
            'merchant_id': self.transport.merchant, 'type': kind,
            'created_at': datetime.now(timezone.utc).isoformat(), 'data': {'id': resource}})
        signature = base64.b64encode(hmac.new(
            self.app.config['SQUARE_WEBHOOK_SIGNATURE_KEY'].encode(),
            self.square.webhook_url.encode() + raw, hashlib.sha256).digest()).decode()
        self.assertTrue(self.square.ingest(raw, signature).get('accepted'))

    def _wait(self, event):
        self.assertTrue(event.wait(8), 'Owned deterministic barrier timed out')

    def _catalog_negative(self, statement):
        with self.operator_database.transaction() as db:
            try:
                with db.transaction():
                    db.execute(statement)
                    with self.assertRaises(ServiceError):
                        readiness(db)
                    raise _Undo()
            except _Undo:
                pass
        with self.database.transaction() as db:
            self.assertEqual(readiness(db), 'installed')
            self.assertEqual(pos_readiness(db), 'installed')

    def _native_fk(self, statement, parameters, constraint):
        with self.database.transaction() as db:
            try:
                with db.transaction():
                    db.execute(statement, parameters)
            except psycopg.errors.ForeignKeyViolation as error:
                self.assertEqual(error.sqlstate, '23503')
                self.assertEqual(error.diag.constraint_name, constraint)
            else:
                self.fail('Expected the exact native scoped foreign-key rejection')

    def _work_run(self, run, worker=None):
        # Select an owned existing pending item by real queue scheduling, never
        # fabricate a claim, lease, job object or financial result.
        with self.database.transaction() as db:
            rows = db.execute('SELECT event_id FROM ss_discovery_items WHERE tenant_id=%s AND run_id=%s',
                              (self.tenant, uuid.UUID(run))).fetchall()
            self.assertEqual(len(rows), 1)
            event = rows[0]['event_id']
            db.execute("""UPDATE ss_square_jobs SET available_at=CASE WHEN event_id=%s
                THEN clock_timestamp() ELSE clock_timestamp()+interval '1 day' END
                WHERE tenant_id=%s AND state='pending'""", (event, self.tenant))
        return self._work(worker)

    def _refund_resources(self, sale, returned, proof):
        self.transport.resources[('orders', returned['id'])] = deepcopy(returned)
        for refund in proof:
            self.transport.resources[('refunds', refund['id'])] = deepcopy(refund)
            self.transport.resources[('payments', refund['payment_id'])]['refunded_money'] = deepcopy(refund['amount_money'])

    def test_D23_01_default_OFF_installation_is_explicit_and_preserves_POS_seal(self):
        with self.database.transaction() as db:
            seal = dict(db.execute('SELECT ddl_sha256,catalog_sha256 FROM ss_pos_credit_installation WHERE singleton=true').fetchone())
            self.assertEqual(readiness(db), 'installed')
        before = self._economic()
        calls = len(self.transport.calls)
        for key in ('POS_CREDIT_DISCOVERY_ENABLED', 'RECONCILIATION_ENABLED',
                    'POS_CREDIT_RECONCILIATION_ENABLED'):
            with self.subTest(flag=key):
                self.app.config[key] = False
                try:
                    result = self.discovery.run_once(tenant_id='not-a-tenant', run_id='not-a-run')
                    self.assertEqual(result, {'state': 'disabled', 'processed': False})
                finally:
                    self.app.config[key] = True
        self.assertEqual(len(self.transport.calls), calls)
        self.assertEqual(self._economic(), before)
        self._catalog_negative('CREATE TABLE ss_discovery_foreign_fixture(id integer)')
        self._catalog_negative('DROP TABLE ss_discovery_installation')
        with self.database.transaction() as db:
            db.execute('CREATE TEMP TABLE ss_discovery_installation(singleton boolean) ON COMMIT DROP')
            with self.assertRaises(ServiceError):
                readiness(db)
        with self.database.transaction() as db:
            self.assertEqual(dict(db.execute('SELECT ddl_sha256,catalog_sha256 FROM ss_pos_credit_installation WHERE singleton=true').fetchone()), seal)
            self.assertEqual(readiness(db), 'installed')
        repeat = install(self.operator_database, operator_role=self.operator_role, worker_role=self.worker_role,
                         maintenance_approved=True, provider_contract_reference='FICTIONAL-PROVIDER-CONTRACT-NOT-REAL-ACCEPTANCE')
        self.assertFalse(repeat['created'])
        with self.assertRaises(ServiceError):
            install(self.operator_database, operator_role=self.operator_role, worker_role=self.worker_role)

        # Exercise actual internal claims at zero and exhausted budgets, not
        # only a fresh disabled scanner. Queue-count seeding is an owned fixture
        # fault; the native worker still owns every claim/lease/pause outcome.
        for kind, facet in (('order', 'order_created'), ('refund', 'refund_created')):
            run = self._approve(facet=facet)
            rows = ([{'order_entries': [self._entry('off-boundary-order')]}] if kind == 'order'
                    else [{'refunds': [{'id': 'off-boundary-refund', 'location_id': 'location-1'}]}])
            self._scan(run, rows, refund=kind == 'refund')
            with self.database.transaction() as db:
                event = db.execute('SELECT event_id FROM ss_discovery_items WHERE tenant_id=%s AND run_id=%s',
                                   (self.tenant, uuid.UUID(run))).fetchone()['event_id']
            for initial in (0, 8):
                for flags in ((False, False, False), (False, False, True), (False, True, False),
                              (False, True, True), (True, False, False), (True, False, True),
                              (True, True, False)):
                    with self.subTest(kind=kind, initial_attempts=initial, flags=flags):
                        with self.operator_database.transaction() as db:
                            db.execute("UPDATE ss_square_jobs SET available_at=clock_timestamp()+interval '1 day' "
                                       "WHERE tenant_id=%s AND state='pending'", (self.tenant,))
                            db.execute("""UPDATE ss_square_jobs SET state='pending',attempts=%s,
                                lease_token=NULL,lease_until=NULL,finished_at=NULL,last_error_code=NULL,
                                available_at=clock_timestamp() WHERE tenant_id=%s AND event_id=%s""",
                                (initial, self.tenant, event))
                        prior_calls = len(self.transport.calls)
                        worker = Reconciler(self.database, self.square, enabled=flags[0],
                            pos_enabled=flags[1], discovery_enabled=flags[2], max_attempts=8)
                        outcome = worker.run_once(tenant_id=self.tenant)
                        self.assertEqual(outcome['status'], 'pending' if flags[0] else 'disabled')
                        with self.database.transaction() as db:
                            row = db.execute('SELECT state,attempts,lease_token,lease_until,last_error_code '
                                             'FROM ss_square_jobs WHERE tenant_id=%s AND event_id=%s',
                                             (self.tenant, event)).fetchone()
                        self.assertEqual((row['state'], row['attempts'], row['lease_token'], row['lease_until']),
                                         ('pending', initial, None, None))
                        self.assertEqual(row['last_error_code'], 'discovery_disabled' if flags[0] else None)
                        self.assertEqual(len(self.transport.calls), prior_calls)
                        self.assertEqual(self._economic(), before)
            with self.operator_database.transaction() as db:
                db.execute("UPDATE ss_square_jobs SET attempts=8,available_at=clock_timestamp() "
                           "WHERE tenant_id=%s AND event_id=%s", (self.tenant, event))
            outcome = self._work_run(run)
            self.assertEqual((outcome['status'], outcome['code']), ('exception', 'retry_budget_exhausted'))
            self.assertEqual(self._count('ss_discovery_dispatches', run), 0)
        # The unchanged ordinary live path still exhausts its budget while POS
        # discovery is OFF; it must not acquire the internal budget exemption.
        self._signed('ordinary-budget-boundary')
        with self.operator_database.transaction() as db:
            db.execute("UPDATE ss_square_jobs SET attempts=8,available_at=clock_timestamp() "
                       "WHERE tenant_id=%s AND event_type='order.updated' AND resource_id=%s",
                       (self.tenant, 'ordinary-budget-boundary'))
        ordinary = Reconciler(self.database, self.square, enabled=True,
                              pos_enabled=False, discovery_enabled=False, max_attempts=8).run_once(tenant_id=self.tenant)
        self.assertEqual((ordinary['status'], ordinary['code']), ('exception', 'retry_budget_exhausted'))
        self.assertEqual(self._economic(), before)
        self._balance(5000)

    def test_D23_02_real_Auth_MFA_CSRF_owner_and_tenant_routes(self):
        self.assertTrue(self.actor['mfa_authenticated'])
        self.assertTrue(self.actor['mfa_fresh'])
        run = self._approve()
        initial = self._count('ss_discovery_runs')
        denied = self.app.test_client().get('/api/pos-discovery/plans/' + run, base_url=self.origin)
        self.assertEqual(denied.status_code, 401)
        self.assertEqual(self._post('/api/pos-discovery/plans', self._data(), csrf=False).status_code, 403)
        self.assertEqual(self._post('/api/pos-discovery/plans', self._data(tenant_id=str(uuid.uuid4()))).status_code, 400)
        with self.operator_database.transaction() as db:
            db.execute("UPDATE ss_staff SET role='cashier' WHERE tenant_id=%s AND id=%s",
                       (self.tenant, self.owner_id))
        try:
            self.assertEqual(self._post('/api/pos-discovery/plans', self._data()).status_code, 403)
        finally:
            with self.operator_database.transaction() as db:
                db.execute("UPDATE ss_staff SET role='owner' WHERE tenant_id=%s AND id=%s",
                           (self.tenant, self.owner_id))
        with self.operator_database.transaction() as db:
            db.execute("UPDATE ss_sessions SET mfa_authenticated_at=clock_timestamp()-interval '1 hour' "
                       'WHERE tenant_id=%s AND token_hash=%s', (self.tenant, self.actor['session_hash']))
        response = self._post('/api/pos-discovery/plans', self._data())
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json().get('code'), 'MFA_STEP_UP_REQUIRED')
        self.assertEqual(self._count('ss_discovery_runs'), initial)
        self.assertEqual(self._count('ss_square_jobs'), 0)
        self._balance(5000)

    def test_D23_03_real_OAuth_generation_change_during_IO_cannot_commit_page(self):
        run = self._approve()
        before = self._economic()

        def reconnect(method, path, payload):
            with self.operator_database.transaction() as db:
                db.execute('UPDATE ss_square_connections SET authorization_generation=%s WHERE tenant_id=%s',
                           (uuid.uuid4(), self.tenant))

        self.transport.on_search = reconnect
        result = self._scan(run, [{'order_entries': [self._entry('uncommitted-order')]}])
        self.assertEqual(result['state'], 'partial')
        row = self._read_run(run)
        self.assertEqual((row['page_count'], row['resource_count']), (0, 0))
        self.assertIsNone(row['cursor_ciphertext'])
        self.assertEqual(self._count('ss_discovery_items', run), 0)
        self.assertEqual(self._count('ss_square_jobs'), 0)
        self.assertEqual(self._economic(), before)
        self.transport.on_search = None
        self.transport.merchant = 'wrong-fictional-merchant'
        with self.assertRaises(ServiceError):
            self.discovery.approve(self.actor, self._data())
        self.assertEqual(self._count('ss_discovery_runs'), 1)

        self.transport.merchant = self.authority['merchant_id']

        def replace_oauth(run):
            with self.operator_database.transaction() as db:
                db.execute('UPDATE ss_square_connections SET authorization_generation=%s WHERE tenant_id=%s',
                           (uuid.uuid4(), self.tenant))

        run, stopped = self._stop_before_next_page('oauth-replaced', replace_oauth)
        self.assertEqual(stopped['state'], 'partial')
        self.assertEqual(self._read_run(run)['state'], 'partial')

        def revoke_owner(run):
            response = self._post('/api/auth/logout', {})
            self.assertEqual(response.status_code, 200)
            with self.database.transaction() as db:
                self.assertIsNone(db.execute('SELECT 1 FROM ss_sessions WHERE tenant_id=%s AND token_hash=%s',
                                             (self.tenant, self.actor['session_hash'])).fetchone())

        run, stopped = self._stop_before_next_page('owner-revoked', revoke_owner)
        self.assertEqual(stopped['state'], 'partial')
        self.assertEqual(self._read_run(run)['state'], 'partial')
        self.assertEqual(self._economic(), before)
        self._balance(5000)

    def test_D23_04_equal_time_opaque_IDs_empty_cursor_and_duplicate_pages(self):
        run = self._approve()
        before = self._economic()
        result = self._scan(run, [
            {'order_entries': [], 'cursor': 'first-fictional-cursor'},
            {'order_entries': [self._entry('Case-A'), self._entry('case-a')],
             'cursor': 'second-fictional-cursor'},
            {'order_entries': [self._entry('Case-A')]},
        ])
        self.assertEqual(result['state'], 'drained')
        row = self._read_run(run)
        self.assertEqual((row['page_count'], row['resource_count']), (3, 3))
        self.assertEqual(self._count('ss_discovery_pages', run), 3)
        self.assertEqual(self._count('ss_discovery_items', run), 2)
        self.assertEqual(self._count('ss_square_jobs'), 2)
        requests = [entry[2] for entry in self.transport.calls if entry[1] == '/v2/orders/search']
        base = {key: value for key, value in requests[0].items() if key != 'cursor'}
        self.assertTrue(all({key: value for key, value in value.items() if key != 'cursor'} == base for value in requests))
        status = self.client.get('/api/pos-discovery/plans/' + run, base_url=self.origin)
        self.assertEqual(status.status_code, 200)
        self.assertFalse(status.get_json()['provider_coverage_verified'])
        self.assertFalse('first-fictional-cursor' in json.dumps(status.get_json()))
        self.assertEqual(self._economic(), before)

    def test_D23_05_whole_page_collision_rollback_and_commit_lost_reply(self):
        run = self._approve()
        before = self._economic()
        lease_id, first_id, collision_id = (uuid.uuid4() for unused in range(3))
        conflict = 'stock-sleeve.discovery.v1.' + collision_id.hex
        with self.database.transaction() as db:
            db.execute('''INSERT INTO ss_square_jobs(event_id,tenant_id,event_type,resource_id,body_hash)
                VALUES (%s,%s,'order.updated','different-resource',%s)''', (conflict, self.tenant, '0' * 64))
        with patch('hosted.pos_discovery.uuid.uuid4',
                   side_effect=[lease_id, first_id, collision_id]) as allocated:
            result = self._scan(run, [{'order_entries': [self._entry('first-order'), self._entry('second-order')]}])
        self.assertEqual(allocated.call_count, 3)
        self.assertEqual(result['code'], 'discovery_global_job_identity_conflict')
        self.assertEqual(self._read_run(run)['page_count'], 0)
        self.assertEqual(self._count('ss_discovery_items', run), 0)
        self.assertEqual(self._count('ss_discovery_pages', run), 0)
        with self.database.transaction() as db:
            self.assertIsNone(db.execute('SELECT 1 FROM ss_square_jobs WHERE event_id=%s',
                ('stock-sleeve.discovery.v1.' + first_id.hex,)).fetchone())
            self.assertEqual(db.execute('SELECT resource_id FROM ss_square_jobs WHERE event_id=%s',
                (conflict,)).fetchone()['resource_id'], 'different-resource')
        self.assertEqual(self._economic(), before)
        committed_run = self._approve()
        original = self.discovery._commit

        def lose_reply(*args, **kwargs):
            original(*args, **kwargs)  # Genuine transaction already committed.
            raise RuntimeError('fictional post-commit reply loss')

        with patch.object(self.discovery, '_commit', side_effect=lose_reply):
            self._scan(committed_run, [{'order_entries': [self._entry('durable-order')]}])
        self.assertEqual(self._read_run(committed_run)['state'], 'drained')
        self.assertEqual(self._count('ss_discovery_items', committed_run), 1)
        self.assertEqual(self._count('ss_discovery_pages', committed_run), 1)
        calls = len(self.transport.calls)
        retry = self.discovery.run_once(tenant_id=self.tenant, run_id=committed_run)
        self.assertEqual(retry['state'], 'drained')
        self.assertEqual(len(self.transport.calls), calls)
        self.assertEqual(self._economic(), before)

    def test_D23_06_stale_or_rejected_cursor_replays_same_interval_retaining_journal(self):
        run = self._approve()
        original = self.discovery._commit

        def stop_after_page(*args, **kwargs):
            original(*args, **kwargs)
            raise RuntimeError('fictional interrupted caller after page commit')

        with patch.object(self.discovery, '_commit', side_effect=stop_after_page):
            self._scan(run, [{'order_entries': [self._entry('before-expiry')], 'cursor': 'stale-fictional-cursor'}])
        self.assertEqual(self._read_run(run)['state'], 'partial')
        with self.operator_database.transaction() as db:
            db.execute("UPDATE ss_discovery_runs SET cursor_issued_at=clock_timestamp()-interval '5 minutes' "
                       'WHERE tenant_id=%s AND id=%s', (self.tenant, uuid.UUID(run)))
        result = self._scan(run, [{'order_entries': [self._entry('after-expiry')]}])
        self.assertEqual(result['state'], 'drained')
        self.assertEqual(self._read_run(run)['epoch'], 2)
        self.assertEqual(self._count('ss_discovery_items', run), 2)
        last = [call[2] for call in self.transport.calls if call[1] == '/v2/orders/search'][-1]
        self.assertNotIn('cursor', last)
        rejected_run = self._approve()
        with patch.object(self.discovery, '_commit', side_effect=stop_after_page):
            self._scan(rejected_run, [{'order_entries': [self._entry('kept-after-rejection')],
                                       'cursor': 'rejected-fictional-cursor'}])
        rejected = self._scan(rejected_run, [_Response({}, status=400)])
        self.assertEqual(rejected['code'], 'discovery_cursor_request_rejected')
        row = self._read_run(rejected_run)
        self.assertIsNone(row['cursor_ciphertext'])
        self.assertEqual(row['epoch'], 2)
        self.assertEqual(self._count('ss_discovery_items', rejected_run), 1)
        self.assertEqual(self._scan(rejected_run, [{'order_entries': []}])['state'], 'drained')
        self.assertEqual(self._count('ss_discovery_items', rejected_run), 1)
        self._balance(5000)

    def test_D23_07_actual_scan_lease_and_cancel_wins_final_dispatch(self):
        run = self._approve()
        entered, release = threading.Event(), threading.Event()

        def held_search(method, path, payload):
            entered.set()
            self._wait(release)

        self.transport.on_search = held_search
        self.transport.pages = [{'order_entries': [self._entry('must-not-commit')]}]
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(self.discovery.run_once, tenant_id=self.tenant, run_id=run)
            try:
                self._wait(entered)
                contender = self.discovery.run_once(tenant_id=self.tenant, run_id=run)
                self.assertEqual(contender['state'], 'idle_or_bounded')
                self.assertEqual(self._post('/api/pos-discovery/plans/' + run + '/cancel', {}).status_code, 200)
            finally:
                release.set()
            first.result(12)
        self.assertEqual(self._read_run(run)['state'], 'cancelled')
        self.assertEqual(self._count('ss_discovery_pages', run), 0)
        self.assertEqual(self._count('ss_square_jobs'), 0)
        self.transport.on_search = None
        def cancel_before_page(run_id):
            self.assertEqual(self._post('/api/pos-discovery/plans/' + run_id + '/cancel', {}).status_code, 200)

        cancelled_run, stopped = self._stop_before_next_page('cancel-first', cancel_before_page)
        self.assertEqual(self._read_run(cancelled_run)['state'], 'cancelled')
        self.assertEqual(stopped['state'], 'lease_lost')
        sale = native_sale('cancel-before-authorize')
        self._resources(sale)
        queued = self._approve()
        self.assertEqual(self._scan(queued, [{'order_entries': [self._entry(sale['id'])]}])['state'], 'drained')
        with self.database.transaction() as db:
            db.execute("""UPDATE ss_square_jobs SET available_at=CASE WHEN event_id IN
                (SELECT event_id FROM ss_discovery_items WHERE tenant_id=%s AND run_id=%s)
                THEN clock_timestamp() ELSE clock_timestamp()+interval '1 day' END
                WHERE tenant_id=%s AND state='pending'""", (self.tenant, uuid.UUID(queued), self.tenant))
        worker = self._worker()
        claimed, continue_job = threading.Event(), threading.Event()
        actual_claim = worker._claim

        def held_claim(tenant):
            job = actual_claim(tenant)  # Actual queue lease transaction committed.
            self.assertIsNotNone(job)
            claimed.set()
            self._wait(continue_job)
            return job

        with patch.object(worker, '_claim', side_effect=held_claim):
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(worker.run_once, tenant_id=self.tenant)
                try:
                    self._wait(claimed)
                    self.assertEqual(self._post('/api/pos-discovery/plans/' + queued + '/cancel', {}).status_code, 200)
                finally:
                    continue_job.set()
                outcome = future.result(12)
        self.assertEqual(outcome['status'], 'exception')
        self.assertEqual(outcome['code'], 'discovery_plan_cancelled_or_changed')
        self.assertEqual(self._count('ss_discovery_dispatches', queued), 0)
        self.assertFalse(any(call[1] == '/v2/orders/' + sale['id'] for call in self.transport.calls))
        self._balance(5000)

    def test_D23_08_deadline_page_and_provider_errors_leave_explicit_partial_gap(self):
        limits = {'max_pages': 1, 'max_resources': 100, 'max_bytes': 1048576, 'deadline_seconds': 30}
        run = self._approve(budgets=limits)
        self.transport.pages = [{'order_entries': [self._entry('bounded-first-page')], 'cursor': 'more-records'},
                                {'order_entries': [self._entry('must-not-be-requested')]}]
        result = self.discovery.run_once(tenant_id=self.tenant, run_id=run)
        self.assertEqual(result['state'], 'partial')
        self.assertEqual(result['code'], 'discovery_budget_exhausted')
        self.assertEqual(self._read_run(run)['page_count'], 1)
        self.assertEqual(self._count('ss_discovery_items', run), 1)
        self.assertEqual(len(self.transport.pages), 1)
        self.assertFalse(result['provider_coverage_verified'])
        refused = self._approve()
        self.transport.pages = [_Response({}, status=429)]
        result = self.discovery.run_once(tenant_id=self.tenant, run_id=refused)
        self.assertEqual(result['state'], 'partial')
        self.assertEqual(result['code'], 'discovery_read_incomplete')
        self.assertEqual(self._read_run(refused)['page_count'], 0)
        self.assertEqual(self._count('ss_discovery_items', refused), 0)
        cyclic = self._approve()
        result = self._scan(cyclic, [
            {'order_entries': [self._entry('cycle-first')], 'cursor': 'cycle-A'},
            {'order_entries': [self._entry('cycle-second')], 'cursor': 'cycle-B'},
            {'order_entries': [self._entry('must-roll-back-on-cycle')], 'cursor': 'cycle-A'},
        ])
        self.assertEqual(result['code'], 'discovery_cursor_cycle')
        self.assertEqual(self._read_run(cyclic)['page_count'], 2)
        self.assertEqual(self._count('ss_discovery_items', cyclic), 2)
        with self.database.transaction() as db:
            self.assertIsNone(db.execute('SELECT 1 FROM ss_discovery_items WHERE tenant_id=%s '
                'AND run_id=%s AND resource_id=%s',
                (self.tenant, uuid.UUID(cyclic), 'must-roll-back-on-cycle')).fetchone())
        self._balance(5000)

    def test_D23_09_signed_live_and_internal_jobs_share_immutable_money_identity(self):
        sale = native_sale()
        self._resources(sale)
        run = self._approve()
        self.assertEqual(self._scan(run, [{'order_entries': [self._entry(sale['id'])]}])['state'], 'drained')
        self._signed(sale['id'])
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda unused: self._work(), range(2)))
        self.assertTrue(all(result['status'] == 'done' for result in results))
        effects = self.effects()
        self.assertEqual(len(effects), 1)
        original = (effects[0]['id'], effects[0]['financial_hash'], effects[0]['posted_cents'])
        self.assertEqual(original[2], 1500)
        self._balance(3500)
        old_plan = self._approve()
        self._scan(old_plan, [{'order_entries': [self._entry(sale['id'])]}])
        new_app = 'fictional-discovery-app-B'
        self.app.config['SQUARE_APPLICATION_ID'] = new_app
        self.transport.app_id, self.transport.token = new_app, 'fictional-new-app-access-token'
        with self.operator_database.transaction() as db:
            tokens = self.square.cipher.encrypt(canonical({'access_token': self.transport.token,
                'refresh_token': 'fictional-new-app-refresh-token', 'merchant_id': self.transport.merchant})).decode()
            db.execute('''UPDATE ss_square_connections SET oauth_application_id=%s,
                authorization_generation=%s,encrypted_tokens=%s,token_obtained_at=clock_timestamp(),
                expires_at=clock_timestamp()+interval '30 days' WHERE tenant_id=%s''',
                (new_app, uuid.uuid4(), tokens, self.tenant))
        old = self._work()
        self.assertEqual(old['status'], 'exception')
        self.assertEqual(old['code'], 'discovery_approval_or_authority_changed')
        current = self._approve()
        self._scan(current, [{'order_entries': [self._entry(sale['id'])]}])
        self._signed(sale['id'])
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda unused: self._work(), range(2)))
        self.assertTrue(all(result['status'] == 'done' for result in results))
        effect = self.effects()
        self.assertEqual(len(effect), 1)
        self.assertEqual((effect[0]['id'], effect[0]['financial_hash'], effect[0]['posted_cents']), original)
        self._balance(3500)

        # A genuine first delegate commits money, then waits before metadata
        # publication. A new real lease sees changed financial data and records
        # review; the old completion must not overwrite that newer outcome.
        race = native_sale('result-race-order', cents=600, total=1200, payment_ids=('pay-result-race',))
        self._resources(race)
        race_run = self._approve()
        self._scan(race_run, [{'order_entries': [self._entry(race['id'])]}])
        entered, release = threading.Event(), threading.Event()
        old_claim = {}
        original_publish = Discovery._publish_result

        def held_publish(instance, job, permit, result):
            if job['resource_id'] == race['id'] and job['attempts'] == 1:
                old_claim.update({key: job[key] for key in ('event_id', 'lease_token', 'attempts')})
                entered.set()
                self._wait(release)
            return original_publish(instance, job, permit, result)

        with patch.object(Discovery, '_publish_result', new=held_publish):
            with ThreadPoolExecutor(max_workers=1) as pool:
                first = pool.submit(self._work_run, race_run)
                try:
                    self._wait(entered)
                    self._balance(2900)
                    effects_before = [(e['id'], e['financial_hash'], e['posted_cents']) for e in self.effects()]
                    money_before = self._economic()
                    with self.operator_database.transaction() as db:
                        expired = db.execute("""UPDATE ss_square_jobs
                            SET lease_until=clock_timestamp()-interval '1 second'
                            WHERE tenant_id=%s AND event_id=%s AND lease_token=%s AND state='processing'
                            RETURNING attempts""",
                            (self.tenant, old_claim['event_id'], old_claim['lease_token'])).fetchone()
                    self.assertEqual(expired, {'attempts': 1})
                    changed = native_sale(race['id'], cents=700, total=1200, payment_ids=('pay-result-race',))
                    changed['version'] = race['version'] + 1
                    self._resources(changed)
                    newer = self._work_run(race_run)
                    self.assertEqual((newer['status'], newer['code']), ('exception', 'terminal_financial_conflict'))
                    with self.database.transaction() as db:
                        before_old = dict(db.execute('SELECT result_state,result_code FROM ss_discovery_items '
                            'WHERE tenant_id=%s AND run_id=%s', (self.tenant, uuid.UUID(race_run))).fetchone())
                        permits = db.execute('SELECT lease_token,attempt FROM ss_discovery_dispatches '
                            'WHERE tenant_id=%s AND run_id=%s ORDER BY attempt',
                            (self.tenant, uuid.UUID(race_run))).fetchall()
                    self.assertEqual(before_old, {'result_state': 'review', 'result_code': 'terminal_financial_conflict'})
                    self.assertEqual([p['attempt'] for p in permits], [1, 2])
                    self.assertNotEqual(permits[0]['lease_token'], permits[1]['lease_token'])
                    self.assertEqual(self._economic(), money_before)
                finally:
                    release.set()
                stale = first.result(12)
        self.assertEqual(stale['status'], 'lease_lost')
        with self.database.transaction() as db:
            after_old = dict(db.execute('SELECT result_state,result_code FROM ss_discovery_items '
                'WHERE tenant_id=%s AND run_id=%s', (self.tenant, uuid.UUID(race_run))).fetchone())
            job = db.execute('SELECT state,attempts,last_error_code FROM ss_square_jobs '
                'WHERE tenant_id=%s AND event_id=%s', (self.tenant, old_claim['event_id'])).fetchone()
        self.assertEqual(after_old, before_old)
        self.assertEqual(job, {'state': 'exception', 'attempts': 2, 'last_error_code': 'terminal_financial_conflict'})
        self.assertEqual([(e['id'], e['financial_hash'], e['posted_cents']) for e in self.effects()], effects_before)
        self.assertEqual(self._economic(), money_before)
        self._balance(2900)

    def test_D23_10_native_scoped_links_and_foreign_global_collision_roll_back(self):
        run = self._approve()
        self._scan(run, [{'order_entries': [self._entry('native-link-order')]}])
        other_run = self._approve()
        foreign_tenant, conflict_id = uuid.uuid4(), uuid.uuid4()
        event = 'stock-sleeve.discovery.v1.' + conflict_id.hex
        with self.operator_database.transaction() as db:
            db.execute('INSERT INTO ss_tenants(id,slug,name) VALUES (%s,%s,%s)',
                       (foreign_tenant, 'foreign-' + foreign_tenant.hex, 'Fictional foreign tenant'))
            db.execute('''INSERT INTO ss_square_jobs(event_id,tenant_id,event_type,resource_id,body_hash)
                VALUES (%s,%s,'resource.order.refresh','foreign-resource',%s)''',
                (event, foreign_tenant, '0' * 64))
        self._native_fk('''INSERT INTO ss_discovery_items
            (tenant_id,id,run_id,epoch,kind,resource_id,hint_sha256,latest_hint_sha256,event_id,provenance_sha256)
            VALUES (%s,%s,%s,1,'order','foreign-resource',%s,%s,%s,%s)''',
            (self.tenant, uuid.uuid4(), uuid.UUID(run), '0' * 64, '0' * 64, event, '0' * 64),
            'ss_discovery_items_job_scope_fk')
        with self.database.transaction() as db:
            item = db.execute('SELECT * FROM ss_discovery_items WHERE tenant_id=%s AND run_id=%s',
                              (self.tenant, uuid.UUID(run))).fetchone()
        self._native_fk('''INSERT INTO ss_discovery_dispatches
            (tenant_id,id,run_id,item_id,event_id,lease_token,attempt,control_revision,authority_sha256)
            VALUES (%s,%s,%s,%s,%s,%s,1,1,%s)''',
            (self.tenant, uuid.uuid4(), uuid.UUID(other_run), item['id'], item['event_id'], uuid.uuid4(), '0' * 64),
            'ss_discovery_dispatch_item_scope_fk')
        lease = uuid.uuid4()
        with patch('hosted.pos_discovery.uuid.uuid4', side_effect=[lease, conflict_id]):
            result = self._scan(other_run, [{'order_entries': [self._entry('new-owned-resource')]}])
        self.assertEqual(result['code'], 'discovery_global_job_identity_conflict')
        self.assertEqual(self._count('ss_discovery_items', other_run), 0)
        self.assertEqual(self._count('ss_discovery_pages', other_run), 0)
        self.assertEqual(self._read_run(other_run)['page_count'], 0)
        with self.operator_database.transaction() as db:
            old = db.execute('SELECT tenant_id,resource_id,body_hash FROM ss_square_jobs WHERE event_id=%s',
                             (event,)).fetchone()
        self.assertEqual((old['tenant_id'], old['resource_id'], old['body_hash']),
                         (foreign_tenant, 'foreign-resource', '0' * 64))
        self._balance(5000)

    def test_D23_11_missing_native_proof_zero_total_unmapped_and_refunded_history_never_debit(self):
        variants = ('missing-version', 'missing-close', 'zero-total', 'unmapped', 'already-refunded')
        expected = ('invalid_order_version', 'sale_boundary_unproven', 'unsupported_zero_total',
                    'customer_mapping_unverified', 'payment_has_refund_requires_original_history')
        before = self._economic()
        for name, code in zip(variants, expected):
            with self.subTest(proof=name):
                sale = native_sale('unsupported-' + name,
                    customer='unmapped-customer' if name == 'unmapped' else 'customer-1',
                    total=0 if name == 'zero-total' else 3000,
                    payment_ids=('payment-' + name,))
                if name == 'missing-version':
                    sale.pop('version')
                if name == 'missing-close':
                    sale.pop('closed_at')
                self._resources(sale)
                if name == 'already-refunded':
                    self.transport.resources[('payments', 'payment-' + name)]['refunded_money']['amount'] = 100
                run = self._approve()
                self._scan(run, [{'order_entries': [self._entry(sale['id'])]}])
                outcome = self._work()
                self.assertEqual(outcome['code'], code)
                self.assertTrue(outcome['status'] in ('pending', 'exception'))
                self.assertEqual(self._economic(), before)
                self._balance(5000)
        with self.database.transaction() as db:
            total = db.execute('SELECT COALESCE(sum(posted_cents),0) AS n FROM ss_pos_credit_effects WHERE tenant_id=%s',
                               (self.tenant,)).fetchone()['n']
        self.assertEqual(total, 0)

    def test_D23_12_existing_supported_separate_old_and_refunded_missing_history(self):
        # A: actual live processing creates a genuine effect before refund scan.
        first = native_sale('refund-live-source', cents=600, total=1200, payment_ids=('pay-live',))
        self._resources(first)
        self._signed(first['id'])
        self.assertEqual(self._work()['code'], 'verified_pos_credit_applied')
        returned, proof = native_return(first['id'], 'return-live', cents=200, payment='pay-live', refund='refund-live')
        self._refund_resources(first, returned, proof)
        existing = self._approve(facet='refund_created')
        self._scan(existing, [{'refunds': proof}], refund=True)
        self.assertEqual(self._work_run(existing)['code'], 'verified_pos_return')
        self._balance(4600)

        # B: a separately approved/supportable original is genuinely processed
        # first. A late refund is then found by an explicit bounded follow-up.
        earlier = self._approve(facet='refund_created')
        self._scan(earlier, [{'refunds': []}], refund=True)
        second = native_sale('refund-separate-source', cents=600, total=1200, payment_ids=('pay-separate',))
        self._resources(second)
        original = self._approve()
        self._scan(original, [{'order_entries': [self._entry(second['id'])]}])
        self.assertEqual(self._work_run(original)['code'], 'verified_pos_credit_applied')
        self._balance(4000)
        returned, proof = native_return(second['id'], 'return-separate', cents=200,
                                        payment='pay-separate', refund='refund-separate')
        self._refund_resources(second, returned, proof)
        response = self._post('/api/pos-discovery/plans/' + earlier + '/follow-up', self._data(facet='refund_created'))
        self.assertEqual(response.status_code, 201)
        followup = response.get_json()['run_id']
        self._scan(followup, [{'refunds': proof}], refund=True)
        self.assertEqual(self._work_run(followup)['code'], 'verified_pos_return')
        self._balance(4200)

        # C: an out-of-policy original is not automatically reconstructed.
        old = native_sale('old-missing-original', cents=600, total=1200, payment_ids=('pay-old',))
        old['closed_at'] = '2025-12-01T12:00:00Z'
        self._resources(old)
        returned, proof = native_return(old['id'], 'return-old', cents=200, payment='pay-old', refund='refund-old')
        self._refund_resources(old, returned, proof)
        missing = self._approve(facet='refund_created')
        self._scan(missing, [{'refunds': proof}], refund=True)
        self.assertEqual(self._work_run(missing)['code'], 'pos_original_not_reconciled')
        with self.database.transaction() as db:
            self.assertIsNone(db.execute('SELECT 1 FROM ss_square_jobs WHERE tenant_id=%s '
                "AND event_type='resource.order.refresh' AND resource_id=%s", (self.tenant, old['id'])).fetchone())
        denied = self._post('/api/pos-discovery/plans', self._data(start_at='2025-01-01T00:00:00Z'))
        self.assertEqual(denied.status_code, 409)
        self._balance(4200)

        # D: current already-refunded Payment cannot establish a past debit.
        refunded = native_sale('already-refunded-source', cents=600, total=1200, payment_ids=('pay-refunded',))
        self._resources(refunded)
        returned, proof = native_return(refunded['id'], 'return-refunded', cents=200,
                                        payment='pay-refunded', refund='refund-already')
        self._refund_resources(refunded, returned, proof)
        before_original = self._approve(facet='refund_created')
        self._scan(before_original, [{'refunds': proof}], refund=True)
        self.assertEqual(self._work_run(before_original)['code'], 'pos_original_not_reconciled')
        independent = self._approve(facet='order_updated')
        self._scan(independent, [{'order_entries': [self._entry(refunded['id'])]}])
        self.assertEqual(self._work_run(independent)['code'], 'payment_has_refund_requires_original_history')
        with self.database.transaction() as db:
            self.assertIsNone(db.execute('SELECT 1 FROM ss_pos_credit_effects WHERE tenant_id=%s AND order_id=%s',
                                        (self.tenant, refunded['id'])).fetchone())
        retry = self._post('/api/pos-discovery/plans/' + before_original + '/follow-up', self._data(facet='refund_created'))
        self.assertEqual(retry.status_code, 201)
        retry_run = retry.get_json()['run_id']
        self._scan(retry_run, [{'refunds': proof}], refund=True)
        self.assertEqual(self._work_run(retry_run)['code'], 'pos_original_not_reconciled')
        self._balance(4200)
        with self.database.transaction() as db:
            restored = db.execute('SELECT COALESCE(sum(restored_cents),0) AS n FROM ss_pos_credit_returns WHERE tenant_id=%s',
                                  (self.tenant,)).fetchone()['n']
        self.assertEqual(restored, 400)

    def test_D23_13_frozen_known_ID_comparison_never_claims_provider_completeness(self):
        query = {'facet': 'order_created', 'location_id': 'location-1',
                 'start_at': '2026-01-01T00:00:00Z', 'end_at': '2026-12-01T00:00:00Z',
                 'creation_floor': '2026-01-01T00:00:00Z', 'square_version': API_VERSION}
        reference = {'provenance': 'FICTIONAL independently frozen owned resource list',
                     'query_hash': fingerprint(query),
                     'resources': [{'kind': 'order', 'id': 'known-A'}, {'kind': 'order', 'id': 'known-B'}]}
        before = self._economic()
        first = self._approve(reference=deepcopy(reference))
        self._scan(first, [{'order_entries': [self._entry('known-A')]}])
        status = self.client.get('/api/pos-discovery/plans/' + first, base_url=self.origin).get_json()
        self.assertFalse(status['reference']['known_reference_found'])
        self.assertEqual(status['reference']['missing_count'], 1)
        self.assertFalse(status['provider_coverage_verified'])
        second = self._approve(reference=deepcopy(reference))
        self._scan(second, [{'order_entries': [self._entry('known-A'), self._entry('known-B')]}])
        status = self.client.get('/api/pos-discovery/plans/' + second, base_url=self.origin).get_json()
        self.assertTrue(status['reference']['known_reference_found'])
        self.assertFalse(status['provider_coverage_verified'])
        substituted = self._approve(reference=deepcopy(reference))
        self._scan(substituted, [{'order_entries': [self._entry('known-A'), self._entry('substitute-C')]}])
        status = self.client.get('/api/pos-discovery/plans/' + substituted, base_url=self.origin).get_json()
        self.assertEqual(status['reference']['observed_unique_count'], 2)
        self.assertFalse(status['reference']['known_reference_found'])
        self.assertEqual(status['reference']['missing_count'], 1)
        self.assertFalse(status['provider_coverage_verified'])
        self.assertEqual(self._economic(), before)

    def test_D23_14_pending_payment_without_order_update_is_bounded_and_owner_rescannable(self):
        sale = native_sale('payment-eventually-final')
        self._resources(sale)
        payment_id = sale['tenders'][0]['payment_id']
        self.transport.resources[('payments', payment_id)]['status'] = 'PENDING'
        original_version = sale['version']
        run = self._approve()
        self._scan(run, [{'order_entries': [self._entry(sale['id'])]}])
        worker = self._worker(max_attempts=2)
        first = self._work_run(run, worker)
        self.assertEqual((first['status'], first['code']), ('pending', 'payment_not_completed'))
        second = self._work_run(run, worker)
        self.assertEqual((second['status'], second['code']), ('exception', 'payment_not_completed'))
        self.assertEqual(self._count('ss_square_jobs'), 1)
        with self.database.transaction() as db:
            attempts = db.execute('SELECT count(*) AS n,count(DISTINCT lease_token) AS leases '
                'FROM ss_discovery_dispatches WHERE tenant_id=%s AND run_id=%s',
                (self.tenant, uuid.UUID(run))).fetchone()
        self.assertEqual((attempts['n'], attempts['leases']), (2, 2))
        self._balance(5000)
        self.transport.resources[('payments', payment_id)]['status'] = 'COMPLETED'
        self.assertEqual(self.transport.resources[('orders', sale['id'])]['version'], original_version)
        idle = self._work(worker)
        self.assertEqual(idle['status'], 'idle')
        self.assertEqual(self._count('ss_square_jobs'), 1)
        self._balance(5000)
        # No new live event/order update and no automatic unbounded replacement job.
        rescan = self._approve()
        self._scan(rescan, [{'order_entries': [self._entry(sale['id'])]}])
        self.assertEqual(self._count('ss_square_jobs'), 2)
        completed = self._work_run(rescan, worker)
        self.assertEqual((completed['status'], completed['code']), ('done', 'verified_pos_credit_applied'))
        self.assertEqual(len(self.effects()), 1)
        self._balance(3500)

    def test_D23_15_dispatch_wins_cancel_but_current_financial_guards_still_win(self):
        sale = native_sale('authorized-before-cancel', cents=600, total=1200, payment_ids=('pay-authorized',))
        self._resources(sale)
        run = self._approve()
        self._scan(run, [{'order_entries': [self._entry(sale['id'])]}])
        entered, release = threading.Event(), threading.Event()

        def held_read(method, path):
            if path == '/v2/orders/' + sale['id']:
                entered.set()
                self._wait(release)

        self.transport.on_resource = held_read
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(self._work)
            try:
                self._wait(entered)  # Actual resource GET occurs after permit commit.
                with self.database.transaction() as db:
                    permits = db.execute('SELECT control_revision FROM ss_discovery_dispatches '
                        'WHERE tenant_id=%s AND run_id=%s', (self.tenant, uuid.UUID(run))).fetchall()
                    captured = dict(db.execute('''SELECT j.* FROM ss_square_jobs j JOIN ss_discovery_items i
                        ON i.tenant_id=j.tenant_id AND i.event_id=j.event_id
                        WHERE i.tenant_id=%s AND i.run_id=%s''', (self.tenant, uuid.UUID(run))).fetchone())
                self.assertEqual(permits, [{'control_revision': 1}])
                cancelled = self._post('/api/pos-discovery/plans/' + run + '/cancel', {})
                self.assertEqual(cancelled.status_code, 200)
                self.assertTrue(cancelled.get_json()['already_authorized_work_may_finish'])
            finally:
                release.set()
            outcome = future.result(12)
        self.assertEqual((outcome['status'], outcome['code']), ('done', 'verified_pos_credit_applied'))
        self.assertEqual(self._read_run(run)['control_revision'], 2)
        self.assertEqual(self._read_run(run)['state'], 'cancelled')
        self.assertEqual(self._count('ss_discovery_dispatches', run), 1)
        with self.assertRaises(DiscoveryError):
            self.discovery.authorize_dispatch(captured)
        self.assertEqual(self._count('ss_discovery_dispatches', run), 1)
        self._balance(4400)

        # A new committed authorization cannot weaken later POS policy checks.
        second = native_sale('policy-changed-after-authorization', cents=600, total=1200, payment_ids=('pay-policy',))
        self._resources(second)
        current = self._approve()
        self._scan(current, [{'order_entries': [self._entry(second['id'])]}])
        entered, release = threading.Event(), threading.Event()

        def held_second(method, path):
            if path == '/v2/orders/' + second['id']:
                entered.set()
                self._wait(release)

        self.transport.on_resource = held_second
        before = self._economic()
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(self._work)
            try:
                self._wait(entered)
                self.assertEqual(self._count('ss_discovery_dispatches', current), 1)
                with self.operator_database.transaction() as db:
                    self.policy(db, version=2, enabled=False)
            finally:
                release.set()
            refused = future.result(12)
        self.assertEqual(refused['code'], 'pos_policy_disabled')
        with self.database.transaction() as db:
            self.assertIsNone(db.execute('SELECT 1 FROM ss_pos_credit_effects WHERE tenant_id=%s AND order_id=%s',
                                        (self.tenant, second['id'])).fetchone())
        self.assertEqual(self._economic(), before)
        self._balance(4400)

    def test_D23_16_installed_disabled_unified_export_and_retention_refuse_purge(self):
        sale = native_sale('export-main-customer', cents=600, total=1200, payment_ids=('pay-export-main',))
        self._resources(sale)
        run = self._approve()
        self._scan(run, [{'order_entries': [self._entry(sale['id'])]}])
        self.assertEqual(self._work_run(run)['code'], 'verified_pos_credit_applied')
        with self.database.transaction() as db:
            item = db.execute('SELECT id FROM ss_discovery_items WHERE tenant_id=%s AND run_id=%s',
                              (self.tenant, uuid.UUID(run))).fetchone()['id']
        other_customer = uuid.uuid4()
        with self.operator_database.transaction() as db:
            db.execute('''INSERT INTO ss_customers
                (id,tenant_id,display_name,square_customer_id,privacy_basis,balance_cents)
                VALUES (%s,%s,'Fictional other customer','other-square-customer','fixture-only',0)''',
                (other_customer, self.tenant))
        other = native_sale('export-other-customer', customer='other-square-customer',
                            cents=600, total=1200, payment_ids=('pay-export-other',))
        self._resources(other)
        other_run = self._approve()
        self._scan(other_run, [{'order_entries': [self._entry(other['id'])]}])
        self.assertEqual(self._work_run(other_run)['code'], 'eligible_credit_insufficient_or_unreviewed')
        unresolved = self._approve(facet='refund_created')
        self._scan(unresolved, [{'refunds': [{'id': 'unattributed-refund', 'location_id': 'location-1'}]}],
                   refund=True)
        # A structurally valid but unproved JSON event hint cannot establish
        # refund-resource ownership. Only this adversarial observation is seeded;
        # the customer/effect and actual queue/dispatch receipt are genuine.
        hint_before_money = self._economic()
        refund_worker = self._worker()
        refund_job = refund_worker._claim(self.tenant)
        self.assertEqual((refund_job['event_type'], refund_job['resource_id']),
                         ('resource.refund.refresh', 'unattributed-refund'))
        self.discovery.authorize_dispatch(refund_job)
        with self.operator_database.transaction() as db:
            effect = db.execute('SELECT * FROM ss_pos_credit_effects WHERE tenant_id=%s AND order_id=%s',
                                (self.tenant, sale['id'])).fetchone()
            db.execute("""INSERT INTO ss_pos_credit_observations
                (tenant_id,id,effect_id,customer_id,environment,merchant_id,order_id,kind,code,financial_hash,facts)
                VALUES (%s,%s,%s,%s,%s,%s,%s,'REVIEW','fixture_unproved_refund_hint',%s,%s)""",
                (self.tenant, uuid.uuid4(), effect['id'], self.customer, effect['environment'],
                 effect['merchant_id'], effect['order_id'], effect['financial_hash'],
                 Jsonb({'event_id': refund_job['event_id']})))
        self.assertEqual(self._count('ss_discovery_items', unresolved), 1)
        self.assertEqual(self._count('ss_discovery_dispatches', unresolved), 1)
        self.assertEqual(self._economic(), hint_before_money)
        for key in ('POS_CREDIT_DISCOVERY_ENABLED', 'RECONCILIATION_ENABLED',
                    'POS_CREDIT_RECONCILIATION_ENABLED'):
            self.app.config[key] = False
        before = self._economic()
        response = self._post('/api/privacy/customers/' + str(self.customer) + '/export',
                              export_request(self.actor, self.customer))
        self.assertEqual(response.status_code, 200)
        raw = response.data
        lines = raw.splitlines(keepends=True)
        records = [json.loads(line.decode('utf-8')) for line in lines]
        self.assertTrue(len(records) >= 2)
        manifest, footer = records[0], records[-1]
        self.assertEqual((manifest['kind'], footer['kind']), ('manifest', 'complete'))
        self.assertEqual((manifest['version'], footer['version']), (4, 4))
        self.assertEqual(len(manifest['record_counts']), 33)
        self.assertEqual(manifest['record_counts']['pos_discovery_items'], 1)
        self.assertEqual(manifest['record_counts']['pos_discovery_dispatches'], 1)
        chain, count = bytes(32), {name: 0 for name in manifest['record_counts']}
        pages, prior_bytes, selected = 0, 0, []
        for line, record in zip(lines[:-1], records[:-1]):
            chain = hashlib.sha256(chain + line).digest()
            prior_bytes += len(line)
            if record['kind'] == 'page':
                pages += 1
                self.assertEqual(record['page'], pages)
                self.assertTrue(record['dataset'] in count)
                self.assertEqual(record['count'], len(record['records']))
                count[record['dataset']] += record['count']
                if record['dataset'] == 'pos_discovery_items':
                    selected.extend(row['id'] for row in record['records'])
        self.assertEqual(selected, [str(item)])
        self.assertEqual(footer['record_counts'], count)
        self.assertEqual(footer['record_counts'], manifest['record_counts'])
        self.assertEqual(footer['content_chain_sha256'], chain.hex())
        self.assertEqual(footer['bytes_before_footer'], prior_bytes)
        self.assertEqual(footer['pages'], pages)
        private = (self._token, self.csrf, self._keys, self._seed, self.transport.token,
                   'unattributed-refund', 'export-other-customer')
        self.assertFalse(any(value.encode() in raw for value in private), 'Private or other-customer data appeared in export')
        acknowledgement = self._post('/api/privacy/exports/' + manifest['export_id'] + '/confirm',
            {key: footer[key] for key in ('start_audit_id', 'content_chain_sha256', 'record_counts')})
        self.assertEqual(acknowledgement.status_code, 200)
        self.assertTrue(acknowledgement.get_json()['verified'])
        self.assertFalse(acknowledgement.get_json()['delivery_confirmed'])
        with self.assertRaises(ServiceError):
            uninstall_empty(self.operator_database, operator_role=self.operator_role, maintenance_approved=True)
        self.assertEqual(self._count('ss_discovery_items', run), 1)
        self.assertEqual(self._economic(), before)
        self._balance(4400)
        # This is a real server/Auth/SQL/byte-stream oracle. Actual browser
        # schema selection, file save, abort and downloads remain UNRUN under
        # the separately proposed native frontend acceptance scope.


if __name__ == '__main__':
    unittest.main()
