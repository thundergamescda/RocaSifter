"""Twelve real-PG GI01 adjustment-resolution families; source-only, UNRUN.

The inherited fixture has no test methods. It creates a disposable owned schema,
real staff/password/MFA sessions and a provider-HTTP denial. SQL fault injection
is confined to those fictional rows. No product TESTING authority exception,
schema installation by the resolver, provider service, or live customer is used.

Lock witnesses use pg_blocking_pids on this fixture's own connection PIDs. The
future managed scope must separately admit that finite observation and all DB
fixture rights; authoring this file grants no execution or database permission.
"""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
import hashlib
import json
import threading
import time
from unittest.mock import patch
import uuid

from psycopg import Error as PostgreSQLError, sql
from psycopg.pq import TransactionStatus
from psycopg.types.json import Jsonb

from hosted.app import create_app
from hosted.credit_authority import CreditAuthorityError, require_credit_authority
from hosted.database import audit
from hosted.ledger import Ledger, AdjustmentResolutionError, _resolution_schema_ready
from hosted.security import ServiceError, amount, identifier
from test_hosted_credit_authority_postgres import _CreditAuthorityFixture


FORMAT = 'stock-sleeve.adjustment-resolution.v1'
FIELDS = ('request_key', 'amount_cents', 'kind', 'reference', 'reason', 'version')
BODY_LIMIT = 524288
RESPONSE_LIMIT = 703148


def original_bytes(body):
    # Independent current producer encoder, including nested insertion order.
    return json.dumps({name: body[name] for name in FIELDS}, ensure_ascii=False,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def financial_hash(customer, body):
    value = {'customer': str(customer), 'amount': amount(body['amount_cents']),
             'kind': body['kind'], 'reason': str(body['reason']).strip(),
             'reference': str(body['reference']).strip()}
    return hashlib.sha256(json.dumps(value, sort_keys=True,
                                    separators=(',', ':')).encode()).hexdigest()


class _InjectedRollback(RuntimeError):
    pass


class _PinnedPrecontractLedger(Ledger):
    """The f3dab1f5 pre-contract key/adjust bodies, copied as source, not loaded.

    This deliberately retains the old misleading JSON replay. The only claimed
    compatibility is that this pinned delayed writer cannot add money after an
    already committed barrier. It is not an approved mixed-writer rollout.
    """
    def _begin_request(self,db,tenant,key,body):
        identifier(key,'Request key')
        hashed=hashlib.sha256(json.dumps(body,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        # Serialize identical request keys, including the gap before first insertion.
        db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',(str(tenant)+':'+key,))
        old=db.execute('SELECT * FROM ss_requests WHERE tenant_id=%s AND key=%s',(tenant,key)).fetchone()
        if old and old['body_hash']!=hashed:raise ServiceError('Request key was reused with different details.',409)
        return hashed,old['result'] if old else None

    def adjust(self,actor,customer_id,data):
        value=amount(data.get('amount_cents'));kind=data.get('kind')
        if kind=='trade_credit':raise ServiceError('Trade credit must come from an explicitly accepted hosted trade receipt; it cannot be entered as a manual adjustment.',409)
        if kind not in ('opening','adjust_add','adjust_remove'):raise ServiceError('Select a supported credit entry.')
        reason=str(data.get('reason','')).strip();reference=str(data.get('reference','')).strip()
        if not 3<=len(reason)<=1000 or not 1<=len(reference)<=200:raise ServiceError('A reason and reference are required.')
        tenant=actor['tenant_id'];source='trade:'+reference if kind=='trade_credit' else 'request:'+str(data.get('request_key'))
        with self.database.transaction() as db:
            hashed,old=self._begin_request(db,tenant,data.get('request_key'),{'customer':str(customer_id),'amount':value,'kind':kind,'reason':reason,'reference':reference})
            require_credit_authority(db,actor,fresh_mfa=old is None)
            if old is not None:return old
            c=self._customer(db,tenant,customer_id,lock=True)
            if data.get('version')!=c['version']:raise ServiceError('The balance changed. Refresh before adjusting.',409)
            if kind=='opening' and db.execute('SELECT 1 FROM ss_credit_entries WHERE tenant_id=%s AND customer_id=%s',(tenant,c['id'])).fetchone():
                raise ServiceError('An opening balance can only be the first entry.',409)
            signed=-value if kind=='adjust_remove' else value
            if c['available_cents']+signed<0:raise ServiceError('Insufficient available credit, including reservations.',409)
            if db.execute('SELECT 1 FROM ss_credit_entries WHERE tenant_id=%s AND source_key=%s',(tenant,source)).fetchone():
                raise ServiceError('This source has already issued credit.',409)
            balance=c['balance_cents']+signed;entry=str(uuid.uuid4())
            db.execute('UPDATE ss_customers SET balance_cents=%s,version=version+1 WHERE tenant_id=%s AND id=%s',(balance,tenant,c['id']))
            db.execute('''INSERT INTO ss_credit_entries(id,tenant_id,customer_id,amount_cents,balance_after_cents,kind,source_key,reference,reason,staff_id)
                          VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)''',(entry,tenant,c['id'],signed,balance,kind,source,reference,reason,actor['staff_id']))
            from hosted.credit_lots import record_credit_lot,debit_available_lots
            if signed>0:record_credit_lot(db,tenant,c['id'],entry)
            else:debit_available_lots(db,tenant,c['id'],entry)
            audit(db,tenant,actor['staff_id'],'credit-adjusted',c['id'],{'entry_id':entry,'amount_cents':signed,'kind':kind})
            require_credit_authority(db,actor)
            return self._finish(db,tenant,data['request_key'],hashed,{'entry_id':entry,'balance_cents':balance,'version':c['version']+1})


class PostgreSQLAdjustmentResolutionAcceptance(_CreditAuthorityFixture):
    origin = 'https://adjustment-resolution.fixture.invalid'

    def _original(self, key, **changes):
        body = {'request_key': key, 'amount_cents': 100, 'kind': 'adjust_add',
                'reference': 'FICTIONAL-RESOLUTION',
                'reason': 'Fictional original manual adjustment', 'version': 0}
        body.update(changes)
        return body

    def _advance(self, key):
        version = self.ledger.account(self.actors['owner'], self.customer)['customer']['version']
        return self.ledger.adjust(self.actors['owner'], self.customer,
                                  self._original(key, version=version, amount_cents=1))

    def _stale(self, key):
        version = self.ledger.account(self.actors['owner'], self.customer)['customer']['version']
        body = self._original(key, version=version)
        self._advance(key + '-other-station')
        return body

    def _resolve(self, body, *, actor=None, confirm=True, enabled=True, customer=None):
        return self.ledger.resolve_adjustment(actor or self.actors['owner'],
            customer or self.customer, body['request_key'], body,
            confirm_no_effect=confirm, creation_enabled=enabled)

    def _wire(self, raw, body, outcome, *, customer=None):
        self.assertIs(type(raw), bytes)
        self.assertLessEqual(len(raw), RESPONSE_LIMIT)
        value = json.loads(raw.decode('utf-8'))
        self.assertEqual(raw, json.dumps(value, sort_keys=True, ensure_ascii=False,
                         separators=(',', ':'), allow_nan=False).encode('utf-8'))
        self.assertEqual((value['format'], value['outcome'], value['tenant_id'],
                          value['customer_id'], value['request_key']),
                         (FORMAT, outcome, str(self.tenant), str(customer or self.customer), body['request_key']))
        common = {'format', 'outcome', 'tenant_id', 'customer_id', 'request_key',
                  'original_body_bytes', 'original_body_b64', 'original_body_sha256',
                  'original_fingerprint', 'financial_body_hash', 'effective_original_version'}
        expected = common | ({'result'} if outcome == 'COMMITTED' else
            {'observed_version', 'resolution_id', 'resolved_by', 'confirmation'})
        if outcome == 'UNKNOWN':
            expected = {'format', 'outcome', 'tenant_id', 'customer_id', 'request_key'}
        self.assertEqual(set(value), expected)
        metadata = {name: item for name, item in value.items() if name != 'original_body_b64'}
        self.assertLessEqual(len(json.dumps(metadata, sort_keys=True, ensure_ascii=False,
            separators=(',', ':'), allow_nan=False).encode('utf-8')), 4096)
        if outcome != 'UNKNOWN':
            opaque = original_bytes(body)
            self.assertEqual(value['original_body_b64'], base64.b64encode(opaque).decode('ascii'))
            self.assertEqual(base64.b64decode(value['original_body_b64'], validate=True), opaque)
            self.assertEqual(value['original_body_bytes'], len(opaque))
            self.assertEqual(value['original_body_sha256'], hashlib.sha256(opaque).hexdigest())
            self.assertEqual(value['original_fingerprint'], hashlib.sha256(json.dumps(body,
                sort_keys=True, separators=(',', ':')).encode()).hexdigest())
            self.assertEqual(value['financial_body_hash'], financial_hash(customer or self.customer, body))
            self.assertEqual(value['effective_original_version'], body['version'])
            self.assertNotIn('original_payload', value)
            self.assertNotIn('original', value)
        if outcome == 'NOT_APPLIED':
            self.assertGreater(value['observed_version'], value['effective_original_version'])
            self.assertEqual(value['confirmation'], 'staff_explicit_no_effect')
            self.assertEqual(str(uuid.UUID(value['resolution_id'])), value['resolution_id'])
            self.assertEqual(str(uuid.UUID(value['resolved_by'])), value['resolved_by'])
            self.assertNotIn('entry_id', value)
            self.assertNotIn('result', value)
        return value

    def _financial(self):
        return {name: rows for name, rows in self._financial_rows().items()
                if name not in ('ss_requests', 'audits')}

    def _records(self, key):
        with self.database.transaction() as db:
            request = db.execute('SELECT * FROM ss_requests WHERE tenant_id=%s AND key=%s',
                                 (self.tenant, key)).fetchone()
            audits = db.execute("SELECT * FROM ss_audit WHERE tenant_id=%s AND action='credit-adjustment-not-applied' ORDER BY id",
                                (self.tenant,)).fetchall()
        return request, audits

    def _assert_no_record(self, body):
        request, audits = self._records(body['request_key'])
        self.assertIsNone(request)
        self.assertFalse(any(row['details'].get('request_key') == body['request_key'] for row in audits))

    @contextmanager
    def _connections(self):
        """Record actual transaction connections, without changing SQL results."""
        original = self.database.transaction
        local, pids, ready = threading.local(), {}, {}
        @contextmanager
        def transaction():
            with original() as db:
                label = getattr(local, 'label', None)
                if label is not None:
                    pids[label] = db.info.backend_pid
                    ready[label].set()
                yield db
        def call(label, function, *args, **kwargs):
            local.label = label
            try:
                return function(*args, **kwargs)
            finally:
                del local.label
        def submit(pool, label, function, *args, **kwargs):
            ready[label] = threading.Event()
            future = pool.submit(call, label, function, *args, **kwargs)
            self.assertTrue(ready[label].wait(5), 'Owned transaction never entered.')
            return future, pids[label]
        with patch.object(self.database, 'transaction', side_effect=transaction):
            yield submit, original

    def _blocked(self, original_transaction, waiter, blocker):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with original_transaction() as db:
                actual = db.execute('SELECT pg_blocking_pids(%s) AS pids', (waiter,)).fetchone()['pids']
            if blocker in actual:
                return
            time.sleep(.01)
        self.fail('No actual owned PostgreSQL lock wait was observed.')

    def _http(self, *, enabled=False):
        app = create_app({'TESTING': True, 'PUBLIC_BASE_URL': self.origin,
            'APP_ENCRYPTION_KEYS': self.key, 'BOOTSTRAP_TOKEN': '',
            'SQUARE_APPLICATION_ID': 'fictional-resolution-app',
            'SQUARE_APPLICATION_SECRET': 'fictional-resolution-secret',
            'ADJUSTMENT_RESOLUTION_ENABLED': enabled}, database=self.database)
        client = app.test_client()
        token = self.session_tokens['owner']
        # This bearer is issued by the real fixture Auth/password/MFA flow.
        self.assertEqual(app.extensions['ss_auth'].resolve(token)['staff_id'], self.accounts['owner']['id'])
        return app, client, {'Authorization': 'Bearer ' + token, 'Origin': self.origin,
                             'X-SS-Adjustment-Resolution-Protocol': '1',
                             'X-SS-Confirm-No-Effect': '1'}

    def _post(self, client, body, headers, *, raw=None, customer=None):
        return client.post('/api/credit/customers/' + str(customer or self.customer) +
            '/adjustments/' + body['request_key'] + '/resolution', base_url=self.origin,
            headers=headers, content_type='application/json',
            data=original_bytes(body) if raw is None else raw,
            environ_overrides={'REMOTE_ADDR': self.address})

    def test_GIRPG01_committed_original_precedes_later_account_and_no_effect_consent(self):
        body = self._original('girpg01-original')
        result = self.ledger.adjust(self.actors['owner'], self.customer, body)
        self._advance('girpg01-later')
        before = self._financial_rows()
        for confirm, enabled in ((False, False), (True, False), (True, True)):
            with self.subTest(confirm=confirm, enabled=enabled):
                proof = self._wire(self._resolve(body, confirm=confirm, enabled=enabled), body, 'COMMITTED')
                self.assertEqual(proof['result'], result)
        self.assertEqual(self._financial_rows(), before)
        self.assertEqual(self._records(body['request_key'])[1], [])
        with self.database.transaction() as db:
            entry = db.execute('SELECT * FROM ss_credit_entries WHERE tenant_id=%s AND id=%s',
                               (self.tenant, result['entry_id'])).fetchone()
        self.assertEqual((entry['customer_id'], entry['source_key'], entry['amount_cents']),
                         (self.customer, 'request:' + body['request_key'], 100))

    def test_GIRPG02_resolver_wins_key_wait_then_delayed_original_cannot_apply(self):
        body = self._stale('girpg02-original')
        before = self._financial()
        inserted, release = threading.Event(), threading.Event()
        original_finish = self.ledger._finish
        def finish(*args, **kwargs):
            value = original_finish(*args, **kwargs)
            if args[2] == body['request_key']:
                inserted.set()
                if not release.wait(5):
                    raise _InjectedRollback('Owned resolver release expired.')
            return value
        with self._connections() as (submit, transaction), ThreadPoolExecutor(max_workers=2) as pool:
            with patch.object(self.ledger, '_finish', side_effect=finish):
                resolver, resolver_pid = submit(pool, 'resolver', self._resolve, body)
                try:
                    self.assertTrue(inserted.wait(5))
                    writer, writer_pid = submit(pool, 'writer', self.ledger.adjust,
                        self.actors['owner'], self.customer, body, resolution_protocol='1')
                    self._blocked(transaction, writer_pid, resolver_pid)
                finally:
                    release.set()
                proof = self._wire(resolver.result(timeout=10), body, 'NOT_APPLIED')
                with self.assertRaises(AdjustmentResolutionError) as caught:
                    writer.result(timeout=10)
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (409, 'ADJUSTMENT_TERMINALLY_NOT_APPLIED'))
        self.assertEqual(self._financial(), before)
        row, audits = self._records(body['request_key'])
        self.assertEqual(row['result'], proof)
        self.assertEqual(len(audits), 1)
        for version in (body['version'], proof['observed_version'], proof['observed_version'] + 1):
            with self.subTest(version=version), self.assertRaises(AdjustmentResolutionError):
                self.ledger.adjust(self.actors['owner'], self.customer,
                                   body | {'version': version}, resolution_protocol='1')
        self.assertEqual(self._financial(), before)

    def test_GIRPG03_writer_commits_under_key_before_waiting_resolver(self):
        body = self._original('girpg03-original')
        inserted, release = threading.Event(), threading.Event()
        original_finish = self.ledger._finish
        def finish(*args, **kwargs):
            value = original_finish(*args, **kwargs)
            if args[2] == body['request_key']:
                inserted.set()
                if not release.wait(5):
                    raise _InjectedRollback('Owned writer release expired.')
            return value
        with self._connections() as (submit, transaction), ThreadPoolExecutor(max_workers=2) as pool:
            with patch.object(self.ledger, '_finish', side_effect=finish):
                writer, writer_pid = submit(pool, 'writer', self.ledger.adjust,
                                            self.actors['owner'], self.customer, body)
                try:
                    self.assertTrue(inserted.wait(5))
                    resolver, resolver_pid = submit(pool, 'resolver', self._resolve, body)
                    self._blocked(transaction, resolver_pid, writer_pid)
                finally:
                    release.set()
                result = writer.result(timeout=10)
                proof = self._wire(resolver.result(timeout=10), body, 'COMMITTED')
        self.assertEqual(proof['result'], result)
        row, audits = self._records(body['request_key'])
        self.assertEqual(row['result'], result)
        self.assertEqual(audits, [])
        self.assertEqual(len(self._financial_rows()['ss_credit_entries']), 1)

    def test_GIRPG04_rolled_back_and_closed_writer_have_no_phantom_commit(self):
        for close_connection in (False, True):
            with self.subTest(connection_closed=close_connection):
                body = self._stale('girpg04-' + str(int(close_connection)))
                before = self._financial()
                entered, release = threading.Event(), threading.Event()
                real_finish = self.ledger._finish
                local = threading.local()
                def finish(*args, **kwargs):
                    value = real_finish(*args, **kwargs)
                    if getattr(local, 'writer', False):
                        entered.set()
                        if not release.wait(5):
                            raise _InjectedRollback('Owned rollback release expired.')
                        if close_connection:
                            args[0].close()
                        else:
                            raise _InjectedRollback('Deliberate precommit rollback.')
                    return value
                # This current-version writer really reaches financial INSERT,
                # then loses its transaction. Its key equals the stale original.
                current = body | {'version': self.ledger.account(self.actors['owner'], self.customer)['customer']['version']}
                def doomed_writer():
                    local.writer = True
                    try:
                        return self.ledger.adjust(self.actors['owner'], self.customer, current)
                    finally:
                        local.writer = False
                with self._connections() as (submit, transaction), ThreadPoolExecutor(max_workers=2) as pool:
                    with patch.object(self.ledger, '_finish', side_effect=finish):
                        writer, writer_pid = submit(pool, 'writer', doomed_writer)
                        try:
                            self.assertTrue(entered.wait(5))
                            resolver, resolver_pid = submit(pool, 'resolver', self._resolve, body)
                            self._blocked(transaction, resolver_pid, writer_pid)
                        finally:
                            release.set()
                        with self.assertRaises((PostgreSQLError, _InjectedRollback)):
                            writer.result(timeout=10)
                        self._wire(resolver.result(timeout=10), body, 'NOT_APPLIED')
                self.assertEqual(self._financial(), before)
                self.assertEqual(len([row for row in self._records(body['request_key'])[1]
                    if row['details']['request_key'] == body['request_key']]), 1)

        # Positive commit evidence comes from a different already-owned
        # connection, with its first query only after the real writer returns.
        current = self.ledger.account(self.actors['owner'], self.customer)['customer']['version']
        positive = self._original('girpg04-confirmed-commit', version=current, amount_cents=3)
        writer_pids = []
        real_finish = self.ledger._finish
        def observed_finish(*args, **kwargs):
            writer_pids.append(args[0].info.backend_pid)
            return real_finish(*args, **kwargs)
        with self.database.pool.connection() as observer:
            with patch.object(self.ledger, '_finish', side_effect=observed_finish):
                result = self.ledger.adjust(self.actors['owner'], self.customer, positive)
            self.assertEqual(len(writer_pids), 1)
            self.assertNotEqual(observer.info.backend_pid, writer_pids[0])
            durable = observer.execute('''SELECT q.result,e.amount_cents,e.source_key FROM ss_requests q
                JOIN ss_credit_entries e ON e.tenant_id=q.tenant_id AND e.id::text=q.result->>'entry_id'
                WHERE q.tenant_id=%s AND q.key=%s''', (self.tenant, positive['request_key'])).fetchone()
            self.assertEqual(durable, {'result': result, 'amount_cents': 3,
                                      'source_key': 'request:' + positive['request_key']})

        # The narrow lease seam supplies the same exclusively owned real
        # connection, so Database.transaction itself creates real savepoints.
        # No SQL result, command completion or transaction status is fabricated.
        pool = self.database.pool
        entity = str(uuid.uuid4())
        with self.database.transaction() as outer:
            audit(outer, self.tenant, self.actors['owner']['staff_id'],
                  'gi01-transaction-outer-fixture', entity)
            @contextmanager
            def same_owned_connection():
                yield outer
            with patch.object(pool, 'connection', side_effect=same_owned_connection):
                with self.database.transaction() as inner:
                    self.assertIs(inner, outer)
                    audit(inner, self.tenant, self.actors['owner']['staff_id'],
                          'gi01-transaction-savepoint-fixture', entity)
                self.assertEqual(outer.info.transaction_status, TransactionStatus.INTRANS)
                with self.assertRaises(_InjectedRollback):
                    with self.database.transaction() as inner:
                        audit(inner, self.tenant, self.actors['owner']['staff_id'],
                              'gi01-transaction-rolled-back-fixture', entity)
                        raise _InjectedRollback('Deliberate real savepoint rollback.')
                self.assertEqual(outer.info.transaction_status, TransactionStatus.INTRANS)
        with self.database.transaction() as observer:
            actions = observer.execute('SELECT action FROM ss_audit WHERE tenant_id=%s AND entity_id=%s ORDER BY action',
                                       (self.tenant, entity)).fetchall()
        self.assertEqual(actions, [{'action': 'gi01-transaction-outer-fixture'},
                                   {'action': 'gi01-transaction-savepoint-fixture'}])

        # A caught real SQL error leaves INERROR. A superficially successful
        # COMMIT would actually roll back; the producer must refuse success.
        errored_entity = str(uuid.uuid4())
        with self.assertRaises(PostgreSQLError) as unconfirmed:
            with self.database.transaction() as db:
                audit(db, self.tenant, self.actors['owner']['staff_id'],
                      'gi01-transaction-sql-error-fixture', errored_entity)
                with self.assertRaises(PostgreSQLError):
                    db.execute('SELECT 1/0')
                self.assertEqual(db.info.transaction_status, TransactionStatus.INERROR)
        self.assertEqual(str(unconfirmed.exception), 'Database transaction could not be confirmed before commit.')
        with self.database.transaction() as observer:
            self.assertIsNone(observer.execute('SELECT 1 FROM ss_audit WHERE tenant_id=%s AND entity_id=%s',
                                              (self.tenant, errored_entity)).fetchone())

        # Close AFTER the producer's pre-exit check but BEFORE the real library
        # exit. Psycopg then skips COMMIT without raising; the post-exit guard
        # must reject the skipped acknowledgement. Keep the actual close only.
        closed_entity = str(uuid.uuid4())
        with pool.connection() as closing:
            original_transaction = closing.transaction
            @contextmanager
            def close_before_library_exit():
                with original_transaction() as transaction:
                    yield transaction
                    closing.close()
            @contextmanager
            def same_closing_connection():
                yield closing
            with patch.object(pool, 'connection', side_effect=same_closing_connection), \
                    patch.object(closing, 'transaction', side_effect=close_before_library_exit):
                with self.assertRaises(PostgreSQLError) as unconfirmed:
                    with self.database.transaction() as db:
                        audit(db, self.tenant, self.actors['owner']['staff_id'],
                              'gi01-transaction-postcheck-close-fixture', closed_entity)
                self.assertEqual(str(unconfirmed.exception),
                                 'Database transaction commit or savepoint release was not confirmed.')
                self.assertTrue(closing.closed)
        with self.database.transaction() as observer:
            self.assertIsNone(observer.execute('SELECT 1 FROM ss_audit WHERE tenant_id=%s AND entity_id=%s',
                                              (self.tenant, closed_entity)).fetchone())

    def test_GIRPG05_different_key_same_customer_both_lock_orders(self):
        for resolver_first in (False, True):
            with self.subTest(resolver_first=resolver_first):
                body = self._stale('girpg05-' + str(int(resolver_first)))
                current = self.ledger.account(self.actors['owner'], self.customer)['customer']
                other = self._original(body['request_key'] + '-different-key', version=current['version'], amount_cents=7)
                held, release = threading.Event(), threading.Event()
                original_customer = self.ledger._customer
                local = threading.local()
                def customer(*args, **kwargs):
                    result = original_customer(*args, **kwargs)
                    if kwargs.get('lock') and getattr(local, 'hold', False):
                        held.set()
                        if not release.wait(5):
                            raise _InjectedRollback('Owned account-lock release expired.')
                    return result
                def first():
                    local.hold = True
                    try:
                        return self._resolve(body) if resolver_first else self.ledger.adjust(self.actors['owner'], self.customer, other)
                    finally:
                        local.hold = False
                with self._connections() as (submit, transaction), ThreadPoolExecutor(max_workers=2) as pool:
                    with patch.object(self.ledger, '_customer', side_effect=customer):
                        one, one_pid = submit(pool, 'first', first)
                        try:
                            self.assertTrue(held.wait(5))
                            if resolver_first:
                                two, two_pid = submit(pool, 'second', self.ledger.adjust, self.actors['owner'], self.customer, other)
                            else:
                                two, two_pid = submit(pool, 'second', self._resolve, body)
                            self._blocked(transaction, two_pid, one_pid)
                        finally:
                            release.set()
                        a, b = one.result(timeout=10), two.result(timeout=10)
                proof, result = (a, b) if resolver_first else (b, a)
                self._wire(proof, body, 'NOT_APPLIED')
                after = self.ledger.account(self.actors['owner'], self.customer)['customer']
                self.assertEqual((after['balance_cents'], after['version']),
                                 (current['balance_cents'] + 7, current['version'] + 1))
                self.assertEqual(result['balance_cents'], after['balance_cents'])

    def test_GIRPG06_conflicting_financial_payload_customer_operation_and_version(self):
        body = self._stale('girpg06-terminal')
        terminal = self._resolve(body)
        before = self._financial_rows()
        variants = ({'amount_cents': 101}, {'kind': 'adjust_remove'}, {'reference': 'DIFFERENT'},
                    {'reason': 'Different original reason'}, {'version': body['version'] + 1})
        for change in variants:
            with self.subTest(change=tuple(change)), self.assertRaises(ServiceError):
                self._resolve(body | change)
        other = uuid.uuid4()
        with self.database.transaction() as db:
            db.execute("INSERT INTO ss_customers(id,tenant_id,display_name,privacy_basis) VALUES (%s,%s,'Other fixture customer','fixture-only')",
                       (other, self.tenant))
        with self.assertRaises(ServiceError):
            self._resolve(body, customer=other)
        self.assertEqual(self._resolve(body), terminal)
        # Existing incompatible results may not fall through into a barrier.
        for index, (operation, result) in enumerate((('trade', {'trade_id': str(uuid.uuid4())}),
                ('ledger', {'reservation_id': str(uuid.uuid4()), 'state': 'reserved'}),
                ('ledger', {'entry_id': str(uuid.uuid4()), 'balance_cents': 9, 'version': 1}))):
            original = self._original('girpg06-incompatible-' + str(index))
            with self.database.transaction() as db:
                db.execute('INSERT INTO ss_requests(tenant_id,key,body_hash,result,operation) VALUES (%s,%s,%s,%s,%s)',
                    (self.tenant, original['request_key'], financial_hash(self.customer, original), Jsonb(result), operation))
            with self.assertRaises(ServiceError):
                self._resolve(original)
            row, audits = self._records(original['request_key'])
            self.assertEqual((row['operation'], row['result']), (operation, result))
            self.assertFalse(any(a['details'].get('request_key') == original['request_key'] for a in audits))
        # The initial barrier and every original financial row stay immutable.
        self.assertEqual(self._records(body['request_key'])[0]['result'], json.loads(terminal))
        self.assertEqual(self._financial()['ss_credit_entries'], before['ss_credit_entries'])

    def test_GIRPG07_concurrent_resolvers_and_lost_reply_replay_one_proof(self):
        body = self._stale('girpg07-original')
        before = self._financial()
        start = threading.Barrier(2)
        def resolve():
            start.wait(timeout=5)
            return self._resolve(body)
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(resolve) for _ in range(2)]
            results = [future.result(timeout=10) for future in futures]
        self.assertEqual(results[0], results[1])
        proof = self._wire(results[0], body, 'NOT_APPLIED')
        # The caller discards the first successful reply. A reconstructed service
        # can recover only the same durable proof, without issuing the adjustment.
        replay = Ledger(self.database).resolve_adjustment(self.actors['owner'], self.customer,
            body['request_key'], deepcopy(body), confirm_no_effect=False, creation_enabled=False)
        self.assertEqual(replay, results[0])
        row, audits = self._records(body['request_key'])
        self.assertEqual((row['result'], len(audits)), (proof, 1))
        self.assertEqual(audits[0]['entity_id'], str(self.customer))
        self.assertEqual(audits[0]['details']['customer_id'], str(self.customer))
        self.assertEqual(set(audits[0]['details']), {'customer_id', 'request_key', 'resolution_id',
                         'financial_body_hash', 'original_body_sha256'})
        self.assertEqual(self._financial(), before)

    def test_GIRPG08_live_authority_roles_revocation_and_expiry_while_waiting(self):
        body = self._stale('girpg08-original')
        before = self._financial()
        for role in ('buyer', 'cashier', 'manager'):
            actor = self._sign_in(role)
            with self.subTest(role=role), self.assertRaises(CreditAuthorityError):
                self._resolve(body, actor=actor)
        owner = self.actors['owner']
        for label, actor in (('tenant', owner | {'tenant_id': uuid.uuid4()}),
                             ('session', owner | {'session_hash': 'f' * 64}),
                             ('staff', owner | {'staff_id': self.accounts['manager']['id']})):
            with self.subTest(identity=label), self.assertRaises(CreditAuthorityError):
                self._resolve(body, actor=actor)
        self._set_proof_time("clock_timestamp()-interval '16 minutes'")
        with self.assertRaises(CreditAuthorityError):
            self._resolve(body)
        self._sign_in('owner')
        # Actual key wait: revoke before authority locks can be obtained.
        with self._connections() as (submit, transaction), ThreadPoolExecutor(max_workers=1) as pool:
            with transaction() as blocker:
                blocker.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',
                                (str(self.tenant) + ':' + body['request_key'],))
                captured = self.actors['owner']
                resolver, pid = submit(pool, 'revoked', self._resolve, body, actor=captured)
                self._blocked(transaction, pid, blocker.info.backend_pid)
                self.auth.logout(self.session_tokens['owner'])
            with self.assertRaises(CreditAuthorityError):
                resolver.result(timeout=10)
        self._sign_in('owner')
        # Expiry is sampled after the real account lock wait, not transaction now().
        with self.database.transaction() as db:
            db.execute("UPDATE ss_sessions SET expires_at=clock_timestamp()+interval '2 seconds' WHERE token_hash=%s",
                       (self.actors['owner']['session_hash'],))
        with self._connections() as (submit, transaction), ThreadPoolExecutor(max_workers=1) as pool:
            with transaction() as blocker:
                blocker.execute('SELECT id FROM ss_customers WHERE tenant_id=%s AND id=%s FOR UPDATE',
                                (self.tenant, self.customer))
                resolver, pid = submit(pool, 'expired', self._resolve, body)
                self._blocked(transaction, pid, blocker.info.backend_pid)
                blocker.execute('''SELECT pg_sleep(GREATEST(0,EXTRACT(EPOCH FROM (expires_at-clock_timestamp())))+0.05)
                                   FROM ss_sessions WHERE token_hash=%s''', (self.actors['owner']['session_hash'],))
            with self.assertRaises(CreditAuthorityError):
                resolver.result(timeout=10)
        self._assert_no_record(body)
        self.assertEqual(self._financial(), before)
        manager = self._enroll_role('manager')
        self._wire(self._resolve(body, actor=manager), body, 'NOT_APPLIED')

    def test_GIRPG09_off_and_uninstalled_creation_never_remove_existing_barrier(self):
        body = self._stale('girpg09-original')
        before = self._financial()
        self._wire(self._resolve(body, confirm=False), body, 'UNKNOWN')
        self._wire(self._resolve(body, enabled=False), body, 'UNKNOWN')
        self._assert_no_record(body)
        with patch('hosted.ledger._resolution_schema_ready', return_value=False), \
                self.assertRaises(AdjustmentResolutionError) as unavailable:
            self._resolve(body)
        self.assertEqual((unavailable.exception.status, unavailable.exception.code),
                         (503, 'ADJUSTMENT_RESOLUTION_UNAVAILABLE'))
        self._assert_no_record(body)
        original_transaction = self.database.transaction
        @contextmanager
        def genuinely_uninstalled():
            with original_transaction() as db:
                # Only this owned transaction's namespace changes. The real
                # catalog prerequisite sees no application relations; no DDL,
                # installer, table-result substitution or server setting occurs.
                db.execute('SET LOCAL search_path=pg_catalog')
                yield db
        with patch.object(self.database, 'transaction', side_effect=genuinely_uninstalled), \
                self.assertRaises(AdjustmentResolutionError) as unavailable:
            self._resolve(body)
        self.assertEqual((unavailable.exception.status, unavailable.exception.code),
                         (503, 'ADJUSTMENT_RESOLUTION_UNAVAILABLE'))
        self._assert_no_record(body)
        # The real persistent relations pass; an otherwise identical session-
        # local copy must not authorize a non-durable NOT_APPLIED receipt.
        with original_transaction() as db:
            self.assertTrue(_resolution_schema_ready(db))
        for shadowed in (('ss_requests',), ('ss_customers',),
                         ('ss_schema_versions',),
                         ('ss_requests', 'ss_customers', 'ss_schema_versions')):
            @contextmanager
            def temporary_shadow():
                with original_transaction() as db:
                    schemas = {name: db.execute('''SELECT n.nspname
                        FROM pg_catalog.pg_class c
                        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
                        WHERE c.oid=pg_catalog.to_regclass(%s)''', (name,)).fetchone()['nspname']
                        for name in shadowed}
                    for name in shadowed:
                        db.execute(sql.SQL('CREATE TEMP TABLE {} (LIKE {} INCLUDING ALL) ON COMMIT DROP').format(
                            sql.Identifier(name), sql.Identifier(schemas[name], name)))
                        db.execute(sql.SQL('INSERT INTO pg_temp.{} SELECT * FROM {}').format(
                            sql.Identifier(name), sql.Identifier(schemas[name], name)))
                    yield db
            with self.subTest(shadowed=shadowed), \
                    patch.object(self.database, 'transaction', side_effect=temporary_shadow), \
                    self.assertRaises(AdjustmentResolutionError) as unavailable:
                self._resolve(body)
            self.assertEqual((unavailable.exception.status, unavailable.exception.code),
                             (503, 'ADJUSTMENT_RESOLUTION_UNAVAILABLE'))
            self._assert_no_record(body)
            self.assertEqual(self._financial(), before)
        with original_transaction() as db:
            self.assertTrue(_resolution_schema_ready(db))
        barrier = self._resolve(body)
        self.assertEqual(self._resolve(body, enabled=False, confirm=False), barrier)
        @contextmanager
        def hidden_terminal():
            with original_transaction() as db:
                schema = db.execute('''SELECT n.nspname FROM pg_catalog.pg_class c
                    JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
                    WHERE c.oid=pg_catalog.to_regclass('ss_requests')''').fetchone()['nspname']
                # Deliberately empty, so the real committed barrier is hidden.
                db.execute(sql.SQL('CREATE TEMP TABLE ss_requests (LIKE {} INCLUDING ALL) ON COMMIT DROP').format(
                    sql.Identifier(schema, 'ss_requests')))
                yield db
        substituted = deepcopy(body)
        substituted['version'] = self.ledger.account(self.actors['owner'], self.customer)['customer']['version']
        self.assertNotEqual(substituted['version'], body['version'])
        for action in ('adjust', 'status', 'resolve'):
            with self.subTest(hidden_barrier=action), \
                    patch.object(self.database, 'transaction', side_effect=hidden_terminal), \
                    self.assertRaises(AdjustmentResolutionError) as unavailable:
                if action == 'adjust':
                    self.ledger.adjust(self.actors['owner'], self.customer, substituted,
                                       resolution_protocol='1')
                elif action == 'status':
                    self.ledger.request_status(self.actors['owner'], body['request_key'])
                else:
                    self._resolve(body, enabled=False, confirm=False)
            self.assertEqual((unavailable.exception.status, unavailable.exception.code),
                             (503, 'ADJUSTMENT_RESOLUTION_UNAVAILABLE'))
            self.assertEqual(self._financial(), before)
            self.assertEqual(self._resolve(body, enabled=False, confirm=False), barrier)
        for protocol, status, code in (('1', 409, 'ADJUSTMENT_TERMINALLY_NOT_APPLIED'),
                (None, 503, 'ADJUSTMENT_RESOLUTION_UPDATE_REQUIRED'),
                ('1,1', 503, 'ADJUSTMENT_RESOLUTION_UPDATE_REQUIRED'),
                (' 1', 503, 'ADJUSTMENT_RESOLUTION_UPDATE_REQUIRED')):
            with self.subTest(protocol=protocol), self.assertRaises(AdjustmentResolutionError) as caught:
                self.ledger.adjust(self.actors['owner'], self.customer, body, resolution_protocol=protocol)
            self.assertEqual((caught.exception.status, caught.exception.code), (status, code))
        with self.assertRaises(ServiceError):
            self.ledger.request_status(self.actors['owner'], body['request_key'])
        self.assertEqual(self._financial(), before)
        # No-barrier legacy route remains the real ordinary financial writer.
        fresh = self._original('girpg09-legacy', version=self.ledger.account(self.actors['manager'] if 'manager' in self.actors else self.actors['owner'], self.customer)['customer']['version'])
        result = self.ledger.adjust(self.actors['owner'], self.customer, fresh)
        self.assertEqual(self.ledger.request_status(self.actors['owner'], fresh['request_key']),
                         {'found': True, 'result': result})

    def test_GIRPG10_pinned_precontract_delayed_writer_cannot_post_after_barrier(self):
        body = self._stale('girpg10-original')
        old = _PinnedPrecontractLedger(self.database)
        entered, release = threading.Event(), threading.Event()
        original_begin = old._begin_request
        def delayed(*args, **kwargs):
            entered.set()
            if not release.wait(5):
                raise _InjectedRollback('Owned old-writer release expired.')
            return original_begin(*args, **kwargs)
        before = self._financial()
        with ThreadPoolExecutor(max_workers=1) as pool, patch.object(old, '_begin_request', side_effect=delayed):
            future = pool.submit(old.adjust, self.actors['owner'], self.customer, body)
            try:
                self.assertTrue(entered.wait(5))
                barrier = self._wire(self._resolve(body), body, 'NOT_APPLIED')
            finally:
                release.set()
            misleading_old_result = future.result(timeout=10)
        self.assertEqual(misleading_old_result, barrier)
        self.assertNotIn('entry_id', misleading_old_result)
        self.assertEqual(self._financial(), before)
        self.assertEqual(len(self._records(body['request_key'])[1]), 1)

    def test_GIRPG11_strict_http_headers_json_types_and_compatible_body_bounds(self):
        app, client, headers = self._http(enabled=True)
        body = self._stale('girpg11-http')
        before = self._financial_rows()
        invalid_headers = []
        for name in ('X-SS-Adjustment-Resolution-Protocol', 'X-SS-Confirm-No-Effect'):
            missing = headers.copy(); missing.pop(name); invalid_headers.append(missing)
            for value in ('', ' 1', '1 ', '1,1', 'true', '2'):
                invalid_headers.append(headers | {name: value})
        invalid_headers.extend((headers | {'Origin': 'https://other.fixture.invalid'},
                                {name: value for name, value in headers.items() if name != 'Authorization'}))
        for index, supplied in enumerate(invalid_headers):
            with self.subTest(headers=index):
                response = self._post(client, body, supplied)
                self.assertIn(response.status_code, (400, 401, 403))
        for index, raw in enumerate((b'{}', b'[]', b'null', b'{"request_key":"x","request_key":"y"}',
                original_bytes(body)[:-1] + b',"extra":1}')):
            with self.subTest(json=index):
                response = self._post(client, body, headers, raw=raw)
                self.assertEqual(response.status_code, 400)
        for label, change in (('amount-bool', {'amount_cents': True}),
                ('fractional-version', {'version': .25}), ('trade', {'kind': 'trade_credit'}),
                ('creation', {'kind': 'customer'}), ('short-reason', {'reason': ''})):
            unsupported = body | change
            with self.subTest(unsupported=label):
                response = self._post(client, unsupported, headers)
                self.assertEqual(response.status_code, 200)
                self._wire(response.data, unsupported, 'UNKNOWN')
        self.assertEqual(self._financial_rows(), before)
        for version in (self.ledger.account(self.actors['owner'], self.customer)['customer']['version'],
                        9007199254740991):
            unsupported = self._original('girpg11-version-' + str(version), version=version)
            self._wire(self._resolve(unsupported), unsupported, 'UNKNOWN')
            self._assert_no_record(unsupported)
        # The trim-valid old payload is much larger than the superseded 8192 cap.
        long = self._stale('girpg11-long')
        long['reason'] = ' ' * 20000 + 'test'
        self.assertGreater(len(original_bytes(long)), 8192)
        response = self._post(client, long, headers)
        self.assertEqual(response.status_code, 200)
        self._wire(response.data, long, 'NOT_APPLIED')
        ordinary_headers = {name: value for name, value in headers.items()
                            if name != 'X-SS-Confirm-No-Effect'}
        rejected = client.post('/api/credit/customers/' + str(self.customer) + '/adjust',
            base_url=self.origin, headers=ordinary_headers, content_type='application/json',
            data=original_bytes(long), environ_overrides={'REMOTE_ADDR': self.address})
        self.assertEqual(rejected.status_code, 409)
        self.assertEqual(set(rejected.get_json()), {'error', 'code'})
        self.assertEqual(rejected.get_json()['code'], 'ADJUSTMENT_TERMINALLY_NOT_APPLIED')
        self.assertNotIn('original_body_b64', rejected.get_json())
        # Nested order, Unicode, controls and legacy scalar coercion survive B.
        for label, reason, reference, version in (
                ('nested', {'z': 1, 'a': 2}, {'z': 2, 'a': 1}, 0.0),
                ('unicode', '  café\\\"\n\t😀  ', '  株式  ', False),
                ('scalar', 12345, 999, 0)):
            candidate = self._original('girpg11-' + label, reason=reason, reference=reference, version=version)
            proof = self._wire(self._resolve(candidate), candidate, 'NOT_APPLIED')
            self.assertEqual(base64.b64decode(proof['original_body_b64']), original_bytes(candidate))
        unicode_limit = self._original('girpg11-unicode-limit', reason='test')
        room = BODY_LIMIT - len(original_bytes(unicode_limit))
        unicode_limit['reason'] = '\u2003' * (room // 3) + ' ' * (room % 3) + 'test'
        self.assertEqual(str(unicode_limit['reason']).strip(), 'test')
        self.assertEqual(len(original_bytes(unicode_limit)), BODY_LIMIT)
        self.assertGreater(len(json.dumps(unicode_limit, sort_keys=True,
            separators=(',', ':')).encode('utf-8')), BODY_LIMIT)
        unicode_response = self._post(client, unicode_limit, headers)
        self.assertEqual(unicode_response.status_code, 200)
        unicode_proof = self._wire(unicode_response.data, unicode_limit, 'NOT_APPLIED')
        self.assertEqual(base64.b64decode(unicode_proof['original_body_b64']), original_bytes(unicode_limit))
        # Exact current body boundary, then N+1: same trimmed reason remains valid.
        exact = self._original('girpg11-exact')
        padding = BODY_LIMIT - len(original_bytes(exact))
        exact['reason'] = ' ' * padding + exact['reason']
        self.assertEqual(len(original_bytes(exact)), BODY_LIMIT)
        self.assertEqual(self._post(client, exact, headers).status_code, 200)
        too_large = self._original('girpg11-over', reason=exact['reason'] + ' ')
        # Account for the changed key length before choosing exactly N+1.
        too_large['reason'] += ' ' * (BODY_LIMIT + 1 - len(original_bytes(too_large)))
        self.assertEqual(len(original_bytes(too_large)), BODY_LIMIT + 1)
        self.assertEqual(self._post(client, too_large, headers).status_code, 413)
        self._assert_no_record(too_large)
        app.config['ADJUSTMENT_RESOLUTION_ENABLED'] = False
        self.assertEqual(self._post(client, body, headers).get_json()['outcome'], 'UNKNOWN')

    def test_GIRPG12_precommit_wire_audit_insert_failures_and_corruption_roll_back(self):
        body = self._stale('girpg12-original')
        before = self._financial_rows()
        real_audit, real_finish = audit, self.ledger._finish
        def failed_audit(*args, **kwargs):
            real_audit(*args, **kwargs)
            raise _InjectedRollback('Deliberate fault after real audit INSERT.')
        def failed_insert(*args, **kwargs):
            real_finish(*args, **kwargs)
            raise _InjectedRollback('Deliberate fault after real terminal INSERT.')
        original_transaction = self.database.transaction
        @contextmanager
        def failed_commit():
            with original_transaction() as db:
                yield db
                raise _InjectedRollback('Deliberate fault immediately before COMMIT.')
        for label, target in (('audit', patch('hosted.ledger.audit', side_effect=failed_audit)),
                              ('insert', patch.object(self.ledger, '_finish', side_effect=failed_insert)),
                              ('precommit', patch.object(self.database, 'transaction', side_effect=failed_commit))):
            with self.subTest(stage=label), target, self.assertRaises(_InjectedRollback):
                self._resolve(body)
            self.assertEqual(self._financial_rows(), before)
            self._assert_no_record(body)
        # Wire overflow is checked before either persistent operation. The
        # exact production constants are patched only within this owned test.
        for name in ('ADJUSTMENT_RESOLUTION_METADATA_LIMIT', 'ADJUSTMENT_RESOLUTION_RESPONSE_LIMIT'):
            with self.subTest(bound=name), patch('hosted.ledger.' + name, 1), \
                    patch('hosted.ledger.audit', wraps=real_audit) as observed_audit, \
                    patch.object(self.ledger, '_finish', wraps=real_finish) as observed_finish:
                with self.assertRaises(ServiceError):
                    self._resolve(body)
                self.assertEqual((observed_audit.call_count, observed_finish.call_count), (0, 0))
            self.assertEqual(self._financial_rows(), before)
            self._assert_no_record(body)
        valid = self._wire(self._resolve(body), body, 'NOT_APPLIED')
        # Existing corrupt terminal data cannot be replaced or treated as credit.
        for field, replacement in (('original_body_sha256', '0' * 64),
                ('original_body_b64', valid['original_body_b64'] + '='),
                ('customer_id', str(uuid.uuid4())), ('financial_body_hash', 'f' * 64),
                ('observed_version', valid['effective_original_version'])):
            corrupt = valid | {field: replacement}
            with self.database.transaction() as db:
                db.execute('UPDATE ss_requests SET result=%s WHERE tenant_id=%s AND key=%s',
                           (Jsonb(corrupt), self.tenant, body['request_key']))
            with self.subTest(corrupt=field), self.assertRaises(ServiceError):
                self._resolve(body)
            with self.assertRaises(AdjustmentResolutionError) as unconfirmed:
                self.ledger.adjust(self.actors['owner'], self.customer, body, resolution_protocol='1')
            self.assertEqual((unconfirmed.exception.status, unconfirmed.exception.code),
                             (503, 'ADJUSTMENT_RESOLUTION_UNCONFIRMED'))
            self.assertEqual(self._records(body['request_key'])[0]['result'], corrupt)
            with self.database.transaction() as db:
                db.execute('UPDATE ss_requests SET result=%s WHERE tenant_id=%s AND key=%s',
                           (Jsonb(valid), self.tenant, body['request_key']))
        self.assertEqual(len(self._records(body['request_key'])[1]), 1)
