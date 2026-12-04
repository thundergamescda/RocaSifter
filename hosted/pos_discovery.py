"""Default-OFF finite resource discovery; no import-time IO or auto-install.

Local durable observed-ID custody is distinct from upstream completeness and
financial outcomes. Existing POS authority/lease/fence logic remains the money
authority. An already authorized dispatch may finish after owner cancellation.
"""
import argparse
from datetime import datetime, timezone, timedelta
import hashlib
import os
import re
import time
import uuid

from psycopg.types.json import Jsonb
from .intake import current_authority
from .security import ServiceError, provider_id
from .pos_discovery_schema import readiness, require_worker_role
from .pos_discovery_square import (API_VERSION, FACETS, Page, DiscoverySquare,
                                   DiscoveryReadError, canonical, fingerprint, timestamp)

INTERNAL_TYPES = {'order': 'resource.order.refresh', 'refund': 'resource.refund.refresh'}
MAX_BUDGETS = {'max_pages': 50, 'max_resources': 5000,
               'max_bytes': 16777216, 'deadline_seconds': 90}


class DiscoveryError(ServiceError):
    def __init__(self, code='discovery_review_required', status=409):
        super().__init__('Discovery needs owner review. No new financial authority was granted.', status)
        self.code = code if type(code) is str and re.fullmatch(r'[a-z0-9_]{1,100}', code) else 'discovery_review_required'


class DiscoveryPaused(ServiceError):
    """Only for a fixed internal discovery job; never a general network waiver."""
    def __init__(self):
        super().__init__('POS resource discovery is disabled.', 503)
        self.code = 'discovery_disabled'


def _uuid(value):
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        raise DiscoveryError('discovery_identifier_invalid', 400) from None


def _cursor_hash(cursor):
    raw = b'BEGIN' if cursor is None else b'CURSOR:' + cursor.encode('utf-8')
    return hashlib.sha256(raw).hexdigest()


def _reference(value, kind, query_hash):
    if value is None:
        return None
    if (type(value) is not dict or set(value) != {'provenance', 'query_hash', 'resources'}
            or value['query_hash'] != query_hash or type(value['provenance']) is not str
            or not 8 <= len(value['provenance']) <= 200 or type(value['resources']) is not list
            or not 1 <= len(value['resources']) <= 100):
        raise DiscoveryError('discovery_reference_scope_invalid', 400)
    pairs = []
    for row in value['resources']:
        if type(row) is not dict or set(row) != {'kind', 'id'} or row['kind'] != kind:
            raise DiscoveryError('discovery_reference_scope_invalid', 400)
        pairs.append((kind, provider_id(row['id'])))
    if len(set(pairs)) != len(pairs):
        raise DiscoveryError('discovery_reference_duplicate', 400)
    return {'provenance': value['provenance'], 'query_hash': query_hash,
            'resources': [{'kind': item[0], 'id': item[1]} for item in sorted(pairs)]}


def compare_reference(reference, observed, query_hash):
    """Finite frozen reference-set evidence only. Never a completeness oracle."""
    if reference is None:
        return {'reference_available': False, 'provider_coverage_verified': False}
    if reference['query_hash'] != query_hash:
        raise DiscoveryError('discovery_reference_scope_invalid')
    expected = {(row['kind'], row['id']) for row in reference['resources']}
    actual = set(observed)
    missing = expected - actual
    return {'reference_available': True, 'reference_sha256': fingerprint(reference),
            'reference_count': len(expected), 'observed_unique_count': len(actual),
            'known_reference_found': not missing, 'missing_count': len(missing),
            'missing_resource_hashes': sorted(fingerprint(list(row)) for row in missing),
            'provider_coverage_verified': False}


class Discovery:
    def __init__(self, database, square, *, enabled=False, master_enabled=False,
                 pos_enabled=False, flag_reader=None):
        if any(type(flag) is not bool for flag in (enabled, master_enabled, pos_enabled)):
            raise ValueError('Discovery flags must be explicit booleans.')
        if flag_reader is not None and not callable(flag_reader):
            raise ValueError('Discovery flag reader must be server-owned.')
        self.database, self.square = database, square
        self.enabled, self.master_enabled, self.pos_enabled = enabled, master_enabled, pos_enabled
        self.flag_reader = flag_reader
        self.adapter = DiscoverySquare(square)

    def active(self):
        flags = self.flag_reader() if self.flag_reader else (
            self.enabled, self.master_enabled, self.pos_enabled)
        return (type(flags) in (tuple, list) and len(flags) == 3
                and all(type(flag) is bool and flag for flag in flags))

    def _enabled(self):
        if not self.active():
            raise DiscoveryPaused()

    @staticmethod
    def _issuer(row):
        return {'tenant_id': row['tenant_id'], 'staff_id': row['owner_staff_id'],
                'session_hash': row['owner_session_hash'], 'role': 'owner'}

    @staticmethod
    def _policy(db, tenant):
        row = db.execute('''SELECT p.* FROM ss_pos_credit_controls c
            JOIN ss_pos_credit_policies p ON p.tenant_id=c.tenant_id AND p.version=c.active_version
            WHERE c.tenant_id=%s FOR SHARE OF c,p''', (tenant,)).fetchone()
        if not row or not row['enabled']:
            raise DiscoveryError('discovery_policy_unavailable')
        return row

    def _preflight(self, db, row, access):
        # Staff/session -> connection/policy -> run-control -> exact job.
        # Never hold queue-claim locks while acquiring run-control.
        self._enabled()
        require_worker_role(db)
        current_authority(db, self._issuer(row), allowed_roles=('owner',))
        self.adapter.assert_current(db, row['tenant_id'], access)
        policy = self._policy(db, row['tenant_id'])
        plan = row['plan']
        expected = plan['authority']
        if (policy['version'] != row['policy_version']
                or any(policy[key] != plan[key] for key in ('location_id', 'environment', 'merchant_id'))
                or any(access.proof[key] != expected[key]
                       for key in ('application_id', 'environment', 'merchant_id'))
                or str(access.generation) != expected['generation']
                or access.proof['square_version'] != plan['square_version']):
            raise DiscoveryError('discovery_approval_or_authority_changed')

    @staticmethod
    def _load(db, tenant, run):
        row = db.execute('SELECT * FROM ss_discovery_runs WHERE tenant_id=%s AND id=%s',
                         (tenant, run)).fetchone()
        if not row:
            raise DiscoveryError('discovery_plan_not_found', 404)
        return row

    def _locked(self, db, snapshot, access):
        self._preflight(db, snapshot, access)
        row = db.execute('SELECT *,clock_timestamp() AS checked_at FROM ss_discovery_runs '
                         'WHERE tenant_id=%s AND id=%s FOR UPDATE',
                         (snapshot['tenant_id'], snapshot['id'])).fetchone()
        if not row or row['plan_hash'] != snapshot['plan_hash'] or row['state'] == 'cancelled':
            raise DiscoveryError('discovery_plan_cancelled_or_changed')
        return row

    def approve(self, actor, data):
        self._enabled()
        allowed = {'request_key', 'location_id', 'start_at', 'end_at', 'creation_floor',
                   'facet', 'budgets', 'reference', 'followup_of'}
        if (type(data) is not dict or set(data) - allowed
                or not {'request_key', 'location_id', 'start_at', 'end_at', 'facet'} <= set(data)
                or type(data['request_key']) is not str
                or not re.fullmatch(r'[A-Za-z0-9_-]{1,100}', data['request_key'])
                or data['facet'] not in FACETS):
            raise DiscoveryError('discovery_plan_input_invalid', 400)
        start, end = timestamp(data['start_at']), timestamp(data['end_at'])
        floor_string = data.get('creation_floor', data['start_at'])
        floor = timestamp(floor_string)
        if start > end or floor > start:
            raise DiscoveryError('discovery_interval_invalid', 400)
        budgets = dict(MAX_BUDGETS)
        if 'budgets' in data:
            if type(data['budgets']) is not dict or set(data['budgets']) != set(MAX_BUDGETS):
                raise DiscoveryError('discovery_budget_invalid', 400)
            budgets = dict(data['budgets'])
        if any(type(budgets[key]) is not int or not 1 <= budgets[key] <= limit
               for key, limit in MAX_BUDGETS.items()):
            raise DiscoveryError('discovery_budget_invalid', 400)
        location = provider_id(data['location_id'], 'Location ID')
        with self.database.transaction() as db:
            require_worker_role(db)
            current_authority(db, actor, fresh_mfa=True, allowed_roles=('owner',))
            policy = dict(self._policy(db, actor['tenant_id']))
            checked = db.execute('SELECT clock_timestamp() AS at').fetchone()['at']
            if (location != policy['location_id'] or start < policy['effective_at']
                    or floor < policy['effective_at'] or end > checked - timedelta(seconds=120)):
                raise DiscoveryError('discovery_policy_interval_unapproved')
        # No staff, run-control, customer or financial locks during provider IO.
        deadline = time.monotonic() + budgets['deadline_seconds']
        access = self.adapter.access(actor['tenant_id'])
        self.adapter.location(access, location, deadline=deadline)
        authority = {key: access.proof[key] for key in
                     ('application_id', 'environment', 'merchant_id')}
        authority['generation'] = str(access.generation)
        query = {'facet': data['facet'], 'location_id': location, 'start_at': data['start_at'],
                 'end_at': data['end_at'], 'creation_floor': floor_string, 'square_version': API_VERSION}
        query_hash = fingerprint(query)
        kind = 'order' if data['facet'].startswith('order_') else 'refund'
        reference = _reference(data.get('reference'), kind, query_hash)
        followup = _uuid(data['followup_of']) if data.get('followup_of') else None
        plan = query | {'environment': authority['environment'], 'merchant_id': authority['merchant_id'],
                        'authority': authority, 'budgets': budgets, 'reference': reference,
                        'followup_of': str(followup) if followup else None}
        hashed = fingerprint(plan)
        with self.database.transaction() as db:
            self._enabled()
            require_worker_role(db)
            current_authority(db, actor, fresh_mfa=True, allowed_roles=('owner',))
            self.adapter.assert_current(db, actor['tenant_id'], access)
            current = self._policy(db, actor['tenant_id'])
            if dict(current) != policy:
                raise DiscoveryError('discovery_policy_changed_during_approval')
            if any(current[key] != plan[key] for key in ('location_id', 'environment', 'merchant_id')):
                raise DiscoveryError('discovery_policy_or_merchant_mismatch')
            if followup:
                previous = self._load(db, actor['tenant_id'], followup)
                if (kind != 'refund' or not previous['plan']['facet'].startswith('refund_')
                        or any(previous['plan'][key] != plan[key]
                               for key in ('environment', 'merchant_id', 'location_id'))):
                    raise DiscoveryError('discovery_followup_scope_invalid')
            ident = uuid.uuid4()
            inserted = db.execute('''INSERT INTO ss_discovery_runs
                (tenant_id,id,request_key,owner_staff_id,owner_session_hash,plan,plan_hash,query_hash,
                 policy_version,followup_of) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT(tenant_id,request_key) DO NOTHING RETURNING id''',
                (actor['tenant_id'], ident, data['request_key'], actor['staff_id'], actor['session_hash'],
                 Jsonb(plan), hashed, query_hash, policy['version'], followup)).fetchone()
            if not inserted:
                old = db.execute('SELECT * FROM ss_discovery_runs WHERE tenant_id=%s AND request_key=%s FOR UPDATE',
                                 (actor['tenant_id'], data['request_key'])).fetchone()
                if (old['plan_hash'] != hashed or old['owner_staff_id'] != actor['staff_id']
                        or old['owner_session_hash'] != actor['session_hash']):
                    raise DiscoveryError('discovery_request_key_conflict')
                ident = old['id']
        return {'run_id': str(ident), 'query_hash': query_hash, 'plan_hash': hashed,
                'provider_coverage_verified': False, 'financial_processing_confirmed': False}

    def cancel(self, actor, run_id):
        with self.database.transaction() as db:
            require_worker_role(db)
            current_authority(db, actor, fresh_mfa=True, allowed_roles=('owner',))
            row = db.execute('SELECT * FROM ss_discovery_runs WHERE tenant_id=%s AND id=%s FOR UPDATE',
                             (actor['tenant_id'], _uuid(run_id))).fetchone()
            if not row:
                raise DiscoveryError('discovery_plan_not_found', 404)
            if row['state'] != 'cancelled':
                db.execute('''UPDATE ss_discovery_runs SET state='cancelled',
                    control_revision=control_revision+1,lease_token=NULL,lease_until=NULL,
                    cursor_ciphertext=NULL,cursor_issued_at=NULL,last_code='owner_cancelled'
                    WHERE tenant_id=%s AND id=%s''', (actor['tenant_id'], row['id']))
        return {'run_id': str(row['id']), 'state': 'cancelled',
                'already_authorized_work_may_finish': True, 'financial_rollback': False}

    def status(self, actor, run_id):
        with self.database.transaction() as db:
            require_worker_role(db)
            current_authority(db, actor, allowed_roles=('owner',))
            row = self._load(db, actor['tenant_id'], _uuid(run_id))
            items = db.execute('''SELECT i.kind,i.resource_id,i.dirty,j.state,j.last_error_code,
                i.result_state FROM ss_discovery_items i JOIN ss_square_jobs j
                ON j.tenant_id=i.tenant_id AND j.event_id=i.event_id
                WHERE i.tenant_id=%s AND i.run_id=%s ORDER BY i.kind,i.resource_id LIMIT 5001''',
                (actor['tenant_id'], row['id'])).fetchall()
            if len(items) > 5000:
                raise DiscoveryError('discovery_item_bound_exceeded')
            counts = {key: 0 for key in ('pending', 'processing', 'done', 'exception', 'review', 'dirty')}
            for item in items:
                if item['state'] in counts:
                    counts[item['state']] += 1
                counts['review'] += int(item['result_state'] == 'review')
                counts['dirty'] += int(item['dirty'])
            plan = row['plan']
            reference = compare_reference(plan['reference'],
                ((item['kind'], item['resource_id']) for item in items), row['query_hash'])
            return {'run_id': str(row['id']), 'state': row['state'], 'facet': plan['facet'],
                    'location_id': plan['location_id'], 'start_at': plan['start_at'], 'end_at': plan['end_at'],
                    'query_hash': row['query_hash'], 'page_count': row['page_count'],
                    'observed_resource_count': row['resource_count'], 'counts': counts,
                    'last_code': row['last_code'], 'reference': reference,
                    'provider_coverage_verified': False, 'financial_processing_confirmed': False}

    def _claim(self, snapshot, access):
        with self.database.transaction() as db:
            row = self._locked(db, snapshot, access)
            if row['state'] == 'drained':
                return None
            if row['lease_until'] and row['lease_until'] > row['checked_at']:
                return None
            limits = row['plan']['budgets']
            if (row['scan_attempts'] >= 8 or row['epoch'] >= 51
                    or row['page_count'] >= limits['max_pages']
                    or row['resource_count'] >= limits['max_resources']
                    or row['response_bytes'] >= limits['max_bytes']):
                db.execute("UPDATE ss_discovery_runs SET state='partial',last_code='discovery_budget_exhausted' "
                           'WHERE tenant_id=%s AND id=%s', (row['tenant_id'], row['id']))
                return None
            cursor = row['cursor_ciphertext']
            stale = bool(cursor and (row['checked_at'] - row['cursor_issued_at']).total_seconds() >= 240)
            token = uuid.uuid4()
            saved = db.execute('''UPDATE ss_discovery_runs SET state='traversing',
                lease_token=%s,lease_until=clock_timestamp()+interval '120 seconds',scan_attempts=scan_attempts+1,
                epoch=epoch+CASE WHEN %s THEN 1 ELSE 0 END,
                cursor_ciphertext=CASE WHEN %s THEN NULL ELSE cursor_ciphertext END,
                cursor_issued_at=CASE WHEN %s THEN NULL ELSE cursor_issued_at END,last_code=NULL
                WHERE tenant_id=%s AND id=%s RETURNING *''',
                (token, stale, stale, stale, row['tenant_id'], row['id'])).fetchone()
            return dict(saved)

    def _authorize_page(self, snapshot, access, cursor):
        # One short authorization/cancel linearization point for this page.
        # A permit issued first may finish its read, but post-I/O CAS still
        # rejects any page whose run was subsequently cancelled or superseded.
        with self.database.transaction() as db:
            row = self._locked(db, snapshot, access)
            if (row['state'] != 'traversing' or row['lease_token'] != snapshot['lease_token']
                    or not row['lease_until'] or row['lease_until'] <= row['checked_at']
                    or row['epoch'] != snapshot['epoch']
                    or row['control_revision'] != snapshot['control_revision']
                    or self._cursor(row) != cursor
                    or any(row[key] != snapshot[key] for key in
                           ('page_count', 'resource_count', 'response_bytes'))):
                raise DiscoveryError('discovery_scan_lease_lost')
            limits = row['plan']['budgets']
            if (row['page_count'] >= limits['max_pages']
                    or row['resource_count'] >= limits['max_resources']
                    or row['response_bytes'] >= limits['max_bytes']):
                raise DiscoveryError('discovery_budget_exhausted')
            return row['checked_at']

    def _cursor(self, row):
        if row['cursor_ciphertext'] is None:
            return None
        try:
            cursor = self.square.cipher.decrypt(row['cursor_ciphertext'].encode()).decode('utf-8')
            if not 1 <= len(cursor) <= 4096:
                raise ValueError()
            return cursor
        except Exception:
            raise DiscoveryError('discovery_cursor_decryption_failed') from None

    @staticmethod
    def _enqueue(db, run, epoch, kind, hint):
        ident = uuid.uuid4()
        event = 'stock-sleeve.discovery.v1.' + ident.hex
        proof = fingerprint({'kind': kind, 'resource_id': hint['resource_id'], 'tenant_id': str(run['tenant_id']),
                             'run_id': str(run['id']), 'item_id': str(ident), 'epoch': epoch,
                             'query_hash': run['query_hash']})
        event_type = INTERNAL_TYPES[kind]
        db.execute('''INSERT INTO ss_square_jobs(event_id,tenant_id,event_type,resource_id,body_hash)
            VALUES (%s,%s,%s,%s,%s) ON CONFLICT(event_id) DO NOTHING''',
            (event, run['tenant_id'], event_type, hint['resource_id'], proof))
        job = db.execute('SELECT tenant_id,event_type,resource_id,body_hash FROM ss_square_jobs WHERE event_id=%s',
                         (event,)).fetchone()
        if (not job or job['tenant_id'] != run['tenant_id'] or job['event_type'] != event_type
                or job['resource_id'] != hint['resource_id'] or job['body_hash'] != proof):
            raise DiscoveryError('discovery_global_job_identity_conflict')
        digest = fingerprint(hint)
        db.execute('''INSERT INTO ss_discovery_items
            (tenant_id,id,run_id,epoch,kind,resource_id,hint_sha256,latest_hint_sha256,event_id,provenance_sha256)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)''',
            (run['tenant_id'], ident, run['id'], epoch, kind, hint['resource_id'], digest, digest, event, proof))

    def _commit(self, snapshot, access, cursor, page, requested_at):
        if type(page) is not Page or page.kind != ('order' if snapshot['plan']['facet'].startswith('order_') else 'refund'):
            raise DiscoveryError('discovery_page_type_invalid')
        with self.database.transaction() as db:
            row = self._locked(db, snapshot, access)
            if (row['lease_token'] != snapshot['lease_token'] or not row['lease_until']
                    or row['lease_until'] <= row['checked_at'] or row['epoch'] != snapshot['epoch']
                    or self._cursor(row) != cursor or requested_at > row['checked_at']):
                raise DiscoveryError('discovery_scan_lease_lost')
            limits = row['plan']['budgets']
            if (row['page_count'] + 1 > limits['max_pages']
                    or row['resource_count'] + len(page.items) > limits['max_resources']
                    or row['response_bytes'] + page.response_bytes > limits['max_bytes']):
                raise DiscoveryError('discovery_budget_exhausted')
            incoming = _cursor_hash(cursor)
            following = _cursor_hash(page.next_cursor) if page.next_cursor is not None else None
            if following and (following == incoming or db.execute('''SELECT 1 FROM ss_discovery_pages
                    WHERE tenant_id=%s AND run_id=%s AND epoch=%s AND request_cursor_hash=%s''',
                    (row['tenant_id'], row['id'], row['epoch'], following)).fetchone()):
                raise DiscoveryError('discovery_cursor_cycle')
            for hint in page.items:
                if type(hint) is not dict or not {'resource_id', 'location_id'} <= set(hint):
                    raise DiscoveryError('discovery_hint_invalid')
                provider_id(hint['resource_id'])
                if hint['location_id'] not in (None, row['plan']['location_id']):
                    raise DiscoveryError('discovery_location_mismatch')
                previous = db.execute('''SELECT id,hint_sha256 FROM ss_discovery_items
                    WHERE tenant_id=%s AND run_id=%s AND epoch=%s AND kind=%s AND resource_id=%s FOR UPDATE''',
                    (row['tenant_id'], row['id'], row['epoch'], page.kind, hint['resource_id'])).fetchone()
                if previous:
                    digest = fingerprint(hint)
                    db.execute('''UPDATE ss_discovery_items SET latest_hint_sha256=%s,
                        dirty=dirty OR hint_sha256<>%s WHERE tenant_id=%s AND id=%s''',
                        (digest, digest, row['tenant_id'], previous['id']))
                else:
                    self._enqueue(db, row, row['epoch'], page.kind, hint)
            db.execute('''INSERT INTO ss_discovery_pages
                (tenant_id,id,run_id,epoch,ordinal,request_cursor_hash,response_cursor_hash,
                 request_sha256,response_sha256,response_bytes,resources)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)''',
                (row['tenant_id'], uuid.uuid4(), row['id'], row['epoch'], row['page_count'] + 1,
                 incoming, following, page.request_sha256, page.response_sha256, page.response_bytes, len(page.items)))
            sealed = self.square.cipher.encrypt(page.next_cursor.encode()).decode() if page.next_cursor is not None else None
            saved = db.execute('''UPDATE ss_discovery_runs SET page_count=page_count+1,
                resource_count=resource_count+%s,response_bytes=response_bytes+%s,cursor_ciphertext=%s,
                cursor_issued_at=%s,state=%s,last_code=NULL,
                lease_token=CASE WHEN %s THEN NULL ELSE lease_token END,
                lease_until=CASE WHEN %s THEN NULL ELSE lease_until END
                WHERE tenant_id=%s AND id=%s RETURNING *''',
                (len(page.items), page.response_bytes, sealed, requested_at if sealed else None,
                 'drained' if page.next_cursor is None else 'traversing', page.next_cursor is None,
                 page.next_cursor is None, row['tenant_id'], row['id'])).fetchone()
            return dict(saved)

    def _partial(self, lease, code, *, restart=False):
        safe = code if type(code) is str and re.fullmatch(r'[a-z0-9_]{1,100}', code) else 'discovery_review_required'
        with self.database.transaction() as db:
            row = db.execute('''UPDATE ss_discovery_runs SET state='partial',last_code=%s,
                lease_token=NULL,lease_until=NULL,
                cursor_ciphertext=CASE WHEN %s THEN NULL ELSE cursor_ciphertext END,
                cursor_issued_at=CASE WHEN %s THEN NULL ELSE cursor_issued_at END,
                epoch=epoch+CASE WHEN %s AND epoch<51 THEN 1 ELSE 0 END
                WHERE tenant_id=%s AND id=%s AND lease_token=%s AND state='traversing' RETURNING id''',
                (safe, restart, restart, restart, lease['tenant_id'], lease['id'], lease['lease_token'])).fetchone()
        return {'state': 'partial' if row else 'lease_lost', 'code': safe,
                'provider_coverage_verified': False}

    def run_once(self, *, tenant_id, run_id):
        if not self.active():
            return {'state': 'disabled', 'processed': False}
        tenant, run = _uuid(tenant_id), _uuid(run_id)
        with self.database.transaction() as db:
            require_worker_role(db)
            snapshot = dict(self._load(db, tenant, run))
            current_authority(db, self._issuer(snapshot), allowed_roles=('owner',))
            if snapshot['state'] in ('drained', 'cancelled'):
                return {'state': snapshot['state'], 'processed': False, 'provider_coverage_verified': False}
        access = self.adapter.access(tenant)
        lease = self._claim(snapshot, access)
        if lease is None:
            return {'state': 'idle_or_bounded', 'processed': False, 'provider_coverage_verified': False}
        deadline = time.monotonic() + lease['plan']['budgets']['deadline_seconds']
        try:
            while True:
                self._enabled()
                if time.monotonic() >= deadline:
                    raise DiscoveryError('discovery_invocation_deadline')
                limits = lease['plan']['budgets']
                if (lease['page_count'] >= limits['max_pages']
                        or lease['resource_count'] >= limits['max_resources']
                        or lease['response_bytes'] >= limits['max_bytes']):
                    raise DiscoveryError('discovery_budget_exhausted')
                cursor = self._cursor(lease)
                # Commit the exact current page permit before releasing locks
                # for provider I/O. The timestamp also bounds cursor age.
                requested = self._authorize_page(lease, access, cursor)
                page = self.adapter.page(access, lease['plan'], cursor, deadline=deadline)
                lease = self._commit(lease, access, cursor, page, requested)
                if lease['state'] == 'drained':
                    return {'state': 'drained', 'processed': True, 'provider_coverage_verified': False}
        except (ServiceError, DiscoveryPaused) as error:
            return self._partial(lease, getattr(error, 'code', 'discovery_paused_or_review'),
                                 restart=isinstance(error, DiscoveryReadError) and error.restart)
        except Exception:
            return self._partial(lease, 'discovery_storage_or_transport_failure')

    def authorize_dispatch(self, job):
        self._enabled()
        with self.database.transaction() as db:
            require_worker_role(db)
            item = db.execute('''SELECT i.* FROM ss_discovery_items i
                WHERE i.tenant_id=%s AND i.event_id=%s''', (job['tenant_id'], job['event_id'])).fetchone()
            if not item:
                raise DiscoveryError('discovery_job_link_missing')
            snapshot = dict(self._load(db, job['tenant_id'], item['run_id']))
            if (job['event_type'] != INTERNAL_TYPES[item['kind']] or job['resource_id'] != item['resource_id']
                    or job['body_hash'] != item['provenance_sha256']):
                raise DiscoveryError('discovery_job_link_conflict')
            current_authority(db, self._issuer(snapshot), allowed_roles=('owner',))
        access = self.adapter.access(job['tenant_id'])
        with self.database.transaction() as db:
            row = self._locked(db, snapshot, access)
            claimed = db.execute('''SELECT *,clock_timestamp() AS checked_at FROM ss_square_jobs
                WHERE tenant_id=%s AND event_id=%s FOR UPDATE''', (job['tenant_id'], job['event_id'])).fetchone()
            if (not claimed or claimed['state'] != 'processing' or claimed['lease_token'] != job['lease_token']
                    or not claimed['lease_until'] or claimed['lease_until'] <= claimed['checked_at']
                    or any(claimed[key] != job[key] for key in
                           ('attempts', 'event_type', 'resource_id', 'body_hash'))):
                raise DiscoveryError('discovery_dispatch_lease_lost')
            ident = uuid.uuid4()
            permit = db.execute('''INSERT INTO ss_discovery_dispatches
                (tenant_id,id,run_id,item_id,event_id,lease_token,attempt,control_revision,authority_sha256)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT(tenant_id,event_id,lease_token) DO NOTHING RETURNING id''',
                (row['tenant_id'], ident, row['id'], item['id'], job['event_id'], job['lease_token'],
                 job['attempts'], row['control_revision'], fingerprint(row['plan']['authority']))).fetchone()
            if not permit:
                raise DiscoveryError('discovery_dispatch_already_authorized')
        # Commit above is the final authorization/cancel linearization point.
        return {'id': ident, 'item_id': item['id'], 'tenant_id': row['tenant_id'],
                'run_id': row['id'], 'event_id': job['event_id'],
                'lease_token': job['lease_token'], 'attempt': job['attempts']}

    def dispatch(self, job, worker):
        permit = self.authorize_dispatch(job)
        if job['event_type'] == INTERNAL_TYPES['order']:
            result = worker._order(job, worker._get(job, 'orders', job['resource_id']))
        else:
            result = worker._refund(job)
        self._publish_result(job, permit, result)
        return result

    def _publish_result(self, job, permit, result):
        from .reconciliation import LeaseLost
        code = result.get('code', 'resource_processed')
        safe = code if type(code) is str and re.fullmatch(r'[a-z0-9_]{1,100}', code) else 'resource_review_required'
        state = ('review' if result.get('needs_review') or result.get('state') in ('review', 'blocked')
                 or safe == 'pos_original_not_reconciled' else
                 'pending' if result.get('state') == 'pending' or result.get('action') == 'pending' else 'processed')
        with self.database.transaction() as db:
            # Preserve run -> queue -> item ordering. Do not reauthorize or
            # require an uncancelled run after an already committed permit.
            run = db.execute('SELECT id FROM ss_discovery_runs WHERE tenant_id=%s AND id=%s FOR UPDATE',
                             (permit['tenant_id'], permit['run_id'])).fetchone()
            saved = db.execute('SELECT * FROM ss_discovery_dispatches WHERE tenant_id=%s AND id=%s',
                               (permit['tenant_id'], permit['id'])).fetchone()
            claimed = db.execute('SELECT *,clock_timestamp() AS checked_at FROM ss_square_jobs '
                                 'WHERE tenant_id=%s AND event_id=%s FOR UPDATE',
                                 (job['tenant_id'], job['event_id'])).fetchone()
            if (not run or not saved or not claimed
                    or any(saved[key] != permit[key] for key in
                           ('run_id', 'item_id', 'event_id', 'lease_token', 'attempt'))
                    or saved['tenant_id'] != job['tenant_id'] or saved['event_id'] != job['event_id']
                    or saved['lease_token'] != job['lease_token'] or saved['attempt'] != job['attempts']
                    or claimed['state'] != 'processing' or claimed['lease_token'] != job['lease_token']
                    or not claimed['lease_until'] or claimed['lease_until'] <= claimed['checked_at']
                    or any(claimed[key] != job[key] for key in
                           ('attempts', 'event_type', 'resource_id', 'body_hash'))):
                raise LeaseLost()
            updated = db.execute('UPDATE ss_discovery_items SET result_state=%s,result_code=%s '
                                 'WHERE tenant_id=%s AND run_id=%s AND id=%s AND event_id=%s RETURNING id',
                                 (state, safe, permit['tenant_id'], permit['run_id'],
                                  permit['item_id'], job['event_id'])).fetchone()
            if not updated:
                raise DiscoveryError('discovery_result_item_missing')


def main():
    parser = argparse.ArgumentParser(description='Default-OFF bounded POS discovery; one approved plan only')
    parser.add_argument('--tenant', type=uuid.UUID, required=True)
    parser.add_argument('--run', type=uuid.UUID, required=True)
    args = parser.parse_args()
    enabled = tuple(os.environ.get(name) == '1' for name in
                    ('SS_POS_CREDIT_DISCOVERY_ENABLED', 'SS_RECONCILIATION_ENABLED',
                     'SS_POS_CREDIT_RECONCILIATION_ENABLED'))
    if not all(enabled):
        print('Discovery is disabled. No provider calls or records changed.')
        return 0
    from .database import Database
    from .square import Square
    config = {key: os.environ.get(key, '') for key in
              ('APP_ENCRYPTION_KEYS', 'SQUARE_APPLICATION_ID', 'SQUARE_APPLICATION_SECRET',
               'SQUARE_WEBHOOK_SIGNATURE_KEY', 'PUBLIC_BASE_URL')}
    config['SQUARE_ENVIRONMENT'] = os.environ.get('SQUARE_ENVIRONMENT', 'sandbox')
    database = Database(os.environ.get('DATABASE_URL', ''))
    try:
        result = Discovery(database, Square(database, config),
                           enabled=True, master_enabled=True, pos_enabled=True).run_once(
                               tenant_id=args.tenant, run_id=args.run)
        print('Discovery state=' + result['state'])
        return 0 if result['state'] in ('drained', 'idle_or_bounded') else 1
    except Exception as error:
        print('Discovery stopped type=' + type(error).__name__)
        return 1
    finally:
        database.close()


if __name__ == '__main__':
    raise SystemExit(main())
