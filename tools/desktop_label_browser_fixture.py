"""Owned current desktop fixture. All acceptance is UNRUN/unadmitted.

Real StationService/server/profile/vault/SQLite/renderers and real static UI.
Only the existing fictional broker transport supplies remote protocol replies.
Two gates delay real work/replies; neither manufactures a response or authority.
"""
import copy
import hashlib
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import re
import sys
import threading
import time
import uuid
from unittest.mock import patch
from urllib.parse import urlsplit

MAX_ARTIFACT = 32 * 1024 * 1024
MAX_HOLD_SECONDS = 45
MAX_LEDGER_ROWS = 2000
MAX_COUNTER = (1 << 63) - 1
MAX_LABEL_ROUTE_DIAGNOSTICS = 8
LABEL_ROUTE_FAILURE_TYPES = frozenset((
    'FixtureFailure', 'AssertionError', 'AttributeError', 'NameError', 'UnboundLocalError',
    'KeyError', 'IndexError', 'ImportError', 'ModuleNotFoundError', 'FileNotFoundError',
    'PermissionError', 'OSError', 'TimeoutError', 'TypeError', 'ValueError', 'RuntimeError',
    'OverflowError', 'MemoryError', 'Error', 'RuntimeFailure'))
LABEL_ROUTE_OWNED_MODULES = (
    'station_server', 'station_service', 'station_label_publication',
    'station_label_legacy_worker', 'station_receiving_labels',
    'station_receiving_label_worker', 'station_receiving_label_render',
    'station_receiving_label_publication', 'station_receiving_label_plan',
    'station_store', 'station_profile', 'station_paths', 'roca_to_square',
    'intake_label_contract', 'hosted_labels')
LABEL_ROUTE_MISSING_MODULES = frozenset(LABEL_ROUTE_OWNED_MODULES + (
    'requests', 'pandas', 'reportlab', 'reportlab.pdfgen', 'reportlab.pdfgen.canvas',
    'reportlab.pdfbase', 'reportlab.pdfbase.pdfmetrics', 'PIL', 'PIL.Image',
    'pypdfium2', 'pypdfium2_raw', 'zxingcpp', 'barcode', 'barcode.writer',
    'numpy', 'greenlet', 'playwright', 'cryptography', 'cryptography.fernet'))
MANAGED_WORKER_ADAPTER = None
DEVICE_PASSWORD = 'fictional-device-password-001'
STAFF_PASSWORD = 'fixture-staff-password'
SETUP_CANCEL_SPECS = {
    'DUI05': (('DUI05_NATIVE_LOGOUT', '/api/cloud/logout'),),
    'ASUI01': (('ASUI01_NATIVE_SIGNIN', '/api/cloud/login'),),
    'MRUI06': (('MRUI06_NATIVE_LOGOUT', '/api/cloud/logout'),
               ('MRUI06_FINAL_CORRECT_SIGNIN', '/api/cloud/login')),
}


def asset_mimes(path):
    suffix = Path(path).suffix
    return {'.js': {'text/javascript', 'application/javascript'}, '.css': {'text/css'},
            '.png': {'image/png'}, '.ico': {'image/vnd.microsoft.icon', 'image/x-icon'}}[suffix]


class FixtureFailure(RuntimeError):
    pass


def require(condition, code):
    if not condition:
        raise FixtureFailure(code)


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def error_type(error):
    # Fixed type vocabulary, never exception text, stack, peer or request data.
    name = type(error).__name__
    return name if name in ('FixtureFailure', 'AssertionError', 'BrokenPipeError',
        'ConnectionResetError', 'ConnectionAbortedError', 'TimeoutError', 'OSError',
        'ValueError', 'TypeError', 'RuntimeError', 'Error', 'TargetClosedError',
        'KeyboardInterrupt', 'SystemExit') else 'OtherException'


AUTH_CONTEXT_KEYS = frozenset(('version', 'installationId', 'generation', 'intentId', 'phase', 'sessionId', 'settled'))
AUTH_RECEIPT_KEYS = frozenset(('installationId', 'generation', 'intentId'))
MANUAL_OWNER_KINDS = frozenset(('pending', 'status', 'register', 'save', 'reconcile', 'ack'))


def auth_context_value(value):
    require(type(value) is dict and set(value) == AUTH_CONTEXT_KEYS
            and type(value['version']) is int and value['version'] == 1
            and type(value['generation']) is int and 0 <= value['generation'] <= 9007199254740991
            and all(type(value[k]) is str and re.fullmatch(
                r'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}', value[k])
                for k in ('installationId', 'intentId'))
            and value['phase'] in ('ADMITTED', 'DISPATCHED', 'MFA_REQUIRED', 'SIGNED_IN',
                                   'SIGNED_OUT', 'FAILED', 'INTERRUPTED')
            and type(value['settled']) is bool
            and value['settled'] == (value['phase'] not in ('ADMITTED', 'DISPATCHED'))
            and (value['sessionId'] is None or type(value['sessionId']) is str
                 and re.fullmatch(r'[a-f0-9]{32}', value['sessionId']))
            and ((value['phase'] == 'SIGNED_IN') == (value['sessionId'] is not None)),
            'EXACT_REAL_PUBLIC_AUTH_CONTEXT')
    return value


def auth_receipt_value(value, context):
    auth_context_value(context)
    require(type(value) is dict and set(value) == AUTH_RECEIPT_KEYS
            and all(type(value[key]) is type(context[key]) for key in AUTH_RECEIPT_KEYS)
            and value == {key: context[key] for key in AUTH_RECEIPT_KEYS},
            'EXACT_ACTUAL_ADMISSION_RECEIPT_CONTEXT')
    return value


def manual_request_context(headers):
    raw = headers.get('x-ss-auth-context')
    require(type(raw) is str and 0 < len(raw.encode('utf-8')) <= 2048,
            'ACTUAL_BOUNDED_MANUAL_OWNER_HEADER_REQUIRED')
    value = auth_context_value(json.loads(raw))
    require(value['settled'], 'MANUAL_REQUEST_REQUIRES_SETTLED_OWNER')
    return value


def valid_price_links_reply(body):
    if (type(body) is not dict or set(body) != {'links', 'title', 'details', 'gradeNeedsReview', 'livePricesFetched'}
            or type(body['title']) is not str or len(body['title']) > 500
            or type(body['details']) is not str or len(body['details']) > 2600
            or type(body['gradeNeedsReview']) is not bool or body['livePricesFetched'] is not False
            or type(body['links']) is not dict
            or set(body['links']) != {'ebay_sold', 'ebay_listings', 'pricecharting', 'tcgplayer', 'tcgplayer_role'}):
        return False
    hosts = {'ebay_sold': 'www.ebay.com', 'ebay_listings': 'www.ebay.com',
             'pricecharting': 'www.pricecharting.com', 'tcgplayer': 'www.tcgplayer.com'}
    for name, host in hosts.items():
        value = body['links'][name]
        if type(value) is not str or not 1 <= len(value) <= 20000:
            return False
        url = urlsplit(value)
        if (url.scheme != 'https' or url.netloc != host or url.username is not None
                or url.password is not None or url.fragment):
            return False
    return body['links']['tcgplayer_role'] in (
        'raw_card_reference', 'manual_marketplace_search', 'condition_specific_comparison')


class PriceWireInput:
    """Observe the original parser's actual price-only body read; never reserialize or replace bytes."""
    def __init__(self, original):
        self.original, self.hashed, self.count, self.reads = original, hashlib.sha256(), 0, 0

    def read(self, size):
        require(type(size) is int and 0 < size <= 20_000_000 and self.reads == 0,
                'ONE_BOUNDED_ORIGINAL_PRICE_BODY_READ')
        value = self.original.read(size)
        require(type(value) is bytes and len(value) == size, 'COMPLETE_ORIGINAL_PRICE_BODY_READ')
        self.hashed.update(value)
        self.count, self.reads = len(value), 1
        return value

    def __getattr__(self, name):
        return getattr(self.original, name)


class ReplyHold:
    def __init__(self, kind):
        require(kind in ('pair_read', 'completed_reply', 'completed_download'), 'UNKNOWN_HOLD_KIND')
        self.kind = kind
        self._ready = threading.Event()
        self._release = threading.Event()
        self.observation = None
        self.used = False

    @property
    def ready(self):
        return self._ready.is_set()

    def enter(self, observation):
        require(not self.used, 'HOLD_REUSED')
        self.used = True
        self.observation = copy.deepcopy(observation)
        self._ready.set()
        # This wait runs in an owned HTTP thread, never Playwright's thread.
        require(self._release.wait(MAX_HOLD_SECONDS), 'OWNED_REPLY_HOLD_TIMEOUT')

    def release(self):
        self._release.set()


class ReadOnlyBroker:
    """Allow only owned reads and native login/logout after fictional seeding."""
    trust_env = False

    def __init__(self, remote, receipt):
        self.remote = remote
        self.gets = {'/api/me', '/api/square/status', '/api/receiving/readiness',
                     '/api/credit/customers',
                     '/api/receiving/' + receipt['hosted_receive']['receiving_id'],
                     '/api/intake-claims/' + receipt['intake_claim']['physical_intake_id']}
        self.calls = []
        self.blocked = []
        self._lock = threading.Lock()
        self.total_seen = 0
        self.overflow_count = 0
        self.first_overflow = None

    def _record(self, allowed, row):
        with self._lock:
            self.total_seen = min(MAX_COUNTER, self.total_seen + 1)
            if len(self.calls) + len(self.blocked) >= MAX_LEDGER_ROWS:
                self.overflow_count = min(MAX_COUNTER, self.overflow_count + 1)
                if self.first_overflow is None:
                    self.first_overflow = dict(row, allowed=allowed)
                # Never delegate a call whose evidence cannot fit the ledger.
                raise FixtureFailure('BROKER_LEDGER_LIMIT')
            (self.calls if allowed else self.blocked).append(row)

    def evidence(self):
        with self._lock:
            return copy.deepcopy({'calls': self.calls, 'blocked': self.blocked,
                'total_seen': self.total_seen, 'overflow_count': self.overflow_count,
                'first_overflow': self.first_overflow, 'row_limit': MAX_LEDGER_ROWS})

    def request(self, method, url, *, headers, json=None, **options):
        from station_cloud import ORIGIN
        from test_station_cloud import response
        value = urlsplit(url)
        allowed = (url.startswith(ORIGIN + '/') and not value.fragment and
                   (method == 'GET' and value.path in self.gets or
                    method == 'POST' and value.path in ('/api/auth/login', '/api/auth/logout')))
        row = {'method': method if method in ('GET', 'POST') else 'OTHER', 'route': self.route(value.path)}
        self._record(allowed, row)
        if not allowed:
            raise FixtureFailure('UNALLOWLISTED_BROKER_CALL')
        if value.path == '/api/square/status':
            actor = self.remote.sessions.get(headers.get('Authorization', '').removeprefix('Bearer '))
            if not actor:
                return response(401, {'error': 'Sign in'})
            # Owned setup metadata only; no claim of live Square readiness.
            return response(200, {'oauth_configured': True, 'connected': True,
                'connection_status': 'connected', 'environment': 'sandbox',
                'saved_environment': 'sandbox', 'requested_profile': 'receiving',
                'grants_verified': False, 'write_checkout_enabled': False, 'scopes': [],
                'requested_scopes': ['ITEMS_READ', 'ITEMS_WRITE', 'INVENTORY_READ', 'INVENTORY_WRITE']})
        return self.remote.request(method, url, headers=headers, json=json, **options)

    @staticmethod
    def route(path):
        if path.startswith('/api/receiving/') and path != '/api/receiving/readiness':
            return '/api/receiving/{operation}'
        if path.startswith('/api/intake-claims/'):
            return '/api/intake-claims/{claim}'
        return path if path in ('/api/me', '/api/square/status', '/api/receiving/readiness',
                                '/api/credit/customers', '/api/auth/login', '/api/auth/logout') else '/[unknown]'


class AuthSetupBroker(ReadOnlyBroker):
    """Two fictional protocol journeys only; never real provider traffic."""
    def __init__(self, remote, receipt, case_id, mfa_remote=None):
        super().__init__(remote, receipt)
        require(case_id in ('ASUI01', 'ASUI02'), 'FIXED_AUTH_SETUP_CASE')
        self.case_id, self.mfa_remote = case_id, mfa_remote
        self.setup_lock = threading.RLock()
        self.setup_threads, self.setup_requests = {}, []
        self.setup_fault = None

    def begin_setup(self, session):
        with self.setup_lock:
            ident = threading.get_ident()
            require(self.case_id == 'ASUI02' and ident not in self.setup_threads
                    and len(self.setup_requests) < MAX_LEDGER_ROWS, 'BOUNDED_SETUP_REQUEST_SCOPE')
            row = {'sequence': len(self.setup_requests), 'session_context_sha256': fingerprint(session),
                   'status': None, 'fault_id': None}
            self.setup_requests.append(row)
            self.setup_threads[ident] = row
            return row['sequence']

    def setup_response(self, status):
        with self.setup_lock:
            row = self.setup_threads.get(threading.get_ident())
            require(row is not None and row['status'] is None, 'EXACT_SETUP_RESPONSE_SCOPE')
            row['status'] = status
            return row['sequence']

    def end_setup(self, sequence):
        with self.setup_lock:
            row = self.setup_threads.pop(threading.get_ident(), None)
            require(row is not None and row['sequence'] == sequence, 'EXACT_SETUP_THREAD_SCOPE_END')

    def arm_setup_failure(self, saved):
        with self.setup_lock:
            require(self.case_id == 'ASUI02' and self.setup_fault is None and not self.setup_threads
                    and type(saved) is dict and re.fullmatch(r'[a-f0-9]{32}', saved.get('session_id', ''))
                    and saved.get('store') == 'fictional-store'
                    and re.fullmatch(r'[A-Za-z0-9_-]{20,256}', saved.get('token', '')),
                    'ONE_CURRENT_SESSION_SETUP_FAULT')
            self.setup_fault = {'id': 'ASUI02_SETUP_TRANSIENT_1', 'used': 0,
                'session_context_sha256': fingerprint(saved['session_id']),
                'token_sha256': hashlib.sha256(saved['token'].encode()).hexdigest(),
                'setup_request_sequence': None}

    def evidence(self):
        result = super().evidence()
        with self.setup_lock:
            if self.case_id == 'ASUI02':
                fault = self.setup_fault
                result['auth_setup'] = {'case': self.case_id,
                    'fault': ({key: fault[key] for key in ('id', 'used', 'session_context_sha256',
                              'setup_request_sequence')} if fault is not None else None),
                    'setup_requests': copy.deepcopy(self.setup_requests),
                    'active_setup_requests': len(self.setup_threads)}
            else:
                remote = self.mfa_remote
                with remote.lock:
                    result['auth_setup'] = {'case': self.case_id, 'mfa_supported': remote.mfa_supported,
                        'challenge_count': len(remote.challenges),
                        'completed_challenges': sum(value['state'] == 'complete' for value in remote.challenges.values()),
                        'verify_calls': sum(method == 'POST' and path == '/api/auth/mfa/challenge'
                                            for method, path in remote.calls),
                        'used_totp_count': len(remote.used_totp),
                        'live_device_or_TOTP_backend_claim': False}
        return result

    def request(self, method, url, *, headers, json=None, **options):
        from station_cloud import ORIGIN
        from test_station_cloud import response, fixture_tenant_id
        value = urlsplit(url)
        if self.case_id == 'ASUI02':
            if method == 'GET' and value.path == '/api/square/status':
                token = headers.get('Authorization', '').removeprefix('Bearer ')
                actor = self.remote.sessions.get(token)
                with self.setup_lock:
                    scope, fault = self.setup_threads.get(threading.get_ident()), self.setup_fault
                    if (url.startswith(ORIGIN + '/') and not value.query and not value.fragment
                            and scope is not None and fault is not None and fault['used'] == 0
                            and scope['session_context_sha256'] == fault['session_context_sha256']
                            and hashlib.sha256(token.encode()).hexdigest() == fault['token_sha256']
                            and actor and actor['store'] == 'fictional-store' and actor['role'] == 'manager'):
                        fault['used'] = 1
                        fault['setup_request_sequence'] = scope['sequence']
                        scope['fault_id'] = fault['id']
                        self._record(True, {'method': 'GET', 'route': value.path,
                            'setup_fault_id': fault['id'], 'setup_request_sequence': scope['sequence']})
                        return response(503, {'error': 'Fictional transient setup metadata outage.'})
            return super().request(method, url, headers=headers, json=json, **options)
        allowed = (url.startswith(ORIGIN + '/') and not value.fragment and
            (method == 'GET' and value.path in ('/api/me', '/api/square/status',
                                               '/api/receiving/readiness', '/api/credit/customers') or
             method == 'POST' and not value.query and value.path in
                ('/api/auth/login', '/api/auth/logout', '/api/auth/mfa/challenge')))
        self._record(allowed, {'method': method if method in ('GET', 'POST') else 'OTHER',
                              'route': value.path if allowed else '/[unknown]'})
        require(allowed, 'UNALLOWLISTED_AUTH_SETUP_BROKER_CALL')
        remote = self.mfa_remote
        if method == 'GET' and value.path in ('/api/square/status', '/api/receiving/readiness'):
            with remote.lock:
                actor = remote.sessions.get(headers.get('Authorization', '').removeprefix('Bearer '))
                require(actor and actor['store'] == 'fictional-store' and actor['role'] == 'manager'
                        and remote.enabled is True and actor.get('mfa_authenticated') is True
                        and any(challenge['state'] == 'complete' and challenge.get('issued_token') ==
                                headers.get('Authorization', '').removeprefix('Bearer ')
                                for challenge in remote.challenges.values()),
                        'ACTUAL_VERIFIED_FICTIONAL_MFA_SETUP_ACTOR')
            if value.path == '/api/square/status':
                return response(200, {'oauth_configured': True, 'connected': True,
                    'connection_status': 'connected', 'environment': 'sandbox',
                    'saved_environment': 'sandbox', 'requested_profile': 'receiving',
                    'grants_verified': False, 'write_checkout_enabled': False, 'scopes': [],
                    'requested_scopes': ['ITEMS_READ', 'ITEMS_WRITE', 'INVENTORY_READ', 'INVENTORY_WRITE']})
            # Same bounded readonly readiness metadata as existing HostedTransport.
            return response(200, {'protocol_version': 1, 'physical_ownership_versions': [1, 2],
                'write_enabled': self.remote.write_enabled, 'server_write_enabled': self.remote.write_enabled,
                'tenant_write_enabled': self.remote.write_enabled, 'same_price_existing_supported': True,
                'new_price_supported': False, 'new_parent_enabled': False, 'fresh_mfa_required': True,
                'max_targets': 100, 'location_selection_required': True, 'grants_verified': False,
                'required_scopes': ['ITEMS_READ', 'INVENTORY_WRITE']})
        result = remote.request(method, url, headers=headers, json=json, **options)
        # The public legacy fixture predates hosted tenant/setup metadata.
        # Project only the actor issued by its actual completed challenge.
        if (method == 'POST' and value.path == '/api/auth/mfa/challenge' and result.status_code == 200):
            payload = result.json()
            with remote.lock:
                token = payload.get('access_token')
                actor = remote.sessions.get(token)
                require(actor and actor['store'] == 'fictional-store' and actor['role'] == 'manager'
                        and actor.get('mfa_authenticated') is True and remote.enabled is True
                        and any(challenge['state'] == 'complete' and challenge.get('issued_token') == token
                                for challenge in remote.challenges.values()),
                        'MFA_SETUP_ADAPTER_USES_ACTUALLY_ISSUED_ACTOR')
            return response(200, dict(payload, tenant_id=fixture_tenant_id(actor['store'])))
        if method == 'GET' and value.path == '/api/me' and result.status_code == 200:
            actor = result.json()
            require(actor.get('store') == 'fictional-store' and actor.get('role') == 'manager'
                    and actor.get('mfa_authenticated') is True and remote.enabled is True,
                    'MFA_SETUP_CURRENT_ACTOR_METADATA')
            return response(200, dict(actor, tenant_id=fixture_tenant_id(actor['store']), mfa_enabled=True))
        return result


class DesktopFixture:
    def __init__(self, case_id):
        require(case_id in ('DUI01', 'DUI02', 'DUI03', 'DUI04', 'DUI05', 'DUI06', 'DUI07', 'ASUI01', 'ASUI02') + MANUAL_IDS, 'FIXED_DESKTOP_CASE_REQUIRED')
        self.case_id = case_id
        self.hold = None
        self.server = None
        self.thread = None
        self.seed = None
        self.render_calls = 0
        self.responses = []
        self.response_overflow = False
        self.server_errors = []
        self.label_route_failures = []
        self.server_error_count = 0
        self.server_error_overflow_count = 0
        self.first_server_error_overflow = None
        self.asset_probe = []
        self.origin_probe = []
        self._active = set()
        self._pending = 0
        self._lock = threading.Lock()
        self._patches = []
        self._cancel = threading.Event()
        self.cleanup_complete = False
        self.setup_lock = threading.RLock()
        self.setup_contract, self.setup_reads, self.setup_contracts = None, {}, []
        self._setup_admission_local = threading.local()

    def _setup_contract_by_id(self, ident):
        found = [cap for cap in self.setup_contracts if cap['id'] == ident]
        require(len(found) == 1, 'EXACT_RETAINED_SETUP_CONTRACT_ID')
        return found[0]

    def register_setup_contract(self, nonce, page_id, auth_route, transition_name):
        specs = SETUP_CANCEL_SPECS.get(self.case_id, ())
        require(specs and re.fullmatch(r'[a-f0-9]{32}', nonce)
                and type(page_id) is int and 0 <= page_id < 4,
                'FIXED_SETUP_CANCEL_CASE_PAGE_AND_NATIVE_AUTH')
        with self.service.cloud.lock:
            saved = self.service.cloud._saved()
            context = fingerprint(saved['session_id']) if saved else None
            auth_owner = copy.deepcopy(auth_context_value(self.service.cloud.auth_context()))
            require(auth_owner['settled'] and (fingerprint(auth_owner['sessionId']) if auth_owner['sessionId'] else None) == context,
                    'OLD_DURABLE_CONTEXT_MATCHES_ACTUAL_SAVED_SESSION')
            require((auth_route == '/api/cloud/logout' and saved is not None
                     and re.fullmatch(r'[a-f0-9]{32}', saved.get('session_id', '')))
                    or auth_route == '/api/cloud/login' and saved is None,
                    'EXACT_REAL_OLD_AUTH_CONTEXT_FOR_REGISTERED_GESTURE')
        with self.setup_lock:
            slot = len(self.setup_contracts)
            require(slot < len(specs) and specs[slot] == (transition_name, auth_route)
                    and (self.setup_contract is None or self.setup_contract['complete'])
                    and not any(cap['_nonce'] == nonce for cap in self.setup_contracts),
                    'EXACT_PRESCRIBED_SEQUENTIAL_SETUP_TRANSITION')
            cap = {'id': fingerprint(nonce), 'case_id': self.case_id, 'page_id': page_id,
                'transition_name': transition_name, 'transition_index': slot,
                'auth_route': auth_route, 'registered_at': time.monotonic(), 'complete': False,
                'old_service_context_sha256': context, 'auth_dispatches': 0,
                'auth_body_verified': False, 'auth_status': None, 'auth_reply_sha256': None,
                'auth_reply_delivered': False, 'auth_wait_outside_locks': False,
                'case_released': False, 'cleanup_released': False,
                '_nonce': nonce, '_old_session_id': saved.get('session_id', '') if saved else '',
                'old_auth_context_sha256': fingerprint(auth_owner), 'admission_dispatches': 0,
                'admission_reply_delivered': False, 'admission_body_verified': False,
                'admission_old_context_verified': False, 'admission_wait_outside_locks': False,
                '_old_auth_context': auth_owner, '_admission_bound': None,
                '_admission_receipt': None, '_admitted_context': None, '_admission_done': threading.Event(),
                '_target_ready': threading.Event(), '_auth_bound': None}
            self.setup_contracts.append(cap)
            self.setup_contract = cap
            return cap['id']

    def finish_setup_contract(self, contract_id, owner_proven_at):
        with self.setup_lock:
            cap = self._setup_contract_by_id(contract_id)
            reads = [row for row in self.setup_reads.values() if row['contract_id'] == contract_id]
            require(cap is self.setup_contract and not cap['complete']
                    and cap['case_released'] and not cap['cleanup_released']
                    and cap['admission_dispatches'] == 1 and cap['admission_reply_delivered']
                    and cap['auth_dispatches'] == 1 and cap['auth_reply_delivered']
                    and 1 < len(reads) <= 8
                    and all(row['wire_finished_at'] is not None
                            and row['wire_finished_at'] <= owner_proven_at for row in reads),
                    'REAL_SETUP_TRANSITION_FINISHED_BEFORE_NEXT_REGISTRATION')
            cap.update(complete=True, owner_proven_at=owner_proven_at,
                       completed_at=time.monotonic())
    @staticmethod
    def _setup_headers(original, actual):
        require(type(original) is dict and 0 < len(original) <= 64
                and all(type(k) is str and type(v) is str and len(v) <= 8192 for k, v in original.items())
                and 'x-ss-fixture-setup-read' not in original,
                'BOUNDED_UNMODIFIED_ORIGINAL_SETUP_HEADERS')
        require(all(actual.get(k) == v for k, v in original.items()),
                'EVERY_ORIGINAL_SETUP_AUTH_SESSION_HEADER_PRESERVED')

    def register_setup_read(self, nonce, contract_id, client_sequence, page_id, headers, started_at, target):
        context = self.session_hash()
        with self.setup_lock:
            cap = self.setup_contract
            require(cap is not None and cap['id'] == contract_id and cap['page_id'] == page_id
                    and re.fullmatch(r'[a-f0-9]{32}', nonce) and nonce not in self.setup_reads
                    and not cap['complete'] and type(target) is bool
                    and len(self.setup_reads) < 8 * len(SETUP_CANCEL_SPECS[self.case_id]),
                    'ONE_BOUNDED_PREREGISTERED_SETUP_REQUEST')
            prior = [row for row in self.setup_reads.values() if row['contract_id'] == contract_id]
            require(len(prior) < 8 and (not target or not prior), 'ONLY_FIRST_READ_IS_CANCEL_TARGET')
            self.setup_reads[nonce] = {'sequence': len(self.setup_reads), 'contract_id': contract_id,
                'nonce_sha256': fingerprint(nonce), 'client_request_sequence': client_sequence,
                'request_identity_sha256': fingerprint((contract_id, page_id, client_sequence,
                                                        'GET', '/api/cloud/setup-status')),
                'page_id': page_id, 'target': target, 'request_started_at': started_at,
                'registered_at': time.monotonic(), 'request_session_context_sha256':
                    fingerprint(headers['x-ss-local-session']) if headers.get('x-ss-local-session') else None,
                'registered_service_context_sha256': context, 'server_started_at': None,
                'handler_completed_at': None, 'service_cloud_locks_released': False,
                'status': None, 'mime': None, 'bytes': None, 'reply_sha256': None,
                'original_headers_match': False, 'wire_outcome': None, 'wire_finished_at': None,
                'security_headers': {}, '_headers': dict(headers), '_done': threading.Event(),
                '_release': threading.Event()}

    def begin_setup_read(self, nonce, headers):
        context = self.session_hash()
        with self.setup_lock:
            row = self.setup_reads.get(nonce)
            require(row is not None and row['server_started_at'] is None, 'ONE_EXACT_REAL_SETUP_SCOPE')
            cap = self._setup_contract_by_id(row['contract_id'])
            require(cap is self.setup_contract and not cap['complete'], 'NO_STALE_SETUP_READ_SCOPE')
            self._setup_headers(row['_headers'], headers)
            row.update(server_started_at=time.monotonic(), original_headers_match=True,
                       server_service_context_sha256=context)
            if row['target']:
                require(context == cap['old_service_context_sha256'],
                        'TARGET_READ_PRECEDES_NATIVE_AUTH_CONTEXT_CHANGE')
            return row

    def complete_setup_read(self, row, content, status, mime, service):
        require(type(content) is bytes and 0 < len(content) <= 131072 and status == 200
                and mime == 'application/json', 'ORIGINAL_COMPLETED_SETUP_JSON_200')
        body = json.loads(content.decode('utf-8'))
        require(type(body) is dict and type(body.get('profile')) is dict
                and body['profile'].get('profileMode') == 'hosted', 'REAL_HOSTED_SETUP_REPLY')
        for lock in (service.lock, service.cloud.lock):
            require(callable(getattr(lock, '_is_owned', None)) and not lock._is_owned(),
                    'SETUP_HANDLER_RELEASED_ALL_SERVICE_CLOUD_LOCKS')
        with self.setup_lock:
            cap = self._setup_contract_by_id(row['contract_id'])
            require(cap is self.setup_contract and not cap['complete']
                    and row['handler_completed_at'] is None, 'SETUP_HANDLER_COMPLETES_ONCE')
            row.update(handler_completed_at=time.monotonic(), service_cloud_locks_released=True,
                       status=status, mime=mime, bytes=len(content),
                       reply_sha256=hashlib.sha256(content).hexdigest())
            if row['target']:
                cap['_target_ready'].set()
        if row['target']:
            deadline = time.monotonic() + MAX_HOLD_SECONDS
            while not row['_release'].wait(.05):
                require(not self._cancel.is_set() and time.monotonic() < deadline,
                        'OWNED_SETUP_REPLY_GATE_DEADLINE')
            require(cap['case_released'] and not cap['cleanup_released'],
                    'SETUP_REPLY_RELEASED_BY_CASE_ONLY')

    def bind_setup_admission(self, nonce, request_sequence, page_id, headers, data):
        require(type(data) is dict, 'REAL_PARSED_ADMISSION_OBJECT')
        auth_context_value(data.get('expectedContext'))
        with self.setup_lock:
            cap = self.setup_contract
            require(cap is not None and nonce == cap['_nonce'] and cap['page_id'] == page_id
                    and not cap['complete'] and cap['_admission_bound'] is None
                    and type(data) is dict and set(data) == {'intentId', 'kind', 'expectedContext'}
                    and data['kind'] == cap['auth_route'].rsplit('/', 1)[1]
                    and data['expectedContext'] == cap['_old_auth_context']
                    and type(data['intentId']) is str
                    and str(uuid.UUID(data['intentId'])) == data['intentId']
                    and data['intentId'] != cap['_old_auth_context']['intentId'],
                    'EXACT_PREREGISTERED_NATIVE_ADMISSION_BODY_AND_OLD_OWNER')
            cap['_admission_bound'] = {'headers': dict(headers), 'body_hash': fingerprint(data),
                                       'intent_id': data['intentId']}
            cap.update(admission_request_sequence=request_sequence,
                admission_request_identity_sha256=fingerprint((
                    cap['id'], page_id, request_sequence, 'POST', '/api/cloud/auth-intents')),
                admission_body_sha256=fingerprint(data),
                admission_registered_at=time.monotonic())

    def wait_setup_before_admission(self, nonce, headers):
        with self.setup_lock:
            cap = self.setup_contract
            require(cap is not None and nonce == cap['_nonce'] and cap['_admission_bound'] is not None,
                    'EXACT_BOUND_ADMISSION_BEFORE_LOCAL_CLEAR')
            self._setup_headers(cap['_admission_bound']['headers'], headers)
            cap['admission_original_headers_match'] = True
            cap['admission_wait_started_at'] = time.monotonic()
        for lock in (self.service.lock, self.service.cloud.lock):
            require(callable(getattr(lock, '_is_owned', None)) and not lock._is_owned(),
                    'ADMISSION_SCHEDULING_WAIT_OUTSIDE_ALL_APP_LOCKS')
        deadline = time.monotonic() + MAX_HOLD_SECONDS
        while not cap['_target_ready'].wait(.05):
            require(not self._cancel.is_set() and time.monotonic() < deadline,
                    'REAL_SETUP_COMPLETION_BEFORE_NATIVE_ADMISSION_DEADLINE')
        require(self.session_hash() == cap['old_service_context_sha256']
                and self.service.cloud.auth_context() == cap['_old_auth_context'],
                'OLD_REAL_DURABLE_CONTEXT_UNCHANGED_BEFORE_ADMISSION')
        with self.setup_lock:
            require(not cap['admission_wait_outside_locks'], 'ADMISSION_GATE_SCHEDULED_ONCE')
            cap.update(admission_wait_outside_locks=True, admission_old_context_verified=True,
                       admission_wait_finished_at=time.monotonic())

    def begin_setup_admission_handler(self, nonce, handler):
        require(getattr(self._setup_admission_local, 'scope', None) is None
                and handler.command == 'POST' and handler.path == '/api/cloud/auth-intents'
                and handler.headers.get('X-SS-Fixture-Setup-Read') == nonce,
                'ONE_EXACT_OWNED_ORIGINAL_DO_POST_ADMISSION_SCOPE')
        with self.setup_lock:
            cap = self.setup_contract
            require(cap is not None and nonce == cap['_nonce'] and cap['admission_wait_outside_locks']
                    and not cap['complete'] and cap['admission_dispatches'] == 0,
                    'PREREGISTERED_ADMISSION_HANDLER_AFTER_OLD_CONTEXT_WAIT')
            scope = {'nonce': nonce, 'handler': handler, 'service': handler.server.station,
                     'thread': threading.get_ident(), 'contract_id': cap['id']}
            cap['admission_http_scope_started_at'] = time.monotonic()
            self._setup_admission_local.scope = scope
            return scope

    def finish_setup_admission_handler(self, scope):
        require(getattr(self._setup_admission_local, 'scope', None) is scope
                and scope['thread'] == threading.get_ident(),
                'SAME_ORIGINAL_ADMISSION_HANDLER_SCOPE_FINISH')
        try:
            with self.setup_lock:
                cap = self.setup_contract
                require(cap is not None and cap['id'] == scope['contract_id']
                        and cap['admission_dispatches'] == 1 and cap['admission_real_handler_invoked']
                        and cap['admission_reply_delivered'],
                        'REAL_DIRECT_ADMISSION_HANDLER_AND_DELIVERY_FINISHED')
                cap['admission_http_scope_finished_at'] = time.monotonic()
                cap['_admission_done'].set()
        finally:
            self._setup_admission_local.scope = None

    def dispatch_setup_admission(self, nonce, data):
        with self.setup_lock:
            cap = self.setup_contract
            scope = getattr(self._setup_admission_local, 'scope', None)
            require(cap is not None and scope is not None and scope['nonce'] == nonce
                    and scope['contract_id'] == cap['id'] and scope['thread'] == threading.get_ident()
                    and scope['handler'].command == 'POST'
                    and scope['handler'].path == '/api/cloud/auth-intents'
                    and cap is not None and nonce == cap['_nonce'] and cap['admission_wait_outside_locks']
                    and cap['admission_dispatches'] == 0
                    and fingerprint(data) == cap['_admission_bound']['body_hash'],
                    'BOUND_NATIVE_ADMISSION_BODY_AND_ONE_REAL_DISPATCH')
            cap.update(admission_dispatches=1, admission_body_verified=True,
                       admission_real_handler_invoked=True, admission_dispatch_started_at=time.monotonic())

    def setup_admission_reply(self, nonce, content, status, delivered):
        require(type(content) is bytes and 0 < len(content) <= 4096, 'BOUNDED_REAL_ADMISSION_REPLY')
        body = json.loads(content.decode('utf-8'))
        require(type(body) is dict and set(body) == {'authContext', 'authReceipt'},
                'ONLY_REAL_PUBLIC_ADMISSION_CONTEXT_AND_RECEIPT')
        context = auth_context_value(body['authContext'])
        receipt = auth_receipt_value(body['authReceipt'], context)
        actual_owner, actual_saved = self.service.cloud.auth_context(), self.session_hash()
        with self.setup_lock:
            cap = self.setup_contract
            require(cap is not None and nonce == cap['_nonce'] and cap['admission_dispatches'] == 1
                    and not cap['admission_reply_delivered'] and status == 200 and delivered is True
                    and context['phase'] == 'ADMITTED' and not context['settled']
                    and context['installationId'] == cap['_old_auth_context']['installationId']
                    and context['generation'] == cap['_old_auth_context']['generation'] + 1
                    and context['intentId'] == cap['_admission_bound']['intent_id']
                    and actual_owner == context and actual_saved is None,
                    'ACTUAL_DURABLE_ADMISSION_RECEIPT_AND_LOCAL_CLEAR')
            cap['_admission_receipt'] = copy.deepcopy(receipt)
            cap['_admitted_context'] = copy.deepcopy(context)
            cap.update(admission_reply_sha256=hashlib.sha256(content).hexdigest(),
                admission_context_sha256=fingerprint(context), admission_receipt_sha256=fingerprint(receipt),
                admission_reply_delivered=True, admission_status=status,
                admission_local_session_cleared=True, admission_reply_finished_at=time.monotonic())
            # The handler-finally witness releases the waiter after do_POST returns.

    def bind_setup_auth(self, nonce, request_sequence, page_id, headers, data):
        cap = self.setup_contract
        require(cap is not None and nonce == cap['_nonce'], 'SAME_PREREGISTERED_ADMISSION_CONTRACT')
        deadline = time.monotonic() + MAX_HOLD_SECONDS
        while not cap['_admission_done'].wait(.05):
            require(not self._cancel.is_set() and time.monotonic() < deadline,
                    'ACTUAL_ADMISSION_DELIVERY_WITNESS_BEFORE_ORIGINAL_MUTATION')
        with self.setup_lock:
            cap = self.setup_contract
            require(cap is not None and nonce == cap['_nonce'] and cap['page_id'] == page_id
                    and not cap['complete'] and cap['_auth_bound'] is None and type(data) is dict
                    and cap['admission_reply_delivered']
                    and data.get('authReceipt') == cap['_admission_receipt'],
                    'ONE_PREREGISTERED_EXACT_NATIVE_AUTH_REQUEST')
            auth_receipt_value(data['authReceipt'], cap['_admitted_context'])
            if cap['auth_route'] == '/api/cloud/login':
                email = 'mfa-manager@example.invalid' if self.case_id == 'ASUI01' else 'manager@example.invalid'
                require(data == {'storeSlug': 'fictional-store', 'email': email, 'password': STAFF_PASSWORD,
                                 'authReceipt': cap['_admission_receipt']},
                        'EXACT_FICTIONAL_NATIVE_SIGNIN_BODY')
            else:
                require('authReceipt' in data and set(data) <= {'sessionId', 'challengeId', 'authReceipt'}
                        and data.get('sessionId') == cap['_old_session_id']
                        and data.get('challengeId') in (None, ''), 'EXACT_OWNED_NATIVE_SIGNOUT_BODY')
            cap['_auth_bound'] = {'sequence': request_sequence, 'headers': dict(headers),
                                  'body_hash': fingerprint(data)}
            cap['auth_request_sequence'] = request_sequence
            cap['auth_request_identity_sha256'] = fingerprint((
                cap['id'], page_id, request_sequence, 'POST', cap['auth_route']))
            cap['auth_registered_at'] = time.monotonic()

    def wait_setup_before_auth(self, nonce, headers):
        with self.setup_lock:
            cap = self.setup_contract
            require(cap is not None and nonce == cap['_nonce'] and cap['_auth_bound'] is not None,
                    'EXACT_BOUND_AUTH_REQUEST_BEFORE_DISPATCH')
            self._setup_headers(cap['_auth_bound']['headers'], headers)
            cap['auth_original_headers_match'] = True
            cap['auth_wait_started_at'] = time.monotonic()
        for lock in (self.service.lock, self.service.cloud.lock):
            require(callable(getattr(lock, '_is_owned', None)) and not lock._is_owned(),
                    'AUTH_SCHEDULING_WAIT_OUTSIDE_ALL_APP_LOCKS')
        deadline = time.monotonic() + MAX_HOLD_SECONDS
        while not cap['_target_ready'].wait(.05):
            require(not self._cancel.is_set() and time.monotonic() < deadline,
                    'REAL_SETUP_COMPLETION_BEFORE_NATIVE_AUTH_DEADLINE')
        require(cap['admission_old_context_verified'] and cap['admission_reply_delivered']
                and self.service.cloud.auth_context() == cap['_admitted_context']
                and self.session_hash() is None,
                'REAL_ADMITTED_OWNER_STILL_CURRENT_BEFORE_ORIGINAL_AUTH_DISPATCH')
        with self.setup_lock:
            require(not cap['auth_wait_outside_locks'], 'AUTH_GATE_SCHEDULED_ONCE')
            cap['auth_wait_outside_locks'] = True
            cap['auth_wait_finished_at'] = time.monotonic()

    def dispatch_setup_auth(self, nonce, data):
        with self.setup_lock:
            cap = self.setup_contract
            require(cap is not None and nonce == cap['_nonce'] and cap['auth_wait_outside_locks']
                    and cap['auth_dispatches'] == 0
                    and fingerprint(data) == cap['_auth_bound']['body_hash'],
                    'BOUND_NATIVE_AUTH_BODY_AND_ONE_REAL_DISPATCH')
            cap['auth_dispatches'] = 1
            cap['auth_body_verified'] = True
            cap['auth_dispatch_started_at'] = time.monotonic()

    def setup_auth_reply(self, nonce, content, status, delivered):
        body = json.loads(content.decode('utf-8'))
        context = auth_context_value(body.get('authContext'))
        with self.setup_lock:
            cap = self.setup_contract
            require(cap is not None and nonce == cap['_nonce'] and cap['auth_dispatches'] == 1
                    and cap['auth_status'] is None and status == 200 and delivered is True
                    and context['settled'] and all(context[k] == cap['_admitted_context'][k]
                        for k in ('installationId', 'generation', 'intentId')),
                    'ORIGINAL_NATIVE_AUTH_REPLY_FINISHES_200_WITH_ADMITTED_OWNER')
            cap['auth_reply_context_sha256'] = fingerprint(context)
            cap['auth_receipt_sha256'] = fingerprint(cap['_admission_receipt'])
            cap.update(auth_status=status, auth_reply_sha256=hashlib.sha256(content).hexdigest(),
                       auth_reply_delivered=True, auth_reply_finished_at=time.monotonic())

    def release_setup_reply(self, contract_id, terminal_at):
        with self.setup_lock:
            cap = self.setup_contract
            rows = [r for r in self.setup_reads.values() if r['target'] and r['contract_id'] == contract_id]
            require(cap is not None and cap['id'] == contract_id and len(rows) == 1
                    and cap['auth_reply_delivered'] and not cap['case_released'],
                    'ONE_CASE_RELEASE_AFTER_REAL_AUTH_AND_CLIENT_CANCEL')
            cap.update(case_released=True, client_cancel_observed_at=terminal_at,
                       case_released_at=time.monotonic())
            rows[0]['_release'].set()

    def setup_evidence(self):
        with self.setup_lock:
            clean = lambda value: {k: copy.deepcopy(v) for k, v in value.items() if not k.startswith('_')}
            return {'contracts': [clean(cap) for cap in self.setup_contracts],
                    'reads': [clean(row) for row in self.setup_reads.values()]}

    def record_server_error(self, code, error):
        require(code in ('HTTP_REQUEST_EXCEPTION', 'HTTP_THREAD_EXCEPTION',
                         'HTTP_SERVER_LOOP_EXCEPTION'), 'FIXED_SERVER_ERROR_CODE')
        row = {'code': code, 'error_type': error_type(error)}
        with self._lock:
            self.server_error_count = min(MAX_COUNTER, self.server_error_count + 1)
            if len(self.server_errors) < MAX_LEDGER_ROWS:
                self.server_errors.append(row)
            else:
                self.server_error_overflow_count = min(MAX_COUNTER, self.server_error_overflow_count + 1)
                if self.first_server_error_overflow is None:
                    self.first_server_error_overflow = row

    def record_label_route_failure(self, error):
        # Optional finite diagnostics for this fictional route only. Never read
        # exception text/args, frame locals/globals, request data or raw paths.
        name = type(error).__name__
        row = {'stage': 'POST_LABEL_DISPATCH',
               'error_type': name if name in LABEL_ROUTE_FAILURE_TYPES else 'OtherException',
               'owned_frames': []}
        if isinstance(error, ImportError):
            missing = error.name
            if type(missing) is str and missing in LABEL_ROUTE_MISSING_MODULES:
                row['missing_module'] = missing
        root = Path(__file__).resolve().parents[1]
        owned = {str(root / (module + '.py')): module for module in LABEL_ROUTE_OWNED_MODULES}
        owned[str(root / 'tools/desktop_label_browser_platform_runtime.py')] = 'desktop_label_browser_platform_runtime'
        trace, visited = error.__traceback__, 0
        while trace is not None and visited < 64:
            code = trace.tb_frame.f_code
            module = owned.get(code.co_filename)
            function, line = code.co_name, trace.tb_lineno
            if (module is not None and type(function) is str
                    and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,79}', function)
                    and type(line) is int and 1 <= line <= 1000000):
                if len(row['owned_frames']) == 8:
                    row['owned_frames'].pop(0)
                row['owned_frames'].append({'module': module, 'function': function, 'line': line})
            trace, visited = trace.tb_next, visited + 1
        with self._lock:
            if len(self.label_route_failures) < MAX_LABEL_ROUTE_DIAGNOSTICS:
                self.label_route_failures.append(row)

    def evidence(self):
        with self._lock:
            result = copy.deepcopy({'responses': self.responses,
                'response_overflow': self.response_overflow, 'server_errors': self.server_errors,
                'server_error_count': self.server_error_count,
                'server_error_overflow_count': self.server_error_overflow_count,
                'first_server_error_overflow': self.first_server_error_overflow,
                'active_threads': len(self._active), 'pending_threads': self._pending,
                'cleanup_complete': self.cleanup_complete})
            if self.label_route_failures:
                result['label_route_failures'] = copy.deepcopy(self.label_route_failures)
        result['server_thread_alive'] = bool(self.thread and self.thread.is_alive())
        result['broker'] = self.broker.evidence() if hasattr(self, 'broker') else None
        result['setup_cancellation'] = self.setup_evidence()
        return result

    def __enter__(self):
        # Imports occur only in a separately admitted Linux process, after the
        # complete native/dependency preflight. No required import substitutes.
        import test_station_label_publication as service_tests
        import roca_to_square as core
        from station_label_publication import OrdinaryLabels
        import station_receiving_label_worker as worker
        from station_server import make_handler
        self.core = core
        require(Path(core.APP_DIR).resolve() == Path(__file__).resolve().parents[1]
                and Path(core.HTML_APP_FILE).resolve() == Path(__file__).resolve().parents[1] / 'roca_square_label_app.html',
                'ACTUAL_SELECTED_DESKTOP_HTML_REQUIRED')
        try:
            self.seed = service_tests.OrdinaryReceiptLabelPublicationTests(
                'test_csv_receipt_actual_pair_exact_skus_and_restart_same_job')
            self.seed.setUp()
            self.service = self.seed.service
            name = 'Fictional A' if self.case_id == 'DUI01' else 'Fictional B'
            source = self.seed.fixture.receipt('Name,Game,Price,Quantity\n' + name + ',Magic,3.13,3\n')
            self.receipt = self.seed.received(source)
            self.ident = self.receipt['id']
            self.output = Path(core.OUTPUT_DIR)
            self.remote = self.seed.fixture.remote
            self.stock_baseline = self.remote.stock_calls
            self.before_cards = fingerprint(self.receipt['cards'])
            if self.case_id == 'ASUI01':
                from test_station_mfa import MfaFixtureTransport
                old_owner = self.service.cloud.auth_context()
                admission = self.service.cloud.admit_auth({'intentId': str(uuid.uuid4()),
                    'kind': 'logout', 'expectedContext': old_owner})
                self.service.cloud.logout(expected_session_id=old_owner['sessionId'],
                                          auth_receipt=admission['authReceipt'])
                self.mfa_remote = MfaFixtureTransport()
                self.broker = AuthSetupBroker(self.remote, self.receipt, self.case_id, self.mfa_remote)
            elif self.case_id == 'ASUI02':
                self.broker = AuthSetupBroker(self.remote, self.receipt, self.case_id)
            else:
                self.broker = ReadOnlyBroker(self.remote, self.receipt)
            self.service.cloud.transport = self.broker
            if self.case_id in ('ASUI01', 'ASUI02'):
                self.financial_before = self.financial_hash()
            self.service.auth.set_password(DEVICE_PASSWORD)
            self.expected = self.seed.expected
            self.label_path = '/api/receipts/' + self.ident + '/labels'
            from station_cloud import CloudClient
            actual_pair, actual_run, actual_admit = OrdinaryLabels._pair, worker.run_pair, CloudClient.admit_auth
            owner = self

            def observed_pair(instance, job, *, staged=False):
                result = actual_pair(instance, job, staged=staged)
                if (instance.service is owner.service and not staged and job['state'] == 'published'
                        and owner.hold is not None and owner.hold.kind == 'pair_read' and not owner.hold.used):
                    owner.hold.enter(owner.durable())
                return result

            def observed_run(*args, **kwargs):
                owner.render_calls += 1
                require(kwargs.get('cancel_event') is None, 'FOREIGN_WORKER_CANCELLATION_CONTEXT')
                kwargs['cancel_event'] = owner._cancel
                require(callable(MANAGED_WORKER_ADAPTER), 'REVIEWED_MANAGED_WORKER_ADAPTER_REQUIRED')
                return MANAGED_WORKER_ADAPTER(owner, actual_run, args, kwargs)

            def observed_admit(client, data):
                scope = getattr(owner._setup_admission_local, 'scope', None)
                if scope is not None:
                    require(scope['service'].cloud is client
                            and scope['handler'].server.station is scope['service']
                            and scope['thread'] == threading.get_ident(),
                            'ACTUAL_ADMISSION_METHOD_BELONGS_TO_EXACT_HTTP_HANDLER_CLIENT')
                    owner.dispatch_setup_admission(scope['nonce'], data)
                # The original real method receives the original parsed object.
                # Outside the exact owned HTTP scope this observer records nothing.
                return actual_admit(client, data)

            for item in (patch.object(OrdinaryLabels, '_pair', new=observed_pair),
                         patch.object(worker, 'run_pair', new=observed_run),
                         patch.object(CloudClient, 'admit_auth', new=observed_admit)):
                self._patches.append(item)
                item.start()
            base = make_handler(core)

            class ObservedHandler(base):
                def send_header(self, keyword, value):
                    row = getattr(self, '_setup_read_scope', None)
                    if row is not None:
                        checks = {'cache-control': ('no_store', value == 'no-store'),
                            'x-content-type-options': ('nosniff', value == 'nosniff'),
                            'x-frame-options': ('frame_deny', value == 'DENY'),
                            'referrer-policy': ('referrer_none', value == 'no-referrer'),
                            'content-security-policy': ('self_csp',
                                value.startswith("default-src 'self';") and "script-src 'self';" in value)}
                        if keyword.lower() in checks:
                            name, matched = checks[keyword.lower()]
                            row['security_headers'][name] = matched
                    return super().send_header(keyword, value)

                def do_GET(self):
                    self._setup_auth_nonce = None
                    nonce = self.headers.get('X-SS-Fixture-Setup-Read')
                    if nonce is not None:
                        require(self.path == '/api/cloud/setup-status' and self.command == 'GET',
                                'SETUP_NONCE_IS_ONLY_ONE_EXACT_READ_ROUTE')
                        row = owner.begin_setup_read(nonce, self.headers)
                        self._setup_read_scope, self._setup_delivery = row, None
                        self._setup_read_capture = True
                        service = self.server.station
                        try:
                            super().do_GET()
                            self._setup_read_capture = False
                            require(self._setup_delivery is not None, 'ONE_ORIGINAL_SETUP_HANDLER_REPLY')
                            content, status, mime, cookie, disposition = self._setup_delivery
                            owner.complete_setup_read(row, content, status, mime, service)
                            delivered = self.send_bytes(content, status, mime, cookie=cookie, disposition=disposition)
                            require(delivered is True or row['target'] and delivered is False,
                                    'NO_UNOWNED_SETUP_WIRE_FAILURE')
                            with owner.setup_lock:
                                require(set(row['security_headers']) == {
                                    'no_store', 'nosniff', 'frame_deny', 'referrer_none', 'self_csp'}
                                    and all(row['security_headers'].values()), 'REAL_SETUP_WIRE_SECURITY_HEADERS')
                                row['wire_outcome'] = 'sent' if delivered else 'client_closed'
                                row['wire_finished_at'] = time.monotonic()
                            return delivered
                        finally:
                            self._setup_read_capture = False
                            self._setup_read_scope, self._setup_delivery = None, None
                            row['_done'].set()
                    if owner.case_id != 'ASUI02' or self.command != 'GET' or self.path != '/api/cloud/setup-status':
                        return super().do_GET()
                    sequence = owner.broker.begin_setup(self.headers.get('X-SS-Local-Session', ''))
                    try:
                        return super().do_GET()
                    finally:
                        owner.broker.end_setup(sequence)

                def do_POST(self):
                    self._setup_auth_nonce = self._setup_admission_nonce = None
                    nonce = self.headers.get('X-SS-Fixture-Setup-Read')
                    if nonce is not None:
                        cap = owner.setup_contract
                        require(cap is not None and self.command == 'POST'
                                and self.path in ('/api/cloud/auth-intents', cap['auth_route']),
                                'SETUP_NONCE_IS_ONLY_BOUND_ADMISSION_OR_ORIGINAL_AUTH_REQUEST')
                        if self.path == '/api/cloud/auth-intents':
                            owner.wait_setup_before_admission(nonce, self.headers)
                            self._setup_admission_nonce = nonce
                        else:
                            owner.wait_setup_before_auth(nonce, self.headers)
                            self._setup_auth_nonce = nonce
                    scope = None
                    try:
                        if self._setup_admission_nonce is not None:
                            scope = owner.begin_setup_admission_handler(self._setup_admission_nonce, self)
                        return super().do_POST()
                    finally:
                        if scope is not None:
                            owner.finish_setup_admission_handler(scope)

                def dispatch_post(self, data):
                    nonce = getattr(self, '_setup_auth_nonce', None)
                    if nonce is not None:
                        owner.dispatch_setup_auth(nonce, data)
                    if self.command != 'POST' or self.path != owner.label_path:
                        return super().dispatch_post(data)
                    try:
                        return super().dispatch_post(data)
                    except Exception as error:
                        try:
                            owner.record_label_route_failure(error)
                        except Exception:
                            # Optional bookkeeping must not replace the real
                            # exception or the production handler's original500.
                            pass
                        raise

                def send_json(self, data, status=200, cookie=None):
                    if (self.command == 'POST' and self.path == owner.label_path and status == 200
                            and owner.hold is not None and owner.hold.kind == 'completed_reply' and not owner.hold.used):
                        require(type(data) is dict and type(data.get('receipt')) is dict,
                                'REAL_LABEL_RESPONSE_REQUIRED')
                        require(fingerprint(data['receipt']) == fingerprint(owner.current()),
                                'LABEL_REPLY_NOT_CURRENT_AT_SERVER_COMPLETION')
                        owner.hold.enter(owner.durable())
                    # No route fulfillment, modified status/body or skipped gate.
                    return super().send_json(data, status, cookie)

                def send_bytes(self, content, status=200, content_type='application/octet-stream', *, cookie=None, disposition=None):
                    if getattr(self, '_setup_read_capture', False):
                        require(self._setup_delivery is None and type(content) is bytes
                                and len(content) <= 131072, 'ONE_REAL_BOUNDED_SETUP_DELIVERY')
                        self._setup_delivery = (content, status, content_type, cookie, disposition)
                        return True
                    route = owner.route(self.path)
                    if (self.command == 'GET' and status == 200
                            and route == '/api/receipt-label-publications/{receipt}/{job}/pdf'
                            and owner.hold is not None and owner.hold.kind == 'completed_download'
                            and not owner.hold.used):
                        # The real handler has finished authorization and read its
                        # real file. Hold only delivery; never substitute a response.
                        pair = owner.durable()
                        expected = pair['files']['pdf']
                        require(type(content) is bytes and content_type == 'application/pdf'
                                and len(content) == expected['bytes']
                                and hashlib.sha256(content).hexdigest() == expected['sha256'],
                                'REAL_AUTHORIZED_DOWNLOAD_BYTES_REQUIRED')
                        observation = dict(pair, completed_download={
                            'status': status, 'kind': 'pdf', 'bytes': len(content),
                            'sha256': expected['sha256'], 'content_type': content_type})
                        owner.hold.enter(observation)
                    with owner._lock:
                        if len(owner.responses) >= MAX_LEDGER_ROWS:
                            owner.response_overflow = True
                            raise FixtureFailure('SERVER_LEDGER_LIMIT')
                        observation = {'method': self.command, 'route': route,
                                       'status': status, 'bytes': len(content)}
                        if owner.case_id == 'ASUI02' and self.command == 'GET' and self.path == '/api/cloud/setup-status':
                            observation['setup_request_sequence'] = owner.broker.setup_response(status)
                        scope = getattr(self, '_setup_read_scope', None)
                        if scope is not None:
                            observation['setup_request_sequence'] = scope['sequence']
                            observation['setup_nonce_sha256'] = scope['nonce_sha256']
                        owner.responses.append(observation)
                    delivered = super().send_bytes(content, status, content_type, cookie=cookie, disposition=disposition)
                    admission_nonce = getattr(self, '_setup_admission_nonce', None)
                    if admission_nonce is not None:
                        owner.setup_admission_reply(admission_nonce, content, status, delivered)
                        self._setup_admission_nonce = None
                    nonce = getattr(self, '_setup_auth_nonce', None)
                    if nonce is not None:
                        owner.setup_auth_reply(nonce, content, status, delivered)
                        self._setup_auth_nonce = None
                    return delivered

            class ObservedServer(ThreadingHTTPServer):
                def process_request(self, request, client_address):
                    # Account for the interval between Thread.start and the new
                    # thread entering process_request_thread, too.
                    with owner._lock:
                        owner._pending += 1
                    try:
                        return super().process_request(request, client_address)
                    except BaseException:
                        with owner._lock:
                            owner._pending -= 1
                        raise

                def handle_error(self, request, client_address):
                    # BaseServer's raw traceback/stderr path is replaced by a
                    # bounded typed failure. No error becomes an accepted reply.
                    owner.record_server_error('HTTP_REQUEST_EXCEPTION', sys.exc_info()[1])

                def process_request_thread(self, request, client_address):
                    # Include handle_error and shutdown_request in the active
                    # interval: Handler.handle's finally is too early to quiesce.
                    with owner._lock:
                        owner._pending -= 1
                        owner._active.add(threading.get_ident())
                    try:
                        try:
                            return super().process_request_thread(request, client_address)
                        except BaseException as error:
                            owner.record_server_error('HTTP_THREAD_EXCEPTION', error)
                    finally:
                        with owner._lock:
                            owner._active.discard(threading.get_ident())

            def serve():
                try:
                    owner.server.serve_forever(poll_interval=0.01)
                except BaseException as error:
                    owner.record_server_error('HTTP_SERVER_LOOP_EXCEPTION', error)

            self.server = ObservedServer(('127.0.0.1', 0), ObservedHandler)
            self.server.station = self.service
            self.origin = 'http://127.0.0.1:' + str(self.server.server_port)
            self.thread = threading.Thread(target=serve, daemon=True)
            self.thread.start()
            return self
        except BaseException:
            self.close()
            raise

    def route(self, url):
        path = urlsplit(url).path
        if path == self.label_path:
            return '/api/receipts/{receipt}/labels'
        if path == '/api/receipts/' + self.ident:
            return '/api/receipts/{receipt}'
        if path == '/api/receipts/' + self.ident + '/pricing':
            return '/api/receipts/{receipt}/pricing'
        if re.fullmatch(r'/api/receipt-label-publications/' + re.escape(self.ident) + r'/[a-f0-9-]{36}/(?:pdf|zpl)', path):
            return '/api/receipt-label-publications/{receipt}/{job}/' + path.rsplit('/', 1)[1]
        return path

    def arm(self, kind):
        require(self.hold is None, 'ONE_HOLD_PER_CASE')
        self.hold = ReplyHold(kind)
        return self.hold

    def probe_assets(self, paths, source_pins):
        """Real local HTTP for the complete source asset closure, not mock UI.

        Some dynamic CSS is mounted only by another receipt family. Probe those
        real routes separately rather than claiming the native flow loaded them.
        """
        require(not self.asset_probe and len(paths) == 28, 'ONE_EXACT_ASSET_PROBE')
        for path in sorted(paths):
            connection = HTTPConnection('127.0.0.1', self.server.server_port, timeout=10)
            try:
                connection.request('GET', path, headers={'Origin': self.origin})
                response = connection.getresponse()
                data = response.read(4 * 1024 * 1024 + 1)
                expected = source_pins[path.lstrip('/')]
                hashed = hashlib.sha256(data).hexdigest()
                mime = (response.getheader('Content-Type') or '').split(';', 1)[0].lower()
                self.asset_probe.append({'route': path, 'status': response.status,
                                         'bytes': len(data), 'sha256': hashed, 'mime': mime})
                require(response.status == 200 and response.getheader('Cache-Control') == 'no-store'
                        and response.getheader('X-Content-Type-Options') == 'nosniff', 'REAL_STATIC_ROUTE_SECURITY')
                require(len(data) == expected['bytes'] and hashed == expected['sha256'], 'REAL_STATIC28_HTTP_DISK_EQUAL')
                require(mime in asset_mimes(path), 'REAL_STATIC28_MIME_REQUIRED')
            finally:
                connection.close()
        for purpose, headers in (
            ('negative_origin', {'Origin': 'https://unowned.invalid'}),
            ('negative_host', {'Origin': self.origin, 'Host': 'unowned.invalid'})):
            connection = HTTPConnection('127.0.0.1', self.server.server_port, timeout=10)
            try:
                connection.request('GET', '/api/version', headers=headers)
                response = connection.getresponse()
                raw = response.read(4097)
                self.origin_probe.append({'purpose': purpose, 'route': '/api/version',
                                          'status': response.status, 'bytes': len(raw)})
                require(response.status == 403 and len(raw) <= 4096, 'REAL_LOOPBACK_ORIGIN_HOST_DENIAL')
            finally:
                connection.close()

    def current(self):
        return self.service.store.receipt(self.ident)

    def session_hash(self):
        saved = self.service.cloud._saved()
        return fingerprint(saved['session_id']) if saved else None

    def financial_hash(self):
        value = {'base_customers': self.remote.customers, 'base_entries': self.remote.entries}
        if self.case_id == 'ASUI01':
            value.update(mfa_customers=self.mfa_remote.customers, mfa_entries=self.mfa_remote.entries)
        return fingerprint(value)

    def arm_setup_failure(self):
        require(self.case_id == 'ASUI02', 'SETUP_FAULT_CASE_REQUIRED')
        with self.service.cloud.lock:
            self.broker.arm_setup_failure(self.service.cloud._saved())

    def auth_setup_evidence(self):
        require(self.case_id in ('ASUI01', 'ASUI02'), 'AUTH_SETUP_EVIDENCE_CASE_REQUIRED')
        with self.service.cloud.lock:
            saved = self.service.cloud._saved()
            result = copy.deepcopy(self.broker.evidence()['auth_setup'])
            result.update(session_context_sha256=self.session_hash(),
                          saved_mfa_authenticated=bool(saved and saved.get('mfa_authenticated')),
                          financial_unchanged=self.financial_hash() == self.financial_before)
        return result

    def remote_role(self, role):
        require(role in ('manager', 'cashier'), 'UNKNOWN_OWNED_ROLE')
        saved = self.service.cloud._saved()
        self.remote.sessions[saved['token']]['role'] = role

    def source_state(self, state):
        require(state in ('received', 'outcome_unknown'), 'UNKNOWN_OWNED_SOURCE_STATE')
        self.remote.receivings[('fictional-store', self.receipt['hosted_receive']['receiving_id'])]['state'] = state

    def durable(self):
        current = self.current()
        jobs = current.get('label_jobs', {})
        require(len(jobs) <= 1, 'DUPLICATE_LABEL_JOB')
        require(fingerprint(current['cards']) == self.before_cards, 'ORIGINAL_CARDS_CHANGED')
        require(self.remote.stock_calls == self.stock_baseline, 'PROVIDER_STOCK_CHANGED')
        broker = self.broker.evidence()
        require(not broker['blocked'] and not broker['overflow_count'], 'BROKER_CALL_DENIED_OR_OVERFLOW')
        with self.service.store.db() as db:
            count = db.execute("SELECT count(*) FROM events WHERE receipt_id=? AND kind='ordinary_labels_published'", (self.ident,)).fetchone()[0]
        if not jobs:
            return {'jobs': 0, 'published_events': count, 'renders': self.render_calls,
                    'cards_sha256': self.before_cards, 'stock_calls_unchanged': True}
        job_id, job = next(iter(jobs.items()))
        require(job['state'] == 'published', 'DURABLE_PUBLISHED_PAIR_REQUIRED')
        require(count == 1 and self.render_calls == 1, 'PAIR_MUST_PUBLISH_AND_RENDER_ONCE')
        files = {}
        for kind in ('pdf', 'zpl'):
            name = job['files'][kind]
            require(name == 'ss-receipt-label-' + job_id + '.' + kind, 'UNEXPECTED_PAIR_NAME')
            path = self.output / name
            info = path.lstat()
            require(not path.is_symlink() and 0 < info.st_size <= MAX_ARTIFACT, 'PAIR_FILE_BOUNDS')
            raw = path.read_bytes()
            hashed = hashlib.sha256(raw).hexdigest()
            require(hashed == job['stage']['files'][kind]['sha256'] and len(raw) == job['stage']['files'][kind]['bytes'], 'REAL_PAIR_BYTES_CHANGED')
            files[kind] = {'name': name, 'bytes': len(raw), 'sha256': hashed}
        return {'jobs': 1, 'published_events': count, 'renders': self.render_calls,
                'job_key_sha256': fingerprint(job_id), 'copy_count': job['terms']['copyCount'],
                'cards_sha256': self.before_cards, 'files': files, 'stock_calls_unchanged': True}

    def expected_sku(self):
        current = self.current()
        job = current['label_jobs'][current['label_job_current']]
        # Renderer counts use the verified hosted review ID, while immutable
        # local row IDs keep their original representation on the receipt.
        cards = {row['hosted_sku_resolution']['review_line_id']: row for row in self.receipt['cards']}
        require(len(cards) == len(self.receipt['cards']) and set(job['terms']['renderCounts']) <= set(cards),
                'EXACT_ORIGINAL_HOSTED_REVIEW_MAPPING_REQUIRED')
        require(job['terms']['copyCount'] == 1 and len(job['terms']['renderCounts']) == 1,
                'SINGLE_ACTUAL_BARCODE_REQUIRED')
        return cards[next(iter(job['terms']['renderCounts']))]['sku']

    def close(self):
        if self.cleanup_complete:
            return
        self._cancel.set()
        with self.setup_lock:
            if self.setup_contract is not None:
                for row in self.setup_reads.values():
                    if row['target'] and not row['_release'].is_set():
                        self._setup_contract_by_id(row['contract_id'])['cleanup_released'] = True
                        row['_release'].set()
        if self.hold:
            self.hold.release()
        if self.server:
            if self.thread and self.thread.is_alive():
                self.server.shutdown()
            self.server.server_close()
        if self.thread and self.thread.ident is not None:
            self.thread.join(5)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with self._lock:
                active = bool(self._active) or bool(self._pending)
            if not active:
                break
            time.sleep(0.01)
        with self._lock:
            active = bool(self._active) or bool(self._pending)
        if active or self.thread and self.thread.is_alive():
            # Preserve the owned profile/output rather than deleting resources
            # still in use. No unknown or recursive production cleanup occurs.
            if self.seed is not None:
                self.seed.fixture.temp._finalizer.detach()
            raise FixtureFailure('OWNED_HTTP_THREADS_NOT_CLOSED')
        for item in reversed(self._patches):
            item.stop()
        self._patches.clear()
        if self.seed:
            self.seed.doCleanups()
            self.seed = None
        self.cleanup_complete = True

    def __exit__(self, *_):
        self.close()


# GI02 extension: real service/profile/SQLite; completed reply delivery only.
MANUAL_IDS = ('MRUI01', 'MRUI02', 'MRUI03', 'MRUI04', 'MRUI05', 'MRUI06', 'MRUI07')
MANUAL_COLUMNS = ('request_id', 'body_hash', 'anchor_hash', 'body', 'state', 'receipt_id',
                  'row_id', 'payload_hash', 'receipt_revision', 'receipt_hash',
                  'acknowledged', 'pricing_state', 'created', 'updated')


class ManualReplyGate:
    def __init__(self, owner, kind, key, receipt, fault):
        require(kind in ('register', 'save', 'reconcile', 'ack', 'history', 'record',
                         'autosave', 'status', 'price'), 'FIXED_MANUAL_GATE_KIND')
        require(fault == 'hold' or fault == 'malformed_json' and
                (kind == 'save' or kind == 'status' and owner.case_id == 'MRUI07' and key in owner.manual_terms),
                'FIXED_COMPLETED_MANUAL_JSON_FAULT')
        self.owner, self.kind, self.key, self.receipt, self.fault = owner, kind, key, receipt, fault
        self.used = False
        self.case_released = False
        self.cleanup_released = False
        self._ready, self._release = threading.Event(), threading.Event()
        self._observations = []

    @property
    def ready(self):
        return self._ready.is_set()

    @property
    def observation(self):
        return copy.deepcopy(self._observations[0]) if self._observations else None

    @property
    def observations(self):
        with self.owner.manual_lock:
            return copy.deepcopy(self._observations)

    def matches(self, row):
        return (not self._release.is_set() and row['kind'] == self.kind
                and (self.key is None or row['request_id'] == self.key)
                and (self.receipt is None or row.get('_receipt_id') == self.receipt)
                and (not self.used or self.kind == 'history' and len(self._observations) < 4))

    def enter(self, row):
        with self.owner.manual_lock:
            if not self.matches(row):
                return False
            require(len(self._observations) < (4 if self.kind == 'history' else 1),
                    'BOUNDED_MANUAL_GATE_OBSERVATIONS')
            row.update(held=True, barrier_kind=self.kind)
            self.used = True
            self._observations.append({key: copy.deepcopy(row[key]) for key in
                ('kind', 'case_id', 'sequence', 'request_id', 'body_hash',
                 'session_context_sha256', 'status', 'state', 'counts')})
            self._ready.set()
        require(self._release.wait(MAX_HOLD_SECONDS), 'MANUAL_COMPLETED_REPLY_HOLD_TIMEOUT')
        return True

    def release(self, *, cleanup=False):
        self.cleanup_released = self.cleanup_released or cleanup
        self.case_released = self.case_released or not cleanup
        self._release.set()


class ManualDesktopFixture(DesktopFixture):
    """Adds only fictional manual-entry work to the admitted real desktop."""
    def __init__(self, case_id):
        require(case_id in MANUAL_IDS, 'FIXED_MANUAL_CASE')
        super().__init__(case_id)
        self.manual_terms, self.manual_slots, self.manual_receipts = {}, {}, {}
        self.manual_rows, self.manual_gates, self.manual_errors = [], [], []
        self.manual_cloud_errors = []
        self.manual_active = {}
        self.manual_final = None
        self.manual_ready = False
        self.manual_primary_paths = None
        self.manual_lock = threading.RLock()
        # Only the actual owned HTTP thread may expose its parsed manual action
        # to the four original service passthrough observers below.
        self._manual_dispatch = threading.local()
        self.native_keys = 0
        self.manual_raw_replay = {}
        self.pricing_fault = {'armed': False, 'used': 0, 'request_id': None}
        self.primary_service = None
        self.wrong_service = None

    def manual_expected_store(self):
        saved = self.service.cloud._saved()
        return saved['store'] if saved else ''

    def manual_id(self, slot):
        require(slot in ('A', 'B'), 'FIXED_MANUAL_RECEIPT_SLOT')
        return self.manual_receipts[slot]

    def manual_key(self, slot='ui1'):
        require(type(slot) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,32}', slot),
                'FIXED_MANUAL_REQUEST_SLOT')
        return self.manual_slots.get(slot)

    def pending_keys(self):
        return [row['requestId'] for row in self.service.manual_item_pending()['operations']]

    def seed_manual(self, slot, *, target=None, item=None, game='Magic', mode='labels', revision=None):
        import uuid
        require(slot not in self.manual_slots and len(self.manual_terms) < 16
                and re.fullmatch(r'[A-Za-z0-9_-]{1,24}', slot), 'ONE_BOUNDED_MANUAL_SEED_SLOT')
        require(target is None or target in ('A', 'B'), 'OWNED_MANUAL_SEED_TARGET')
        key = str(uuid.uuid5(uuid.NAMESPACE_URL, 'stock-sleeve:' + self.case_id + ':' + slot))
        receipt = self.manual_receipt(target) if target else None
        details = {'card_name': self.case_id + ' ' + slot + ' manual',
                   'card_set': 'Fictional set', 'card_num': '007', 'condition': 'NM',
                   'printing': 'Normal', 'language': 'English', 'qty': '1', 'final_price': '2.50'}
        details.update(item or {})
        data = {'requestId': key, 'receiptId': receipt['id'] if receipt else None,
                'revision': revision if revision is not None else receipt['revision'] if receipt else None,
                'game': game, 'mode': mode, 'item': details}
        from station_manual_recovery import prepare_request
        prepared, raw, hashed = prepare_request(data, self.service.preferences()['pricingGame'])
        before = self.manual_counts()
        outcome = self.service.register_manual_item(prepared)
        require(outcome['registered'] is True and outcome['state'] == 'pending'
                and outcome['bodyHash'] == hashed, 'ACTUAL_SEED_REGISTER_ONLY')
        after = self.manual_counts()
        require(all(after[name] == before[name] for name in ('receipts', 'summaries', 'manual_events'))
                and after['requests'] == before['requests'] + 1, 'SEED_REGISTRATION_NEVER_SAVES')
        self.manual_terms[key] = {'input': prepared, 'raw': raw, 'body_hash': hashed}
        self.manual_slots[slot] = key
        return key

    def manual_state(self, key):
        require(key in self.manual_terms, 'OWNED_MANUAL_STATUS_KEY')
        return copy.deepcopy(self.service.manual_item_status(key))

    def manual_receipt(self, key):
        if key in ('A', 'B'):
            return self.service.store.receipt(self.manual_id(key))
        state = self.manual_state(key)
        require(state['state'] == 'saved', 'ACTUAL_MANUAL_SAVED_RECEIPT')
        return self.service.store.receipt(state['saved']['receipt_id'])

    def manual_card(self, key):
        state = self.manual_state(key)
        require(state['state'] == 'saved', 'ACTUAL_MANUAL_SAVED_CARD')
        receipt = self.service.store.receipt(state['saved']['receipt_id'])
        matches = [card for card in receipt['cards'] if card['row_id'] == state['saved']['row_id']]
        require(len(matches) == 1, 'ONE_ACTUAL_DETERMINISTIC_MANUAL_ROW')
        return copy.deepcopy(matches[0])

    def require_raw_replay(self, key):
        state = self.manual_state(key)
        raw = state.get('requestBodyJson')
        require(state['state'] in ('pending', 'retired') and state['acknowledged'] is False
                and type(raw) is str and len(raw.encode('ascii')) <= 16384
                and hashlib.sha256(raw.encode()).hexdigest() == state['bodyHash'],
                'REAL_STATUS_RAW_REPLAY_ORACLE')
        self.manual_raw_replay[key] = state['bodyHash']

    def manual_counts(self):
        with self.service.store.db() as db:
            return {'receipts': db.execute('SELECT count(*) FROM receipts').fetchone()[0],
                    'summaries': db.execute('SELECT count(*) FROM receipt_summaries').fetchone()[0],
                    'manual_events': db.execute("SELECT count(*) FROM events WHERE kind='manual_item'").fetchone()[0],
                    'requests': db.execute('SELECT count(*) FROM manual_item_requests').fetchone()[0]}

    def manual_requests(self):
        with self.manual_lock:
            return [{key: copy.deepcopy(value) for key, value in row.items()
                     if not key.startswith('_')} for row in self.manual_rows]

    def manual_snapshot(self):
        if self.manual_final is not None:
            return copy.deepcopy(self.manual_final)
        if not self.manual_ready:
            return {'initialized': False, 'manual_requests': self.manual_requests(), 'active_manual_requests': len(self.manual_active)}
        with self.service.store.db() as db:
            rows = db.execute('SELECT request_id,state,body_hash,body,receipt_id,row_id,acknowledged,pricing_state '
                              'FROM manual_item_requests ORDER BY created,request_id LIMIT 33').fetchall()
        require(len(rows) <= 32, 'BOUNDED_MANUAL_JOURNAL_SNAPSHOT')
        requests = []
        for row in rows:
            require(row['request_id'] in self.manual_terms, 'NO_UNOWNED_MANUAL_JOURNAL_ROW')
            if row['body'] is not None:
                require(hashlib.sha256(row['body'].encode()).hexdigest() == row['body_hash'],
                        'ACTUAL_RETAINED_MANUAL_BODY_HASH')
            requests.append({'id': row['request_id'], 'state': row['state'],
                             'bodyHash': row['body_hash'], 'acknowledged': bool(row['acknowledged']),
                             'retained_input': row['body'] is not None,
                             'receipt_id_sha256': fingerprint(row['receipt_id']) if row['receipt_id'] else None,
                             'pricing_state': row['pricing_state']})
        with self.manual_lock:
            gates = [{'kind': gate.kind, 'used': gate.used, 'ready': gate.ready,
                      'case_released': gate.case_released, 'cleanup_released': gate.cleanup_released,
                      'fault': gate.fault, 'observations': copy.deepcopy(gate.observations)}
                     for gate in self.manual_gates]
            active = len(self.manual_active)
        return {'initialized': True, 'counts': self.manual_counts(), 'requests': requests, 'manual_requests': self.manual_requests(),
                'barriers': gates, 'active_manual_requests': active,
                'expected_errors': copy.deepcopy(self.manual_errors),
                'expected_cloud_errors': copy.deepcopy(self.manual_cloud_errors),
                'pricing_fault': copy.deepcopy(self.pricing_fault),
                'raw_replay_expected': copy.deepcopy(self.manual_raw_replay),
                'financial_unchanged': self.financial_hash() == self.manual_financial_before,
                'zero_label_workers': self.render_calls == 0}

    def arm_manual(self, kind, *, key=None, receipt=None, fault='hold'):
        require(len(self.manual_gates) < 12 and (key is None or key in self.manual_terms),
                'BOUNDED_OWNED_MANUAL_GATE')
        ident = self.manual_id(receipt) if receipt in ('A', 'B') else receipt
        require(ident is None or ident in self.manual_receipts.values(), 'OWNED_MANUAL_GATE_RECEIPT')
        gate = ManualReplyGate(self, kind, key, ident, fault)
        self.manual_gates.append(gate)
        return gate

    def expect_manual_error(self, key, kind='validation'):
        require(self.case_id in ('MRUI03', 'MRUI04') and key in self.manual_terms
                and kind in ('validation', 'stale', 'deleted', 'retired')
                and len(self.manual_errors) < 8, 'EXACT_MANUAL_EXPECTED_ERROR')
        self.manual_errors.append({'request_id': key, 'kind': kind,
                                   'status': 409 if kind == 'retired' else 400, 'used': 0})

    def expect_cloud_error(self, kind):
        require(self.case_id == 'MRUI06' and kind in ('first_binding', 'wrong_store')
                and len(self.manual_cloud_errors) < 4, 'EXACT_MANUAL_CLOUD_ERROR')
        self.manual_cloud_errors.append({'kind': kind, 'status': 409, 'used': 0,
            'code': 'MANUAL_RECOVERY_BEFORE_STORE_BINDING' if kind == 'first_binding' else 'PROFILE_STORE_MISMATCH'})

    def fail_pricing_once(self):
        require(self.case_id == 'MRUI05' and not self.pricing_fault['armed'],
                'ONE_SCOPED_LATE_PRICING_FAULT')
        actual = self.service.pricing.enqueue_receipt
        owner = self
        def late_failure(receipt, *args, **kwargs):
            with owner.service.store.db() as db:
                rows = db.execute("SELECT request_id FROM manual_item_requests WHERE state='saved' AND receipt_id=?",
                                  (receipt['id'],)).fetchall()
            if owner.pricing_fault['used'] == 0 and len(rows) == 1:
                owner.pricing_fault.update(used=1, request_id=rows[0]['request_id'])
                raise RuntimeError('Fictional postcommit pricing enqueue failure')
            return actual(receipt, *args, **kwargs)
        item = patch.object(self.service.pricing, 'enqueue_receipt', new=late_failure)
        item.start()
        self._patches.append(item)
        self.pricing_fault['armed'] = True

    def stale_receipt(self, slot):
        receipt = self.manual_receipt(slot)
        self.service.save_receipt(receipt['id'], {'revision': receipt['revision'], 'notes': 'Fictional independent edit'})

    def delete_manual_receipt(self, slot):
        receipt = self.manual_receipt(slot)
        self.service.delete_receipt(receipt['id'], receipt['revision'])

    def restart_manual_service(self):
        from station_service import StationService
        require(not self.manual_active and all(not gate.used or gate.case_released for gate in self.manual_gates),
                'QUIESCENT_REAL_MANUAL_RESTART')
        self.service = StationService(self.core)
        self.service.cloud.transport = self.broker
        self.server.station = self.service
        self.primary_service = self.service
        require(self.service.preferences()['pricingEnabled'] is False, 'RESTART_KEEPS_REAL_PRICING_POLICY')

    def _manual_profile(self, label):
        from station_service import StationService
        require(label in ('unbound', 'wrong'), 'FIXED_OWNED_MANUAL_PROFILE')
        root = self.seed.root / ('manual-' + label)
        require(not root.exists(), 'FRESH_OWNED_MANUAL_PROFILE')
        root.mkdir(mode=0o700)
        for key, name in (('SETTINGS_FILE', 'settings.json'), ('OUTPUT_DIR', 'outputs')):
            item = patch.object(self.core, key, str(root / name))
            item.start()
            self._patches.append(item)
        service = StationService(self.core, auth_protocol_quiescent=True)
        service.cloud.transport = self.broker
        service.store.put('preferences', service.preferences() | {'pricingEnabled': False})
        service.auth.set_password(DEVICE_PASSWORD)
        return service

    def switch_wrong_profile(self, key):
        require(self.case_id == 'MRUI06' and key in self.manual_terms and self.wrong_service is None,
                'ONE_OWNED_WRONG_PROFILE_NEGATIVE')
        require(all(row['_completed'] and row['kind'] == 'ack' for row in self.manual_active.values()),
                'NO_UNFINISHED_PROFILE_SWITCH_WORK')
        original = self.service
        wrong = self._manual_profile('wrong')
        admission = wrong.cloud.admit_auth({'intentId': str(uuid.uuid4()), 'kind': 'login',
                                            'expectedContext': wrong.cloud.auth_context()})
        wrong.cloud.login({'storeSlug': 'another-store', 'email': 'manager@example.invalid',
                           'password': STAFF_PASSWORD, 'authReceipt': admission['authReceipt']})
        with original.store.db() as source, wrong.store.db() as destination:
            row = source.execute('SELECT ' + ','.join(MANUAL_COLUMNS) +
                                 ' FROM manual_item_requests WHERE request_id=?', (key,)).fetchone()
            require(row is not None, 'ACTUAL_ORIGINAL_JOURNAL_ROW_FOR_NEGATIVE_COPY')
            destination.execute('INSERT INTO manual_item_requests (' + ','.join(MANUAL_COLUMNS) +
                                ') VALUES (' + ','.join('?' for _ in MANUAL_COLUMNS) + ')',
                                tuple(row[name] for name in MANUAL_COLUMNS))
        require(wrong.manual_item_status(key) == {'requestId': key, 'state': 'held', 'identityMatches': False},
                'REAL_WRONG_PROFILE_EXPOSES_NO_RETAINED_INPUT')
        self.primary_service, self.wrong_service = original, wrong
        self.service = wrong
        self.server.station = wrong

    def return_manual_profile(self):
        require(self.case_id == 'MRUI06' and self.wrong_service is not None and not self.manual_active,
                'QUIESCENT_RETURN_TO_REAL_PROFILE')
        for key, value in self.manual_primary_paths.items():
            item = patch.object(self.core, key, value)
            item.start()
            self._patches.append(item)
        self.service = self.primary_service
        self.server.station = self.service

    def durable(self):
        require(self.render_calls == 0 and self.remote.stock_calls == self.stock_baseline,
                'MANUAL_CASE_HAS_ZERO_LABEL_WORKERS_AND_STOCK_CALLS')
        with self.service.store.db() as db:
            labels = db.execute("SELECT count(*) FROM events WHERE kind='ordinary_labels_published'").fetchone()[0]
        require(labels == 0 and self.financial_hash() == self.manual_financial_before,
                'MANUAL_CASE_HAS_NO_LABEL_OR_FINANCIAL_CHANGE')
        return {'jobs': 0, 'published_events': 0, 'renders': 0,
                'cards_sha256': fingerprint(self.manual_counts()), 'stock_calls_unchanged': True}

    def evidence(self):
        result = super().evidence()
        result['manual_recovery'] = self.manual_snapshot()
        return result

    def close(self):
        if self.cleanup_complete:
            return
        for gate in self.manual_gates:
            if not gate._release.is_set():
                gate.release(cleanup=True)
        end = time.monotonic() + 10
        while self.manual_active and time.monotonic() < end:
            time.sleep(.01)
        if self.manual_ready:
            self.manual_final = self.manual_snapshot()
        result = super().close()
        require(not self.manual_active, 'MANUAL_DELIVERY_THREADS_QUIESCENT')
        return result

    def manual_kind(self, method, path):
        if method == 'GET':
            if path == '/api/manual-items/pending':
                return 'pending', path, None
            match = re.fullmatch(r'/api/manual-items/requests/([a-f0-9-]{36})', path)
            if match and match[1] in self.manual_terms:
                return 'status', '/api/manual-items/requests/{request}', match[1]
            if path == '/api/receipts':
                return 'history', path, None
            match = re.fullmatch(r'/api/receipts/([A-Za-z0-9_-]{1,96})/pricing', path)
            if match and match[1] in self.manual_receipts.values():
                return 'pricing', '/api/receipts/{receipt}/pricing', None
            if path.startswith('/api/receipts/'):
                ident = path.removeprefix('/api/receipts/')
                if ident in self.manual_receipts.values():
                    return 'record', '/api/receipts/{receipt}', ident
        if method == 'POST':
            kinds = {'/api/manual-items/register': 'register', '/api/manual-items': 'save',
                     '/api/manual-items/reconcile': 'reconcile', '/api/manual-items/acknowledge': 'ack',
                     '/api/cloud/login': 'cloudlogin', '/api/pricing/research': 'price'}
            if self.case_id == 'MRUI07':
                kinds['/api/pricing/links'] = 'price_links'
            if path in kinds:
                return kinds[path], path, None
            if path.startswith('/api/receipts/'):
                ident = path.removeprefix('/api/receipts/')
                if ident in self.manual_receipts.values():
                    return 'autosave', '/api/receipts/{receipt}', ident
        return None

    def route(self, url):
        value = urlsplit(url)
        found = self.manual_kind('GET', value.path) or self.manual_kind('POST', value.path)
        return found[1] if found is not None else super().route(url)

    def manual_begin(self, method, path, data=None, *, headers):
        found = self.manual_kind(method, path)
        require(found is not None, 'EXACT_OWNED_MANUAL_ROUTE')
        kind, route, ident = found
        service = self.service
        if kind in MANUAL_OWNER_KINDS:
            require(len(headers.get_all('X-SS-Auth-Context', [])) == 1, 'ONE_ACTUAL_MANUAL_OWNER_HEADER')
        request_owner = manual_request_context({k.lower(): v for k, v in headers.items()}) if kind in MANUAL_OWNER_KINDS else None
        global_saved = self.session_hash()
        session_context = (fingerprint(request_owner['sessionId']) if request_owner['sessionId'] else None) if request_owner is not None else global_saved
        row = {'sequence': len(self.manual_rows), 'case_id': self.case_id, 'kind': kind,
               'method': method, 'route': route, 'request_id': ident if kind == 'status' else None,
               'body_hash': None, 'session_context_sha256': session_context,
               'session_context_source': 'request_auth_context' if request_owner is not None else 'global_saved_diagnostic',
               'global_saved_context_sha256': global_saved,
               'manual_auth_context_sha256': fingerprint(request_owner) if request_owner is not None else None,
               'manual_auth_header_sha256': hashlib.sha256(headers.get('X-SS-Auth-Context').encode('utf-8')).hexdigest()
                   if request_owner is not None else None,
               '_manual_auth_context': request_owner,
               'thread_id': threading.get_ident(), 'status': None, 'held': False, 'delivered': False,
               'barrier_kind': None, 'reply_sha256': None, 'has_input': False, 'has_raw': False,
               'has_display': False, 'shape_error': False, 'expected_error': None,
               '_service': service, '_receipt_id': ident if kind in ('record', 'autosave') else None,
               '_completed': False}
        if kind in ('register', 'save', 'reconcile'):
            from station_manual_recovery import prepare_request
            from station_store import StationError
            try:
                prepared, raw, hashed = prepare_request(data, service.preferences()['pricingGame'])
                key = prepared['requestId']
                require(type(data.get('requestId')) is str and data['requestId'] == key,
                        'CANONICAL_NATIVE_MANUAL_REQUEST_ID')
                if key not in self.manual_terms:
                    require(kind == 'register' and len(self.manual_terms) < 16,
                            'EXECUTE_OR_RECONCILE_KEY_MUST_ALREADY_BELONG_TO_CASE')
                    self.native_keys += 1
                    self.manual_slots['ui' + str(self.native_keys)] = key
                    self.manual_terms[key] = {'input': prepared, 'raw': raw, 'body_hash': hashed}
                require(self.manual_terms[key]['body_hash'] == hashed, 'EXACT_ORIGINAL_MANUAL_CASE_BODY')
                row.update(request_id=key, body_hash=hashed)
            except StationError:
                row['shape_error'] = True
        elif kind == 'ack':
            key = data.get('requestId') if type(data) is dict else None
            row['shape_error'] = not (type(data) is dict and set(data) == {'requestId'} and key in self.manual_terms)
            if not row['shape_error']:
                row.update(request_id=key, body_hash=self.manual_terms[key]['body_hash'])
        elif kind == 'status':
            row['body_hash'] = self.manual_terms[ident]['body_hash']
        elif kind == 'autosave':
            row['body_hash'] = fingerprint(data)
        elif kind in ('price', 'price_links'):
            # Links are navigation only; the real paused research error remains mandatory.
            require(self.case_id == 'MRUI07', 'PRICE_PAUSED_RESPONSE_CASE_ONLY')
            row['body_hash'] = fingerprint(data)
        row['request_body_hash'] = row['body_hash']
        # cloudlogin deliberately retains no credential field, body or hash.
        with self.manual_lock:
            require(len(self.manual_rows) < MAX_LEDGER_ROWS and threading.get_ident() not in self.manual_active,
                    'BOUNDED_SINGLE_THREAD_MANUAL_REQUEST_SCOPE')
            row['sequence'] = len(self.manual_rows)
            self.manual_rows.append(row)
            self.manual_active[threading.get_ident()] = row
        return row

    def manual_finish(self, row, delivered):
        with self.manual_lock:
            require(self.manual_active.pop(threading.get_ident(), None) is row, 'OWNED_MANUAL_SCOPE_FINISH')
            row['delivered'] = delivered is True
            row['delivered_at'] = time.monotonic()

    def _scope_state(self, row):
        key = row['request_id']
        if key is None:
            return None
        with row['_service'].store.db() as db:
            value = db.execute('SELECT * FROM manual_item_requests WHERE request_id=?', (key,)).fetchone()
        return dict(value) if value is not None else None

    def completed_manual_reply(self, row, content, status):
        require(type(content) is bytes and len(content) <= 20_000_000, 'BOUNDED_REAL_MANUAL_REPLY')
        body = json.loads(content.decode('utf-8'))
        require(type(body) is dict, 'ACTUAL_REAL_JSON_OBJECT_REPLY')
        if row['kind'] in MANUAL_OWNER_KINDS and (status == 200 or 'authContext' in body):
            confirmed = auth_context_value(body.get('authContext'))
            require(confirmed == row['_manual_auth_context'], 'REAL_HANDLER_CONFIRMS_EXACT_REQUEST_AUTH_CONTEXT')
            row['confirmed_auth_context_sha256'] = fingerprint(confirmed)
        state = self._scope_state(row)
        row.update(status=status, reply_sha256=hashlib.sha256(content).hexdigest(),
                   has_input='input' in body, has_raw='requestBodyJson' in body,
                   has_display='inputDisplay' in body,
                   state=state['state'] if state else None, response_state=body.get('state'), counts=self.manual_counts())
        if row['kind'] == 'register' and status == 200:
            require(state is not None and state['body_hash'] == row['body_hash']
                    and body['registered'] is True and body['bodyHash'] == state['body_hash'],
                    'GENUINE_REGISTER_ACK_IS_ALREADY_DURABLE')
        if row['kind'] == 'save' and status == 200:
            receipt = body.get('receipt')
            require(state is not None and state['state'] == 'saved' and type(receipt) is dict
                    and receipt['id'] == state['receipt_id']
                    and fingerprint(receipt) == fingerprint(row['_service'].store.receipt(receipt['id'])),
                    'GENUINE_COMPLETED_SAVE_IS_REAL_SQLITE_RECEIPT')
            self.manual_receipts.setdefault('saved-' + row['request_id'], receipt['id'])
        if row['kind'] == 'reconcile' and status == 200:
            require(state is not None and state['state'] in ('saved', 'retired')
                    and body['state'] == state['state'], 'GENUINE_RECONCILE_IS_SAVED_OR_TOMBSTONED')
        if row['kind'] == 'ack' and status == 200:
            require(state is not None and state['acknowledged'] == 1 and state['body'] is None
                    and body['acknowledged'] is True, 'GENUINE_ACK_CLEARS_REAL_RETAINED_INPUT')
        if row['kind'] == 'autosave' and status == 200:
            receipt = body.get('receipt')
            require(type(receipt) is dict and receipt['id'] == row['_receipt_id']
                    and fingerprint(receipt) == fingerprint(row['_service'].store.receipt(receipt['id'])),
                    'GENUINE_AUTOSAVE_COMPLETES_BEFORE_DELIVERY_HOLD')
        if row['kind'] == 'price_links':
            require(status == 200 and valid_price_links_reply(body)
                    and row['_service'].preferences()['pricingEnabled'] is False,
                    'GENUINE_NAVIGATION_LINKS_WITHOUT_LIVE_PRICE_FETCH')
            row['price_links_shape_valid'] = True
        if row['kind'] == 'status' and status == 200:
            eligible = body.get('state') in ('pending', 'retired') and body.get('acknowledged') is False
            require(row['has_input'] == row['has_raw'] == row['has_display'] == eligible,
                    'REAL_R4_STATUS_RETAINED_FIELD_PRIVACY')
            if eligible:
                raw = body['requestBodyJson']
                require(type(raw) is str and len(raw.encode('ascii')) <= 16384
                        and hashlib.sha256(raw.encode()).hexdigest() == body['bodyHash'] == row['body_hash'],
                        'REAL_STATUS_RAW_CANONICAL_BODY_HASH')
                row['raw_sha256'] = hashlib.sha256(raw.encode()).hexdigest()
                row['display_sha256'] = fingerprint(body['inputDisplay'])
        if status != 200:
            allowed = False
            if row['kind'] == 'save':
                for expected in self.manual_errors:
                    if expected['used'] == 0 and expected['request_id'] == row['request_id'] and expected['status'] == status:
                        require(state is not None and state['state'] == ('retired' if expected['kind'] == 'retired' else 'pending'),
                                'EXPECTED_MANUAL_ERROR_HAS_REAL_DURABLE_STATE')
                        if expected['kind'] == 'retired':
                            require(body.get('code') == 'MANUAL_REQUEST_RETIRED', 'EXACT_REAL_RETIRED_ERROR_CODE')
                        expected.update(used=1, sequence=row['sequence'])
                        row['expected_error'] = expected['kind']
                        allowed = True
                        break
            elif row['kind'] == 'cloudlogin':
                for expected in self.manual_cloud_errors:
                    if expected['used'] == 0 and expected['status'] == status and expected['code'] == body.get('code'):
                        expected.update(used=1, sequence=row['sequence'])
                        row['expected_error'] = expected['kind']
                        allowed = True
                        break
            elif row['kind'] == 'price':
                require(status == 400 and self.service.preferences()['pricingEnabled'] is False,
                        'GENUINE_PAUSED_PRICE_RESPONSE_ONLY')
                row['expected_error'] = 'pricing_paused'
                allowed = True
            require(allowed, 'NO_UNDECLARED_MANUAL_HTTP_ERROR')
        row['_completed'] = True
        for gate in self.manual_gates:
            if gate.kind == 'history' and row['kind'] == 'history' and gate.key is not None:
                with row['_service'].store.db() as db:
                    known = db.execute('SELECT state,acknowledged,body_hash FROM manual_item_requests WHERE request_id=?',
                                       (gate.key,)).fetchone()
                if known is not None and known['state'] == 'saved' and known['acknowledged'] == 0:
                    row.update(request_id=gate.key, body_hash=known['body_hash'], state='saved')
            if gate.kind in ('record', 'autosave') and row['kind'] == gate.kind and gate.key is not None:
                row.update(request_id=gate.key, body_hash=self.manual_terms[gate.key]['body_hash'])
            if gate.matches(row):
                if gate.enter(row):
                    if gate.fault == 'malformed_json':
                        require(status == 200 and (row['kind'] == 'save' and row['state'] == 'saved'
                            or row['kind'] == 'status' and self.case_id == 'MRUI07'
                            and row['request_id'] == gate.key and row['state'] in ('pending', 'retired')),
                                'ONLY_SCOPED_GENUINE_COMPLETED_JSON_CAN_BE_MALFORMED')
                        row['original_reply_sha256'] = row['reply_sha256']
                        content = b'{"receipt":' if row['kind'] == 'save' else b'{"state":'
                        row['reply_sha256'] = hashlib.sha256(content).hexdigest()
                        row['application_ack_fault'] = ('aftercommit_malformed_json' if row['kind'] == 'save'
                                                        else 'completed_status_malformed_json')
                    break
        return content

    def __enter__(self):
        try:
            super().__enter__()
            if self.case_id == 'MRUI06':
                self.service = self._manual_profile('unbound')
                self.server.station = self.service
            self.primary_service = self.service
            self.manual_primary_paths = {name: getattr(self.core, name) for name in ('SETTINGS_FILE', 'OUTPUT_DIR')}
            self.manual_financial_before = self.financial_hash()
            for slot in ('A', 'B'):
                receipt = self.service.import_csv('Name,Game,Price,Quantity\n' + self.case_id + ' ' + slot +
                    ' seed,Magic,2.50,1\n', self.case_id + '-' + slot + '.csv', 'labels', new_delivery=True)['receipt']
                require(receipt['inventory_status'] == 'not_received' and len(receipt['cards']) == 1,
                        'REAL_EDITABLE_MANUAL_BASELINE_RECEIPT')
                self.manual_receipts[slot] = receipt['id']
            base_handler, owner = self.server.RequestHandlerClass, self
            from station_service import StationService
            require(type(self.service) is StationService, 'ACTUAL_MANUAL_SERVICE_CLASS_REQUIRED')

            def observe_manual_action(actual, expected_kind):
                def observed(instance, data, context):
                    handler = getattr(owner._manual_dispatch, 'handler', None)
                    if handler is not None:
                        found = owner.manual_kind(handler.command, handler.path)
                        require(instance is owner.service and instance is handler.server.station
                                and handler.command == 'POST' and found is not None
                                and found[0] == expected_kind and handler._manual_capture
                                and handler._manual_scope is None,
                                'ONE_EXACT_PARSED_OWNED_MANUAL_ACTION')
                        handler._manual_scope = owner.manual_begin(
                            handler.command, handler.path, data, headers=handler.headers)
                        require(context == handler._manual_scope['_manual_auth_context'],
                                'ORIGINAL_MANUAL_ACTION_CONTEXT_MATCHES_NATIVE_HEADER')
                    # No response, owner or journal effect is synthesized here.
                    # Forward the original already-parsed objects exactly once.
                    return actual(instance, data, context)
                return observed

            for name, kind in (('owned_manual_register', 'register'),
                               ('owned_manual_execute', 'save'),
                               ('owned_manual_reconcile', 'reconcile'),
                               ('owned_manual_acknowledge', 'ack')):
                original = getattr(StationService, name)
                item = patch.object(StationService, name,
                                    new=observe_manual_action(original, kind))
                self._patches.append(item)
                item.start()

            class ManualHandler(base_handler):
                def dispatch_post(self, data):
                    found = owner.manual_kind(self.command, self.path)
                    if found is not None and self._manual_capture:
                        require(self._manual_scope is None, 'ONE_PARSED_MANUAL_DISPATCH_SCOPE')
                        self._manual_scope = owner.manual_begin(self.command, self.path, data, headers=self.headers)
                        if self._manual_scope['kind'] in ('price', 'price_links'):
                            wire = getattr(self, '_price_wire', None)
                            require(wire is not None and wire.reads == 1 and wire.count > 0,
                                    'REAL_PRICE_WIRE_READ_PRECEDES_PARSED_DISPATCH')
                            self._manual_scope['wire_sha256'] = wire.hashed.hexdigest()
                            self._manual_scope['wire_bytes'] = wire.count
                    return super().dispatch_post(data)

                def security_headers(self):
                    super().security_headers()
                    row = getattr(self, '_manual_scope', None)
                    if row is not None:
                        self.send_header('X-SS-Fixture-Manual-Sequence', str(row['sequence']))

                def send_bytes(self, content, status=200, content_type='application/octet-stream',
                               *, cookie=None, disposition=None):
                    if getattr(self, '_manual_capture', False):
                        require(self._manual_delivery is None and type(content) is bytes
                                and len(content) <= 20_000_000, 'ONE_BOUNDED_REAL_COMPLETED_DELIVERY')
                        self._manual_delivery = (content, status, content_type, cookie, disposition)
                        return True
                    return super().send_bytes(content, status, content_type, cookie=cookie, disposition=disposition)

                def _deliver_after_real_handler(self, method):
                    found = owner.manual_kind(self.command, self.path)
                    if found is None:
                        return method()
                    self._manual_capture, self._manual_delivery, self._manual_scope = True, None, None
                    delivered = False
                    direct = self.command == 'POST' and found[0] in ('register', 'save', 'reconcile', 'ack')
                    if direct:
                        require(getattr(owner._manual_dispatch, 'handler', None) is None,
                                'ONE_OWNED_MANUAL_HTTP_HANDLER_PER_THREAD')
                        owner._manual_dispatch.handler = self
                    if self.command == 'GET':
                        self._manual_scope = owner.manual_begin(self.command, self.path, headers=self.headers)
                    try:
                        # This is the unchanged complete production handler, with
                        # real framing/origin/locks/profile/SQLite/error paths.
                        method()
                        self._manual_capture = False
                        require(self._manual_delivery is not None and self._manual_scope is not None,
                                'REAL_HANDLER_COMPLETED_RESPONSE_REQUIRED')
                        content, status, mime, cookie, disposition = self._manual_delivery
                        lock = self._manual_scope['_service'].lock
                        require(callable(getattr(lock, '_is_owned', None)) and not lock._is_owned(),
                                'REAL_SERVICE_LOCK_RELEASED_BEFORE_DELIVERY_GATE')
                        if self._manual_scope['kind'] == 'cloudlogin':
                            require(not self._manual_scope['_service'].cloud.lock._is_owned(),
                                    'REAL_CLOUD_LOCK_RELEASED_BEFORE_DELIVERY_GATE')
                        self._manual_scope['service_lock_released'] = True
                        content = owner.completed_manual_reply(self._manual_scope, content, status)
                        # do_POST's service/cloud lock has fully exited BEFORE
                        # any gate wait above or this actual original wire send.
                        delivered = super().send_bytes(content, status, mime, cookie=cookie, disposition=disposition)
                        return delivered
                    finally:
                        try:
                            self._manual_capture = False
                            self._manual_delivery = None
                            if self._manual_scope is not None:
                                owner.manual_finish(self._manual_scope, delivered)
                        finally:
                            if direct:
                                require(getattr(owner._manual_dispatch, 'handler', None) is self,
                                        'EXACT_OWNED_MANUAL_HTTP_HANDLER_RESTORE')
                                del owner._manual_dispatch.handler

                def do_GET(self):
                    return self._deliver_after_real_handler(super().do_GET)

                def do_POST(self):
                    found = owner.manual_kind(self.command, self.path)
                    wire = (PriceWireInput(self.rfile) if found is not None
                            and found[0] in ('price', 'price_links') else None)
                    original = self.rfile
                    self._price_wire = wire
                    if wire is not None:
                        self.rfile = wire
                    try:
                        return self._deliver_after_real_handler(super().do_POST)
                    finally:
                        self.rfile = original
                        self._price_wire = None

            self.server.RequestHandlerClass = ManualHandler
            self.manual_ready = True
            return self
        except BaseException:
            self.close()
            raise

