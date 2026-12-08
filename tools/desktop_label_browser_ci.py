"""Fixed seven-case functional controller for a separately trusted fresh CI VM.

The separate launcher must complete source/payload/platform preflight and obtain
Root admission before passing its one real sandboxed preinstalled Chrome here.
The unchanged seven cases, observations and all final gates remain mandatory.
"""
import copy
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import time
from urllib.parse import urlsplit

from tools.desktop_label_browser_fixture import DesktopFixture, ManualDesktopFixture, MANUAL_IDS, FixtureFailure, asset_mimes, error_type, fingerprint, require, valid_price_links_reply, SETUP_CANCEL_SPECS, auth_context_value, auth_receipt_value, manual_request_context, MANUAL_OWNER_KINDS

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT.parent / 'evidence'
RUNTIME = ROOT.parent / 'runtime'

LABEL_IDS = ('DUI01', 'DUI02', 'DUI03', 'DUI04', 'DUI05', 'DUI06', 'DUI07')
AUTH_SETUP_IDS = ('ASUI01', 'ASUI02')
EXPECTED_IDS = LABEL_IDS + AUTH_SETUP_IDS + MANUAL_IDS
ORIGINAL_EXPECTED_CAPTURES = (
    'DUI01_done', 'DUI02_denied', 'DUI02_recovered', 'DUI03_denied', 'DUI03_recovered',
    'DUI04_admin_context', 'DUI04_rejected', 'DUI04_recovered', 'DUI05_signed_out', 'DUI05_reopened',
    'DUI06_rejected', 'DUI06_recovered', 'DUI07_rejected', 'DUI07_recovered',
    'ASUI01_challenge', 'ASUI01_workspace', 'ASUI02_error', 'ASUI02_recovered',
    'MRUI01_unusable_ack', 'MRUI01_recovered', 'MRUI02_other_batch', 'MRUI02_original_opened', 'MRUI03_retired', 'MRUI03_corrected', 'MRUI04_invalid_editable', 'MRUI04_correctable', 'MRUI05_saved_other_context', 'MRUI05_saved_recovered', 'MRUI06_unbound_recovery', 'MRUI06_reauthed_status', 'MRUI07_precise_display', 'MRUI07_stale_resolve')
P3_AFTER = {
    'DUI01_done': ('DUI01_p3_1366_toast', 'DUI01_p3_1366_clear'),
    'DUI02_denied': ('DUI02_p3_narrow_warning_options', 'DUI02_p3_narrow_scrolled',
                     'DUI02_p3_short_warning', 'DUI02_p3_short_workspace')}
P3_VIEWPORTS = {
    'DUI01_p3_1366_toast': (1366, 768), 'DUI01_p3_1366_clear': (1366, 768),
    'DUI02_p3_narrow_warning_options': (390, 844), 'DUI02_p3_narrow_scrolled': (390, 844),
    'DUI02_p3_short_warning': (390, 480), 'DUI02_p3_short_workspace': (390, 480)}
EXPECTED_CAPTURES = tuple(name for original in ORIGINAL_EXPECTED_CAPTURES for name in ((original,) + P3_AFTER.get(original, ())))
CAPTURE_VIEWPORTS = {name: P3_VIEWPORTS.get(name, (1280, 900)) for name in EXPECTED_CAPTURES}
STATIC_ASSETS = frozenset((
    '/assets/stock-and-sleeve.ico', '/assets/stock-and-sleeve.png',
    '/cloud.css', '/cloud.js', '/import.css', '/import.js', '/intake-claim.css', '/intake-claim.js',
    '/intake.js', '/preview.js', '/receiving-actions.css', '/receiving-actions.js',
    '/receiving-intake-actions.css', '/receiving-intake-actions.js', '/receiving-labels.css',
    '/receiving-labels.js', '/receiving-restore.css', '/receiving-restore.js', '/receiving.css',
    '/receiving.js', '/setup.css', '/setup.js', '/shared-trade.css', '/shared-trade.js',
    '/station.css', '/station.js', '/trade-recovery.css', '/trade-recovery.js'))
GET_ROUTES = frozenset(('/', '/api/version', '/api/settings', '/api/receipts', '/api/auth',
    '/api/cloud/auth-context', '/api/cloud/session', '/api/cloud/setup-status', '/api/cloud/pending', '/api/admin/settings', '/api/manual-items/pending',
    '/api/receipts/{receipt}', '/api/receipts/{receipt}/pricing',
    '/api/receipt-label-publications/{receipt}/{job}/pdf',
    '/api/receipt-label-publications/{receipt}/{job}/zpl')) | STATIC_ASSETS
POST_ROUTES = frozenset(('/api/receipts/{receipt}/labels', '/api/auth/login', '/api/auth/logout',
    '/api/cloud/auth-intents', '/api/cloud/login', '/api/cloud/logout', '/api/cloud/search'))
EXPECTED_HTTP_ERROR = {'DUI02': 400, 'DUI03': 502, 'DUI05': 409}
MASK_SELECTORS = ('input[type=password]', '#adminForm', '#cloudLoginForm', '#cloudMfa',
                  '#cloudCustomers', '#cloudAccount', '#cloudCustomerDialog', '#cloudEntryDialog', '#squareToken')
MAX_ROWS = 2000
MAX_SCREENSHOT = 1536 * 1024
MAX_SCREENSHOTS = 8 * 1024 * 1024
MAX_DOWNLOAD = 32 * 1024 * 1024


def regular(path, limit):
    path = Path(path)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and not path.is_symlink() and info.st_size <= limit,
            'REGULAR_BOUNDED_EVIDENCE_REQUIRED')
    raw = path.read_bytes()
    require(len(raw) == info.st_size, 'EVIDENCE_CHANGED_DURING_READ')
    return raw


def streamed_native_identity(path, limit):
    """Bounded native byte/identity check; never load the executable as data RAM."""
    path = Path(path)
    require(path.is_absolute() and all(not parent.is_symlink() for parent in (path, *path.parents)),
            'NATIVE_EXECUTABLE_PATH_OR_LINK')
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit
            and info.st_uid in (0, os.geteuid()), 'TRUSTED_PLATFORM_SINGLE_NATIVE_EXECUTABLE')
    stamp = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_nlink,
                           value.st_mtime_ns, value.st_ctime_ns)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    count, hashed, started = 0, hashlib.sha256(), time.monotonic()
    try:
        require(stamp(os.fstat(descriptor)) == stamp(info), 'NATIVE_EXECUTABLE_OPEN_IDENTITY')
        while chunk := os.read(descriptor, 65536):
            count += len(chunk)
            require(count <= limit and time.monotonic() - started <= 60, 'NATIVE_EXECUTABLE_STREAM_BOUND')
            hashed.update(chunk)
        require(count == info.st_size and stamp(os.fstat(descriptor)) == stamp(info) == stamp(path.lstat()),
                'NATIVE_EXECUTABLE_CHANGED')
    finally:
        os.close(descriptor)
    return {'path': str(path), 'bytes': count, 'sha256': hashed.hexdigest(),
            'device': info.st_dev, 'inode': info.st_ino}


def save_json(name, value):
    require(re.fullmatch(r'[a-z0-9-]+\.json', name) is not None, 'FIXED_EVIDENCE_NAME_REQUIRED')
    path = EVIDENCE / name
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    require(len(raw) <= 4 * 1024 * 1024, 'JSON_EVIDENCE_LIMIT')
    with path.open('xb') as stream:
        stream.write(raw)


TOOLS_INPUT_PATH = ROOT / 'tools/desktop_label_browser_inputs.json'
TOOLS_ADMISSION_PATH = ROOT / 'tools/desktop_label_browser_admission.json'

def source_snapshot():
    raw = regular(TOOLS_INPUT_PATH, 1024 * 1024)
    admitted = json.loads(regular(TOOLS_ADMISSION_PATH, 1024 * 1024))
    require(set(admitted) == {'version', 'execution_hold', 'source_inputs_sha256', 'source_count',
                             'expected_ids', 'expected_capture_names', 'required_linux_launcher'}
            and admitted['version'] == 1 and admitted['expected_ids'] == list(EXPECTED_IDS)
            and admitted['expected_capture_names'] == list(EXPECTED_CAPTURES)
            and admitted['required_linux_launcher'] is True, 'FIXED_ADMISSION_SCHEMA')
    require(admitted.get('execution_hold') is None, 'DESKTOP_BROWSER_EXECUTION_UNADMITTED')
    require(hashlib.sha256(raw).hexdigest() == admitted['source_inputs_sha256'], 'SOURCE_SELECTION_PIN')
    rows = json.loads(raw)['sources']
    require(len(rows) == admitted['source_count'] and len({r['path'] for r in rows}) == len(rows),
            'EXACT_SOURCE_SCOPE')
    result = []
    for row in rows:
        name = row['path']
        require(type(name) is str and not Path(name).is_absolute() and '..' not in Path(name).parts,
                'SOURCE_PATH_INVALID')
        path = ROOT / name
        for ancestor in (path, *path.parents):
            require(not ancestor.is_symlink(), 'SOURCE_SYMLINK_REFUSED')
        require(path.resolve().is_relative_to(ROOT), 'SOURCE_CONTAINMENT')
        require(path.stat().st_mode & 0o222 == 0, 'SOURCE_MUST_BE_READ_ONLY')
        data = regular(path, 4 * 1024 * 1024)
        actual = hashlib.sha256(data).hexdigest()
        require(actual == row['sha256'] and len(data) == row['bytes'], 'SOURCE_BYTES_CHANGED')
        result.append({'path': name, 'sha256': actual, 'bytes': len(data)})
    return result


SETUP_CANCEL_IDS = tuple(SETUP_CANCEL_SPECS)
SETUP_NONCE_HEADER = 'x-ss-fixture-setup-read'


def owned_setup_target(row, cap, server):
    return (cap['case_id'] in SETUP_CANCEL_IDS and row.get('allowed') is True
        and row.get('method') == 'GET' and row.get('route') == '/api/cloud/setup-status'
        and row.get('resource_type') == 'fetch' and row.get('query_present') is False
        and row.get('owned_blob') is False and row.get('terminal') == 'failed' and row.get('status') is None
        and row.get('failure_class') == 'Aborted'
        and row.get('failure_sha256') == hashlib.sha256(b'net::ERR_ABORTED').hexdigest()
        and row.get('owned_page_id') == cap['page_id'] == server['page_id']
        and row.get('sequence') == cap['target_request_sequence'] == server['client_request_sequence']
        and row.get('setup_contract_id') == cap['id'] == server['contract_id']
        and row.get('setup_nonce_sha256') == server['nonce_sha256']
        and row.get('session_context_sha256') == server['request_session_context_sha256']
        and server['target'] is True and server['original_headers_match'] is True
        and server['server_service_context_sha256'] == cap['old_service_context_sha256'])


class BrowserCase:
    def __init__(self, browser, fixture, case_id, total_capture_bytes):
        self.fixture, self.case_id = fixture, case_id
        self.network, self.console, self.errors, self.assertions = [], [], [], []
        self._requests = {}
        self.setup_contract, self.setup_contracts = None, []
        self.context_close_started_at = None
        self._dui06_poll_responses = {}
        self.natural_poll_completion = None
        self.label_requests = []
        self.captures, self.downloads = [], []
        self.presentation_probes = []
        self.download_events, self._download_objects = [], {}
        self._expected_download = None
        self.total_capture_bytes = total_capture_bytes
        self.overflow = False
        self.bootstrap_complete = False
        self.context_closed = False
        self.pages = []
        self.context = browser.new_context(viewport={'width': 1280, 'height': 900},
            accept_downloads=True, ignore_https_errors=False, service_workers='block', locale='en-US')
        self.context.route('**/*', self._route)
        self.context.on('request', self._request)
        self.context.on('response', self._response)
        self.context.on('requestfinished', lambda r: self._terminal(r, 'finished'))
        self.context.on('requestfailed', lambda r: self._terminal(r, 'failed'))
        self.context.on('page', self._page)
        self.page = self.context.new_page()
        self.context.set_default_timeout(15000)

    def _add(self, collection, row):
        if len(collection) >= MAX_ROWS:
            self.overflow = True
        else:
            collection.append(row)

    def check(self, condition, code):
        require(condition, code)
        require(re.fullmatch(r'[A-Z][A-Z0-9_]{0,95}', code) is not None, 'ASSERTION_CODE_INVALID')
        self.assertions.append(code)

    def _classify(self, request):
        url = request.url
        blob = re.fullmatch(r'blob:' + re.escape(self.fixture.origin) + r'/[a-f0-9-]{36}', url)
        if blob:
            return '/[owned-blob-download]', request.method == 'GET', True
        value = urlsplit(url)
        local = value.scheme + '://' + value.netloc == self.fixture.origin
        path = self.fixture.route(url) if local else '/[external]'
        allowed = (local and not value.query and not value.fragment and
                   (request.method == 'GET' and path in GET_ROUTES or
                    request.method == 'POST' and (path in POST_ROUTES or
                        self.case_id == 'ASUI01' and path == '/api/cloud/mfa-verify')))
        return path if allowed else '/[unallowlisted]', allowed, False

    def arm_setup_cancellation(self, page, auth_route, *, transition_name):
        specs = SETUP_CANCEL_SPECS.get(self.case_id, ())
        slot = len(self.setup_contracts)
        self.check(specs and slot < len(specs) and specs[slot] == (transition_name, auth_route)
                   and page in self.pages and not page.is_closed()
                   and self.context_close_started_at is None
                   and (self.setup_contract is None or self.setup_contract['complete']),
                   'ONE_EXACT_PRESCRIBED_NATIVE_SETUP_TRANSITION_AT_A_TIME')
        nonce, registered = os.urandom(16).hex(), time.monotonic()
        context = self.fixture.session_hash()
        old_auth_context_sha256 = fingerprint(auth_context_value(self.fixture.service.cloud.auth_context()))
        ident = self.fixture.register_setup_contract(nonce, self.pages.index(page), auth_route, transition_name)
        cap = {'id': ident, 'case_id': self.case_id, 'page_id': self.pages.index(page),
            'transition_name': transition_name, 'transition_index': slot,
            'auth_route': auth_route, 'registered_at': registered, 'gesture_started_at': time.monotonic(),
            'old_service_context_sha256': context, 'old_auth_context_sha256': old_auth_context_sha256,
            'gesture_ended_at': None, 'complete': False,
            'consumed_once': False, '_nonce': nonce, '_page': page, '_target_request': None,
            '_admission_request': None, '_auth_request': None, '_reads': []}
        self.setup_contracts.append(cap)
        self.setup_contract = cap
        return cap
    def _continue_setup_request(self, route):
        cap, request = self.setup_contract, route.request
        if cap is None or cap['complete'] or request.frame.page is not cap['_page']:
            return False
        row = self._requests.get(request)
        require(row is not None and row['owned_page_id'] == cap['page_id'],
                'EXACT_OBSERVED_SETUP_REQUEST_PAGE')
        path = self.fixture.route(request.url)
        headers = request.all_headers()
        require(SETUP_NONCE_HEADER not in headers, 'NO_PREEXISTING_SETUP_CORRELATION_HEADER')
        if request.method == 'GET' and path == '/api/cloud/setup-status':
            require(len(cap['_reads']) < 8 and row['resource_type'] == 'fetch',
                    'BOUNDED_EXACT_SETUP_READS_IN_NATIVE_WINDOW')
            target = cap['_target_request'] is None
            nonce = os.urandom(16).hex()
            self.fixture.register_setup_read(nonce, cap['id'], row['sequence'], cap['page_id'],
                                             headers, row['request_started_at'], target)
            row.update(setup_contract_id=cap['id'], setup_nonce_sha256=fingerprint(nonce),
                       setup_request_identity_sha256=fingerprint((cap['id'], cap['page_id'],
                           row['sequence'], 'GET', '/api/cloud/setup-status')),
                       session_context_sha256=fingerprint(headers['x-ss-local-session'])
                           if headers.get('x-ss-local-session') else None)
            cap['_reads'].append(request)
            if target:
                cap['_target_request'] = request
                cap['target_request_sequence'] = row['sequence']
            route.continue_(headers={**headers, SETUP_NONCE_HEADER: nonce})
            return True
        if (request.method == 'POST' and path == '/api/cloud/auth-intents'
                and type(request.post_data_json) is dict
                and request.post_data_json.get('kind') == cap['auth_route'].rsplit('/', 1)[1]):
            require(cap['_admission_request'] is None and cap['_auth_request'] is None,
                    'ONE_EXACT_NATIVE_ADMISSION_PRECEDES_ORIGINAL_AUTH_REQUEST')
            self.fixture.bind_setup_admission(cap['_nonce'], row['sequence'], cap['page_id'],
                                              headers, request.post_data_json)
            cap['_admission_request'] = request
            cap['admission_request_sequence'] = row['sequence']
            row['setup_native_admission_contract'] = cap['id']
            row['setup_admission_request_identity_sha256'] = fingerprint((
                cap['id'], cap['page_id'], row['sequence'], 'POST', '/api/cloud/auth-intents'))
            row['setup_admission_body_sha256'] = fingerprint(request.post_data_json)
            route.continue_(headers={**headers, SETUP_NONCE_HEADER: cap['_nonce']})
            return True
        if request.method == 'POST' and path == cap['auth_route']:
            require(cap['_auth_request'] is None, 'ONE_EXACT_NATIVE_AUTH_REQUEST_IN_WINDOW')
            self.fixture.bind_setup_auth(cap['_nonce'], row['sequence'], cap['page_id'],
                                         headers, request.post_data_json)
            cap['_auth_request'] = request
            cap['auth_request_sequence'] = row['sequence']
            row['setup_auth_receipt_sha256'] = fingerprint(request.post_data_json['authReceipt'])
            row['setup_native_auth_contract'] = cap['id']
            row['setup_auth_request_identity_sha256'] = fingerprint((
                cap['id'], cap['page_id'], row['sequence'], 'POST', cap['auth_route']))
            route.continue_(headers={**headers, SETUP_NONCE_HEADER: cap['_nonce']})
            return True
        return False

    def release_setup_cancellation(self, cap):
        self.check(cap is self.setup_contract and not cap['complete'], 'OWNED_SETUP_CANCEL_WINDOW_ACTIVE')
        page = cap['_page']
        def completed():
            target = self._requests.get(cap['_target_request'], {})
            auth = self._requests.get(cap['_auth_request'], {})
            return (target.get('terminal') is not None and auth.get('terminal') is not None
                    and any(server['id'] == cap['id'] and server['auth_reply_delivered']
                            for server in self.fixture.setup_evidence()['contracts']))
        self.wait(page, completed, 'REAL_NATIVE_AUTH_AND_SUPERSEDED_READ_BOTH_TERMINAL')
        proof = self.fixture.setup_evidence()
        server_contract = next(server for server in proof['contracts'] if server['id'] == cap['id'])
        target = self._requests[cap['_target_request']]
        server = [r for r in proof['reads'] if r['nonce_sha256'] == target['setup_nonce_sha256']]
        self.check(len(server) == 1 and owned_setup_target(target, cap, server[0]),
                   'EXACT_PREREGISTERED_SETUP_READ_ACTUALLY_CANCELLED')
        auth = self._requests[cap['_auth_request']]
        self.check(auth['terminal'] == 'finished' and auth['status'] == 200
                   and auth.get('setup_auth_reply_sha256') == server_contract['auth_reply_sha256'],
                   'ORIGINAL_NATIVE_AUTH_REQUEST_AND_REPLY_COMPLETED')
        # Negative ownership checks never issue or alter an HTTP request.
        for field, wrong in (('method', 'POST'), ('route', '/api/receipts'),
                ('owned_page_id', cap['page_id'] + 1), ('sequence', target['sequence'] + 1),
                ('setup_nonce_sha256', '0' * 64), ('session_context_sha256', 'wrong-context'),
                ('status', 200), ('failure_class', 'Other')):
            self.check(not owned_setup_target(dict(target, **{field: wrong}), cap, server[0]),
                       'WRONG_SETUP_CANCEL_OWNERSHIP_IS_REJECTED')
        self.check(not owned_setup_target(target, dict(cap, case_id='ASUI02'), server[0])
                   and not owned_setup_target(target, dict(cap, id='wrong-contract'), server[0])
                   and not owned_setup_target(target, cap,
                       dict(server[0], server_service_context_sha256='wrong-generation')),
                   'WRONG_CASE_CONTRACT_OR_REAL_CONTEXT_IS_REJECTED')
        self.check(cap['gesture_started_at'] <= target['request_started_at'] <= target['terminal_at']
                   and cap['gesture_started_at'] <= auth['request_started_at'] <= auth['terminal_at'],
                   'CANCEL_AND_AUTH_OCCUR_INSIDE_REGISTERED_NATIVE_WINDOW')
        cap['gesture_ended_at'] = time.monotonic()
        self.fixture.release_setup_reply(cap['id'], target['terminal_at'])
        self.wait(page, lambda: all(r.get('wire_finished_at') is not None
                  for r in self.fixture.setup_evidence()['reads'] if r['target'] and r['contract_id'] == cap['id']),
                  'ORIGINAL_OLD_SETUP_REPLY_RELEASED_AND_WIRE_FINISHED')

    def complete_setup_cancellation(self, cap, *, signed_in):
        self.check(cap is self.setup_contract and cap['gesture_ended_at'] is not None
                   and not cap['complete'], 'OWNED_SETUP_OWNER_PROOF_ONCE')
        page, current = cap['_page'], self.fixture.session_hash()
        self.check((current is not None) == signed_in, 'REAL_REPLACEMENT_SERVICE_SESSION_CONTEXT')
        auth = self._requests[cap['_auth_request']]
        def replacements():
            return [r for r in self.network if r.get('setup_contract_id') == cap['id']
                and r['sequence'] != cap['target_request_sequence']
                and r['session_context_sha256'] == current and r['status'] == 200
                and r['terminal'] == 'finished' and r['request_started_at'] >= auth['request_started_at']]
        self.wait(page, lambda: len(replacements()) == 1, 'ONE_COMPLETED_CURRENT_OWNER_SETUP_READ')
        chosen = replacements()[0]
        self.check(page.locator('#cloudWorkspace' if signed_in else '#cloudSignin').is_visible()
                   and not page.locator('#cloudSignin' if signed_in else '#cloudWorkspace').is_visible(),
                   'LATE_OLD_SETUP_REPLY_CANNOT_REPLACE_VISIBLE_NATIVE_OWNER')
        if signed_in:
            saved = self.fixture.service.cloud._saved()
            self.check(saved is not None and page.locator('#cloudStoreName').text_content() == saved['store'],
                       'VISIBLE_CURRENT_STORE_MATCHES_REAL_SAVED_SESSION')
        self.wait(page, lambda: all(row['wire_finished_at'] is not None
                  for row in self.fixture.setup_evidence()['reads'] if row['contract_id'] == cap['id']),
                  'EVERY_CURRENT_TRANSITION_REPLY_WIRE_FINISHED')
        owner_proven_at = time.monotonic()
        self.fixture.finish_setup_contract(cap['id'], owner_proven_at)
        cap.update(complete=True, replacement_request_sequence=chosen['sequence'],
                   replacement_nonce_sha256=chosen['setup_nonce_sha256'],
                   replacement_service_context_sha256=current,
                   replacement_owner_proven_at=owner_proven_at, replacement_signed_in=signed_in,
                   visible_owner_verified=True)

    def _route(self, route):
        _, allowed, _ = self._classify(route.request)
        if allowed:
            if not self._continue_setup_request(route):
                route.continue_()
        else:
            route.abort('blockedbyclient')

    def _request(self, request):
        path, allowed, blob = self._classify(request)
        try:
            page_id = self.pages.index(request.frame.page)
        except Exception:
            page_id = None
        row = {'request_started_at': time.monotonic(), 'owned_page_id': page_id,
               'sequence': len(self.network), 'method': request.method if request.method in ('GET', 'POST') else 'OTHER',
               'route': path, 'allowed': allowed, 'owned_blob': blob, 'status': None, 'terminal': None,
               'resource_type': request.resource_type, 'query_present': bool(urlsplit(request.url).query)}
        if self.case_id in AUTH_SETUP_IDS + SETUP_CANCEL_IDS and path == '/api/cloud/setup-status':
            nonce = request.headers.get('x-ss-local-session', '')
            require(nonce == '' or re.fullmatch(r'[a-f0-9]{32}', nonce), 'BOUNDED_CURRENT_SETUP_SESSION_HEADER')
            row['session_context_sha256'] = fingerprint(nonce) if nonce else None
        self._requests[request] = row
        self._add(self.network, row)
        if path == '/api/receipts/{receipt}/labels':
            try:
                value = request.post_data_json
                require(type(value) is dict and set(value) == {'layout', 'dpi', 'copyOffset', 'copyCount', 'jobId'},
                        'OBSERVED_LABEL_REQUEST_SHAPE')
                require(type(value['layout']) is str and type(value['jobId']) is str
                        and all(type(value[key]) is int for key in ('dpi', 'copyOffset', 'copyCount'))
                        and value['layout'] == 'side' and value['dpi'] == 203 and value['copyOffset'] == 0
                        and value['copyCount'] == 1 and re.fullmatch(r'[a-f0-9-]{36}', value['jobId']),
                        'OBSERVED_LABEL_REQUEST_TERMS')
                nonce = request.headers.get('x-ss-local-session', '')
                require(re.fullmatch(r'[a-f0-9]{32}', nonce), 'REAL_STAFF_SESSION_HEADER_REQUIRED')
                row['job_key_sha256'] = fingerprint(value['jobId'])
                row['staff_context_sha256'] = fingerprint(nonce)
                row['copy_offset'], row['copy_count'] = value['copyOffset'], value['copyCount']
            except Exception:
                row['label_shape_error'] = True
            self.label_requests.append(row)

    def _response(self, response):
        row = self._requests.get(response.request)
        if row is None:
            self.overflow = True
            return
        row['status'] = response.status
        if (self.case_id == 'DUI06' and row['method'] == 'GET'
                and row['route'] in ('/api/receipts', '/api/receipts/{receipt}/pricing')):
            if response.request in self._dui06_poll_responses or len(self._dui06_poll_responses) >= MAX_ROWS:
                self.overflow = True
            else:
                self._dui06_poll_responses[response.request] = response
        headers = response.headers
        row['mime'] = headers.get('content-type', '').split(';', 1)[0].lower()
        row['no_store'] = headers.get('cache-control') == 'no-store'
        row['nosniff'] = headers.get('x-content-type-options') == 'nosniff'
        row['frame_deny'] = headers.get('x-frame-options') == 'DENY'
        row['referrer_none'] = headers.get('referrer-policy') == 'no-referrer'
        row['self_csp'] = (headers.get('content-security-policy', '').startswith("default-src 'self';")
                           and "script-src 'self';" in headers.get('content-security-policy', ''))

    def _terminal(self, request, terminal):
        row = self._requests.get(request)
        if row is None:
            self.overflow = True
            return
        row['terminal'] = terminal
        row['terminal_at'] = time.monotonic()
        cap = self.setup_contract
        if cap is not None and request is cap['_admission_request'] and terminal == 'finished':
            response = request.response()
            require(response is not None and row['status'] == 200,
                    'REAL_NATIVE_ADMISSION_RESPONSE_BEFORE_ORIGINAL_AUTH')
            raw = response.body()
            require(0 < len(raw) <= 4096, 'BOUNDED_ORIGINAL_PUBLIC_ADMISSION_REPLY')
            body = json.loads(raw.decode('utf-8'))
            require(type(body) is dict and set(body) == {'authContext', 'authReceipt'},
                    'ACTUAL_ADMISSION_REPLY_CLOSED_SHAPE')
            context = auth_context_value(body['authContext'])
            receipt = auth_receipt_value(body['authReceipt'], context)
            row.update(setup_admission_reply_sha256=hashlib.sha256(raw).hexdigest(),
                setup_admission_context_sha256=fingerprint(context),
                setup_admission_receipt_sha256=fingerprint(receipt))
        if cap is not None and request is cap['_auth_request'] and terminal == 'finished':
            response = request.response()
            require(response is not None and row['status'] == 200,
                    'REAL_NATIVE_AUTH_RESPONSE_BEFORE_OWNER_PROOF')
            raw = response.body()
            require(0 < len(raw) <= 65536, 'BOUNDED_ORIGINAL_PUBLIC_AUTH_REPLY')
            row['setup_auth_reply_sha256'] = hashlib.sha256(raw).hexdigest()
            row['setup_auth_reply_context_sha256'] = fingerprint(auth_context_value(
                json.loads(raw.decode('utf-8')).get('authContext')))
        if terminal == 'failed':
            failure = request.failure or ''
            # Blob handoff may abort a navigation only when a real matching
            # download was observed. HTTP aborts are never admitted here.
            row['owned_blob_abort'] = row['owned_blob'] and failure == 'net::ERR_ABORTED'
            row['failure_sha256'] = hashlib.sha256(failure.encode()).hexdigest()
            row['failure_class'] = ('Aborted' if failure == 'net::ERR_ABORTED'
                                    else 'NoDetail' if failure == '' else 'Other')

    def _page(self, page):
        self.pages.append(page)
        page.on('console', self._console)
        page.on('pageerror', lambda e: self._add(self.errors, {'code': 'UNEXPECTED_PAGE_ERROR',
            'message_sha256': hashlib.sha256(str(e).encode()).hexdigest()}))
        page.on('crash', lambda: self._add(self.errors, {'code': 'PAGE_CRASH'}))
        page.on('download', lambda download: self._download_event(page, download))
        page.on('dialog', lambda dialog: self._dialog(page, dialog))

    def _dialog(self, page, dialog):
        self._add(self.errors, {'code': 'UNEXPECTED_BROWSER_DIALOG'})
        dialog.dismiss()

    def _download_event(self, page, download):
        if len(self.download_events) >= MAX_ROWS:
            self.overflow = True
            return
        pending = self._expected_download
        owned_blob = re.fullmatch(r'blob:' + re.escape(self.fixture.origin) + r'/[a-f0-9-]{36}',
                                  download.url) is not None
        filename = download.suggested_filename
        expected = bool(pending is not None and not pending['used']
                        and owned_blob and page in self.pages and filename == pending['filename'])
        row = {'sequence': len(self.download_events), 'expected': expected,
               'kind': pending['kind'] if expected else 'UNEXPECTED',
               'owned_blob': owned_blob, 'owned_page': page in self.pages,
               'filename_sha256': hashlib.sha256(filename.encode()).hexdigest()}
        self._add(self.download_events, row)
        self._download_objects[download] = row['sequence']
        if expected:
            pending['used'] = True
            pending['event_sequence'] = row['sequence']
        else:
            self._add(self.errors, {'code': 'UNEXPECTED_BROWSER_DOWNLOAD_EVENT'})

    def _console(self, message):
        location = message.location
        value = urlsplit(location.get('url', ''))
        path = self.fixture.route(location.get('url', '')) if value.scheme + '://' + value.netloc == self.fixture.origin else '/[external]'
        match = re.fullmatch(r'Failed to load resource: the server responded with a status of (400|409|502|503) \([A-Za-z ]+\)', message.text)
        status = int(match[1]) if match else None
        expected = (message.type == 'error' and path == '/api/receipts/{receipt}/labels'
                    and status == EXPECTED_HTTP_ERROR.get(self.case_id))
        self._add(self.console, {'type': message.type, 'route': path,
            'message_sha256': hashlib.sha256(message.text.encode()).hexdigest(),
            'expected_label_http_error': expected, 'status': status})
        if self.case_id == 'ASUI02':
            self.console[-1]['expected_setup_http_error'] = (message.type == 'error'
                and path == '/api/cloud/setup-status' and status == 503)

    def wait(self, page, predicate, code, seconds=20):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if predicate():
                return
            page.wait_for_timeout(50)  # pump real Playwright routing/events
        require(False, code)

    def label_terminal(self, index, status):
        self.wait(self.page, lambda: len(self.label_requests) > index and self.label_requests[index]['terminal'] is not None,
                  'ACTUAL_LABEL_HTTP_TERMINAL_REQUIRED')
        row = self.label_requests[index]
        self.check(row['terminal'] == 'finished' and row['status'] == status, 'EXPECTED_ACTUAL_LABEL_HTTP_STATUS')
        self.check(not row.get('label_shape_error'), 'EXACT_NATIVE_LABEL_REQUEST')
        return row

    def generic_reads(self):
        return sum(r['route'] == '/api/receipts/{receipt}' and r['method'] == 'GET' for r in self.network)

    def bootstrap(self, page):
        from playwright.sync_api import expect
        if not self.fixture.asset_probe:
            source_pins = {row['path']: row for row in json.loads(regular(TOOLS_INPUT_PATH, 1024 * 1024))['sources']}
            self.fixture.probe_assets(STATIC_ASSETS, source_pins)
        page.goto(self.fixture.origin + '/', wait_until='domcontentloaded')
        scripts = {path for path in STATIC_ASSETS if path.endswith('.js')}
        self.wait(page, lambda: all(any(r['route'] == asset and r['status'] == 200 and r['terminal'] == 'finished'
                                      for r in self.network) for asset in scripts), 'REAL14_SCRIPT_BOOTSTRAP_REQUIRED')
        self.check(len(STATIC_ASSETS) == 28, 'FIXED28_REAL_ASSETS')
        expect(page.locator('#version')).to_have_text('2.6.0')
        expect(page.locator('#cloudStoreName')).to_have_text('' if self.case_id == 'ASUI01' else 'fictional-store')
        self.bootstrap_complete = True

    def _capture_png(self, page, name):
        require(name in EXPECTED_CAPTURES and name.startswith(self.case_id + '_'), 'FIXED_CAPTURE_NAME')
        require(not any(r['name'] == name for r in self.captures), 'CAPTURE_REPEATED')
        require(page.url.startswith(self.fixture.origin + '/') and not page.is_closed(), 'CAPTURE_OWNED_PAGE')
        masks = []
        for selector in MASK_SELECTORS:
            locator = page.locator(selector)
            require(locator.count() <= 16, 'CAPTURE_MASK_SCOPE_BOUNDS')
            masks.append(locator)
        # Native screenshot masks do not unhide, mutate app state or alter CSP.
        raw = page.screenshot(type='png', full_page=False, scale='css', animations='disabled',
                              caret='hide', mask=masks, mask_color='#111111', timeout=10000)
        require(24 <= len(raw) <= MAX_SCREENSHOT and raw[:8] == b'\x89PNG\r\n\x1a\n', 'BOUNDED_REAL_PNG_REQUIRED')
        width, height = struct.unpack('>II', raw[16:24])
        require((width, height) == CAPTURE_VIEWPORTS[name], 'EXACT_CAPTURE_VIEWPORT')
        self.total_capture_bytes[0] += len(raw)
        require(self.total_capture_bytes[0] <= MAX_SCREENSHOTS, 'TOTAL_CAPTURE_BYTES')
        with (EVIDENCE / (name + '.png')).open('xb') as stream:
            stream.write(raw)
        self.captures.append({'name': name, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
                              'width': width, 'height': height, 'masked_selectors': list(MASK_SELECTORS)})

    def capture(self, page, name):
        self._capture_png(page, name)  # Original capture is always saved first.
        if name in P3_AFTER:
            self._presentation_probe(page, name)

    def _p3_budget(self, probe, deadline):
        geometry_limit, wait_limit = (6, 0) if probe['hook'] == 'DUI01_done' else (34, 8)
        self.check(time.monotonic() <= deadline and probe['geometry_calls'] <= geometry_limit
                   and probe['wait_calls'] <= wait_limit
                   and probe['resize_calls'] <= 3 and probe['press_calls'] <= 3
                   and probe['scroll_into_view_calls'] <= 1, 'P3_API_BUDGET_AND_DEADLINE')

    def _p3_rect(self, page, probe, deadline, phase, key, selector):
        self._p3_budget(probe, deadline)
        probe['geometry_calls'] += 1
        raw = page.locator(selector).bounding_box(timeout=1500)
        self.check(type(raw) is dict and set(raw) == {'x', 'y', 'width', 'height'}
                   and all(type(raw[k]) in (int, float) and -1000000 < raw[k] < 1000000 for k in raw)
                   and raw['width'] > 0 and raw['height'] > 0, 'P3_RECT_FINITE_AND_BOUNDED')
        rect = {k: float(raw[k]) for k in ('x', 'y', 'width', 'height')}
        probe['geometry'].append({'phase': phase, 'element': key, 'rect': rect})
        self._p3_budget(probe, deadline)
        return rect

    @staticmethod
    def _p3_inside(rect, bounds):
        return (rect['x'] >= bounds['x'] - 1 and rect['y'] >= bounds['y'] - 1
                and rect['x'] + rect['width'] <= bounds['x'] + bounds['width'] + 1
                and rect['y'] + rect['height'] <= bounds['y'] + bounds['height'] + 1)

    def _p3_resize(self, page, probe, deadline, width, height):
        self._p3_budget(probe, deadline)
        probe['resize_calls'] += 1
        page.set_viewport_size({'width': width, 'height': height})
        self._p3_budget(probe, deadline)

    def _p3_png(self, page, probe, deadline, name):
        self._p3_budget(probe, deadline)
        self._capture_png(page, name)
        probe['captures'].append(name)
        self._p3_budget(probe, deadline)

    def _presentation_probe(self, page, original):
        from playwright.sync_api import expect
        self.check(page is self.page and original in P3_AFTER
                   and original.startswith(self.case_id + '_')
                   and not self.presentation_probes, 'P3_PROBE_NAME_AND_OWNER')
        start = time.monotonic()
        deadline = start + (7 if original == 'DUI01_done' else 5)
        probe = {'hook': original, 'status': 'FAIL', 'restore_setter_completed': False,
                 'resize_calls': 0, 'geometry_calls': 0, 'press_calls': 0,
                 'scroll_into_view_calls': 0, 'captures': [], 'geometry': [],
                 'wait_calls': 0, 'settlement_samples': [],
                 'warning_length': 0, 'warning_sha256': None, 'elapsed_seconds': 0.0}
        failure = None
        try:
            if original == 'DUI01_done':
                self._p3_resize(page, probe, deadline, 1366, 768)
                viewport = {'x': 0, 'y': 0, 'width': 1366, 'height': 768}
                main = self._p3_rect(page, probe, deadline, 'done_notice', 'main', 'main')
                notice = self._p3_rect(page, probe, deadline, 'done_notice', 'toast', '#toast')
                pdf = self._p3_rect(page, probe, deadline, 'done_notice', 'pdf', '#printLabels')
                self._p3_rect(page, probe, deadline, 'done_notice', 'row_count', '#statRows')
                self.check(page.locator('#toast').is_visible()
                           and self._p3_inside(pdf, main) and self._p3_inside(pdf, viewport)
                           and notice['y'] + notice['height'] <= main['y'] + 1,
                           'P3_COMPLETION_PRIMARY_VISIBLE')
                self.check(page.locator('#statRows').inner_text(timeout=1500) == '1 card row',
                           'P3_SINGULAR_CARD_ROW')
                self._p3_png(page, probe, deadline, P3_AFTER[original][0])
                expect(page.locator('#toast')).not_to_be_visible(timeout=5500)
                self._p3_budget(probe, deadline)
                main = self._p3_rect(page, probe, deadline, 'done_clear', 'main', 'main')
                pdf = self._p3_rect(page, probe, deadline, 'done_clear', 'pdf', '#printLabels')
                self.check(self._p3_inside(pdf, main) and self._p3_inside(pdf, viewport),
                           'P3_COMPLETION_PRIMARY_VISIBLE')
                self._p3_png(page, probe, deadline, P3_AFTER[original][1])
            else:
                warning = page.locator('#toast').inner_text(timeout=1500)
                self.check(0 < len(warning) <= 4096 and 'staff role changed' in warning
                           and 'retry the same pair or use saved-job recovery' in warning,
                           'P3_REAL_WARNING_RETAINED')
                probe['warning_length'] = len(warning)
                probe['warning_sha256'] = hashlib.sha256(warning.encode('utf-8')).hexdigest()
                self._p3_resize(page, probe, deadline, 390, 844)
                narrow = {}
                for key, selector in (('main', 'main'), ('toast', '#toast'),
                        ('layout', '#labelLayout'), ('resolution', '#printerDpi'),
                        ('start', '#labelCopyStart'), ('count', '#labelCopyCount'),
                        ('checkbox', '#labelSeparateReprint'), ('checkbox_label', '.label-reprint-choice'),
                        ('recovery', '#recoverOrdinaryLabels'), ('primary', '#labelsOnly')):
                    narrow[key] = self._p3_rect(page, probe, deadline, 'narrow', key, selector)
                main, notice = narrow['main'], narrow['toast']
                self.check(page.locator('#toast').is_visible()
                           and notice['y'] + notice['height'] <= main['y'] + 1,
                           'P3_NOTICE_MAIN_DISJOINT')
                choices = [narrow[k] for k in ('layout', 'resolution', 'start', 'count', 'recovery')]
                checkbox, label = narrow['checkbox'], narrow['checkbox_label']
                self.check(all(r['x'] >= main['x'] - 1
                               and r['x'] + r['width'] <= main['x'] + main['width'] + 1 for r in choices)
                           and abs(narrow['start']['x'] - narrow['count']['x']) <= 2
                           and narrow['count']['y'] > narrow['start']['y']
                           and self._p3_inside(checkbox, label) and label['height'] <= 40,
                           'P3_NARROW_CONTROLS_AND_CHECKBOX')
                self._p3_png(page, probe, deadline, P3_AFTER[original][0])
                self._p3_budget(probe, deadline)
                probe['press_calls'] += 1
                page.locator('#labelsOnly').press('PageDown', timeout=1500)
                self._p3_budget(probe, deadline)
                after = {key: self._p3_rect(page, probe, deadline, 'narrow_scrolled', key, selector)
                         for key, selector in (('main', 'main'), ('toast', '#toast'), ('primary', '#labelsOnly'))}
                self.check(abs(after['primary']['y'] - narrow['primary']['y']) >= 4
                           and all(abs(after[key][field] - narrow[key][field]) <= 2
                                   for key in ('main', 'toast') for field in ('x', 'y', 'width', 'height'))
                           and page.locator('#toast').is_visible()
                           and after['toast']['y'] + after['toast']['height'] <= after['main']['y'] + 1,
                           'P3_ACTUAL_MAIN_SCROLL')
                self._p3_png(page, probe, deadline, P3_AFTER[original][1])
                self._p3_resize(page, probe, deadline, 390, 480)
                probe['scroll_into_view_calls'] += 1
                page.locator('#toast').scroll_into_view_if_needed(timeout=1500)
                self._p3_budget(probe, deadline)
                short = {key: self._p3_rect(page, probe, deadline, 'short_notice', key, selector)
                         for key, selector in (('main', 'main'), ('shell', '.app-shell'), ('toast', '#toast'))}
                viewport = {'x': 0, 'y': 0, 'width': 390, 'height': 480}
                self.check(page.locator('#toast').is_visible()
                           and page.locator('#toast').inner_text(timeout=1500) == warning
                           and self._p3_inside(short['toast'], viewport)
                           and short['toast']['y'] + short['toast']['height'] <= short['main']['y'] + 1,
                           'P3_PROGRAMMATIC_SHORT_NOTICE_REACHABLE')
                self._p3_png(page, probe, deadline, P3_AFTER[original][2])
                probe['press_calls'] += 1
                page.locator('#labelsOnly').press('End', timeout=1500)
                self._p3_budget(probe, deadline)
                for sample_index in range(9):
                    if sample_index:
                        self._p3_budget(probe, deadline)
                        probe['wait_calls'] += 1
                        page.wait_for_timeout(100)
                        self._p3_budget(probe, deadline)
                    main = self._p3_rect(page, probe, deadline, 'short_workspace', 'main', 'main')
                    primary = self._p3_rect(page, probe, deadline, 'short_workspace', 'primary', '#labelsOnly')
                    probe['settlement_samples'].append({
                        'index': sample_index, 'wait_calls': probe['wait_calls'],
                        'geometry_start': len(probe['geometry']) - 2,
                        'elapsed_seconds': time.monotonic() - start})
                    if self._p3_inside(primary, main) and self._p3_inside(primary, viewport):
                        break
                final_warning = page.locator('#toast').inner_text(timeout=1500)
                self.check(self._p3_inside(primary, main) and self._p3_inside(primary, viewport)
                           and page.locator('#toast').is_visible() and final_warning == warning
                           and len(final_warning) == probe['warning_length']
                           and hashlib.sha256(final_warning.encode('utf-8')).hexdigest() == probe['warning_sha256'],
                           'P3_SHORT_WORKSPACE_REACHABLE')
                self._p3_png(page, probe, deadline, P3_AFTER[original][3])
        except BaseException as error:
            failure = error
        finally:
            # Preserve original failure while always attempting the exact restore.
            try:
                probe['resize_calls'] += 1
                page.set_viewport_size({'width': 1280, 'height': 900})
                probe['restore_setter_completed'] = True
                self._p3_budget(probe, deadline)
            except BaseException as error:
                if failure is None:
                    failure = error
            probe['elapsed_seconds'] = time.monotonic() - start
            if failure is None:
                probe['status'] = 'PASS'
            self.presentation_probes.append(probe)
        if failure is not None:
            raise failure
    def complete_natural_receipt_poll(self):
        """Observe one ordinary read pair before DUI06 close, without triggering it.

        Observer callback clocks/order are not browser initiator/issuance proof.
        Later requests remain in the original ledger and final strict oracle.
        """
        self.check(self.case_id == 'DUI06' and self.context_close_started_at is None
                   and len(self.pages) == 1 and self.setup_contract is None
                   and not self.setup_contracts, 'DUI06_POLL_COMPLETION_BEFORE_CLOSE')
        started = time.monotonic()
        deadline = started + 8
        floor = len(self.network)
        baseline = self.fixture.durable()
        proof = {'version': 1, 'status': 'WAITING', 'selection': None,
            'armed_at': started, 'verified_at': None, 'sequence_floor': floor,
            'receipts_sequence': None, 'pricing_sequence': None, 'owned_page_id': 0,
            'receipt_identity_sha256': fingerprint(self.fixture.ident),
            'wait_calls': 0, 'observations': 0, 'native_request_response_pairs': False,
            'done_view_visible': False, 'print_enabled': False,
            'all_observed_http_finished': False, 'observed_http_count': 0,
            'last_observed_sequence': None, 'durable_unchanged': False}
        self.natural_poll_completion = proof

        def candidates(route, exact_url):
            return [(request, row) for request, row in self._requests.items()
                if row['allowed'] is True and row['method'] == 'GET'
                and row['resource_type'] == 'fetch' and row['owned_blob'] is False
                and row['query_present'] is False and row['owned_page_id'] == 0
                and row['route'] == route and request.url == exact_url
                and request.frame.page is self.page
                and self.network[row['sequence']] is row]

        def lists():
            return candidates('/api/receipts', self.fixture.origin + '/api/receipts')

        def prices():
            return candidates('/api/receipts/{receipt}/pricing',
                self.fixture.origin + '/api/receipts/' + self.fixture.ident + '/pricing')

        def completed(pair):
            if pair is None:
                return False
            request, row = pair
            if row['terminal'] is not None:
                self.check(row['terminal'] == 'finished' and row['status'] == 200,
                           'DUI06_SELECTED_POLL_READ_MUST_FINISH_200')
            response = self._dui06_poll_responses.get(request)
            return (row['terminal'] == 'finished' and row['status'] == 200
                and response is not None and response.request is request
                and response.status == 200 and self._requests.get(request) is row)

        receipt_pair = pricing_pair = None
        try:
            active_prices = [pair for pair in prices() if pair[1]['terminal'] is None]
            active_lists = [pair for pair in lists() if pair[1]['terminal'] is None]
            self.check(len(active_prices) <= 1 and len(active_lists) <= 1,
                       'DUI06_AT_MOST_ONE_CURRENT_READ_OF_EACH_KIND')
            if active_prices:
                pricing_pair = active_prices[0]
                earlier = [pair for pair in lists()
                           if pair[1]['sequence'] < pricing_pair[1]['sequence']]
                self.check(bool(earlier), 'DUI06_INFLIGHT_PRICING_HAS_OBSERVED_RECEIPTS_READ')
                receipt_pair = max(earlier, key=lambda pair: pair[1]['sequence'])
                proof['selection'] = 'INFLIGHT_PRICING'
            elif active_lists:
                receipt_pair = active_lists[0]
                proof['selection'] = 'INFLIGHT_RECEIPTS'
            else:
                proof['selection'] = 'FRESH_OBSERVED_NATURAL_ROUND'
            native_checked = False
            for observation in range(161):
                proof['observations'] = observation + 1
                self.check(time.monotonic() <= deadline and not self.overflow,
                           'DUI06_POLL_COMPLETION_DEADLINE_AND_LEDGER')
                self.check(not any(row['terminal'] == 'failed' for row in self.network
                                   if not row['owned_blob']),
                           'DUI06_NO_FAILED_HTTP_WHILE_SETTLING')
                if receipt_pair is None:
                    new_lists = [pair for pair in lists() if pair[1]['sequence'] >= floor]
                    if new_lists:
                        receipt_pair = min(new_lists, key=lambda pair: pair[1]['sequence'])
                if receipt_pair is not None:
                    proof['receipts_sequence'] = receipt_pair[1]['sequence']
                    if pricing_pair is None:
                        later = [pair for pair in prices()
                                 if pair[1]['sequence'] > receipt_pair[1]['sequence']]
                        if later:
                            pricing_pair = min(later, key=lambda pair: pair[1]['sequence'])
                    if pricing_pair is not None:
                        proof['pricing_sequence'] = pricing_pair[1]['sequence']
                        between = [pair for pair in lists()
                            if receipt_pair[1]['sequence'] < pair[1]['sequence']
                            < pricing_pair[1]['sequence']]
                        self.check(not between, 'DUI06_ONE_ORDERED_RECEIPTS_PRICING_PAIR')
                pair_done = completed(receipt_pair) and completed(pricing_pair)
                if pair_done and not native_checked:
                    proof['done_view_visible'] = self.page.locator('#doneView').is_visible()
                    proof['print_enabled'] = self.page.locator('#printLabels').is_enabled()
                    native_checked = True
                    self.check(proof['done_view_visible'] and proof['print_enabled'],
                               'DUI06_NATIVE_RECOVERED_WORKSPACE_COMPLETE')
                http = [row for row in self.network if not row['owned_blob']]
                if pair_done and native_checked and all(row['terminal'] == 'finished' for row in http):
                    self.check(time.monotonic() <= deadline
                               and self.fixture.durable() == baseline,
                               'DUI06_POLL_READINESS_PRESERVES_DURABLE_PAIR')
                    proof.update(status='PASS', verified_at=time.monotonic(),
                        native_request_response_pairs=True, all_observed_http_finished=True,
                        observed_http_count=len(http),
                        last_observed_sequence=len(self.network) - 1, durable_unchanged=True)
                    self.check(True, 'DUI06_ORIGINAL_NATURAL_READ_ROUND_FINISHED_BEFORE_CLOSE')
                    return
                if observation == 160:
                    break
                proof['wait_calls'] += 1
                self.page.wait_for_timeout(50)
            self.check(False, 'DUI06_NATURAL_POLL_COMPLETION_REQUIRED')
        except BaseException:
            proof['status'] = 'FAIL'
            proof['verified_at'] = time.monotonic()
            raise


    def download(self, page, kind):
        from contextlib import closing
        import pypdfium2 as pdfium
        import zxingcpp
        import station_receiving_label_render as raster
        self.check(kind in ('pdf', 'zpl'), 'TYPED_REAL_DOWNLOAD')
        if kind == 'pdf':
            link = page.locator('#printLabels')
        else:
            page.locator('#doneView details.other-files > summary').click()
            link = page.locator('#outputFiles a').filter(has_text='Zebra ZPL')
        require(self._expected_download is None, 'NO_OVERLAPPING_EXPECTED_DOWNLOAD')
        pair_before = self.fixture.durable()
        pending = {'kind': kind, 'filename': pair_before['files'][kind]['name'],
                   'used': False, 'event_sequence': None}
        self._expected_download = pending
        try:
            with page.expect_download(timeout=20000) as observed:
                link.click()
            actual = observed.value
            require(pending['used'] and pending['event_sequence'] is not None
                    and self._download_objects.get(actual) == pending['event_sequence'],
                    'REAL_DOWNLOAD_EVENT_CORRELATED_TO_EXPECTED_CLICK')
        finally:
            self._expected_download = None
        require(actual.failure() is None, 'BROWSER_DOWNLOAD_FAILED')
        pair = self.fixture.durable()
        require(pair == pair_before, 'EXPECTED_DOWNLOAD_PRESERVES_DURABLE_PAIR')
        expected = pair['files'][kind]
        require(actual.suggested_filename == expected['name'], 'REAL_DOWNLOAD_NAME')
        target = RUNTIME / (self.case_id + '-' + kind + '-download.' + kind)
        require(not target.exists(), 'DOWNLOAD_TARGET_MUST_BE_FRESH')
        actual.save_as(target)
        owned_identity = (target.lstat().st_dev, target.lstat().st_ino)
        raw = regular(target, MAX_DOWNLOAD)
        require(len(raw) == expected['bytes'] and hashlib.sha256(raw).hexdigest() == expected['sha256'],
                'BROWSER_HTTP_DISK_JOURNAL_BYTES_EQUAL')
        sku = self.fixture.expected_sku()
        if kind == 'pdf':
            with closing(pdfium.PdfDocument(target)) as document:
                require(len(document) == 1, 'REAL_DOWNLOADED_PDF_PAGE_COUNT')
                with closing(document[0]) as pdf_page:
                    with closing(pdf_page.render(scale=203 / 72)) as bitmap:
                        view = bitmap.to_pil()
                        try:
                            owned = view.copy()
                        finally:
                            view.close()
                        with closing(owned) as image:
                            require(sku in [value.text for value in zxingcpp.read_barcodes(image)],
                                    'ACTUAL_DOWNLOADED_PDF_EXACT_SKU')
        else:
            require(raster.zpl_hex(sku) in raw.decode('ascii') and '^PQ1^XZ' in raw.decode('ascii'),
                    'ACTUAL_DOWNLOADED_ZPL_EXACT_SKU')
        self.downloads.append({'kind': kind, 'bytes': len(raw), 'sha256': expected['sha256'],
                               'verified_http_disk_journal': True, 'actual_pdf_decode': kind == 'pdf',
                               'event_sequence': pending['event_sequence']})
        require((target.lstat().st_dev, target.lstat().st_ino) == owned_identity and not target.is_symlink(),
                'OWNED_DOWNLOAD_IDENTITY_CHANGED')
        target.unlink()  # exact file created only by this owned download

    def snapshot(self):
        # Called only after browser.close has completed. No exported ledger
        # retains references mutated by Playwright callbacks or HTTP threads.
        return copy.deepcopy({'network': self.network, 'console': self.console,
            'errors': self.errors, 'overflow': self.overflow, 'captures': self.captures,
            'presentation_probes': self.presentation_probes,
            'natural_poll_completion': self.natural_poll_completion,
            'downloads': self.downloads, 'download_events': self.download_events,
            'expected_download_active': self._expected_download is not None,
            'context_closed': self.context_closed,
            'context_close_started_at': self.context_close_started_at,
            'setup_cancellation': [{k: v for k, v in cap.items() if not k.startswith('_')}
                                   for cap in self.setup_contracts],
            'all_pages_closed': all(page.is_closed() for page in self.pages)})

    def provisional_setup_cancellation(self):
        caps = self.setup_contracts
        self.check(self.case_id == 'MRUI06' and len(caps) == 2
                   and self.context_close_started_at is None,
                   'MRUI06_TWO_EXACT_LIVE_NONCONSUMING_CANDIDATES_ONLY')
        current = self.fixture.session_hash()
        for cap in caps:
            self.check(cap['complete'] and not cap['consumed_once']
                       and cap['_page'] in self.pages and not cap['_page'].is_closed(),
                       'EACH_PROVISIONAL_CONTRACT_IS_COMPLETE_UNCONSUMED_AND_LIVE')
            target, auth, admission = cap['_target_request'], cap['_auth_request'], cap['_admission_request']
            self.check(admission is not None
                       and self._requests.get(admission) is self.network[cap['admission_request_sequence']]
                       and admission.frame.page is cap['_page'], 'PROVISIONAL_ACTUAL_ADMISSION_REQUEST_IDENTITY')
            self.check(target is not None and auth is not None
                       and self._requests.get(target) is self.network[cap['target_request_sequence']]
                       and self._requests.get(auth) is self.network[cap['auth_request_sequence']]
                       and target.frame.page is auth.frame.page is cap['_page'],
                       'PROVISIONAL_ACTUAL_REQUEST_OBJECT_AND_PAGE_IDENTITY')
            page, signed_in = cap['_page'], current is not None
            self.check(page.locator('#cloudWorkspace' if signed_in else '#cloudSignin').is_visible()
                       and not page.locator('#cloudSignin' if signed_in else '#cloudWorkspace').is_visible(),
                       'PROVISIONAL_CURRENT_NATIVE_OWNER_MATCHES_REAL_SERVICE')
            if signed_in:
                saved = self.fixture.service.cloud._saved()
                self.check(saved is not None and page.locator('#cloudStoreName').text_content() == saved['store'],
                           'PROVISIONAL_VISIBLE_STORE_MATCHES_CURRENT_REAL_SESSION')
        candidate = {'network': copy.deepcopy(self.network),
            'setup_cancellation': [{k: copy.deepcopy(v) for k, v in cap.items() if not k.startswith('_')}
                                   for cap in caps],
            'context_close_started_at': None, 'context_closed': False, 'all_pages_closed': False}
        allowed = self.validate_setup_cancellation(candidate, self.fixture.evidence(), consume=False)
        self.check(allowed == {cap['target_request_sequence'] for cap in caps},
                   'ONLY_THE_TWO_EXACT_TRANSITION_READS_ARE_PROVISIONAL_CANDIDATES')
        checked_at = time.monotonic()
        for cap in caps:
            row = self._requests[cap['_target_request']]
            self.check(not cap['consumed_once'] and row['terminal'] == 'failed'
                       and row['status'] is None and 'owned_setup_cancellation' not in row,
                       'PROVISIONAL_READ_REMAINS_RAW_FAILED_AND_UNCONSUMED')
            cap['provisional_candidate_checked_at'] = checked_at
            cap['provisional_current_service_context_sha256'] = current
        return allowed
    def validate_setup_cancellation(self, final, owned, *, consume=True):
        self.check(type(consume) is bool and (consume or self.case_id == 'MRUI06'),
                   'ONLY_FINAL_OR_FIXED_MRUI06_PROVISIONAL_PROOF')
        caps, proof = final['setup_cancellation'], owned['setup_cancellation']
        specs = SETUP_CANCEL_SPECS.get(self.case_id, ())
        if not specs:
            self.check(caps == [] and proof == {'contracts': [], 'reads': []},
                       'NO_SETUP_CANCEL_CAPABILITY_OUTSIDE_FIXED_CASES')
            return set()
        server_caps = proof['contracts']
        self.check(type(caps) is list and len(caps) == len(server_caps) == len(specs)
                   and tuple((cap['transition_name'], cap['auth_route']) for cap in caps) == specs
                   and tuple((cap['transition_name'], cap['auth_route']) for cap in server_caps) == specs
                   and [cap['id'] for cap in caps] == [cap['id'] for cap in server_caps]
                   and len({cap['id'] for cap in caps}) == len(caps)
                   and len(self.setup_contracts) == len(caps)
                   and [cap['id'] for cap in self.setup_contracts] == [cap['id'] for cap in caps],
                   'EXACT_PRESCRIBED_NAMED_TRANSITIONS_AND_COUNTS')
        reads = proof['reads']
        self.check(len(reads) <= 8 * len(caps)
                   and {row['contract_id'] for row in reads} == {cap['id'] for cap in caps}
                   and len({row['nonce_sha256'] for row in reads}) == len(reads)
                   and len({row['client_request_sequence'] for row in reads}) == len(reads)
                   and {row['sequence'] for row in reads} == set(range(len(reads)))
                   and len({cap['target_request_sequence'] for cap in caps}) == len(caps)
                   and len({cap['auth_request_sequence'] for cap in caps}) == len(caps)
                   and len({cap['admission_request_sequence'] for cap in caps}) == len(caps)
                   and all(row.get('setup_contract_id') in {cap['id'] for cap in caps}
                           for row in final['network'] if row.get('setup_contract_id') is not None),
                   'INJECTIVE_RETAINED_REQUEST_NONCE_AND_SERVER_IDENTITIES')
        for index, (cap, server) in enumerate(zip(caps, server_caps)):
            self.check(cap['transition_index'] == server['transition_index'] == index
                       and server['complete'] and server['owner_proven_at'] == cap['replacement_owner_proven_at']
                       and cap['replacement_owner_proven_at'] <= server['completed_at'],
                       'EACH_NAMED_TRANSITION_SEALED_WITH_OWN_VISIBLE_OWNER_PROOF')
            if index:
                previous, previous_server = caps[index - 1], server_caps[index - 1]
                self.check(previous['replacement_owner_proven_at'] < cap['registered_at']
                           and previous_server['completed_at'] <= cap['registered_at']
                           and previous_server['completed_at'] <= server['registered_at'],
                           'PREVIOUS_TRANSITION_FINISHED_BEFORE_NEXT_NATIVE_WINDOW')
        allowed = set()
        for cap, server in zip(caps, server_caps):
            single_final = dict(final, setup_cancellation=cap)
            single_owned = dict(owned, setup_cancellation={'contract': server,
                'reads': [row for row in reads if row['contract_id'] == cap['id']]})
            selected = self._validate_setup_transition(single_final, single_owned, consume=consume)
            self.check(not allowed & selected and selected == {cap['target_request_sequence']},
                       'ONE_ABORTED_READ_MAPS_TO_ONLY_ONE_PREREGISTERED_TRANSITION')
            allowed.update(selected)
        self.check(len(allowed) == len(specs), 'ALL_PRESCRIBED_TRANSITIONS_PROVED_EXACTLY_ONCE')
        return allowed

    def _validate_setup_transition(self, final, owned, *, consume=True):
        self.check(type(consume) is bool and (consume or self.case_id == 'MRUI06'),
                   'ONLY_FINAL_OR_FIXED_MRUI06_PROVISIONAL_PROOF')
        cap, proof = final['setup_cancellation'], owned['setup_cancellation']
        if self.case_id not in SETUP_CANCEL_IDS:
            self.check(cap is None and proof == {'contract': None, 'reads': []},
                       'NO_SETUP_CANCEL_CAPABILITY_OUTSIDE_FIXED_CASES')
            return set()
        self.check(cap is not None and cap['complete'] and not cap['consumed_once']
                   and cap['visible_owner_verified'], 'REQUIRED_ONE_REAL_SETUP_CANCEL_POSITIVE')
        if consume:
            self.check(final['context_closed'] and final['all_pages_closed']
                       and final['context_close_started_at'] is not None
                       and owned['cleanup_complete'] and not owned['active_threads']
                       and not owned['pending_threads'] and not owned['server_thread_alive'],
                       'SETUP_CANCEL_CONSUMPTION_REQUIRES_ACTUAL_POSTCLOSE_SNAPSHOT')
            if self.case_id == 'MRUI06':
                self.check(cap.get('provisional_candidate_checked_at') is not None
                           and cap['provisional_candidate_checked_at'] < final['context_close_started_at'],
                           'MRUI06_PROVISIONAL_PROOF_PRECEDES_MANDATORY_POSTCLOSE_PROOF')
        upper_boundary = final['context_close_started_at'] if consume else time.monotonic()
        original = next((item for item in self.setup_contracts if item['id'] == cap['id']), None)
        self.check(original is not None and original['transition_name'] == cap['transition_name']
                   and not original['consumed_once'], 'EXACT_RETAINED_PRIVATE_TRANSITION_UNCONSUMED')
        server_cap = proof['contract']
        self.check(server_cap is not None and server_cap['id'] == cap['id']
                   and server_cap['page_id'] == cap['page_id'] and server_cap['case_id'] == self.case_id
                   and server_cap['old_service_context_sha256'] == cap['old_service_context_sha256']
                   and server_cap['old_auth_context_sha256'] == cap['old_auth_context_sha256']
                   and server_cap['admission_dispatches'] == 1 and server_cap['admission_body_verified']
                   and server_cap['admission_old_context_verified'] and server_cap['admission_wait_outside_locks']
                   and server_cap['admission_original_headers_match'] and server_cap['admission_status'] == 200
                   and server_cap['admission_real_handler_invoked']
                   and server_cap['admission_reply_delivered'] and server_cap['admission_local_session_cleared']
                   and server_cap['auth_dispatches'] == 1 and server_cap['auth_body_verified']
                   and server_cap['auth_status'] == 200 and server_cap['auth_reply_delivered']
                   and server_cap['auth_wait_outside_locks'] and server_cap['auth_original_headers_match']
                   and server_cap['case_released']
                   and not server_cap['cleanup_released'], 'EXACT_ONE_USE_REAL_FIXTURE_AUTH_CONTEXT')
        actual = [r for r in final['network'] if r.get('setup_contract_id') == cap['id']]
        reads = proof['reads']
        self.check(1 < len(actual) == len(reads) <= 8
                   and len({r['setup_nonce_sha256'] for r in actual}) == len(actual)
                   and {r['setup_nonce_sha256'] for r in actual} == {r['nonce_sha256'] for r in reads},
                   'SETUP_REQUEST_OBJECT_NONCE_SERVER_SCOPE_BIJECTION')
        target = next((r for r in actual if r['sequence'] == cap['target_request_sequence']), None)
        peer = [r for r in reads if r['target']]
        self.check(target is not None and len(peer) == 1 and owned_setup_target(target, cap, peer[0]),
                   'ONLY_EXACT_OWNED_FAILED_READ_IS_A_CANCEL_CANDIDATE')
        admission = final['network'][cap['admission_request_sequence']]
        actual_admission = original['_admission_request']
        self.check(actual_admission is not None
                   and self._requests.get(actual_admission) is self.network[cap['admission_request_sequence']]
                   and actual_admission.frame.page is original['_page']
                   and admission['setup_native_admission_contract'] == cap['id']
                   and admission['owned_page_id'] == cap['page_id'] and admission['method'] == 'POST'
                   and admission['route'] == '/api/cloud/auth-intents'
                   and admission['terminal'] == 'finished' and admission['status'] == 200
                   and admission['setup_admission_reply_sha256'] == server_cap['admission_reply_sha256']
                   and admission['setup_admission_context_sha256'] == server_cap['admission_context_sha256']
                   and admission['setup_admission_receipt_sha256'] == server_cap['admission_receipt_sha256']
                   and admission['setup_admission_body_sha256'] == server_cap['admission_body_sha256']
                   and admission['setup_admission_request_identity_sha256'] ==
                       server_cap['admission_request_identity_sha256'] == fingerprint((
                           cap['id'], cap['page_id'], admission['sequence'], 'POST', '/api/cloud/auth-intents'))
                   and server_cap['admission_request_sequence'] == admission['sequence'],
                   'EXACT_ACTUAL_NATIVE_ADMISSION_REQUEST_BODY_RECEIPT_REPLY_AND_PAGE')
        auth = final['network'][cap['auth_request_sequence']]
        self.check(auth['setup_native_auth_contract'] == cap['id'] and auth['owned_page_id'] == cap['page_id']
                   and auth['method'] == 'POST' and auth['route'] == cap['auth_route']
                   and auth['terminal'] == 'finished' and auth['status'] == 200
                   and auth['setup_auth_reply_sha256'] == server_cap['auth_reply_sha256']
                   and auth['setup_auth_reply_context_sha256'] == server_cap['auth_reply_context_sha256']
                   and auth['setup_auth_receipt_sha256'] == server_cap['auth_receipt_sha256']
                       == server_cap['admission_receipt_sha256']
                   and auth['setup_auth_request_identity_sha256'] ==
                       server_cap['auth_request_identity_sha256'] == fingerprint((
                           cap['id'], cap['page_id'], auth['sequence'], 'POST', cap['auth_route']))
                   and server_cap['auth_request_sequence'] == auth['sequence'],
                   'NATIVE_MUTATION_STILL_HAS_EXACT_FINISHED_OUTCOME')
        self.check(cap['gesture_started_at'] <= admission['request_started_at']
                   <= server_cap['admission_registered_at'] <= server_cap['admission_wait_started_at']
                   <= server_cap['admission_wait_finished_at'] <= server_cap['admission_http_scope_started_at']
                   <= server_cap['admission_dispatch_started_at'] <= server_cap['admission_reply_finished_at']
                   <= server_cap['admission_http_scope_finished_at'] <= server_cap['auth_registered_at']
                   and peer[0]['handler_completed_at'] <= server_cap['admission_wait_finished_at']
                   and admission['request_started_at'] <= admission['terminal_at'] <= cap['gesture_ended_at'],
                   'REAL_OLD_READ_ADMISSION_LOCAL_CLEAR_RECEIPT_ORIGINAL_AUTH_ORDER')
        self.check(cap['registered_at'] <= server_cap['registered_at'] <= cap['gesture_started_at']
                   <= target['request_started_at']
                   <= target['terminal_at'] <= cap['gesture_ended_at']
                   and cap['gesture_started_at'] <= auth['request_started_at'] <= auth['terminal_at']
                   <= cap['gesture_ended_at'] < server_cap['case_released_at']
                   <= peer[0]['wire_finished_at'] <= cap['replacement_owner_proven_at']
                   < upper_boundary
                   and server_cap['registered_at'] <= peer[0]['registered_at']
                   <= peer[0]['server_started_at'] <= peer[0]['handler_completed_at']
                   <= server_cap['auth_wait_finished_at'] <= server_cap['auth_dispatch_started_at']
                   and target['request_started_at'] <= peer[0]['server_started_at']
                   and server_cap['auth_registered_at'] <= server_cap['auth_wait_started_at']
                   <= server_cap['auth_wait_finished_at']
                   <= server_cap['auth_dispatch_started_at'] <= server_cap['auth_reply_finished_at']
                   <= cap['gesture_ended_at'],
                   'REAL_READ_AUTH_CANCEL_RELEASE_OWNER_CLOSE_ORDER')
        for row in actual:
            server = next(r for r in reads if r['nonce_sha256'] == row['setup_nonce_sha256'])
            self.check(server['client_request_sequence'] == row['sequence']
                       and server['request_identity_sha256'] ==
                           row['setup_request_identity_sha256'] == fingerprint((
                               cap['id'], cap['page_id'], row['sequence'], 'GET', '/api/cloud/setup-status'))
                       and cap['gesture_started_at'] <= row['request_started_at']
                       <= server['registered_at'] <= server['server_started_at']
                       <= server['handler_completed_at'] <= server['wire_finished_at']
                       <= cap['replacement_owner_proven_at']
                       and server['page_id'] == row['owned_page_id'] == cap['page_id']
                       and server['request_session_context_sha256'] == row['session_context_sha256']
                       and server['original_headers_match'] and server['status'] == 200
                       and server['mime'] == 'application/json' and server['service_cloud_locks_released']
                       and server['wire_finished_at'] is not None
                       and set(server['security_headers']) == {'no_store', 'nosniff', 'frame_deny',
                                                               'referrer_none', 'self_csp'}
                       and all(server['security_headers'].values())
                       and any(s.get('setup_nonce_sha256') == row['setup_nonce_sha256']
                               and s.get('setup_request_sequence') == server['sequence']
                               and s['method'] == 'GET' and s['route'] == '/api/cloud/setup-status'
                               and s['status'] == 200 and s['bytes'] == server['bytes']
                               for s in owned['responses']),
                       'EACH_OWNED_SETUP_READ_HAS_REAL_COMPLETED_SERVER_REPLY')
            if row is not target:
                self.check(row['terminal'] == 'finished' and row['status'] == 200
                           and server['wire_outcome'] == 'sent',
                           'EVERY_NON_TARGET_SETUP_READ_REMAINS_STRICT_FINISHED_200')
        replacement = [r for r in actual if r['sequence'] == cap['replacement_request_sequence']]
        replacement_peer = [r for r in reads if r['nonce_sha256'] == cap['replacement_nonce_sha256']]
        self.check(len(replacement) == len(replacement_peer) == 1
                   and replacement_peer[0]['server_service_context_sha256'] ==
                       cap['replacement_service_context_sha256']
                   and replacement_peer[0]['registered_service_context_sha256'] ==
                       cap['replacement_service_context_sha256']
                   and replacement[0]['setup_nonce_sha256'] ==
                   cap['replacement_nonce_sha256'] and replacement[0]['session_context_sha256'] ==
                   cap['replacement_service_context_sha256']
                   and peer[0]['wire_outcome'] in ('sent', 'client_closed'),
                   'OLD_REAL_REPLY_CANNOT_ADOPT_OVER_PROVEN_CURRENT_OWNER')
        if consume:
            target['owned_setup_cancellation'] = {'contract_id': cap['id'], 'transition_name': cap['transition_name'],
                'server_sequence': peer[0]['sequence'], 'consumed_once': True}
            cap['consumed_once'] = True
            original['consumed_once'] = True
            self.check(True, 'ONE_EXACT_READ_CANCEL_CONTRACT_CONSUMED')
        else:
            self.check(not cap['consumed_once'] and not original['consumed_once'],
                       'EXACT_READ_CANDIDATE_CHECKED_WITHOUT_CONSUMPTION')
        return {target['sequence']}

    def validate(self, final, owned):
        cancelled = self.validate_setup_cancellation(final, owned)
        self.check(final['context_closed'] and final['all_pages_closed'], 'REAL_CONTEXT_AND_PAGES_CLOSED')
        self.check(owned['cleanup_complete'] and not owned['active_threads'] and not owned['pending_threads']
                   and not owned['server_thread_alive'], 'REAL_HTTP_FIXTURE_QUIESCED')
        self.check(not owned['response_overflow'] and not owned['server_error_count']
                   and not owned['server_errors'] and not owned['server_error_overflow_count']
                   and owned['first_server_error_overflow'] is None, 'NO_SERVER_ERROR_OR_OVERFLOW')
        broker = owned['broker']
        self.check(broker is not None and not broker['blocked'] and not broker['overflow_count']
                   and broker['first_overflow'] is None and broker['row_limit'] == MAX_ROWS
                   and broker['total_seen'] == len(broker['calls']), 'NO_BLOCKED_BROKER_CALL_OR_OVERFLOW')
        self.check(not final['overflow'] and not final['errors'], 'NO_LEDGER_OVERFLOW_OR_PAGE_ERROR')
        events = final['download_events']
        self.check(not final['expected_download_active']
                   and [event['sequence'] for event in events] == list(range(len(events)))
                   and all(event['expected'] and event['owned_blob'] and event['owned_page']
                           for event in events), 'ALL_BROWSER_DOWNLOAD_EVENTS_ARE_EXPECTED_AND_OWNED')
        self.check(len(events) == len(final['downloads'])
                   and len({item['event_sequence'] for item in final['downloads']}) == len(events)
                   and {item['event_sequence'] for item in final['downloads']} ==
                       {event['sequence'] for event in events},
                   'EVERY_FINAL_DOWNLOAD_EVENT_HAS_ONE_VERIFIED_DISK_JOURNAL_ARTIFACT')
        self.check(all(r['allowed'] and not r['query_present'] for r in final['network']), 'NO_UNALLOWLISTED_NETWORK')
        self.check(all(r['terminal'] == 'finished' or r.get('owned_blob_abort') and bool(final['downloads'])
                       or r['sequence'] in cancelled for r in final['network']), 'ALL_ACTUAL_REQUESTS_TERMINAL')
        http = [r for r in final['network'] if not r['owned_blob'] and r['sequence'] not in cancelled]
        self.check(all(r.get('no_store') and r.get('nosniff') and r.get('frame_deny') and r.get('referrer_none')
                       and r.get('self_csp') for r in http), 'REAL_RESPONSE_SECURITY_HEADERS')
        self.check(all(r['mime'] in asset_mimes(r['route']) if r['route'] in STATIC_ASSETS else
                       r['mime'] == ('text/html' if r['route'] == '/' else 'application/pdf' if r['route'].endswith('/pdf') else
                                     'application/vnd.zebra-zpl' if r['route'].endswith('/zpl') else 'application/json')
                       for r in http), 'EXACT_REAL_HTTP_MIME_SCOPE')
        negative = [r for r in http if r['status'] != 200]
        expected = EXPECTED_HTTP_ERROR.get(self.case_id)
        if self.case_id == 'ASUI02':
            setup = broker['auth_setup']
            fault = setup['fault']
            self.check(len(negative) == 1 and negative[0]['method'] == 'GET'
                       and negative[0]['route'] == '/api/cloud/setup-status'
                       and negative[0]['status'] == 503 and negative[0]['terminal'] == 'finished'
                       and fault is not None and fault['id'] == 'ASUI02_SETUP_TRANSIENT_1'
                       and fault['used'] == 1 and setup['active_setup_requests'] == 0
                       and negative[0]['session_context_sha256'] == fault['session_context_sha256'],
                       'ONE_CURRENT_SESSION_COMPLETED_SETUP_ERROR')
            sequence = fault['setup_request_sequence']
            matched = [r for r in setup['setup_requests'] if r['sequence'] == sequence]
            sent = [r for r in owned['responses'] if r.get('setup_request_sequence') == sequence]
            injected = [r for r in broker['calls'] if r.get('setup_fault_id') == fault['id']]
            self.check(len(matched) == len(sent) == len(injected) == 1
                       and matched[0]['fault_id'] == fault['id'] and matched[0]['status'] == 503
                       and matched[0]['session_context_sha256'] == fault['session_context_sha256']
                       and sent[0]['method'] == 'GET' and sent[0]['route'] == '/api/cloud/setup-status'
                       and sent[0]['status'] == 503 and injected[0]['setup_request_sequence'] == sequence,
                       'SETUP_503_CORRELATED_TO_ONE_OWNED_BROKER_FAULT_AND_RESPONSE')
        elif self.case_id in MANUAL_IDS:
            self.manual_negative_scope(final, owned, negative)
        else:
            self.check((len(negative) == 1 and negative[0]['route'] == '/api/receipts/{receipt}/labels'
                        and negative[0]['status'] == expected) if expected else not negative, 'EXACT_HTTP_ERROR_SCOPE')
        self.check(all(m['type'] not in ('error', 'warning') or m['expected_label_http_error']
                       or self.case_id == 'ASUI02' and m.get('expected_setup_http_error')
                       or self.case_id in MANUAL_IDS and m.get('manual_http_candidate')
                       for m in final['console']), 'NO_UNEXPECTED_CONSOLE_ERROR')
        self.check(all(any(r['route'] == m['route'] and r['status'] == m['status'] for r in negative)
                       for m in final['console'] if m['expected_label_http_error'] or
                           self.case_id == 'ASUI02' and m.get('expected_setup_http_error') or
                           self.case_id in MANUAL_IDS and m.get('manual_http_candidate')),
                   'CONSOLE_HTTP_ERROR_CORRESPONDENCE')
        self.check(all(any(s['method'] == r['method'] and s['route'] == r['route'] and s['status'] == r['status']
                           for s in owned['responses']) for r in http), 'BROWSER_HTTP_MATCHES_REAL_SERVER_LEDGER')

    def close(self):
        self.context_close_started_at = time.monotonic()
        self.context.close()
        self.context_closed = True



class ManualBrowserCase(BrowserCase):
    """Exact fictional manual routes, with browser/server reply correlation."""
    def _dialog(self, page, dialog):
        allowed = getattr(self, '_manual_reload_permit', None)
        if (allowed is not None and self.case_id == 'MRUI01'
                and allowed['page'] is page is self.page and not allowed['used']
                and dialog.type == 'beforeunload' and page.url == self.fixture.origin + '/'):
            allowed['used'] = True
            dialog.accept()
            return
        return super()._dialog(page, dialog)

    def reload_manual_restart(self, page):
        self.check(self.case_id == 'MRUI01' and page is self.page and len(self.pages) == 1
            and page.url == self.fixture.origin + '/' and not page.is_closed()
            and getattr(self, '_manual_reload_permit', None) is None
            and getattr(self, '_manual_reload_receipt', None) is None,
            'ONE_EXACT_OWNED_MRUI01_RESTART_RELOAD')
        replies = [row for row in self.fixture.manual_requests()
            if row.get('application_ack_fault') == 'aftercommit_malformed_json']
        self.check(len(replies) == 1 and replies[0]['kind'] == 'save' and replies[0]['status'] == 200
            and replies[0]['delivered'] and replies[0]['held'] and replies[0]['service_lock_released'],
            'FINISHED_GENUINE_MALFORMED_SAVE_ACK_BEFORE_RELOAD')
        reply = replies[0]
        observed = [row for row in self.network
            if row.get('manual_server_sequence') == reply['sequence']]
        self.check(len(observed) == 1 and observed[0]['method'] == 'POST'
            and observed[0]['route'] == '/api/manual-items' and observed[0]['status'] == 200
            and observed[0]['terminal'] == 'finished' and observed[0]['request_id'] == reply['request_id'],
            'ACTUAL_FINISHED_NATIVE_SAVE_HTTP_BEFORE_RELOAD')
        state = self.fixture.manual_state(reply['request_id'])
        self.check(state['state'] == 'saved' and state['acknowledged'] is False,
                   'ACTUAL_PERSISTED_UNACKNOWLEDGED_SAVE_BEFORE_RELOAD')
        permit = {'page': page, 'used': False}
        self._manual_reload_permit = permit
        try:
            page.reload(wait_until='domcontentloaded')
            self.check(permit['used'] is True, 'EXACT_ONE_NATIVE_BEFOREUNLOAD_ACCEPTED_FOR_RESTART')
            self._manual_reload_receipt = {'case_id': self.case_id, 'dialog_type': 'beforeunload',
                'consumed_once': True, 'native_reload_completed': True,
                'completed_save_sequence': reply['sequence'],
                'request_id_sha256': fingerprint(reply['request_id'])}
        finally:
            self._manual_reload_permit = None

    def snapshot(self):
        result = super().snapshot()
        result['manual_restart_reload'] = copy.deepcopy(getattr(self, '_manual_reload_receipt', None))
        result['manual_reload_permit_active'] = getattr(self, '_manual_reload_permit', None) is not None
        return result

    def _classify(self, request):
        value = urlsplit(request.url)
        if (value.scheme + '://' + value.netloc == self.fixture.origin
                and not value.query and not value.fragment):
            found = self.fixture.manual_kind(request.method, value.path)
            if found is not None:
                kind, path, _ = found
                allowed = (request.method == 'GET' and kind in ('pending', 'status', 'history', 'record', 'pricing')
                    or request.method == 'POST' and kind in ('register', 'save', 'reconcile', 'ack', 'autosave', 'cloudlogin')
                    or request.method == 'POST' and kind in ('price', 'price_links') and self.case_id == 'MRUI07')
                return path if allowed else '/[unallowlisted]', allowed, False
        return super()._classify(request)

    def _route(self, route):
        # Capture the real fixture session before this exact owned request is
        # allowed onto its socket. No cookie/credential/body is copied here.
        value = urlsplit(route.request.url)
        if value.scheme + '://' + value.netloc == self.fixture.origin:
            found = self.fixture.manual_kind(route.request.method, value.path)
            row = self._requests.get(route.request)
            if found is not None and row is not None:
                kind = found[0]
                saved_diagnostic = self.fixture.session_hash()
                row['global_saved_context_sha256'] = saved_diagnostic
                if kind in MANUAL_OWNER_KINDS:
                    headers = route.request.headers
                    owner = manual_request_context(headers)
                    row['manual_auth_context_sha256'] = fingerprint(owner)
                    row['manual_auth_header_sha256'] = hashlib.sha256(headers['x-ss-auth-context'].encode('utf-8')).hexdigest()
                    row['session_context_sha256'] = fingerprint(owner['sessionId']) if owner['sessionId'] else None
                    row['session_context_source'] = 'request_auth_context'
                else:
                    row['session_context_sha256'] = saved_diagnostic
                    row['session_context_source'] = 'global_saved_diagnostic'
                row['manual_route_observed'] = True
        return super()._route(route)

    def _request(self, request):
        super()._request(request)
        row = self._requests[request]
        value = urlsplit(request.url)
        if value.scheme + '://' + value.netloc != self.fixture.origin:
            return
        found = self.fixture.manual_kind(request.method, value.path)
        if found is None:
            return
        kind, _, ident = found
        row.update(manual_kind=kind, request_id=ident if kind == 'status' else None,
                   body_hash=None, manual_shape_error=False)
        if kind == 'status':
            row['body_hash'] = self.fixture.manual_terms[ident]['body_hash']
        if request.method != 'POST' or kind == 'cloudlogin':
            return  # Never read cloud-login credentials or their wire hash.
        try:
            raw = request.post_data
            require(type(raw) is str and len(raw.encode('utf-8')) <= 20_000_000,
                    'BOUNDED_NATIVE_MANUAL_POST')
            row['wire_sha256'] = hashlib.sha256(raw.encode('utf-8')).hexdigest()
            row['wire_bytes'] = len(raw.encode('utf-8'))
            data = json.loads(raw)
            if kind in ('register', 'save', 'reconcile'):
                from station_manual_recovery import prepare_request
                prepared, canonical, hashed = prepare_request(data, self.fixture.service.preferences()['pricingGame'])
                require(data['requestId'] == prepared['requestId'], 'EXACT_NATIVE_MANUAL_UUID')
                row.update(request_id=prepared['requestId'], body_hash=hashed)
            elif kind == 'ack':
                require(type(data) is dict and set(data) == {'requestId'}
                        and data['requestId'] in self.fixture.manual_terms,
                        'EXACT_NATIVE_ACK_KEY_ONLY')
                row.update(request_id=data['requestId'],
                           body_hash=self.fixture.manual_terms[data['requestId']]['body_hash'])
            elif kind in ('autosave', 'price', 'price_links'):
                row['body_hash'] = fingerprint(data)
            else:
                require(False, 'NO_OTHER_MANUAL_POST_BODY_READER')
        except Exception:
            row['manual_shape_error'] = True

    def _response(self, response):
        super()._response(response)
        row = self._requests.get(response.request)
        if row is None or 'manual_kind' not in row:
            return
        value = response.headers.get('x-ss-fixture-manual-sequence', '')
        if re.fullmatch(r'0|[1-9][0-9]{0,3}', value):
            row['manual_server_sequence'] = int(value)
        else:
            row['manual_shape_error'] = True

    def _terminal(self, request, terminal):
        super()._terminal(request, terminal)
        row = self._requests.get(request)
        if row is not None and row.get('manual_kind') in MANUAL_OWNER_KINDS and terminal == 'finished':
            response = request.response()
            require(response is not None, 'COMPLETED_MANUAL_REQUEST_HAS_REAL_RESPONSE')
            length = response.headers.get('content-length', '')
            require(re.fullmatch(r'[1-9][0-9]{0,7}', length) and int(length) <= 20_000_000,
                    'BOUNDED_REAL_MANUAL_OWNER_RESPONSE_BODY')
            raw = response.body()
            require(len(raw) == int(length), 'EXACT_COMPLETED_MANUAL_OWNER_RESPONSE_BYTES')
            row['manual_reply_sha256'] = hashlib.sha256(raw).hexdigest()
            try:
                body = json.loads(raw.decode('utf-8'))
            except (UnicodeDecodeError, json.JSONDecodeError):
                row['manual_owner_reply_decode_failed'] = True
            else:
                row['manual_owner_reply_decode_failed'] = False
                if row['status'] == 200 or type(body) is dict and 'authContext' in body:
                    require(type(body) is dict, 'REAL_MANUAL_OWNER_RESPONSE_OBJECT')
                    row['confirmed_auth_context_sha256'] = fingerprint(auth_context_value(body.get('authContext')))
        if (row is None or row.get('manual_kind') not in ('price', 'price_links')
                or terminal != 'finished'):
            return
        response = request.response()
        require(response is not None, 'COMPLETED_PRICE_REQUEST_HAS_REAL_RESPONSE')
        length = response.headers.get('content-length', '')
        require(re.fullmatch(r'[1-9][0-9]{0,5}', length) and int(length) <= 131072,
                'BOUNDED_REAL_PRICE_RESPONSE_BODY')
        raw = response.body()
        require(len(raw) == int(length), 'EXACT_COMPLETED_PRICE_RESPONSE_BYTES')
        body = json.loads(raw.decode('utf-8'))
        require(type(body) is dict, 'REAL_PRICE_RESPONSE_OBJECT')
        row['manual_reply_sha256'] = hashlib.sha256(raw).hexdigest()
        if row['manual_kind'] == 'price_links':
            require(self.case_id == 'MRUI07' and row['status'] == 200
                    and valid_price_links_reply(body), 'ACTUAL_PRICE_LINKS_NAVIGATION_ONLY')
            row['price_links_shape_valid'] = True

    def _console(self, message):
        super()._console(message)
        row = self.console[-1]
        # Provisional only: final validation binds each error to the exact
        # completed expected server/browser sequence, route and status below.
        row['manual_http_candidate'] = (row['type'] == 'error'
            and row['status'] in (400, 409)
            and row['route'] in ('/api/manual-items', '/api/cloud/login', '/api/pricing/research'))

    def bootstrap(self, page):
        from playwright.sync_api import expect
        if not self.fixture.asset_probe:
            source_pins = {row['path']: row for row in json.loads(regular(TOOLS_INPUT_PATH, 1024 * 1024))['sources']}
            self.fixture.probe_assets(STATIC_ASSETS, source_pins)
        page.goto(self.fixture.origin + '/', wait_until='domcontentloaded')
        scripts = {path for path in STATIC_ASSETS if path.endswith('.js')}
        self.wait(page, lambda: all(any(r['route'] == asset and r['status'] == 200 and r['terminal'] == 'finished'
                                      for r in self.network) for asset in scripts), 'REAL14_SCRIPT_BOOTSTRAP_REQUIRED')
        self.check(len(STATIC_ASSETS) == 28, 'FIXED28_REAL_ASSETS')
        expect(page.locator('#version')).to_have_text('2.6.0')
        expect(page.locator('#cloudStoreName')).to_have_text(self.fixture.manual_expected_store())
        self.wait(page, lambda: any(row['route'] == '/api/manual-items/pending'
            and row['status'] == 200 and row['terminal'] == 'finished' for row in self.network),
            'ACTUAL_READONLY_PENDING_BOOTSTRAP_COMPLETED')
        self.bootstrap_complete = True

    def manual_negative_scope(self, final, owned, negative):
        facts = owned['manual_recovery']
        self.check(facts['initialized'] and facts['active_manual_requests'] == 0
                   and facts['zero_label_workers'] and facts['financial_unchanged'],
                   'REAL_MANUAL_JOURNEY_ZERO_WORKERS_AND_FINANCIAL_CHANGE')
        actual = [row for row in final['network'] if 'manual_kind' in row]
        server = facts['manual_requests']
        self.check(len(actual) == len(server) and
                   {row.get('manual_server_sequence') for row in actual} == set(range(len(server)))
                   and len({row.get('manual_server_sequence') for row in actual}) == len(actual),
                   'EVERY_MANUAL_BROWSER_REQUEST_HAS_ONE_SERVER_SCOPE')
        indexed = {row['sequence']: row for row in server}
        for row in actual:
            peer = indexed[row['manual_server_sequence']]
            self.check(not row['manual_shape_error'] and row.get('manual_route_observed')
                and not peer['shape_error'] and peer['case_id'] == self.case_id
                and peer['method'] == row['method'] and peer['route'] == row['route']
                and peer['kind'] == row['manual_kind'] and peer['status'] == row['status']
                and (peer['kind'] not in ('register', 'save', 'reconcile', 'ack', 'status')
                     or peer['request_id'] == row['request_id'] and peer['body_hash'] == row['body_hash'])
                and (peer['kind'] not in ('autosave', 'price', 'price_links') or peer['request_body_hash'] == row['body_hash'])
                and peer['session_context_sha256'] == row.get('session_context_sha256')
                and peer['delivered'] and peer['service_lock_released'] and row['terminal'] == 'finished',
                'MANUAL_CASE_METHOD_UUID_BODY_SESSION_REPLY_BIJECTION')
            if peer['kind'] in MANUAL_OWNER_KINDS:
                self.check(peer['session_context_source'] == row['session_context_source'] == 'request_auth_context'
                    and peer['manual_auth_context_sha256'] == row['manual_auth_context_sha256']
                    and peer['manual_auth_header_sha256'] == row['manual_auth_header_sha256']
                    and peer['reply_sha256'] == row.get('manual_reply_sha256'),
                    'REAL_MANUAL_HEADER_OWNER_AND_ACTUAL_WIRE_REPLY_JOIN')
                if row['status'] == 200:
                    self.check(peer['confirmed_auth_context_sha256'] == peer['manual_auth_context_sha256'],
                               'ORIGINAL_REAL_HANDLER_CONFIRMED_REQUEST_OWNER_BEFORE_ANY_ACK_FAULT')
                    fault = peer.get('application_ack_fault')
                    if fault is None:
                        self.check(row.get('manual_owner_reply_decode_failed') is False
                            and row.get('confirmed_auth_context_sha256') == row['manual_auth_context_sha256'],
                            'SUCCESSFUL_NATIVE_REPLY_CONFIRMS_EXACT_REQUEST_OWNER')
                    else:
                        self.check(fault in ('aftercommit_malformed_json', 'completed_status_malformed_json')
                            and (fault == 'aftercommit_malformed_json' and peer['kind'] == 'save'
                                 or fault == 'completed_status_malformed_json' and peer['kind'] == 'status'
                                    and self.case_id == 'MRUI07')
                            and peer.get('original_reply_sha256') is not None
                            and row.get('manual_owner_reply_decode_failed') is True
                            and 'confirmed_auth_context_sha256' not in row,
                            'ONLY_OWNED_MALFORMED_ACK_HAS_NO_NATIVE_CONFIRMED_OWNER')
                else:
                    self.check(peer.get('confirmed_auth_context_sha256') == row.get('confirmed_auth_context_sha256')
                        and ('confirmed_auth_context_sha256' not in peer
                             or peer['confirmed_auth_context_sha256'] == peer['manual_auth_context_sha256']),
                        'OWNED_ERROR_CONFIRMATION_IS_EXACT_AND_UNACCEPTED_OWNER_HAS_NONE')
            else:
                self.check(peer['session_context_source'] == row['session_context_source'] == 'global_saved_diagnostic',
                           'OTHER_ROUTE_GLOBAL_SAVED_HINT_IS_DIAGNOSTIC_ONLY')
            if peer['kind'] in ('price', 'price_links'):
                self.check(peer.get('wire_sha256') == row.get('wire_sha256')
                    and peer.get('wire_bytes') == row.get('wire_bytes')
                    and peer.get('reply_sha256') == row.get('manual_reply_sha256')
                    and (peer['kind'] != 'price_links' or peer.get('price_links_shape_valid')
                         and row.get('price_links_shape_valid') and row['status'] == 200),
                    'PRICE_ORIGINAL_WIRE_PARSED_SESSION_REPLY_IDENTITY')
            key = row['request_id']
            if key in facts['raw_replay_expected'] and row['manual_kind'] in ('save', 'reconcile'):
                self.check(row.get('wire_sha256') == facts['raw_replay_expected'][key],
                           'ACTUAL_NATIVE_WIRE_IS_EXACT_JOURNAL_REPLAY_JSON')
            eligible = (peer['kind'] == 'status' and peer['response_state'] in ('pending', 'retired')
                        and peer['has_raw'])
            self.check(peer['has_input'] == peer['has_raw'] == peer['has_display']
                and (not peer['has_input'] or eligible), 'REAL_STATUS_ONLY_RETAINED_INPUT_PRIVACY')
        prices = [row for row in server if row['kind'] == 'price']
        links = [row for row in server if row['kind'] == 'price_links']
        if self.case_id == 'MRUI07':
            paired = {}
            for row in prices + links:
                key = (row['request_body_hash'], row['wire_sha256'], row['session_context_sha256'])
                pair = paired.setdefault(key, {'price': 0, 'price_links': 0})
                pair[row['kind']] += 1
            self.check(0 < len(prices) == len(links) <= MAX_ROWS // 2
                and all(pair['price'] == pair['price_links'] for pair in paired.values())
                and all(row['status'] == 400 and row['expected_error'] == 'pricing_paused' for row in prices)
                and all(row['status'] == 200 and row.get('price_links_shape_valid') for row in links),
                'EACH_BOUNDED_NATIVE_RESEARCH_RENDER_HAS_ONE_REAL_LINKS_PAIR')
        else:
            self.check(not prices and not links, 'PRICE_LINKS_SCOPE_IS_MRUI07_ONLY')
        expected = [row for row in server if row['expected_error'] is not None]
        self.check(len(negative) == len(expected)
            and {row.get('manual_server_sequence') for row in negative} == {row['sequence'] for row in expected},
            'ONLY_EXACT_DECLARED_COMPLETED_MANUAL_HTTP_ERRORS')
        for row in negative:
            peer = indexed[row['manual_server_sequence']]
            self.check(peer['status'] in (400, 409) and peer['expected_error'] is not None
                and row['terminal'] == 'finished', 'NO_FAILED_OR_STATUSLESS_MANUAL_EXCEPTION')
        self.check(all(row['used'] == 1 for row in facts['expected_errors'] + facts['expected_cloud_errors']),
                   'EVERY_DECLARED_MANUAL_NEGATIVE_WAS_ACTUALLY_USED')
        self.check(all(gate['used'] and gate['ready'] and gate['case_released']
                       and not gate['cleanup_released'] and 1 <= len(gate['observations']) <=
                       (4 if gate['kind'] == 'history' else 1) for gate in facts['barriers']),
                   'GENUINE_COMPLETED_BARRIERS_EXPLICITLY_RELEASED')
        errors = [row for row in final['console'] if row['type'] in ('error', 'warning')]
        self.check(len(errors) <= len(negative) and all(row.get('manual_http_candidate')
            and any(peer['route'] == row['route'] and peer['status'] == row['status'] for peer in negative)
            for row in errors), 'MANUAL_CONSOLE_ERRORS_MATCH_EXACT_REAL_NEGATIVES')
        self.check(not self.label_requests and not final['downloads'] and not final['download_events'],
                   'NEW_MANUAL_CASES_HAVE_NO_LABEL_OR_DOWNLOAD_WORK')
        reload = final['manual_restart_reload']
        self.check(not final['manual_reload_permit_active'] and
            (reload is not None and reload['case_id'] == 'MRUI01' and reload['dialog_type'] == 'beforeunload'
             and reload['consumed_once'] is True and reload['native_reload_completed'] is True
             if self.case_id == 'MRUI01' else reload is None), 'EXACT_OWNED_RELOAD_DIALOG_SCOPE_FINALLY_CLEARED')
        self.check(type(self.manual_recovery) is dict and self.manual_recovery.get('journey'),
                   'REAL_NATIVE_MANUAL_CASE_COMPLETION_FACTS')


def run_browser_suite(browser, runtime_identity):
    """Called after a future reviewed launcher preflight; closes owned browser."""
    try:
        return _run_browser_suite(browser, runtime_identity)
    finally:
        if browser.is_connected():
            browser.close()


def _run_browser_suite(browser, runtime_identity):
    require(sys.platform == 'linux' and os.geteuid() > 0 and os.getegid() > 0, 'OWNED_LINUX_NONROOT_ONLY')
    before = source_snapshot()  # admission remains HOLD in this source candidate
    require(importlib.metadata.version('playwright') == '1.65.2' and
            importlib.metadata.version('greenlet') == '3.5.6', 'EXACT_PLAYWRIGHT_PINS')
    require(type(runtime_identity) is dict and set(runtime_identity) ==
            {'browser', 'driver', 'platform_admission_sha256'} and
            runtime_identity['platform_admission_sha256'] == os.environ.get('SS_PLATFORM_ADMISSION_SHA256') and
            re.fullmatch(r'[a-f0-9]{64}', runtime_identity['platform_admission_sha256']),
            'EXACT_REVIEWED_PLATFORM_RUNTIME_ADMISSION')
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+', browser.version),
            'ACTUAL_PREINSTALLED_CHROME_VERSION_REQUIRED')
    from tools.desktop_label_browser_platform_sandbox import sandbox_probe, owned_browser_processes_gone
    from tools.desktop_label_browser_cases import CASES
    require(tuple(item[0] for item in CASES) == EXPECTED_IDS, 'EXACT16_BROWSER_SELECTION')
    readiness = browser.new_context(ignore_https_errors=False, service_workers='block')
    try:
        sandbox = sandbox_probe(browser, readiness, runtime_identity['driver']['process']['pid'],
                                '/opt/google/chrome/chrome', browser.version)
    finally:
        readiness.close()
    pids = [sandbox['browser']] + sandbox['renderers']
    executable = (Path('/proc') / str(sandbox['browser']['pid']) / 'exe').resolve(strict=True)
    require(executable == Path('/opt/google/chrome/chrome'),
            'EXACT_OFFICIAL_PLATFORM_CHROME_EXECUTABLE')
    actual_binary = streamed_native_identity(executable, 384 * 1024 * 1024)
    require(actual_binary == runtime_identity['browser'], 'EXACT_ACTUAL_PLATFORM_CHROME_BYTES')
    attempts = []
    suite_errors = []
    total = [0]
    cleanup = True
    try:
        for case_id, case in CASES:
            fixture, ctx = (ManualDesktopFixture(case_id) if case_id in MANUAL_IDS else DesktopFixture(case_id)), None
            prerequisite_failure = False
            row = {'id': case_id, 'status': 'FAIL', 'assertions': [], 'cleanup_complete': False,
                   'native_flow_complete': False, 'teardown_errors': []}
            try:
                fixture.__enter__()
                ctx = (ManualBrowserCase if case_id in MANUAL_IDS else BrowserCase)(browser, fixture, case_id, total)
                case(ctx)
                # Preserve the actual disk/SQLite observation before owned
                # cleanup. Native completion alone never grants evidence PASS.
                row.update(native_flow_complete=True, durable=fixture.durable())
                if case_id in AUTH_SETUP_IDS:
                    require(ctx.auth_setup['zero_render_workers'] is True
                            and row['durable']['renders'] == row['durable']['jobs'] == row['durable']['published_events'] == 0,
                            'NEW_AUTH_SETUP_CASES_HAVE_ZERO_RENDER_WORKERS')
                    row['auth_setup'] = copy.deepcopy(ctx.auth_setup)
                if case_id in MANUAL_IDS:
                    require(row['durable']['renders'] == row['durable']['jobs'] == row['durable']['published_events'] == 0,
                            'NEW_MANUAL_CASES_ZERO_LABEL_WORKERS')
                    row['manual_recovery'] = copy.deepcopy(ctx.manual_recovery)
            except Exception as error:
                row['error_type'] = error_type(error)
                row['error_code'] = str(error) if isinstance(error, FixtureFailure) and re.fullmatch(r'[A-Z][A-Z0-9_]{0,95}', str(error)) else 'DESKTOP_BROWSER_CASE_FAILED'
                prerequisite_failure = ctx is None or not ctx.bootstrap_complete
            finally:
                if ctx is not None:
                    try:
                        ctx.close()
                    except Exception as error:
                        cleanup = False
                        row['teardown_errors'].append({'code': 'CONTEXT_CLOSE_FAILED', 'error_type': error_type(error)})
                try:
                    fixture.close()
                    row['cleanup_complete'] = fixture.cleanup_complete
                except Exception as error:
                    cleanup = False
                    row['teardown_errors'].append({'code': 'FIXTURE_CLOSE_FAILED', 'error_type': error_type(error)})
                # Retain observers until the browser itself has closed: later
                # context/close events must still reach these original ledgers.
                attempts.append((row, ctx, fixture))
            if not cleanup or prerequisite_failure:
                break  # preserve failure; never retry or reuse a live fixture
    finally:
        try:
            browser.close()
        except Exception as error:
            cleanup = False
            suite_errors.append({'code': 'BROWSER_CLOSE_FAILED', 'error_type': error_type(error)})
    browser_closed = not browser.is_connected()
    if not browser_closed:
        cleanup = False
        suite_errors.append({'code': 'BROWSER_STILL_CONNECTED'})
    results, networks, consoles, errors, server_errors, brokers, captures, downloads, download_events = [], [], [], [], [], [], [], [], []
    for row, ctx, fixture in attempts:
        # No PASS, live-list export or final validation occurs before every
        # context/fixture close and the real browser-close protocol has finished.
        try:
            owned = fixture.evidence()
        except BaseException as error:
            # This fixed enum-only receipt names actual dispatch state; it does
            # not infer a case from screenshots or expose journal/request data.
            try:
                save_json('desktop-case-evidence-failure.json', {
                    'format': 'stock-and-sleeve:actual-case-evidence-failure:v1',
                    'case_id': row['id'] if row['id'] in EXPECTED_IDS else None,
                    'phase': 'FINAL_FIXTURE_EVIDENCE',
                    'error_type': error_type(error),
                    'native_flow_complete': row['native_flow_complete'] is True,
                    'fixture_cleanup_complete': fixture.cleanup_complete is True,
                    'context_created': ctx is not None,
                    'original_failure_preserved': True})
            except BaseException:
                pass
            raise
        final = ctx.snapshot() if ctx is not None else None
        row['evidence_finalized'] = bool(browser_closed and final is not None and final['context_closed']
            and final['all_pages_closed'] and owned['cleanup_complete'] and not owned['active_threads']
            and not owned['pending_threads'] and not owned['server_thread_alive'] and not row['teardown_errors'])
        if ctx is not None:
            networks.append({'id': row['id'], 'rows': final['network'], 'overflow': final['overflow']})
            consoles.append({'id': row['id'], 'rows': final['console']})
            errors.append({'id': row['id'], 'rows': final['errors']})
            captures.extend(final['captures'])
            row['presentation_probes'] = final['presentation_probes']
            row['natural_poll_completion'] = copy.deepcopy(final['natural_poll_completion'])
            downloads.extend({'id': row['id'], **d} for d in final['downloads'])
            download_events.extend({'id': row['id'], **event} for event in final['download_events'])
            try:
                require(row['evidence_finalized'], 'FINAL_EVIDENCE_NOT_QUIESCED')
                ctx.validate(final, owned)
                row['final_validation_passed'] = True
            except Exception as error:
                row['final_validation_passed'] = False
                row['final_error_type'] = error_type(error)
                row['final_error_code'] = str(error) if isinstance(error, FixtureFailure) and re.fullmatch(r'[A-Z][A-Z0-9_]{0,95}', str(error)) else 'FINAL_EVIDENCE_VALIDATION_FAILED'
            row['assertions'] = list(ctx.assertions)
        server_errors.append({'id': row['id'], 'rows': owned['server_errors'],
            'total_seen': owned['server_error_count'], 'overflow_count': owned['server_error_overflow_count'],
            'first_overflow': owned['first_server_error_overflow'], 'response_overflow': owned['response_overflow'],
            'active_threads': owned['active_threads'], 'pending_threads': owned['pending_threads'],
            'server_thread_alive': owned['server_thread_alive'], 'teardown_errors': copy.deepcopy(row['teardown_errors'])})
        if owned.get('label_route_failures'):
            server_errors[-1]['label_route_failures'] = copy.deepcopy(owned['label_route_failures'])
        brokers.append({'id': row['id'], 'ledger': owned['broker']})
        if row['id'] in MANUAL_IDS:
            row['manual_recovery_final'] = copy.deepcopy(owned['manual_recovery'])
            row['manual_restart_reload'] = copy.deepcopy(final['manual_restart_reload']) if final is not None else None
        row.update(actual_static_http_probe=copy.deepcopy(fixture.asset_probe),
            actual_loopback_origin_host_probe=copy.deepcopy(fixture.origin_probe),
            server_responses=owned['responses'], broker_ledger=owned['broker'],
            setup_cancellation_proof={'client_contracts': copy.deepcopy(final['setup_cancellation']) if final else [],
                                      'server': copy.deepcopy(owned['setup_cancellation']),
                                      'clock': 'same-process Python time.monotonic() seconds',
                                      'context_close_started_at': final['context_close_started_at'] if final is not None else None,
                                      'context_closed': final['context_closed'] if final is not None else None,
                                      'all_pages_closed': final['all_pages_closed'] if final is not None else None},
            deferred_gate=copy.deepcopy({'kind': fixture.hold.kind, 'used': fixture.hold.used,
                'ready': fixture.hold.ready, 'observation': fixture.hold.observation} if fixture.hold else None))
        if (row['native_flow_complete'] and 'error_code' not in row and row.get('final_validation_passed')
                and row['evidence_finalized'] and not suite_errors):
            row['status'] = 'PASS'
        results.append(row)
    try:
        process_cleanup = owned_browser_processes_gone(pids)
    except Exception as error:
        process_cleanup = False
        suite_errors.append({'code': 'OWNED_PROCESS_CHECK_FAILED', 'error_type': error_type(error)})
    try:
        after = source_snapshot()
        if before != after:
            suite_errors.append({'code': 'SOURCE_BEFORE_AFTER_DIFFERENT'})
    except Exception as error:
        after = []
        suite_errors.append({'code': 'SOURCE_AFTER_CHECK_FAILED', 'error_type': error_type(error)})
    presentation = [probe for row in results for probe in row.get('presentation_probes', [])]
    presentation_ok = (len(presentation) == 2 and [p['hook'] for p in presentation] == list(P3_AFTER)
                       and all(p['status'] == 'PASS' and p['restore_setter_completed'] for p in presentation))
    passed = (presentation_ok and len(results) == 16 and all(r['status'] == 'PASS' and r['cleanup_complete'] for r in results)
              and tuple(c['name'] for c in captures) == EXPECTED_CAPTURES and len(downloads) == 8 and len(download_events) == 8
              and cleanup and process_cleanup and not suite_errors)
    save_json('desktop-network-ledger.json', networks)
    save_json('desktop-console-ledger.json', consoles)
    save_json('desktop-page-errors.json', errors)
    save_json('desktop-download-events.json', download_events)
    save_json('desktop-server-errors.json', server_errors)
    save_json('desktop-broker-ledger.json', brokers)
    save_json('desktop-source-before.json', before)
    save_json('desktop-source-after.json', after)
    save_json('desktop-sandbox.json', {'actual_sandbox': sandbox, 'owned_processes_gone': process_cleanup,
        'full_debian_browser': actual_binary,
        'platform_admission_sha256': runtime_identity['platform_admission_sha256'],
        'identity_scope': 'main browser and readiness-renderer identities; launcher separately attests actual Node pipe/argv/process and all container descendants'})
    save_json('desktop-browser-summary.json', {'scope': 'Owned current desktop UI, fictional broker only',
        'status': 'PASS' if passed else 'FAIL', 'expected_ids': list(EXPECTED_IDS), 'cases': results,
        'label_ids': list(LABEL_IDS), 'auth_setup_ids': list(AUTH_SETUP_IDS), 'manual_ids': list(MANUAL_IDS),
        'cohort_counts': {'label_flows': 7, 'auth_setup_flows': 2, 'manual_flows': 7, 'flows': 16, 'captures': 38,
                          'verified_downloads': 8, 'actual_download_events': 8, 'render_workers': 7},
        'captures': captures, 'downloads': downloads, 'download_events': download_events,
        'cleanup_complete': cleanup,
        'browser_closed': browser_closed, 'suite_errors': suite_errors,
        'final_validation_after_context_fixture_and_browser_close': True,
        'launcher_driver_and_container_cleanup_attestation_required': True,
        'separate_trusted_platform_source_and_node_scope_admission_required': True,
        'no_live_provider_claim': True, 'no_windows_or_hardware_claim': True})
    require(passed, 'DESKTOP_BROWSER_ACCEPTANCE_FAILED')


if __name__ == '__main__':
    raise SystemExit('DESKTOP_BROWSER_REQUIRES_SEPARATELY_REVIEWED_LINUX_LAUNCHER')
