"""HELD native4 sibling: real desktop UI, owned fictional financial transport.

No old UI16/native6 authority is inherited. Root must separately review the
complete source, current helper ABI, finite Node/API scope and fresh activation.
"""
import copy
import hashlib
import importlib
import json
import math
import os
from pathlib import Path
import re
import signal
import stat
import sys
import threading
import time
from types import ModuleType
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
TOOLS, RUNROOT = ROOT / 'tools', ROOT.parent
PACKAGES, EVIDENCE = RUNROOT / 'packages', RUNROOT / 'evidence'
HELPER_SHA = 'c839e991182deb465c7e5780a9a504c707218aeb6b4e4688555941ecddaf657f'
INSTALLED_SHA = '4cf1ea2652049a7d5e6ff30141c1413813c076093ce30a7b4f38de5e85249d96'
STABLE = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid',
          'st_size', 'st_mtime_ns', 'st_ctime_ns')
EXPECTED_IDS = ('TCUI01', 'TCUI02', 'TCUI03', 'TCUI04')
EXPECTED_CALLBACKS = ('trade_credit_lost_reply_and_history',
    'cash_agreement_has_zero_credit_payment_or_stock',
    'keyed_correction_restart_two_origins', 'readonly_redemption_return_history')
EXPECTED_STAGES = ('INIT', 'FIXTURE_STARTUP', 'NATIVE_STARTUP', 'RECEIPT_CREATE',
    'MANAGER_RELOAD', 'HISTORY_OPEN', 'HISTORY_ROW_SELECT', 'PICKER_CONFIRM',
    'TRADE_DIALOG', 'TAG_INPUT', 'TAG_CREATE', 'CLAIM_FACTS',
    'CUSTOMER_SELECT', 'DRAFT_SAVE', 'OFFER_VISIBLE', 'CONTROLS_READY')
REPORTS = frozenset('trade-credit-native4-' + name + '.json' for name in (
    'summary', 'cases', 'source-before', 'source-after', 'foundation', 'mappings',
    'driver', 'network', 'test-log'))
CONTROL_NAMES = frozenset('tools/' + name for name in (
    'trade_credit_native4_cases.json', 'trade_credit_native4_host.py',
    'trade_credit_native4_inputs.json', 'trade_credit_native4_runtime.py',
    'desktop_label_browser_installed_files.json', 'desktop_label_browser_platform.json',
    'desktop_label_browser_platform_runtime.py', 'desktop_label_platform_host.py',
    'desktop_label_platform_wheels.json', 'prepare_trade_credit_native4_platform_metadata.py'))
SOURCE_MODULES = frozenset(('tools/trade_customer_credit_fixture.py',
                            'tools/trade_customer_credit_browser_cases.py'))
BEGAN = time.monotonic()


class Failure(RuntimeError):
    pass


def require(value, code):
    if not value:
        raise Failure(code)


def save(name, value):
    require(name in REPORTS, 'TC4_FIXED_REPORT_NAME')
    raw = json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False).encode('ascii')
    require(len(raw) <= 4 * 1024 * 1024, 'TC4_REPORT_BOUND')
    with (EVIDENCE / name).open('xb') as stream:
        stream.write(raw)


def load_helper():
    path = TOOLS / 'desktop_label_browser_platform_runtime.py'
    require(not any(p.is_symlink() for p in (path, *path.parents)), 'TC4_HELPER_LINK')
    before = path.stat()
    raw = path.read_bytes()
    after = path.stat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_mode & 0o222 == 0
            and len(raw) == 99758 and hashlib.sha256(raw).hexdigest() == HELPER_SHA
            and all(getattr(before, key) == getattr(after, key) for key in STABLE),
            'TC4_EXACT_CURRENT_HELPER_RAW_BYTES')
    module = ModuleType('_trade4_runtime_helpers')
    module.__file__ = str(path)
    module.__package__ = ''
    sys.modules[module.__name__] = module
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), module.__dict__)
    return module


def custody(r, controls, control_pin):
    inputs, _ = r.pinned_json(TOOLS / 'trade_credit_native4_inputs.json')
    require(set(inputs) == {'format', 'sources'}
            and inputs['format'] == 'stock-and-sleeve:trade-credit-native4-inputs:v1'
            and type(inputs['sources']) is list and len(inputs['sources']) == 122,
            'TC4_EXACT122_INPUTS')
    expected, folded, pins = {}, set(), []
    require(set(controls) == {'format', 'source_count', 'files'}
            and controls['format'] == 'stock-and-sleeve:trade-credit-native4-controls:v1'
            and controls['source_count'] == 122 and len(controls['files']) == 10
            and {row['path'] for row in controls['files']} == CONTROL_NAMES, 'TC4_EXACT10_CONTROLS')
    for row in inputs['sources'] + controls['files']:
        require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'}, 'TC4_PIN_ROW')
        name = row['path']
        require(type(name) is str and 0 < len(name) <= 512 and not Path(name).is_absolute()
                and '\\' not in name and ':' not in name
                and all(p not in ('', '.', '..') for p in name.split('/'))
                and not name.lower().endswith(('.pth', '.pyc', '.pyo', '.egg-link'))
                and '__pycache__' not in name.split('/')
                and Path(name).name not in ('sitecustomize.py', 'usercustomize.py'), 'TC4_CANONICAL_SOURCE')
        require(name not in expected and name.casefold() not in folded
                and type(row['bytes']) is int and row['bytes'] >= 0
                and re.fullmatch(r'[a-f0-9]{64}', row['sha256']), 'TC4_DISJOINT_TYPED_PINS')
        expected[name] = row
        folded.add(name.casefold())
    expected['tools/trade_credit_native4_controls.json'] = {
        'path': 'tools/trade_credit_native4_controls.json', 'bytes': control_pin['bytes'],
        'sha256': control_pin['sha256']}
    manifest, manifest_pin = r.pinned_json(TOOLS / 'trade_credit_native4_host_source.json',
        os.environ['SS_NATIVE4_STATIC_MANIFEST_SHA256'])
    require(set(manifest) == {'format', 'selected_source_count', 'staged_alias', 'files'}
            and manifest['format'] == 'stock-and-sleeve:trade-credit-native4-static-source:v1'
            and manifest['selected_source_count'] == 122 and len(manifest['files']) == 13
            and manifest['staged_alias'] == 'tools/trade_credit_native4_host_source.json',
            'TC4_STATIC13_PROFILE')
    require({row['path']: row for row in manifest['files']} == {
        name: expected[name] for name in CONTROL_NAMES | SOURCE_MODULES
        | {'tools/trade_credit_native4_controls.json'}}, 'TC4_MANIFEST_CONTROL_SOURCE_JOIN')
    expected['tools/trade_credit_native4_host_source.json'] = {
        'path': 'tools/trade_credit_native4_host_source.json', 'bytes': manifest_pin['bytes'],
        'sha256': manifest_pin['sha256']}
    require(len(expected) == 134, 'TC4_SOURCE_PHYSICAL134')
    expected_dirs = {parent.as_posix() for name in expected
                     for parent in Path(name).parents if parent != Path('.')}
    actual_names, actual_dirs, entries = set(), set(), 0
    for path in ROOT.rglob('*'):
        entries += 1
        require(entries <= 2048, 'TC4_SOURCE_ENTRY_BOUND')
        info = path.lstat()
        require(not path.is_symlink() and info.st_uid == os.geteuid(), 'TC4_SOURCE_OWNERSHIP')
        name = path.relative_to(ROOT).as_posix()
        if stat.S_ISDIR(info.st_mode):
            require(name in expected_dirs, 'TC4_UNDECLARED_SOURCE_DIRECTORY')
            actual_dirs.add(name)
        else:
            require(stat.S_ISREG(info.st_mode) and name in expected, 'TC4_UNDECLARED_SOURCE_FILE')
            actual_names.add(name)
            pin = r.pin_file(path, 4 * 1024 * 1024)
            require(pin['bytes'] == expected[name]['bytes'] and pin['sha256'] == expected[name]['sha256'],
                    'TC4_SOURCE_BYTES')
            pins.append(pin)
    require(actual_names == set(expected) and actual_dirs == expected_dirs, 'TC4_EXACT_SOURCE_NAMESPACE')
    installed_pin, package_pins = r.verify_python_payload({'installed_files_sha256': INSTALLED_SHA})
    return {'source_inputs': 122, 'source_files': sorted(pins, key=lambda row: row['path']),
            'installed_ledger': installed_pin, 'package_files': sorted(package_pins, key=lambda row: row['path']),
            'distributions': 18, 'regular_package_files': 1202}


def import_facts(r, before):
    declared = {row['path']: row for row in before['source_files'] + before['package_files']}
    project, packages, standard = [], [], []
    require(len(sys.modules) <= 4096, 'TC4_MODULE_COUNT_BOUND')
    for name, module in sorted(list(sys.modules.items())):
        if type(module) is not ModuleType:
            continue
        origin = module.__dict__.get('__file__')
        if origin is None:
            continue
        require(type(origin) is str and Path(origin).is_absolute(), 'TC4_MODULE_ORIGIN_FORM')
        path = Path(origin).resolve(strict=True)
        if path.is_relative_to(ROOT) or path.is_relative_to(PACKAGES):
            require(str(path) in declared and path.suffix not in ('.pyc', '.pyo'),
                    'TC4_ACTUAL_PRIVATE_IMPORT_DECLARED')
            row = declared[str(path)]
            require(r.pin_file(path, row['bytes']) == row, 'TC4_ACTUAL_IMPORT_PIN')
            (project if path.is_relative_to(ROOT) else packages).append({'module': name, **row})
        else:
            require(path.is_relative_to(Path(sys.base_prefix)), 'TC4_UNDECLARED_IMPORT_ROOT')
            standard.append({'module': name, 'path': str(path)})
    return {'project': project, 'packages': packages, 'standard_library': standard,
            'uncovered_private_imports': 0}


class Network:
    """Two actual server objects per case, one cold probe and one SDK wakeup pair."""
    def __init__(self):
        import socket
        self.socket, self.case, self.binding = socket, None, None
        self.endpoints, self.servers, self.events, self.denials = [], [], [], []
        self.probing, self.probe_socket, self.creations, self.binds = False, None, 0, 0
        self.main_thread, self.sockets, self.budget, self.reverse = threading.get_ident(), [], 0, 0
        self.asyncio_pair = None

    def exact_frame(self, function, module):
        frame = sys._getframe(1)
        try:
            for _ in range(16):
                if frame is None:
                    return False
                if frame.f_globals is module.__dict__ and frame.f_code is getattr(function, '__code__', None):
                    return True
                frame = frame.f_back
        finally:
            del frame
        return False

    def server_lookup_context(self):
        module = sys.modules.get('http.server')
        if type(module) is not ModuleType:
            return False
        original = module.HTTPServer.server_bind
        frame = sys._getframe(1)
        try:
            for _ in range(16):
                if frame is None:
                    return False
                if (frame.f_globals is module.__dict__ and frame.f_code is original.__code__
                        and any(frame.f_locals.get('self') is server for server in self.servers)):
                    return True
                frame = frame.f_back
        finally:
            del frame
        return False

    def probe_context(self):
        module = sys.modules.get('urllib3.util.connection')
        return (self.probing and threading.get_ident() == self.main_thread and type(module) is ModuleType
                and module.__dict__.get('__file__') == str(PACKAGES / 'urllib3/util/connection.py')
                and self.exact_frame(module.__dict__.get('_has_ipv6'), module))

    def wakeup_context(self):
        module = sys.modules.get('asyncio.selector_events')
        return (threading.get_ident() == self.main_thread and type(module) is ModuleType
                and Path(module.__file__).resolve(strict=True).is_relative_to(Path(sys.base_prefix))
                and self.exact_frame(getattr(getattr(module, 'BaseSelectorEventLoop', None),
                                            '_make_self_pipe', None), module))

    def deny(self, event):
        require(len(self.denials) < 128, 'TC4_DENIAL_BOUND')
        self.denials.append({'case': self.case, 'event': event})
        raise Failure('TC4_UNDECLARED_PROCESS_OR_NETWORK')

    def audit(self, event, args):
        s = self.socket
        if event == 'socket.__new__' and self.probe_context():
            if self.creations == 0 and len(args) == 4 and type(args[0]) is s.socket and tuple(args[1:]) == (s.AF_INET6, s.SOCK_STREAM, 0):
                self.probe_socket, self.creations = args[0], 1
                return
        if event == 'socket.bind' and self.probe_context():
            if self.creations == 1 and self.binds == 0 and args == (self.probe_socket, ('::1', 0)):
                self.binds = 1
                return
        if event == 'socket.__new__' and self.wakeup_context():
            if len(args) == 4 and isinstance(args[0], s.SocketType) and args[1:] == (s.AF_UNIX, s.SOCK_STREAM, 0) and len(self.sockets) < 4:
                self.sockets.append(args[0])
                return
        if self.case in EXPECTED_IDS:
            if event == 'socket.__new__' and len(args) == 4 and args[1] == s.AF_INET and args[2] == s.SOCK_STREAM and args[3] in (0, s.IPPROTO_TCP):
                self.budget += 1
                require(self.budget <= 512, 'TC4_CASE_SOCKET_BOUND')
                return
            if event == 'socket.bind' and self.binding is args[0] and args[1] == ('127.0.0.1', 0):
                return
            if event == 'socket.connect' and args[1] in self.endpoints:
                return
            if event == 'socket.getaddrinfo' and args[0] == '127.0.0.1' and any(str(args[1]) == str(p[1]) for p in self.endpoints):
                return
            if (event == 'socket.gethostbyaddr' and args == ('127.0.0.1',) and self.reverse < 2
                    and 1 <= len(self.endpoints) == len(self.servers) <= 2
                    and self.server_lookup_context()):
                # TCPServer.server_bind has returned and registered this exact
                # server before HTTPServer.server_bind calls socket.getfqdn.
                self.reverse += 1
                return
        if event in ('os.system', 'os.exec', 'os.posix_spawn', 'os.fork', 'os.forkpty', 'pty.spawn',
                     'socket.__new__', 'socket.bind', 'socket.connect', 'socket.getaddrinfo',
                     'socket.gethostbyname', 'socket.gethostbyaddr', 'socket.getnameinfo',
                     'socket.sendto', 'socket.sendmsg'):
            self.deny(event)

    def dependency_bootstrap(self, r):
        path = PACKAGES / 'urllib3/util/connection.py'
        pin = r.pin_file(path, 4444)
        require(pin['bytes'] == 4444 and pin['sha256'] == '2633bbdb69731e5ccb5cf4e4afd65605d86c7979cc5633126f50c92d5ad74a74'
                and 'urllib3' not in sys.modules, 'TC4_COLD_PROBE_SOURCE')
        self.probing = True
        try:
            import urllib3.util.connection as connection
        finally:
            self.probing = False
        require(self.probe_socket is None or self.probe_socket.fileno() == -1, 'TC4_PROBE_CLOSED')
        require(type(connection.HAS_IPV6) is bool and (not connection.HAS_IPV6 or self.creations == self.binds == 1)
                and r.pin_file(path, 4444) == pin and not self.denials, 'TC4_PROBE_POSTFLIGHT')
        self.events.append({'kind': 'pinned-library-capability-probe', 'created': self.creations,
                            'binds': self.binds, 'connected': False, 'source': pin})

    def install_http(self):
        import socketserver
        import requests.sessions
        original = socketserver.TCPServer.server_bind
        guard = self
        def bound(server):
            require(guard.case in EXPECTED_IDS and guard.binding is None and len(guard.servers) < 2
                    and not any(server is old for old in guard.servers)
                    and server.server_address == ('127.0.0.1', 0), 'TC4_EXACT_TWO_OWNED_BINDS')
            guard.binding = server.socket
            try:
                result = original(server)
            finally:
                guard.binding = None
            endpoint = server.socket.getsockname()
            require(endpoint[0] == '127.0.0.1' and type(endpoint[1]) is int and 0 < endpoint[1] <= 65535
                    and endpoint not in guard.endpoints, 'TC4_DISTINCT_EPHEMERAL_ENDPOINT')
            guard.endpoints.append(endpoint)
            guard.servers.append(server)
            guard.events.append({'kind': 'owned-http-bind', 'case': guard.case, 'endpoint': list(endpoint)})
            return result
        def denied_send(*_args, **_kwargs):
            guard.deny('requests.Session.send')
        socketserver.TCPServer.server_bind = bound
        requests.sessions.Session.send = denied_send

    def begin(self, ident):
        require(self.case is None and ident in EXPECTED_IDS, 'TC4_CASE_NETWORK_BEGIN')
        self.case, self.endpoints, self.servers, self.budget, self.reverse = ident, [], [], 0, 0

    def end(self, ident, fixture):
        require(self.case == ident and len(self.servers) == len(self.endpoints) == 2
                and [row['server'] for row in fixture.stations] == self.servers
                and all(server.socket.fileno() == -1 for server in self.servers)
                and all(not row['thread'].is_alive() for row in fixture.stations)
                and fixture.cleanup_complete, 'TC4_TWO_ACTUAL_SERVERS_CLOSED')
        self.events.append({'kind': 'owned-http-close', 'case': ident, 'servers': 2,
                            'sockets_closed': True, 'threads_stopped': True})
        self.case, self.endpoints, self.servers = None, [], []

    def bind_asyncio(self, manager):
        pair = (manager._loop._ssock, manager._loop._csock)
        require(self.asyncio_pair is None and pair[0] is not pair[1] and 2 <= len(self.sockets) <= 4
                and all(item.fileno() >= 0 and any(item is observed for observed in self.sockets) for item in pair)
                and all(item.fileno() == -1 or any(item is actual for actual in pair) for item in self.sockets),
                'TC4_REAL_ORIGINAL_MANAGER_WAKEUP_PAIR')
        self.asyncio_pair = pair

    def finish(self):
        require(self.case is None and not self.denials and self.asyncio_pair is not None
                and all(item.fileno() == -1 for item in self.sockets + list(self.asyncio_pair)),
                'TC4_NETWORK_POSTFLIGHT')
        return {'successful': True, 'events': self.events, 'denials': self.denials,
                'asyncio_wakeup_sockets': 2, 'asyncio_wakeup_sockets_closed': True,
                'owned_server_lifetimes': sum(row['kind'] == 'owned-http-bind' for row in self.events),
                'no_continuous_native_egress_or_all_request_terminal_claim': True}


STATIC_GET = frozenset((
    '/assets/stock-and-sleeve.ico', '/assets/stock-and-sleeve.png',
    '/cloud.css', '/cloud.js', '/import.css', '/import.js', '/intake-claim.css', '/intake-claim.js',
    '/intake.js', '/preview.js', '/receiving-actions.css', '/receiving-actions.js',
    '/receiving-intake-actions.css', '/receiving-intake-actions.js', '/receiving-labels.css',
    '/receiving-labels.js', '/receiving-restore.css', '/receiving-restore.js', '/receiving.css',
    '/receiving.js', '/setup.css', '/setup.js', '/shared-trade.css', '/shared-trade.js',
    '/station.css', '/station.js', '/trade-recovery.css', '/trade-recovery.js'))
GET_ROUTES = STATIC_GET | frozenset(('/', '/api/version', '/api/settings', '/api/receipts', '/api/auth',
    '/api/cloud/auth-context', '/api/cloud/session', '/api/cloud/setup-status', '/api/cloud/pending',
    '/api/manual-items/pending'))
POST_ROUTES = frozenset(('/api/cloud/search', '/api/cloud/account', '/api/cloud/customer',
    '/api/cloud/adjust', '/api/cloud/recover', '/api/cloud/intake-prepare', '/api/cloud/intake-status',
    '/api/cloud/trade-prepare', '/api/cloud/trade-status', '/api/cloud/trade-record-view', '/api/cloud/trade-accept'))


class RequestBoundary:
    def __init__(self, ident, fixture):
        self.ident, self.fixture, self.rows, self.denials = ident, fixture, [], []

    def allow(self, request):
        require(len(self.rows) < 2000, 'TC4_REQUEST_LEDGER_BOUND')
        uri = urlsplit(request.url)
        origins = {row['origin']: row['service'] for row in self.fixture.stations}
        origin, path, method = uri.scheme + '://' + uri.netloc, uri.path, request.method
        allowed = (origin in origins and not uri.username and not uri.password
                   and not uri.query and not uri.fragment
                   and ((method == 'GET' and path in GET_ROUTES)
                        or (method == 'POST' and path in POST_ROUTES)))
        match = re.fullmatch(r'/api/receipts/([A-Za-z0-9_-]{1,150})(/pricing)?', path)
        if not allowed and origin in origins and not uri.username and not uri.password and not uri.query and not uri.fragment and match:
            try:
                receipt = origins[origin].store.receipt(match[1])
                allowed = (receipt['id'] == match[1]
                           and (method == 'GET' or method == 'POST' and match[2] is None))
            except BaseException:
                allowed = False
        safe_path = ('/api/receipts/{owned_receipt}' + (match[2] or '') if allowed and match else path if allowed else '[rejected]')
        self.rows.append({'sequence': len(self.rows) + 1, 'case': self.ident, 'method': method,
                          'route': safe_path, 'allowed': bool(allowed), 'query_present': bool(uri.query)})
        if not allowed:
            reason = ('UNOWNED_ORIGIN' if origin not in origins else
                      'URI_COMPONENTS_PRESENT' if uri.username or uri.password or uri.query or uri.fragment else
                      'UNDECLARED_METHOD' if method not in ('GET', 'POST') else
                      'OWNED_RECEIPT_NOT_ALLOWED' if match else 'UNDECLARED_FIXED_ROUTE')
            self.denials.append({'sequence': len(self.rows), 'code': 'TC4_UNDECLARED_BROWSER_REQUEST',
                                 'reason': reason})
        return bool(allowed)


def provider_binding(r, environment, manifest_pin):
    path = Path(environment['SS_NATIVE4_BOOTSTRAP_PATH'])
    require(path == RUNROOT / 'runtime/host-bootstrap.json', 'TC4_SAME_JOB_BOOTSTRAP_PATH')
    pin = r.pin_file(path, 65536, readonly=False)
    require(pin['sha256'] == environment['SS_NATIVE4_BOOTSTRAP_SHA256'], 'TC4_BOOTSTRAP_PIN')
    raw = path.read_bytes()
    require(len(raw) == pin['bytes'] and hashlib.sha256(raw).hexdigest() == pin['sha256']
            and r.pin_file(path, 65536, readonly=False) == pin, 'TC4_BOOTSTRAP_RAW_BOOKEND')
    value = json.loads(raw.decode('utf-8'))
    metadata = value['metadata']
    require(value['successful'] is True and metadata['source_sha'] == environment['SS_CI_SOURCE_SHA']
            and metadata['nonce'] == environment['SS_DESKTOP_OWNER_NONCE']
            and metadata['job_id'] == environment['SS_PLATFORM_JOB_ID']
            and metadata['job_key'] == 'trade_credit_native4'
            and value['source_manifest']['sha256'] == manifest_pin['sha256'], 'TC4_BOOTSTRAP_SOURCE_JOB_JOIN')
    platform, _ = r.pinned_json(TOOLS / 'desktop_label_browser_platform.json')
    browser = Path('/opt/google/chrome/chrome')
    selected = [row for row in value['tool_files'] if row['path'] == str(browser)]
    require(len(selected) == 1 and platform['browser_path'] == str(browser), 'TC4_ONE_PROVIDER_PATH')
    before = browser.stat()
    actual = r.pin_file(browser, 384 * 1024 * 1024, readonly=False)
    after = browser.stat()
    require(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_uid != os.geteuid()
            and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) in (0o755, 0o777)
            and actual['bytes'] == selected[0]['bytes'] == 309624136
            and actual['sha256'] == selected[0]['sha256']
            == '4d7a44aee38b1a1aa1f8d52b13b76208c6230098dc9a29b47a65d3f3a9c42998'
            and all(actual[key] == selected[0][key] for key in ('device', 'inode'))
            and all(getattr(before, key) == getattr(after, key) for key in STABLE), 'TC4_EXACT_TRUSTED_QA_PROVIDER')
    pattern = platform['browser_version_pattern']
    require(type(pattern) is str and len(pattern) <= 128, 'TC4_PROVIDER_VERSION_DATA')
    return {'path': str(browser), 'bytes': actual['bytes'], 'sha256': actual['sha256'],
            'source_sha': metadata['source_sha'], 'bootstrap_sha256': pin['sha256'],
            'manifest_sha256': manifest_pin['sha256'], 'version_pattern': pattern,
            'provider_stat_before': {key: getattr(before, key) for key in STABLE},
            'provider_stat_after': {key: getattr(after, key) for key in STABLE},
            'trusted_exclusive_managed_QA_mutable_provider': True,
            'hostile_writer_or_continuous_TOCTOU_fence_claim': False}


def browser_mapping(r, browser, driver, expected_pid=None):
    require(browser.is_connected(), 'TC4_ACTUAL_BROWSER_CONNECTED')
    session = browser.new_browser_cdp_session()
    try:
        info = session.send('SystemInfo.getProcessInfo')['processInfo']
    finally:
        session.detach()
    require(type(info) is list and len(info) <= 128, 'TC4_PROVIDER_PROCESS_INFO_BOUND')
    main = [int(row['id']) for row in info if row['type'] == 'browser']
    require(len(main) == 1 and (expected_pid is None or main[0] == expected_pid), 'TC4_ONE_SAME_BROWSER_PID')
    providers = r.mapped_native_providers([os.getpid(), driver.process.pid, main[0]])
    r.recheck_platform_files(providers['files'])
    return main[0], providers


def run_cases(module, browser, network, rows, events):
    require(module.EXPECTED_IDS == EXPECTED_IDS
            and tuple(ident for ident, _ in module.CASES) == EXPECTED_IDS
            and tuple(callback.__name__ for _, callback in module.CASES) == EXPECTED_CALLBACKS
            and all(callback is module.__dict__[name] for (_, callback), name
                    in zip(module.CASES, EXPECTED_CALLBACKS)), 'TC4_LITERAL_CALLBACK_SELECTION')
    require(type(module.STAGE_IDS) is tuple and module.STAGE_IDS == EXPECTED_STAGES,
            'TC4_LITERAL_STAGE_SELECTION')
    require(type(rows) is list and type(events) is list and not rows and not events,
            'TC4_CALLER_OWNED_PARTIAL_RECORDS')
    for ident, callback in module.CASES:
        fixture, ctx, boundary = module.OwnedTradeCreditStations(), None, None
        row = {'id': ident, 'status': 'FAIL', 'started': time.perf_counter(),
               'stop': None, 'cleanup_complete': False, 'real_pages_closed': False,
                'owned_server_threads_stopped': False,
                'last_stage_entered': 'INIT', 'last_stage_completed': None}
        events.append({'id': ident, 'event': 'RUNNING'})
        network.begin(ident)
        try:
            row['last_stage_entered'] = 'FIXTURE_STARTUP'
            fixture.__enter__()
            row['last_stage_completed'] = 'FIXTURE_STARTUP'
            boundary = RequestBoundary(ident, fixture)
            class ObservedJourney(module.NativeJourney):
                def _route(self, route):
                    try:
                        allowed = boundary.allow(route.request)
                    except BaseException as error:
                        boundary.denials.append({'code': 'TC4_REQUEST_BOUNDARY_ERROR',
                                                 'type': type(error).__name__})
                        allowed = False
                    if allowed:
                        return super()._route(route)
                    route.abort()
            row['last_stage_entered'] = 'NATIVE_STARTUP'
            ctx = ObservedJourney(browser, fixture)
            row['evidence'] = callback(ctx)
            require(type(row['evidence']) is dict and not boundary.denials, 'TC4_CALLBACK_EVIDENCE_AND_REQUESTS')
            row['status'] = 'PASS'
        except BaseException as error:
            row['error_type'] = type(error).__name__
            row['error_code'] = str(error) if type(error) is Failure else None
        finally:
            try:
                if ctx is not None:
                    ctx.close()
                    row['real_pages_closed'] = (all(page.is_closed() for page in ctx.pages)
                                                and ctx.context not in browser.contexts)
                    require(row['real_pages_closed'], 'TC4_ORIGINAL_CONTEXT_PAGES_CLOSED')
            except BaseException as error:
                row['status'] = 'FAIL'
                row['context_cleanup_error_type'] = type(error).__name__
            try:
                fixture.close()
                row['cleanup_complete'] = fixture.cleanup_complete
                row['owned_server_threads_stopped'] = (len(fixture.stations) == 2
                    and all(not item['thread'].is_alive() for item in fixture.stations))
                network.end(ident, fixture)
            except BaseException as error:
                row['status'] = 'FAIL'
                row['fixture_cleanup_error_type'] = type(error).__name__
            row['stop'] = time.perf_counter()
            row['elapsed_seconds'] = row['stop'] - row['started']
            if ctx is not None:
                row.update(native_response_ledger=copy.deepcopy(ctx.responses),
                           browser_errors=copy.deepcopy(ctx.errors), external_attempts=copy.deepcopy(ctx.external))
            try:
                entered = ctx.last_stage_entered if ctx is not None else row['last_stage_entered']
                completed = ctx.last_stage_completed if ctx is not None else row['last_stage_completed']
                require(type(entered) is str and entered in EXPECTED_STAGES
                        and (completed is None or type(completed) is str and completed in EXPECTED_STAGES),
                        'TC4_FIXED_STAGE_EVIDENCE')
                row.update(last_stage_entered=entered, last_stage_completed=completed)
            except BaseException:
                # Unknown values are never exported; preserve the primary failure.
                row['status'] = 'FAIL'
                row['stage_evidence_error_code'] = 'TC4_FIXED_STAGE_EVIDENCE'
            row['request_boundary'] = {'requests': boundary.rows, 'denials': boundary.denials} if boundary else None
            if (not row['cleanup_complete'] or not row['real_pages_closed']
                    or not row['owned_server_threads_stopped'] or boundary is None or boundary.denials):
                row['status'] = 'FAIL'
            rows.append(row)
            events.extend(({'id': ident, 'event': row['status']}, {'id': ident, 'event': 'STOP'}))
        if row['status'] != 'PASS':
            break  # no retry; retain exact partial evidence and not-started IDs
    return rows, events


def main():
    r = before = environment = foundation = initial_native = guard = network = None
    manager = api = browser = provider = browser_pin = providers = browser_pid = None
    records, events, errors, signals, source_after = [], [], [], [], None
    imports, network_result, binding, version = None, None, None, None
    phase, finalizing, driver_reaped, successful = 'preflight', False, False, False
    facts = {'factory_calls': 0, 'start_calls': 0, 'original_start_return_verified': False,
             'browser_close_calls': 0, 'original_browser_close_returned': False,
             'post_browser_close_guard_returned': False, 'original_sdk_stop_completion_verified': False,
             'live_browser_bookends_complete': False}
    def failed(where, error):
        errors.append({'phase': where, 'type': type(error).__name__,
                       'code': str(error) if type(error) is Failure else None})
    def interrupted(selected, _frame):
        if len(signals) < 16:
            signals.append(selected)
        if not finalizing:
            raise KeyboardInterrupt('TC4_INTERRUPTED')
    for selected in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(selected, interrupted)
    try:
        r = load_helper()
        require(len(sys.argv) == 1 and sys.platform == 'linux' and sys.version.split()[0] == '3.12.16'
                and sys.base_prefix == '/opt/hostedtoolcache/Python/3.12.16/x64'
                and sys.flags.isolated and sys.flags.no_site and sys.flags.ignore_environment
                and sys.dont_write_bytecode and Path.cwd() == ROOT and ROOT.name == 'source'
                and os.geteuid() > 0 and os.getegid() > 0, 'TC4_EXACT_ISOLATED_RUNTIME')
        fields = {'SS_CI_SOURCE_SHA': r'[a-f0-9]{40}', 'SS_PLATFORM_RUNTIME_SHA256': r'[a-f0-9]{64}',
            'SS_NATIVE4_CONTROLS_SHA256': r'[a-f0-9]{64}', 'SS_NATIVE4_STATIC_MANIFEST_SHA256': r'[a-f0-9]{64}',
            'SS_DESKTOP_OWNER_NONCE': r'[a-f0-9]{32}', 'SS_PLATFORM_RUNNER_TEMP': r'/[A-Za-z0-9_./-]{1,240}',
            'SS_PLATFORM_IMAGE_VERSION': r'[0-9]{8}\.[0-9]+\.[0-9]+', 'SS_PLATFORM_JOB_ID': r'[0-9]{1,24}',
            'SS_NATIVE4_BOOTSTRAP_PATH': r'/[A-Za-z0-9_./-]{1,300}',
            'SS_NATIVE4_BOOTSTRAP_SHA256': r'[a-f0-9]{64}', 'SS_TRADE_CREDIT_NATIVE_ACCEPTANCE': r'1'}
        require(set(os.environ) == set(r.FIXED_ENV) | set(fields)
                and all(os.environ[key] == value for key, value in r.FIXED_ENV.items())
                and all(re.fullmatch(pattern, os.environ[key]) for key, pattern in fields.items()), 'TC4_CLOSED_ENV')
        environment = dict(os.environ)
        require(RUNROOT.name == 's-' + environment['SS_DESKTOP_OWNER_NONCE']
                and RUNROOT.parent == Path(environment['SS_PLATFORM_RUNNER_TEMP'])
                and RUNROOT.parent.resolve(strict=True) == RUNROOT.parent, 'TC4_FRESH_STAGE')
        for path in (RUNROOT, ROOT, PACKAGES, EVIDENCE, RUNROOT / 'runtime', RUNROOT / 'tmp'):
            info = path.lstat()
            require(not path.is_symlink() and stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                    and info.st_mode & 0o077 == 0, 'TC4_PRIVATE_STAGE')
        require(not list(EVIDENCE.iterdir()) and not list((RUNROOT / 'tmp').iterdir()), 'TC4_EMPTY_EVIDENCE_TMP')
        identity = r.process_identity(os.getpid())
        require(identity['no_new_privileges'] == 1 and identity['seccomp'] in (0, 2)
                and all(int(identity['capabilities'][key], 16) == 0
                        for key in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb')), 'TC4_PROCESS_BOUNDARY')
        controls, control_pin = r.pinned_json(TOOLS / 'trade_credit_native4_controls.json',
            environment['SS_NATIVE4_CONTROLS_SHA256'])
        require(r.pin_file(Path(__file__).resolve(), 1048576)['sha256']
                == environment['SS_PLATFORM_RUNTIME_SHA256'], 'TC4_CURRENT_RUNTIME_SOURCE')
        cases, _ = r.pinned_json(TOOLS / 'trade_credit_native4_cases.json')
        require(cases == {'format': 'stock-and-sleeve:trade-credit-native4-cases:v1',
                         'expected_ids': list(EXPECTED_IDS), 'callbacks': list(EXPECTED_CALLBACKS)},
                'TC4_FOUR_LITERAL_IDS_CALLBACKS')
        before = custody(r, controls, control_pin)
        manifest, manifest_pin = r.pinned_json(TOOLS / 'trade_credit_native4_host_source.json',
            environment['SS_NATIVE4_STATIC_MANIFEST_SHA256'])
        binding = provider_binding(r, environment, manifest_pin)
        home = Path(r.FIXED_ENV['HOME'])
        require(not os.path.lexists(home), 'TC4_FRESH_HOME')
        home.mkdir(mode=0o700)
        foundation = r.foundation_files()
        r.recheck_platform_files(foundation)
        require(Path('/sys/module/apparmor/parameters/enabled').read_bytes().strip() == b'Y', 'TC4_APPARMOR_UNCHANGED')
        userns = {}
        for name in ('/proc/sys/kernel/apparmor_restrict_unprivileged_userns', '/proc/sys/user/max_user_namespaces'):
            raw = Path(name).read_bytes()
            require(len(raw) <= 64 and raw.strip().isdigit(), 'TC4_EXISTING_USERNS_VALUES')
            userns[name] = int(raw.strip())
        require(userns['/proc/sys/kernel/apparmor_restrict_unprivileged_userns'] == 1
                and userns['/proc/sys/user/max_user_namespaces'] > 0, 'TC4_USERNS_POLICY_UNCHANGED')
        initial_native = r.mapped_native_providers([os.getpid()])
        r.recheck_platform_files(initial_native['files'])
        browser_pin = r.pin_file(Path(binding['path']), 384 * 1024 * 1024, readonly=False)
        save('trade-credit-native4-foundation.json', {'process': identity, 'foundation': foundation,
            'native': initial_native, 'userns_values': userns, 'provider_binding': binding})
        save('trade-credit-native4-source-before.json', before)
        sys.path[:0] = [str(PACKAGES), str(ROOT)]
        guard, network = r.DriverGuard(environment), Network()
        def audited(event, args):
            guard.audit(event, args)
            network.audit(event, args)
        sys.addaudithook(audited)
        network.dependency_bootstrap(r)
        network.install_http()
        phase = 'original-sdk-start'
        from playwright.sync_api import Browser, sync_playwright
        from playwright.sync_api._context_manager import PlaywrightContextManager
        manager = sync_playwright()
        facts['factory_calls'] += 1
        require(type(manager) is PlaywrightContextManager and 'start' not in manager.__dict__, 'TC4_ORIGINAL_MANAGER')
        start = manager.start
        require(start.__self__ is manager and start.__func__ is PlaywrightContextManager.start, 'TC4_ORIGINAL_BOUND_START')
        facts['start_calls'] += 1
        api = start()
        require(api is manager._playwright and api._impl_obj is manager._client._playwright.result()
                and api.stop.__self__ is manager and api.stop.__func__ is PlaywrightContextManager.__exit__,
                'TC4_ORIGINAL_START_RETURN_BEFORE_LAUNCH')
        facts['original_start_return_verified'] = True
        network.bind_asyncio(manager)
        guard.bind(manager)
        phase = 'original-browser-launch'
        browser = api.chromium.launch(executable_path=binding['path'], headless=True, chromium_sandbox=True)
        require(type(browser) is Browser and 'close' not in browser.__dict__, 'TC4_ORIGINAL_BROWSER')
        version = browser.version
        require(type(version) is str and len(version) <= 64 and re.fullmatch(binding['version_pattern'], version),
                'TC4_ACTUAL_PROVIDER_VERSION')
        original_close = browser.close
        require(original_close.__self__ is browser and original_close.__func__ is Browser.close, 'TC4_ORIGINAL_CLOSE_BINDING')
        browser_pid, providers = browser_mapping(r, browser, guard)
        phase = 'four-exact-native-callbacks'
        module = importlib.import_module('tools.trade_customer_credit_browser_cases')
        run_cases(module, browser, network, records, events)
        require([row['id'] for row in records] == list(EXPECTED_IDS)
                and all(row['status'] == 'PASS' and math.isfinite(row['elapsed_seconds'])
                        and row['elapsed_seconds'] >= 0 for row in records), 'TC4_ALL_FOUR_NATIVE_JOURNEYS')
        r.recheck_platform_files(providers['files'])
        browser_mapping(r, browser, guard, browser_pid)
        facts['live_browser_bookends_complete'] = True
    except BaseException as error:
        failed(phase, error)
    finally:
        finalizing = True
        if browser is not None:
            try:
                require('close' not in browser.__dict__ and browser.close.__self__ is browser
                        and browser.close.__func__ is Browser.close, 'TC4_ORIGINAL_CLOSE_STILL_BOUND')
                facts['browser_close_calls'] += 1
                original_close()
                facts['original_browser_close_returned'] = True
                guard.observe('after_real_browser_close_before_sdk_stop')
                facts['post_browser_close_guard_returned'] = True
            except BaseException as error:
                failed('original-browser-close', error)
        if manager is not None:
            try:
                if api is not None:
                    require(api.stop.__self__ is manager and api.stop.__func__ is PlaywrightContextManager.__exit__,
                            'TC4_ORIGINAL_STOP_STILL_BOUND')
                    api.stop()
                else:
                    manager.__exit__()
                require(manager._exit_was_called is True and manager._own_loop is True and manager._loop.is_closed()
                        and guard.process is not None and guard.process.returncode == 0, 'TC4_ORIGINAL_STOP_COMPLETED')
                facts['original_sdk_stop_completion_verified'] = True
            except BaseException as error:
                failed('original-sdk-stop', error)
        if guard is not None and guard.process is not None and guard.first_identity is not None:
            try:
                driver_reaped = guard.stopped()
            except BaseException as error:
                failed('driver-reap', error)
        if network is not None:
            try:
                network_result = network.finish()
            except BaseException as error:
                failed('network-postflight', error)
                network_result = {'successful': False, 'events': network.events, 'denials': network.denials,
                                  'active_case': network.case, 'not_accepted': True}
        if before is not None:
            for label in ('source-packages', 'providers', 'environment', 'threads'):
                try:
                    if label == 'source-packages':
                        source_after = custody(r, controls, control_pin)
                        require(source_after == before, 'TC4_FINAL_CUSTODY_UNCHANGED')
                        imports = import_facts(r, before)
                    elif label == 'providers':
                        r.recheck_platform_files(foundation or [])
                        r.recheck_platform_files((initial_native or {}).get('files', []))
                        r.recheck_platform_files((providers or {}).get('files', []))
                        require(r.pin_file(Path('/opt/google/chrome/chrome'), 384 * 1024 * 1024, readonly=False)
                                == browser_pin, 'TC4_BROWSER_BINARY_BOOKEND')
                    elif label == 'environment':
                        require(dict(os.environ) == environment and r.process_identity(os.getpid()) == identity,
                                'TC4_ENVIRONMENT_PROCESS_BOOKEND')
                    else:
                        stop = time.monotonic() + 5
                        while any(t is not threading.main_thread() for t in threading.enumerate()) and time.monotonic() < stop:
                            time.sleep(.02)
                        require(not [t for t in threading.enumerate() if t is not threading.main_thread()], 'TC4_PYTHON_THREADS_QUIET')
                except BaseException as error:
                    failed(label, error)
        passed = len(records) == 4 and all(row['status'] == 'PASS' for row in records)
        successful = bool(passed and not errors and not signals and driver_reaped
                          and network_result and network_result['successful']
                          and all(value is True for key, value in facts.items() if key not in ('factory_calls', 'start_calls', 'browser_close_calls'))
                          and facts['factory_calls'] == facts['start_calls'] == facts['browser_close_calls'] == 1)
        counts = {'run': len(records), 'passes': sum(row['status'] == 'PASS' for row in records),
                  'adverse': sum(row['status'] != 'PASS' for row in records), 'skips': 0}
        payloads = {
            'trade-credit-native4-cases.json': {'expected_ids': list(EXPECTED_IDS), 'callbacks': list(EXPECTED_CALLBACKS),
                'counts': counts, 'records': records, 'events': events,
                'not_started_expected_ids': [ident for ident in EXPECTED_IDS if ident not in [row['id'] for row in records]],
                'counts_origin': 'actual finite coordinator records; no test discovery'},
            'trade-credit-native4-source-after.json': {'custody': source_after, 'actual_imports': imports, 'errors': errors},
            'trade-credit-native4-mappings.json': {'providers': providers, 'browser_pid': browser_pid},
            'trade-credit-native4-driver.json': {'successful': successful, 'original_sdk': facts,
                'spawn_audit': guard.spawns if guard else [], 'observations': guard.observations if guard else [],
                'socket_failure_observations': guard.socket_failure_observations if guard else [],
                'socket_diagnostic_errors': guard.socket_diagnostic_errors if guard else [],
                'driver_process_reaped_and_gone': driver_reaped, 'errors': errors},
            'trade-credit-native4-network.json': network_result or {'successful': False, 'not_started': True},
            'trade-credit-native4-test-log.json': {'attempted_ids': [row['id'] for row in records],
                'terminal_statuses': [row['status'] for row in records], 'errors': errors,
                'fictional_only_no_raw_exception_messages_or_stacks': True},
        }
        for name, value in payloads.items():
            try:
                save(name, value)
            except BaseException as error:
                successful = False
                failed('write-' + name, error)
        try:
            save('trade-credit-native4-summary.json', {'successful': successful, 'primary_outcome': 'PASS' if successful else 'FAILED_OR_PARTIAL',
                'source_sha': environment.get('SS_CI_SOURCE_SHA') if environment else None,
                'expected_ids': list(EXPECTED_IDS), 'counts': counts, 'native_scenarios': 4,
                'distributions': 18, 'assets': 1202, 'source_inputs': 122, 'source_files': 134,
                'render_workers': 0, 'provider_binding': binding, 'observed_browser_version': version,
                'errors': errors, 'interrupted_signals': signals,
                'all_request_network_terminal_acceptance_claim': False,
                'PG_liveSquare_payment_PDF_Windows_customer_release_claim': False})
        except BaseException:
            successful = False
        require(successful, 'TC4_FAILED_OR_INCOMPLETE')


if __name__ == '__main__':
    try:
        main()
    except BaseException:
        raise SystemExit(1)
