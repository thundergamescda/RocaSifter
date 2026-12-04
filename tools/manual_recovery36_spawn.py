"""Held portable175 multiprocessing boundary; no production launch behavior.

CPython 3.12.16 spawn preparation, serialization, worker target and tracker are
retained. Only the standard executable argv is routed through this pinned guard.
The target's Event/Queue/SQLite operations and unittest assertions are untouched.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys
import threading
import time
import uuid
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]
RUNROOT = ROOT.parent
PRIVATE = RUNROOT / 'runtime'
CASE_PREFIX = 'test_station_manual_recovery.ManualRecoveryServiceTests.'
AUTH_PREFIX = 'test_station_cloud.DurableAuthIntentTests.'
SPAWNS = {
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_distinct_process_commit_retire_race_has_one_monotonic_outcome":
        ("process_operation", ("execute", "reconcile",)),
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_distinct_process_exact_duplicate_commits_one_receipt_and_audit":
        ("process_operation", ("execute", "execute",)),
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_independent_sqlite_writer_blocks_execute_until_its_transaction_releases":
        ("process_operation", ("execute",)),
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_distinct_process_registration_and_first_binding_linearize_without_orphaning":
        ("process_first_binding", ("register", "bind",)),
    "test_station_cloud.DurableAuthIntentTests.test_DAI04_delayed_old_registration_in_distinct_process_loses_to_empty_logout":
        ("delayed_admission_process", ("login",)),
    "test_station_cloud.DurableAuthIntentTests.test_DAI05_two_clients_same_generation_have_one_admission_winner":
        ("delayed_admission_process", ("logout", "logout",)),
    "test_station_cloud.DurableAuthIntentTests.test_DAI13_genuine_process_crashes_resume_without_loss_reset_or_false_ready":
        ("interrupted_installer_process", ("before_replace", "after_replace_before_readback", "after_ready_before_ack",)),
}
SEMAPHORE_CASE_BOUNDS = {
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_distinct_process_commit_retire_race_has_one_monotonic_outcome": 18,
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_distinct_process_exact_duplicate_commits_one_receipt_and_audit": 18,
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_independent_sqlite_writer_blocks_execute_until_its_transaction_releases": 13,
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_distinct_process_registration_and_first_binding_linearize_without_orphaning": 18,
    "test_station_cloud.DurableAuthIntentTests.test_DAI04_delayed_old_registration_in_distinct_process_loses_to_empty_logout": 13,
    "test_station_cloud.DurableAuthIntentTests.test_DAI05_two_clients_same_generation_have_one_admission_winner": 21,
    "test_station_cloud.DurableAuthIntentTests.test_DAI13_genuine_process_crashes_resume_without_loss_reset_or_false_ready": 30,
}
HTTP_ROUTES = {
    "test_station_manual_recovery.ManualRecoveryHTTPTests.test_public_register_execute_lookup_reconcile_ack_and_late_execute": frozenset((
        "POST /api/manual-items",
        "POST /api/manual-items/register",
        "GET /api/manual-items/requests/{uuid}",
        "POST /api/manual-items/reconcile",
        "POST /api/manual-items/acknowledge",
        "GET /api/manual-items/pending",
        "GET /api/manual-items/requests/{uuid}?other=1",)),
    "test_station_manual_recovery.ManualRecoveryHTTPTests.test_registered_public_save_keeps_successful_receipt_response_shape": frozenset((
        "POST /api/manual-items/register",
        "POST /api/manual-items",)),
    "test_station_manual_recovery.ManualRecoveryHTTPTests.test_unregistered_public_save_message_keeps_legacy_outcome_unknown": frozenset((
        "POST /api/manual-items",)),
    "test_station_manual_recovery.ManualRecoveryHTTPTests.test_public_status_raw_replay_preserves_unsafe_int_and_float_save_once": frozenset((
        "POST /api/manual-items/register",
        "GET /api/manual-items/requests/{uuid}",
        "POST /api/manual-items",)),
    "test_cloud_http_boundary.CloudHTTPBoundaryTests.test_missing_null_malformed_and_old_nonce_cannot_create_under_current_staff": frozenset((
        "GET /api/cloud/auth-context",
        "POST /api/cloud/auth-intents",
        "POST /api/cloud/login",
        "POST /api/cloud/logout",
        "POST /api/cloud/customer",)),
    "test_cloud_http_boundary.CloudHTTPBoundaryTests.test_cross_origin_cannot_sign_in_or_read_shared_session": frozenset((
        "GET /api/cloud/session",
        "POST /api/cloud/login",)),
    "test_cloud_http_boundary.CloudHTTPBoundaryTests.test_DAIHTTP01_bare_or_forged_dispatch_never_contacts_provider_or_changes_owner": frozenset((
        "POST /api/cloud/login",)),
    "test_cloud_http_boundary.CloudHTTPBoundaryTests.test_DAIHTTP02_auth_admission_preserves_real_origin_schema_and_owner_guards": frozenset((
        "POST /api/cloud/auth-intents",
        "GET /api/cloud/auth-context",)),
    "test_cloud_http_boundary.CloudHTTPBoundaryTests.test_DAIHTTP03_delayed_old_admission_after_new_logout_rejects_without_rebase": frozenset((
        "GET /api/cloud/auth-context",
        "POST /api/cloud/auth-intents",
        "POST /api/cloud/logout",)),
    "test_cloud_http_boundary.CloudHTTPBoundaryTests.test_DAIHTTP04_all_six_manual_routes_require_exact_actual_request_owner": frozenset((
        "GET /api/manual-items/pending",
        "GET /api/manual-items/requests/{uuid}",
        "POST /api/manual-items/register",
        "POST /api/manual-items",
        "POST /api/manual-items/reconcile",
        "POST /api/manual-items/acknowledge",)),
    "test_cloud_http_boundary.CloudHTTPBoundaryTests.test_DAIHTTP05_pending_and_stale_manual_context_cannot_reveal_or_save": frozenset((
        "POST /api/cloud/auth-intents",
        "GET /api/cloud/auth-context",
        "POST /api/cloud/logout",
        "GET /api/manual-items/pending",)),
    "test_cloud_http_boundary.CloudHTTPBoundaryTests.test_DAIHTTP06_auth_body_and_manual_header_limits_preserve_strict_framing": frozenset((
        "POST /api/cloud/auth-intents",
        "GET /api/manual-items/pending",)),
    "test_station_mfa.DesktopMfaHTTPTests.test_loopback_mfa_requires_nonce_proof_and_same_origin_before_session": frozenset((
        "GET /api/cloud/auth-context",
        "POST /api/cloud/auth-intents",
        "POST /api/cloud/login",
        "POST /api/cloud/mfa-verify",
        "POST /api/cloud/mfa-cancel",)),
}
HTTP_CASES = frozenset(HTTP_ROUTES)
HTTP_RAW_CASE = 'test_cloud_http_boundary.CloudHTTPBoundaryTests.test_DAIHTTP06_auth_body_and_manual_header_limits_preserve_strict_framing'
CRASH_EXITS = {'before_replace': 72, 'after_replace_before_readback': 73, 'after_ready_before_ack': 74}
STABLE = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid',
          'st_size', 'st_mtime_ns', 'st_ctime_ns')
BOOTSTRAP_PHASE = 'entry'


def require(value, code):
    if not value:
        raise RuntimeError(code)


def encoded(value):
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                     allow_nan=False).encode('ascii')
    require(len(raw) <= 262144, 'MANUAL36_PRIVATE_JSON_BOUND')
    return raw


def private_write(name, value):
    require(re.fullmatch(r'manual36-(?:launch|pre|post|target)-(?:[1-9]|1[0-4])\.json', name), 'MANUAL36_PRIVATE_NAME')
    path, raw = PRIVATE / name, encoded(value)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return {'path': str(path), 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def private_read(path, sha=None):
    require(path.parent == PRIVATE and re.fullmatch(
        r'manual36-(?:launch|pre|post|target)-(?:[1-9]|1[0-4])\.json', path.name), 'MANUAL36_PRIVATE_PATH')
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
        and before.st_uid == os.geteuid() and stat.S_IMODE(before.st_mode) == 0o600
        and 0 < before.st_size <= 262144, 'MANUAL36_PRIVATE_IDENTITY')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        raw = stream.read(262145)
        after = os.fstat(stream.fileno())
    require(all(getattr(before, key) == getattr(after, key) == getattr(path.lstat(), key)
        for key in STABLE) and len(raw) == before.st_size, 'MANUAL36_PRIVATE_READ_BOOKEND')
    digest = hashlib.sha256(raw).hexdigest()
    require(sha is None or digest == sha, 'MANUAL36_PRIVATE_PIN')
    value = json.loads(raw.decode('ascii'))
    require(type(value) is dict and encoded(value) == raw, 'MANUAL36_PRIVATE_CANONICAL')
    return value, {'path': str(path), 'bytes': len(raw), 'sha256': digest}


def fifo(fd):
    require(type(fd) is int and 3 <= fd < 4096, 'MANUAL36_INHERITED_FD')
    row = os.fstat(fd)
    require(stat.S_ISFIFO(row.st_mode), 'MANUAL36_INHERITED_PIPE')
    return {'fd': fd, 'device': row.st_dev, 'inode': row.st_ino, 'mode': row.st_mode}


def native_boundary(r):
    row = r.process_identity(os.getpid())
    require(row['effective_uid'] == os.geteuid() > 0 and row['effective_gid'] == os.getegid() > 0
        and row['no_new_privileges'] == 1 and row['seccomp'] in (0, 2)
        and all(int(row['capabilities'][key], 16) == 0
            for key in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb')), 'MANUAL36_PROCESS_BOUNDARY')
    return row


def kernel_environment(r, pid, expected):
    raw = r.proc_bytes(pid, 'environ', 65536)
    rows = raw.rstrip(b'\0').split(b'\0')
    values = [row.decode('utf-8', errors='strict').split('=', 1) for row in rows]
    require(all(len(row) == 2 for row in values) and len(values) == len({row[0] for row in values})
        and dict(values) == expected, 'MANUAL36_EXACT_KERNEL_ENVIRONMENT')
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(), 'matches_exact_parent_environment': True}


def source_module(name, path, sha, size):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_mode & 0o222 == 0
        and not any(part.is_symlink() for part in (path, *path.parents)), 'MANUAL36_SOURCE_PATH')
    raw = path.read_bytes()
    require(len(raw) == size and hashlib.sha256(raw).hexdigest() == sha
        and all(getattr(before, key) == getattr(path.lstat(), key) for key in STABLE),
        'MANUAL36_SOURCE_PIN')
    module = ModuleType(name)
    module.__file__, module.__package__ = str(path), ''
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), module.__dict__)
    return module


def preload_platform(r):
    """Trusted CPython providers only; hash before each late stdlib import."""
    import importlib.util
    pins = []
    for name in ('_posixsubprocess', '_multiprocessing', '_posixshmem', '_pickle',
                 '_sqlite3', '_ctypes', '_socket', '_ssl', '_hashlib',
                 '_bz2', '_lzma', 'zlib', 'binascii'):
        spec = importlib.util.find_spec(name)
        require(spec is not None and type(spec.origin) is str, 'MANUAL36_FIXED_STDLIB_PROVIDER')
        path = Path(spec.origin).resolve(strict=True)
        require(path.is_relative_to(Path(sys.base_prefix) / 'lib/python3.12/lib-dynload')
            and path.suffix == '.so', 'MANUAL36_BASE_PROVIDER_ROOT')
        before = r.pin_file(path, 64 * 1024 * 1024, readonly=False)
        module = __import__(name)
        require(Path(module.__file__).resolve(strict=True) == path
            and r.pin_file(path, 64 * 1024 * 1024, readonly=False) == before,
            'MANUAL36_BASE_PROVIDER_IMPORT_BOOKEND')
        pins.append({'module': name, 'file': before})
    return pins


def import_facts(r, before):
    """Actual origins, not an inferred import closure; private files must be pinned."""
    declared = {row['path']: row for row in before['source_files'] + before['package_files']}
    project, packages, standard = [], [], []
    require(len(sys.modules) <= 4096, 'MANUAL36_MODULE_COUNT_BOUND')
    for name, module in sorted(list(sys.modules.items())):
        if type(module) is not ModuleType:
            continue
        origin = module.__dict__.get('__file__')
        if origin is None:
            continue
        require(type(origin) is str and Path(origin).is_absolute(), 'MANUAL36_MODULE_ORIGIN_FORM')
        path = Path(origin).resolve(strict=True)
        if path.is_relative_to(ROOT) or path.is_relative_to(RUNROOT / 'packages'):
            require(str(path) in declared and path.suffix not in ('.pyc', '.pyo'),
                    'MANUAL36_ACTUAL_PRIVATE_IMPORT_DECLARED')
            row = declared[str(path)]
            require(r.pin_file(path, 192 * 1024 * 1024) == row, 'MANUAL36_ACTUAL_IMPORT_PIN')
            (project if path.is_relative_to(ROOT) else packages).append(
                {'module': name, 'path': str(path), 'bytes': row['bytes'], 'sha256': row['sha256']})
        else:
            require(path.is_relative_to(Path(sys.base_prefix)), 'MANUAL36_ONLY_TRUSTED_BASE_STDLIB')
            standard.append({'module': name, 'path': str(path)})
    return {'project': project, 'packages': packages, 'trusted_platform_stdlib_origins': standard,
            'actual_only_not_static_reachability': True}



def target_module(case):
    require(case in SPAWNS, 'AUTH175_REGISTERED_CASE')
    return 'test_station_manual_recovery' if case.startswith(CASE_PREFIX) else 'test_station_cloud'


def bound_arguments(case, target, args, operation):
    import multiprocessing.synchronize
    import multiprocessing.queues
    require(type(args) is tuple, 'AUTH175_ARGUMENT_TUPLE')
    if target in ('process_operation', 'process_first_binding'):
        require(len(args) == 6, 'AUTH175_MANUAL_ARG_COUNT')
        home, data, actual_operation, ready, go, result = args
        require(actual_operation == operation and type(data) is dict, 'AUTH175_MANUAL_ARGS')
        from station_manual_recovery import prepare_request
        normalized, raw, request_hash = prepare_request(data, '')
        require(normalized['requestId'] == data['requestId'], 'MANUAL36_IMMUTABLE_REQUEST')
        data_sha = hashlib.sha256(encoded(data)).hexdigest()
    elif target == 'delayed_admission_process':
        require(len(args) == 5, 'AUTH175_ADMISSION_ARG_COUNT')
        home, data, ready, go, result = args
        require(type(data) is dict and set(data) == {'intentId', 'kind', 'expectedContext'}
            and data['kind'] == operation and str(uuid.UUID(data['intentId'])) == data['intentId'],
            'AUTH175_EXACT_ADMISSION_BODY')
        context = data['expectedContext']
        require(type(context) is dict and set(context) == {'version', 'installationId', 'generation',
            'intentId', 'phase', 'sessionId', 'settled'} and type(context['version']) is int
            and context['version'] == 1 and type(context['generation']) is int
            and 0 <= context['generation'] <= 9007199254740991 and type(context['settled']) is bool
            and str(uuid.UUID(context['installationId'])) == context['installationId']
            and str(uuid.UUID(context['intentId'])) == context['intentId']
            and context['settled'] == (context['phase'] not in ('ADMITTED', 'DISPATCHED'))
            and (context['phase'] == 'SIGNED_IN') == (context['sessionId'] is not None)
            and context['phase'] in ('ADMITTED', 'DISPATCHED', 'MFA_REQUIRED',
                'SIGNED_IN', 'SIGNED_OUT', 'FAILED', 'INTERRUPTED')
            and (context['sessionId'] is None or type(context['sessionId']) is str
                and re.fullmatch(r'[a-f0-9]{32}', context['sessionId'])), 'AUTH175_EXACT_PARENT_CONTEXT')
        data_sha = hashlib.sha256(encoded(data)).hexdigest()
    else:
        require(target == 'interrupted_installer_process' and len(args) == 4,
                'AUTH175_EXACT_CRASH_TARGET')
        home, phase, ready, go = args
        require(phase == operation and phase in CRASH_EXITS, 'AUTH175_NAMED_CRASH_PHASE')
        result, data_sha = None, None
    require(type(home) is str, 'AUTH175_HOME_STRING')
    home_path = Path(home).resolve(strict=True)
    require(home_path.is_relative_to(RUNROOT / 'tmp') and home_path.is_dir()
        and not any(part.is_symlink() for part in (Path(home), *Path(home).parents))
        and isinstance(ready, multiprocessing.synchronize.Event)
        and isinstance(go, multiprocessing.synchronize.Event) and ready is not go
        and (result is None if target == 'interrupted_installer_process'
             else isinstance(result, multiprocessing.queues.Queue)), 'AUTH175_OWNED_TARGET_ARGUMENTS')
    return {'home': str(home_path), 'data_sha256': data_sha}


def crash_state(home):
    """Private byte custody at the real parent wait; never decrypt/export vault data."""
    root = Path(home)
    require(root.resolve(strict=True) == root and root.is_relative_to(RUNROOT / 'tmp')
        and not any(part.is_symlink() for part in (root, *root.parents)), 'AUTH175_CRASH_OWNED_HOME')
    def read(name, maximum):
        path = root / name
        if not os.path.lexists(path):
            return None, None
        before = path.lstat()
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
            and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600
            and 0 < before.st_size <= maximum, 'AUTH175_CRASH_STATE_FILE')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, 'rb') as stream:
            raw = stream.read(maximum + 1)
            after = os.fstat(stream.fileno())
        require(len(raw) == before.st_size and all(getattr(before, key) == getattr(after, key)
            == getattr(path.lstat(), key) for key in STABLE), 'AUTH175_CRASH_STATE_BOOKEND')
        return raw, {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
    policy_raw, policy_pin = read('profile-policy.json', 65536)
    require(policy_raw is not None, 'AUTH175_CRASH_PROFILE_PRESENT')
    policy = json.loads(policy_raw.decode('utf-8'))
    marker = policy.get('auth_intent_protocol')
    public_marker = None
    if marker is not None:
        require(type(marker) is dict and set(marker) == {'epoch', 'installation_id', 'state', 'preimage_sha256'}
            and type(marker['epoch']) is int and marker['epoch'] == 1 and marker['state'] in ('INSTALLING', 'READY')
            and str(uuid.UUID(marker['installation_id'])) == marker['installation_id']
            and re.fullmatch(r'(?:[a-f0-9]{64}|ABSENT)', marker['preimage_sha256']),
            'AUTH175_CRASH_PROTOCOL_MARKER')
        public_marker = {'epoch': marker['epoch'], 'state': marker['state'],
            'installation_id_sha256': hashlib.sha256(marker['installation_id'].encode('ascii')).hexdigest(),
            'preimage_sha256': marker['preimage_sha256']}
    vault_raw, vault_pin = read('cloud.session', 262144)
    return {'profile': policy_pin, 'auth_protocol': public_marker, 'vault': vault_pin}


class Network:
    """One exact library probe and thirteen case-bound real loopback HTTP fixtures."""
    def __init__(self, role):
        import socket
        self.socket, self.role = socket, role
        self.case, self.endpoint, self.binding, self.probing = None, None, None, False
        self.probe_socket, self.creations, self.binds = None, 0, 0
        self.denials, self.events = [], []
        self.main_thread = threading.get_ident()
        self.budget = 0
        self.reverse_lookups = 0

    def loopback_resolution_context(self):
        module = sys.modules.get('http.server')
        expected = getattr(getattr(module, 'HTTPServer', None), 'server_bind', None)
        frame = sys._getframe(1)
        try:
            for _ in range(16):
                if frame is None:
                    break
                if (module is not None and frame.f_globals is module.__dict__
                        and frame.f_code is getattr(expected, '__code__', None)):
                    return True
                frame = frame.f_back
        finally:
            del frame
        return False

    def probe_context(self):
        if not self.probing or threading.get_ident() != self.main_thread:
            return False
        owner = sys.modules.get('urllib3.util.connection')
        path = str(RUNROOT / 'packages/urllib3/util/connection.py')
        if type(owner) is not ModuleType or owner.__dict__.get('__file__') != path:
            return False
        function = owner.__dict__.get('_has_ipv6')
        frame = sys._getframe(1)
        try:
            for _ in range(16):
                if frame is None:
                    break
                if (getattr(function, '__code__', None) is frame.f_code
                        and frame.f_globals is owner.__dict__ and frame.f_code.co_filename == path):
                    return True
                frame = frame.f_back
        finally:
            del frame
        return False

    def deny(self, event):
        require(len(self.denials) < 128, 'MANUAL36_DENIAL_BOUND')
        self.denials.append(event)
        raise RuntimeError('MANUAL36_UNDECLARED_PROCESS_OR_NETWORK')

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
        http = self.role == 'root' and self.case in HTTP_CASES
        if http and event == 'socket.__new__':
            if (len(args) == 4 and args[1] == s.AF_INET and args[2] == s.SOCK_STREAM
                    and args[3] in (0, s.IPPROTO_TCP)):
                self.budget += 1
                require(self.budget <= 256, 'MANUAL36_HTTP_SOCKET_BOUND')
                return
        if http and event == 'socket.bind' and self.binding is args[0] and args[1] == ('127.0.0.1', 0):
            return
        if http and event == 'socket.connect' and args[1] == self.endpoint:
            return
        if http and event == 'socket.getaddrinfo' and args[0] == '127.0.0.1':
            if self.endpoint and str(args[1]) == str(self.endpoint[1]):
                return
        if (http and event == 'socket.gethostbyaddr' and args == ('127.0.0.1',)
                and self.endpoint and self.reverse_lookups == 0 and self.loopback_resolution_context()):
            self.reverse_lookups += 1
            self.events.append({'kind': 'stdlib-http-bind-loopback-name', 'case': self.case,
                                'input': '127.0.0.1', 'calls': 1})
            return
        if event in ('subprocess.Popen', 'os.system', 'os.exec', 'os.posix_spawn', 'os.fork',
                'os.forkpty', 'pty.spawn', 'socket.__new__', 'socket.bind', 'socket.connect',
                'socket.getaddrinfo', 'socket.gethostbyname', 'socket.gethostbyaddr',
                'socket.getnameinfo', 'socket.sendto', 'socket.sendmsg'):
            self.deny(event)

    def dependency_bootstrap(self, r):
        path = RUNROOT / 'packages/urllib3/util/connection.py'
        pin = r.pin_file(path, 4444)
        require(pin['bytes'] == 4444 and pin['sha256'] ==
            '2633bbdb69731e5ccb5cf4e4afd65605d86c7979cc5633126f50c92d5ad74a74'
            and 'urllib3' not in sys.modules, 'MANUAL36_COLD_PROBE_PIN')
        self.probing = True
        try:
            import urllib3.util.connection as connection
        finally:
            self.probing = False
        require(self.probe_socket is None or self.probe_socket.fileno() == -1, 'MANUAL36_PROBE_CLOSED')
        require(type(connection.HAS_IPV6) is bool and (not connection.HAS_IPV6 or self.creations == self.binds == 1)
            and r.pin_file(path, 4444) == pin and not self.denials, 'MANUAL36_PROBE_FINAL')
        self.events.append({'kind': 'stdlib-library-capability-only', 'source': pin,
                            'created': self.creations, 'binds': self.binds, 'connected': False})

    def install_http(self):
        import socketserver
        import requests.sessions
        original_bind = socketserver.TCPServer.server_bind
        original_send = requests.sessions.Session.send
        guard = self
        def bound(server):
            require(guard.role == 'root' and guard.case in HTTP_CASES and guard.endpoint is None
                and server.server_address == ('127.0.0.1', 0), 'MANUAL36_OWNED_HTTP_BIND')
            guard.binding = server.socket
            try:
                result = original_bind(server)
            finally:
                guard.binding = None
            endpoint = server.socket.getsockname()
            require(endpoint[0] == '127.0.0.1' and type(endpoint[1]) is int and 0 < endpoint[1] <= 65535,
                    'MANUAL36_OWNED_EPHEMERAL_ENDPOINT')
            guard.endpoint = endpoint
            guard.events.append({'kind': 'owned-http', 'case': guard.case, 'endpoint': list(endpoint)})
            return result
        def allowed(method, target):
            from urllib.parse import urlsplit
            require(type(target) is str and len(target) <= 4096, 'AUTH175_HTTP_TARGET_BOUND')
            value = urlsplit(target)
            require(not value.scheme and not value.netloc and not value.fragment, 'AUTH175_HTTP_RELATIVE_TARGET')
            route = value.path
            if re.fullmatch(r'/api/manual-items/requests/[a-f0-9-]{36}', route):
                route = '/api/manual-items/requests/{uuid}'
            token = method + ' ' + route + ('?' + value.query if value.query else '')
            require(guard.case in HTTP_ROUTES and token in HTTP_ROUTES[guard.case],
                    'AUTH175_CASE_METHOD_PATH')
            return token
        def sent(session, request, **kwargs):
            from urllib.parse import urlsplit
            value = urlsplit(request.url)
            require(guard.role == 'root' and guard.case in HTTP_CASES and guard.endpoint
                and value.scheme == 'http' and value.hostname == '127.0.0.1' and value.port == guard.endpoint[1]
                and value.username is None and value.password is None and not value.fragment
                and session.trust_env is False, 'MANUAL36_EXACT_HTTP_REQUEST')
            allowed(request.method, value.path + ('?' + value.query if value.query else ''))
            require(request.body is None or isinstance(request.body, (str, bytes))
                and len(request.body) <= 16384, 'AUTH175_REQUEST_BODY_BOUND')
            return original_send(session, request, **kwargs)
        import http.client
        original_putrequest = http.client.HTTPConnection.putrequest
        def putrequest(connection, method, url, *args, **kwargs):
            require(guard.role == 'root' and guard.case in HTTP_CASES and guard.endpoint
                and connection.host == '127.0.0.1' and connection.port == guard.endpoint[1]
                and connection._tunnel_host is None, 'AUTH175_ACTUAL_HTTP_CONNECTION')
            token = allowed(method, url)
            if type(connection) is http.client.HTTPConnection:
                require(guard.case == HTTP_RAW_CASE and token in
                    ('POST /api/cloud/auth-intents', 'GET /api/manual-items/pending'),
                    'AUTH175_EXACT_RAW_FRAMING_CASE')
            else:
                require(type(connection).__module__ == 'urllib3.connection'
                    and type(connection).__name__ == 'HTTPConnection', 'AUTH175_PINNED_HTTP_CLIENT')
            return original_putrequest(connection, method, url, *args, **kwargs)
        socketserver.TCPServer.server_bind = bound
        requests.sessions.Session.send = sent
        http.client.HTTPConnection.putrequest = putrequest


class Spawn:
    def __init__(self, runtime, r, controls, control_pin, before, network):
        import multiprocessing.popen_spawn_posix as posix
        import multiprocessing.util as util
        import multiprocessing.spawn as spawn
        import _posixsubprocess
        self.runtime, self.r, self.controls, self.control_pin = runtime, r, controls, control_pin
        self.before, self.network = before, network
        self.case, self.active, self.records, self.per_case = None, None, [], {}
        self.pending, self.native_allowed, self.live = None, False, []
        self.native_expectation, self.main_thread = None, threading.get_ident()
        self.original_launch, self.original_spawn = posix.Popen._launch, util.spawnv_passfds
        self.original_native = _posixsubprocess.fork_exec
        self.posix, self.util, self.spawn, self.native = posix, util, spawn, _posixsubprocess
        self.original_environment = dict(os.environ)
        self.resources = {}
        self.original_waitpid = os.waitpid
        self.root = native_boundary(r)
        self.kernel_env = kernel_environment(r, os.getpid(), self.original_environment)
        self.python = str(Path(sys.executable).resolve(strict=True))
        self.flags = util._args_from_interpreter_flags()
        require(all(flag in self.flags for flag in ('-I', '-S', '-B')), 'MANUAL36_INHERITED_FLAGS')
        self.stdlib = []
        for module in (posix, util, spawn, __import__('multiprocessing.resource_tracker', fromlist=['main'])):
            path = Path(module.__file__).resolve(strict=True)
            require(path.is_relative_to(Path(sys.base_prefix) / 'lib/python3.12'), 'MANUAL36_STDLIB_SPAWN_ORIGIN')
            self.stdlib.append(r.pin_file(path, 1048576, readonly=False))
        def native_call(*args):
            expected = self.native_expectation
            if not (self.native_allowed and expected is not None
                    and threading.get_ident() == self.main_thread and len(args) == 23
                    and sys._getframe(1).f_code is self.original_spawn.__code__
                    and args[0] == expected['argv'] and args[1] == [os.fsencode(self.python)]
                    and args[2] is True and args[3] == expected['fds']
                    and args[4:12] == (None, None, -1, -1, -1, -1, -1, -1)
                    and args[14:22] == (False, False, -1, None, None, None, -1, None)):
                network.deny('_posixsubprocess.fork_exec')
            fifo(args[12])
            fifo(args[13])
            self.native_allowed, self.native_expectation = False, None
            return self.original_native(*args)
        def launch(popen, process):
            return self.launch(popen, process)
        posix.Popen._launch, util.spawnv_passfds, _posixsubprocess.fork_exec = launch, self.spawnv, native_call
        import multiprocessing.resource_tracker as tracker
        original_send = tracker._resource_tracker._send
        def resource_send(command, name, kind):
            require(kind == 'semaphore' and type(name) is str
                and re.fullmatch(r'/mp-[a-z0-9_]{1,64}', name), 'MANUAL36_OWNED_SEMAPHORE_NAME')
            path = Path('/dev/shm') / ('sem.' + name[1:])
            if command == 'REGISTER':
                require(self.case in SPAWNS and name not in self.resources and len(self.resources) < 131
                    and sum(row['case'] == self.case for row in self.resources.values())
                        < SEMAPHORE_CASE_BOUNDS[self.case],
                        'MANUAL36_SEMAPHORE_BIRTH_BOUND')
                info = path.lstat()
                require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600,
                    'MANUAL36_ACTUAL_OWNED_SEMAPHORE')
                self.resources[name] = {'name': name, 'case': self.case, 'device': info.st_dev, 'inode': info.st_ino,
                                        'unregister_observed': False}
            else:
                require(command == 'UNREGISTER' and name in self.resources
                    and self.resources[name]['unregister_observed'] is False,
                    'MANUAL36_EXACT_SEMAPHORE_UNREGISTER')
                self.resources[name]['unregister_observed'] = True
            return original_send(command, name, kind)
        tracker._resource_tracker._send = resource_send
        def waited(pid, options):
            # Observe the actual stdlib parent wait before Process.close discards
            # its Popen. Never synthesize a status or change the real return.
            require(type(pid) is int and options in (0, os.WNOHANG)
                and any(row['identity']['pid'] == pid for row in self.records),
                'AUTH175_WAIT_OWNED_REGISTERED_CHILD')
            result = self.original_waitpid(pid, options)
            if result[0] != 0:
                row = next(row for row in self.records if row['identity']['pid'] == result[0])
                require(result[0] == pid and row.get('terminal') is None, 'AUTH175_ONE_ACTUAL_TERMINAL')
                status = result[1]
                row['terminal'] = {'pid': pid, 'raw_wait_status': status,
                    'exited': os.WIFEXITED(status),
                    'exitcode': os.WEXITSTATUS(status) if os.WIFEXITED(status) else None,
                    'signal': os.WTERMSIG(status) if os.WIFSIGNALED(status) else None,
                    'parent_pid': os.getpid(), 'observed_at': time.monotonic(),
                    'source': 'original_os_waitpid_return'}
                if row['expected_exit'] in CRASH_EXITS.values():
                    try:
                        row['terminal_state'] = crash_state(row['home'])
                    except BaseException as error:
                        row['terminal_state_error'] = type(error).__name__
            return result
        os.waitpid = waited
        self.observed_waitpid = waited

    def begin(self, case):
        require(self.active is None and self.case is None, 'MANUAL36_NO_NESTED_CASE')
        self.case, self.network.case = case, case
        self.network.endpoint, self.network.budget = None, 0
        self.network.reverse_lookups = 0

    def terminal_receipts(self, row):
        terminal = row.get('terminal')
        require(type(terminal) is dict and terminal['pid'] == row['identity']['pid']
            and terminal['parent_pid'] == self.root['pid'] and terminal['source'] == 'original_os_waitpid_return'
            and terminal['exited'] is True and terminal['signal'] is None
            and terminal['exitcode'] == row['expected_exit']
            and not (Path('/proc') / str(row['identity']['pid'])).exists(), 'AUTH175_REAL_REAPED_TERMINAL')
        pre, pre_pin = private_read(PRIVATE / ('manual36-pre-%d.json' % row['ordinal']))
        require(pre['successful'] is True and pre['identity'] == row['identity']
            and pre['launch_pin'] == row['launch_pin'], 'AUTH175_EXACT_ROLE_PRE_RECEIPT')
        target_pin, target = None, None
        if row['role'] == 'worker':
            target, target_pin = private_read(PRIVATE / ('manual36-target-%d.json' % row['ordinal']))
            require(target['successful'] is True and target['identity'] == row['identity']
                and target['launch_sha256'] == row['launch_pin']['sha256']
                and target['case'] == row['case'] and target['module'] == row['target_module']
                and target['target'] == row['target'] and target['operation'] == row['operation']
                and target['home'] == row['home'] and target['data_sha256'] == row['data_sha256']
                and target['source_and_package_digest'] == pre['source_and_package_digest']
                and not target['denials'],
                'AUTH175_ACTUAL_UNPICKLED_TARGET_RECEIPT')
        post_path = PRIVATE / ('manual36-post-%d.json' % row['ordinal'])
        if row['expected_exit'] in CRASH_EXITS.values():
            require(row['role'] == 'worker' and row['target'] == 'interrupted_installer_process'
                and row['target_module'] == 'test_station_cloud'
                and row['expected_exit'] == CRASH_EXITS[row['operation']]
                and not os.path.lexists(post_path) and 'terminal_state_error' not in row
                and target['crash_state'] == row['pre_crash_state'], 'AUTH175_EXACT_NAMED_CRASH')
            before, after = row['pre_crash_state'], row['terminal_state']
            marker = after['auth_protocol']
            require(before['auth_protocol'] is None and before['vault'] is None
                and marker['state'] == ('READY' if row['operation'] == 'after_ready_before_ack' else 'INSTALLING')
                and marker['preimage_sha256'] == 'ABSENT'
                and after['profile'] != before['profile']
                and (after['vault'] is None if row['operation'] == 'before_replace' else after['vault'] is not None),
                'AUTH175_CRASH_PARENT_STATE_CUSTODY')
            return {'pre_pin': pre_pin, 'pre': pre, 'target_pin': target_pin, 'target': target,
                'post_pin': None, 'post': None,
                'post_bookend_status': 'UNAVAILABLE_GENUINE_NAMED_OS_EXIT',
                'terminal_source': 'actual_parent_os_waitpid_and_owned_state_snapshot'}
        post, post_pin = private_read(post_path)
        require(post['identity'] == row['identity'] and post['successful'] is True
            and post['exitcode'] == 0 and not post['denials'], 'MANUAL36_COMPLETE_ROLE_RECEIPTS')
        return {'pre_pin': pre_pin, 'pre': pre, 'target_pin': target_pin, 'target': target,
                'post_pin': post_pin, 'post': post, 'post_bookend_status': 'ACTUAL_COMPLETE'}

    def end(self, case):
        require(self.case == case, 'MANUAL36_CASE_COMPLETION_ID')
        expected = SPAWNS.get(case)
        require(self.per_case.get(case, 0) == (len(expected[1]) if expected else 0), 'MANUAL36_EXACT_CASE_BIRTHS')
        for row in self.records:
            if row['case'] == case and row['role'] == 'worker':
                self.terminal_receipts(row)
        self.case, self.network.case = None, None

    def launch(self, popen, process):
        module_name = target_module(self.case)
        module = sys.modules.get(module_name)
        spec = SPAWNS.get(self.case)
        index = self.per_case.get(self.case, 0)
        require(spec and index < len(spec[1]) and self.active is None
            and process._target is getattr(module, spec[0], None)
            and not process.daemon and not process._kwargs, 'MANUAL36_EXACT_DECLARED_TARGET')
        binding = bound_arguments(self.case, spec[0], process._args, spec[1][index])
        expected_exit = CRASH_EXITS[spec[1][index]] if spec[0] == 'interrupted_installer_process' else 0
        self.active = {'case': self.case, 'target_module': module_name, 'target': spec[0],
            'operation': spec[1][index], **binding, 'expected_exit': expected_exit, 'process': process,
            'pre_crash_state': crash_state(binding['home']) if expected_exit else None}
        self.per_case[self.case] = index + 1
        try:
            return self.original_launch(popen, process)
        finally:
            self.active = None

    def spawnv(self, executable, argv, passfds):
        import multiprocessing.resource_tracker as tracker
        require(os.getpid() == self.root['pid'] and dict(os.environ) == self.original_environment
            and os.fsdecode(executable) == self.python and type(argv) is list
            and [os.fsdecode(value) for value in argv[:1]] == [self.python]
            and argv[1:1 + len(self.flags)] == self.flags, 'MANUAL36_FIXED_SPAWN_EXECUTABLE')
        values = list(argv[1 + len(self.flags):])
        role, pipe_fd, tracker_fd = None, None, None
        if len(values) == 2 and values[0] == '-c':
            found = re.fullmatch(r'from multiprocessing.resource_tracker import main;main\(([0-9]+)\)', values[1])
            require(found is not None and not any(row['role'] == 'tracker' for row in self.records)
                and self.case in SPAWNS, 'MANUAL36_ONE_RESOURCE_TRACKER')
            role, pipe_fd = 'tracker', int(found.group(1))
            require(set(passfds) == {pipe_fd, sys.stderr.fileno()}, 'MANUAL36_TRACKER_FDS')
        else:
            require(self.active is not None and len(values) == 3 and values[0] == '-c'
                and values[2] == '--multiprocessing-fork', 'MANUAL36_FIXED_WORKER_COMMAND')
            found = re.fullmatch(r'from multiprocessing.spawn import spawn_main; spawn_main\(tracker_fd=([0-9]+), pipe_handle=([0-9]+)\)', values[1])
            require(found is not None, 'MANUAL36_STANDARD_SPAWN_PROGRAM')
            tracker_fd, pipe_fd = map(int, found.groups())
            require(tracker_fd == tracker._resource_tracker._fd and pipe_fd in passfds and tracker_fd in passfds,
                    'MANUAL36_ORIGINAL_PIPE_TRACKER_FDS')
            role = 'worker'
        active = self.active or {'case': self.case, 'target_module': None, 'target': None, 'operation': None,
                                'home': None, 'data_sha256': None, 'process': None,
                                'expected_exit': 0, 'pre_crash_state': None}
        require(len(self.records) < 14 and len(passfds) <= 16 and all(type(fd) is int for fd in passfds),
                'MANUAL36_FINITE_BIRTH_FD_BOUNDS')
        live = []
        for row in self.records:
            try:
                state = (Path('/proc') / str(row['identity']['pid']) / 'stat').read_text().rsplit(') ', 1)[1].split()[0]
                if state != 'Z':
                    live.append(row)
            except FileNotFoundError:
                pass
        require(sum(row['role'] == 'worker' for row in live) < 2, 'MANUAL36_AT_MOST_TWO_LIVE_WORKERS')
        ordinal = len(self.records) + 1
        gate_r, gate_w = os.pipe()
        try:
            contract = {'format': 'stock-and-sleeve:portable-auth175-launch:v1', 'role': role, 'ordinal': ordinal,
                'case': active['case'], 'target_module': active['target_module'] if role == 'worker' else None,
                'target': active['target'] if role == 'worker' else None,
                'expected_exit': active['expected_exit'] if role == 'worker' else 0,
                'operation': active['operation'] if role == 'worker' else None,
                'home': active['home'] if role == 'worker' else None,
                'data_sha256': active['data_sha256'] if role == 'worker' else None,
                'parent': self.root, 'environment': self.original_environment,
                'source_sha': os.environ['SS_CI_SOURCE_SHA'],
                'runtime_sha256': os.environ['SS_MANUAL36_RUNTIME_SHA256'],
                'controls_sha256': self.control_pin['sha256'], 'original_flags': self.flags,
                'original_passfds': sorted(set(passfds)), 'pipe': fifo(pipe_fd),
                'gate': fifo(gate_r), 'tracker_fd': tracker_fd, 'stdlib': self.stdlib}
            pin = private_write('manual36-launch-%d.json' % ordinal, contract)
            command = [self.python] + self.flags + [str(ROOT / 'tools/manual_recovery36_spawn.py'),
                str(PRIVATE / ('manual36-launch-%d.json' % ordinal)), pin['sha256'], str(gate_r)]
            # Preserve every original FD and add only the parent's one-way authorization pipe.
            self.native_allowed = True
            self.native_expectation = {'argv': command, 'fds': tuple(sorted(list(passfds) + [gate_r]))}
            try:
                pid = self.original_spawn(os.fsencode(self.python), command, list(passfds) + [gate_r])
            finally:
                self.native_allowed, self.native_expectation = False, None
            identity = self.r.process_identity(pid)
            require(identity['ppid'] == os.getpid() and identity['effective_uid'] == os.geteuid()
                and int(identity['start_ticks']) >= int(self.root['start_ticks'])
                and identity['no_new_privileges'] == 1, 'MANUAL36_PARENT_BINDS_ACTUAL_CHILD')
            pidfd = os.pidfd_open(pid)
            require(self.r.process_identity(pid) == identity, 'MANUAL36_CHILD_BIRTH_BOOKEND')
            row = {'role': role, 'ordinal': ordinal, 'case': active['case'], 'identity': identity,
                'launch_pin': pin, 'actual_argv': command, 'original_passfds': sorted(set(passfds)),
                'pidfd': pidfd, 'process': active['process'] if role == 'worker' else None,
                'target_module': active['target_module'] if role == 'worker' else None,
                'target': active['target'] if role == 'worker' else None,
                'operation': active['operation'] if role == 'worker' else None,
                'home': active['home'] if role == 'worker' else None,
                'data_sha256': active['data_sha256'] if role == 'worker' else None,
                'expected_exit': active['expected_exit'] if role == 'worker' else 0,
                'pre_crash_state': active['pre_crash_state'] if role == 'worker' else None, 'terminal': None}
            self.records.append(row)
            authorization = encoded({'pid': pid, 'start_ticks': identity['start_ticks'], 'launch_sha256': pin['sha256']}) + b'\n'
            require(os.write(gate_w, authorization) == len(authorization), 'MANUAL36_GATE_COMPLETE')
            return pid
        finally:
            os.close(gate_r)
            os.close(gate_w)

    def finish(self):
        import multiprocessing
        import multiprocessing.resource_tracker as tracker
        require(not multiprocessing.active_children() and len(self.records) == 14
            and sum(row['role'] == 'worker' for row in self.records) == 13
            and sum(row['role'] == 'tracker' for row in self.records) == 1, 'MANUAL36_ALL_EXPECTED_WORKERS')
        # CPython's _stop_locked captures waitpid in a default before our
        # observer is installed. Preserve original _stop locking/close logic,
        # passing the same real wait through our exact owned observer only.
        tracker_row = next(row for row in self.records if row['role'] == 'tracker')
        resource_tracker = tracker._resource_tracker
        original_stop, original_locked = resource_tracker._stop, resource_tracker._stop_locked
        require(os.getpid() == self.root['pid'] and threading.get_ident() == self.main_thread
            and type(resource_tracker) is tracker.ResourceTracker
            and resource_tracker._pid == tracker_row['identity']['pid']
            and tracker_row.get('terminal') is None
            and '_stop_locked' not in resource_tracker.__dict__
            and original_stop.__self__ is resource_tracker
            and original_stop.__func__ is tracker.ResourceTracker._stop
            and original_locked.__self__ is resource_tracker
            and original_locked.__func__ is tracker.ResourceTracker._stop_locked
            and os.waitpid is self.observed_waitpid, 'AUTH175_OWNED_TRACKER_STOP_BINDING')
        tracker_path = Path(tracker.__file__).resolve(strict=True)
        tracker_source = next(row for row in self.stdlib if row['path'] == str(tracker_path))
        require(self.r.pin_file(tracker_path, 1048576, readonly=False) == tracker_source,
                'AUTH175_TRACKER_STDLIB_STOP_SOURCE')
        defaults = original_locked.__func__.__defaults__
        require(type(defaults) is tuple and len(defaults) == 3
            and defaults[0] is os.close and defaults[1] is self.original_waitpid
            and defaults[2] is os.waitstatus_to_exitcode
            and original_locked.__func__.__code__.co_argcount == 4
            and original_locked.__func__.__code__.co_varnames[:4]
                == ('self', 'close', 'waitpid', 'waitstatus_to_exitcode'),
            'AUTH175_TRACKER_CACHED_WAITPID_SEAM')
        tracker_writer = fifo(resource_tracker._fd)
        locked_calls = 0
        def observed_stop_locked():
            nonlocal locked_calls
            require(locked_calls == 0 and threading.get_ident() == self.main_thread
                and resource_tracker._pid == tracker_row['identity']['pid']
                and os.waitpid is self.observed_waitpid,
                'AUTH175_ONE_OWNED_TRACKER_STOP')
            locked_calls += 1
            return original_locked(waitpid=self.observed_waitpid)
        resource_tracker._stop_locked = observed_stop_locked
        restored = False
        try:
            stop_result = original_stop()
        finally:
            # Remove only our own instance shim; never replace a foreign one,
            # and never mask an exception from the original stop/wait path.
            if resource_tracker.__dict__.get('_stop_locked') is observed_stop_locked:
                del resource_tracker.__dict__['_stop_locked']
                restored = True
        require(restored and locked_calls == 1 and stop_result is None
            and resource_tracker._fd is None and resource_tracker._pid is None
            and resource_tracker._stop_locked.__func__ is original_locked.__func__
            and os.waitpid is self.observed_waitpid
            and self.r.pin_file(tracker_path, 1048576, readonly=False) == tracker_source,
            'AUTH175_ACTUAL_TRACKER_STOP_COMPLETE')
        tracker_shutdown = {'source': tracker_source, 'writer_before_stop': tracker_writer,
            'original_stop_called': True, 'original_locked_calls': locked_calls,
            'cached_waitpid_was_original': defaults[1] is self.original_waitpid,
            'owned_wait_observer_supplied': True, 'instance_shim_restored': restored}
        for resource in self.resources.values():
            require(not os.path.lexists(Path('/dev/shm') / ('sem.' + resource['name'][1:])),
                    'MANUAL36_NO_OWNED_SEMAPHORE_RESIDUE')
        facts = []
        for row in self.records:
            receipts = self.terminal_receipts(row)
            os.close(row['pidfd'])
            facts.append({key: value for key, value in row.items() if key not in ('process', 'pidfd')}
                         | receipts)
        require(self.runtime.custody(self.r, self.controls, self.control_pin) == self.before,
                'MANUAL36_FINAL_SOURCE_PACKAGE_CUSTODY')
        actual_imports = import_facts(self.r, self.before)
        require(kernel_environment(self.r, os.getpid(), self.original_environment) == self.kernel_env,
                'MANUAL36_PARENT_KERNEL_ENV_BOOKEND')
        return {'successful': True, 'root_identity': self.root, 'additional_births': len(facts),
            'worker_births': 13, 'tracker_births': 1, 'maximum_workers_live': 2,
            'named_expected_crashes': 3, 'direct_test_payloads': 13, 'semaphore_ceiling': 131,
            'records': facts, 'per_case': self.per_case, 'actual_imports': actual_imports,
            'tracker_shutdown': tracker_shutdown,
            'resources': list(self.resources.values()),
            'owned_semaphore_residue': 0, 'nested_spawning_admitted': False}


def main():
    global BOOTSTRAP_PHASE
    require(len(sys.argv) == 4 and sys.platform == 'linux' and sys.version.split()[0] == '3.12.16'
        and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
        and Path.cwd() == ROOT and sys.base_prefix == '/opt/hostedtoolcache/Python/3.12.16/x64',
        'MANUAL36_EXACT_CHILD_BOOTSTRAP')
    contract, contract_pin = private_read(Path(sys.argv[1]), sys.argv[2])
    require(set(contract) == {'format', 'role', 'ordinal', 'case', 'target_module', 'target', 'expected_exit', 'operation', 'home',
        'data_sha256', 'parent', 'environment', 'source_sha', 'runtime_sha256', 'controls_sha256',
        'original_flags', 'original_passfds', 'pipe', 'gate', 'tracker_fd', 'stdlib'}
        and contract['format'] == 'stock-and-sleeve:portable-auth175-launch:v1'
        and contract['role'] in ('worker', 'tracker') and type(contract['ordinal']) is int
        and 1 <= contract['ordinal'] <= 14 and contract['case'] in SPAWNS
        and type(contract['expected_exit']) is int
        and (contract['role'] == 'tracker' and contract['target_module'] is None
             and contract['target'] is None and contract['operation'] is None
             and contract['home'] is None and contract['data_sha256'] is None and contract['expected_exit'] == 0
             or contract['role'] == 'worker' and contract['target_module'] == target_module(contract['case'])
             and contract['target'] == SPAWNS[contract['case']][0]
             and contract['operation'] in SPAWNS[contract['case']][1]
             and contract['expected_exit'] == (CRASH_EXITS[contract['operation']]
                 if contract['target'] == 'interrupted_installer_process' else 0))
        and str(contract['gate']['fd']) == sys.argv[3]
        and fifo(contract['gate']['fd']) == contract['gate']
        and fifo(contract['pipe']['fd']) == contract['pipe'], 'MANUAL36_TYPED_LAUNCH')
    expected_env = contract['environment']
    observed_env = dict(os.environ)
    require(set(observed_env) in (set(expected_env), set(expected_env) | {'LC_CTYPE'})
        and all(observed_env.get(key) == value for key, value in expected_env.items())
        and observed_env.get('LC_CTYPE') in (None, 'C.UTF-8', 'C.utf8', 'UTF-8'),
        'MANUAL36_FINITE_CHILD_ENVIRONMENT')
    runtime_path = ROOT / 'tools/manual_recovery36_runtime.py'
    raw = runtime_path.read_bytes()
    runtime = source_module('_manual36_worker_runtime', runtime_path, contract['runtime_sha256'], len(raw))
    BOOTSTRAP_PHASE = 'source-helper'
    r = runtime.load_helper()
    identity = native_boundary(r)
    kernel_env = kernel_environment(r, os.getpid(), contract['environment'])
    command = r.proc_bytes(os.getpid(), 'cmdline', 16384).rstrip(b'\0').split(b'\0')
    require([os.fsdecode(value) for value in command] ==
        [str(Path(sys.executable).resolve(strict=True))] + contract['original_flags']
        + [str(ROOT / 'tools/manual_recovery36_spawn.py'), str(Path(sys.argv[1])), sys.argv[2], sys.argv[3]],
        'MANUAL36_ACTUAL_FIXED_KERNEL_ARGV')
    require(identity['ppid'] == contract['parent']['pid'] and r.process_identity(identity['ppid']) == contract['parent']
        and contract['source_sha'] == os.environ['SS_CI_SOURCE_SHA']
        and contract['controls_sha256'] == os.environ['SS_MANUAL36_CONTROLS_SHA256'],
        'MANUAL36_LIVE_PARENT_SOURCE_BINDING')
    gate = bytearray()
    BOOTSTRAP_PHASE = 'parent-gate'
    stop = time.monotonic() + 20
    import select
    while not gate.endswith(b'\n'):
        require(time.monotonic() < stop and len(gate) <= 1024, 'MANUAL36_PARENT_GATE_BOUND')
        readable, _, _ = select.select([contract['gate']['fd']], [], [], 0.1)
        if readable:
            part = os.read(contract['gate']['fd'], 1024)
            require(part, 'MANUAL36_PARENT_GATE_EOF')
            gate.extend(part)
    os.close(contract['gate']['fd'])
    require(json.loads(gate) == {'pid': identity['pid'], 'start_ticks': identity['start_ticks'],
        'launch_sha256': contract_pin['sha256']}, 'MANUAL36_PARENT_AUTHORIZATION')
    actual_fds = {int(path.name) for path in Path('/proc/self/fd').iterdir() if path.name.isdecimal()}
    # /proc enumeration itself may expose one transient directory descriptor.
    actual_fds = {fd for fd in actual_fds if (Path('/proc/self/fd') / str(fd)).exists()}
    require(actual_fds == {0, 1, 2} | set(contract['original_passfds']), 'MANUAL36_EXACT_INHERITED_FD_SET')
    controls, control_pin = r.pinned_json(ROOT / 'tools/manual_recovery36_controls.json', contract['controls_sha256'])
    BOOTSTRAP_PHASE = 'source-package-provider-custody'
    before = runtime.custody(r, controls, control_pin)
    for row in contract['stdlib']:
        require(r.pin_file(Path(row['path']), 1048576, readonly=False) == row, 'MANUAL36_STDLIB_SOURCE_BOOKEND')
    platform_providers = preload_platform(r)
    initial_native = r.mapped_native_providers([os.getpid()])
    r.recheck_platform_files(initial_native['files'])
    # Private imports and pickle processing are strictly after the complete gates.
    sys.path[:0] = [str(RUNROOT / 'packages'), str(ROOT)]
    network = Network(contract['role'])
    sys.addaudithook(network.audit)
    import _posixsubprocess
    def denied_fork(*args):
        network.deny('_posixsubprocess.fork_exec')
    _posixsubprocess.fork_exec = denied_fork
    pre = {'successful': True, 'role': contract['role'], 'identity': identity, 'source_sha': contract['source_sha'],
        'launch_pin': contract_pin, 'source_count': len(before['source_files']),
        'source_and_package_digest': hashlib.sha256(encoded_inventory(before)).hexdigest(),
        'initial_native': initial_native, 'platform_providers': platform_providers,
        'environment_matches_parent': True, 'original_passfds': contract['original_passfds']}
    private_write('manual36-pre-%d.json' % contract['ordinal'], pre)
    BOOTSTRAP_PHASE = 'declared-stdlib-role'
    code, error_type = 1, None
    try:
        if contract['role'] == 'worker':
            network.dependency_bootstrap(r)
            import multiprocessing.spawn as spawn
            import multiprocessing.process as process
            import multiprocessing.util as util
            original_bootstrap = process.BaseProcess._bootstrap
            def checked_bootstrap(value, parent_sentinel=None):
                target = value._target
                module_name = contract['target_module']
                require(getattr(target, '__module__', None) == module_name
                    and getattr(target, '__name__', None) == contract['target']
                    and target is getattr(sys.modules[module_name], contract['target'])
                    and not value._kwargs and not value.daemon, 'MANUAL36_UNPICKLED_EXACT_TARGET')
                binding = bound_arguments(contract['case'], contract['target'], value._args, contract['operation'])
                require(binding['home'] == contract['home'] and binding['data_sha256'] == contract['data_sha256'],
                        'MANUAL36_UNPICKLED_ARGUMENT_BINDING')
                require(runtime.custody(r, controls, control_pin) == before and not network.denials,
                        'AUTH175_TARGET_SOURCE_CUSTODY')
                target_receipt = {'successful': True, 'case': contract['case'], 'module': module_name,
                    'target': contract['target'], 'operation': contract['operation'], **binding,
                    'identity': identity, 'launch_sha256': contract_pin['sha256'],
                    'actual_imports': import_facts(r, before), 'denials': list(network.denials),
                    'source_and_package_digest': pre['source_and_package_digest'],
                    'crash_state': crash_state(binding['home']) if contract['expected_exit'] else None}
                private_write('manual36-target-%d.json' % contract['ordinal'], target_receipt)
                globals()['BOOTSTRAP_PHASE'] = 'real-declared-worker-target'
                return original_bootstrap(value, parent_sentinel)
            process.BaseProcess._bootstrap = checked_bootstrap
            sys.argv = [str(runtime_path), '--multiprocessing-fork']
            spawn.spawn_main(pipe_handle=contract['pipe']['fd'], tracker_fd=contract['tracker_fd'])
        else:
            import multiprocessing.resource_tracker as tracker
            tracker.main(contract['pipe']['fd'])
            code = 0
    except SystemExit as error:
        code = error.code if type(error.code) is int else 0 if error.code is None else 1
    except BaseException as error:
        error_type = type(error).__name__
        code = 1
    post_errors = []
    BOOTSTRAP_PHASE = 'final-custody'
    final_native, actual_imports = None, None
    try:
        require(runtime.custody(r, controls, control_pin) == before, 'MANUAL36_CHILD_FINAL_CUSTODY')
        require(native_boundary(r) == identity and dict(os.environ) == observed_env, 'MANUAL36_CHILD_ENV_IDENTITY_BOOKEND')
        require(kernel_environment(r, os.getpid(), contract['environment']) == kernel_env,
                'MANUAL36_CHILD_KERNEL_ENV_BOOKEND')
        r.recheck_platform_files(initial_native['files'])
        for provider in platform_providers:
            require(r.pin_file(Path(provider['file']['path']), 64 * 1024 * 1024, readonly=False)
                == provider['file'], 'MANUAL36_BASE_PROVIDER_FINAL_BOOKEND')
        final_native = r.mapped_native_providers([os.getpid()])
        r.recheck_platform_files(final_native['files'])
        actual_imports = import_facts(r, before)
        for row in contract['stdlib']:
            require(r.pin_file(Path(row['path']), 1048576, readonly=False) == row, 'MANUAL36_STDLIB_FINAL_PIN')
        require(not [thread for thread in threading.enumerate() if thread is not threading.main_thread()],
                'MANUAL36_CHILD_THREADS_QUIET')
    except BaseException as error:
        post_errors.append(type(error).__name__)
    success = code == 0 and error_type is None and not post_errors and not network.denials
    private_write('manual36-post-%d.json' % contract['ordinal'], {'successful': success,
        'role': contract['role'], 'identity': identity, 'exitcode': code, 'error_type': error_type,
        'post_errors': post_errors, 'denials': network.denials, 'network': network.events,
        'kernel_environment': kernel_env, 'actual_imports': actual_imports, 'phase': 'complete',
        'final_native': final_native})
    return 0 if success else 1


def encoded_inventory(value):
    # Complete inventory has >262KiB; hash only the fixed scalar identity projection.
    rows = value['source_files'] + value['package_files']
    return json.dumps([(row['bytes'], row['sha256'], row['device'], row['inode']) for row in rows],
                      separators=(',', ':')).encode('ascii')


if __name__ == '__main__':
    try:
        exit_code = main()
    except BaseException as error:
        # Fixed phase/type only; no request/body/credential or raw exception text.
        try:
            print(json.dumps({'manual36_bootstrap_failure': True, 'phase': BOOTSTRAP_PHASE,
                              'error_type': type(error).__name__}), file=sys.stderr, flush=True)
        except Exception:
            pass
        exit_code = 1
    raise SystemExit(exit_code)

