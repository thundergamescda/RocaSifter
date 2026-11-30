"""Held manual36-only multiprocessing boundary; no production launch behavior.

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
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]
RUNROOT = ROOT.parent
PRIVATE = RUNROOT / 'runtime'
CASE_PREFIX = 'test_station_manual_recovery.ManualRecoveryServiceTests.'
SPAWNS = {
    CASE_PREFIX + 'test_distinct_process_commit_retire_race_has_one_monotonic_outcome':
        ('process_operation', ('execute', 'reconcile')),
    CASE_PREFIX + 'test_distinct_process_exact_duplicate_commits_one_receipt_and_audit':
        ('process_operation', ('execute', 'execute')),
    CASE_PREFIX + 'test_independent_sqlite_writer_blocks_execute_until_its_transaction_releases':
        ('process_operation', ('execute',)),
    CASE_PREFIX + 'test_distinct_process_registration_and_first_binding_linearize_without_orphaning':
        ('process_first_binding', ('register', 'bind')),
}
HTTP_PREFIX = 'test_station_manual_recovery.ManualRecoveryHTTPTests.'
HTTP_CASES = frozenset(HTTP_PREFIX + value for value in (
    'test_public_register_execute_lookup_reconcile_ack_and_late_execute',
    'test_registered_public_save_keeps_successful_receipt_response_shape',
    'test_unregistered_public_save_message_keeps_legacy_outcome_unknown',
    'test_public_status_raw_replay_preserves_unsafe_int_and_float_save_once'))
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
    require(re.fullmatch(r'manual36-(?:launch|pre|post)-[1-8]\.json', name), 'MANUAL36_PRIVATE_NAME')
    path, raw = PRIVATE / name, encoded(value)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return {'path': str(path), 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def private_read(path, sha=None):
    require(path.parent == PRIVATE and re.fullmatch(
        r'manual36-(?:launch|pre|post)-[1-8]\.json', path.name), 'MANUAL36_PRIVATE_PATH')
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


class Network:
    """One exact library probe, plus the four real loopback HTTP fixtures."""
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
        def sent(session, request, **kwargs):
            from urllib.parse import urlsplit
            value = urlsplit(request.url)
            require(guard.role == 'root' and guard.case in HTTP_CASES and guard.endpoint
                and value.scheme == 'http' and value.hostname == '127.0.0.1' and value.port == guard.endpoint[1]
                and value.username is None and value.password is None and not value.fragment
                and request.method in ('GET', 'POST')
                and (value.path in ('/api/manual-items', '/api/manual-items/register',
                    '/api/manual-items/reconcile', '/api/manual-items/acknowledge', '/api/manual-items/pending')
                    or re.fullmatch(r'/api/manual-items/requests/[a-f0-9-]{36}', value.path))
                and (not value.query or request.method == 'GET'
                     and value.query == 'other=1' and value.path.startswith('/api/manual-items/requests/'))
                and session.trust_env is False, 'MANUAL36_EXACT_HTTP_REQUEST')
            return original_send(session, request, **kwargs)
        socketserver.TCPServer.server_bind = bound
        requests.sessions.Session.send = sent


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
                require(self.case in SPAWNS and name not in self.resources and len(self.resources) < 128,
                        'MANUAL36_SEMAPHORE_BIRTH_BOUND')
                info = path.lstat()
                require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600,
                    'MANUAL36_ACTUAL_OWNED_SEMAPHORE')
                self.resources[name] = {'name': name, 'device': info.st_dev, 'inode': info.st_ino,
                                        'unregister_observed': False}
            else:
                require(command == 'UNREGISTER' and name in self.resources
                    and self.resources[name]['unregister_observed'] is False,
                    'MANUAL36_EXACT_SEMAPHORE_UNREGISTER')
                self.resources[name]['unregister_observed'] = True
            return original_send(command, name, kind)
        tracker._resource_tracker._send = resource_send

    def begin(self, case):
        require(self.active is None and self.case is None, 'MANUAL36_NO_NESTED_CASE')
        self.case, self.network.case = case, case
        self.network.endpoint, self.network.budget = None, 0
        self.network.reverse_lookups = 0

    def end(self, case):
        require(self.case == case, 'MANUAL36_CASE_COMPLETION_ID')
        expected = SPAWNS.get(case)
        require(self.per_case.get(case, 0) == (len(expected[1]) if expected else 0), 'MANUAL36_EXACT_CASE_BIRTHS')
        for row in self.records:
            if row['case'] == case and row['role'] == 'worker':
                require(row['process'].exitcode == 0, 'MANUAL36_WORKER_ACTUAL_EXIT')
                post, _ = private_read(PRIVATE / ('manual36-post-%d.json' % row['ordinal']))
                require(post['successful'] is True and post['exitcode'] == 0 and post['identity'] == row['identity'],
                        'MANUAL36_WORKER_POST_RECEIPT')
        self.case, self.network.case = None, None

    def launch(self, popen, process):
        import multiprocessing.synchronize
        import multiprocessing.queues
        module = sys.modules.get('test_station_manual_recovery')
        spec = SPAWNS.get(self.case)
        index = self.per_case.get(self.case, 0)
        require(spec and index < len(spec[1]) and self.active is None
            and process._target is getattr(module, spec[0], None)
            and not process.daemon and not process._kwargs and len(process._args) == 6,
            'MANUAL36_EXACT_DECLARED_TARGET')
        home, data, operation, ready, go, result = process._args
        home_path = Path(home).resolve(strict=True)
        require(home_path.is_relative_to(RUNROOT / 'tmp') and home_path.is_dir()
            and operation == spec[1][index] and type(data) is dict
            and isinstance(ready, multiprocessing.synchronize.Event)
            and isinstance(go, multiprocessing.synchronize.Event)
            and isinstance(result, multiprocessing.queues.Queue), 'MANUAL36_TARGET_ARGUMENTS')
        from station_manual_recovery import prepare_request
        normalized, raw, digest = prepare_request(data, '')
        require(normalized['requestId'] == data['requestId'], 'MANUAL36_IMMUTABLE_REQUEST')
        self.active = {'case': self.case, 'target': spec[0], 'operation': operation,
            'home': str(home_path), 'request_hash': digest,
            'data_sha256': hashlib.sha256(encoded(data)).hexdigest(), 'process': process}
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
        active = self.active or {'case': self.case, 'target': None, 'operation': None,
                                'home': None, 'data_sha256': None, 'process': None}
        require(len(self.records) < 8 and len(passfds) <= 16 and all(type(fd) is int for fd in passfds),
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
            contract = {'format': 'stock-and-sleeve:manual36-launch:v1', 'role': role, 'ordinal': ordinal,
                'case': active['case'], 'target': active['target'] if role == 'worker' else None,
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
                'pidfd': pidfd, 'process': active['process'] if role == 'worker' else None}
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
        require(not multiprocessing.active_children() and len(self.records) == 8
            and sum(row['role'] == 'worker' for row in self.records) == 7
            and sum(row['role'] == 'tracker' for row in self.records) == 1, 'MANUAL36_ALL_EXPECTED_WORKERS')
        # Original stdlib shutdown closes the last tracker writer and waits for it.
        tracker._resource_tracker._stop()
        for resource in self.resources.values():
            require(not os.path.lexists(Path('/dev/shm') / ('sem.' + resource['name'][1:])),
                    'MANUAL36_NO_OWNED_SEMAPHORE_RESIDUE')
        facts = []
        for row in self.records:
            pre, pre_pin = private_read(PRIVATE / ('manual36-pre-%d.json' % row['ordinal']))
            post, post_pin = private_read(PRIVATE / ('manual36-post-%d.json' % row['ordinal']))
            require(pre['identity'] == row['identity'] == post['identity'] and post['successful'] is True
                and post['exitcode'] == 0 and not post['denials'], 'MANUAL36_COMPLETE_ROLE_RECEIPTS')
            require(not (Path('/proc') / str(row['identity']['pid'])).exists(), 'MANUAL36_ROLE_NOT_PRESENT_AFTER_REAP')
            os.close(row['pidfd'])
            facts.append({key: value for key, value in row.items() if key not in ('process', 'pidfd')}
                         | {'pre_pin': pre_pin, 'post_pin': post_pin, 'pre': pre, 'post': post})
        require(self.runtime.custody(self.r, self.controls, self.control_pin) == self.before,
                'MANUAL36_FINAL_SOURCE_PACKAGE_CUSTODY')
        actual_imports = import_facts(self.r, self.before)
        require(kernel_environment(self.r, os.getpid(), self.original_environment) == self.kernel_env,
                'MANUAL36_PARENT_KERNEL_ENV_BOOKEND')
        return {'successful': True, 'root_identity': self.root, 'additional_births': len(facts),
            'worker_births': 7, 'tracker_births': 1, 'maximum_workers_live': 2,
            'records': facts, 'per_case': self.per_case, 'actual_imports': actual_imports,
            'resources': list(self.resources.values()),
            'owned_semaphore_residue': 0, 'nested_spawning_admitted': False}


def main():
    global BOOTSTRAP_PHASE
    require(len(sys.argv) == 4 and sys.platform == 'linux' and sys.version.split()[0] == '3.12.16'
        and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
        and Path.cwd() == ROOT and sys.base_prefix == '/opt/hostedtoolcache/Python/3.12.16/x64',
        'MANUAL36_EXACT_CHILD_BOOTSTRAP')
    contract, contract_pin = private_read(Path(sys.argv[1]), sys.argv[2])
    require(set(contract) == {'format', 'role', 'ordinal', 'case', 'target', 'operation', 'home',
        'data_sha256', 'parent', 'environment', 'source_sha', 'runtime_sha256', 'controls_sha256',
        'original_flags', 'original_passfds', 'pipe', 'gate', 'tracker_fd', 'stdlib'}
        and contract['format'] == 'stock-and-sleeve:manual36-launch:v1'
        and contract['role'] in ('worker', 'tracker') and type(contract['ordinal']) is int
        and 1 <= contract['ordinal'] <= 8 and contract['case'] in SPAWNS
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
                require(getattr(target, '__module__', None) == 'test_station_manual_recovery'
                    and getattr(target, '__name__', None) == contract['target']
                    and target is getattr(sys.modules['test_station_manual_recovery'], contract['target'])
                    and len(value._args) == 6 and not value._kwargs and not value.daemon,
                    'MANUAL36_UNPICKLED_EXACT_TARGET')
                require(str(Path(value._args[0]).resolve(strict=True)) == contract['home']
                    and value._args[2] == contract['operation']
                    and hashlib.sha256(encoded(value._args[1])).hexdigest() == contract['data_sha256'],
                    'MANUAL36_UNPICKLED_ARGUMENT_BINDING')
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

