"""HELD normal packaged cold-start/restart acceptance; never run at import.

The caller supplies a verified fresh compiled artifact, installed Chrome pin
and genuine preceding CLI receipt. No browser settings/content are read. Only
newly owned dedicated-profile browser windows can receive WM_CLOSE.
"""
import ctypes
from ctypes import wintypes
import hashlib
import html
import http.client
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import time

from tools import windows_frozen_cli_smoke as provision
from station_browser import CHROME_FLAGS, browser_profile_plan

APP_VERSION = '2.6.0'
REQUIRED_APP_SOURCE = {"roca_to_square.py":"87e1802aee29f18c695e2221566e37e32e10f20b5c692587b20544250ef446d0","station_browser.py":"da21fc896df4feb3fb6ade7e1d388da4af44906871b3410b0dafced45c33b1a2","station_server.py":"3902d71812b8071b410776a7a4592942c00e8e4d9d0130c91ae11f15ca445044","station_service.py":"5b107691d7ca8275abaa1e76f7c17fd86a4dca219950140b13611c9d8703146f","station_profile.py":"d066a8c9bd83c789e3d1c9c989776fbaa226cda10df530cd69b84f37da908755","station_cloud.py":"6d89c28dfebd7c8ebec24df694b1a2449c73c3067e9d303d364f7ee6305b6f9f","station_setup.py":"573c81c1c0c9dcbe2c5a1caa8373fa61732385be54e88d2daf82daa3d0c6cda6","station_pricing.py":"077e078f98b5b51b4ce8f23b0f7352fa8da2f95a213d7e4e036afbf1a306c9e6","station_runtime.py":"fa61cf6e09ceca703b060579642c3c33a3b5fe53b1d4d4b28a1164ae34e1e6e9"}


class ColdRestartSmokeError(RuntimeError):
    def __init__(self, code, receipt=None):
        super().__init__(code)
        self.code, self.receipt = code, receipt or {}


def require(value, code):
    if not value:
        raise ColdRestartSmokeError(code)


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True,
        separators=(',', ':'), allow_nan=False).encode('utf-8')).hexdigest()


def validate_compiled_source_binding(manifest, build_id):
    require(type(manifest) is dict and type(manifest.get('format_version')) is int
        and manifest['format_version'] == 1 and manifest.get('channel') == 'private-pilot'
        and manifest.get('build_id') == build_id
        and type(manifest.get('input_sha256')) is dict,
        'ACTUAL_COMPILED_BUILD_MANIFEST_REQUIRED')
    inputs = manifest['input_sha256']
    require(all(type(k) is str and type(v) is str and re.fullmatch('[a-f0-9]{64}', v)
                for k, v in inputs.items())
        and _digest(inputs) == build_id
        and all(inputs.get(k) == v for k, v in REQUIRED_APP_SOURCE.items()),
        'DEDICATED_BROWSER_AND_HANDLER_SOURCE_BINDING_REQUIRED')


def validate_runtime_record(raw, build_id, port):
    record = provision._json(raw)
    require(type(record) is dict and set(record) == {
        'instance', 'shutdownToken', 'port', 'version', 'pid', 'build'},
        'RUNTIME_CLOSED_SCHEMA_REQUIRED')
    require(type(record['instance']) is str and re.fullmatch('[a-f0-9]{48}', record['instance'])
        and type(record['shutdownToken']) is str and re.fullmatch('[a-f0-9]{64}', record['shutdownToken'])
        and type(record['port']) is int and record['port'] == port
        and type(record['pid']) is int and record['pid'] > 0
        and record['version'] == APP_VERSION and record['build'] == 'package:' + build_id,
        'RUNTIME_ACTUAL_BUILD_PORT_IDENTITY_REQUIRED')
    return record  # Private control value; never put this in a receipt.


def validate_signed_out_readiness(context, setup, expected_context):
    require(type(context) is dict
        and json.dumps(context, sort_keys=True, allow_nan=False)
            == json.dumps(expected_context, sort_keys=True, allow_nan=False),
        'GENUINE_DURABLE_AUTH_CONTEXT_REQUIRED')
    require(type(setup) is dict and type(setup.get('protocolVersion')) is int
        and setup['protocolVersion'] == 1 and setup.get('sessionId') is None
        and type(setup.get('profile')) is dict
        and setup['profile'].get('profileMode') == 'hosted'
        and setup['profile'].get('storeBound') is False
        and type(setup.get('account')) is dict
        and setup['account'].get('state') == 'sign_in_required'
        and setup.get('checkoutEnabled') is False and setup.get('commerceReady') is False
        and setup.get('reasonCodes') == ['SIGN_IN_REQUIRED'],
        'GENUINE_SIGNED_OUT_LOCAL_SETUP_REQUIRED')


def dedicated_browser_arguments_match(arguments, url, directory, executable):
    if (type(arguments) is not list or not arguments
            or not all(type(x) is str for x in arguments)):
        return False
    weakening_names = {'--headless', '--no-sandbox', '--disable-web-security',
        '--remote-debugging-port', '--remote-debugging-pipe', '--disable-background-networking'}
    if any(value.partition('=')[0] in weakening_names for value in arguments[1:]):
        return False
    try:
        # The caller separately joins the real process image to the pinned
        # Chrome binary. Join argv[0] to that same canonical image too.
        image = Path(arguments[0]).resolve(strict=True)
        expected_image = Path(executable).resolve(strict=True)
    except (OSError, ValueError, TypeError):
        return False
    expected = ['--user-data-dir=' + str(directory), *CHROME_FLAGS,
                '--app=' + url, '--window-size=1150,820']
    return image == expected_image and arguments[1:] == expected


def _http(port, method, path, body=None, limit=2 * 1024 * 1024):
    # http.client uses this fixed loopback address directly; no proxy discovery.
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
    raw = None if body is None else json.dumps(body, separators=(',', ':')).encode('utf-8')
    headers = {'Origin': 'http://127.0.0.1:' + str(port)}
    if raw is not None:
        headers['Content-Type'] = 'application/json'
    try:
        connection.request(method, path, body=raw, headers=headers)
        response = connection.getresponse()
        length = response.getheader('Content-Length')
        require(type(length) is str and re.fullmatch('[0-9]{1,9}', length)
            and int(length) <= limit, 'LOOPBACK_RESPONSE_LENGTH_REQUIRED')
        content = response.read(limit + 1)
        require(len(content) == int(length) <= limit, 'LOOPBACK_RESPONSE_BOUND')
        return response.status, response.getheader('Content-Type', ''), content
    finally:
        connection.close()


def _same(ps, pid, birth, executable=None):
    try:
        process = ps.Process(pid)
        return (process.create_time() == birth
            and (executable is None or Path(process.exe()).resolve(strict=True) == executable))
    except (ps.NoSuchProcess, ps.AccessDenied, OSError):
        return False


def _gone(ps, pid, birth):
    try:
        return ps.Process(pid).create_time() != birth
    except ps.NoSuchProcess:
        return True
    except ps.AccessDenied:
        return False


def _family(ps, root, executable):
    require(_same(ps, root.pid, root.create_time(), executable), 'ORIGINAL_APP_PROCESS_REQUIRED')
    values = [root] + root.children(recursive=True)
    require(len(values) <= 128, 'OWNED_PROCESS_FAMILY_BOUND')
    return values


def _runtime_owner(ps, app, app_exe, record):
    candidates = {p.pid: p for p in _family(ps, app, app_exe)}
    require(record['pid'] in candidates, 'RUNTIME_PID_MUST_BELONG_TO_ORIGINAL_APP')
    process = candidates[record['pid']]
    require(Path(process.exe()).resolve(strict=True) == app_exe,
            'RUNTIME_PID_COMPILED_IMAGE_REQUIRED')
    birth = process.create_time()
    require(birth >= app.create_time(), 'RUNTIME_BIRTH_AFTER_OWNED_APP_REQUIRED')
    require(any(c.status == ps.CONN_LISTEN and c.laddr.ip == '127.0.0.1'
        and c.laddr.port == record['port'] for c in process.net_connections(kind='tcp')),
        'OWNED_RUNTIME_LOOPBACK_LISTENER_REQUIRED')
    return birth


def _browser(ps, app, app_exe, chrome, url, data, observation=None):
    for process in _family(ps, app, app_exe):
        try:
            if (Path(process.exe()).resolve(strict=True) == chrome
                    and dedicated_browser_arguments_match(process.cmdline(), url, data, chrome)):
                require(process.create_time() >= app.create_time(), 'BROWSER_BIRTH_REQUIRED')
                return process
        except (ps.NoSuchProcess, ps.AccessDenied):
            # Unreadable descendants are not adopted, closed or called absent.
            if observation is not None:
                observation['candidate_read_failed'] = True
            continue
    return None


def _browser_members(ps, main, main_birth, chrome, state=None):
    _lifecycle_phase(state, 'BROWSER_CLOSE_MEMBER_IDENTITY')
    if not _same(ps, main.pid, main_birth, chrome):
        return {}
    _lifecycle_phase(state, 'BROWSER_CLOSE_MEMBER_CHILDREN')
    try:
        values = [main] + main.children(recursive=True)
    except ps.NoSuchProcess:
        _lifecycle_phase(state, 'BROWSER_CLOSE_MEMBER_GONE_RECHECK')
        # A disappearing root adds no NEW members only after positive absence
        # of the original identity. Prior observed identities stay with caller.
        if _gone(ps, main.pid, main_birth):
            return {}
        raise
    require(len(values) <= 128, 'OWNED_BROWSER_MEMBERS_BOUND')
    result = {}
    for process in values:
        try:
            if Path(process.exe()).resolve(strict=True) == chrome:
                result[process.pid] = process.create_time()
        except ps.NoSuchProcess:
            continue
    return result



def _windows(ps, members, chrome):
    user = ctypes.windll.user32
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user.EnumWindows.argtypes, user.EnumWindows.restype = [callback_type, wintypes.LPARAM], wintypes.BOOL
    user.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user.GetWindowThreadProcessId.restype = wintypes.DWORD
    user.IsWindowVisible.argtypes, user.IsWindowVisible.restype = [wintypes.HWND], wintypes.BOOL
    found, overflow, seen = [], [], [0]
    @callback_type
    def collect(window, unused):
        seen[0] += 1
        if seen[0] > 512:
            overflow.append(True)
            return False
        pid = wintypes.DWORD()
        user.GetWindowThreadProcessId(window, ctypes.byref(pid))
        if pid.value in members and user.IsWindowVisible(window):
            if len(found) >= 32:
                overflow.append(True)
                return False
            found.append((window, pid.value))
        return True
    success = user.EnumWindows(collect, 0)
    require(success and not overflow, 'BOUNDED_OWNED_WINDOW_ENUMERATION_REQUIRED')
    return [(window, pid) for window, pid in found
            if _same(ps, pid, members[pid], chrome)]


def _close_browser(ps, main, birth, chrome, observed, state=None):
    _lifecycle_phase(state, 'BROWSER_CLOSE_ENTRY')
    user = ctypes.windll.user32
    user.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user.PostMessageW.restype = wintypes.BOOL
    sent = 0
    members = dict(observed)
    _lifecycle_phase(state, 'BROWSER_CLOSE_MEMBER_REFRESH')
    members.update(_browser_members(ps, main, birth, chrome, state=state))
    _lifecycle_phase(state, 'BROWSER_CLOSE_WINDOWS')
    for window, pid in _windows(ps, members, chrome):
        # Rejoin actual PID/birth immediately before WM_CLOSE; no titles/content.
        _lifecycle_phase(state, 'BROWSER_CLOSE_REJOIN')
        current = wintypes.DWORD()
        user.GetWindowThreadProcessId(window, ctypes.byref(current))
        require(current.value == pid and _same(ps, pid, members[pid], chrome),
                'OWNED_WINDOW_IDENTITY_CHANGED')
        _lifecycle_phase(state, 'BROWSER_CLOSE_WM_CLOSE')
        require(user.PostMessageW(window, 0x0010, 0, 0), 'OWNED_WINDOW_CLOSE_REQUEST_FAILED')
        sent += 1
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        _lifecycle_phase(state, 'BROWSER_CLOSE_EXIT_MEMBERS')
        members.update(_browser_members(ps, main, birth, chrome, state=state))
        _lifecycle_phase(state, 'BROWSER_CLOSE_EXIT_IDENTITIES')
        if all(_gone(ps, pid, created) for pid, created in members.items()):
            _lifecycle_phase(state, 'BROWSER_CLOSE_COMPLETE')
            return sent, len(members)
        time.sleep(.1)
    raise ColdRestartSmokeError('OBSERVED_OWNED_BROWSER_DID_NOT_EXIT')



def _empty_work(profile):
    import sqlite3
    database = profile / 'station_data' / 'station.sqlite3'
    for suffix in ('-wal', '-shm'):
        require(not os.path.lexists(str(database) + suffix), 'QUIESCENT_SQLITE_IMAGE_REQUIRED')
    before = hashlib.sha256(provision._read(database, 16 * 1024 * 1024)).digest()
    # No connection to a running/writable DB: only quiescent snapshots before or
    # after real child completion. immutable=1 avoids creating WAL/SHM/locks.
    db = sqlite3.connect(database.as_uri() + '?mode=ro&immutable=1', uri=True, timeout=3)
    try:
        require(db.execute('SELECT COUNT(*) FROM price_jobs').fetchone()[0] == 0
                and db.execute('SELECT COUNT(*) FROM receipts').fetchone()[0] == 0,
                'EMPTY_PROFILE_NO_QUEUED_WORK_REQUIRED')
        row = db.execute("SELECT value FROM settings WHERE key='preferences'").fetchone()
        require(row is not None and provision._json(row[0].encode('utf-8')).get('watchFolder') == '',
                'EMPTY_PROFILE_WATCH_DISABLED_REQUIRED')
    finally:
        db.close()
    require(hashlib.sha256(provision._read(database, 16 * 1024 * 1024)).digest() == before,
            'QUIESCENT_READ_ONLY_DATABASE_CHANGED')


def _auth(profile):
    vault, policy = provision._durable_paths(profile)
    encrypted, policy_raw = provision._read(vault, 256 * 1024), provision._read(policy, 16384)
    plain = provision._unprotect(encrypted)
    try:
        provision.validate_durable(policy_raw, plain)
        value = provision._json(plain)
        context = {'version': 1, 'installationId': value['installation_id'],
            'generation': 0, 'intentId': value['intent']['id'], 'phase': 'SIGNED_OUT',
            'sessionId': None, 'settled': True}
        return context, hashlib.sha256(encrypted).digest(), hashlib.sha256(policy_raw).digest()
    finally:
        del plain


def _shutdown(ps, process, app, exe, record, runtime_path):
    latest = validate_runtime_record(provision._read(runtime_path, 4096),
                                    record['build'].removeprefix('package:'), record['port'])
    require(latest == record, 'EXACT_CURRENT_RUNTIME_BEFORE_SHUTDOWN_REQUIRED')
    original_pid = process.pid
    require(type(original_pid) is int and original_pid > 0 and original_pid == app.pid,
            'ORIGINAL_APP_PROCESS_REQUIRED')
    original_birth = app.create_time()
    runtime_birth = _runtime_owner(ps, app, exe, latest)
    same_original_runtime = record['pid'] == original_pid
    require(not same_original_runtime or runtime_birth == original_birth,
            'ORIGINAL_RUNTIME_BIRTH_REQUIRED')
    status, _, raw = _http(record['port'], 'POST', '/api/shutdown',
                          {'token': record['shutdownToken']}, limit=4096)
    require(status == 202 and provision._json(raw) == {'status': 'stopping'},
            'GENUINE_TOKENIZED_GRACEFUL_SHUTDOWN_REQUIRED')
    require(process.wait(timeout=30) == 0, 'ORIGINAL_APP_GRACEFUL_EXIT_ZERO_REQUIRED')
    require(same_original_runtime or _gone(ps, record['pid'], runtime_birth), 'OWN_RUNTIME_PROCESS_MUST_EXIT')
    require(not os.path.lexists(runtime_path), 'OWN_RUNTIME_RECORD_REMOVAL_REQUIRED')
    with socket.socket() as test:
        test.settimeout(1)
        require(test.connect_ex(('127.0.0.1', record['port'])) != 0,
                'OWN_LISTENER_MUST_CLOSE')


# Fixed metadata from the SAME readiness loop. No diagnostic field is an
# acceptance input, an original wait receipt, or a process census.
READINESS_PROBE_FORMAT = 'stock-and-sleeve:normal-readiness-probe:v1'
READINESS_PROBE_BOOL_FIELDS = (
    'app_alive', 'runtime_file_present', 'runtime_read_valid', 'runtime_owner_valid',
    'http_json_valid', 'http_malformed', 'http_schema_valid', 'http_instance_match',
    'http_version_match', 'http_build_match', 'http_stopping_false')
READINESS_PROBE_STAGES = (
    'APP_POLL', 'WAIT_RUNTIME', 'RUNTIME_READ', 'RUNTIME_OWNER',
    'HTTP_REQUEST', 'HTTP_PARSE', 'HTTP_PREDICATES', 'PASS')
KNOWN_FOLDER_PROBE_FORMAT = 'stock-and-sleeve:control-known-folders-probe:v1'
KNOWN_FOLDER_LABELS = ('profile', 'local_app_data', 'roaming_app_data', 'desktop', 'programs')
KNOWN_FOLDER_PROBE_CODES = (
    'SHELL_WINDOWS_REQUIRED', 'SHELL_MAIN_THREAD_REQUIRED', 'SHELL_COM_APARTMENT',
    'SHELL_COM_INITIALIZE', 'SHELL_KNOWN_FOLDER', 'SHELL_COM_CLEANUP',
    'SHELL_OPERATION_FAILED')
PROBE_EXCEPTION_LABELS = (
    'ColdRestartSmokeError', 'FrozenCLISmokeError', 'ShellError', 'OSError',
    'FileNotFoundError', 'PermissionError', 'TimeoutError', 'ConnectionRefusedError',
    'ConnectionResetError', 'BrokenPipeError', 'HTTPException', 'RemoteDisconnected',
    'BadStatusLine', 'IncompleteRead', 'ValueError', 'TypeError', 'UnicodeDecodeError')
LOG_EXCEPTION_LINES = (
    ('RuntimeError', 'RuntimeError'), ('ValueError', 'ValueError'),
    ('TypeError', 'TypeError'), ('OSError', 'OSError'),
    ('FileNotFoundError', 'FileNotFoundError'), ('PermissionError', 'PermissionError'),
    ('ImportError', 'ImportError'), ('ModuleNotFoundError', 'ModuleNotFoundError'),
    ('station_windows_shell.ShellError', 'ShellError'),
    ('station_native_update.NativeUpdateError', 'NativeUpdateError'))
LOG_BUILD_ERROR = ('The desktop build record is missing or invalid. '
    'Extract the complete Stock & Sleeve package again.')


def _probe_exception(error, shell_error_type=None):
    entries = (
        (ColdRestartSmokeError, 'ColdRestartSmokeError'),
        (provision.FrozenCLISmokeError, 'FrozenCLISmokeError'),
        (OSError, 'OSError'), (FileNotFoundError, 'FileNotFoundError'),
        (PermissionError, 'PermissionError'), (TimeoutError, 'TimeoutError'),
        (ConnectionRefusedError, 'ConnectionRefusedError'),
        (ConnectionResetError, 'ConnectionResetError'), (BrokenPipeError, 'BrokenPipeError'),
        (http.client.HTTPException, 'HTTPException'),
        (http.client.RemoteDisconnected, 'RemoteDisconnected'),
        (http.client.BadStatusLine, 'BadStatusLine'),
        (http.client.IncompleteRead, 'IncompleteRead'),
        (ValueError, 'ValueError'), (TypeError, 'TypeError'),
        (UnicodeDecodeError, 'UnicodeDecodeError'))
    actual = type(error)
    # No incoming type name/hash/equality hook is consulted.
    for known, label in entries:
        if actual is known:
            return label
    return 'ShellError' if shell_error_type is not None and actual is shell_error_type else None


LIFECYCLE_PROBE_FORMAT = 'stock-and-sleeve:normal-lifecycle-diagnostic:v1'
LIFECYCLE_PHASES = (
    'NOT_ENTERED', 'APP_SHUTDOWN', 'BROWSER_CLOSE_ENTRY',
    'BROWSER_CLOSE_MEMBER_REFRESH', 'BROWSER_CLOSE_MEMBER_IDENTITY',
    'BROWSER_CLOSE_MEMBER_CHILDREN', 'BROWSER_CLOSE_MEMBER_GONE_RECHECK',
    'BROWSER_CLOSE_WINDOWS', 'BROWSER_CLOSE_REJOIN', 'BROWSER_CLOSE_WM_CLOSE',
    'BROWSER_CLOSE_EXIT_MEMBERS', 'BROWSER_CLOSE_EXIT_IDENTITIES',
    'BROWSER_CLOSE_COMPLETE', 'PROFILE_POSTCHECK', 'PROGRAM_BOOKENDS')
LIFECYCLE_EXCEPTION_LABELS = PROBE_EXCEPTION_LABELS + (
    'NoSuchProcess', 'AccessDenied', 'ZombieProcess', 'RuntimeError')


def _new_lifecycle_state():
    return {'last_entered_phase': 'NOT_ENTERED'}


def _lifecycle_phase(state, phase):
    # Optional metadata has no authority over actions or completion. Invalid
    # metadata becomes unavailable, and cannot interrupt an original action.
    try:
        if type(state) is dict:
            state['last_entered_phase'] = (phase if type(phase) is str
                and phase in LIFECYCLE_PHASES else None)
    except BaseException:
        pass


def _lifecycle_exception(error, ps=None):
    label = _probe_exception(error)
    if label is not None:
        return label
    actual = type(error)
    if actual is RuntimeError:
        return 'RuntimeError'
    if ps is not None:
        # ps is the already admitted pinned control-process module; only its
        # fixed classes are read. Never consult the incoming type's name/eq/hash.
        for name, fixed in (('NoSuchProcess', 'NoSuchProcess'),
                ('AccessDenied', 'AccessDenied'), ('ZombieProcess', 'ZombieProcess')):
            if actual is getattr(ps, name, None):
                return fixed
    return None


def validate_lifecycle_probe(value):
    require(type(value) is dict and set(value) == {
            'format', 'last_entered_phase', 'exception_class'}
        and type(value['format']) is str and value['format'] == LIFECYCLE_PROBE_FORMAT
        and (value['last_entered_phase'] is None
             or type(value['last_entered_phase']) is str
             and value['last_entered_phase'] in LIFECYCLE_PHASES)
        and (value['exception_class'] is None or type(value['exception_class']) is str
             and value['exception_class'] in LIFECYCLE_EXCEPTION_LABELS),
        'SAFE_RECEIPT_BOUND')
    return value


def _lifecycle_projection(state, error=None, ps=None):
    phase = None
    if type(state) is dict and set(state) == {'last_entered_phase'}:
        candidate = state['last_entered_phase']
        if type(candidate) is str and candidate in LIFECYCLE_PHASES:
            phase = candidate
    return validate_lifecycle_probe({'format': LIFECYCLE_PROBE_FORMAT,
        'last_entered_phase': phase, 'exception_class': _lifecycle_exception(error, ps)})



def _new_readiness_probe():
    return {'format': READINESS_PROBE_FORMAT, 'attempt_count': 0,
        'last_entered_check': 'APP_POLL', 'app_terminal_observed': False,
        'http_attempted': False, 'http_status': None, 'exception_class': None,
        **{name: None for name in READINESS_PROBE_BOOL_FIELDS}}


def validate_readiness_probe(value):
    require(type(value) is dict and set(value) == set(_new_readiness_probe())
        and type(value['format']) is str and value['format'] == READINESS_PROBE_FORMAT
        and type(value['attempt_count']) is int and 0 <= value['attempt_count'] <= 100000
        and type(value['last_entered_check']) is str
        and value['last_entered_check'] in READINESS_PROBE_STAGES
        and all(value[name] is None or type(value[name]) is bool
                for name in READINESS_PROBE_BOOL_FIELDS)
        and type(value['app_terminal_observed']) is bool
        and type(value['http_attempted']) is bool
        and (value['http_status'] is None or type(value['http_status']) is int
             and 100 <= value['http_status'] <= 599)
        and (value['exception_class'] is None or type(value['exception_class']) is str
             and value['exception_class'] in PROBE_EXCEPTION_LABELS),
        'SAFE_RECEIPT_BOUND')
    require(len(json.dumps(value, allow_nan=False).encode('utf-8')) <= 2048,
            'SAFE_RECEIPT_BOUND')
    return value


def _wait_for_runtime(ps, process, app, exe, runtime_path, build_id, port, probe):
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        attempts = probe['attempt_count'] + 1
        probe.clear()
        probe.update(_new_readiness_probe())
        probe['attempt_count'] = attempts
        result = process.poll()
        probe['app_alive'] = result is None
        probe['app_terminal_observed'] = result is not None
        require(result is None, 'NORMAL_APP_EXITED_BEFORE_READINESS')
        probe['last_entered_check'] = 'WAIT_RUNTIME'
        present = os.path.lexists(runtime_path)
        probe['runtime_file_present'] = present
        if present:
            probe['last_entered_check'] = 'RUNTIME_READ'
            probe['runtime_read_valid'] = False
            candidate = validate_runtime_record(provision._read(runtime_path, 4096), build_id, port)
            probe['runtime_read_valid'] = True
            probe['last_entered_check'] = 'RUNTIME_OWNER'
            probe['runtime_owner_valid'] = False
            birth = _runtime_owner(ps, app, exe, candidate)
            probe['runtime_owner_valid'] = True
            try:
                probe['last_entered_check'] = 'HTTP_REQUEST'
                probe['http_attempted'] = True
                status, _, raw = _http(port, 'GET', '/api/runtime', limit=4096)
                probe['http_status'] = status if type(status) is int and 100 <= status <= 599 else None
                probe['last_entered_check'] = 'HTTP_PARSE'
                probe['http_json_valid'] = False
                probe['http_malformed'] = True
                value = provision._json(raw)
                probe['http_json_valid'] = True
                probe['http_malformed'] = False
                probe['last_entered_check'] = 'HTTP_PREDICATES'
                probe['http_schema_valid'] = (type(value) is dict
                    and set(value) == {'instance', 'version', 'build', 'stopping'})
                probe['http_instance_match'] = type(value) is dict and value.get('instance') == candidate['instance']
                probe['http_version_match'] = type(value) is dict and value.get('version') == APP_VERSION
                probe['http_build_match'] = type(value) is dict and value.get('build') == 'package:' + build_id
                probe['http_stopping_false'] = type(value) is dict and value.get('stopping') is False
                # Original complete acceptance conjunction; no probe value
                # substitutes for any original predicate.
                if (status == 200 and type(value) is dict
                        and set(value) == {'instance', 'version', 'build', 'stopping'}
                        and value.get('instance') == candidate['instance']
                        and value.get('version') == APP_VERSION
                        and value.get('build') == 'package:' + build_id
                        and value.get('stopping') is False):
                    probe['last_entered_check'] = 'PASS'
                    return candidate, birth
            except (OSError, http.client.HTTPException) as error:
                probe['exception_class'] = _probe_exception(error)
        time.sleep(.1)
    require(False, 'GENUINE_RUNTIME_READY_DEADLINE')


def _new_known_folder_probe():
    return {'format': KNOWN_FOLDER_PROBE_FORMAT,
        'context': 'CONTROL_PROCESS_ONLY_NOT_APP_CAUSAL_PROOF',
        'called': True, 'successful': False, 'first_failed_label': None,
        'exception_class': None, 'safe_code': None,
        'calls': [{'label': label, 'called': False, 'successful': False}
                  for label in KNOWN_FOLDER_LABELS]}


def validate_known_folder_probe(value):
    require(type(value) is dict and set(value) == set(_new_known_folder_probe())
        and type(value['format']) is str and value['format'] == KNOWN_FOLDER_PROBE_FORMAT
        and type(value['context']) is str
        and value['context'] == 'CONTROL_PROCESS_ONLY_NOT_APP_CAUSAL_PROOF'
        and value['called'] is True and type(value['successful']) is bool
        and (value['first_failed_label'] is None or type(value['first_failed_label']) is str
             and value['first_failed_label'] in KNOWN_FOLDER_LABELS)
        and (value['exception_class'] is None or type(value['exception_class']) is str
             and value['exception_class'] in PROBE_EXCEPTION_LABELS)
        and (value['safe_code'] is None or type(value['safe_code']) is str
             and value['safe_code'] in KNOWN_FOLDER_PROBE_CODES)
        and type(value['calls']) is list and len(value['calls']) == 5,
        'SAFE_RECEIPT_BOUND')
    for label, row in zip(KNOWN_FOLDER_LABELS, value['calls']):
        require(type(row) is dict and set(row) == {'label', 'called', 'successful'}
            and type(row['label']) is str and row['label'] == label and type(row['called']) is bool
            and type(row['successful']) is bool and (row['called'] or not row['successful']),
            'SAFE_RECEIPT_BOUND')
    require(not value['successful'] or (
        all(row['called'] and row['successful'] for row in value['calls'])
        and value['first_failed_label'] is None and value['exception_class'] is None
        and value['safe_code'] is None), 'SAFE_RECEIPT_BOUND')
    return value


def _known_folder_failure_probe(_shell=None):
    value = _new_known_folder_probe()
    active = None
    shell = _shell
    try:
        if shell is None:
            import station_windows_shell as shell
        require(tuple(label for label, unused in shell.KNOWN_FOLDER_IDS) == KNOWN_FOLDER_LABELS,
                'SAFE_RECEIPT_BOUND')
        api = shell._runtime_api()
        class Recorder:
            def initialize(self):
                return api.initialize()
            def uninitialize(self):
                return api.uninitialize()
            def known_folder(self, folder_id):
                nonlocal active
                active = next(index for index, pair in enumerate(shell.KNOWN_FOLDER_IDS)
                              if pair[1] == folder_id)
                value['calls'][active]['called'] = True
                try:
                    result, path = api.known_folder(folder_id)
                    # The same selected adapter checks are observed before
                    # marking this label complete; paths remain transient.
                    shell._ok(result, 'SHELL_KNOWN_FOLDER')
                    shell._windows_path(path, shell._KNOWN_FOLDER_UNITS,
                                        'SHELL_KNOWN_FOLDER', local=False)
                    value['calls'][active]['successful'] = True
                    return result, path
                except BaseException:
                    value['first_failed_label'] = KNOWN_FOLDER_LABELS[active]
                    raise
        shell._known_folders_with_adapter(Recorder())
        value['successful'] = True
    except BaseException as error:
        shell_error = None if shell is None else shell.ShellError
        value['exception_class'] = _probe_exception(error, shell_error)
        if shell_error is not None and type(error) is shell_error:
            code = error.code
            if type(code) is str and code in KNOWN_FOLDER_PROBE_CODES:
                value['safe_code'] = code
    return validate_known_folder_probe(value)


def _log_views_match(before, opened, finished, after):
    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns,
            getattr(info, 'st_file_attributes', 0))
    try:
        if (not all(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and not getattr(info, 'st_file_attributes', 0) & 0x400
                    for info in (before, opened, finished, after))
                or stamp(before) != stamp(after) or stamp(opened) != stamp(finished)):
            return False
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size',
                  'st_mtime_ns', 'st_ctime_ns')
        if os.name == 'nt':
            fields = ('st_dev', 'st_ino', 'st_nlink', 'st_size',
                      'st_mtime_ns', 'st_birthtime_ns')
        return all(getattr(before, field) == getattr(info, field)
                   for field in fields for info in (opened, finished, after))
    except (AttributeError, TypeError, ValueError):
        return False


def _new_log_probe():
    return {'format': 'stock-and-sleeve:owned-launcher-log-probe:v1',
        'context': 'OWNED_PROFILE_ONLY_NOT_APP_CAUSAL_PROOF',
        'log_present': None, 'regular': None, 'reparse': None, 'bytes': None,
        'read_valid': False, 'launcher_failure_marker': False,
        'exception_class': None, 'fixed_error': None}


def validate_log_probe(value):
    require(type(value) is dict and set(value) == set(_new_log_probe())
        and type(value['format']) is str
        and value['format'] == 'stock-and-sleeve:owned-launcher-log-probe:v1'
        and type(value['context']) is str
        and value['context'] == 'OWNED_PROFILE_ONLY_NOT_APP_CAUSAL_PROOF'
        and all(value[name] is None or type(value[name]) is bool
                for name in ('log_present', 'regular', 'reparse'))
        and (value['bytes'] is None or type(value['bytes']) is int
             and 0 <= value['bytes'] <= 2 ** 53)
        and type(value['read_valid']) is bool and type(value['launcher_failure_marker']) is bool
        and (value['exception_class'] is None or type(value['exception_class']) is str
             and value['exception_class'] in tuple(label for unused, label in LOG_EXCEPTION_LINES))
        and (value['fixed_error'] is None or type(value['fixed_error']) is str
             and value['fixed_error'] == 'BUILD_RECORD_INVALID'),
        'SAFE_RECEIPT_BOUND')
    require(not value['read_valid'] or (value['log_present'] is True
        and value['regular'] is True and value['reparse'] is False
        and value['bytes'] is not None), 'SAFE_RECEIPT_BOUND')
    require(value['read_valid'] or (value['launcher_failure_marker'] is False
        and value['exception_class'] is None and value['fixed_error'] is None),
        'SAFE_RECEIPT_BOUND')
    return value


def _owned_log_failure_probe(profile):
    value = _new_log_probe()
    try:
        # Fixed original owned-profile location; no discovery, symlink follow,
        # creation, log/body/hash export or read outside the last8192 bytes.
        path = profile / 'station_data/station.log'
        value['log_present'] = os.path.lexists(path)
        if not value['log_present']:
            return value
        provision._ancestors(path.parent)
        before = path.lstat()
        value['regular'] = stat.S_ISREG(before.st_mode)
        value['reparse'] = bool(getattr(before, 'st_file_attributes', 0) & 0x400)
        if type(before.st_size) is int and 0 <= before.st_size <= 2 ** 53:
            value['bytes'] = before.st_size
        if (not value['regular'] or value['reparse'] or before.st_nlink != 1
                or value['bytes'] is None):
            return value
        with open(path, 'rb') as stream:
            opened = os.fstat(stream.fileno())
            if not _log_views_match(before, opened, opened, before):
                return value
            stream.seek(max(0, before.st_size - 8192))
            raw = stream.read(8192)
            finished = os.fstat(stream.fileno())
        if (len(raw) != min(8192, before.st_size)
                or not _log_views_match(before, opened, finished, path.lstat())):
            return value
        text = raw.decode('utf-8', errors='strict')
        value['read_valid'] = True
        value['launcher_failure_marker'] = 'Roca desktop launcher could not complete' in text
        for line in text.splitlines():
            exact = line.partition(':')[0]
            for known, label in LOG_EXCEPTION_LINES:
                if exact == known:
                    value['exception_class'] = label
        if LOG_BUILD_ERROR in text:
            value['fixed_error'] = 'BUILD_RECORD_INVALID'
    except BaseException:
        # Includes a UTF8 tail boundary, changed live log or unreadable file.
        # Incomplete observations remain UNKNOWN, never partial text claims.
        value.update(read_valid=False, launcher_failure_marker=False,
                     exception_class=None, fixed_error=None)
    return validate_log_probe(value)


BROWSER_WAIT_PROBE_FORMAT = 'stock-and-sleeve:normal-browser-wait-probe:v1'
BROWSER_WAIT_PROBE_CONTEXT = 'LATEST_HELPER_RETURNS_NOT_ABSENCE_CURRENT_STATE_CAUSE_OR_CENSUS'
BROWSER_WAIT_PROBE_CHECKS = frozenset((
    'NOT_ENTERED', 'FIND_BROWSER', 'MEMBERS', 'WINDOWS',
    'LOOKUP_RETURNED_NONE', 'WINDOWS_RETURNED_EMPTY', 'FOUND', 'LOOKUP_INCOMPLETE'))


def _new_browser_wait_probe():
    return {'format': BROWSER_WAIT_PROBE_FORMAT,
        'context': BROWSER_WAIT_PROBE_CONTEXT, 'iterations_entered_capped': 0,
        'last_entered_check': 'NOT_ENTERED', 'browser_lookup_return': None, 'candidate_read_failed': False,
        'observed_members': None, 'observed_visible_windows': None,
        'deadline_loop_ended': False}


def validate_browser_wait_probe(value):
    require(type(value) is dict and set(value) == set(_new_browser_wait_probe())
        and value['format'] == BROWSER_WAIT_PROBE_FORMAT
        and value['context'] == BROWSER_WAIT_PROBE_CONTEXT
        and type(value['iterations_entered_capped']) is int
        and 0 <= value['iterations_entered_capped'] <= 1000000
        and type(value['last_entered_check']) is str
        and value['last_entered_check'] in BROWSER_WAIT_PROBE_CHECKS
        and (value['browser_lookup_return'] is None or type(value['browser_lookup_return']) is str and value['browser_lookup_return'] in ('NONE', 'PROCESS'))
        and (value['observed_members'] is None or
             type(value['observed_members']) is int and 0 <= value['observed_members'] <= 128)
        and (value['observed_visible_windows'] is None or
             type(value['observed_visible_windows']) is int and 0 <= value['observed_visible_windows'] <= 32)
        and type(value['deadline_loop_ended']) is bool and type(value['candidate_read_failed']) is bool,
        'SAFE_RECEIPT_BOUND')
    if value['browser_lookup_return'] != 'PROCESS':
        require(value['observed_members'] is None
            and value['observed_visible_windows'] is None, 'SAFE_RECEIPT_BOUND')
    if value['last_entered_check'] == 'FOUND':
        require(value['browser_lookup_return'] == 'PROCESS'
            and value['observed_members'] is not None and value['observed_members'] > 0
            and value['observed_visible_windows'] is not None and value['observed_visible_windows'] > 0
            and value['deadline_loop_ended'] is False, 'SAFE_RECEIPT_BOUND')
    if value['last_entered_check'] == 'WINDOWS_RETURNED_EMPTY':
        require(value['browser_lookup_return'] == 'PROCESS'
            and value['observed_visible_windows'] == 0, 'SAFE_RECEIPT_BOUND')
    return value


def _wait_browser_window(ps, app, app_exe, chrome, url, data, probe):
    # The original ownership queries, 30-second loop and 0.1-second yield.
    # Only metadata from those SAME calls is recorded; no extra native read.
    deadline = time.monotonic() + 30
    browser = browser_birth = None
    members, windows = {}, []
    while time.monotonic() < deadline:
        probe.update(browser_lookup_return=None, candidate_read_failed=False, observed_members=None,
            observed_visible_windows=None, last_entered_check='FIND_BROWSER')
        probe['iterations_entered_capped'] = min(probe['iterations_entered_capped'] + 1, 1000000)
        browser = _browser(ps, app, app_exe, chrome, url, data, observation=probe)
        probe['browser_lookup_return'] = 'PROCESS' if browser is not None else 'NONE'
        if browser is not None:
            browser_birth = browser.create_time()
            probe['last_entered_check'] = 'MEMBERS'
            members = _browser_members(ps, browser, browser_birth, chrome)
            probe['observed_members'] = len(members)
            probe['last_entered_check'] = 'WINDOWS'
            windows = _windows(ps, members, chrome)
            probe['observed_visible_windows'] = len(windows)
            if windows:
                probe['last_entered_check'] = 'FOUND'
                return browser, browser_birth, members, windows
            probe['last_entered_check'] = 'WINDOWS_RETURNED_EMPTY'
        else:
            probe['last_entered_check'] = 'LOOKUP_INCOMPLETE' if probe['candidate_read_failed'] else 'LOOKUP_RETURNED_NONE'
        time.sleep(.1)
    probe['deadline_loop_ended'] = True
    raise ColdRestartSmokeError('OWNED_DEDICATED_CHROME_WINDOW_REQUIRED')

def _readiness_failure_projection(probe, profile, app_environment, lifecycle=None, error=None, ps=None, browser_probe=None):
    # Secondary collection cannot replace the primary failure or promote PASS.
    value = {'format': 'stock-and-sleeve:normal-failure-probe:v3',
        'readiness': None, 'known_folders': None, 'owned_log': None, 'lifecycle': None, 'browser_wait': None,
        'known_folder_environment': None, 'environment_restore_failed': False,
        'collection_failed': False}
    try:
        value['readiness'] = dict(validate_readiness_probe(probe))
    except BaseException:
        value['collection_failed'] = True
    try:
        value['lifecycle'] = _lifecycle_projection(lifecycle, error, ps)
    except BaseException:
        value['collection_failed'] = True
    try:
        if browser_probe is not None:
            value['browser_wait'] = dict(validate_browser_wait_probe(browser_probe))
    except BaseException:
        value['collection_failed'] = True
    # This quiescent control process temporarily uses the EXACT existing child
    # environment; no key, value, path or flag is added or exported. The child
    # process/COM state still differs, so this is never APP causal proof.
    previous_environment = dict(os.environ)
    try:
        try:
            os.environ.clear()
            os.environ.update(app_environment)
            value['known_folders'] = _known_folder_failure_probe()
        finally:
            try:
                os.environ.clear()
                os.environ.update(previous_environment)
            except BaseException:
                value['environment_restore_failed'] = True
                value['known_folders'] = None
                raise
        value['known_folder_environment'] = 'EXACT_APP_CHILD_ENV_APPLIED_AND_RESTORED'
    except BaseException:
        value['collection_failed'] = True
    if not value['environment_restore_failed']:
        try:
            value['owned_log'] = _owned_log_failure_probe(profile)
        except BaseException:
            value['collection_failed'] = True
    try:
        require(len(json.dumps(value, allow_nan=False).encode('utf-8')) <= 6144,
                'SAFE_RECEIPT_BOUND')
    except BaseException:
        value = {'format': 'stock-and-sleeve:normal-failure-probe:v3',
            'readiness': None, 'known_folders': None, 'owned_log': None, 'lifecycle': None, 'browser_wait': None,
            'known_folder_environment': None,
            'environment_restore_failed': value['environment_restore_failed'],
            'collection_failed': True}
    return value



def run_cold_restart_smoke(executable, full_program_hashes, build_id, profile_path,
        prior_cli_receipt_path, prior_cli_receipt_sha256, chrome_executable,
        chrome_sha256, closed_environment, standard_program_directories):
    receipt = {'format': 'stock-and-sleeve:genuine-normal-cold-restart:v1',
        'successful': False, 'cycles': [], 'normal_starts_requested': 0,
        'rendered_DOM_or_human_GUI_accepted': False, 'icon_installer_signing_accepted': False,
        'unrelated_Chrome_controlled': False, 'private_URL_token_or_payload_exported': False,
        'complete_process_census': False,
        'browser_descendant_visibility': 'OBSERVED_ONLY_NOT_A_COMPLETE_CENSUS',
        'cleanup': 'OWNED_DATA_PRESERVED'}
    process = app = record = browser = None
    probe = None
    lifecycle = None
    browser_probe = None
    runtime_path = None
    ps = None
    chrome = exe = None
    try:
        require(hashlib.sha256(provision._read(Path(provision.__file__), 65536)).hexdigest()
            == 'e00aff4d84bf65fae06bb178f706c44a59fc8bfc4a11b6da0cee78414fa9e6e8',
            'REVIEWED_PROVISION_CONTROL_HELPER_REQUIRED')
        import psutil as ps
        require(sys.platform == 'win32' and os.name == 'nt' and ps.__version__ == '7.2.2'
            and sys.implementation.name == 'cpython' and sys.version_info[:3] == (3, 14, 10)
            and ctypes.sizeof(ctypes.c_void_p) == 8,
                'REVIEWED_WINDOWS_PSUTIL_ROLE_REQUIRED')
        requested_profile = os.fspath(profile_path)
        exe, profile, chrome = map(provision._lexical, (executable, profile_path, chrome_executable))
        for directory in (exe.parent, profile, chrome.parent):
            provision._ancestors(directory)
        provision._normal(exe)
        provision._normal(chrome)
        exe, profile, chrome = exe.resolve(strict=True), profile.resolve(strict=True), chrome.resolve(strict=True)
        require(exe.name == 'StockAndSleeve.exe' and profile.name == 'new-profile',
                'GENUINE_PRIOR_CLI_PATH_CONTRACT_REQUIRED')
        require(chrome.name.casefold() == 'chrome.exe'
            and hashlib.sha256(provision._read(chrome, 256 * 1024 * 1024)).hexdigest() == chrome_sha256,
            'ACTUAL_INSTALLED_CHROME_PIN_REQUIRED')
        before = provision._tree(exe.parent, 256 * 1024 * 1024, 512 * 1024 * 1024, 2048)
        require({k: v['sha256'] for k, v in before['files'].items()} == full_program_hashes,
                'ACTUAL_COMPILED_PROGRAM_MAP_REQUIRED')
        validate_compiled_source_binding(provision._json(provision._read(
            exe.parent / '_internal/desktop_build.json', 512 * 1024)), build_id)
        cli_path = provision._lexical(prior_cli_receipt_path)
        provision._ancestors(cli_path.parent)
        cli_raw = provision._read(cli_path, 16384)
        require(hashlib.sha256(cli_raw).hexdigest() == prior_cli_receipt_sha256,
                'ACTUAL_PRIOR_CLI_RECEIPT_PIN_REQUIRED')
        cli = provision._json(cli_raw)
        normalized = {k: {'bytes': v['bytes'], 'sha256': v['sha256']} for k, v in
            provision._tree(profile, 16 * 1024 * 1024, 32 * 1024 * 1024, 64)['files'].items()}
        require(cli.get('format') == 'stock-and-sleeve:managed-frozen-cli-receipt:v1'
            and cli.get('successful') is True and cli.get('safe_code') == 'PASS'
            and cli.get('build_id') == build_id and cli.get('profile_inventory_sha256') == _digest(normalized)
            and cli.get('program_map_sha256') == _digest(full_program_hashes),
            'SAME_GENUINE_CLI_PROFILE_AND_BUILD_REQUIRED')
        provision.validate_report(provision._read(profile / 'pilot-provision.json', 4096), build_id, requested_profile)
        expected_context, auth_hash, policy_hash = _auth(profile)
        _empty_work(profile)
        require(type(closed_environment) is dict and set(closed_environment) == provision.ENV_KEYS,
                'REVIEWED_CLOSED_ENVIRONMENT_REQUIRED')
        environment = dict(closed_environment)
        root = profile.parent
        for key, value in {'USERPROFILE': root / 'home', 'HOME': root / 'home',
                'APPDATA': root / 'home/AppData/Roaming', 'LOCALAPPDATA': root / 'home/AppData/Local',
                'TEMP': root / 'tmp', 'TMP': root / 'tmp'}.items():
            provision._ancestors(value)
            environment[key] = str(value)
        require(type(standard_program_directories) is dict
            and set(standard_program_directories) == {'PROGRAMFILES', 'PROGRAMFILES(X86)'},
            'GENUINE_STANDARD_PROGRAM_DIRECTORIES_REQUIRED')
        for key, value in standard_program_directories.items():
            path = provision._lexical(value)
            provision._ancestors(path)
            environment[key] = str(path)
        environment['ROCA_DATA_HOME'] = requested_profile
        plan = browser_profile_plan(profile, exe.parent / '_internal', exe.parent,
            lexical_data_home=requested_profile, environ=environment, system='Windows')
        require(not os.path.lexists(plan.owner_directory), 'FRESH_DEDICATED_BROWSER_NAMESPACE_REQUIRED')
        runtime_path = profile / 'station_data' / 'runtime.json'
        require(not os.path.lexists(runtime_path), 'NO_PRIOR_RUNTIME_ALLOWED')
        with socket.socket() as port_probe:
            port_probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            port_probe.bind(('127.0.0.1', 0))
            port = port_probe.getsockname()[1]
        # Advisory selection only; the real server's exclusive bind and observed
        # runtime PID/listener are the actual ownership proof.
        environment['ROCA_STATION_PORT'] = str(port)
        expected_html = provision._read(exe.parent / '_internal/roca_square_label_app.html', 2 * 1024 * 1024)
        brand = provision._json(provision._read(exe.parent / '_internal/product_brand.json', 4096))
        expected_html = expected_html.decode('utf-8').replace(
            '{{PRODUCT_NAME}}', html.escape(brand['display_name'])).encode('utf-8')
        last_instance = last_token = None
        for cycle in range(2):
            probe = None
            lifecycle = _new_lifecycle_state()
            browser_probe = _new_browser_wait_probe()
            row = {'cycle': cycle + 1, 'successful': False, 'started': time.monotonic()}
            receipt['cycles'].append(row)
            require(not os.path.lexists(runtime_path), 'COLD_START_RUNTIME_MUST_BE_ABSENT')
            process = subprocess.Popen([str(exe)], cwd=root, env=environment,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                close_fds=True, creationflags=subprocess.CREATE_NO_WINDOW)
            receipt['normal_starts_requested'] += 1
            app = ps.Process(process.pid)
            row.update(app_pid=app.pid, app_birth=app.create_time())
            record = browser = None
            probe = _new_readiness_probe()
            record, birth = _wait_for_runtime(ps, process, app, exe, runtime_path,
                                             build_id, port, probe)
            row.update(runtime_pid=record['pid'], runtime_birth=birth,
                       actual_listener_owner_verified=True)
            require(record['instance'] != last_instance and record['shutdownToken'] != last_token,
                    'NEW_NORMAL_RUNTIME_INSTANCE_REQUIRED')
            last_instance, last_token = record['instance'], record['shutdownToken']
            status, content_type, raw = _http(port, 'GET', '/')
            require(status == 200 and content_type.startswith('text/html') and raw == expected_html,
                    'ACTUAL_BRANDED_PROGRAM_HTML_REQUIRED')
            row.update(html_bytes=len(raw), html_sha256=hashlib.sha256(raw).hexdigest())
            status, _, auth_raw = _http(port, 'GET', '/api/cloud/auth-context', limit=16384)
            require(status == 200, 'AUTH_CONTEXT_HTTP200_REQUIRED')
            status, _, setup_raw = _http(port, 'GET', '/api/cloud/setup-status', limit=65536)
            require(status == 200, 'LOCAL_SETUP_HTTP200_REQUIRED')
            validate_signed_out_readiness(provision._json(auth_raw), provision._json(setup_raw), expected_context)
            row.update(actual_signed_out_local_setup=True, commerce_ready=False)
            url = 'http://127.0.0.1:' + str(port)
            browser, browser_birth, members, windows = _wait_browser_window(
                ps, app, exe, chrome, url, plan.data_directory, browser_probe)
            row.update(browser_main_pid=browser.pid, browser_main_birth=browser_birth,
                observed_owned_browser_members=len(members),
                owned_native_visible_style_windows=len(windows))
            _lifecycle_phase(lifecycle, 'APP_SHUTDOWN')
            _shutdown(ps, process, app, exe, record, runtime_path)
            row.update(shutdown_http202=True, original_app_returncode=process.returncode,
                       runtime_record_removed=True)
            closes, observed = _close_browser(ps, browser, browser_birth, chrome, members, state=lifecycle)
            row.update(owned_window_close_requests=closes, observed_browser_members_at_close=observed,
                       observed_owned_browser_members_exited=True)
            _lifecycle_phase(lifecycle, 'PROFILE_POSTCHECK')
            _, current_auth, current_policy = _auth(profile)
            require(current_auth == auth_hash and current_policy == policy_hash,
                    'SAME_DURABLE_PROFILE_MUST_SURVIVE_NORMAL_RESTART')
            _empty_work(profile)
            row.update(durable_profile_unchanged=True, empty_work_guard=True,
                       successful=True, finished=time.monotonic())
            process = app = record = browser = None
        _lifecycle_phase(lifecycle, 'PROGRAM_BOOKENDS')
        require(provision._tree(exe.parent, 256 * 1024 * 1024, 512 * 1024 * 1024, 2048) == before,
                'PROGRAM_BOOKENDS_CHANGED')
        receipt.update(successful=True, safe_code='PASS', build_id=build_id,
            installed_chrome_sha256=chrome_sha256, program_bookends_unchanged=True)
        require(len(json.dumps(receipt, allow_nan=False).encode('utf-8')) <= 16384,
                'SAFE_RECEIPT_BOUND')
        return receipt
    except BaseException as error:
        code = error.code if type(error) is ColdRestartSmokeError else 'COLD_RESTART_CONTROL_FAILED'
        # Never expose generic exceptions, private paths, response bodies,
        # runtime identities, command lines or DPAPI plaintext.
        receipt.update(successful=False, safe_code=code,
                       failure_cleanup='NOT_CONFIRMED_OWNED_PROCESS_MAY_REMAIN')
        if probe is not None:
            try:
                if probe['last_entered_check'] != 'PASS' and probe['exception_class'] is None:
                    probe['exception_class'] = _probe_exception(error)
                receipt['failure_probe'] = _readiness_failure_projection(probe, profile, environment,
                    lifecycle=lifecycle, error=error, ps=ps, browser_probe=browser_probe)
            except BaseException:
                receipt['failure_probe'] = {
                    'format': 'stock-and-sleeve:normal-failure-probe:v3',
                    'readiness': None, 'known_folders': None, 'owned_log': None, 'lifecycle': None, 'browser_wait': None,
                    'known_folder_environment': None, 'environment_restore_failed': False,
                    'collection_failed': True}
        if ps is not None and process is not None and app is not None and record is not None:
            try:
                _shutdown(ps, process, app, exe, record, runtime_path)
                receipt['failure_cleanup'] = 'ORIGINAL_APP_GRACEFULLY_STOPPED_BROWSER_NOT_CERTIFIED'
            except BaseException:
                pass
        raise ColdRestartSmokeError(code, receipt) from None

PROVIDER_POWERSHELL = r'''$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$TaskRecord = [ordered]@{
    format = 'stock-and-sleeve:chrome-os-provider-metadata:v1'
    successful = $false
    safe_code = 'OS_PROVIDER_METADATA_FAILED'
    metadata_only = $true
    chrome_image_executed = $false
    trust_policy = 'WINDOWS_AUTHENTICODE_DEFAULTS'
    fresh_revocation_asserted = $false
}
try {
    $TaskPath = $env:SS_CHROME_PROVIDER_PATH
    $TaskOutput = $env:SS_CHROME_PROVIDER_OUTPUT
    if ([string]::IsNullOrWhiteSpace($TaskPath) -or [string]::IsNullOrWhiteSpace($TaskOutput)) {
        throw 'FIXED_PROVIDER_PATHS_REQUIRED'
    }
    $TaskBefore = Get-Item -LiteralPath $TaskPath -Force -ErrorAction Stop
    if ($TaskBefore.PSIsContainer -or ($TaskBefore.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $TaskBefore.Length -le 0 -or $TaskBefore.Length -gt 134217728) {
        throw 'REGULAR_PROVIDER_IMAGE_REQUIRED'
    }
    $TaskHashBefore = (Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $TaskPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $TaskStream = [IO.File]::Open($TaskPath, [IO.FileMode]::Open, [IO.FileAccess]::Read,
        ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try {
        $TaskReader = [IO.BinaryReader]::new($TaskStream, [Text.Encoding]::UTF8, $true)
        if ($TaskReader.ReadUInt16() -ne 0x5A4D) { throw 'DOS_IMAGE_REQUIRED' }
        $TaskStream.Position = 0x3C
        $TaskPE = $TaskReader.ReadInt32()
        if ($TaskPE -lt 64 -or $TaskPE -gt 1048576 -or $TaskPE + 24 -gt $TaskStream.Length) {
            throw 'BOUNDED_PE_HEADER_REQUIRED'
        }
        $TaskStream.Position = $TaskPE
        if ($TaskReader.ReadUInt32() -ne 0x00004550) { throw 'PE_IMAGE_REQUIRED' }
        $TaskMachine = $TaskReader.ReadUInt16()
        $TaskStream.Position = $TaskPE + 20
        $TaskOptionalBytes = $TaskReader.ReadUInt16()
        $TaskCharacteristics = $TaskReader.ReadUInt16()
        if ($TaskMachine -ne 0x8664 -or $TaskOptionalBytes -lt 112 -or
            $TaskPE + 24 + $TaskOptionalBytes -gt $TaskStream.Length -or
            -not ($TaskCharacteristics -band 0x0002) -or
            ($TaskCharacteristics -band 0x2000)) { throw 'AMD64_EXE_REQUIRED' }
        $TaskStream.Position = $TaskPE + 24
        if ($TaskReader.ReadUInt16() -ne 0x20B) { throw 'PE32PLUS_REQUIRED' }
        $TaskStream.Position = $TaskPE + 24 + 68
        $TaskSubsystem = $TaskReader.ReadUInt16()
        if ($TaskSubsystem -ne 2) { throw 'WINDOWS_GUI_IMAGE_REQUIRED' }
        $TaskReader.Dispose()
    } finally { $TaskStream.Dispose() }
    $TaskSignature = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $TaskPath -ErrorAction Stop
    if ([string]$TaskSignature.Status -cne 'Valid' -or
        [string]$TaskSignature.SignatureType -cne 'Authenticode' -or
        $null -eq $TaskSignature.SignerCertificate -or
        $TaskSignature.SignerCertificate.GetNameInfo(
            [Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) -cne 'Google LLC') {
        throw 'GOOGLE_OS_AUTHENTICODE_REQUIRED'
    }
    $TaskVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo($TaskPath)
    if ($TaskVersion.CompanyName -cne 'Google LLC' -or $TaskVersion.ProductName -cne 'Google Chrome' -or
        $TaskVersion.OriginalFilename -ine 'chrome.exe' -or
        $TaskVersion.FileVersion -notmatch '^[0-9]{1,5}(\.[0-9]{1,5}){3}$' -or
        $TaskVersion.ProductVersion -notmatch '^[0-9]{1,5}(\.[0-9]{1,5}){3}$') {
        throw 'GOOGLE_CHROME_VERSION_RESOURCE_REQUIRED'
    }
    $TaskHashAfter = (Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $TaskPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $TaskAfter = Get-Item -LiteralPath $TaskPath -Force -ErrorAction Stop
    if ($TaskHashBefore -cne $TaskHashAfter -or $TaskBefore.Length -ne $TaskAfter.Length -or
        $TaskBefore.CreationTimeUtc.Ticks -ne $TaskAfter.CreationTimeUtc.Ticks -or
        $TaskBefore.LastWriteTimeUtc.Ticks -ne $TaskAfter.LastWriteTimeUtc.Ticks -or
        ($TaskAfter.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'PROVIDER_IMAGE_BOOKENDS_CHANGED'
    }
    $TaskCertificateHash = [Security.Cryptography.SHA256]::Create()
    try {
        $TaskCertificateSHA = ([BitConverter]::ToString($TaskCertificateHash.ComputeHash(
            $TaskSignature.SignerCertificate.RawData))).Replace('-', '').ToLowerInvariant()
    } finally { $TaskCertificateHash.Dispose() }
    $TaskRecord.successful = $true
    $TaskRecord.safe_code = 'PASS'
    $TaskRecord.bytes = [long]$TaskAfter.Length
    $TaskRecord.sha256 = $TaskHashAfter
    $TaskRecord.signature_status = 'Valid'
    $TaskRecord.signature_type = 'Authenticode'
    $TaskRecord.publisher = 'Google LLC'
    $TaskRecord.certificate_sha256 = $TaskCertificateSHA
    $TaskRecord.timestamp_present = ($null -ne $TaskSignature.TimeStamperCertificate)
    $TaskRecord.company_name = 'Google LLC'
    $TaskRecord.product_name = 'Google Chrome'
    $TaskRecord.original_filename = 'chrome.exe'
    $TaskRecord.file_version = $TaskVersion.FileVersion
    $TaskRecord.product_version = $TaskVersion.ProductVersion
    $TaskRecord.machine = 34404
    $TaskRecord.optional_magic = 523
    $TaskRecord.subsystem = 2
    $TaskRecord.image_bookends_equal = $true
} catch {
    # Compare the entire message only against fixed direct-guard literals.
    # Unknown exception text, StatusMessage, paths and subjects stay private.
    $TaskRecord.successful = $false
    $TaskAllowedFailureCodes = @('OS_PROVIDER_METADATA_FAILED','FIXED_PROVIDER_PATHS_REQUIRED','REGULAR_PROVIDER_IMAGE_REQUIRED','DOS_IMAGE_REQUIRED','BOUNDED_PE_HEADER_REQUIRED','PE_IMAGE_REQUIRED','AMD64_EXE_REQUIRED','PE32PLUS_REQUIRED','WINDOWS_GUI_IMAGE_REQUIRED','GOOGLE_OS_AUTHENTICODE_REQUIRED','GOOGLE_CHROME_VERSION_RESOURCE_REQUIRED','PROVIDER_IMAGE_BOOKENDS_CHANGED')
    $TaskMessage = [string]$_.Exception.Message
    if ($TaskMessage -cin $TaskAllowedFailureCodes) {
        $TaskRecord.safe_code = $TaskMessage
    } else { $TaskRecord.safe_code = 'OS_PROVIDER_METADATA_FAILED' }
}
$TaskRaw = [Text.UTF8Encoding]::new($false).GetBytes(($TaskRecord | ConvertTo-Json -Depth 4 -Compress) + [char]10)
if ($TaskRaw.Length -gt 16384) { exit 1 }
$TaskOut = [IO.File]::Open($env:SS_CHROME_PROVIDER_OUTPUT, [IO.FileMode]::CreateNew,
                         [IO.FileAccess]::Write, [IO.FileShare]::None)
try { $TaskOut.Write($TaskRaw, 0, $TaskRaw.Length); $TaskOut.Flush($true) }
finally { $TaskOut.Dispose() }
if ($TaskRecord.successful) { exit 0 } else { exit 1 }
'''

PROVIDER_FAILURE_CODES = frozenset(["OS_PROVIDER_METADATA_FAILED","FIXED_PROVIDER_PATHS_REQUIRED","REGULAR_PROVIDER_IMAGE_REQUIRED","DOS_IMAGE_REQUIRED","BOUNDED_PE_HEADER_REQUIRED","PE_IMAGE_REQUIRED","AMD64_EXE_REQUIRED","PE32PLUS_REQUIRED","WINDOWS_GUI_IMAGE_REQUIRED","GOOGLE_OS_AUTHENTICODE_REQUIRED","GOOGLE_CHROME_VERSION_RESOURCE_REQUIRED","PROVIDER_IMAGE_BOOKENDS_CHANGED"])


def _provider_failure_code(value):
    # A nonzero original child remains a failure. Only this exact sanitized
    # child-produced schema can refine its code; all other data is unavailable.
    fixed = {'format': PROVIDER_FORMAT, 'successful': False,
        'metadata_only': True, 'chrome_image_executed': False,
        'trust_policy': 'WINDOWS_AUTHENTICODE_DEFAULTS',
        'fresh_revocation_asserted': False}
    if (type(value) is not dict or set(value) != set(fixed) | {'safe_code'}
            or not all(type(value[k]) is type(v) and value[k] == v
                       for k, v in fixed.items())
            or type(value['safe_code']) is not str
            or value['safe_code'] not in PROVIDER_FAILURE_CODES):
        return None
    return value['safe_code']


MANAGED_SAFE_CODES = frozenset(["ACTUAL_BRANDED_PROGRAM_HTML_REQUIRED","ACTUAL_COMPILED_BUILD_MANIFEST_REQUIRED","ACTUAL_COMPILED_PROGRAM_MAP_REQUIRED","ACTUAL_GOOGLE_OS_TRUST_VERSION_PE_AND_HASH_REQUIRED","ACTUAL_INSTALLED_CHROME_PIN_REQUIRED","ACTUAL_PRIOR_CLI_RECEIPT_PIN_REQUIRED","ACTUAL_REVIEWED_VENV_CONTROL_SOURCE_REQUIRED","AUTH_CONTEXT_HTTP200_REQUIRED","BOUNDED_OWNED_WINDOW_ENUMERATION_REQUIRED","BROWSER_BIRTH_REQUIRED","CANONICAL_COLD_CONTROL_PATHS_REQUIRED","CANONICAL_PRODUCTION_CHROME_REQUIRED","CANONICAL_PROGRAMFILES_REQUIRED","CLOSED_MANAGED_COLD_INPUT_REQUIRED","CLOSED_OS_PROVIDER_METADATA_REQUIRED","COLD_RESTART_CONTROL_FAILED","COLD_START_RUNTIME_MUST_BE_ABSENT","DEDICATED_BROWSER_AND_HANDLER_SOURCE_BINDING_REQUIRED","EMPTY_PROFILE_NO_QUEUED_WORK_REQUIRED","EMPTY_PROFILE_WATCH_DISABLED_REQUIRED","EXACT_CURRENT_RUNTIME_BEFORE_SHUTDOWN_REQUIRED","EXACT_REVIEWED_VENV_MODULE_ENTRY_REQUIRED","FRESH_DEDICATED_BROWSER_NAMESPACE_REQUIRED","GENUINE_DURABLE_AUTH_CONTEXT_REQUIRED","GENUINE_PRIOR_CLI_PATH_CONTRACT_REQUIRED","GENUINE_RUNTIME_READY_DEADLINE","GENUINE_SIGNED_OUT_LOCAL_SETUP_REQUIRED","GENUINE_STANDARD_PROGRAM_DIRECTORIES_REQUIRED","GENUINE_TOKENIZED_GRACEFUL_SHUTDOWN_REQUIRED","LOCAL_SETUP_HTTP200_REQUIRED","LOOPBACK_RESPONSE_BOUND","LOOPBACK_RESPONSE_LENGTH_REQUIRED","MANAGED_COLD_CONTROL_FAILED","MANAGED_COLD_INPUT_PIN_REQUIRED","MANAGED_COLD_JSON_BOUND","NEW_NORMAL_RUNTIME_INSTANCE_REQUIRED","NORMAL_APP_EXITED_BEFORE_READINESS","NOT_CONFIRMED_OWNED_PROCESS_MAY_REMAIN","NO_PRIOR_RUNTIME_ALLOWED","OBSERVED_ONLY_NOT_A_COMPLETE_CENSUS","OBSERVED_OWNED_BROWSER_DID_NOT_EXIT","ORIGINAL_APP_GRACEFULLY_STOPPED_BROWSER_NOT_CERTIFIED","ORIGINAL_APP_GRACEFUL_EXIT_ZERO_REQUIRED","ORIGINAL_APP_PROCESS_REQUIRED","ORIGINAL_OS_METADATA_CHILD_MUST_COMPLETE_ZERO","ORIGINAL_RUNTIME_BIRTH_REQUIRED","OS_PROVIDER_IMAGE_BOOKENDS_CHANGED","OWNED_BROWSER_MEMBERS_BOUND","OWNED_DATA_PRESERVED","OWNED_DEDICATED_CHROME_WINDOW_REQUIRED","OWNED_PROCESS_FAMILY_BOUND","OWNED_RUNTIME_LOOPBACK_LISTENER_REQUIRED","OWNED_WINDOW_CLOSE_REQUEST_FAILED","OWNED_WINDOW_IDENTITY_CHANGED","OWN_LISTENER_MUST_CLOSE","OWN_RUNTIME_PROCESS_MUST_EXIT","OWN_RUNTIME_RECORD_REMOVAL_REQUIRED","PREINSTALLED_PRODUCTION_CHROME_REQUIRED","PRIVATE_COLD_WORK_OUTSIDE_PROGRAM_AND_SOURCE_REQUIRED","PRODUCTION_CHROME_MUST_BE_IN_STANDARD_PROGRAMFILES","PRODUCTION_CHROME_SELECTION_AND_IMAGE_MUST_REMAIN_UNCHANGED","PROGRAM_BOOKENDS_CHANGED","PROVIDER_IMAGE_LENGTH_REQUIRED","QUIESCENT_READ_ONLY_DATABASE_CHANGED","QUIESCENT_SQLITE_IMAGE_REQUIRED","REVIEWED_CLOSED_ENVIRONMENT_REQUIRED","REVIEWED_PROVISION_CONTROL_HELPER_REQUIRED","REVIEWED_WINDOWS_PSUTIL_ROLE_REQUIRED","ROCA_STATION_PORT","RUNTIME_ACTUAL_BUILD_PORT_IDENTITY_REQUIRED","RUNTIME_BIRTH_AFTER_OWNED_APP_REQUIRED","RUNTIME_CLOSED_SCHEMA_REQUIRED","RUNTIME_PID_COMPILED_IMAGE_REQUIRED","RUNTIME_PID_MUST_BELONG_TO_ORIGINAL_APP","SAFE_RECEIPT_BOUND","SAME_DURABLE_PROFILE_MUST_SURVIVE_NORMAL_RESTART","SAME_GENUINE_CLI_PROFILE_AND_BUILD_REQUIRED","SIGN_IN_REQUIRED","SS_MANAGED_COLD_INPUT","SS_MANAGED_COLD_INPUT_SHA256","TWO_GENUINE_NORMAL_STARTS_MUST_PASS","WINDOWS_AUTHENTICODE_DEFAULTS"]) | frozenset(["OS_POWERSHELL_SYMLINK_REJECTED","OS_POWERSHELL_REPARSE_REJECTED","OS_POWERSHELL_REGULAR_FILE_REQUIRED","OS_POWERSHELL_POSITIVE_LINK_COUNT_REQUIRED","OS_POWERSHELL_EXE_READ_BOUND","OS_POWERSHELL_READ_BOOKENDS_CHANGED","OS_POWERSHELL_EXE_STRUCTURE_REQUIRED","OS_POWERSHELL_CHILD_BOOKENDS_CHANGED","OS_POWERSHELL_CANONICAL_PATH_REQUIRED","SUCCESS_REQUIRES_STOCK_OS_PROVIDER","CLOSED_STOCK_OS_PROVIDER_REQUIRED","SAFE_STOCK_OS_PROVIDER_PROJECTION_REQUIRED"]) | PROVIDER_FAILURE_CODES



# Fixed metadata only: a stage is the last ENTERED operation, not a completed
# stage, duration, native receipt or proof of the failing predicate.
CONTROL_STAGES = frozenset((
    'ENTRY', 'INPUT_DESCRIPTOR', 'CONTROL_SOURCE', 'CONTROL_PATHS',
    'CLOSED_ENVIRONMENT', 'PROFILE_HOME_DIRECTORIES', 'PROGRAMFILES_DIRECTORIES',
    'APP_CONTEXT', 'CHROME_DISCOVERY', 'CHROME_IMAGE_STAT', 'CHROME_IMAGE_READ',
    'CHROME_IMAGE_LENGTH', 'OS_POWERSHELL_PATH', 'OS_POWERSHELL_POSTCHECK', 'PROVIDER_SCRIPT_WRITE',
    'METADATA_PROCESS', 'METADATA_WAIT', 'METADATA_READ',
    'PROVIDER_IMAGE_POSTCHECK', 'PROVIDER_RECEIPT_WRITE', 'NORMAL_APP_CYCLES',
    'PROVIDER_FINAL_BOOKENDS', 'RESULT_ASSERTIONS', 'RESTORE_CONTEXT',
    'FINAL_RECEIPT'))
CONTROL_EXCEPTION_TYPES = {
    ColdRestartSmokeError: 'ColdRestartSmokeError',
    provision.FrozenCLISmokeError: 'FrozenCLISmokeError',
    OSError: 'OSError', FileNotFoundError: 'FileNotFoundError',
    PermissionError: 'PermissionError', NotADirectoryError: 'NotADirectoryError',
    FileExistsError: 'FileExistsError', TimeoutError: 'TimeoutError',
    TypeError: 'TypeError', ValueError: 'ValueError', KeyError: 'KeyError',
    AttributeError: 'AttributeError', RuntimeError: 'RuntimeError',
    ImportError: 'ImportError', ModuleNotFoundError: 'ModuleNotFoundError'}
CONTROL_HELPER_CODES = frozenset((
    'DUPLICATE_JSON_KEY', 'STRICT_JSON_REQUIRED', 'NORMAL_OWNED_PATH_REQUIRED',
    'EXPLICIT_LOCAL_ABSOLUTE_PATH_REQUIRED', 'FILE_READ_BOUND',
    'FILE_READ_BOOKEND_CHANGED'))
CONTROL_DIAGNOSTIC_FIELDS = frozenset((
    'last_entered_stage', 'exception_class', 'helper_safe_code',
    'restore_failed', 'restore_exception_class'))


def control_diagnostic(stage, error=None, restore_error=None):
    # Never inspect text/args/locals/paths or accept a name-only/subclass match.
    helper_code = None
    if type(error) is provision.FrozenCLISmokeError:
        candidate = getattr(error, 'code', None)
        if type(candidate) is str and candidate in CONTROL_HELPER_CODES:
            helper_code = candidate
    return {
        'last_entered_stage': stage if type(stage) is str and stage in CONTROL_STAGES else None,
        'exception_class': CONTROL_EXCEPTION_TYPES.get(type(error)),
        'helper_safe_code': helper_code,
        'restore_failed': restore_error is not None,
        'restore_exception_class': CONTROL_EXCEPTION_TYPES.get(type(restore_error))}


def validate_control_diagnostic(value, successful):
    require(type(value) is dict and set(value) == CONTROL_DIAGNOSTIC_FIELDS
        and type(successful) is bool and type(value['restore_failed']) is bool,
        'CLOSED_CONTROL_DIAGNOSTIC_REQUIRED')
    require((value['last_entered_stage'] is None or type(value['last_entered_stage']) is str
            and value['last_entered_stage'] in CONTROL_STAGES)
        and all(value[key] is None or type(value[key]) is str
            and value[key] in CONTROL_EXCEPTION_TYPES.values()
            for key in ('exception_class', 'restore_exception_class'))
        and (value['helper_safe_code'] is None or
            type(value['helper_safe_code']) is str and value['helper_safe_code'] in CONTROL_HELPER_CODES)
        and (value['helper_safe_code'] is None or value['exception_class'] == 'FrozenCLISmokeError')
        and (value['restore_failed'] or value['restore_exception_class'] is None),
        'ENUM_ONLY_CONTROL_DIAGNOSTIC_REQUIRED')
    require(not successful or value == control_diagnostic('FINAL_RECEIPT'),
        'SUCCESS_REQUIRES_CLEAN_FINAL_RECEIPT_DIAGNOSTIC')
    return dict(value)

# NEW CONDITIONAL PROVIDER ROLE. This is invoked only by the managed main below,
# after a fresh Root scope has admitted the OS trust and preinstalled-Chrome role.
PROVIDER_FORMAT = 'stock-and-sleeve:chrome-os-provider-metadata:v1'
PROVIDER_FIELDS = frozenset({
    'format', 'successful', 'safe_code', 'metadata_only', 'chrome_image_executed',
    'trust_policy', 'fresh_revocation_asserted', 'bytes', 'sha256',
    'signature_status', 'signature_type', 'publisher', 'certificate_sha256',
    'timestamp_present', 'company_name', 'product_name', 'original_filename',
    'file_version', 'product_version', 'machine', 'optional_magic', 'subsystem',
    'image_bookends_equal'})


def validate_provider_metadata(value, image_bytes, image_sha256):
    """Pure schema/identity check; a fixture cannot attest an OS signature."""
    require(type(value) is dict and set(value) == PROVIDER_FIELDS,
            'CLOSED_OS_PROVIDER_METADATA_REQUIRED')
    fixed = {'format': PROVIDER_FORMAT, 'successful': True, 'safe_code': 'PASS',
        'metadata_only': True, 'chrome_image_executed': False,
        'trust_policy': 'WINDOWS_AUTHENTICODE_DEFAULTS', 'fresh_revocation_asserted': False,
        'signature_status': 'Valid', 'signature_type': 'Authenticode',
        'publisher': 'Google LLC', 'company_name': 'Google LLC',
        'product_name': 'Google Chrome', 'original_filename': 'chrome.exe',
        'machine': 34404, 'optional_magic': 523, 'subsystem': 2,
        'image_bookends_equal': True}
    require(all(type(value[k]) is type(v) and value[k] == v for k, v in fixed.items())
        and type(value['bytes']) is int and 0 < value['bytes'] <= 128 * 1024 * 1024
        and value['bytes'] == image_bytes and type(image_bytes) is int
        and type(value['sha256']) is str and re.fullmatch('[a-f0-9]{64}', value['sha256'])
        and value['sha256'] == image_sha256
        and type(value['certificate_sha256']) is str
        and re.fullmatch('[a-f0-9]{64}', value['certificate_sha256'])
        and type(value['timestamp_present']) is bool
        and all(type(value[k]) is str and re.fullmatch(r'[0-9]{1,5}(?:\.[0-9]{1,5}){3}', value[k])
                for k in ('file_version', 'product_version')),
        'ACTUAL_GOOGLE_OS_TRUST_VERSION_PE_AND_HASH_REQUIRED')
    return dict(value)


def _provider_stamp(path):
    info = provision._normal(path)
    return tuple(getattr(info, key) for key in (
        'st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size',
        'st_mtime_ns', 'st_ctime_ns', 'st_birthtime_ns'))


def _production_chrome(standard_directories):
    # Use the unchanged production candidate function under the same app cwd
    # and environment. Do not skip an untrusted existing first candidate.
    from station_browser import _chrome_candidates
    candidate = next((item for item in _chrome_candidates()
                      if item and os.path.isfile(item)), None)
    require(candidate is not None, 'PREINSTALLED_PRODUCTION_CHROME_REQUIRED')
    selected = provision._lexical(candidate)
    provision._ancestors(selected.parent)
    provision._normal(selected)
    resolved = selected.resolve(strict=True)
    require(selected == resolved and resolved.name.casefold() == 'chrome.exe',
            'CANONICAL_PRODUCTION_CHROME_REQUIRED')
    roots = []
    for value in standard_directories.values():
        root = provision._lexical(value)
        provision._ancestors(root)
        require(root == root.resolve(strict=True), 'CANONICAL_PROGRAMFILES_REQUIRED')
        roots.append(root)
    require(any(resolved.is_relative_to(root) for root in roots),
            'PRODUCTION_CHROME_MUST_BE_IN_STANDARD_PROGRAMFILES')
    return resolved


def _write_private_json(path, value, bound):
    provision._ancestors(path.parent)
    raw = (json.dumps(value, sort_keys=True, separators=(',', ':'),
                      allow_nan=False) + '\n').encode('utf-8')
    require(len(raw) <= bound, 'MANAGED_COLD_JSON_BOUND')
    with path.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())



# A trusted stock OS executable is not a private work file. This reader is
# confined to the fixed PowerShell image under the SystemRoot produced by the
# source-bound parent's real GetWindowsDirectoryW/build environment. It is never
# used for Chrome, program/profile data or arbitrary caller-supplied file paths.
# The fresh managed-OS role is provenance, not a signature/ACL or alias-race proof.
OS_POWERSHELL_MAX_BYTES = 16 * 1024 * 1024
OS_POWERSHELL_ROLE = 'trusted-managed-windows-stock-powershell'
OS_POWERSHELL_FIELDS = frozenset((
    'format', 'role', 'bytes', 'sha256', 'link_count', 'multi_link_policy',
    'read_bookends_verified', 'pe_structure_checked',
    'original_child_bookends_verified', 'signature_or_acl_checked',
    'adversarial_path_trust_claim'))


def validate_stock_os_file_info(info):
    require(not provision.stat.S_ISLNK(info.st_mode), 'OS_POWERSHELL_SYMLINK_REJECTED')
    require(not getattr(info, 'st_file_attributes', 0) & 0x400,
            'OS_POWERSHELL_REPARSE_REJECTED')
    require(provision.stat.S_ISREG(info.st_mode), 'OS_POWERSHELL_REGULAR_FILE_REQUIRED')
    require(type(info.st_nlink) is int and 0 < info.st_nlink <= 0xffffffff,
            'OS_POWERSHELL_POSITIVE_LINK_COUNT_REQUIRED')
    require(type(info.st_size) is int and 64 <= info.st_size <= OS_POWERSHELL_MAX_BYTES,
            'OS_POWERSHELL_EXE_READ_BOUND')


def validate_stock_os_read_bookends(before, opened, finished, after, count):
    for info in (before, opened, finished, after):
        validate_stock_os_file_info(info)
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    common = ('st_dev', 'st_ino', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_birthtime_ns')
    # Full seven fields inside each API; the same reviewed Windows common
    # identity/birth fields cross path/descriptor APIs. Do not normalize metadata.
    require(type(count) is int and count == before.st_size
        and all(getattr(before, key) == getattr(after, key) for key in fields)
        and all(getattr(opened, key) == getattr(finished, key) for key in fields)
        and all(getattr(before, key) == getattr(info, key)
                for key in common for info in (opened, finished, after)),
        'OS_POWERSHELL_READ_BOOKENDS_CHANGED')


def validate_stock_os_exe_structure(raw):
    # Structural executable data check only. No unobserved GUI subsystem,
    # architecture, signature, publisher or authenticity requirement is invented.
    require(type(raw) is bytes and 64 <= len(raw) <= OS_POWERSHELL_MAX_BYTES
        and raw[:2] == b'MZ', 'OS_POWERSHELL_EXE_STRUCTURE_REQUIRED')
    offset = int.from_bytes(raw[0x3c:0x40], 'little')
    require(64 <= offset <= 1024 * 1024 and offset + 24 <= len(raw)
        and raw[offset:offset + 4] == b'PE\x00\x00',
        'OS_POWERSHELL_EXE_STRUCTURE_REQUIRED')
    optional_bytes = int.from_bytes(raw[offset + 20:offset + 22], 'little')
    flags = int.from_bytes(raw[offset + 22:offset + 24], 'little')
    require(optional_bytes >= 2 and offset + 24 + optional_bytes <= len(raw)
        and flags & 0x0002 and not flags & 0x2000
        and int.from_bytes(raw[offset + 24:offset + 26], 'little') in (0x10b, 0x20b),
        'OS_POWERSHELL_EXE_STRUCTURE_REQUIRED')
    return True


def validate_stock_os_child_bookends(before, after):
    require(type(before) is dict and type(after) is dict
        and set(before) == set(after) == {'bytes', 'sha256', 'path_stamp', 'link_count'}
        and before == after, 'OS_POWERSHELL_CHILD_BOOKENDS_CHANGED')


def read_stock_os_powershell(environment):
    # This is the only path admitted to the OS reader. Parent controls and pins
    # the closed environment; no alternate binary, PATH lookup or fallback exists.
    system = provision._lexical(environment['SystemRoot'])
    powershell = system / 'System32/WindowsPowerShell/v1.0/powershell.exe'
    provision._ancestors(powershell.parent)  # unchanged private directory checks
    require(system == system.resolve(strict=True)
        and powershell == powershell.resolve(strict=True),
        'OS_POWERSHELL_CANONICAL_PATH_REQUIRED')
    before = powershell.lstat()
    validate_stock_os_file_info(before)
    with powershell.open('rb') as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(OS_POWERSHELL_MAX_BYTES + 1)
        finished = os.fstat(stream.fileno())
    after = powershell.lstat()
    validate_stock_os_read_bookends(before, opened, finished, after, len(raw))
    validate_stock_os_exe_structure(raw)
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size',
              'st_mtime_ns', 'st_ctime_ns', 'st_birthtime_ns')
    pin = {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
           'path_stamp': tuple(getattr(after, key) for key in fields), 'link_count': after.st_nlink}
    return powershell, pin  # private path/stamp; only the fixed projection is exported


def stock_os_provider_projection(pin):
    return {'format': 'stock-and-sleeve:stock-os-powershell-provider:v1',
        'role': OS_POWERSHELL_ROLE, 'bytes': pin['bytes'], 'sha256': pin['sha256'],
        'link_count': pin['link_count'], 'multi_link_policy': 'positive-stable-os-role-only',
        'read_bookends_verified': True, 'pe_structure_checked': True,
        'original_child_bookends_verified': False, 'signature_or_acl_checked': False,
        'adversarial_path_trust_claim': False}


def validate_stock_os_provider(value, successful):
    require(type(successful) is bool, 'SAFE_STOCK_OS_PROVIDER_PROJECTION_REQUIRED')
    if value is None:
        require(not successful, 'SUCCESS_REQUIRES_STOCK_OS_PROVIDER')
        return None
    require(type(value) is dict and set(value) == OS_POWERSHELL_FIELDS,
            'CLOSED_STOCK_OS_PROVIDER_REQUIRED')
    fixed = {'format': 'stock-and-sleeve:stock-os-powershell-provider:v1',
        'role': OS_POWERSHELL_ROLE, 'multi_link_policy': 'positive-stable-os-role-only',
        'read_bookends_verified': True, 'pe_structure_checked': True,
        'signature_or_acl_checked': False, 'adversarial_path_trust_claim': False}
    require(all(type(value[key]) is type(expected) and value[key] == expected
                for key, expected in fixed.items())
        and type(value['bytes']) is int and 64 <= value['bytes'] <= OS_POWERSHELL_MAX_BYTES
        and type(value['sha256']) is str and re.fullmatch('[a-f0-9]{64}', value['sha256'])
        and type(value['link_count']) is int and 0 < value['link_count'] <= 0xffffffff
        and type(value['original_child_bookends_verified']) is bool
        and (not successful or value['original_child_bookends_verified']),
        'SAFE_STOCK_OS_PROVIDER_PROJECTION_REQUIRED')
    return dict(value)


def _provider_metadata(chrome, environment, control, output, report, state):
    state['last_entered_stage'] = 'CHROME_IMAGE_STAT'
    before = _provider_stamp(chrome)
    state['last_entered_stage'] = 'CHROME_IMAGE_READ'
    raw = provision._read(chrome, 128 * 1024 * 1024)
    digest = hashlib.sha256(raw).hexdigest()
    state['last_entered_stage'] = 'CHROME_IMAGE_LENGTH'
    require(len(raw) == before[4], 'PROVIDER_IMAGE_LENGTH_REQUIRED')
    del raw
    state['last_entered_stage'] = 'OS_POWERSHELL_PATH'
    powershell, os_pin = read_stock_os_powershell(environment)
    report['os_powershell_provider'] = stock_os_provider_projection(os_pin)
    state['last_entered_stage'] = 'PROVIDER_SCRIPT_WRITE'
    script = control / 'chrome-provider-metadata.ps1'
    # Fixed reviewed source, not a shell command assembled from user paths.
    with script.open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(PROVIDER_POWERSHELL)
        stream.flush()
        os.fsync(stream.fileno())
    metadata_path = control / 'chrome-provider-metadata.private.json'
    child_environment = dict(environment, SS_CHROME_PROVIDER_PATH=str(chrome),
        SS_CHROME_PROVIDER_OUTPUT=str(metadata_path))
    state['last_entered_stage'] = 'METADATA_PROCESS'
    row = {'phase': 'chrome-os-provider-metadata', 'pid_from_Popen': None,
        'wait_completed': False, 'returncode': None, 'timeout': False,
        'direct_child_kill_requested': False, 'metadata_only': True,
        'chrome_image_execution_requested': False, 'complete_process_census': False,
        'started': time.monotonic()}
    report['metadata_process'] = row
    process = subprocess.Popen([str(powershell), '-NoLogo', '-NoProfile', '-NonInteractive',
        '-File', str(script)], cwd=control.parent, env=child_environment,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        close_fds=True, creationflags=subprocess.CREATE_NO_WINDOW)
    row['pid_from_Popen'] = process.pid
    state['last_entered_stage'] = 'METADATA_WAIT'
    try:
        row['returncode'] = process.wait(timeout=90)
        row['wait_completed'] = True
    except subprocess.TimeoutExpired:
        row['timeout'] = row['direct_child_kill_requested'] = True
        process.kill()
        try:
            row['returncode'] = process.wait(timeout=10)
            row['wait_completed'] = True
        except subprocess.TimeoutExpired:
            pass
    row['finished'] = time.monotonic()
    state['last_entered_stage'] = 'OS_POWERSHELL_POSTCHECK'
    after_powershell, after_pin = read_stock_os_powershell(environment)
    require(after_powershell == powershell, 'OS_POWERSHELL_CANONICAL_PATH_REQUIRED')
    validate_stock_os_child_bookends(os_pin, after_pin)
    report['os_powershell_provider']['original_child_bookends_verified'] = True
    if row['wait_completed'] and not row['timeout'] and row['returncode'] != 0:
        # No success/schema waiver: an exact closed failure file may refine
        # the enum only after the original child has completed nonzero.
        try:
            failure_code = _provider_failure_code(
                provision._json(provision._read(metadata_path, 16384)))
        except Exception:
            failure_code = None
        if failure_code is not None:
            raise ColdRestartSmokeError(failure_code)
    require(row['wait_completed'] and not row['timeout'] and row['returncode'] == 0,
            'ORIGINAL_OS_METADATA_CHILD_MUST_COMPLETE_ZERO')
    state['last_entered_stage'] = 'METADATA_READ'
    metadata = validate_provider_metadata(
        provision._json(provision._read(metadata_path, 16384)), before[4], digest)
    state['last_entered_stage'] = 'PROVIDER_IMAGE_POSTCHECK'
    require(_provider_stamp(chrome) == before
        and hashlib.sha256(provision._read(chrome, 128 * 1024 * 1024)).hexdigest() == digest,
        'OS_PROVIDER_IMAGE_BOOKENDS_CHANGED')
    state['last_entered_stage'] = 'PROVIDER_RECEIPT_WRITE'
    _write_private_json(output / 'chrome-provider.json', metadata, 16384)
    report['provider'] = metadata
    return digest, before


def managed_main():
    # The outer -I -S controller launches this reviewed venv -B -m entry from
    # ROOT. No source is injected into the compiled app or added to sys.path.
    report = {'format': 'stock-and-sleeve:managed-normal-cold-control:v1',
        'successful': False, 'safe_code': 'MANAGED_COLD_CONTROL_FAILED',
        'metadata_process': None, 'provider': None, 'normal': None, 'diagnostic': None,
        'os_powershell_provider': None,
        'complete_process_census': False, 'owned_work_preserved': True,
        'private_URL_token_or_payload_exported': False}
    output = None
    state = {'last_entered_stage': 'ENTRY'}
    previous_cwd, previous_environment = Path.cwd(), dict(os.environ)
    try:
        require(sys.platform == 'win32' and os.name == 'nt'
            and sys.implementation.name == 'cpython'
            and sys.version_info[:3] == (3, 14, 10)
            and ctypes.sizeof(ctypes.c_void_p) == 8
            and len(sys.argv) == 1 and not sys.flags.isolated
            and sys.flags.dont_write_bytecode and sys.flags.no_user_site,
            'EXACT_REVIEWED_VENV_MODULE_ENTRY_REQUIRED')
        state['last_entered_stage'] = 'INPUT_DESCRIPTOR'
        descriptor = provision._lexical(os.environ['SS_MANAGED_COLD_INPUT'])
        provision._ancestors(descriptor.parent)
        input_raw = provision._read(descriptor, 512 * 1024)
        require(hashlib.sha256(input_raw).hexdigest()
            == os.environ['SS_MANAGED_COLD_INPUT_SHA256'], 'MANAGED_COLD_INPUT_PIN_REQUIRED')
        data = provision._json(input_raw)
        keys = {'format', 'program_directory', 'program_hashes', 'build_id', 'profile_path',
            'cli_receipt_path', 'cli_receipt_sha256', 'closed_environment',
            'standard_program_directories', 'project_root', 'interpreter',
            'output_directory', 'control_source_sha256'}
        require(type(data) is dict and set(data) == keys
            and data['format'] == 'stock-and-sleeve:managed-normal-cold-input:v1',
            'CLOSED_MANAGED_COLD_INPUT_REQUIRED')
        state['last_entered_stage'] = 'CONTROL_SOURCE'
        project = provision._lexical(data['project_root'])
        provision._ancestors(project)
        module = Path(__file__).resolve(strict=True)
        require(project == project.resolve(strict=True) and Path.cwd() == project
            and module == project / 'tools/windows_cold_restart_smoke.py'
            and Path(provision.__file__).resolve(strict=True)
                == project / 'tools/windows_frozen_cli_smoke.py'
            and sys.path and Path(sys.path[0]).resolve(strict=True) == project
            and '' not in sys.path
            and Path(sys.executable).resolve(strict=True)
                == provision._lexical(data['interpreter']).resolve(strict=True)
            and hashlib.sha256(provision._read(module, 128 * 1024)).hexdigest()
                == data['control_source_sha256'],
            'ACTUAL_REVIEWED_VENV_CONTROL_SOURCE_REQUIRED')
        state['last_entered_stage'] = 'CONTROL_PATHS'
        profile = provision._lexical(data['profile_path'])
        program = provision._lexical(data['program_directory'])
        candidate_output = provision._lexical(data['output_directory'])
        for directory in (profile, program, candidate_output):
            provision._ancestors(directory)
            require(directory == directory.resolve(strict=True), 'CANONICAL_COLD_CONTROL_PATHS_REQUIRED')
        control = descriptor.parent
        require(not control.is_relative_to(project) and not control.is_relative_to(program)
            and not candidate_output.is_relative_to(project) and not candidate_output.is_relative_to(program)
            and control != candidate_output and not profile.is_relative_to(program),
            'PRIVATE_COLD_WORK_OUTSIDE_PROGRAM_AND_SOURCE_REQUIRED')
        output = candidate_output
        state['last_entered_stage'] = 'CLOSED_ENVIRONMENT'
        require(type(data['closed_environment']) is dict
            and set(data['closed_environment']) == provision.ENV_KEYS,
            'REVIEWED_CLOSED_ENVIRONMENT_REQUIRED')
        environment = dict(data['closed_environment'])
        state['last_entered_stage'] = 'PROFILE_HOME_DIRECTORIES'
        for key, value in {'USERPROFILE': profile.parent / 'home',
                'HOME': profile.parent / 'home',
                'APPDATA': profile.parent / 'home/AppData/Roaming',
                'LOCALAPPDATA': profile.parent / 'home/AppData/Local',
                'TEMP': profile.parent / 'tmp', 'TMP': profile.parent / 'tmp'}.items():
            provision._ancestors(value)
            environment[key] = str(value)
        state['last_entered_stage'] = 'PROGRAMFILES_DIRECTORIES'
        directories = data['standard_program_directories']
        require(type(directories) is dict
            and set(directories) == {'PROGRAMFILES', 'PROGRAMFILES(X86)'},
            'GENUINE_STANDARD_PROGRAM_DIRECTORIES_REQUIRED')
        for key, value in directories.items():
            path = provision._lexical(value)
            provision._ancestors(path)
            require(path == path.resolve(strict=True), 'CANONICAL_PROGRAMFILES_REQUIRED')
            environment[key] = str(path)
        environment['ROCA_DATA_HOME'] = str(profile)
        # Match the actual app context before calling its discovery function.
        # The advisory port added by run_cold_restart_smoke is not a discovery input.
        state['last_entered_stage'] = 'APP_CONTEXT'
        os.chdir(profile.parent)
        os.environ.clear()
        os.environ.update(environment)
        state['last_entered_stage'] = 'CHROME_DISCOVERY'
        chrome = _production_chrome(directories)
        chrome_sha, stamp = _provider_metadata(chrome, environment, control, output, report, state)
        state['last_entered_stage'] = 'NORMAL_APP_CYCLES'
        normal = run_cold_restart_smoke(program / 'StockAndSleeve.exe',
            data['program_hashes'], data['build_id'], profile, data['cli_receipt_path'],
            data['cli_receipt_sha256'], chrome, chrome_sha,
            data['closed_environment'], directories)
        report['normal'] = normal
        state['last_entered_stage'] = 'PROVIDER_FINAL_BOOKENDS'
        require(_production_chrome(directories) == chrome
            and _provider_stamp(chrome) == stamp
            and hashlib.sha256(provision._read(chrome, 128 * 1024 * 1024)).hexdigest() == chrome_sha,
            'PRODUCTION_CHROME_SELECTION_AND_IMAGE_MUST_REMAIN_UNCHANGED')
        state['last_entered_stage'] = 'RESULT_ASSERTIONS'
        require(normal.get('successful') is True and normal.get('normal_starts_requested') == 2
            and len(normal.get('cycles', [])) == 2
            and all(row.get('successful') is True for row in normal['cycles']),
            'TWO_GENUINE_NORMAL_STARTS_MUST_PASS')
        report.update(successful=True, safe_code='PASS')
    except BaseException as error:
        report['diagnostic'] = control_diagnostic(state['last_entered_stage'], error)
        if type(error) is ColdRestartSmokeError:
            if type(error.code) is str and error.code in MANAGED_SAFE_CODES:
                report['safe_code'] = error.code
            if type(error.receipt) is dict and error.receipt:
                report['normal'] = error.receipt
        # Never stringify/serialize generic exceptions, their args or locals.
    finally:
        state['last_entered_stage'] = 'RESTORE_CONTEXT'
        try:
            os.chdir(previous_cwd)
            os.environ.clear()
            os.environ.update(previous_environment)
        except BaseException as restore_error:
            report['successful'] = False
            if report['diagnostic'] is None:
                report['safe_code'] = 'MANAGED_COLD_CONTROL_FAILED'
                report['diagnostic'] = control_diagnostic('RESTORE_CONTEXT', restore_error, restore_error)
            else:
                # Retain the primary stage/class/code if restoration also fails.
                report['diagnostic']['restore_failed'] = True
                report['diagnostic']['restore_exception_class'] = CONTROL_EXCEPTION_TYPES.get(type(restore_error))
    if report['diagnostic'] is None:
        report['diagnostic'] = control_diagnostic('FINAL_RECEIPT')
    if output is not None:
        try:
            _write_private_json(output / 'normal-cold-control.json', report, 32768)
        except BaseException:
            report['successful'] = False
    print(json.dumps({'successful': report['successful'],
        'safe_code': report['safe_code']}, sort_keys=True))
    return 0 if report['successful'] else 1


if __name__ == '__main__':
    raise SystemExit(managed_main())
