"""Held exact native6 sibling; one real driver, source-only until fresh Root scope."""
import hashlib
import importlib
import io
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys
import threading
import time
import unittest
from types import ModuleType, TracebackType
ROOT = Path(__file__).resolve().parents[1]
TOOLS, RUNROOT = ROOT / 'tools', ROOT.parent
PACKAGES, EVIDENCE = RUNROOT / 'packages', RUNROOT / 'evidence'
INSTALLED_SHA = '4cf1ea2652049a7d5e6ff30141c1413813c076093ce30a7b4f38de5e85249d96'
HELPER_SHA = 'c03d94b8373c6d28fc12034d5b521311ead86adc0524fd0aaa79c8033aacf5a9'
STABLE = ('st_dev','st_ino','st_mode','st_nlink','st_uid','st_gid','st_size','st_mtime_ns','st_ctime_ns')
CLOCK = time.perf_counter
BEGAN = CLOCK()
EXPECTED_IDS = (
    "tools.test_cloud_races.CloudRaceAcceptance.test_reverse_account_responses_cannot_correct_the_wrong_customer",
    "tools.test_cloud_races.CloudRaceAcceptance.test_old_account_error_cannot_sign_out_the_newer_selection",
    "tools.test_cloud_races.CloudRaceAcceptance.test_reverse_search_results_keep_the_latest_query",
    "tools.test_cloud_races.CloudRaceAcceptance.test_logout_immediately_hides_balances_and_discards_old_store_responses",
    "tools.test_cloud_races.CloudRaceAcceptance.test_selection_clears_old_balance_before_outage_response",
    "tools.test_cloud_races.CloudRaceAcceptance.test_latest_cancel_settled_before_old_verify_refreshes_pending_once",
)
HTTP_CASES = frozenset(EXPECTED_IDS)
ACTIVE_CONTEXT = []
REPORTS = frozenset(('auth-native6-summary.json','auth-native6-cases.json','auth-native6-source-before.json',
    'auth-native6-source-after.json','auth-native6-foundation.json','auth-native6-mappings.json',
    'auth-native6-driver.json','auth-native6-network.json','auth-native6-test-log.json'))
class Failure(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)
def require(value, code):
    if not value:raise Failure(code)
def save(name, value):
    require(name in REPORTS, 'AUTH6_FIXED_REPORT')
    raw = json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False).encode('ascii')
    require(len(raw) <= 4*1024*1024, 'AUTH6_REPORT_BOUND')
    with (EVIDENCE/name).open('xb') as stream:stream.write(raw)
def load_helper():
    path = TOOLS / 'desktop_label_browser_platform_runtime.py'
    require(not any(p.is_symlink() for p in (path,*path.parents)), 'AUTH6_HELPER_LINK')
    before = path.stat();raw = path.read_bytes();after = path.stat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_mode & 0o222 == 0
        and len(raw) == 99381 and hashlib.sha256(raw).hexdigest() == HELPER_SHA
        and all(getattr(before,key)==getattr(after,key) for key in STABLE), 'AUTH6_VERIFIED_RAW_HELPER')
    module = ModuleType('_auth6_runtime_helpers');module.__file__ = str(path);module.__package__ = ''
    sys.modules[module.__name__] = module
    exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),module.__dict__)
    return module



SDK_FILES = (
    ("playwright/_impl/_driver.py", 1913, "08f148815c415f3049f2a21cf306bb9daa53169d41c47c155509542d5f7d5249"),
    ("playwright/_impl/connection.py", 19778, "5f61761be7383c15095fe27c200c71d018589c47cc88a36d28160d160d90845b"),
    ("playwright/_impl/out_of_process.py", 3689, "28c53a415cec6c0b7bacfb3ce2c9a4010aaafb5cfb95c4945741442dae074661"),
    ("playwright/_impl/transport.py", 7687, "3ca0214b2a7bce4b73f4f6757ce94c28289055ec3477f492b40a944c3fc50e58"),
    ("playwright/sync_api/__init__.py", 8122, "9924ede8c3dbdd5abf5254b967897e283cc19256d1a54cd1aa13d5f2f4f2d6d5"),
    ("playwright/sync_api/_context_manager.py", 5158, "4e6015e45c3815d98d5bfff77bfb92812463cfe28ce25d81a5852174b7a31bdb"),
)


def custody(r, controls, control_pin):
    inputs, _ = r.pinned_json(TOOLS / 'auth_native6_inputs.json')
    require(set(inputs) == {'format', 'sources'} and inputs['format'] == 'stock-and-sleeve:auth-native6-inputs:v1'
        and type(inputs['sources']) is list and len(inputs['sources']) == 120, 'MANUAL36_INPUTS115')
    expected, folded, pins = {}, set(), []
    for row in inputs['sources'] + controls['files']:
        require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'}, 'MANUAL36_PIN_ROW')
        name = row['path']
        require(type(name) is str and 0 < len(name) <= 512 and not Path(name).is_absolute()
            and '\\' not in name and ':' not in name and all(p not in ('', '.', '..') for p in name.split('/'))
            and not name.lower().endswith(('.pth', '.pyc', '.pyo', '.egg-link'))
            and '__pycache__' not in name.split('/') and Path(name).name not in ('sitecustomize.py', 'usercustomize.py'), 'MANUAL36_CANONICAL_SOURCE')
        if name in expected:
            require(expected[name] == row, 'MANUAL36_CONFLICTING_SOURCE_CONTROL_PIN')
            continue
        require(name.casefold() not in folded and type(row['bytes']) is int and row['bytes'] >= 0
            and re.fullmatch(r'[a-f0-9]{64}', row['sha256']), 'MANUAL36_UNIQUE_TYPED_PIN')
        expected[name] = row
        folded.add(name.casefold())
    expected['tools/auth_native6_controls.json'] = {'path': 'tools/auth_native6_controls.json',
        'sha256': control_pin['sha256'], 'bytes': control_pin['bytes']}
    manifest, manifest_pin = r.pinned_json(TOOLS / 'desktop_label_platform_host_source.json',
        os.environ['SS_AUTH6_STATIC_MANIFEST_SHA256'])
    require(set(manifest) == {'format', 'selected_source_count', 'staged_alias', 'files'}
        and manifest['format'] == 'stock-and-sleeve:auth-native6-static-source:v1'
        and manifest['selected_source_count'] == 120 and len(manifest['files']) == 14
        and manifest['staged_alias'] == 'tools/desktop_label_platform_host_source.json', 'AUTH6_STATIC_PROFILE')
    expected['tools/desktop_label_platform_host_source.json'] = {'path': 'tools/desktop_label_platform_host_source.json',
        'bytes': manifest_pin['bytes'], 'sha256': manifest_pin['sha256']}
    manifest_expected = {row['path']: row for row in controls['files']}
    manifest_expected['tools/auth_native6_controls.json'] = expected['tools/auth_native6_controls.json']
    manifest_expected['tools/test_cloud_races.py'] = expected['tools/test_cloud_races.py']
    require(len(manifest_expected) == 14 and {row['path']: row for row in manifest['files']} == manifest_expected,
        'AUTH6_EXACT_FOURTEEN_PROFILE_ROWS')
    actual_names, actual_dirs, entry_count = set(), set(), 0
    expected_dirs = {parent.as_posix() for name in expected for parent in Path(name).parents if parent != Path('.')}
    for path in ROOT.rglob('*'):
        entry_count += 1
        require(entry_count <= 2048, 'MANUAL36_SOURCE_ENTRY_BOUND')
        info = path.lstat()
        require(not path.is_symlink() and info.st_uid == os.geteuid(), 'MANUAL36_SOURCE_OWNERSHIP')
        name = path.relative_to(ROOT).as_posix()
        if stat.S_ISDIR(info.st_mode):
            require(name in expected_dirs, 'MANUAL36_UNDECLARED_SOURCE_DIRECTORY')
            actual_dirs.add(name)
        else:
            require(stat.S_ISREG(info.st_mode) and name in expected, 'MANUAL36_UNDECLARED_SOURCE_FILE')
            actual_names.add(name)
            pin = r.pin_file(path, 4 * 1024 * 1024)
            require(pin['bytes'] == expected[name]['bytes'] and pin['sha256'] == expected[name]['sha256'], 'MANUAL36_SOURCE_BYTES')
            pins.append(pin)
    require(actual_names == set(expected) and actual_dirs == expected_dirs, 'MANUAL36_EXACT_SOURCE_NAMESPACE')
    installed_pin, package_pins = r.verify_python_payload({'installed_files_sha256': INSTALLED_SHA})
    return {'source_inputs': 120, 'source_files': sorted(pins, key=lambda row: row['path']),
        'installed_ledger': installed_pin, 'package_files': sorted(package_pins, key=lambda row: row['path']), 'distributions': 18, 'regular_package_files': 1202}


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


def diagnostic_source_paths(custody_before):
    # Custody has already checked this exact closed source namespace. Match
    # co_filename literally: no resolution, file access or unknown path export.
    prefix = str(ROOT) + '/'
    result = {}
    for row in custody_before['source_files']:
        name = row['path']
        if type(name) is str and name.startswith(prefix):
            relative = name[len(prefix):]
            if relative.endswith('.py'):
                result[name] = relative
    return result


class Result(unittest.TextTestResult):
    def __init__(self, *args, diagnostic_paths, **kwargs):
        super().__init__(*args, **kwargs)
        self.records, self.active, self.events, self.extra_events = [], {}, [], []
        self.diagnostic_paths = diagnostic_paths
        self.error_diagnostics, self.diagnostic_errors = [], []

    def actual_counts(self):
        return {'run': self.testsRun, 'failures': len(self.failures), 'errors': len(self.errors),
            'skips': len(self.skipped), 'expected_failures': len(self.expectedFailures),
            'unexpected_successes': len(self.unexpectedSuccesses)}
    def diagnostic_failure(self, code):
        if code not in self.diagnostic_errors:
            self.diagnostic_errors.append(code)

    def sdk_error_diagnostic(self, error):
        # Exact original SDK classes only; property text is transient and private.
        # No Locator.count/evaluate/DOM query or extra protocol operation is used.
        module = sys.modules.get('playwright._impl._errors')
        if type(module) is not ModuleType:
            return None
        classes = {name: module.__dict__.get(name) for name in ('Error','TimeoutError','TargetClosedError')}
        if error[0] not in classes.values():
            return None
        if type(error[1]) is not error[0]:
            self.diagnostic_failure('AUTH6_SDK_ERROR_IDENTITY')
            return None
        message = error[1].message
        if type(message) is not str or len(message) > 16384:
            self.diagnostic_failure('AUTH6_SDK_ERROR_TEXT_BOUND_OR_TYPE')
            return None
        raw = message.encode('utf-8', errors='strict')
        if len(raw) > 65536:
            self.diagnostic_failure('AUTH6_SDK_ERROR_UTF8_BOUND')
            return None
        category = ('TIMEOUT' if error[0] is classes['TimeoutError'] else
                    'TARGET_CLOSED' if error[0] is classes['TargetClosedError'] else
                    'STRICT_MODE_VIOLATION' if re.match(
                        r'\A(?:[A-Za-z][A-Za-z0-9_.]{0,95}: )?(?:Error: )?strict mode violation:',
                        message) is not None else 'UNKNOWN_SDK_ERROR')
        count = None
        if category == 'STRICT_MODE_VIOLATION':
            match = re.match(r'\A(?:[A-Za-z][A-Za-z0-9_.]{0,95}: )?(?:Error: )?strict mode violation:'
                             r'[^\n]{0,2048}?\bresolved to ([1-9][0-9]{0,5}) elements:(?:\n|\Z)', message)
            if match is not None and 1 <= int(match.group(1)) <= 128:
                count = int(match.group(1))
            else:
                self.diagnostic_failure('AUTH6_SDK_STRICT_MATCH_COUNT_UNKNOWN_OR_BOUND')
        if category == 'UNKNOWN_SDK_ERROR':
            self.diagnostic_failure('AUTH6_SDK_ERROR_CATEGORY_UNKNOWN')
        return {'category_literal': category, 'characters': len(message), 'utf8_bytes': len(raw),
                'sha256': hashlib.sha256(raw).hexdigest(), 'strict_locator_match_count': count,
                'match_count_origin': 'SDK_ERROR_MESSAGE' if count is not None else None,
                'extra_sdk_query': False}

    def error_diagnostic(self, test, error, outcome):
        # Metadata collection cannot abort or replace the real result callback.
        # Only the exact SDK Error.message branch below inspects transient bounded text; never args/locals/DOM.
        try:
            if len(self.error_diagnostics) >= 128:
                self.diagnostic_failure('AUTH6_DIAGNOSTIC_RECORD_BOUND')
                return
            record = self.active.get(id(test))
            if record is None or record['id'] not in EXPECTED_IDS or outcome not in ('ERROR', 'FAILURE', 'SUBTEST_FAILURE', 'NATIVE_POSTFLIGHT_FAILURE'):
                self.diagnostic_failure('AUTH6_DIAGNOSTIC_PARENT_IDENTITY')
                return
            event_index = len(self.events) - 1
            if event_index < 0 or self.events[event_index]['id'] != record['id'] or self.events[event_index]['event'] != outcome:
                self.diagnostic_failure('AUTH6_DIAGNOSTIC_EVENT_IDENTITY')
                return
            if type(error) is not tuple or len(error) != 3 or not isinstance(error[0], type):
                self.diagnostic_failure('AUTH6_DIAGNOSTIC_ERROR_TUPLE')
                return
            exception_type = type.__getattribute__(error[0], '__name__')
            if type(exception_type) is not str or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,63}', exception_type) is None:
                self.diagnostic_failure('AUTH6_DIAGNOSTIC_EXCEPTION_IDENTIFIER')
                return
            frames, omitted, walked = [], 0, 0
            node = error[2]
            while node is not None:
                if type(node) is not TracebackType or walked >= 64:
                    self.diagnostic_failure('AUTH6_DIAGNOSTIC_TRACEBACK_BOUND_OR_TYPE')
                    return
                walked += 1
                code = node.tb_frame.f_code
                relative = self.diagnostic_paths.get(code.co_filename)
                if relative is None:
                    omitted += 1
                else:
                    function = code.co_name
                    if (len(frames) >= 16 or type(relative) is not str
                            or re.fullmatch(r'[A-Za-z0-9_./-]{1,128}', relative) is None
                            or type(function) is not str
                            or (re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,127}', function) is None
                                and function not in ('<module>', '<lambda>', '<listcomp>', '<dictcomp>', '<setcomp>', '<genexpr>'))
                            or type(node.tb_lineno) is not int or not 1 <= node.tb_lineno <= 1000000000):
                        self.diagnostic_failure('AUTH6_DIAGNOSTIC_PROJECT_FRAME_BOUND_OR_IDENTIFIER')
                        return
                    frames.append({'file': relative, 'line': node.tb_lineno, 'function': function})
                node = node.tb_next
            entry = {'parent_id': record['id'], 'event': outcome, 'event_index': event_index,
                'exception_type': exception_type, 'project_frames': frames,
                'nonproject_frames_omitted': omitted, 'traceback_nodes': walked}
            sdk = self.sdk_error_diagnostic(error)
            if sdk is not None:
                entry['sdk_error_diagnostic'] = sdk
            candidate = self.error_diagnostics + [entry]
            raw = json.dumps(candidate, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')
            if len(raw) > 1024 * 1024:
                self.diagnostic_failure('AUTH6_DIAGNOSTIC_JSON_BOUND')
                return
            self.error_diagnostics.append(entry)
        except BaseException:
            self.diagnostic_failure('AUTH6_DIAGNOSTIC_METADATA_FAILURE')


    def event(self, test, outcome):
        require(len(self.events) < 20000, 'MANUAL36_EVENT_BOUND')
        entry = {'id': test.id(), 'event': outcome, 'at': CLOCK()}
        record = self.active.get(id(test))
        if record is None:
            self.extra_events.append(entry)
        elif outcome not in ('START', 'STOP', 'SUBTEST_PASS'):
            record['outcomes'].append(outcome)
        self.events.append(entry)

    def startTest(self, test):
        require(CLOCK() - BEGAN < 900, 'MANUAL36_CASE_DEADLINE')
        record = {'id': test.id(), 'start': CLOCK(), 'stop': None, 'elapsed': None, 'outcomes': []}
        self.records.append(record)
        self.active[id(test)] = record
        self.event(test, 'START')
        if ACTIVE_CONTEXT:
            ACTIVE_CONTEXT[0].begin(test)
        super().startTest(test)

    def stopTest(self, test):
        record = self.active.get(id(test))
        if record is not None:
            record['stop'] = CLOCK()
            record['elapsed'] = record['stop'] - record['start']
        self.event(test, 'STOP')
        if ACTIVE_CONTEXT:
            try:
                ACTIVE_CONTEXT[0].end(test)
            except BaseException as error:
                self.event(test, 'NATIVE_POSTFLIGHT_FAILURE')
                self.error_diagnostic(test, (type(error), error, error.__traceback__), 'NATIVE_POSTFLIGHT_FAILURE')
                raise
        super().stopTest(test)
        self.active.pop(id(test), None)

    def addSuccess(self, test):
        self.event(test, 'PASS')
        super().addSuccess(test)

    def addFailure(self, test, error):
        self.event(test, 'FAILURE')
        super().addFailure(test, error)
        self.error_diagnostic(test, error, 'FAILURE')

    def addError(self, test, error):
        self.event(test, 'ERROR')
        super().addError(test, error)
        self.error_diagnostic(test, error, 'ERROR')

    def addSkip(self, test, reason):
        self.event(test, 'SKIP')
        super().addSkip(test, reason)

    def addExpectedFailure(self, test, error):
        self.event(test, 'EXPECTED_FAILURE')
        super().addExpectedFailure(test, error)

    def addUnexpectedSuccess(self, test):
        self.event(test, 'UNEXPECTED_SUCCESS')
        super().addUnexpectedSuccess(test)

    def addSubTest(self, test, subtest, error):
        self.event(test, 'SUBTEST_PASS' if error is None else 'SUBTEST_FAILURE')
        super().addSubTest(test, subtest, error)
        if error is not None:
            self.error_diagnostic(test, error, 'SUBTEST_FAILURE')



def flatten(suite):
    result = []
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            result.extend(flatten(item))
        else:
            require(isinstance(item, unittest.TestCase), 'MANUAL36_NONCASE_LOADER_RESULT')
            result.append(item)
    return result


class Network:
    """Six owned HTTP fixtures, one exact urllib3 probe and one asyncio wakeup pair."""
    def __init__(self, role):
        import socket
        self.socket, self.role = socket, role
        self.case, self.endpoint, self.binding, self.probing = None, None, None, False
        self.probe_socket, self.creations, self.binds = None, 0, 0
        self.denials, self.events = [], []
        self.main_thread = threading.get_ident()
        self.budget = 0
        self.reverse_lookups = 0
        self.unix_sockets = []
        self.asyncio_pair, self.asyncio_receipt = None, None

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
        if event == 'socket.__new__' and self.asyncio_wakeup_context():
            if (len(args) == 4 and isinstance(args[0], s.SocketType) and args[1] == s.AF_UNIX
                    and args[2] == s.SOCK_STREAM and args[3] == 0 and len(self.unix_sockets) < 4):
                self.unix_sockets.append(args[0])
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
        if event in ('os.system', 'os.exec', 'os.posix_spawn', 'os.fork',
                'os.forkpty', 'pty.spawn', 'socket.__new__', 'socket.bind', 'socket.connect',
                'socket.getaddrinfo', 'socket.gethostbyname', 'socket.gethostbyaddr',
                'socket.getnameinfo', 'socket.sendto', 'socket.sendmsg'):
            self.deny(event)

    def asyncio_wakeup_context(self):
        module = sys.modules.get('asyncio.selector_events')
        expected = getattr(getattr(module, 'BaseSelectorEventLoop', None), '_make_self_pipe', None)
        frame = sys._getframe(1)
        try:
            for _ in range(16):
                if frame is None:break
                if (threading.get_ident() == self.main_thread and module is not None
                        and frame.f_globals is module.__dict__
                        and frame.f_code is getattr(expected, '__code__', None)
                        and Path(module.__file__).resolve(strict=True).is_relative_to(Path(sys.base_prefix))):
                    return True
                frame = frame.f_back
        finally:del frame
        return False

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
            require(guard.role == 'root' and guard.case == EXPECTED_IDS[-1] and guard.endpoint
                and value.scheme == 'http' and value.hostname == '127.0.0.1' and value.port == guard.endpoint[1]
                and value.username is None and value.password is None and not value.query and not value.fragment
                and session.trust_env is False
                and ((request.method == 'GET' and value.path == '/api/cloud/auth-context'
                      and request.body is None)
                     or (request.method == 'POST' and value.path == '/api/manual-items/register'
                         and isinstance(request.body, (str, bytes)) and len(request.body) <= 16384)),
                'AUTH6_EXACT_PYTHON_MANUAL_REGISTER')
            return original_send(session, request, **kwargs)
        socketserver.TCPServer.server_bind = bound
        requests.sessions.Session.send = sent

    def begin(self, case):
        require(self.case is None and case in HTTP_CASES, 'AUTH6_EXACT_CASE_BEGIN')
        self.case, self.endpoint, self.budget, self.reverse_lookups = case, None, 0, 0

    def end(self, case):
        require(self.case == case and self.endpoint is not None, 'AUTH6_EXACT_CASE_END')
        self.case, self.endpoint = None, None

    def bind_asyncio(self, manager):
        pair = (manager._loop._ssock, manager._loop._csock)
        require(self.asyncio_pair is None and pair[0] is not pair[1]
            and 2 <= len(self.unix_sockets) <= 4
            and all(item.family == self.socket.AF_UNIX and item.type == self.socket.SOCK_STREAM
                and item.fileno() >= 0 and any(item is observed for observed in self.unix_sockets) for item in pair)
            and all(item.fileno() == -1 or any(item is actual for actual in pair) for item in self.unix_sockets),
            'AUTH6_REAL_MANAGER_ASYNCIO_PAIR')
        self.asyncio_pair = pair
        facts = []
        for item in pair:
            info = os.fstat(item.fileno())
            require(stat.S_ISSOCK(info.st_mode), 'AUTH6_ACTUAL_WAKEUP_SOCKET_FD')
            facts.append({'fd':item.fileno(),'device':info.st_dev,'inode':info.st_ino,
                          'family':int(item.family),'type':int(item.type)})
        self.asyncio_receipt = {'actual_pair':facts,'creation_audit_objects':len(self.unix_sockets),
                               'source':'original_manager_loop_after_unmodified_start'}

    def finish(self):
        require(self.case is None and not self.denials and self.asyncio_pair is not None
            and len(self.asyncio_pair) == 2 and 2 <= len(self.unix_sockets) <= 4
            and all(item.fileno() == -1 for item in self.unix_sockets + list(self.asyncio_pair)),
            'AUTH6_LOOPBACK_AND_ASYNCIO_CLEANUP')
        return {'successful': True, 'events': self.events, 'denials': self.denials,
                'asyncio_wakeup_sockets': 2, 'asyncio_wakeup_sockets_closed': True,
                'asyncio_pair_receipt':self.asyncio_receipt,
                'Python_provider_or_external_http': False}



class ManagerObserver:
    def __init__(self, module, guard, network):
        from playwright.sync_api import Browser, sync_playwright
        from playwright.sync_api._context_manager import PlaywrightContextManager
        self.module, self.guard, self.manager, self.network = module, guard, None, network
        self.original_factory, self.manager_class = sync_playwright, PlaywrightContextManager
        self.thread, self.factories, self.starts, self.bound = threading.get_ident(), 0, 0, False
        self.returned_original, self.original_exception_type = False, None
        self.browser_class, self.browser, self.original_close = Browser, None, None
        self.close_observer, self.close_context, self._close_guard_error = None, None, None
        self.close_calls, self.close_original_returned, self.close_guard_returned = 0, False, False
        self.close_original_exception_type, self.close_guard_exception_type = None, None
        self.close_patch_restored, self.stop_completion_verified = False, False
        self.live_browser_bookends_complete, self.live_bookends_at_close = False, False
        self.setup_code = module.CloudRaceAcceptance.setUpClass.__func__.__code__
        self.teardown_code = module.CloudRaceAcceptance.tearDownClass.__func__.__code__
        require(module.sync_playwright is sync_playwright, 'AUTH6_ORIGINAL_FACTORY')
        owner = self
        def factory():
            require(threading.get_ident() == owner.thread and owner.factories == 0
                and sys._getframe(1).f_code is owner.setup_code, 'AUTH6_ONE_FACTORY_IN_REAL_CLASS_SETUP')
            owner.factories += 1
            manager = owner.original_factory()
            require(type(manager) is owner.manager_class and 'start' not in manager.__dict__,
                    'AUTH6_REAL_UNMODIFIED_MANAGER')
            owner.manager = manager
            original = manager.start
            require(original.__self__ is manager and original.__func__ is owner.manager_class.start,
                    'AUTH6_ORIGINAL_BOUND_START')
            def start():
                require(threading.get_ident() == owner.thread and owner.starts == 0
                    and sys._getframe(1).f_code is owner.setup_code, 'AUTH6_ONE_START_IN_REAL_CLASS_SETUP')
                owner.starts += 1
                try:returned = original()
                except BaseException as error:
                    owner.original_exception_type = type(error).__name__
                    raise
                # The unmodified SDK completed its initialize handshake. Bind at
                # precisely the existing UI guard point, before returning to launch.
                require(returned is manager._playwright and returned._impl_obj is manager._client._playwright.result()
                    and returned.stop.__self__ is manager
                    and returned.stop.__func__ is owner.manager_class.__exit__, 'AUTH6_ORIGINAL_START_RETURN')
                owner.returned_original = True
                owner.network.bind_asyncio(manager)
                owner.guard.bind(manager)
                owner.bound = True
                return returned
            manager.start = start
            return manager
        self.factory = factory
        # Constructor performs no action after installing the one patch.
        module.sync_playwright = factory

    def bind_browser(self, context):
        browser = self.module.CloudRaceAcceptance.browser
        require(threading.get_ident() == self.thread and self.bound and self.browser is None
            and type(browser) is self.browser_class and 'close' not in browser.__dict__,
            'AUTH6_ONE_ORIGINAL_BROWSER_CLOSE_BINDING')
        original = browser.close
        require(original.__self__ is browser and original.__func__ is self.browser_class.close,
                'AUTH6_ORIGINAL_BOUND_BROWSER_CLOSE')
        self.browser, self.original_close, self.close_context = browser, original, context
        owner = self
        def close():
            require(threading.get_ident() == owner.thread and owner.close_calls == 0
                and sys._getframe(1).f_code is owner.teardown_code
                and owner.module.CloudRaceAcceptance.browser is browser
                and browser.__dict__.get('close') is owner.close_observer
                and original.__self__ is browser and original.__func__ is owner.browser_class.close,
                'AUTH6_ONE_REAL_CLASS_TEARDOWN_BROWSER_CLOSE')
            owner.close_calls += 1
            owner.live_bookends_at_close = owner.live_browser_bookends_complete
            try:returned = original()
            except BaseException as error:
                owner.close_original_exception_type = type(error).__name__
                raise
            owner.close_original_returned = True
            try:
                owner.guard.observe('after_real_browser_close_before_sdk_stop')
                owner.close_guard_returned = True
            except BaseException as error:
                # Return the original close result so the unchanged fixture finally
                # executes its original SDK stop before this same error is re-raised.
                owner.close_guard_exception_type = type(error).__name__
                owner._close_guard_error = (error, error.__traceback__)
            return returned
        self.close_observer = close
        browser.close = close

    def finish(self):
        require(threading.get_ident() == self.thread and self.manager is not None,
                'AUTH6_ORIGINAL_STOP_COMPLETION_OWNER')
        self.stop_completion_verified = (
            self.manager._exit_was_called is True and self.manager._own_loop is True
            and self.manager._loop.is_closed() and self.guard.process is not None
            and self.guard.process.returncode == 0
            and self.manager._playwright.stop.__self__ is self.manager
            and self.manager._playwright.stop.__func__ is self.manager_class.__exit__)
        require(self.stop_completion_verified, 'AUTH6_ORIGINAL_SDK_STOP_COMPLETION')
        if self._close_guard_error is not None:
            error, traceback = self._close_guard_error
            self._close_guard_error = None
            raise error.with_traceback(traceback)
        if self.close_original_exception_type is not None:
            return  # unittest already retains that unchanged original close exception.
        require(self.browser is not None and self.close_calls == 1 and self.close_original_returned
            and self.close_guard_returned and self.live_bookends_at_close
            and self.close_context is not None and len(self.close_context.rows) == 6,
            'AUTH6_ORIGINAL_CLOSE_AND_POST_CLOSE_BOOKENDS')

    def cleanup(self):
        errors = []
        try:
            if self.manager is not None:self.manager.__exit__()
        except BaseException as error:errors.append(type(error).__name__)
        try:
            if self.browser is not None:
                require(self.browser.__dict__.get('close') is self.close_observer,
                        'AUTH6_CLOSE_PATCH_OWNERSHIP')
                del self.browser.__dict__['close']
                self.close_patch_restored = True
        except BaseException as error:errors.append(type(error).__name__)
        try:
            require(self.module.sync_playwright is self.factory, 'AUTH6_FACTORY_PATCH_OWNERSHIP')
            self.module.sync_playwright = self.original_factory
            if self.manager is not None:
                require('start' in self.manager.__dict__, 'AUTH6_START_PATCH_PRESENT')
                del self.manager.__dict__['start']
        except BaseException as error:errors.append(type(error).__name__)
        return errors

    def report(self):
        return {'factory_calls':self.factories,'start_calls':self.starts,
                'real_start_return_bound_before_launch':self.bound,
                'verified_original_return':self.returned_original,
                'original_start_exception_type':self.original_exception_type,
                'one_instance_original_close_bound':self.browser is not None,
                'browser_close_calls':self.close_calls,
                'original_browser_close_returned':self.close_original_returned,
                'original_browser_close_exception_type':self.close_original_exception_type,
                'live_browser_bookends_before_close':self.live_bookends_at_close,
                'post_browser_close_guard_returned':self.close_guard_returned,
                'deferred_post_close_exception_type':self.close_guard_exception_type,
                'original_sdk_stop_completion_verified':self.stop_completion_verified,
                'close_instance_observer_restored':self.close_patch_restored,
                'method_observer_only_no_browser_or_controller_substitution':True}


# Finite public literals from the exact selected cloud.js/schema; never export
# an arbitrary captured identifier/property, error string, stack or value.
JS_KINDS = ('Error', 'EvalError', 'RangeError', 'ReferenceError', 'SyntaxError', 'TypeError', 'URIError')
JS_IDENTIFIERS = ('cloudRenderSession', 'cloudRenderMfa', 'cloudAuthEnd', 'cloudAuthMutation',
    'cloudSession', 'hostedProfile', 'manualAuthSettled', 'manualAuthUnconfirmed')
JS_PROPERTIES = ('textContent', 'value', 'hidden', 'disabled', 'innerHTML', 'inert',
    'length', 'signedIn', 'store', 'role')

class CaseContext:
    def __init__(self, module, guard, network, r, observer):
        self.module,self.guard,self.network,self.r,self.observer = module,guard,network,r,observer
        self.rows,self.providers,self.browser_pid = [],None,None
        self.cleanup_attempts, self.diagnostic_errors = [], []
    def diagnostic_failure(self, code):
        if code not in self.diagnostic_errors:
            self.diagnostic_errors.append(code)
    def page_diagnostics(self, values):
        result = []
        try:
            if type(values) is not list or len(values) > 16:
                self.diagnostic_failure('AUTH6_PAGE_ERROR_LIST_BOUND_OR_TYPE')
                return result
            for text in values:
                if type(text) is not str or len(text) > 16384:
                    self.diagnostic_failure('AUTH6_PAGE_ERROR_TEXT_BOUND_OR_TYPE')
                    return result
                kind = next((value for value in JS_KINDS if text.startswith(value + ':')), None)
                identifier = next((value for value in JS_IDENTIFIERS
                    if re.match(r'(?:ReferenceError: *)?' + re.escape(value) + r' is not defined(?:\n|$)', text)), None)
                prop = next((value for value in JS_PROPERTIES
                    if re.search(r"(?:reading|setting) '" + re.escape(value) + r"'\)", text)), None)
                result.append({'kind_literal': kind, 'static_identifier_literal': identifier,
                    'static_property_literal': prop, 'characters': len(text),
                    'utf8_bytes': len(text.encode('utf-8')), 'sha256': hashlib.sha256(text.encode('utf-8')).hexdigest()})
        except BaseException:
            self.diagnostic_failure('AUTH6_PAGE_ERROR_METADATA_FAILURE')
        return result
    def browser_mapping(self):
        browser = self.module.CloudRaceAcceptance.browser
        require(browser.is_connected(), 'AUTH6_REAL_BROWSER_CONNECTED')
        session = browser.new_browser_cdp_session()
        try:info = session.send('SystemInfo.getProcessInfo')['processInfo']
        finally:session.detach()
        require(type(info) is list and len(info)<=128, 'AUTH6_PROVIDER_PROCESS_INFO_BOUND')
        main = [int(row['id']) for row in info if row['type']=='browser']
        require(len(main)==1 and (self.browser_pid is None or main[0]==self.browser_pid),
                'AUTH6_ONE_SAME_OBSERVED_PROVIDER_BROWSER')
        self.browser_pid = main[0]
        providers = self.r.mapped_native_providers([os.getpid(),self.guard.process.pid,self.browser_pid])
        self.r.recheck_platform_files(providers['files'])
        return providers
    def begin(self, test):
        require(type(test) is self.module.CloudRaceAcceptance and test.id() == EXPECTED_IDS[len(self.rows)]
            and self.guard.process is not None, 'AUTH6_EXACT_NATIVE_CASE_ORDER')
        self.network.begin(test.id())
        if self.providers is None:
            self.providers = self.browser_mapping()
            self.observer.bind_browser(self)
    def end(self, test):
        try:
            values = test.errors
            attempt = {'id': test.id(), 'server_thread_alive': test.server_thread.is_alive(),
                'page_closed': test.page.is_closed(),
                'page_error_count': len(values) if type(values) is list else None,
                'page_error_diagnostics': self.page_diagnostics(values),
                'snapshot_before_strict_gate': True}
            if (attempt['id'] not in EXPECTED_IDS or type(attempt['server_thread_alive']) is not bool
                    or type(attempt['page_closed']) is not bool or len(self.cleanup_attempts) >= 6
                    or len(json.dumps(attempt, ensure_ascii=True, allow_nan=False).encode('ascii')) > 65536):
                self.diagnostic_failure('AUTH6_CLEANUP_METADATA_BOUND_OR_TYPE')
            else:
                self.cleanup_attempts.append(attempt)
        except BaseException:
            self.diagnostic_failure('AUTH6_CLEANUP_METADATA_FAILURE')
        require(test.id() == EXPECTED_IDS[len(self.rows)] and not test.server_thread.is_alive()
            and test.page.is_closed() and test.errors == [], 'AUTH6_REAL_CASE_PAGE_SERVER_CLEANUP')
        require(len(test.cloud.requests) <= 512 and sum(len(rows) for rows in test.cloud.pending.values()) <= 32,
                'AUTH6_REAL_FIXTURE_LEDGER_BOUNDS')
        self.rows.append({'id':test.id(),'owned_server_thread_stopped':True,'real_page_closed':True,
            'page_errors':0,'fixture_request_count':len(test.cloud.requests),
            'deferred_read_routes_remaining':sum(len(rows) for rows in test.cloud.pending.values())})
        self.network.end(test.id())
        if len(self.rows)==6:
            self.r.recheck_platform_files(self.providers['files'])
            self.browser_mapping()
            self.observer.live_browser_bookends_complete = True


class BoundedLog(io.StringIO):
    def write(self, text):
        require(type(text) is str and self.tell()+len(text)<=2*1024*1024,'AUTH6_UNITTEST_LOG_BOUND')
        return super().write(text)





def main():
    r, before, context, observer, guard, network, observed = None,None,None,None,None,None,None
    environment, foundation, initial_native, browser_pin = None,None,None,None
    outcome, phase, errors, driver_cleanup = 'UNRUN_PRECONDITION','preflight',[],False
    log = BoundedLog()
    finalizing, interrupted_signals, runner_returned = False, [], False
    def interrupted(selected, frame):
        if len(interrupted_signals)<16:interrupted_signals.append(selected)
        if not finalizing:raise KeyboardInterrupt('AUTH6_SIGNAL_INTERRUPTION')
    for selected in (signal.SIGTERM,signal.SIGINT,signal.SIGHUP):signal.signal(selected,interrupted)
    counts = {'run':0,'failures':0,'errors':0,'skips':0,'expected_failures':0,'unexpected_successes':0}
    try:
        r = load_helper()
        require(len(sys.argv)==1 and sys.platform=='linux' and sys.version.split()[0]=='3.12.16'
            and sys.base_prefix=='/opt/hostedtoolcache/Python/3.12.16/x64'
            and sys.flags.isolated and sys.flags.no_site and sys.flags.ignore_environment and sys.dont_write_bytecode
            and Path.cwd()==ROOT and ROOT.name=='source' and os.geteuid()>0 and os.getegid()>0,
            'AUTH6_EXACT_ISOLATED_RUNTIME')
        fixed = dict(r.FIXED_ENV)
        fields = {'SS_CI_SOURCE_SHA':r'[a-f0-9]{40}','SS_PLATFORM_RUNTIME_SHA256':r'[a-f0-9]{64}',
            'SS_AUTH6_CONTROLS_SHA256':r'[a-f0-9]{64}','SS_AUTH6_STATIC_MANIFEST_SHA256':r'[a-f0-9]{64}',
            'SS_DESKTOP_OWNER_NONCE':r'[a-f0-9]{32}','SS_PLATFORM_RUNNER_TEMP':r'/[A-Za-z0-9_./-]{1,240}',
            'SS_PLATFORM_IMAGE_VERSION':r'[0-9]{8}\.[0-9]+\.[0-9]+','SS_PLATFORM_JOB_ID':r'[0-9]{1,24}',
            'SS_AUTH_NATIVE_BOOTSTRAP_PATH':r'/[A-Za-z0-9_./-]{1,300}',
            'SS_AUTH_NATIVE_BOOTSTRAP_SHA256':r'[a-f0-9]{64}','SS_AUTH_PROTOCOL_NATIVE_ACCEPTANCE':r'1'}
        require(set(os.environ)==set(fixed)|set(fields) and all(os.environ[k]==v for k,v in fixed.items())
            and all(re.fullmatch(pattern,os.environ[k]) for k,pattern in fields.items()), 'AUTH6_CLOSED_ENV')
        environment = dict(os.environ)
        require(RUNROOT.name=='s-'+environment['SS_DESKTOP_OWNER_NONCE']
            and RUNROOT.parent==Path(environment['SS_PLATFORM_RUNNER_TEMP'])
            and RUNROOT.parent.resolve(strict=True)==RUNROOT.parent, 'AUTH6_FRESH_STAGE')
        for path in (RUNROOT,ROOT,PACKAGES,EVIDENCE,RUNROOT/'runtime',RUNROOT/'tmp'):
            info=path.lstat()
            require(not path.is_symlink() and stat.S_ISDIR(info.st_mode) and info.st_uid==os.geteuid()
                and info.st_mode & 0o077==0, 'AUTH6_PRIVATE_STAGE')
        require(not list(EVIDENCE.iterdir()) and not list((RUNROOT/'tmp').iterdir()), 'AUTH6_EMPTY_EVIDENCE_TMP')
        identity=r.process_identity(os.getpid())
        require(identity['no_new_privileges']==1 and identity['seccomp'] in (0,2)
            and all(int(identity['capabilities'][k],16)==0 for k in ('CapInh','CapPrm','CapEff','CapAmb')),
            'AUTH6_RUNTIME_PROCESS_BOUNDARY')
        controls,control_pin=r.pinned_json(TOOLS/'auth_native6_controls.json',environment['SS_AUTH6_CONTROLS_SHA256'])
        require(set(controls)=={'format','source_count','files'}
            and controls['format']=='stock-and-sleeve:auth-native6-controls:v1'
            and controls['source_count']==120 and len(controls['files'])==12, 'AUTH6_FIXED_CONTROLS')
        runtime_pin=r.pin_file(Path(__file__).resolve(),1048576)
        require(runtime_pin['sha256']==environment['SS_PLATFORM_RUNTIME_SHA256'], 'AUTH6_ACTUAL_RUNTIME_SOURCE')
        cases,_=r.pinned_json(TOOLS/'auth_native6_cases.json')
        require(set(cases)=={'format','expected_ids'} and cases['format']=='stock-and-sleeve:auth-native6-cases:v1'
            and cases['expected_ids']==list(EXPECTED_IDS) and len(set(EXPECTED_IDS))==6, 'AUTH6_SIX_LITERAL_IDS')
        borrowed_platform,_=r.pinned_json(TOOLS/'desktop_label_browser_platform.json')
        require(borrowed_platform['trusted_platform_execution_admitted'] is False
            and borrowed_platform['execution_hold'] is not None
            and borrowed_platform['native_image_flags_inherited'] is False
            and borrowed_platform['independent_source_go_sha256'] is None
            and borrowed_platform['conditional_node_api_scope_sha256'] is None,'AUTH6_NO_UI16_AUTHORITY_INHERITED')
        before=custody(r,controls,control_pin)
        home=Path(fixed['HOME']);require(not os.path.lexists(home),'AUTH6_FRESH_HOME');home.mkdir(mode=0o700)
        foundation=r.foundation_files();r.recheck_platform_files(foundation)
        require(Path('/sys/module/apparmor/parameters/enabled').read_bytes().strip()==b'Y','AUTH6_APPARMOR_REMAINS')
        userns={}
        for name in ('/proc/sys/kernel/apparmor_restrict_unprivileged_userns','/proc/sys/user/max_user_namespaces'):
            raw=Path(name).read_bytes()
            require(len(raw)<=64 and raw.strip().isdigit(),'AUTH6_EXISTING_USERNS_VALUES')
            userns[name]=int(raw.strip())
        require(userns['/proc/sys/kernel/apparmor_restrict_unprivileged_userns']==1
            and userns['/proc/sys/user/max_user_namespaces']>0,'AUTH6_USERNS_POLICY_UNCHANGED')
        initial_native=r.mapped_native_providers([os.getpid()]);r.recheck_platform_files(initial_native['files'])
        browser_pin=r.pin_file(Path('/opt/google/chrome/chrome'),384*1024*1024,readonly=False)
        save('auth-native6-foundation.json',{'process':identity,'foundation':foundation,'native':initial_native,
            'userns_values':userns,'source_only_image_or_consumer_claim':False})
        save('auth-native6-source-before.json',before)
        for name,size,sha in SDK_FILES:
            pin=r.pin_file(PACKAGES/name,65536)
            require(pin['bytes']==size and pin['sha256']==sha,'AUTH6_EXACT_PRIVATE_SDK_SPAN_SOURCE')
        sys.path[:0]=[str(PACKAGES),str(ROOT)]
        guard=r.DriverGuard(environment)
        network=Network('root')
        def audited(event,args):
            guard.audit(event,args)
            network.audit(event,args)
        sys.addaudithook(audited)
        network.dependency_bootstrap(r);network.install_http()
        phase='exact-six-loader'
        module=importlib.import_module('tools.test_cloud_races')
        observer=ManagerObserver(module,guard,network)
        context=CaseContext(module,guard,network,r,observer);ACTIVE_CONTEXT.append(context)
        loader=unittest.TestLoader();suite=loader.loadTestsFromNames(list(EXPECTED_IDS))
        loaded=[test.id() for test in flatten(suite)]
        require(not loader.errors and loaded==list(EXPECTED_IDS),'AUTH6_EXACT_LOADER')
        def result_factory(*args,**kwargs):
            nonlocal observed
            observed=Result(*args,diagnostic_paths=diagnostic_source_paths(before),**kwargs);return observed
        phase='six-native-cases'
        completed=unittest.TextTestRunner(stream=log,verbosity=2,resultclass=result_factory,
            failfast=False,buffer=False).run(suite)
        runner_returned=True
        phase='native-browser-close-postflight'
        observer.finish()
        counts={'run':completed.testsRun,'failures':len(completed.failures),'errors':len(completed.errors),
            'skips':len(completed.skipped),'expected_failures':len(completed.expectedFailures),
            'unexpected_successes':len(completed.unexpectedSuccesses)}
        passed=(completed.testsRun==6 and [row['id'] for row in completed.records]==list(EXPECTED_IDS)
            and all(row['stop'] is not None and row['outcomes']==['PASS'] for row in completed.records)
            and not any((completed.failures,completed.errors,completed.skipped,completed.expectedFailures,
                completed.unexpectedSuccesses,completed.extra_events,completed.shouldStop)))
        outcome='PASS' if passed else 'FAILED_OR_PARTIAL'
        require(observer.factories==observer.starts==1 and observer.bound and len(guard.spawns)==1
            and len(context.rows)==6 and context.providers is not None,'AUTH6_EXACT_MANAGER_AND_CASE_PROOFS')
    except BaseException as error:
        outcome='INTERRUPTED' if isinstance(error,(KeyboardInterrupt,SystemExit)) else 'FAILED_OR_PARTIAL'
        errors.append({'phase':phase,'type':type(error).__name__,'code':error.code if type(error) is Failure else None})
    finally:
        finalizing = True
        if observed is not None:
            try:counts=observed.actual_counts()
            except BaseException:errors.append({'phase':'actual-count-snapshot','type':'DiagnosticMetadataFailure'})
            errors.extend({'phase':'case-diagnostics','type':'DiagnosticMetadataFailure','code':code}
                          for code in observed.diagnostic_errors)
        if context is not None:
            errors.extend({'phase':'cleanup-diagnostics','type':'DiagnosticMetadataFailure','code':code}
                          for code in context.diagnostic_errors)
        if guard is not None:
            errors.extend({'phase':'node-socket-diagnostics','type':'DiagnosticMetadataFailure','code':code}
                          for code in guard.socket_diagnostic_errors)
        if observer is not None:
            errors.extend({'phase':'manager-cleanup','type':name} for name in observer.cleanup())
        if guard is not None and guard.process is not None and guard.first_identity is not None:
            try:driver_cleanup=guard.stopped()
            except BaseException as error:errors.append({'phase':'driver-reap','type':type(error).__name__})
        if network is not None:
            try:
                network_facts=network.finish()
            except BaseException as error:
                network_facts={'successful':False,'events':network.events,'denials':network.denials,
                    'asyncio_wakeup_sockets_observed':len(network.unix_sockets),
                    'asyncio_socket_filenos':[item.fileno() for item in network.unix_sockets]}
                errors.append({'phase':'network-cleanup','type':type(error).__name__})
            try:save('auth-native6-network.json',network_facts)
            except BaseException as error:errors.append({'phase':'network-evidence','type':type(error).__name__})
        after,imports=None,None
        if before is not None:
            for label in ('source-packages','providers','environment','python-threads'):
                try:
                    if label=='source-packages':
                        after=custody(r,controls,control_pin);require(after==before,'AUTH6_FINAL_CUSTODY')
                        imports=import_facts(r,before)
                    elif label=='providers':
                        r.recheck_platform_files(foundation or [])
                        r.recheck_platform_files((initial_native or {}).get('files',[]))
                        if context is not None and context.providers is not None:r.recheck_platform_files(context.providers['files'])
                        require(r.pin_file(Path('/opt/google/chrome/chrome'),384*1024*1024,readonly=False)==browser_pin,
                                'AUTH6_BROWSER_BINARY_BOOKEND')
                    elif label=='environment':
                        require(dict(os.environ)==environment and r.process_identity(os.getpid())==identity,
                                'AUTH6_ENV_PROCESS_BOOKEND')
                    else:
                        stop=time.monotonic()+5
                        while any(t is not threading.main_thread() for t in threading.enumerate()) and time.monotonic()<stop:
                            time.sleep(.02)
                        require(not [t for t in threading.enumerate() if t is not threading.main_thread()],
                                'AUTH6_OWNED_PYTHON_THREADS_QUIET')
                except BaseException as error:errors.append({'phase':label,'type':type(error).__name__})
            try:save('auth-native6-source-after.json',{'custody':after,'actual_imports':imports,'errors':errors})
            except BaseException as error:errors.append({'phase':'custody-evidence','type':type(error).__name__})
        native_class=observer.module.CloudRaceAcceptance if observer is not None else None
        version=getattr(native_class,'observed_browser_version',None)
        version=version if isinstance(version,str) and len(version)<=64 else None
        successful=(outcome=='PASS' and driver_cleanup and not errors and not interrupted_signals)
        payloads={
            'auth-native6-cases.json':{'expected_ids':list(EXPECTED_IDS),'counts':counts,
                'records':observed.records if observed else [],'events':observed.events if observed else [],
                'extra_events':observed.extra_events if observed else [],'cleanup':context.rows if context else [],
                'error_diagnostics':observed.error_diagnostics if observed else [],
                'diagnostic_errors':observed.diagnostic_errors if observed else [],
                'cleanup_attempts':context.cleanup_attempts if context else [],
                'cleanup_diagnostic_errors':context.diagnostic_errors if context else [],
                'runner_returned':runner_returned,
                'counts_origin':'actual_TextTestResult_snapshot_in_finally',
                'not_started_expected_ids':[name for name in EXPECTED_IDS
                    if observed is None or name not in [row['id'] for row in observed.records]]},
            'auth-native6-mappings.json':{'providers':context.providers if context else None,
                'browser_pid':context.browser_pid if context else None},
            'auth-native6-driver.json':{'successful':successful,'observer':observer.report() if observer else None,
                'spawn_audit':guard.spawns if guard else [],'observations':guard.observations if guard else [],
                'socket_failure_observations':guard.socket_failure_observations if guard else [],
                'socket_diagnostic_errors':guard.socket_diagnostic_errors if guard else [],
                'driver_process_reaped_and_gone':driver_cleanup,'observed_browser_version':version,
                'cleanup_errors':errors,'separate_outer_owned_process_group_cleanup_required':True},
            'auth-native6-test-log.json':{'fixture_only_log':log.getvalue(),'max_text_chars':2*1024*1024,
                'no_live_merchant_provider_or_secret_inputs':True},
            'auth-native6-summary.json':{'successful':successful,'primary_outcome':outcome,'counts':counts,
                'source_sha':environment.get('SS_CI_SOURCE_SHA') if environment else None,'expected_ids':list(EXPECTED_IDS),
                'observed_browser_version':version,'provider_binding':getattr(native_class,'browser_binding',None),
                'latest_refresh_evidence':getattr(native_class,'latest_refresh_evidence',None),
                'distributions':18,'assets':1202,'native_scenarios':6,'render_workers':0,
                'runner_returned':runner_returned,'counts_origin':'actual_TextTestResult_snapshot_in_finally',
                'error_diagnostic_count':len(observed.error_diagnostics) if observed else 0,
                'diagnostic_errors':observed.diagnostic_errors if observed else [],
                'cleanup_diagnostic_errors':context.diagnostic_errors if context else [],
                'native_postflight_failures':sum(row['event']=='NATIVE_POSTFLIGHT_FAILURE' for row in observed.events) if observed else 0,
                'no_live_hosted_auth_totp_square_financial_windows_hardware_or_customer_ready_claim':True,
                'all_request_network_terminal_acceptance_claim':False,'interrupted_signals':interrupted_signals,'errors':errors}
        }
        summary_payload=payloads.pop('auth-native6-summary.json')
        for name,value in payloads.items():
            try:save(name,value)
            except BaseException as error:
                successful=False
                errors.append({'phase':'write-'+name,'type':type(error).__name__})
        summary_payload['successful']=successful
        summary_payload['errors']=errors
        try:save('auth-native6-summary.json',summary_payload)
        except BaseException:successful=False
        require(successful,'AUTH6_FAILED_OR_INCOMPLETE')

if __name__=='__main__':
    try:main()
    except BaseException:
        raise SystemExit(1)
