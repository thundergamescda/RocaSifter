"""Held, finite managed-Windows DPAPI QA: one retained case and real restart."""
import hashlib
import hmac
import importlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import sysconfig
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
GRAPH = ROOT / 'tools' / 'windows_dpapi_qa_inputs.json'
CASE = 'test_station_cloud.CloudTests.test_windows_vault_encrypts_staff_session_and_reopens'
RESTART = 'WINDOWS_DPAPI_SAME_USER_TWO_PROCESS_RESTART'
SPAWNING = False
DENIALS = []
DIAGNOSTIC_FILES = {}
SAFE_QA_CODES = frozenset((
    'APPLICATION_DENIAL_RETAINED', 'APPROVED_RUNTIME_PATH_ROOT', 'CHILD_INPUTS',
    'CONTROLLER_PIN', 'CURRENT_OWNER_REOPEN', 'DEDICATED_INITIAL_MANAGED_CALLER_REQUIRED',
    'EXACT_FICTIONAL_TRANSPORT_COUNT', 'EXACT_FIVE_TARGET_DISTRIBUTIONS',
    'EXACT_OWNED_CHILD_PATHS', 'EXACT_PROJECT_SELECTION', 'EXACT_RETAINED_CASE_SELECTION',
    'EXACT_WINDOWS_PYTHON_REQUIRED', 'EXECUTION_HELD', 'FICTIONAL_SESSION_REOPEN',
    'LOADED_SYSTEM_DLL_PATH', 'NEW_OUTPUT_REQUIRED', 'NO_EXTERNAL_ARGUMENTS',
    'OWNED_CHILD_TIMEOUT', 'OWNED_RUNROOT_REQUIRED', 'PROJECT_SOURCE_PIN',
    'PROJECT_SOURCE_PRESENT', 'PYTHON_CORE_DLL_REQUIRED', 'READER_FAILED',
    'READER_NO_PROVIDER', 'READER_TRANSPORT_FORBIDDEN', 'REAL_CHILD_PID_JOIN',
    'REAL_DPAPI_CIPHERTEXT', 'REGULAR_GIL_REQUIRED', 'RESTART_STATE_EQUALITY',
    'REVIEW_BINDING_REQUIRED', 'SANITIZED_CHILD_OUTPUT', 'SEQUENTIAL_REAL_RESTART',
    'UNEXPECTED_APPLICATION_NETWORK_OR_PROCESS', 'UNEXPECTED_APPLICATION_PROCESS',
    'WRITER_FAILED', 'EXACT_DRIVER_VENV', 'EXACT_STOCK_BASE_EXECUTABLE',
    'REAL_BASE_RUNTIME_PROVENANCE', 'OWNED_CHILD_SITE_PACKAGES',
    'NO_TARGET_PREIMPORT', 'EXACT_CHILD_TARGET_DISTRIBUTIONS',
    'EXACT_DIRECT_BASE_PAYLOAD', 'REAL_BASE_PAYLOAD_BINDING',
    'EXACT_CHILD_REQUESTS_SOURCE', 'CHILD_REPLY_OBJECT_REQUIRED'))


class QAError(Exception):
    pass


def need(condition, code):
    if not condition:
        raise QAError(code)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def diagnostic_source(path, relative, expected_sha256):
    # Register only bytes already required by the controlled source graph.
    raw = Path(path).read_bytes()
    need(hashlib.sha256(raw).hexdigest() == expected_sha256, 'PROJECT_SOURCE_PIN')
    DIAGNOSTIC_FILES[os.path.normcase(str(Path(path).resolve()))] = (
        relative, len(raw.splitlines()) or 1)


def safe_failure(error, traceback=None):
    # No exception message, source text, locals, absolute path or raw traceback.
    try:
        name = type(error).__name__
        result = {'error_type': name if name.isascii() and name.isidentifier()
                  and len(name) <= 100 else 'OtherException',
                  'project_frames': [], 'frames_truncated': False,
                  'diagnostic_collection_failed': False}
        if isinstance(error, QAError) and len(error.args) == 1:
            code = error.args[0]
            if isinstance(code, str) and code in SAFE_QA_CODES:
                result['error_code'] = code
        current = error.__traceback__ if traceback is None else traceback
        walked = 0
        while current is not None and walked < 128:
            code = current.tb_frame.f_code
            key = os.path.normcase(str(Path(code.co_filename).resolve()))
            source = DIAGNOSTIC_FILES.get(key)
            function = code.co_name
            if (source is not None and type(current.tb_lineno) is int
                    and 1 <= current.tb_lineno <= source[1]
                    and isinstance(function, str) and function.isascii()
                    and len(function) <= 100
                    and (function.isidentifier() or function in ('<module>', '<lambda>'))):
                result['project_frames'].append({'file': source[0],
                    'function': function, 'line': current.tb_lineno})
                if len(result['project_frames']) > 8:
                    del result['project_frames'][0]
                    result['frames_truncated'] = True
            current = current.tb_next
            walked += 1
        result['frames_truncated'] = result['frames_truncated'] or current is not None
        return result
    except BaseException:
        # The collector cannot replace the original application/case failure.
        return {'error_type': 'UnclassifiedException', 'project_frames': [],
                'frames_truncated': False, 'diagnostic_collection_failed': True}


def audit(event, args):
    # This bounds Python application calls, not OS-wide egress or DPAPI internals.
    if event in ('socket.connect', 'socket.connect_ex', 'socket.getaddrinfo',
                 'socket.sendto', 'os.system', 'os.posix_spawn', 'os.spawn'):
        DENIALS.append(event)
        raise QAError('UNEXPECTED_APPLICATION_NETWORK_OR_PROCESS')
    if event == 'subprocess.Popen' and not SPAWNING:
        DENIALS.append(event)
        raise QAError('UNEXPECTED_APPLICATION_PROCESS')


def graph():
    data = json.loads(GRAPH.read_text(encoding='utf-8'))
    need(data['execution_hold'] is None, 'EXECUTION_HELD')
    for key in ('root_scope_sha256', 'independent_source_review_sha256'):
        value = data[key]
        need(isinstance(value, str) and len(value) == 64
             and all(c in '0123456789abcdef' for c in value), 'REVIEW_BINDING_REQUIRED')
    need(os.name == 'nt' and sys.version_info[:3] == (3, 14, 10)
         and struct.calcsize('P') == 8 and platform.machine().upper() in ('AMD64', 'X86_64')
         and sys.implementation.name == 'cpython'
         and not sysconfig.get_config_var('Py_GIL_DISABLED'), 'EXACT_WINDOWS_PYTHON_REQUIRED')
    need(getattr(sys, '_is_gil_enabled', lambda: True)() is True,
         'REGULAR_GIL_REQUIRED')
    need(os.environ.get('GITHUB_REPOSITORY') == data['repository']
         and os.environ.get('GITHUB_EVENT_NAME') == 'push'
         and os.environ.get('GITHUB_RUN_ATTEMPT') == '1'
         and os.environ.get('GITHUB_REF_NAME', '').startswith(data['branch_prefix']),
         'DEDICATED_INITIAL_MANAGED_CALLER_REQUIRED')
    need(digest(__file__) == data['controller']['sha256'], 'CONTROLLER_PIN')
    diagnostic_source(__file__, 'tools/windows_dpapi_qa.py', data['controller']['sha256'])
    need(len(data['project']) == 23 and len({x['path'] for x in data['project']}) == 23,
         'EXACT_PROJECT_SELECTION')
    return data


def pins(base, rows):
    observed = []
    for row in rows:
        path = base / row['path']
        need(path.is_file(), 'PROJECT_SOURCE_PRESENT')
        item = {'path': row['path'], 'bytes': path.stat().st_size, 'sha256': digest(path)}
        need(item['bytes'] == row['bytes'] and item['sha256'] == row['sha256'],
             'PROJECT_SOURCE_PIN')
        diagnostic_source(path, row['path'], row['sha256'])
        observed.append(item)
    return observed


def import_fixture(stage):
    # Product imports resolve only against this verified23-file stage.
    sys.path[:] = [str(stage)] + [p for p in sys.path
        if p and not Path(p).resolve().is_relative_to(ROOT)]
    return importlib.import_module('test_station_cloud')


def snapshot(client, profile, transport, key, fixture):
    saved = client._saved()
    owner = client.auth_context()
    raw = (profile / 'cloud.session').read_bytes()
    need(raw.startswith(b'DP1') and fixture.TOKEN.encode() not in raw
         and not (profile / 'square.secret').exists(), 'REAL_DPAPI_CIPHERTEXT')
    need(saved is not None and saved['token'] == fixture.TOKEN
         and saved['store'] == 'fictional-store'
         and saved['tenant_id'] == fixture.fixture_tenant_id('fictional-store')
         and saved['expires_at'] == 29800, 'FICTIONAL_SESSION_REOPEN')
    need(owner['phase'] == 'SIGNED_IN' and owner['settled'] is True
         and owner['sessionId'] == saved['session_id'], 'CURRENT_OWNER_REOPEN')
    return {'ciphertext_sha256': hashlib.sha256(raw).hexdigest(),
            'session_hmac_sha256': hmac.new(key, canonical(saved), hashlib.sha256).hexdigest(),
            'owner_hmac_sha256': hmac.new(key, canonical(owner), hashlib.sha256).hexdigest(),
            'transport_calls': transport.request.call_count}


def stock_base_binding():
    base = Path(sys._base_executable).resolve(strict=True)
    root = Path(sys.base_prefix).resolve(strict=True)
    need(base.parent == root and base.name.lower() == 'python.exe'
         and base.is_file(), 'EXACT_STOCK_BASE_EXECUTABLE')
    return base, {'root': 'python-base', 'relative_path': 'python.exe',
        'bytes': base.stat().st_size, 'sha256': digest(base),
        'python': platform.python_version(), 'pointer_bits': 8 * struct.calcsize('P')}


def parent_payload_binding(runtime):
    work = Path(os.environ['WINDOWS_DPAPI_QA_RUNROOT']).resolve(strict=True)
    venv = (work / 'venv').resolve(strict=True)
    need(venv == work / 'venv' and Path(sys.prefix).resolve(strict=True) == venv
         and Path(sys.executable).resolve(strict=True) == venv / 'Scripts' / 'python.exe',
         'EXACT_DRIVER_VENV')
    base, binding = stock_base_binding()
    observed = next((row for row in runtime['files']
                     if row['name'] == 'python-base.exe'), None)
    need(observed is not None and observed['root'] == 'python-base'
         and observed['relative_path'] == 'python.exe'
         and observed['bytes'] == binding['bytes']
         and observed['sha256'] == binding['sha256'], 'REAL_BASE_RUNTIME_PROVENANCE')
    return base, binding


def child_payload_site(data):
    base, binding = stock_base_binding()
    need(Path(sys.executable).resolve(strict=True) == base
         and Path(sys.prefix).resolve(strict=True) == Path(sys.base_prefix).resolve(strict=True),
         'EXACT_DIRECT_BASE_PAYLOAD')
    work = Path(os.environ['WINDOWS_DPAPI_QA_RUNROOT']).resolve(strict=True)
    venv = (work / 'venv').resolve(strict=True)
    site = (venv / 'Lib' / 'site-packages').resolve(strict=True)
    need(venv == work / 'venv' and site == venv / 'Lib' / 'site-packages'
         and site.is_dir(), 'OWNED_CHILD_SITE_PACKAGES')
    need(not any(name in sys.modules for name in
         ('requests', 'urllib3', 'idna', 'certifi', 'charset_normalizer')),
         'NO_TARGET_PREIMPORT')
    # Direct insertion processes no venv .pth file and changes no environment.
    sys.path.insert(0, str(site))
    versions = {}
    for row in data['wheels']:
        distribution = importlib.metadata.distribution(row['name'])
        need(distribution.version == row['version']
             and Path(distribution.locate_file('')).resolve(strict=True) == site,
             'EXACT_CHILD_TARGET_DISTRIBUTIONS')
        versions[row['name']] = distribution.version
    return binding, site, versions


def child(role, stage, profile, key_path):
    started = time.monotonic_ns()
    result = {'role': role, 'pid': os.getpid(), 'parent_pid': os.getppid(),
              'started_monotonic_ns': started, 'passed': False}
    try:
        data = graph()
        owned = Path(os.environ['WINDOWS_DPAPI_QA_RUNROOT']).resolve(strict=True) / 'cases'
        need(stage.resolve() == owned / 'project' and profile.resolve() == owned / 'restart-profile'
             and key_path.resolve() == owned / 'proof.key', 'EXACT_OWNED_CHILD_PATHS')
        before = pins(stage, data['project'])
        binding, site, versions = child_payload_site(data)
        result['base_runtime_binding'] = binding
        result['target_distributions'] = versions
        result['target_site_verified'] = True
        fixture = import_fixture(stage)
        need(Path(fixture.requests.__file__).resolve(strict=True).is_relative_to(site / 'requests'),
             'EXACT_CHILD_REQUESTS_SOURCE')
        result['requests_source_verified'] = True
        key = key_path.read_bytes()
        need(len(key) == 32 and role in ('writer', 'reader'), 'CHILD_INPUTS')
        transport = fixture.Mock()
        if role == 'writer':
            transport.request.return_value = fixture.response(200, {
                'access_token': fixture.TOKEN, 'store': 'fictional-store',
                'tenant_id': fixture.fixture_tenant_id('fictional-store'),
                'role': 'manager', 'expires_in': 28800})
            client = fixture.installed_client(profile, transport=transport, clock=lambda: 1000)
            fixture.auth_login(client, {'storeSlug': 'fictional-store',
                'email': 'manager@example.invalid', 'password': 'fixture-staff-password'})
        else:
            # No installer, reset, transport response, login, or ciphertext replacement.
            transport.request.side_effect = QAError('READER_TRANSPORT_FORBIDDEN')
            client = fixture.CloudClient(profile, transport=transport, clock=lambda: 1000)
        result.update(snapshot(client, profile, transport, key, fixture))
        need(result['transport_calls'] == (1 if role == 'writer' else 0),
             'EXACT_FICTIONAL_TRANSPORT_COUNT')
        after = pins(stage, data['project'])
        result['source_before_sha256'] = hashlib.sha256(canonical(before)).hexdigest()
        result['source_after_sha256'] = hashlib.sha256(canonical(after)).hexdigest()
        need(not DENIALS, 'APPLICATION_DENIAL_RETAINED')
        result['passed'] = True
    except BaseException as error:
        # Preserve the failed outcome with only verified relative frame facts.
        result.update(safe_failure(error))
    result['application_denials'] = list(DENIALS)
    result['finished_monotonic_ns'] = time.monotonic_ns()
    print(json.dumps(result, separators=(',', ':'), allow_nan=False), flush=True)
    return 0 if result['passed'] else 1


class CaseResult(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.problem_types = []
        self.safe_diagnostics = []

    def addError(self, test, error):
        self.problem_types.append(error[0].__name__)
        if len(self.safe_diagnostics) < 8:
            self.safe_diagnostics.append(safe_failure(error[1], error[2]))
        super().addError(test, error)

    def addFailure(self, test, error):
        self.problem_types.append(error[0].__name__)
        if len(self.safe_diagnostics) < 8:
            self.safe_diagnostics.append(safe_failure(error[1], error[2]))
        super().addFailure(test, error)


def launch(role, stage, profile, key_path, base, binding, records):
    global SPAWNING
    started = time.monotonic_ns()
    process = None
    record = None
    try:
        SPAWNING = True
        process = subprocess.Popen([str(base), '-I', '-B', str(Path(__file__).resolve()),
            '_child', role, str(stage), str(profile), str(key_path)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            creationflags=subprocess.CREATE_NO_WINDOW)
        SPAWNING = False
        # Capture actual owned handle/PID facts before any output or join guard.
        record = {'role': role, 'pid': process.pid, 'expected_parent_pid': os.getpid(),
                  'wait_returncode': None, 'parent_started_monotonic_ns': started,
                  'parent_reaped_monotonic_ns': None, 'reply_pid': None,
                  'reply_parent_pid': None, 'reply_role': None, 'reply_passed': None,
                  'phase': 'STARTED'}
        records.append(record)
        try:
            output, errors = process.communicate(timeout=90)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise QAError('OWNED_CHILD_TIMEOUT')
        record.update(wait_returncode=process.returncode,
                      parent_reaped_monotonic_ns=time.monotonic_ns(),
                      output_bytes=len(output), stderr_bytes=len(errors), phase='REAPED')
        need(len(output) <= 4096 and not errors, 'SANITIZED_CHILD_OUTPUT')
        reply = json.loads(output.decode('utf-8'))
        need(isinstance(reply, dict), 'CHILD_REPLY_OBJECT_REQUIRED')
        for key in ('pid', 'parent_pid'):
            value = reply.get(key)
            if type(value) is int and value > 0:
                record['reply_' + key] = value
        if reply.get('role') in ('writer', 'reader'):
            record['reply_role'] = reply['role']
        if type(reply.get('passed')) is bool:
            record['reply_passed'] = reply['passed']
        name = reply.get('error_type')
        if isinstance(name, str) and name.isascii() and name.isidentifier() and len(name) <= 100:
            record['child_error_type'] = name
        code = reply.get('error_code')
        if isinstance(code, str) and code in SAFE_QA_CODES:
            record['child_error_code'] = code
        record['join_predicates'] = {
            'pid_matches': record['reply_pid'] == process.pid,
            'parent_matches': record['reply_parent_pid'] == os.getpid(),
            'role_matches': record['reply_role'] == role}
        need(reply['pid'] == process.pid and reply['parent_pid'] == os.getpid()
             and reply['role'] == role, 'REAL_CHILD_PID_JOIN')
        need(reply.get('base_runtime_binding') == binding, 'REAL_BASE_PAYLOAD_BINDING')
        record['reply'] = reply
        record['phase'] = 'JOINED'
        return record
    finally:
        SPAWNING = False
        if process is not None and process.poll() is None:
            process.kill()
            process.communicate()
        if process is not None and record is not None:
            record['wait_returncode'] = process.returncode
            record['process_terminal_observed'] = process.returncode is not None
            if process.returncode is not None and record['parent_reaped_monotonic_ns'] is None:
                record['parent_reaped_monotonic_ns'] = time.monotonic_ns()


def provenance():
    import ctypes
    records = []
    modules = ('_ctypes', '_sqlite3', '_ssl', '_hashlib')
    candidates = [('python.exe', Path(sys.executable)),
                  ('python-base.exe', Path(sys._base_executable))]
    need((Path(sys.base_prefix) / 'python314.dll').is_file(), 'PYTHON_CORE_DLL_REQUIRED')
    for name in modules:
        module = importlib.import_module(name)
        candidates.append((name, Path(module.__file__)))
    for name in ('python314.dll', 'vcruntime140.dll', 'vcruntime140_1.dll'):
        path = Path(sys.base_prefix) / name
        if path.is_file():
            candidates.append((name, path))
    get_path = ctypes.windll.kernel32.GetModuleFileNameW
    get_path.argtypes = (ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint)
    get_path.restype = ctypes.c_uint
    for name in ('crypt32', 'kernel32'):
        buffer = ctypes.create_unicode_buffer(32768)
        count = get_path(getattr(ctypes.windll, name)._handle, buffer, len(buffer))
        need(0 < count < len(buffer), 'LOADED_SYSTEM_DLL_PATH')
        candidates.append((name, Path(buffer.value)))
    roots = [('venv', Path(sys.prefix)), ('python-base', Path(sys.base_prefix)),
             ('windows', Path(os.environ['SystemRoot']))]
    for name, path in candidates:
        resolved = path.resolve(strict=True)
        match = next(((label, resolved.relative_to(base.resolve()).as_posix())
                      for label, base in roots if resolved.is_relative_to(base.resolve())), None)
        need(match is not None, 'APPROVED_RUNTIME_PATH_ROOT')
        records.append({'name': name, 'root': match[0], 'relative_path': match[1],
                        'bytes': resolved.stat().st_size, 'sha256': digest(resolved)})
    return {'python': platform.python_version(), 'implementation': sys.implementation.name,
            'pointer_bits': 8 * struct.calcsize('P'), 'gil_enabled': True,
            'windows_version': platform.win32_ver()[:3],
            'pip_version': importlib.metadata.version('pip'), 'files': records,
            'interpretation': 'Observed trusted managed-runtime facts; no PE signature/ABI certification'}


def main():
    data = graph()
    work = Path(os.environ['WINDOWS_DPAPI_QA_RUNROOT']).resolve(strict=True)
    runner = Path(os.environ['RUNNER_TEMP']).resolve(strict=True)
    need(work.is_relative_to(runner) and work.name.startswith('windows-dpapi-qa-'),
         'OWNED_RUNROOT_REQUIRED')
    output = work / 'windows-dpapi-qa.json'
    need(not output.exists(), 'NEW_OUTPUT_REQUIRED')
    report = {'format': 'stock-and-sleeve:windows-dpapi-qa:v1',
              'source_head': os.environ['GITHUB_SHA'], 'run_id': os.environ['GITHUB_RUN_ID'],
              'job': os.environ['GITHUB_JOB'], 'attempt': 1, 'passed': False,
              'root_scope_sha256': data['root_scope_sha256'], 'cases': [
                  {'id': CASE, 'passed': False, 'status': 'UNRUN'},
                  {'id': RESTART, 'passed': False, 'status': 'UNRUN'}],
              'children': [], 'cleanup_complete': False}
    owned = work / 'cases'
    try:
        report['bootstrap'] = json.loads((work / 'bootstrap.json').read_text(encoding='utf-8'))
        owned.mkdir()
        stage = owned / 'project'
        stage.mkdir()
        report['source_before'] = pins(ROOT, data['project'])
        for row in data['project']:
            target = stage / row['path']
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / row['path'], target)
        pins(stage, data['project'])
        (owned / 'case-temp').mkdir()
        tempfile.tempdir = str(owned / 'case-temp')
        report['runtime'] = provenance()
        base, binding = parent_payload_binding(report['runtime'])
        report['payload_runtime_binding'] = binding
        actual = {row['name']: importlib.metadata.version(row['name']) for row in data['wheels']}
        need(actual == {row['name']: row['version'] for row in data['wheels']},
             'EXACT_FIVE_TARGET_DISTRIBUTIONS')
        report['target_distributions'] = actual
        fixture = import_fixture(stage)
        suite = unittest.defaultTestLoader.loadTestsFromName(CASE)
        need(suite.countTestCases() == 1, 'EXACT_RETAINED_CASE_SELECTION')
        result = CaseResult()
        suite.run(result)
        case_ok = result.testsRun == 1 and result.wasSuccessful() and not result.skipped
        report['cases'][0] = {'id': CASE, 'passed': case_ok, 'status': 'PASS' if case_ok else 'FAIL', 'tests_run': result.testsRun,
            'failures': len(result.failures), 'errors': len(result.errors),
            'skips': len(result.skipped), 'problem_types': result.problem_types,
            'safe_diagnostics': result.safe_diagnostics}
        profile = owned / 'restart-profile'
        profile.mkdir()
        key = owned / 'proof.key'
        key.write_bytes(os.urandom(32))
        writer = launch('writer', stage, profile, key, base, binding, report['children'])
        need(writer['wait_returncode'] == 0 and writer['reply']['passed'] is True, 'WRITER_FAILED')
        reader = launch('reader', stage, profile, key, base, binding, report['children'])
        need(reader['wait_returncode'] == 0 and reader['reply']['passed'] is True, 'READER_FAILED')
        need(writer['parent_reaped_monotonic_ns'] < reader['parent_started_monotonic_ns'],
             'SEQUENTIAL_REAL_RESTART')
        for name in ('ciphertext_sha256', 'session_hmac_sha256', 'owner_hmac_sha256'):
            need(writer['reply'][name] == reader['reply'][name], 'RESTART_STATE_EQUALITY')
        need(reader['reply']['transport_calls'] == 0, 'READER_NO_PROVIDER')
        report['cases'][1] = {'id': RESTART, 'passed': True, 'status': 'PASS', 'payload_children': 2,
            'fixed_clock': 1000, 'reader_transport_calls': 0,
            'same_user': 'Default inherited Windows token; no alternate credentials/process token'}
        report['stage_source_after'] = pins(stage, data['project'])
        report['source_after'] = pins(ROOT, data['project'])
        report['source_before_after_stable'] = True
        report['passed'] = case_ok
    except BaseException as error:
        report.update(safe_failure(error))
    finally:
        try:
            if owned.exists():
                shutil.rmtree(owned)
            report['cleanup_complete'] = not owned.exists()
        except BaseException as error:
            report['cleanup_error_type'] = type(error).__name__
            report['cleanup_safe_diagnostic'] = safe_failure(error)
        report['application_denials'] = list(DENIALS)
        report['passed'] = report['passed'] and report['cleanup_complete'] and not DENIALS
        with output.open('x', encoding='utf-8', newline='\n') as stream:
            json.dump(report, stream, sort_keys=True, separators=(',', ':'), allow_nan=False)
            stream.write('\n')
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    sys.addaudithook(audit)
    try:
        if len(sys.argv) == 6 and sys.argv[1] == '_child':
            raise SystemExit(child(sys.argv[2], Path(sys.argv[3]), Path(sys.argv[4]), Path(sys.argv[5])))
        need(len(sys.argv) == 1, 'NO_EXTERNAL_ARGUMENTS')
        raise SystemExit(main())
    except SystemExit:
        raise
    except BaseException as error:
        print('WINDOWS_DPAPI_QA_ABORT:' + json.dumps(safe_failure(error),
              separators=(',', ':'), allow_nan=False), flush=True)
        raise SystemExit(1)
