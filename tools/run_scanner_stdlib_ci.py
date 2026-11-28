"""Fixed 64-case, stdlib-only functional CI; disabled until a fresh Root grant."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
PYTHON = Path('/opt/hostedtoolcache/Python/3.12.16/x64/bin/python3.12')
PARENT = '5a32af032bdbc0555e0d3a77fd90d21a0dfca6ac'
ENV = {'PATH', 'LANG', 'LC_ALL', 'HOME', 'RUNNER_TEMP', 'SS_SCANNER_SOURCE_SHA',
       'SS_SCANNER_PARENT_SHA', 'SS_SCANNER_RUN_ID', 'SS_SCANNER_ATTEMPT',
       'SS_SCANNER_IMAGE_VERSION', 'SS_SCANNER_GRANT_SHA256'}
MODULES = ('test_scanner_adapters', 'test_scanner_identity_preservation',
           'test_scanner_alias_identity', 'test_scanner_combined_finishes')
STAGED = frozenset(('scanner_adapters.py', 'pricing_review.py', 'intake_physical_identity.py',
                   *(name + '.py' for name in MODULES)))
NAMES = STAGED | {'tools/run_scanner_stdlib_ci.py'}
MAX_FILE = 128 * 1024
STARTED = time.monotonic()
DENIED = []


class ScannerCIFailure(RuntimeError):
    pass


def need(value, code):
    if not value:
        raise ScannerCIFailure(code)


def safe_error(error):
    name = type(error).__name__
    allowed = {'ScannerCIFailure', 'OSError', 'PermissionError', 'FileNotFoundError',
               'ValueError', 'TypeError', 'KeyError', 'JSONDecodeError', 'MemoryError'}
    return {'error_type': name if name in allowed else 'UnexpectedException',
            'error_code': str(error) if type(error) is ScannerCIFailure
            and re.fullmatch(r'[A-Z_]{1,64}', str(error)) else 'SCANNER_CI_FAILED'}


def digest(value):
    need(type(value) is str and re.fullmatch(r'[a-f0-9]{64}', value), 'INVALID_DIGEST')
    return value


def read(path, maximum=MAX_FILE):
    path = Path(path)
    need(path.is_absolute() and not any(p.is_symlink() for p in (path, *path.parents)), 'UNSAFE_PATH')
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 <= before.st_size <= maximum, 'UNSAFE_FILE')
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_nlink)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        need(identity(os.fstat(stream.fileno())) == identity(before), 'OPEN_FILE_CHANGED')
        raw = stream.read(maximum + 1)
        need(len(raw) == before.st_size and identity(os.fstat(stream.fileno())) == identity(before)
             == identity(path.lstat()), 'FILE_CHANGED')
    return raw, {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
                 'device': before.st_dev, 'inode': before.st_ino}


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'DUPLICATE_JSON_KEY')
        result[key] = value
    return result


def document(path, expected=None):
    raw, pin = read(path)
    need(expected is None or pin['sha256'] == digest(expected), 'JSON_PIN')
    value = json.loads(raw.decode('utf-8', errors='strict'), object_pairs_hook=unique,
                       parse_constant=lambda _: need(False, 'NONFINITE_JSON'))
    need(type(value) is dict, 'JSON_OBJECT_REQUIRED')
    return value, pin


def status():
    raw = Path('/proc/self/status').read_bytes()
    need(len(raw) <= 65536, 'STATUS_BOUND')
    fields = dict(line.split(':', 1) for line in raw.decode('ascii').splitlines() if ':' in line)
    need(fields['NoNewPrivs'].strip() == '1', 'NNP_REQUIRED')
    for name in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb'):
        need(int(fields[name].strip(), 16) == 0, 'CAPABILITIES_REQUIRED_ZERO')
    return {key: fields[key].strip() for key in ('NoNewPrivs', 'CapInh', 'CapPrm', 'CapEff', 'CapAmb', 'CapBnd', 'Seccomp')}


class Quiet(io.TextIOBase):
    def __init__(self):
        self.count = 0
        self.hashed = hashlib.sha256()

    def write(self, value):
        need(type(value) is str and len(value) <= 256 * 1024, 'TEST_OUTPUT_BOUND')
        raw = value.encode('utf-8', errors='strict')
        self.count += len(raw)
        need(self.count <= 512 * 1024, 'TEST_OUTPUT_BOUND')
        self.hashed.update(raw)
        return len(value)

    def facts(self):
        return {'bytes': self.count, 'sha256': self.hashed.hexdigest(), 'raw_output_exported': False}


def audit(event, args):
    if event.startswith(('socket.', 'subprocess.', 'os.exec', 'os.spawn', 'os.posix_spawn')) or event in ('os.system', 'ctypes.dlopen', 'pty.spawn'):
        if len(DENIED) < 32:
            DENIED.append(event if event in ('socket.__new__', 'socket.connect', 'socket.bind', 'subprocess.Popen', 'os.system', 'ctypes.dlopen') else 'BLOCKED_NETWORK_OR_PROCESS_EVENT')
        raise ScannerCIFailure('NETWORK_OR_PROCESS_NOT_ALLOWED')


class Result(unittest.TestResult):
    def __init__(self, expected, stage):
        super().__init__()
        self.expected, self.events, self.subtests = set(expected), [], 0
        self.stage, self.problems = stage, []

    def problem(self, test, error):
        need(len(self.problems) < 128, 'FAILURE_FACT_COUNT_BOUND')
        frames, trace, depth = [], error[2], 0
        while trace is not None and depth < 64:
            path = Path(trace.tb_frame.f_code.co_filename)
            if path.parent == self.stage and path.name in STAGED:
                frames.append({'source': path.name, 'line': trace.tb_lineno})
            trace, depth = trace.tb_next, depth + 1
        name = error[0].__name__
        self.problems.append({'id': test.id(), 'error_type': name if name in
            ('AssertionError', 'IntakeValidationError', 'PhysicalIdentityError', 'ValueError',
             'KeyError', 'TypeError', 'ScannerCIFailure') else 'UnexpectedException',
            'owned_source_frames': frames, 'frame_depth_truncated': trace is not None,
            'exception_message_args_locals_and_raw_traceback_exported': False})

    def event(self, test, kind):
        identity = test.id()
        need(identity in self.expected and len(self.events) < 256, 'UNEXPECTED_CASE_OR_EVENT_BOUND')
        self.events.append({'id': identity, 'event': kind})

    def startTest(self, test):
        self.event(test, 'start')
        super().startTest(test)

    def addSuccess(self, test):
        self.event(test, 'success')

    def addFailure(self, test, error):
        self.problem(test, error)
        self.event(test, 'failure')
        self.failures.append((test, 'ASSERTION_DETAILS_PRIVATE'))

    def addError(self, test, error):
        self.problem(test, error)
        self.event(test, 'error')
        self.errors.append((test, 'EXCEPTION_DETAILS_PRIVATE'))

    def addSkip(self, test, reason):
        self.event(test, 'skip')
        self.skipped.append((test, 'REASON_PRIVATE'))

    def addExpectedFailure(self, test, error):
        self.event(test, 'expected_failure')
        self.expectedFailures.append((test, 'DETAILS_PRIVATE'))

    def addUnexpectedSuccess(self, test):
        self.event(test, 'unexpected_success')
        self.unexpectedSuccesses.append(test)

    def addSubTest(self, test, subtest, error):
        self.subtests += 1
        need(self.subtests <= 50000, 'SUBTEST_COUNT_BOUND')
        if error is not None:
            self.problem(test, error)
            self.event(test, 'subtest_failure')
            self.failures.append((test, 'SUBTEST_DETAILS_PRIVATE'))


def flattened(suite):
    for child in suite:
        if isinstance(child, unittest.TestSuite):
            yield from flattened(child)
        else:
            yield child


def main():
    need(sys.platform == 'linux' and sys.version_info[:3] == (3, 12, 16)
         and Path(sys.executable).resolve() == PYTHON.resolve()
         and sys.flags.isolated == 1 and sys.flags.no_site == 1 and sys.dont_write_bytecode,
         'FIXED_PLATFORM_PYTHON_FLAGS')
    need(os.geteuid() != 0 and set(os.environ) == ENV and os.environ['PATH'] == '/usr/bin:/bin'
         and os.environ['LANG'] == os.environ['LC_ALL'] == 'C.UTF-8', 'SCRUBBED_NONROOT_ENVIRONMENT')
    need(re.fullmatch(r'[a-f0-9]{40}', os.environ['SS_SCANNER_SOURCE_SHA'])
         and os.environ['SS_SCANNER_PARENT_SHA'] == PARENT
         and re.fullmatch(r'[1-9][0-9]{0,23}', os.environ['SS_SCANNER_RUN_ID'])
         and os.environ['SS_SCANNER_ATTEMPT'] == '1'
         and re.fullmatch(r'[0-9]{8}\.[0-9]+\.[0-9]+', os.environ['SS_SCANNER_IMAGE_VERSION']), 'PLATFORM_METADATA')
    foundation = {'python': read(PYTHON.resolve(), 32 * 1024 * 1024)[1],
                  'version': sys.version, 'uid': os.geteuid(), 'security': status(),
                  'image_version': os.environ['SS_SCANNER_IMAGE_VERSION'],
                  'scope': 'Fresh GitHub ubuntu24 stdlib functional tests only; platform native providers trusted, no shipping claim.'}
    grant, grant_pin = document(ROOT / 'tools/scanner_stdlib_ci_grant.json', os.environ['SS_SCANNER_GRANT_SHA256'])
    need(set(grant) == {'format', 'execution_hold', 'host_execution_admitted', 'source_manifest_sha256', 'source_review_sha256', 'foundation_scope'}
         and grant['format'] == 'stock-and-sleeve:scanner-stdlib-ci-grant:v1'
         and grant['execution_hold'] is None and grant['host_execution_admitted'] is True
         and grant['foundation_scope'] == 'fresh-github-ubuntu24-python31216-stdlib-functional-only', 'ROOT_ADMISSION_REQUIRED')
    digest(grant['source_review_sha256'])
    manifest, manifest_pin = document(ROOT / 'tools/scanner_stdlib_ci_source.json', grant['source_manifest_sha256'])
    need(set(manifest) == {'format', 'expected_parent', 'files', 'case_ids', 'excluded_integration_case_ids'}
         and manifest['format'] == 'stock-and-sleeve:scanner-stdlib-ci-source:v1' and manifest['expected_parent'] == PARENT
         and type(manifest['files']) is list and len(manifest['files']) == 8
         and {row['path'] for row in manifest['files']} == NAMES, 'EXACT_SOURCE_LEDGER')
    expected = manifest['case_ids']
    need(type(expected) is list and len(expected) == len(set(expected)) == 64
         and all(type(name) is str and re.fullmatch(r'test_scanner_[a-z_]+\.[A-Za-z]+Tests\.test_[a-zA-Z0-9_]+', name) for name in expected)
         and len(manifest['excluded_integration_case_ids']) == 15, 'FIXED_64_CASE_CONTRACT')
    source_pins, source_raw = {}, {}
    for row in manifest['files']:
        need(set(row) == {'path', 'bytes', 'sha256'} and type(row['bytes']) is int and 0 < row['bytes'] <= MAX_FILE, 'SOURCE_ROW')
        raw, pin = read(ROOT / row['path'])
        need(len(raw) == row['bytes'] and pin['sha256'] == digest(row['sha256']), 'SOURCE_HASH')
        source_pins[row['path']], source_raw[row['path']] = pin, raw
    temporary = Path(os.environ['RUNNER_TEMP'])
    need(temporary.is_absolute() and temporary == Path(os.environ['HOME'])
         and not any(p.is_symlink() for p in (temporary, *temporary.parents)) and temporary.is_dir(), 'OWNED_TEMP_PARENT')
    stage = Path(tempfile.mkdtemp(prefix='stock-sleeve-scanner-', dir=temporary))
    stage_identity = stage.lstat()
    stage_files, result, failure, complete, cleaned, bookends = {}, None, None, False, False, False
    source_after, python_after = {}, None
    captured_out, captured_err = Quiet(), Quiet()
    def deadline(*_):
        raise ScannerCIFailure('SCANNER_TEST_DEADLINE')
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(120)
    try:
        for name in sorted(STAGED):
            fd = os.open(stage / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(source_raw[name])
            stage_files[name] = read(stage / name)[1]
            need(stage_files[name]['sha256'] == source_pins[name]['sha256'], 'STAGED_SOURCE_HASH')
        need(stat.S_ISDIR(stage_identity.st_mode) and stage_identity.st_uid == os.geteuid()
             and stage_identity.st_mode & 0o077 == 0, 'PRIVATE_STAGE')
        sys.path.insert(0, str(stage))
        sys.addaudithook(audit)
        with contextlib.redirect_stdout(captured_out), contextlib.redirect_stderr(captured_err):
            suite = unittest.defaultTestLoader.loadTestsFromNames(MODULES)
            observed = [case.id() for case in flattened(suite)]
            need(len(observed) == len(set(observed)) == 64 and set(observed) == set(expected), 'LOADED_CASE_SET')
            result = Result(expected, stage)
            suite.run(result)
        starts = [row['id'] for row in result.events if row['event'] == 'start']
        successes = [row['id'] for row in result.events if row['event'] == 'success']
        complete = (result.testsRun == 64 and len(starts) == len(set(starts)) == 64
                    and set(starts) == set(expected) and len(successes) == len(set(successes)) == 64
                    and set(successes) == set(expected) and len(result.events) == 128
                    and not any((result.errors, result.failures, result.skipped, result.expectedFailures, result.unexpectedSuccesses, DENIED)))
    except BaseException as error:
        failure = safe_error(error)
    finally:
        signal.alarm(0)
        try:
            for name, pin in source_pins.items():
                source_after[name] = read(ROOT / name)[1]
                need(source_after[name] == pin, 'FINAL_SOURCE_CHANGED')
            python_after = read(PYTHON.resolve(), 32 * 1024 * 1024)[1]
            need(document(ROOT / 'tools/scanner_stdlib_ci_source.json')[1] == manifest_pin
                 and document(ROOT / 'tools/scanner_stdlib_ci_grant.json')[1] == grant_pin
                 and python_after == foundation['python'], 'FINAL_PLATFORM_SOURCE_BOOKEND')
            need(status() == foundation['security'], 'FINAL_SECURITY_CHANGED')
            bookends = True
            actual = stage.lstat()
            need((actual.st_dev, actual.st_ino, actual.st_uid) == (stage_identity.st_dev, stage_identity.st_ino, os.geteuid())
                 and stat.S_ISDIR(actual.st_mode) and not stage.is_symlink(), 'STAGE_IDENTITY_CHANGED')
            need({path.name for path in stage.iterdir()} == set(stage_files), 'UNEXPECTED_STAGE_ENTRY')
            for name, pin in stage_files.items():
                need(read(stage / name)[1] == pin, 'STAGED_SOURCE_CHANGED')
            for name in stage_files:
                (stage / name).unlink()
            stage.rmdir()
            cleaned = True
        except BaseException:
            complete = False
            failure = failure or {'error_type': 'ScannerCIFailure', 'error_code': 'FINAL_BOOKEND_OR_OWNED_CLEANUP_FAILED'}
    report = {'format': 'stock-and-sleeve:scanner-stdlib-functional-result:v1', 'successful': complete and cleaned,
              'source_sha': os.environ['SS_SCANNER_SOURCE_SHA'], 'parent_sha': PARENT,
              'run_id': os.environ['SS_SCANNER_RUN_ID'], 'attempt': 1, 'job_key': 'scanner_stdlib_64',
              'foundation': foundation, 'grant': grant_pin, 'manifest': manifest_pin, 'source_pins_before': source_pins,
              'source_pins_after': source_after, 'python_after': python_after,
              'source_platform_bookends_verified': bookends,
              'selected_case_ids': expected, 'excluded_integration_case_ids': manifest['excluded_integration_case_ids'],
              'tests_run': result.testsRun if result else 0, 'events': result.events if result else [],
              'failure_facts': result.problems if result else [],
              'subtests_observed': result.subtests if result else 0, 'denied_events': DENIED,
              'captured_stdout': captured_out.facts(), 'captured_stderr': captured_err.facts(),
              'failure': failure, 'owned_stage_removed': cleaned, 'elapsed_seconds': round(time.monotonic() - STARTED, 3),
              'owned_stage': {'name': stage.name, 'device': stage_identity.st_dev,
                  'inode': stage_identity.st_ino, 'uid': stage_identity.st_uid,
                  'mode': stat.S_IMODE(stage_identity.st_mode), 'source_pins': stage_files},
              'excluded15_integration_runtime': 'UNRUN', 'hardware_live_square_or_shipping_readiness': False}
    raw = json.dumps(report, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)
    need(len(raw) <= 256 * 1024, 'RESULT_BOUND')
    print('SS_SCANNER_RESULT ' + raw, flush=True)
    need(complete and cleaned, 'SCANNER_FUNCTIONAL_ACCEPTANCE_FAILED')


if __name__ == '__main__':
    try:
        main()
    except BaseException as error:
        print('SS_SCANNER_FAILURE ' + json.dumps(dict(safe_error(error), successful=False), separators=(',', ':')), flush=True)
        raise SystemExit(1)
