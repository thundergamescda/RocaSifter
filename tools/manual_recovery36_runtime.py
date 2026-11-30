"""Held exact manual36 standard-unittest child; a new manual36 grant is required."""
import hashlib
from types import ModuleType, FunctionType
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import sys
import threading
import time
import traceback
import unittest

ROOT = Path(__file__).resolve().parents[1]
RUNROOT = ROOT.parent
TOOLS = ROOT / 'tools'
PACKAGES = RUNROOT / 'packages'
EVIDENCE = RUNROOT / 'evidence'
HELPER_SHA = '90810e98f0b56a4e35804262758bb54fcf297a37bab86bd1ff67e374e528de97'
INSTALLED_SHA = '4cf1ea2652049a7d5e6ff30141c1413813c076093ce30a7b4f38de5e85249d96'
CLOCK = time.perf_counter
EXPECTED_IDS = (
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_register_ack_never_saves_and_public_execute_cannot_auto_register",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_lost_saved_response_restart_exact_retry_and_reconcile_create_one_batch",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_existing_target_is_immutable_even_after_another_batch_is_selected",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_retire_before_execute_and_late_register_are_monotonic",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_reconcile_absent_key_tombstones_late_register_and_execute",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_changed_body_target_and_revision_reuse_never_saves",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_invalid_input_stale_and_deleted_target_can_retire_without_frozen_draft",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_atomic_writer_fault_rolls_back_receipt_summary_event_and_leaves_registered_pending",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_pricing_or_lost_presentation_after_commit_cannot_unsave_or_duplicate",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_legacy_existing_hash_and_row_id_are_observed_without_rewrite",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_deleted_saved_receipt_remains_saved_and_never_becomes_replacement",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_sports_slab_and_leading_zero_certificate_survive_lost_ack_restart",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_actual_same_store_signout_and_reauthentication_preserve_durable_ownership",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_new_store_binding_holds_old_unbound_draft_without_disclosing_body_or_mutating",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_unknown_json_and_credentials_are_not_retained",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_distinct_process_commit_retire_race_has_one_monotonic_outcome",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_distinct_process_exact_duplicate_commits_one_receipt_and_audit",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_exact_legacy_source_without_card_marker_remains_saved_review",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_actual_legacy_offline_profile_reopens_new_journal_without_new_authority",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_other_local_profile_cannot_see_input_and_return_to_original_recovers",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_unknown_profile_schema_stays_rejected_and_pending_ack_cannot_clear_input",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_independent_sqlite_writer_blocks_execute_until_its_transaction_releases",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_large_unrelated_history_does_not_block_registration_or_retirement",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_correlated_legacy_after_large_history_keeps_deleted_saved_source",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_candidate_bounds_ambiguity_and_text_false_positives_remain_closed",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_first_store_binding_requires_local_resolution_and_terminal_ack",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_distinct_process_registration_and_first_binding_linearize_without_orphaning",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_default_discovery_contains_only_declared_recovery_classes",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_retained_replay_keeps_unsafe_int_target_and_roundtrip_integrity",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_retained_float_replay_keeps_type_zero_sign_and_exponent_forms",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_retained_display_preserves_strings_leadingzeros_and_scalar_format",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_retained_raw_display_privacy_for_saved_ack_held_unknown_and_lists",
    "test_station_manual_recovery.ManualRecoveryHTTPTests.test_public_register_execute_lookup_reconcile_ack_and_late_execute",
    "test_station_manual_recovery.ManualRecoveryHTTPTests.test_registered_public_save_keeps_successful_receipt_response_shape",
    "test_station_manual_recovery.ManualRecoveryHTTPTests.test_unregistered_public_save_message_keeps_legacy_outcome_unknown",
    "test_station_manual_recovery.ManualRecoveryHTTPTests.test_public_status_raw_replay_preserves_unsafe_int_and_float_save_once",
)

REPORTS = frozenset(('manual36-summary.json', 'manual36-cases.json', 'manual36-custody-before.json', 'manual36-custody-after.json', 'manual36-processes.json'))


def require(value, code):
    if not value:
        raise RuntimeError(code)


def load_helper():
    path = TOOLS / 'scanner_intake79_desktop_runtime_helper.py'
    require(not any(p.is_symlink() for p in (path, *path.parents)), 'MANUAL36_HELPER_LINK')
    before = path.stat()
    raw = path.read_bytes()
    after = path.stat()
    stable_fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid',
                     'st_size', 'st_mtime_ns', 'st_ctime_ns')
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_mode & 0o222 == 0
        and len(raw) == 79894 and hashlib.sha256(raw).hexdigest() == HELPER_SHA
        and all(getattr(after, field) == getattr(before, field) for field in stable_fields), 'MANUAL36_HELPER_PIN')
    module = ModuleType('_manual36_runtime_helpers')
    module.__file__ = str(path)
    module.__package__ = ''
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), module.__dict__)
    return module


def save(name, value):
    require(name in REPORTS, 'MANUAL36_FIXED_REPORT')
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')
    require(len(raw) <= 4 * 1024 * 1024, 'MANUAL36_REPORT_BOUND')
    fd = os.open(EVIDENCE / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def custody(r, controls, control_pin):
    inputs, _ = r.pinned_json(TOOLS / 'manual_recovery36_inputs.json')
    require(set(inputs) == {'format', 'sources'} and inputs['format'] == 'stock-and-sleeve:manual-recovery36-inputs:v1'
        and type(inputs['sources']) is list and len(inputs['sources']) == 115, 'MANUAL36_INPUTS115')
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
    expected['tools/manual_recovery36_controls.json'] = {'path': 'tools/manual_recovery36_controls.json',
        'sha256': control_pin['sha256'], 'bytes': control_pin['bytes']}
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
    return {'source_inputs': 115, 'source_files': sorted(pins, key=lambda row: row['path']),
        'installed_ledger': installed_pin, 'package_files': sorted(package_pins, key=lambda row: row['path']), 'distributions': 18, 'regular_package_files': 1202}


class Result(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.records, self.active, self.events, self.extra_events = [], {}, [], []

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
        if ACTIVE_SPAWN:
            ACTIVE_SPAWN[0].begin(test.id())
        super().startTest(test)

    def stopTest(self, test):
        record = self.active.get(id(test))
        if record is not None:
            record['stop'] = CLOCK()
            record['elapsed'] = record['stop'] - record['start']
        self.event(test, 'STOP')
        if ACTIVE_SPAWN:
            try:
                ACTIVE_SPAWN[0].end(test.id())
            except BaseException:
                self.event(test, 'PROCESS_POSTFLIGHT_FAILURE')
                raise
        super().stopTest(test)
        self.active.pop(id(test), None)

    def addSuccess(self, test):
        self.event(test, 'PASS')
        super().addSuccess(test)

    def addFailure(self, test, error):
        self.event(test, 'FAILURE')
        super().addFailure(test, error)

    def addError(self, test, error):
        self.event(test, 'ERROR')
        super().addError(test, error)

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


def flatten(suite):
    result = []
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            result.extend(flatten(item))
        else:
            require(isinstance(item, unittest.TestCase), 'MANUAL36_NONCASE_LOADER_RESULT')
            result.append(item)
    return result


BEGAN = CLOCK()
ACTIVE_SPAWN = []


def main():
    report = {'source_sha': os.environ.get('SS_CI_SOURCE_SHA'), 'primary_outcome': 'UNRUN_PRECONDITION',
        'successful': False, 'candidate_import_attempted': False, 'loaded_ids': [], 'loader_errors': [],
        'postflight_errors': [], 'counts': {'run': 0, 'failures': 0, 'errors': 0, 'skips': 0, 'expected_failures': 0, 'unexpected_successes': 0},
        'process_network_denials': [], 'consumer_ready_claim': False, 'physical_scanner_claim': False}
    observed, before, controls, control_pin, foundation, initial_native, environment = None, None, None, None, None, None, None
    r, phase = None, 'preflight'
    def diagnose():
        try:
            traceback.print_exc()
        except BaseException:
            pass
    adapter, network, spawned = None, None, None
    def load_adapter():
        rows = {row['path']: row for row in controls['files']}
        expected = rows['tools/manual_recovery36_spawn.py']
        path = TOOLS / 'manual_recovery36_spawn.py'
        actual = r.pin_file(path, 1048576)
        require(actual['bytes'] == expected['bytes'] and actual['sha256'] == expected['sha256'],
                'MANUAL36_ADAPTER_SOURCE')
        value = ModuleType('_manual36_spawn_adapter')
        value.__file__, value.__package__ = str(path), ''
        sys.modules[value.__name__] = value
        raw = path.read_bytes()
        require(len(raw) == actual['bytes'] and hashlib.sha256(raw).hexdigest() == actual['sha256'],
                'MANUAL36_ADAPTER_EXEC_BYTES')
        exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), value.__dict__)
        return value
    interruption_requested = False
    finalizing = False
    def interrupted(signum, frame):
        nonlocal interruption_requested
        already_requested = interruption_requested
        interruption_requested = True
        report['interrupted_signal'] = signum
        report['successful'] = False
        report['intended_exit_code'] = 1 if report['candidate_import_attempted'] else 2
        if not finalizing and not already_requested:
            raise KeyboardInterrupt('MANUAL36_SIGNAL_INTERRUPTION')
    try:
        for selected_signal in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(selected_signal, interrupted)
        r = load_helper()
        require(len(sys.argv) == 1 and sys.platform == 'linux' and sys.version.split()[0] == '3.12.16'
            and Path.cwd() == ROOT and ROOT.name == 'source' and os.geteuid() > 0 and os.getegid() > 0
            and sys.flags.isolated and sys.flags.no_site and sys.flags.ignore_environment and sys.dont_write_bytecode
            and sys.base_prefix == '/opt/hostedtoolcache/Python/3.12.16/x64'
            and Path(sys.executable).resolve(strict=True).is_relative_to(Path(sys.base_prefix)), 'MANUAL36_EXACT_CHILD')
        fixed = dict(r.FIXED_ENV)
        receipts = {'SS_CI_SOURCE_SHA': r'[a-f0-9]{40}', 'SS_MANUAL36_CONTROLS_SHA256': r'[a-f0-9]{64}',
            'SS_MANUAL36_RUNTIME_SHA256': r'[a-f0-9]{64}', 'SS_DESKTOP_OWNER_NONCE': r'[a-f0-9]{32}',
            'SS_PLATFORM_RUNNER_TEMP': r'/[A-Za-z0-9_./-]{1,240}', 'SS_PLATFORM_IMAGE_VERSION': r'[0-9]{8}\.[0-9]+\.[0-9]+',
            'SS_PLATFORM_JOB_ID': r'[0-9]{1,24}'}
        require(set(os.environ) == set(fixed) | set(receipts) and all(os.environ[key] == value for key, value in fixed.items())
            and all(re.fullmatch(pattern, os.environ[key]) for key, pattern in receipts.items()), 'MANUAL36_CLOSED_ENVIRONMENT')
        environment = dict(os.environ)
        temporary = Path(environment['SS_PLATFORM_RUNNER_TEMP'])
        require(temporary.resolve(strict=True) == temporary and RUNROOT.parent == temporary
            and RUNROOT.name == 'manual36-' + environment['SS_DESKTOP_OWNER_NONCE'], 'MANUAL36_FRESH_OWNED_ROOT')
        for path in (RUNROOT, ROOT, PACKAGES, EVIDENCE, RUNROOT / 'runtime', RUNROOT / 'tmp'):
            info = path.lstat()
            require(stat.S_ISDIR(info.st_mode) and not path.is_symlink() and info.st_uid == os.geteuid()
                and info.st_mode & 0o077 == 0, 'MANUAL36_PRIVATE_DIRECTORY')
        require(not list(EVIDENCE.iterdir()) and not list((RUNROOT / 'runtime').iterdir())
            and not list((RUNROOT / 'tmp').iterdir()), 'MANUAL36_FRESH_EMPTY_RUNTIME')
        identity = r.process_identity(os.getpid())
        require(identity['no_new_privileges'] == 1 and identity['seccomp'] in (0, 2)
            and all(int(identity['capabilities'][name], 16) == 0 for name in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb')), 'MANUAL36_PROCESS_BOUNDARY')
        controls, control_pin = r.pinned_json(TOOLS / 'manual_recovery36_controls.json', environment['SS_MANUAL36_CONTROLS_SHA256'])
        require(set(controls) == {'format', 'source_count', 'files'} and controls['format'] == 'stock-and-sleeve:manual-recovery36-controls:v1'
            and type(controls['source_count']) is int and controls['source_count'] == 115, 'MANUAL36_CONTROL_SCOPE')
        runtime_pin = r.pin_file(Path(__file__).resolve(), 1048576)
        require(runtime_pin['sha256'] == environment['SS_MANUAL36_RUNTIME_SHA256'], 'MANUAL36_ACTUAL_RUNTIME_PIN')
        cases, _ = r.pinned_json(TOOLS / 'manual_recovery36_cases.json')
        require(set(cases) == {'format', 'expected_ids'} and cases['format'] == 'stock-and-sleeve:manual-recovery36-cases:v1'
            and cases['expected_ids'] == list(EXPECTED_IDS) and len(EXPECTED_IDS) == len(set(EXPECTED_IDS)) == 36, 'MANUAL36_EXACT_LITERAL_IDS')
        before = custody(r, controls, control_pin)
        home = Path(fixed['HOME'])
        require(not os.path.lexists(home), 'MANUAL36_FRESH_HOME')
        home.mkdir(mode=0o700)
        foundation = r.foundation_files()
        with Path('/sys/module/apparmor/parameters/enabled').open('rb') as stream:
            require(stream.read(17).strip() == b'Y', 'PLATFORM_DEFAULT_APPARMOR_ENABLED')
        sysctls = {}
        for path in ('/proc/sys/kernel/apparmor_restrict_unprivileged_userns', '/proc/sys/user/max_user_namespaces'):
            with Path(path).open('rb') as stream:
                raw = stream.read(65)
            require(len(raw) <= 64 and raw.strip().isdigit(), 'PLATFORM_EXISTING_USERNS_POLICY_VALUE')
            sysctls[path] = int(raw.strip())
        require(sysctls['/proc/sys/kernel/apparmor_restrict_unprivileged_userns'] == 1
            and sysctls['/proc/sys/user/max_user_namespaces'] > 0, 'PLATFORM_RESTRICTED_USERNS_POLICY_REMAINS_ENABLED')
        report['observed_userns_sysctls'] = sysctls
        initial_native = r.mapped_native_providers([os.getpid()])
        r.recheck_platform_files(initial_native['files'])
        save('manual36-custody-before.json', dict(before, process=identity, foundation=foundation, native=initial_native))
        sys.path[:0] = [str(PACKAGES), str(ROOT)]
        adapter = load_adapter()
        report['platform_spawn_providers'] = adapter.preload_platform(r)
        network = adapter.Network('root')
        sys.addaudithook(network.audit)
        phase = 'dependency-bootstrap'
        network.dependency_bootstrap(r)
        network.install_http()
        spawned = adapter.Spawn(sys.modules[__name__], r, controls, control_pin, before, network)
        ACTIVE_SPAWN.append(spawned)
        phase = 'loader'
        report['candidate_import_attempted'] = True
        loader = unittest.TestLoader()
        suite = loader.loadTestsFromNames(list(EXPECTED_IDS))
        report['loaded_ids'] = [case.id() for case in flatten(suite)]
        report['loader_errors'] = list(loader.errors)
        require(not loader.errors and report['loaded_ids'] == list(EXPECTED_IDS), 'MANUAL36_EXACT_LOADER')
        def make_result(*args, **kwargs):
            nonlocal observed
            observed = Result(*args, **kwargs)
            return observed
        phase = 'tests'
        completed = unittest.TextTestRunner(stream=sys.stderr, verbosity=2, resultclass=make_result, failfast=False, buffer=False).run(suite)
        passed = completed.testsRun == 36 and [row['id'] for row in completed.records] == list(EXPECTED_IDS)
        passed = passed and all(row['stop'] is not None and row['outcomes'] == ['PASS'] for row in completed.records)
        passed = passed and not any((completed.failures, completed.errors, completed.skipped, completed.expectedFailures,
            completed.unexpectedSuccesses, completed.extra_events, completed.shouldStop))
        report['primary_outcome'] = 'PASS' if passed else 'FAILED_OR_PARTIAL'
        phase = 'process-completion'
        report['process_completion'] = spawned.finish()
    except BaseException as error:
        report['primary_error'] = {'type': type(error).__name__, 'phase': phase}
        if report['candidate_import_attempted']:
            report['primary_outcome'] = 'INTERRUPTED' if isinstance(error, (KeyboardInterrupt, SystemExit)) else 'LOADER_ERROR' if phase == 'loader' else 'FAILED_OR_PARTIAL'
        diagnose()
    finally:
        finalizing = True
        if observed is not None:
            report['counts'] = {'run': observed.testsRun, 'failures': len(observed.failures), 'errors': len(observed.errors),
                'skips': len(observed.skipped), 'expected_failures': len(observed.expectedFailures), 'unexpected_successes': len(observed.unexpectedSuccesses)}
        try:
            save('manual36-cases.json', {'expected_ids': list(EXPECTED_IDS), 'records': observed.records if observed else [],
                'events': observed.events if observed else [], 'extra_events': observed.extra_events if observed else []})
        except BaseException as error:
            report['postflight_errors'].append({'phase': 'case-evidence', 'type': type(error).__name__})
            diagnose()
        if network is not None:
            report['process_network_denials'] = list(network.denials)
            report['approved_network_events'] = list(network.events)
        try:
            save('manual36-processes.json', report.get('process_completion') or {
                'successful': False, 'worker_births': sum(row['role'] == 'worker' for row in spawned.records) if spawned else 0,
                'tracker_births': sum(row['role'] == 'tracker' for row in spawned.records) if spawned else 0,
                'records': [{key: value for key, value in row.items() if key not in ('process', 'pidfd')}
                            for row in spawned.records] if spawned else []})
        except BaseException as error:
            report['postflight_errors'].append({'phase': 'process-evidence', 'type': type(error).__name__})
        if before is not None:
            after, providers = None, None
            for label in ('source-packages', 'foundation', 'initial-native', 'final-native', 'environment-process', 'threads'):
                try:
                    if label == 'source-packages':
                        after = custody(r, controls, control_pin)
                        require(after == before, 'MANUAL36_SOURCE_PACKAGE_BOOKENDS')
                    elif label == 'foundation':
                        r.recheck_platform_files(foundation or [])
                    elif label == 'initial-native':
                        r.recheck_platform_files((initial_native or {}).get('files', []))
                    elif label == 'final-native':
                        providers = r.mapped_native_providers([os.getpid()])
                        r.recheck_platform_files(providers['files'])
                    elif label == 'environment-process':
                        require(dict(os.environ) == environment and r.process_identity(os.getpid()) == identity, 'MANUAL36_ENV_PROCESS_BOOKEND')
                    else:
                        require(not [thread for thread in threading.enumerate() if thread is not threading.main_thread()], 'MANUAL36_TEST_THREADS_NOT_QUIET')
                except BaseException as error:
                    report['postflight_errors'].append({'phase': label, 'type': type(error).__name__})
                    diagnose()
            try:
                save('manual36-custody-after.json', {'custody': after, 'native': providers,
                    'process': identity, 'bookend_errors': list(report['postflight_errors'])})
            except BaseException as error:
                report['postflight_errors'].append({'phase': 'postflight-evidence', 'type': type(error).__name__})
                diagnose()
        report['successful'] = (report['primary_outcome'] == 'PASS' and not report['postflight_errors']
            and not report['process_network_denials'] and report.get('process_completion', {}).get('successful') is True
            and not interruption_requested and not report.get('interrupted_signal'))
        report['intended_exit_code'] = 0 if report['successful'] else 1 if report['candidate_import_attempted'] else 2
        try:
            save('manual36-summary.json', report)
        except BaseException:
            diagnose()
            return 1 if report['candidate_import_attempted'] else 2
    return report['intended_exit_code']


if __name__ == '__main__':
    raise SystemExit(main())

