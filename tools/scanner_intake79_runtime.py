"""Fixed79 standard-unittest child; managed scanner grant required, no browser mode."""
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
    "test_scanner_adapters.ScannerIntakeTests.test_existing_roca_fields_and_all_bins_are_preserved_without_price_rounding",
    "test_scanner_adapters.ScannerIntakeTests.test_required_games_and_additional_games_remain_distinct",
    "test_scanner_adapters.ScannerIntakeTests.test_missing_game_is_visible_and_not_relabelled_as_pokemon",
    "test_scanner_adapters.ScannerIntakeTests.test_tcgplayer_app_sku_cannot_become_square_sku",
    "test_scanner_adapters.ScannerIntakeTests.test_generic_sku_preserved_as_unconfirmed_source_identifier",
    "test_scanner_adapters.ScannerIntakeTests.test_only_explicit_square_sku_is_validated_for_override",
    "test_scanner_adapters.ScannerIntakeTests.test_tcgplayer_inventory_condition_finish_and_price_roles",
    "test_scanner_adapters.ScannerIntakeTests.test_market_reference_is_never_implicitly_approved_label_price",
    "test_scanner_adapters.ScannerIntakeTests.test_snapshot_and_add_quantities_require_deliberate_column_choice",
    "test_scanner_adapters.ScannerIntakeTests.test_duplicate_quantity_aliases_must_agree_or_be_explicitly_mapped",
    "test_scanner_adapters.ScannerIntakeTests.test_conflicting_condition_finish_is_not_silently_repaired",
    "test_scanner_adapters.ScannerIntakeTests.test_malformed_or_dangerous_money_never_becomes_a_positive_price",
    "test_scanner_adapters.ScannerIntakeTests.test_non_usd_cannot_silently_become_usd",
    "test_scanner_adapters.ScannerIntakeTests.test_invalid_quantities_reject_entire_batch_instead_of_truncating_or_absorbing",
    "test_scanner_adapters.ScannerIntakeTests.test_empty_names_extra_columns_duplicate_headers_and_bad_quotes_are_errors",
    "test_scanner_adapters.ScannerIntakeTests.test_unmapped_conflicting_aliases_do_not_silently_choose_identity",
    "test_scanner_adapters.ScannerIntakeTests.test_mapping_validates_missing_unknown_and_explicit_price_sources",
    "test_scanner_adapters.ScannerIntakeTests.test_bom_utf8_tsv_and_semicolon_are_supported",
    "test_scanner_adapters.ScannerIntakeTests.test_binary_encoding_control_characters_and_field_limits_fail_clearly",
    "test_scanner_adapters.ScannerIntakeTests.test_row_limit_counts_invalid_rows_too",
    "test_scanner_adapters.ScannerIntakeTests.test_grade_certificate_and_serial_variants_stay_in_identity",
    "test_scanner_adapters.ScannerIntakeTests.test_scanner_sequence_and_image_reference_preserve_stack_traceability",
    "test_scanner_adapters.ScannerIntakeTests.test_slab_conflicts_and_incomplete_grading_do_not_become_raw_nm_cards",
    "test_scanner_adapters.ScannerIntakeTests.test_manual_input_cannot_set_reviewed_or_inclusion_flags",
    "test_scanner_adapters.ScannerIntakeTests.test_spreadsheet_injection_is_neutralized_only_at_export_boundary",
    "test_scanner_identity_preservation.ScannerIdentityPreservationTests.test_001_csv_and_manual_keep_metadata_and_game_namespaces",
    "test_scanner_identity_preservation.ScannerIdentityPreservationTests.test_002_custom_sport_and_league_mapping_is_authoritative",
    "test_scanner_identity_preservation.ScannerIdentityPreservationTests.test_003_csv_limits_and_controls_reject_the_whole_batch",
    "test_scanner_identity_preservation.ScannerIdentityPreservationTests.test_004_manual_limits_and_controls_use_the_same_boundary",
    "test_scanner_identity_preservation.ScannerIdentityPreservationTests.test_005_full_physical_facts_separate_unchanged_legacy_fingerprints",
    "test_scanner_identity_preservation.ScannerIdentityPreservationTests.test_006_app_identifier_conflicts_include_leading_zeros_and_are_atomic",
    "test_scanner_identity_preservation.ScannerIdentityPreservationTests.test_007_app_sku_only_agreement_and_explicit_id_only_remain_valid",
    "test_scanner_identity_preservation.ScannerIdentityPreservationTests.test_008_canonical_and_inventory_identifier_namespaces_stay_independent",
    "test_scanner_identity_preservation.ScannerIdentityPreservationTests.test_009_empty_new_fields_keep_the_explicit_old_cache_hash",
    "test_scanner_identity_preservation.ScannerIdentityPreservationTests.test_010_sport_and_league_separate_research_and_specialized_status",
    "test_scanner_identity_preservation.ScannerIdentityPreservationTests.test_011_generic_evidence_cannot_supply_a_sport_or_league_price",
    "test_scanner_identity_preservation.ScannerIdentityPreservationTests.test_012_manual_lookup_queries_keep_sport_and_league_text",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_001_certificate_aliases_reject_physical_distinctions",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_002_serial_aliases_reject_physical_distinctions",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_003_identical_physical_aliases_preserve_trimmed_source",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_004_nfc_physical_aliases_keep_first_source_spelling",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_005_empty_physical_alias_does_not_override_nonempty_value",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_006_other_free_text_aliases_preserve_physical_distinctions",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_007_opaque_aliases_reject_all_text_normalization",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_008_opaque_aliases_accept_exact_trimmed_agreement",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_009_all_six_opaque_ids_are_preserved_separately",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_010_source_sku_alone_never_becomes_square_sku",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_011_explicit_square_sku_requires_twelve_ascii_digits",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_012_documented_printing_aliases_use_existing_meanings",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_013_unknown_printing_aliases_are_nfc_exact",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_014_documented_game_aliases_use_existing_meanings",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_015_custom_game_labels_cannot_agree_by_slug_alone",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_016_custom_game_agreement_keeps_first_readable_label",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_017_explicit_mapping_ignores_other_alias_columns",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_018_mixed_rows_preview_and_strict_atomic_refusal",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_019_header_compatibility_case_and_spacing_normalization_remains",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_020_duplicate_normalized_headers_still_refuse_import",
    "test_scanner_alias_identity.ScannerAliasIdentityTests.test_021_explicit_price_and_quantity_columns_remain_authoritative",
    "test_scanner_combined_finishes.CombinedFinishRegressionTests.test_known_normal_holo_and_reverse_aliases_match_separate_printing_identity",
    "test_scanner_combined_finishes.CombinedFinishRegressionTests.test_finish_normalization_preserves_required_and_additional_game_namespaces",
    "test_scanner_combined_finishes.CombinedFinishRegressionTests.test_later_conflicting_finish_is_an_atomic_import_error",
    "test_scanner_combined_finishes.CombinedFinishRegressionTests.test_matching_explicit_finish_alias_is_not_a_conflict_or_a_sku_override",
    "test_scanner_combined_finishes.CombinedFinishRegressionTests.test_unknown_treatments_are_not_inferred_from_the_last_foil_word",
    "test_scanner_combined_finishes.CombinedFinishRegressionTests.test_manual_raw_finish_and_explicit_slab_certificate_remain_separate",
    "test_intake_integration.IntakeIntegrationTests.test_mixed_game_file_survives_receipt_save_and_duplicate_retry",
    "test_intake_integration.IntakeIntegrationTests.test_market_only_rows_cannot_be_reviewed_labeled_received_or_traded_as_zero",
    "test_intake_integration.IntakeIntegrationTests.test_explicit_positive_price_or_deliberate_zero_confirmation_unlocks_review",
    "test_intake_integration.IntakeIntegrationTests.test_stock_snapshot_is_explicit_and_never_automatically_received",
    "test_intake_integration.IntakeIntegrationTests.test_manual_required_games_and_slab_metadata_survive_save_and_lock",
    "test_intake_integration.IntakeIntegrationTests.test_marketplace_ids_never_become_square_overrides_after_save",
    "test_intake_integration.IntakeIntegrationTests.test_sport_and_league_survive_csv_manual_save_and_original_manifest",
    "test_intake_integration.IntakeIntegrationTests.test_sport_league_edits_change_physical_review_and_lock_after_receiving",
    "test_intake_integration.IntakeIntegrationTests.test_app_identifier_conflict_is_atomic_before_receipt_creation",
    "test_intake_integration.IntakeIntegrationTests.test_legacy_locked_rows_allow_storage_edits_but_not_new_physical_facts",
    "test_intake_integration.IntakeIntegrationTests.test_legacy_manual_request_retries_reuse_the_saved_item",
    "test_intake_integration.IntakeIntegrationTests.test_card_game_edits_keep_batch_scope_consistent_and_cannot_erase_identity",
    "test_intake_integration.IntakeIntegrationTests.test_legacy_sku_and_explicit_square_override_are_preserved",
    "test_intake_integration.IntakeIntegrationTests.test_cli_strictness_and_legacy_quarter_price_behavior",
    "test_intake_integration.IntakeIntegrationTests.test_malformed_import_is_atomic_and_source_errors_are_actionable"
)
REPORTS = frozenset(('scanner79-summary.json', 'scanner79-cases.json', 'scanner79-custody-before.json', 'scanner79-custody-after.json'))


def require(value, code):
    if not value:
        raise RuntimeError(code)


def load_helper():
    path = TOOLS / 'scanner_intake79_desktop_runtime_helper.py'
    require(not any(p.is_symlink() for p in (path, *path.parents)), 'SCANNER79_HELPER_LINK')
    before = path.stat()
    raw = path.read_bytes()
    after = path.stat()
    stable_fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid',
                     'st_size', 'st_mtime_ns', 'st_ctime_ns')
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_mode & 0o222 == 0
        and len(raw) == 79894 and hashlib.sha256(raw).hexdigest() == HELPER_SHA
        and all(getattr(after, field) == getattr(before, field) for field in stable_fields), 'SCANNER79_HELPER_PIN')
    module = ModuleType('_scanner79_runtime_helpers')
    module.__file__ = str(path)
    module.__package__ = ''
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), module.__dict__)
    return module


def save(name, value):
    require(name in REPORTS, 'SCANNER79_FIXED_REPORT')
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')
    require(len(raw) <= 4 * 1024 * 1024, 'SCANNER79_REPORT_BOUND')
    fd = os.open(EVIDENCE / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def custody(r, controls, control_pin):
    inputs, _ = r.pinned_json(TOOLS / 'scanner_intake79_inputs.json')
    require(set(inputs) == {'format', 'sources'} and inputs['format'] == 'stock-and-sleeve:scanner-intake79-inputs:v1'
        and type(inputs['sources']) is list and len(inputs['sources']) == 115, 'SCANNER79_INPUTS115')
    expected, folded, pins = {}, set(), []
    for row in inputs['sources'] + controls['files']:
        require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'}, 'SCANNER79_PIN_ROW')
        name = row['path']
        require(type(name) is str and 0 < len(name) <= 512 and not Path(name).is_absolute()
            and '\\' not in name and ':' not in name and all(p not in ('', '.', '..') for p in name.split('/'))
            and not name.lower().endswith(('.pth', '.pyc', '.pyo', '.egg-link'))
            and '__pycache__' not in name.split('/') and Path(name).name not in ('sitecustomize.py', 'usercustomize.py'), 'SCANNER79_CANONICAL_SOURCE')
        if name in expected:
            require(expected[name] == row, 'SCANNER79_CONFLICTING_SOURCE_CONTROL_PIN')
            continue
        require(name.casefold() not in folded and type(row['bytes']) is int and row['bytes'] >= 0
            and re.fullmatch(r'[a-f0-9]{64}', row['sha256']), 'SCANNER79_UNIQUE_TYPED_PIN')
        expected[name] = row
        folded.add(name.casefold())
    expected['tools/scanner_intake79_controls.json'] = {'path': 'tools/scanner_intake79_controls.json',
        'sha256': control_pin['sha256'], 'bytes': control_pin['bytes']}
    actual_names, actual_dirs, entry_count = set(), set(), 0
    expected_dirs = {parent.as_posix() for name in expected for parent in Path(name).parents if parent != Path('.')}
    for path in ROOT.rglob('*'):
        entry_count += 1
        require(entry_count <= 2048, 'SCANNER79_SOURCE_ENTRY_BOUND')
        info = path.lstat()
        require(not path.is_symlink() and info.st_uid == os.geteuid(), 'SCANNER79_SOURCE_OWNERSHIP')
        name = path.relative_to(ROOT).as_posix()
        if stat.S_ISDIR(info.st_mode):
            require(name in expected_dirs, 'SCANNER79_UNDECLARED_SOURCE_DIRECTORY')
            actual_dirs.add(name)
        else:
            require(stat.S_ISREG(info.st_mode) and name in expected, 'SCANNER79_UNDECLARED_SOURCE_FILE')
            actual_names.add(name)
            pin = r.pin_file(path, 4 * 1024 * 1024)
            require(pin['bytes'] == expected[name]['bytes'] and pin['sha256'] == expected[name]['sha256'], 'SCANNER79_SOURCE_BYTES')
            pins.append(pin)
    require(actual_names == set(expected) and actual_dirs == expected_dirs, 'SCANNER79_EXACT_SOURCE_NAMESPACE')
    installed_pin, package_pins = r.verify_python_payload({'installed_files_sha256': INSTALLED_SHA})
    return {'source_inputs': 115, 'source_files': sorted(pins, key=lambda row: row['path']),
        'installed_ledger': installed_pin, 'package_files': sorted(package_pins, key=lambda row: row['path']), 'distributions': 18, 'regular_package_files': 1202}


class Result(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.records, self.active, self.events, self.extra_events = [], {}, [], []

    def event(self, test, outcome):
        require(len(self.events) < 20000, 'SCANNER79_EVENT_BOUND')
        entry = {'id': test.id(), 'event': outcome, 'at': CLOCK()}
        record = self.active.get(id(test))
        if record is None:
            self.extra_events.append(entry)
        elif outcome not in ('START', 'STOP', 'SUBTEST_PASS'):
            record['outcomes'].append(outcome)
        self.events.append(entry)

    def startTest(self, test):
        require(CLOCK() - BEGAN < 900, 'SCANNER79_CASE_DEADLINE')
        record = {'id': test.id(), 'start': CLOCK(), 'stop': None, 'elapsed': None, 'outcomes': []}
        self.records.append(record)
        self.active[id(test)] = record
        self.event(test, 'START')
        super().startTest(test)

    def stopTest(self, test):
        record = self.active.get(id(test))
        if record is not None:
            record['stop'] = CLOCK()
            record['elapsed'] = record['stop'] - record['start']
        self.event(test, 'STOP')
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
            require(isinstance(item, unittest.TestCase), 'SCANNER79_NONCASE_LOADER_RESULT')
            result.append(item)
    return result


BEGAN = CLOCK()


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
    probe_path = PACKAGES / 'urllib3/util/connection.py'
    probe = {'active': False, 'socket': None, 'creations': 0, 'binds': 0, 'events': []}
    main_thread_id = threading.get_ident()
    def probe_context():
        if not probe['active'] or threading.get_ident() != main_thread_id:
            return False
        owner = sys.modules.get('urllib3.util.connection')
        if type(owner) is not ModuleType or owner.__dict__.get('__file__') != str(probe_path):
            return False
        function = owner.__dict__.get('_has_ipv6')
        if type(function) is not FunctionType:
            return False
        frame = sys._getframe(1)
        try:
            for _ in range(16):
                if frame is None:
                    break
                if (frame.f_globals is owner.__dict__ and frame.f_code is function.__code__
                        and frame.f_code.co_filename == str(probe_path) and frame.f_code.co_name == '_has_ipv6'):
                    return True
                frame = frame.f_back
        finally:
            del frame
        return False
    def denied(event, args):
        if event == 'socket.__new__' and probe_context():
            if (probe['creations'] == 0 and len(args) == 4 and type(args[0]) is socket.socket
                    and tuple(args[1:]) == (socket.AF_INET6, socket.SOCK_STREAM, 0)):
                probe['socket'] = args[0]
                probe['creations'] = 1
                probe['events'].append({'event': event, 'family': int(socket.AF_INET6), 'type': int(socket.SOCK_STREAM),
                    'protocol': 0, 'context': 'urllib3.util.connection._has_ipv6'})
                return
        if event == 'socket.bind' and probe_context():
            if (probe['creations'] == 1 and probe['binds'] == 0 and len(args) == 2
                    and args[0] is probe['socket'] and args[1] == ('::1', 0)):
                probe['binds'] = 1
                probe['events'].append({'event': event, 'address': ['::1', 0], 'same_owned_socket': True})
                return
        if event in ('subprocess.Popen', 'os.system', 'os.exec', 'os.posix_spawn', 'os.fork', 'os.forkpty', 'pty.spawn',
                'socket.__new__', 'socket.bind', 'socket.connect', 'socket.getaddrinfo', 'socket.gethostbyname',
                'socket.gethostbyaddr', 'socket.getnameinfo', 'socket.sendto', 'socket.sendmsg'):
            require(len(report['process_network_denials']) < 128, 'SCANNER79_DENIAL_BOUND')
            report['process_network_denials'].append(event)
            raise RuntimeError('SCANNER79_PROCESS_OR_NETWORK_DENIED')
    def dependency_bootstrap():
        expected_pin = r.pin_file(probe_path, 4444)
        require(expected_pin['bytes'] == 4444 and expected_pin['sha256'] ==
            '2633bbdb69731e5ccb5cf4e4afd65605d86c7979cc5633126f50c92d5ad74a74', 'SCANNER79_EXACT_IPV6_PROBE_SOURCE')
        require('urllib3' not in sys.modules and 'urllib3.util.connection' not in sys.modules,
                'SCANNER79_COLD_DEPENDENCY_BOOTSTRAP')
        compiled_ipv6 = socket.has_ipv6
        require(type(compiled_ipv6) is bool, 'SCANNER79_IPV6_CAPABILITY_TYPE')
        closed, cleanup_error = True, None
        probe['active'] = True
        try:
            import urllib3.util.connection as connection
        finally:
            probe['active'] = False
            owned = probe['socket']
            if owned is not None:
                try:
                    closed = owned.fileno() == -1
                    if not closed:
                        owned.close()
                except BaseException as error:
                    closed, cleanup_error = False, type(error).__name__
            report['dependency_bootstrap'] = {'source_pin': expected_pin, 'compiled_ipv6': compiled_ipv6,
                'approved_events': list(probe['events']), 'creations': probe['creations'], 'binds': probe['binds'],
                'owned_socket_already_closed_by_library': closed, 'cleanup_error': cleanup_error,
                'phase_closed': True, 'connect_or_dns_admitted': False}
            probe['socket'] = None
        require(type(connection) is ModuleType and connection is sys.modules.get('urllib3.util.connection')
            and connection.__dict__.get('__file__') == str(probe_path), 'SCANNER79_BOOTSTRAP_MODULE_ORIGIN')
        result = connection.__dict__.get('HAS_IPV6')
        report['dependency_bootstrap']['observed_HAS_IPV6'] = result
        require(type(result) is bool and closed and cleanup_error is None and not report['process_network_denials']
            and probe['creations'] in (0, 1) and probe['binds'] in (0, 1)
            and (compiled_ipv6 or probe['creations'] == probe['binds'] == 0)
            and (not result or probe['creations'] == probe['binds'] == 1)
            and r.pin_file(probe_path, 4444) == expected_pin, 'SCANNER79_BOOTSTRAP_FINAL_PROOF')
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
            raise KeyboardInterrupt('SCANNER79_SIGNAL_INTERRUPTION')
    try:
        for selected_signal in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(selected_signal, interrupted)
        r = load_helper()
        require(len(sys.argv) == 1 and sys.platform == 'linux' and sys.version.split()[0] == '3.12.16'
            and Path.cwd() == ROOT and ROOT.name == 'source' and os.geteuid() > 0 and os.getegid() > 0
            and sys.flags.isolated and sys.flags.no_site and sys.flags.ignore_environment and sys.dont_write_bytecode
            and sys.base_prefix == '/opt/hostedtoolcache/Python/3.12.16/x64'
            and Path(sys.executable).resolve(strict=True).is_relative_to(Path(sys.base_prefix)), 'SCANNER79_EXACT_CHILD')
        fixed = dict(r.FIXED_ENV)
        receipts = {'SS_CI_SOURCE_SHA': r'[a-f0-9]{40}', 'SS_SCANNER79_CONTROLS_SHA256': r'[a-f0-9]{64}',
            'SS_SCANNER79_RUNTIME_SHA256': r'[a-f0-9]{64}', 'SS_DESKTOP_OWNER_NONCE': r'[a-f0-9]{32}',
            'SS_PLATFORM_RUNNER_TEMP': r'/[A-Za-z0-9_./-]{1,240}', 'SS_PLATFORM_IMAGE_VERSION': r'[0-9]{8}\.[0-9]+\.[0-9]+',
            'SS_PLATFORM_JOB_ID': r'[0-9]{1,24}'}
        require(set(os.environ) == set(fixed) | set(receipts) and all(os.environ[key] == value for key, value in fixed.items())
            and all(re.fullmatch(pattern, os.environ[key]) for key, pattern in receipts.items()), 'SCANNER79_CLOSED_ENVIRONMENT')
        environment = dict(os.environ)
        temporary = Path(environment['SS_PLATFORM_RUNNER_TEMP'])
        require(temporary.resolve(strict=True) == temporary and RUNROOT.parent == temporary
            and RUNROOT.name == 'scanner79-' + environment['SS_DESKTOP_OWNER_NONCE'], 'SCANNER79_FRESH_OWNED_ROOT')
        for path in (RUNROOT, ROOT, PACKAGES, EVIDENCE, RUNROOT / 'runtime', RUNROOT / 'tmp'):
            info = path.lstat()
            require(stat.S_ISDIR(info.st_mode) and not path.is_symlink() and info.st_uid == os.geteuid()
                and info.st_mode & 0o077 == 0, 'SCANNER79_PRIVATE_DIRECTORY')
        require(not list(EVIDENCE.iterdir()) and not list((RUNROOT / 'runtime').iterdir())
            and not list((RUNROOT / 'tmp').iterdir()), 'SCANNER79_FRESH_EMPTY_RUNTIME')
        identity = r.process_identity(os.getpid())
        require(identity['no_new_privileges'] == 1 and identity['seccomp'] in (0, 2)
            and all(int(identity['capabilities'][name], 16) == 0 for name in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb')), 'SCANNER79_PROCESS_BOUNDARY')
        controls, control_pin = r.pinned_json(TOOLS / 'scanner_intake79_controls.json', environment['SS_SCANNER79_CONTROLS_SHA256'])
        require(set(controls) == {'format', 'source_count', 'files'} and controls['format'] == 'stock-and-sleeve:scanner-intake79-controls:v1'
            and type(controls['source_count']) is int and controls['source_count'] == 115, 'SCANNER79_CONTROL_SCOPE')
        runtime_pin = r.pin_file(Path(__file__).resolve(), 1048576)
        require(runtime_pin['sha256'] == environment['SS_SCANNER79_RUNTIME_SHA256'], 'SCANNER79_ACTUAL_RUNTIME_PIN')
        cases, _ = r.pinned_json(TOOLS / 'scanner_intake79_cases.json')
        require(set(cases) == {'format', 'expected_ids'} and cases['format'] == 'stock-and-sleeve:scanner-intake79-cases:v1'
            and cases['expected_ids'] == list(EXPECTED_IDS) and len(EXPECTED_IDS) == len(set(EXPECTED_IDS)) == 79, 'SCANNER79_EXACT_LITERAL_IDS')
        before = custody(r, controls, control_pin)
        home = Path(fixed['HOME'])
        require(not os.path.lexists(home), 'SCANNER79_FRESH_HOME')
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
        save('scanner79-custody-before.json', dict(before, process=identity, foundation=foundation, native=initial_native))
        sys.path[:0] = [str(PACKAGES), str(ROOT)]
        sys.addaudithook(denied)
        phase = 'dependency-bootstrap'
        dependency_bootstrap()
        phase = 'loader'
        report['candidate_import_attempted'] = True
        loader = unittest.TestLoader()
        suite = loader.loadTestsFromNames(list(EXPECTED_IDS))
        report['loaded_ids'] = [case.id() for case in flatten(suite)]
        report['loader_errors'] = list(loader.errors)
        require(not loader.errors and report['loaded_ids'] == list(EXPECTED_IDS), 'SCANNER79_EXACT_LOADER')
        def make_result(*args, **kwargs):
            nonlocal observed
            observed = Result(*args, **kwargs)
            return observed
        phase = 'tests'
        completed = unittest.TextTestRunner(stream=sys.stderr, verbosity=2, resultclass=make_result, failfast=False, buffer=False).run(suite)
        passed = completed.testsRun == 79 and [row['id'] for row in completed.records] == list(EXPECTED_IDS)
        passed = passed and all(row['stop'] is not None and row['outcomes'] == ['PASS'] for row in completed.records)
        passed = passed and not any((completed.failures, completed.errors, completed.skipped, completed.expectedFailures,
            completed.unexpectedSuccesses, completed.extra_events, completed.shouldStop))
        report['primary_outcome'] = 'PASS' if passed else 'FAILED_OR_PARTIAL'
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
            save('scanner79-cases.json', {'expected_ids': list(EXPECTED_IDS), 'records': observed.records if observed else [],
                'events': observed.events if observed else [], 'extra_events': observed.extra_events if observed else []})
        except BaseException as error:
            report['postflight_errors'].append({'phase': 'case-evidence', 'type': type(error).__name__})
            diagnose()
        if before is not None:
            after, providers = None, None
            for label in ('source-packages', 'foundation', 'initial-native', 'final-native', 'environment-process', 'threads'):
                try:
                    if label == 'source-packages':
                        after = custody(r, controls, control_pin)
                        require(after == before, 'SCANNER79_SOURCE_PACKAGE_BOOKENDS')
                    elif label == 'foundation':
                        r.recheck_platform_files(foundation or [])
                    elif label == 'initial-native':
                        r.recheck_platform_files((initial_native or {}).get('files', []))
                    elif label == 'final-native':
                        providers = r.mapped_native_providers([os.getpid()])
                        r.recheck_platform_files(providers['files'])
                    elif label == 'environment-process':
                        require(dict(os.environ) == environment and r.process_identity(os.getpid()) == identity, 'SCANNER79_ENV_PROCESS_BOOKEND')
                    else:
                        require(not [thread for thread in threading.enumerate() if thread is not threading.main_thread()], 'SCANNER79_TEST_THREADS_NOT_QUIET')
                except BaseException as error:
                    report['postflight_errors'].append({'phase': label, 'type': type(error).__name__})
                    diagnose()
            try:
                save('scanner79-custody-after.json', {'custody': after, 'native': providers,
                    'process': identity, 'bookend_errors': list(report['postflight_errors'])})
            except BaseException as error:
                report['postflight_errors'].append({'phase': 'postflight-evidence', 'type': type(error).__name__})
                diagnose()
        report['successful'] = (report['primary_outcome'] == 'PASS' and not report['postflight_errors']
            and not report['process_network_denials'] and not interruption_requested and not report.get('interrupted_signal'))
        report['intended_exit_code'] = 0 if report['successful'] else 1 if report['candidate_import_attempted'] else 2
        try:
            save('scanner79-summary.json', report)
        except BaseException:
            diagnose()
            return 1 if report['candidate_import_attempted'] else 2
    return report['intended_exit_code']


if __name__ == '__main__':
    raise SystemExit(main())
