"""Private SOURCE-ONLY compiled-update QA pipeline; no execution authority.

Normal-venv -m entry with exactly one fixed private request and its SHA256.
Production publisher policy stays EMPTY. Fixture signing is confined to the
separately pinned preparer and its copied QA roots. No arbitrary code/key input.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

from tools import windows31410_build_lane as control

ROOT = control.ROOT
ROOT_ADMISSION = control.ROOT_ADMISSION
EXPECTED_SOURCE_COUNT = control.EXPECTED_SOURCE_COUNT
QA_SOURCE_BUNDLE_PATH = control.QA_SOURCE_BUNDLE_PATH
QA_SOURCE_BUNDLE_SHA256 = control.QA_SOURCE_BUNDLE_SHA256
QA_SOURCE_PINS = control.QA_SOURCE_PINS
QA_PREPARER_TEST_IDS = control.QA_PREPARER_TEST_IDS
QA_ACTOR_TEST_IDS = control.QA_ACTOR_TEST_IDS
QA_HISTORICAL_OVERRIDES = control.QA_HISTORICAL_OVERRIDES
QA_JOB_KEY = control.QA_JOB_KEY
QA_INCLUDE_CU07 = control.QA_INCLUDE_CU07
QA_CHILD_TIMEOUT_SECONDS = control.QA_CHILD_TIMEOUT_SECONDS
MAX_LOG = control.MAX_LOG
LaneFailure = control.LaneFailure
require, regular, sha, wrapper = control.require, control.regular, control.sha, control.wrapper

def qa_source_preflight():
    require(type(EXPECTED_SOURCE_COUNT) is int and EXPECTED_SOURCE_COUNT == 734,
            'QA_FINAL_SOURCE_SELECTION_NOT_BOUND')
    require(type(QA_SOURCE_BUNDLE_SHA256) is str
        and re.fullmatch('[a-f0-9]{64}', QA_SOURCE_BUNDLE_SHA256),
        'QA_SOURCE_BUNDLE_NOT_FROZEN')
    for name, expected in QA_SOURCE_PINS.items():
        require(type(expected) is str and re.fullmatch('[a-f0-9]{64}', expected)
            and sha(ROOT / name) == expected, 'QA_FROZEN_SOURCE_PIN_REQUIRED')
    require(sha(ROOT / QA_SOURCE_BUNDLE_PATH, 2 * 1024 * 1024) == QA_SOURCE_BUNDLE_SHA256,
            'QA_SOURCE_BUNDLE_PIN_REQUIRED')
    require(type(QA_PREPARER_TEST_IDS) is tuple and len(QA_PREPARER_TEST_IDS) == 34
        and len(set(QA_PREPARER_TEST_IDS)) == 34
        and type(QA_ACTOR_TEST_IDS) is tuple and 0 < len(QA_ACTOR_TEST_IDS) <= 64
        and len(set(QA_ACTOR_TEST_IDS)) == len(QA_ACTOR_TEST_IDS),
        'QA_EXACT_SOURCE_UNIT_IDS_NOT_FROZEN')
    require(type(QA_CHILD_TIMEOUT_SECONDS) is int and 0 < QA_CHILD_TIMEOUT_SECONDS <= 10800,
            'QA_PIPELINE_TIMEOUT_NOT_FROZEN')


def qa_canonical(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True,
        separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')


def qa_new_bytes(path, raw, limit):
    require(type(raw) is bytes and len(raw) <= limit
        and not os.path.lexists(path), 'QA_EXCLUSIVE_OUTPUT_REQUIRED')
    for parent in path.parents:
        regular(parent, directory=True)
    with path.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    require(regular(path).st_size == len(raw)
        and sha(path, limit) == hashlib.sha256(raw).hexdigest(), 'QA_OUTPUT_READBACK')


def qa_json(path, expected, limit=4 * 1024 * 1024):
    from tools.windows_frozen_cli_smoke import _json as strict_json
    require(type(expected) is str and re.fullmatch('[a-f0-9]{64}', expected)
        and regular(path).st_size <= limit and sha(path, limit) == expected,
        'QA_PINNED_JSON_REQUIRED')
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected, 'QA_JSON_READBACK')
    value = strict_json(raw)
    require(type(value) is dict, 'QA_JSON_OBJECT_REQUIRED')
    return value


def qa_blob(value, limit):
    import base64
    require(type(value) is dict and set(value) == {'bytes', 'sha256', 'base64'}
        and type(value['bytes']) is int and 0 < value['bytes'] <= limit
        and type(value['sha256']) is str and re.fullmatch('[a-f0-9]{64}', value['sha256'])
        and type(value['base64']) is str and value['base64'].isascii()
        and len(value['base64']) <= ((limit + 2) // 3) * 4, 'QA_CLOSED_BLOB_REQUIRED')
    raw = base64.b64decode(value['base64'], validate=True)
    require(len(raw) == value['bytes'] and hashlib.sha256(raw).hexdigest() == value['sha256']
        and base64.b64encode(raw).decode('ascii') == value['base64'], 'QA_BLOB_BYTES_REQUIRED')
    return raw


def qa_stage_exact_source(qa_work, preparer):
    bundle = qa_json(ROOT / QA_SOURCE_BUNDLE_PATH, QA_SOURCE_BUNDLE_SHA256, 2 * 1024 * 1024)
    require(set(bundle) == {'format', 'selection', 'provenance', 'overrides'}
        and bundle['format'] == 'stock-sleeve:portable-native-update-qa-source-bundle:v1'
        and type(bundle['overrides']) is list and len(bundle['overrides']) == 3,
        'QA_CLOSED_STAGING_BUNDLE_REQUIRED')
    selected_raw = qa_blob(bundle['selection'], 1024 * 1024)
    provenance_raw = qa_blob(bundle['provenance'], 1024 * 1024)
    require(hashlib.sha256(selected_raw).hexdigest() == preparer.APPROVED_SELECTION_SHA256
        and hashlib.sha256(provenance_raw).hexdigest() == preparer.APPROVED_HANDOFF_SHA256,
        'QA_PREPARER_METADATA_PINS_REQUIRED')
    selection_path = qa_work / 'QA_ONLY_SELECTION.json'
    provenance_path = qa_work / 'QA_ONLY_SOURCE_PROVENANCE.json'
    qa_new_bytes(selection_path, selected_raw, 1024 * 1024)
    qa_new_bytes(provenance_path, provenance_raw, 1024 * 1024)
    leaves = preparer._selection(selection_path, preparer.APPROVED_SELECTION_SHA256)
    require(len(leaves) == 728, 'QA_EXACT728_SOURCE_REQUIRED')
    overrides = {}
    for row in bundle['overrides']:
        require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256', 'git_blob', 'base64'}
            and row['path'] in QA_HISTORICAL_OVERRIDES and row['path'] not in overrides,
            'QA_EXACT_THREE_HISTORICAL_TOOL_OVERRIDES')
        raw = qa_blob({key: row[key] for key in ('bytes', 'sha256', 'base64')}, 1024 * 1024)
        require(row['path'] in leaves and preparer._git(raw) == row['git_blob']
            == leaves[row['path']]['sha'] and len(raw) == leaves[row['path']]['size'],
            'QA_HISTORICAL_OVERRIDE_LEAF_PIN')
        overrides[row['path']] = raw
    require(set(overrides) == QA_HISTORICAL_OVERRIDES, 'QA_THREE_OVERRIDE_SET_REQUIRED')
    source = qa_work / 'QA_ONLY_SOURCE728'
    require(not os.path.lexists(source), 'QA_SOURCE_SNAPSHOT_MUST_BE_ABSENT')
    source.mkdir()
    total = 0
    for name, row in leaves.items():
        raw = overrides[name] if name in overrides else preparer._read(ROOT / name, 16 * 1024 * 1024)
        require(len(raw) == row['size'] and preparer._git(raw) == row['sha'],
                'QA_CURRENT_OR_HISTORICAL_EXACT_LEAF_REQUIRED')
        total += len(raw)
        require(total <= 64 * 1024 * 1024, 'QA_SOURCE_TOTAL_BOUND')
        preparer._write(source / name, raw, source)
    preparer._snapshot(source, leaves)
    preparer._no_unselected_source(source, set(leaves))
    return source, selection_path, provenance_path


def qa_unit_acceptance(interpreter, environment, work, private_evidence, group, report,
                       *, public_evidence):
    phase, pattern, expected = group
    require(type(expected) is tuple and 0 < len(expected) <= 64
        and len(set(expected)) == len(expected), 'QA_EXACT_UNIT_SELECTION_REQUIRED')
    command = [str(interpreter), '-I', '-B', '-m', 'unittest', 'discover', '-v',
        '-s', str(ROOT), '-t', str(ROOT), '-p', pattern, '--buffer']
    wrapper(phase, command, environment, work, private_evidence, report, 600)
    row = report['wrappers'][-1]
    raw = (private_evidence / (phase + '.log')).read_bytes()
    require(row['phase'] == phase and row['wait_completed'] is True
        and type(row['raw_returncode']) is int and row['raw_returncode'] == 0
        and row['termination_requested'] is False and row['timeout_or_log_bound'] is False
        and len(raw) == row['log_bytes'] <= MAX_LOG
        and hashlib.sha256(raw).hexdigest() == row['log_sha256'], 'QA_ORIGINAL_UNIT_LOG_REQUIRED')
    lines = [line for line in raw.decode('utf-8', errors='strict').splitlines() if line]
    summaries = [line for line in lines
        if re.fullmatch(r'Ran [0-9]+ tests? in [0-9]+(?:\.[0-9]+)?s', line)]
    require(len(lines) >= 2 and len(summaries) == 1 and lines[-2] == summaries[0]
        and lines[-1] == 'OK' and re.fullmatch(r'Ran ' + str(len(expected))
            + r' tests? in [0-9]+(?:\.[0-9]+)?s', summaries[0])
        and not any(re.match(r'^(?:FAILED\b|OK \(|ERROR:|FAIL:)', line) for line in lines),
        'QA_EXACT_COUNT_PLAIN_OK_NO_SKIPS_REQUIRED')
    matches = [re.fullmatch(r'test_[A-Za-z0-9_]+ \(([A-Za-z0-9_.]+)\) \.\.\. ok', line)
        for line in lines]
    actual = [match.group(1) for match in matches if match is not None]
    require(actual == list(expected) and len(lines) == len(expected) + 3
        and all(match is not None for match in matches[:len(expected)])
        and re.fullmatch('-{20,100}', lines[-3]), 'QA_EXACT_UNIT_IDS_ORDER_REQUIRED')
    # Export original bytes ONLY when every nonempty line is a known test-ID,
    # separator, numeric summary or OK. Failure traces stay private: the known
    # public fixture seed still must not be copied from a traceback to delivery.
    qa_new_bytes(public_evidence / (phase + '.log'), raw, MAX_LOG)
    return {'phase': phase, 'expected_ids': list(expected), 'actual_ids': actual,
        'plain_OK': True, 'raw_log_bytes': len(raw), 'raw_log_sha256': row['log_sha256'],
        'raw_log_exported': True, 'original_wait_completed': True, 'original_returncode': 0}


def qa_variant_build(interpreter, variant, prepared, manifest, environment, qa_work,
                     private_evidence, report, preparer, runtime):
    record = manifest['variants'][variant]
    source = prepared.workspace / record['source']
    actual_root = prepared.workspace / 'actual' / variant
    actual_root.mkdir(parents=True, exist_ok=False)
    program = prepared.workspace / record['program']
    archive = prepared.workspace / record['archive']
    inputs_before = runtime.build_input_hashes(source)
    require(inputs_before == record['build_input_sha256'], 'QA_VARIANT_INPUTS_BEFORE_BUILD')
    value = {key: None for key in preparer.ACTUAL_KEYS}
    value.update(format='stock-sleeve:qa-only-actual-native-build:v1',
        variant=variant, prepare_request_sha256=manifest['prepare_request_sha256'],
        prepared_sha256=prepared.manifest_sha256,
        source_snapshot_sha256=record['source_snapshot_sha256'],
        version=record['version'], build_id=record['build_id'],
        build_input_sha256=inputs_before,
        builder_source_sha256=record['source_map']['tools/build_desktop.py']['sha256'],
        packager_source_sha256=record['source_map']['tools/package_preview.py']['sha256'],
        source_bookends_equal=False, build_original_wait_completed=False,
        build_timed_out=False, build_termination_attempted=False,
        package_original_wait_completed=False, package_timed_out=False,
        package_termination_attempted=False)
    primary = None
    try:
        for kind, command, timeout in (
            ('build', [str(interpreter), '-I', '-B', str(source / 'tools/build_desktop.py'),
                '--output-directory', str(actual_root / 'dist')], 1200),
            ('package', [str(interpreter), '-I', '-B', str(source / 'tools/package_preview.py'),
                '--program-directory', str(program), '--output', str(archive),
                '--source-root', str(source), '--installer-kind', 'native',
                '--version', record['version']], 180)):
            phase = 'qa-' + variant.lower() + '-' + kind
            try:
                wrapper(phase, command, environment, qa_work, private_evidence, report, timeout)
            finally:
                rows = [row for row in report['wrappers'] if row['phase'] == phase]
                if len(rows) == 1:
                    row = rows[0]
                    value[kind + '_original_returncode'] = row['raw_returncode']
                    value[kind + '_original_wait_completed'] = row['wait_completed']
                    value[kind + '_timed_out'] = row['timeout_or_log_bound']
                    value[kind + '_termination_attempted'] = row['termination_requested']
        from tools import package_preview as normal_package
        files = normal_package.program_files(program)
        build_id, inputs = normal_package.validate_build(files, source)
        require(build_id == record['build_id'] and inputs == inputs_before
            and runtime.build_input_hashes(source) == inputs_before, 'QA_ACTUAL_VARIANT_BUILD_INPUTS')
        metadata = json.loads(preparer._read(program / '_internal/desktop_build.json', 4 * 1024 * 1024))
        normal_package.validate_native_build(metadata, build_id)
        preparer._archive_bounds(archive)
        with preparer._bounded_zip(archive) as package_zip:
            manifest_raw = package_zip.read('ProgramSHA256.json')
        require(json.loads(manifest_raw) == {name: sha(path) for name, path in files.items()},
            'QA_ACTUAL_PROGRAM_MANIFEST_REQUIRED')
        require(regular(archive).st_size <= 128 * 1024 * 1024
            and archive.with_suffix('.sha256').read_text(encoding='ascii').strip()
                == sha(archive) + '  ' + archive.name, 'QA_NORMAL_PACKAGER_CHECKSUM_REQUIRED')
        preparer._check_map(source, record['source_map'])
        value.update(program_manifest_sha256=hashlib.sha256(manifest_raw).hexdigest(),
            archive_sha256=sha(archive), executable_sha256=sha(program / 'StockAndSleeve.exe'),
            source_bookends_equal=True)
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            qa_new_bytes(actual_root / 'QA_ONLY_ACTUAL_BUILD.json', qa_canonical(value), 4 * 1024 * 1024)
        except BaseException:
            if primary is None:
                raise
            primary.add_note('QA_ACTUAL_BUILD_RECEIPT_WRITE_FAILED')
    return value



def qa_failure_code(error):
    if type(error) is LaneFailure:
        value = str(error)
        return value if re.fullmatch('[A-Z][A-Z0-9_]{1,120}', value) else 'QA_PIPELINE_FAILED'
    for module_name, class_name in (
            ('tools.prepare_native_update_fixtures', 'FixtureError'),
            ('tools.windows_native_update_smoke', 'ActorError')):
        module = sys.modules.get(module_name)
        if module is not None and type(error) is getattr(module, class_name, None):
            value = error.code
            return value if type(value) is str and re.fullmatch('[A-Z][A-Z0-9_]{1,120}', value) else 'QA_PIPELINE_FAILED'
    return 'QA_PIPELINE_FAILED'


def compiled_update_pipeline(input_path, input_sha):
    qa_source_preflight()
    require(all(type(value) is str and re.fullmatch('[a-f0-9]{64}', value)
        for value in ROOT_ADMISSION.values()), 'QA_ROOT_ADMISSION_REQUIRED')
    data = qa_json(input_path, input_sha)
    keys = {'format', 'run_id', 'run_attempt', 'job_key', 'source_sha', 'work',
        'interpreter', 'controller_sha256', 'root_admission', 'baseline_archive',
        'baseline_archive_sha256', 'baseline_acceptance', 'baseline_acceptance_sha256',
        'baseline_native_input', 'baseline_native_input_sha256', 'provider_receipt',
        'provider_receipt_sha256', 'chrome_executable', 'chrome_sha256',
        'standard_program_directories'}
    require(set(data) == keys and data['format'] == 'stock-sleeve:compiled-update-controller-input:v1'
        and data['root_admission'] == ROOT_ADMISSION
        and Path(control.__file__).resolve(strict=True) == ROOT / 'tools/windows31410_build_lane.py'
        and data['controller_sha256'] == sha(Path(control.__file__))
        and str(data['run_id']) == os.environ.get('GITHUB_RUN_ID')
        and data['source_sha'] == os.environ.get('GITHUB_SHA')
        and data['run_attempt'] == 1 and os.environ.get('GITHUB_RUN_ATTEMPT') == '1'
        and data['job_key'] == os.environ.get('GITHUB_JOB') == QA_JOB_KEY,
        'QA_EXACT_CALLER_IDENTITY_REQUIRED')
    qa_work = Path(data['work'])
    require(input_path == qa_work / 'QA_ONLY_CONTROLLER_INPUT.json'
        and qa_work.name == 'compiled-update-qa'
        and qa_work.parent.name == 'stock-sleeve-windows-build-' + str(data['run_id']) + '-1',
        'QA_FIXED_CONTROL_PATH_REQUIRED')
    expected_interpreter = qa_work.parent / 'venv/Scripts/python.exe'
    require(Path(data['interpreter']) == expected_interpreter
        and Path(sys.executable).resolve(strict=True) == expected_interpreter.resolve(strict=True)
        and Path.cwd().resolve(strict=True) == ROOT, 'QA_ACTUAL_NORMAL_VENV_ENTRY_REQUIRED')
    for parent in (qa_work, *qa_work.parents):
        regular(parent, directory=True)
    private_evidence = qa_work / 'private-evidence'
    require(private_evidence.is_dir(), 'QA_PRIVATE_EVIDENCE_REQUIRED')
    from tools import prepare_native_update_fixtures as preparer
    from tools import windows_native_update_smoke as actor
    import station_runtime as runtime
    require(Path(preparer.__file__).resolve() == ROOT / 'tools/prepare_native_update_fixtures.py'
        and Path(actor.__file__).resolve() == ROOT / 'tools/windows_native_update_smoke.py',
        'QA_REAL_HELPER_MODULES_REQUIRED')
    require(sha(Path(preparer.__file__)) == QA_SOURCE_PINS['tools/prepare_native_update_fixtures.py']
        and sha(Path(actor.__file__)) == QA_SOURCE_PINS['tools/windows_native_update_smoke.py'],
        'QA_ACTUAL_HELPER_SOURCE_REQUIRED')
    source, selected, provenance = qa_stage_exact_source(qa_work, preparer)
    prepare_request = qa_work / preparer.PREPARE_NAME
    prepare_value = {'format': 'stock-sleeve:qa-only-native-update-prepare:v1',
        'source_root': str(source), 'source_selection': str(selected),
        'source_selection_sha256': preparer.APPROVED_SELECTION_SHA256,
        'source_handoff': str(provenance), 'source_handoff_sha256': preparer.APPROVED_HANDOFF_SHA256,
        'nonce': os.urandom(16).hex()}
    qa_new_bytes(prepare_request, qa_canonical(prepare_value), 4 * 1024 * 1024)
    prepared = preparer.prepare_variants(prepare_request,
        expected_request_sha256=sha(prepare_request, 4 * 1024 * 1024))
    manifest = qa_json(prepared.manifest, prepared.manifest_sha256, 8 * 1024 * 1024)
    report = {'format': 'stock-sleeve:compiled-update-controller-result:v1',
        'successful': False, 'safe_code': 'QA_PIPELINE_NOT_COMPLETE', 'wrappers': [],
        'variants': {}, 'prepared_sha256': prepared.manifest_sha256,
        'sealed_sha256': None, 'actor_receipt': None,
        'production_default_EMPTY_unchanged': False, 'full_process_census': False}
    primary = None
    try:
        interpreter = Path(data['interpreter'])
        regular(interpreter)
        for variant in ('A', 'B'):
            try:
                report['variants'][variant] = qa_variant_build(interpreter, variant,
                    prepared, manifest, dict(os.environ), qa_work, private_evidence,
                    report, preparer, runtime)
            except BaseException as error:
                partial = prepared.workspace / ('actual/' + variant + '/QA_ONLY_ACTUAL_BUILD.json')
                try:
                    if partial.exists():
                        row = qa_json(partial, sha(partial, 4 * 1024 * 1024))
                        require(set(row) == preparer.ACTUAL_KEYS, 'QA_CLOSED_PARTIAL_BUILD_REQUIRED')
                        report['variants'][variant] = row
                except BaseException:
                    error.add_note('QA_PARTIAL_BUILD_RECEIPT_CAPTURE_FAILED')
                raise
        require(len(report['wrappers']) == 4
            and all(row['wait_completed'] is True and row['raw_returncode'] == 0
                and row['termination_requested'] is False and row['timeout_or_log_bound'] is False
                for row in report['wrappers']), 'QA_FOUR_ORIGINAL_PRODUCERS_REQUIRED')
        now = int(time.time())
        seal_request = prepared.workspace / preparer.SEAL_NAME
        seal_value = {'format': 'stock-sleeve:qa-only-native-update-seal:v1',
            'prepared_sha256': prepared.manifest_sha256,
            'actual_a_receipt_sha256': sha(prepared.workspace / 'actual/A/QA_ONLY_ACTUAL_BUILD.json'),
            'actual_b_receipt_sha256': sha(prepared.workspace / 'actual/B/QA_ONLY_ACTUAL_BUILD.json'),
            'not_before': now - 60, 'expires_at': now + 86400}
        qa_new_bytes(seal_request, qa_canonical(seal_value), 4 * 1024 * 1024)
        sealed = preparer.seal_actual_builds(seal_request,
            expected_request_sha256=sha(seal_request, 4 * 1024 * 1024))
        require(len(sealed.descriptor_paths) == 8, 'QA_EXACT_EIGHT_DESCRIPTORS_REQUIRED')
        report['sealed_sha256'] = sealed.manifest_sha256
        request = qa_work / 'QA_ONLY_NATIVE_UPDATE_ACTOR_REQUEST.json'
        actor_data = {'format': 'stock-sleeve:qa-only-native-update-actor-request:v1',
            'sealed_manifest': str(sealed.manifest), 'sealed_manifest_sha256': sealed.manifest_sha256,
            'baseline_archive': data['baseline_archive'],
            'baseline_archive_sha256': data['baseline_archive_sha256'],
            'baseline_source_root': str(ROOT),
            'baseline_acceptance': data['baseline_acceptance'],
            'baseline_acceptance_sha256': data['baseline_acceptance_sha256'],
            'baseline_native_input': data['baseline_native_input'],
            'baseline_native_input_sha256': data['baseline_native_input_sha256'],
            'provider_receipt': data['provider_receipt'],
            'provider_receipt_sha256': data['provider_receipt_sha256'],
            'chrome_executable': data['chrome_executable'], 'chrome_sha256': data['chrome_sha256'],
            'standard_program_directories': data['standard_program_directories'],
            'run_id': data['run_id'], 'run_attempt': data['run_attempt'],
            'job_key': data['job_key'], 'source_sha': data['source_sha'],
            'include_cu07': QA_INCLUDE_CU07}
        require(set(actor_data) == actor.REQUEST_KEYS, 'QA_FROZEN_ACTOR_SCHEMA_REQUIRED')
        actor.validate_request(actor_data)
        qa_new_bytes(request, qa_canonical(actor_data), 4 * 1024 * 1024)
        actual = actor.run_acceptance(request, expected_request_sha256=sha(request, 4 * 1024 * 1024))
        actor.validate_public_receipt(actual, require_pass=False)
        report['actor_receipt'] = actual
        receipt = qa_work / 'QA_ONLY_NATIVE_UPDATE_ACTUAL/native-update-actual.json'
        require(regular(receipt).st_size <= 32768
            and receipt.read_bytes() == qa_canonical(actual), 'QA_ACTOR_ORIGINAL_RECEIPT_REQUIRED')
        actor.validate_public_receipt(actual, require_pass=True)
        from station_native_update import TRUST_POLICY
        require(TRUST_POLICY['enabled'] is False and not TRUST_POLICY['keys'],
            'QA_PRODUCTION_POLICY_MUST_STAY_EMPTY')
        require(sha(Path(data['baseline_archive'])) == data['baseline_archive_sha256'],
            'QA_BASELINE_ARCHIVE_BOOKEND_REQUIRED')
        report.update(successful=True, safe_code='PASS', production_default_EMPTY_unchanged=True)
    except BaseException as error:
        primary = error
        report['safe_code'] = qa_failure_code(error)
        raise
    finally:
        try:
            qa_new_bytes(qa_work / 'QA_ONLY_CONTROLLER_RESULT.json', qa_canonical(report), 128 * 1024)
        except BaseException:
            if primary is None:
                raise
            primary.add_note('QA_PIPELINE_RESULT_WRITE_FAILED')
    return report


def compiled_update_pipeline_child_main():
    successful, code = False, 'QA_PIPELINE_FAILED'
    try:
        require(len(sys.argv) == 3, 'QA_CLOSED_CHILD_ARGUMENTS_REQUIRED')
        value = compiled_update_pipeline(Path(sys.argv[1]), sys.argv[2])
        require(value['successful'] is True and value['safe_code'] == 'PASS',
            'QA_PIPELINE_CLOSED_PASS_REQUIRED')
        successful, code = True, 'PASS'
    except BaseException as error:
        code = qa_failure_code(error)
    print(json.dumps({'successful': successful, 'safe_code': code}, sort_keys=True))
    return 0 if successful else 1



if __name__ == '__main__':
    raise SystemExit(compiled_update_pipeline_child_main())
