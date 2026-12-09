"""HELD separate native4 host. Current shared helper bytes, no old authority."""
import hashlib
import math
from types import ModuleType
import os
from pathlib import Path
import re
import signal
import stat
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
HELPER_SHA = 'b0f3d66be92eceea35e0b6511c4da14370b5b1008b910fe6b593235493918a2d'
WHEELS_SHA = '781797d1865dd982fa87a9f41d0bf72c758eaa9a4af3756c394ff7c16ea96fc9'
INSTALLED_SHA = '4cf1ea2652049a7d5e6ff30141c1413813c076093ce30a7b4f38de5e85249d96'
CONTROL_NAMES = frozenset('tools/' + name for name in (
    'trade_credit_native4_cases.json', 'trade_credit_native4_host.py',
    'trade_credit_native4_inputs.json', 'trade_credit_native4_runtime.py',
    'desktop_label_browser_installed_files.json', 'desktop_label_browser_platform.json',
    'desktop_label_browser_platform_runtime.py', 'desktop_label_platform_host.py',
    'desktop_label_platform_wheels.json', 'prepare_trade_credit_native4_platform_metadata.py'))
SOURCE_MODULES = frozenset(('tools/trade_customer_credit_fixture.py',
    'tools/trade_customer_credit_browser_cases.py'))
EXPECTED_IDS = ('TCUI01', 'TCUI02', 'TCUI03', 'TCUI04')
EXPECTED_CALLBACKS = ('trade_credit_lost_reply_and_history',
    'cash_agreement_has_zero_credit_payment_or_stock',
    'keyed_correction_restart_two_origins', 'readonly_redemption_return_history')
CHILD_REPORTS = frozenset('trade-credit-native4-' + name + '.json' for name in (
    'summary', 'cases', 'source-before', 'source-after', 'foundation', 'mappings',
    'driver', 'network', 'test-log'))
HOST_REPORTS = frozenset(('host-bootstrap.json', 'host-process-cleanup.json', 'host-runtime-result.json',
    'host-tool-results.json', 'trade-credit-native4-stage.json',
    'trade-credit-native4-functional-acceptance.json', 'trade-credit-native4-host-summary.json'))


def helper():
    path = ROOT / 'tools/desktop_label_platform_host.py'
    if not path.is_absolute() or any(p.is_symlink() for p in (path, *path.parents)):
        raise RuntimeError('TC4_HELPER_PATH')
    before = path.stat()
    raw = path.read_bytes()
    after = path.stat()
    stable = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid',
              'st_size', 'st_mtime_ns', 'st_ctime_ns')
    if not (stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and len(raw) == 62237
            and hashlib.sha256(raw).hexdigest() == HELPER_SHA
            and all(getattr(after, key) == getattr(before, key) for key in stable)):
        raise RuntimeError('TC4_CURRENT_HELPER_PIN')
    module = ModuleType('_trade4_host_helpers')
    module.__file__, module.__package__ = str(path), ''
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), module.__dict__)
    module.START, module.TOOL_RESULTS, module.TOOL_CHILDREN_CLEAN = time.monotonic(), [], True
    module.RUNTIME_SECONDS, module.TOTAL_SECONDS = 1000, 1800
    return module


def validate_evidence(h, evidence, cases, source_sha, bootstrap_pin, manifest_pin):
    h.check({p.name for p in evidence.iterdir()} == CHILD_REPORTS, 'TC4_COMPLETE_NINE_REPORTS')
    summary, _ = h.read_json(evidence/'trade-credit-native4-summary.json')
    results, _ = h.read_json(evidence/'trade-credit-native4-cases.json')
    driver, _ = h.read_json(evidence/'trade-credit-native4-driver.json')
    network, _ = h.read_json(evidence/'trade-credit-native4-network.json')
    before, _ = h.read_json(evidence/'trade-credit-native4-source-before.json')
    after, _ = h.read_json(evidence/'trade-credit-native4-source-after.json')
    h.check(summary['successful'] is True and summary['primary_outcome'] == 'PASS'
        and summary['source_sha'] == source_sha and summary['expected_ids'] == cases['expected_ids']
        and summary['counts'] == {'run':4,'passes':4,'adverse':0,'skips':0}
        and summary['native_scenarios'] == 4 and summary['render_workers'] == 0
        and summary['distributions'] == 18 and summary['assets'] == 1202
        and summary['source_inputs'] == 122 and summary['source_files'] == 134
        and not summary['errors'] and not summary['interrupted_signals']
        and summary['all_request_network_terminal_acceptance_claim'] is False
        and summary['PG_liveSquare_payment_PDF_Windows_customer_release_claim'] is False, 'TC4_EXACT_COUNTS')
    h.check(results['expected_ids'] == list(EXPECTED_IDS) and results['callbacks'] == list(EXPECTED_CALLBACKS)
        and results['counts'] == summary['counts'] and not results['not_started_expected_ids']
        and [row['id'] for row in results['records']] == list(EXPECTED_IDS)
        and results['events'] == [{'id':ident,'event':event} for ident in EXPECTED_IDS
                                  for event in ('RUNNING','PASS','STOP')], 'TC4_LITERAL_RECORDS')
    for row in results['records']:
        h.check(row['status'] == 'PASS' and row['cleanup_complete'] is True
            and row['real_pages_closed'] is True and row['owned_server_threads_stopped'] is True
            and not row['browser_errors'] and not row['external_attempts']
            and not row['request_boundary']['denials']
            and len(row['request_boundary']['requests']) <= 2000
            and all(item['allowed'] is True and item['query_present'] is False
                    for item in row['request_boundary']['requests']), 'TC4_CASE_CLEANUP_REQUESTS')
        h.check(all(type(row[key]) in (int,float) and math.isfinite(row[key]) and row[key] >= 0
                    for key in ('started','stop','elapsed_seconds')) and row['stop'] >= row['started']
            and abs(row['stop']-row['started']-row['elapsed_seconds']) < .000001, 'TC4_TIMING')
    p = [row['evidence'] for row in results['records']]
    h.check(p[0]['accepted_amount_cents'] == 813 and p[0]['credit_issuances'] == p[0]['history_entries'] == 1
        and p[1]['accepted_amount_cents'] == 569 and p[1]['cash_agreements'] == 1 and p[1]['credit_issuances'] == 0
        and p[1]['cash_payment_executed'] is False and p[1]['inventory_received'] is False
        and p[2]['balance_cents'] == 3500 and p[2]['history_entries'] == 3 and p[2]['origin_count'] == 2
        and p[3] == {'balance_cents':3500,'reserved_cents':700,'available_cents':2800,
                    'history_entries':3,'fixture_seeded_history_only':True,'financial_mutations':0}, 'TC4_DISTINCT_ORACLES')
    for proof in p[:2]: h.digest(proof['receipt_hash'])
    h.digest(p[2]['saved_body_sha256'])
    h.check(after['custody'] == before and not after['errors'] and after['actual_imports']['uncovered_private_imports'] == 0
        and len(before['source_files']) == 134 and before['source_inputs'] == 122
        and before['distributions'] == 18 and before['regular_package_files'] == 1202, 'TC4_CUSTODY_IMPORTS')
    facts = driver['original_sdk']
    h.check(driver['successful'] is True and not driver['errors'] and not driver['socket_diagnostic_errors']
        and driver['driver_process_reaped_and_gone'] is True and len(driver['spawn_audit']) == 1
        and facts['factory_calls'] == facts['start_calls'] == facts['browser_close_calls'] == 1
        and all(facts[key] is True for key in ('original_start_return_verified','original_browser_close_returned',
            'post_browser_close_guard_returned','original_sdk_stop_completion_verified','live_browser_bookends_complete'))
        and [row['stage'] for row in driver['observations']] ==
            ['after_sdk_start','after_real_browser_close_before_sdk_stop'], 'TC4_ORIGINAL_DRIVER')
    h.check(network['successful'] is True and not network['denials'] and network['owned_server_lifetimes'] == 8
        and network['asyncio_wakeup_sockets'] == 2 and network['asyncio_wakeup_sockets_closed'] is True
        and [row['case'] for row in network['events'] if row['kind'] == 'owned-http-close'] == list(EXPECTED_IDS)
        and all(row['servers'] == 2 and row['sockets_closed'] is True and row['threads_stopped'] is True
                for row in network['events'] if row['kind'] == 'owned-http-close'), 'TC4_EIGHT_OWNED_SERVERS')
    platform, _ = h.read_json(evidence.parent/'source/tools/desktop_label_browser_platform.json')
    h.check(re.fullmatch(platform['browser_version_pattern'], summary['observed_browser_version'])
        and summary['provider_binding']['source_sha'] == source_sha
        and summary['provider_binding']['bootstrap_sha256'] == bootstrap_pin['sha256']
        and summary['provider_binding']['manifest_sha256'] == manifest_pin['sha256']
        and summary['provider_binding']['path'] == '/opt/google/chrome/chrome', 'TC4_FRESH_PROVIDER_JOB')
    mappings, _ = h.read_json(evidence/'trade-credit-native4-mappings.json')
    h.check(type(mappings['browser_pid']) is int and mappings['browser_pid'] > 0
        and type(mappings['providers']) is dict and mappings['providers']['files'], 'TC4_NATIVE_MAPPINGS')
    return {'successful':True,'source_sha':source_sha,'native_scenarios':4,'strict_no_skip':True,
            'fictional_transport_only':True,'no_PG_liveSquare_payment_PDF_Windows_or_release_claim':True}


def main():
    h = helper()
    h.check(len(sys.argv) == 1 and sys.platform == 'linux' and os.geteuid() > 0 and os.getegid() > 0
        and os.uname().machine == 'x86_64' and sys.version.split()[0] == '3.12.16'
        and sys.flags.isolated and sys.flags.no_site and sys.flags.ignore_environment and sys.dont_write_bytecode
        and sys.base_prefix == '/opt/hostedtoolcache/Python/3.12.16/x64', 'TC4_EXACT_HOST')
    h.check(os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'
        and os.environ.get('RUNNER_OS') == 'Linux' and os.environ.get('ImageOS') == 'ubuntu24', 'TC4_MANAGED_CI_ONLY')
    os.umask(0o077)
    repo, temporary = Path(os.environ['GITHUB_WORKSPACE']), Path(os.environ['RUNNER_TEMP'])
    h.check(repo == ROOT and repo.resolve(strict=True) == repo and temporary.resolve(strict=True) == temporary,
            'TC4_CANONICAL_CHECKOUT')
    external = Path(os.environ['SS_PLATFORM_HOST_METADATA'])
    h.check(external.name == 'host-metadata.json' and external.parent.parent == temporary
        and re.fullmatch(r'stock-sleeve-platform-activation-[a-f0-9]{32}', external.parent.name)
        and external.parent.lstat().st_uid == os.geteuid() and external.parent.lstat().st_mode & 0o077 == 0
        and external.lstat().st_uid == os.geteuid() and stat.S_IMODE(external.lstat().st_mode) == 0o600,
        'TC4_PRIVATE_EXTERNAL_METADATA')
    metadata, metadata_pin = h.read_json(external, os.environ['SS_PLATFORM_HOST_METADATA_SHA256'])
    h.check(set(metadata) == {'format', 'nonce', 'source_sha', 'job_id', 'run_id', 'job_key', 'image_version', 'root_grant_sha256'}
        and metadata['format'] == 'stock-and-sleeve:platform-postcheckout-host-metadata:v1'
        and re.fullmatch(r'[a-f0-9]{32}', metadata['nonce']) and external.parent.name.endswith(metadata['nonce'])
        and re.fullmatch(r'[a-f0-9]{40}', metadata['source_sha']) and re.fullmatch(r'[0-9]{1,24}', metadata['job_id'])
        and metadata['job_key'] == os.environ['GITHUB_JOB'] == 'trade_credit_native4'
        and metadata['run_id'] == os.environ['GITHUB_RUN_ID'] and metadata['image_version'] == os.environ['ImageVersion']
        and re.fullmatch(r'[0-9]{8}\.[0-9]+\.[0-9]+', metadata['image_version']), 'TC4_SAME_RUN_BINDING')
    grant_path = external.parent / 'root-grant.json'
    h.check(grant_path.lstat().st_uid == os.geteuid() and stat.S_IMODE(grant_path.lstat().st_mode) == 0o600
        and metadata['root_grant_sha256'] == h.digest(os.environ['SS_PLATFORM_ROOT_GRANT_SHA256']), 'TC4_PRIVATE_GRANT')
    grant, grant_pin = h.read_json(grant_path, metadata['root_grant_sha256'])

    h.check(set(grant)=={'format','execution_hold','host_execution_admitted','source_manifest_sha256',
        'source_review_sha256','runtime_source_review_sha256','node_api_scope_sha256','foundation_scope'}
        and grant['format']=='stock-and-sleeve:trade-credit-native4-root-grant:v1'
        and grant['execution_hold'] is None and grant['host_execution_admitted'] is True
        and grant['foundation_scope']=='fresh-github-ubuntu24-trade-credit-native4-functional-only','TC4_FRESH_GRANT_REQUIRED')
    for key in ('source_review_sha256','runtime_source_review_sha256','node_api_scope_sha256'):h.digest(grant[key])
    manifest_path=repo/'tools/trade_credit_native4_host_source.json'
    manifest,manifest_pin=h.read_json(manifest_path,grant['source_manifest_sha256'])
    h.check(set(manifest)=={'format','selected_source_count','staged_alias','files'}
        and manifest['format']=='stock-and-sleeve:trade-credit-native4-static-source:v1'
        and manifest['selected_source_count']==122 and manifest['staged_alias']=='tools/trade_credit_native4_host_source.json'
        and len(manifest['files'])==13
        and {row['path'] for row in manifest['files']}==CONTROL_NAMES|SOURCE_MODULES|{'tools/trade_credit_native4_controls.json'},'TC4_FINITE_NATIVE_PROFILE')
    pins,manifest_rows=[],{}
    for row in manifest['files']:
        h.check(set(row)=={'path','bytes','sha256'},'TC4_MANIFEST_ROW')
        h.canonical(row['path']);actual=h.pin(repo/row['path'],4*1024*1024)
        h.check(actual['bytes']==row['bytes'] and actual['sha256']==h.digest(row['sha256']),'TC4_MANIFEST_BYTES')
        pins.append(actual);manifest_rows[row['path']]=row
    controls_path=repo/'tools/trade_credit_native4_controls.json'
    controls,controls_pin=h.read_json(controls_path,manifest_rows['tools/trade_credit_native4_controls.json']['sha256'])
    h.check(set(controls)=={'format','source_count','files'}
        and controls['format']=='stock-and-sleeve:trade-credit-native4-controls:v1' and controls['source_count']==122
        and len(controls['files'])==10 and {row['path'] for row in controls['files']}==CONTROL_NAMES,'TC4_TEN_CONTROLS')
    rows={row['path']:row for row in controls['files']}
    h.check(all(row==manifest_rows[row['path']] for row in controls['files']),'TC4_MANIFEST_CONTROL_JOIN')
    for name,sha in (('desktop_label_platform_host.py',HELPER_SHA),
        ('desktop_label_browser_platform_runtime.py','c839e991182deb465c7e5780a9a504c707218aeb6b4e4688555941ecddaf657f'),
        ('desktop_label_platform_wheels.json',WHEELS_SHA),('desktop_label_browser_installed_files.json',INSTALLED_SHA)):
        h.check(rows['tools/'+name]['sha256']==sha,'TC4_CURRENT_HELPER_SDK')
    borrowed_platform,_=h.read_json(repo/'tools/desktop_label_browser_platform.json')
    h.check(borrowed_platform['trusted_platform_execution_admitted'] is False
        and borrowed_platform['execution_hold'] is not None
        and borrowed_platform['native_image_flags_inherited'] is False
        and borrowed_platform['independent_source_go_sha256'] is None
        and borrowed_platform['conditional_node_api_scope_sha256'] is None,'TC4_NO_UI16_TEMPLATE_AUTHORITY_INHERITED')
    h.check(Path(__file__).resolve() == repo / 'tools/trade_credit_native4_host.py', 'TC4_ACTUAL_HOST_PATH')
    runroot, delivery = temporary / ('s-' + metadata['nonce']), temporary / ('trade-credit-native4-evidence-' + metadata['nonce'])
    h.check(max(len(os.fsencode(runroot/'tmp'/name/'SingletonSocket')) for name in
        ('com.google.Chrome.XXXXXX','org.chromium.Chromium.XXXXXX'))<108,'TC4_SYSTEM_CHROME_SOCKET_PATH')
    h.check(not os.path.lexists(runroot) and not os.path.lexists(delivery), 'TC4_FRESH_ROOTS')
    h.private_directory(runroot)
    h.private_directory(delivery)
    h.TOOL_LOG_DIRECTORY = delivery
    identity = (runroot.lstat().st_dev, runroot.lstat().st_ino)
    source, packages, evidence = runroot / 'source', runroot / 'packages', runroot / 'evidence'
    for path in (source, packages, evidence, runroot / 'runtime', runroot / 'tmp', runroot / 'archives', runroot / 'tool-home'):
        h.private_directory(path)
    tool_env = {'PATH': '/usr/bin:/bin', 'HOME': str(runroot / 'tool-home'), 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8',
                'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_CONFIG_COUNT': '0'}
    success, primary, cleanup, started, stage_pins = False, None, None, False, []
    post_errors, installed, downloads, child_result = [], {}, [], None
    finalizing, interrupted = False, False
    interrupted_signals = set()

    def host_signal(signum, _frame):
        nonlocal interrupted
        interrupted = True
        interrupted_signals.add(signum)
        # An active finalizer must retain evidence/cleanup instead of raising.
        if not finalizing:
            h.check(False, 'TC4_HOST_INTERRUPTED')

    try:
        for chosen in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(chosen, host_signal)
        tools = [h.pin(Path('/usr/bin/' + name).resolve(strict=True), 32 * 1024 * 1024) for name in ('git', 'curl', 'setpriv')]
        tools.append(h.pin(Path(sys.executable).resolve(strict=True), 32 * 1024 * 1024))
        tools.append(h.pin(Path('/opt/google/chrome/chrome'),384*1024*1024))
        h.check(h.command(['/usr/bin/git', '-C', str(repo), 'rev-parse', '--verify', 'HEAD'], tool_env, 10).decode('ascii').strip()
                == metadata['source_sha'], 'TC4_ACTUAL_CHECKOUT')
        subreaper = h.subreaper()
        native = subreaper['pre_prctl_provider_files']

        bootstrap={'successful':True,'metadata':metadata,'metadata_pin':metadata_pin,
            'root_grant':grant_pin,'source_manifest':manifest_pin,'host_process':h.process(os.getpid()),
            'tool_files':tools,'subreaper':subreaper,'python_version':sys.version,
            'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'observed_bootstrap_native_providers':native,
            'bootstrap_scope':'Fresh native4 source/VM custody only; not a signature, app acceptance or old UI16 authority.'}
        bootstrap_pin=h.save(runroot/'runtime/host-bootstrap.json',bootstrap)
        h.copy_exact(Path(bootstrap_pin['path']),delivery/'host-bootstrap.json',bootstrap_pin,mode=0o400)
        inputs,_=h.read_json(repo/'tools/trade_credit_native4_inputs.json')
        cases,_=h.read_json(repo/'tools/trade_credit_native4_cases.json')
        h.check(set(inputs)=={'format','sources'} and inputs['format']=='stock-and-sleeve:trade-credit-native4-inputs:v1'
            and len(inputs['sources'])==122,'TC4_EXACT122_INPUTS')
        h.check(set(cases)=={'format','expected_ids','callbacks'} and cases['format']=='stock-and-sleeve:trade-credit-native4-cases:v1'
            and len(cases['expected_ids'])==len(set(cases['expected_ids']))==4,'TC4_FOUR_IDS')
        wheel_spec, _ = h.read_json(repo / 'tools/desktop_label_platform_wheels.json', WHEELS_SHA)
        ledger, _ = h.read_json(repo / 'tools/desktop_label_browser_installed_files.json', INSTALLED_SHA)
        h.check(len(ledger['files']) == 1202 and len(ledger['distributions']) == 18 and ledger['install_root'] == 'packages'
            and wheel_spec['count'] == len(wheel_spec['wheels']) == 18 and wheel_spec['regular_members'] == 1202
            and wheel_spec['format'] == 'stock-and-sleeve:fixed-platform-wheel-inputs:v1'
            and sum(row['bytes'] for row in wheel_spec['wheels']) == wheel_spec['archive_bytes'] == 78114066
            and sum(row['bytes'] for row in ledger['files']) == wheel_spec['uncompressed_bytes'] == 235349482
            and {(row['name'], row['version']) for row in wheel_spec['wheels']} == {(row['name'], row['version']) for row in ledger['distributions']},
            'TC4_UNCHANGED18_1202_GRAPH')
        source_rows = {}
        for row in inputs['sources']:
            h.check(set(row) == {'path', 'bytes', 'sha256'} and type(row['bytes']) is int and row['bytes'] >= 0, 'TC4_SOURCE_ROW')
            name = h.canonical(row['path'])
            h.check(name.casefold() not in source_rows, 'TC4_UNIQUE_SOURCE_NAME')
            source_rows[name.casefold()] = row
            stage_pins.append(h.copy_exact(repo / name, source / name, row))
        h.check(cases['expected_ids']==list(EXPECTED_IDS) and cases['callbacks']==list(EXPECTED_CALLBACKS),
                'TC4_FOUR_LITERAL_CALLBACKS')
        for name in SOURCE_MODULES:
            h.check(next(row for row in inputs['sources'] if row['path']==name)==manifest_rows[name],
                    'TC4_ACCEPTED_MODULE_STATIC_JOIN')
        for name, row in rows.items():
            if name.casefold() in source_rows:
                h.check(source_rows[name.casefold()] == row, 'TC4_SOURCE_CONTROL_CONFLICT')
            else:
                stage_pins.append(h.copy_exact(repo / name, source / name, row))
        stage_pins.append(h.copy_exact(controls_path, source / 'tools/trade_credit_native4_controls.json', controls_pin))
        stage_pins.append(h.copy_exact(manifest_path,source/'tools/trade_credit_native4_host_source.json',manifest_pin))
        for wheel in wheel_spec['wheels']:
            archive = runroot / 'archives' / (h.digest(wheel['sha256']) + '.whl-data')
            actual = h.acquire(wheel, archive, tool_env)
            downloads.append(dict(actual, name=wheel['name'], version=wheel['version']))
            h.install_wheel(archive, wheel, ledger['files'], packages, installed)
            h.check(h.pin(archive, 128 * 1024 * 1024) == actual, 'TC4_ARCHIVE_BOOKEND')
        h.check(set(installed) == {row['path'] for row in ledger['files']} and len(installed) == 1202, 'TC4_COMPLETE_PACKAGE_NAMESPACE')
        for path in sorted((p for p in packages.rglob('*') if p.is_dir()), key=lambda p: len(p.parts), reverse=True):
            os.chmod(path, 0o555)
        stage_pins += list(installed.values())
        h.save(delivery / 'trade-credit-native4-stage.json', {'source_inputs': 122, 'distributions': 18, 'package_files': 1202,
            'source_and_package_pins': stage_pins, 'archives': downloads, 'controls_pin': controls_pin})
        child_env = {'PATH': '/usr/bin:/bin', 'HOME': str(runroot / 'home'), 'USER': 'ss-ci', 'LOGNAME': 'ss-ci',
            'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8', 'TMPDIR': str(runroot / 'tmp'),
            'SS_CI_SOURCE_SHA': metadata['source_sha'], 'SS_NATIVE4_CONTROLS_SHA256': controls_pin['sha256'],
            'SS_PLATFORM_RUNTIME_SHA256': rows['tools/trade_credit_native4_runtime.py']['sha256'],
            'SS_NATIVE4_STATIC_MANIFEST_SHA256': manifest_pin['sha256'],
            'SS_TRADE_CREDIT_NATIVE_ACCEPTANCE':'1','SS_NATIVE4_BOOTSTRAP_PATH':bootstrap_pin['path'],
            'SS_NATIVE4_BOOTSTRAP_SHA256':bootstrap_pin['sha256'],
            'SS_DESKTOP_OWNER_NONCE': metadata['nonce'], 'SS_PLATFORM_RUNNER_TEMP': str(temporary),
            'SS_PLATFORM_IMAGE_VERSION': metadata['image_version'], 'SS_PLATFORM_JOB_ID': metadata['job_id']}
        argv = ['/usr/bin/setpriv', '--no-new-privs', str(Path(sys.executable).resolve(strict=True)), '-I', '-S', '-B',
                str(source / 'tools/trade_credit_native4_runtime.py')]
        h.check(h.TOOL_CHILDREN_CLEAN, 'TC4_NO_OUTSTANDING_TOOL_CHILDREN')
        started = True
        cleanup=h.runtime_run(argv,child_env,source,runroot,delivery)
        child_result={'runtime_successful':cleanup['runtime_successful'],'cleanup_successful':cleanup['successful']}
        h.check(cleanup['runtime_successful'],'TC4_RUNTIME_AND_OUTER_CLEANUP')
        acceptance=validate_evidence(h,evidence,cases,metadata['source_sha'],bootstrap_pin,manifest_pin)
        h.save(delivery/'trade-credit-native4-functional-acceptance.json',acceptance)
        finalizing = True
        success = True
    except BaseException as error:
        finalizing = True
        primary = h.safe_error(error)
    finally:
        finalizing = True
        for item in stage_pins + pins + [metadata_pin, grant_pin, controls_pin, manifest_pin] + ([bootstrap_pin] if 'bootstrap_pin' in locals() else []) + locals().get('tools', []) + locals().get('native', []):
            try:
                h.check(h.pin(item['path'], 384 * 1024 * 1024) == item, 'TC4_HOST_FINAL_BOOKEND')
            except BaseException as error:
                post_errors.append(h.safe_error(error))
        for path in sorted(evidence.iterdir(), key=lambda p: p.name):
            try:
                h.check(path.name in CHILD_REPORTS, 'TC4_UNEXPECTED_EVIDENCE')
                h.copy_exact(path, delivery / path.name, h.pin(path, 4 * 1024 * 1024), mode=0o400)
            except BaseException as error:
                post_errors.append(h.safe_error(error))
        cleaned = None
        try:
            if cleanup is not None and cleanup['successful'] or not started and h.TOOL_CHILDREN_CLEAN:
                cleaned = h.remove_owned_tree(runroot, identity)
            else:
                h.check(False, 'TC4_CLEANUP_NOT_PROVEN_NO_DELETE')
        except BaseException as error:
            post_errors.append(h.safe_error(error))
        success = success and primary is None and not post_errors and cleaned is not None and cleaned['successful'] and not interrupted
        h.save(delivery/'host-tool-results.json',{'successful':h.TOOL_CHILDREN_CLEAN,'commands':h.TOOL_RESULTS,
            'raw_tool_output_preserved_privately_not_exported':True})
        interruption_snapshot = sorted(interrupted_signals)
        h.save(delivery / 'trade-credit-native4-host-summary.json', {'successful': success and not interruption_snapshot, 'primary_error': primary,
            'postflight_errors': post_errors, 'child_runtime_result': child_result, 'source_sha': metadata['source_sha'], 'run_id': metadata['run_id'],
            'job_id': metadata['job_id'], 'job_key': metadata['job_key'], 'cleanup': cleaned,
            'interrupted_signals_snapshot': interruption_snapshot,
            'signal_snapshot_scope': 'Before summary serialization only; later signals may be absent from this snapshot and earlier frames.',
            'original_host_zero_exit_required': True,
            'export_frames_are_serialization_snapshots': True,
            'signal_finalization_limit': 'Record-only during cleanup/export; default handlers restored afterward. SIGKILL or OS loss can truncate delivery.',
            'normal_platform_network_not_egress_isolation': True, 'consumer_ready_claim': False})
        names = sorted(path.name for path in delivery.iterdir() if path.name in CHILD_REPORTS|HOST_REPORTS)
        # This is also a call-time snapshot, not an original-host exit receipt.
        print('SS_TC4_HOST_EXPORT_SNAPSHOT_ONLY_ORIGINAL_ZERO_EXIT_REQUIRED', flush=True)
        h.emit(delivery, names, success and not interrupted)
    # Cleanup/export has finished. During this transition a still-recorded
    # signal fails the check below; afterward the same signal's default action
    # terminates nonzero, even after an earlier serialized PASS snapshot.
    for chosen in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(chosen, signal.SIG_DFL)
    h.check(success and not interrupted, 'TC4_ACCEPTANCE_FAILED')


if __name__ == '__main__':
    main()

