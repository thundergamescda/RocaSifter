"""Held native6 sibling host; existing helper bodies and UI16 profile stay unchanged."""
import hashlib
from types import ModuleType
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
HELPER_SHA = 'a484760512363251c6147fd9ebb87c2a09c1d712aad8238c67ab003501270099'
RUNTIME_HELPER_SHA = '90810e98f0b56a4e35804262758bb54fcf297a37bab86bd1ff67e374e528de97'
WHEELS_SHA = '781797d1865dd982fa87a9f41d0bf72c758eaa9a4af3756c394ff7c16ea96fc9'
INSTALLED_SHA = '4cf1ea2652049a7d5e6ff30141c1413813c076093ce30a7b4f38de5e85249d96'
CONTROL_NAMES = frozenset('tools/' + name for name in (
    "auth_native6_host.py",
    "auth_native6_runtime.py",
    "prepare_auth_native6_platform_metadata.py",
    "auth_native6_inputs.json",
    "auth_native6_cases.json",
    "desktop_label_platform_host.py",
    "desktop_label_browser_platform_runtime.py",
    "scanner_intake79_desktop_host_helper.py",
    "scanner_intake79_desktop_runtime_helper.py",
    "desktop_label_platform_wheels.json",
    "desktop_label_browser_installed_files.json",
    "desktop_label_browser_platform.json",
))
CHILD_REPORTS = frozenset(("auth-native6-summary.json","auth-native6-cases.json","auth-native6-source-before.json","auth-native6-source-after.json","auth-native6-foundation.json","auth-native6-mappings.json","auth-native6-driver.json","auth-native6-network.json","auth-native6-test-log.json",))
HOST_REPORTS = frozenset(('host-bootstrap.json','host-process-cleanup.json','host-runtime-result.json',
    'host-tool-results.json','auth-native6-stage.json','auth-native6-functional-acceptance.json','auth-native6-host-summary.json'))

def helper():
    path = ROOT / 'tools/desktop_label_platform_host.py'
    if not path.is_absolute() or any(p.is_symlink() for p in (path, *path.parents)):
        raise RuntimeError('MANUAL36_HELPER_PATH')
    before = path.stat()
    raw = path.read_bytes()
    after = path.stat()
    stable_fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid',
                     'st_size', 'st_mtime_ns', 'st_ctime_ns')
    if not (stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and len(raw) == 55630
            and hashlib.sha256(raw).hexdigest() == HELPER_SHA
            and all(getattr(after, field) == getattr(before, field) for field in stable_fields)):
        raise RuntimeError('MANUAL36_HELPER_PIN')
    module = ModuleType('_auth6_host_helpers')
    module.__file__ = str(path)
    module.__package__ = ''
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), module.__dict__)
    module.START = time.monotonic()
    module.TOOL_RESULTS = []
    module.TOOL_CHILDREN_CLEAN = True
    # Explicit effective budgets; inherited1000 is never used by this sibling.
    module.RUNTIME_SECONDS = 1000
    module.TOTAL_SECONDS = 1800
    return module



def validate_evidence(h, evidence, cases, source_sha, bootstrap_pin, manifest_pin):
    h.check({p.name for p in evidence.iterdir()}==CHILD_REPORTS,'AUTH6_COMPLETE_NINE_REPORTS')
    summary,_=h.read_json(evidence/'auth-native6-summary.json')
    results,_=h.read_json(evidence/'auth-native6-cases.json')
    driver,_=h.read_json(evidence/'auth-native6-driver.json')
    network,_=h.read_json(evidence/'auth-native6-network.json')
    after,_=h.read_json(evidence/'auth-native6-source-after.json')
    h.check(summary['successful'] is True and summary['primary_outcome']=='PASS'
        and summary['source_sha']==source_sha and summary['counts']=={'run':6,'failures':0,'errors':0,
            'skips':0,'expected_failures':0,'unexpected_successes':0}
        and summary['expected_ids']==cases['expected_ids'] and summary['native_scenarios']==6
        and summary['render_workers']==0 and summary['distributions']==18 and summary['assets']==1202
        and not summary['errors'] and not summary['interrupted_signals'],'AUTH6_SIX_RESULT_COUNTS')
    h.check(results['expected_ids']==cases['expected_ids']
        and [row['id'] for row in results['records']]==cases['expected_ids']
        and all(row['stop'] is not None and row['outcomes']==['PASS'] for row in results['records'])
        and not results['extra_events'] and len(results['cleanup'])==6
        and all(row['real_page_closed'] is True and row['owned_server_thread_stopped'] is True
                and row['page_errors']==0 for row in results['cleanup']),'AUTH6_LITERAL_CASES_AND_CLEANUP')
    h.check(driver['successful'] is True and driver['driver_process_reaped_and_gone'] is True
        and not driver['cleanup_errors'] and len(driver['spawn_audit'])==1
        and driver['observer']['factory_calls']==driver['observer']['start_calls']==1
        and driver['observer']['real_start_return_bound_before_launch'] is True
        and driver['observer']['verified_original_return'] is True
        and driver['observer']['original_start_exception_type'] is None
        and driver['observer']['one_instance_original_close_bound'] is True
        and driver['observer']['browser_close_calls']==1
        and driver['observer']['original_browser_close_returned'] is True
        and driver['observer']['original_browser_close_exception_type'] is None
        and driver['observer']['live_browser_bookends_before_close'] is True
        and driver['observer']['post_browser_close_guard_returned'] is True
        and driver['observer']['deferred_post_close_exception_type'] is None
        and driver['observer']['original_sdk_stop_completion_verified'] is True
        and driver['observer']['close_instance_observer_restored'] is True
        and [row['stage'] for row in driver['observations']]==[
            'after_sdk_start','after_real_browser_close_before_sdk_stop'],'AUTH6_ONE_ACTUAL_DRIVER')
    h.check(network['successful'] is True and not network['denials']
        and network['asyncio_wakeup_sockets']==2 and network['asyncio_wakeup_sockets_closed'] is True
        and not after['errors'],'AUTH6_NETWORK_CUSTODY_POSTFLIGHT')
    platform,_=h.read_json(evidence.parent/'source/tools/desktop_label_browser_platform.json')
    h.check(type(platform['browser_version_pattern']) is str and len(platform['browser_version_pattern'])<=128
        and re.fullmatch(platform['browser_version_pattern'],summary['observed_browser_version'])
        and summary['provider_binding']['source_sha']==source_sha
        and summary['provider_binding']['bootstrap_sha256']==bootstrap_pin['sha256']
        and summary['provider_binding']['manifest_sha256']==manifest_pin['sha256']
        and summary['provider_binding']['path']=='/opt/google/chrome/chrome','AUTH6_FRESH_NATIVE_PROVIDER_SOURCE_JOIN')
    latest=summary['latest_refresh_evidence']
    h.check(type(latest) is dict and latest['b_pending_browser_requests']==latest['b_pending_server_requests']==1
        and latest['old_success_not_adopted'] is True and latest['original_auth_bytes_released_unchanged'] is True
        and latest['private_global_hooks']==latest['auth_route_fulfillments']==0
        and latest['b_browser_finished_at']<latest['a_release_at']<latest['a_browser_finished_at'],
        'AUTH6_REAL_LATEST_OWNER_REPLY_PROOF')
    for key in ('a_request_intent','b_request_intent'):
        h.check(type(latest[key]) is str and re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',latest[key]),
                'AUTH6_FICTIONAL_PUBLIC_INTENT_UUID')
    h.check(latest['a_request_intent']!=latest['b_request_intent']
        and type(summary['observed_browser_version']) is str and len(summary['observed_browser_version'])<=64,
        'AUTH6_DISTINCT_FICTIONAL_INTENTS_ACTUAL_VERSION')
    for key in ('a_original_wire_sha256','a_client_body_sha256','b_client_body_sha256','pending_client_body_sha256'):
        h.digest(latest[key])
    return {'successful':True,'source_sha':source_sha,'native_scenarios':6,'strict_no_skip':True,
            'one_owned_driver_and_provider_observations':True,'no_live_provider_or_customer_ready_claim':True}

def main():
    h = helper()
    h.check(len(sys.argv) == 1 and sys.platform == 'linux' and os.geteuid() > 0 and os.getegid() > 0
        and os.uname().machine == 'x86_64' and sys.version.split()[0] == '3.12.16'
        and sys.flags.isolated and sys.flags.no_site and sys.flags.ignore_environment and sys.dont_write_bytecode
        and sys.base_prefix == '/opt/hostedtoolcache/Python/3.12.16/x64', 'MANUAL36_EXACT_HOST')
    h.check(os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'
        and os.environ.get('RUNNER_OS') == 'Linux' and os.environ.get('ImageOS') == 'ubuntu24', 'MANUAL36_MANAGED_CI_ONLY')
    os.umask(0o077)
    repo, temporary = Path(os.environ['GITHUB_WORKSPACE']), Path(os.environ['RUNNER_TEMP'])
    h.check(repo == ROOT and repo.resolve(strict=True) == repo and temporary.resolve(strict=True) == temporary,
            'MANUAL36_CANONICAL_CHECKOUT')
    external = Path(os.environ['SS_PLATFORM_HOST_METADATA'])
    h.check(external.name == 'host-metadata.json' and external.parent.parent == temporary
        and re.fullmatch(r'stock-sleeve-platform-activation-[a-f0-9]{32}', external.parent.name)
        and external.parent.lstat().st_uid == os.geteuid() and external.parent.lstat().st_mode & 0o077 == 0
        and external.lstat().st_uid == os.geteuid() and stat.S_IMODE(external.lstat().st_mode) == 0o600,
        'MANUAL36_PRIVATE_EXTERNAL_METADATA')
    metadata, metadata_pin = h.read_json(external, os.environ['SS_PLATFORM_HOST_METADATA_SHA256'])
    h.check(set(metadata) == {'format', 'nonce', 'source_sha', 'job_id', 'run_id', 'job_key', 'image_version', 'root_grant_sha256'}
        and metadata['format'] == 'stock-and-sleeve:platform-postcheckout-host-metadata:v1'
        and re.fullmatch(r'[a-f0-9]{32}', metadata['nonce']) and external.parent.name.endswith(metadata['nonce'])
        and re.fullmatch(r'[a-f0-9]{40}', metadata['source_sha']) and re.fullmatch(r'[0-9]{1,24}', metadata['job_id'])
        and metadata['job_key'] == os.environ['GITHUB_JOB'] == 'auth_native6'
        and metadata['run_id'] == os.environ['GITHUB_RUN_ID'] and metadata['image_version'] == os.environ['ImageVersion']
        and re.fullmatch(r'[0-9]{8}\.[0-9]+\.[0-9]+', metadata['image_version']), 'MANUAL36_SAME_RUN_BINDING')
    grant_path = external.parent / 'root-grant.json'
    h.check(grant_path.lstat().st_uid == os.geteuid() and stat.S_IMODE(grant_path.lstat().st_mode) == 0o600
        and metadata['root_grant_sha256'] == h.digest(os.environ['SS_PLATFORM_ROOT_GRANT_SHA256']), 'MANUAL36_PRIVATE_GRANT')
    grant, grant_pin = h.read_json(grant_path, metadata['root_grant_sha256'])

    h.check(set(grant)=={'format','execution_hold','host_execution_admitted','source_manifest_sha256',
        'source_review_sha256','runtime_source_review_sha256','node_api_scope_sha256','foundation_scope'}
        and grant['format']=='stock-and-sleeve:auth-native6-root-grant:v1'
        and grant['execution_hold'] is None and grant['host_execution_admitted'] is True
        and grant['foundation_scope']=='fresh-github-ubuntu24-auth-native6-functional-only','AUTH6_FRESH_GRANT_REQUIRED')
    for key in ('source_review_sha256','runtime_source_review_sha256','node_api_scope_sha256'):h.digest(grant[key])
    manifest_path=repo/'tools/auth_native6_host_source.json'
    manifest,manifest_pin=h.read_json(manifest_path,grant['source_manifest_sha256'])
    h.check(set(manifest)=={'format','selected_source_count','staged_alias','files'}
        and manifest['format']=='stock-and-sleeve:auth-native6-static-source:v1'
        and manifest['selected_source_count']==120 and manifest['staged_alias']=='tools/desktop_label_platform_host_source.json'
        and len(manifest['files'])==14
        and {row['path'] for row in manifest['files']}==CONTROL_NAMES|{
            'tools/auth_native6_controls.json','tools/test_cloud_races.py'},'AUTH6_FINITE_NATIVE_PROFILE')
    pins,manifest_rows=[],{}
    for row in manifest['files']:
        h.check(set(row)=={'path','bytes','sha256'},'AUTH6_MANIFEST_ROW')
        h.canonical(row['path']);actual=h.pin(repo/row['path'],4*1024*1024)
        h.check(actual['bytes']==row['bytes'] and actual['sha256']==h.digest(row['sha256']),'AUTH6_MANIFEST_BYTES')
        pins.append(actual);manifest_rows[row['path']]=row
    controls_path=repo/'tools/auth_native6_controls.json'
    controls,controls_pin=h.read_json(controls_path,manifest_rows['tools/auth_native6_controls.json']['sha256'])
    h.check(set(controls)=={'format','source_count','files'}
        and controls['format']=='stock-and-sleeve:auth-native6-controls:v1' and controls['source_count']==120
        and len(controls['files'])==12 and {row['path'] for row in controls['files']}==CONTROL_NAMES,'AUTH6_TWELVE_CONTROLS')
    rows={row['path']:row for row in controls['files']}
    h.check(all(row==manifest_rows[row['path']] for row in controls['files']),'AUTH6_MANIFEST_CONTROL_JOIN')
    for name,sha in (('desktop_label_platform_host.py',HELPER_SHA),
        ('desktop_label_browser_platform_runtime.py','c03d94b8373c6d28fc12034d5b521311ead86adc0524fd0aaa79c8033aacf5a9'),
        ('scanner_intake79_desktop_host_helper.py','8f1846edafdcfcbbaaf007c07bbba750bce4f74eb0d8367e70720d18b3c2af11'),
        ('scanner_intake79_desktop_runtime_helper.py',RUNTIME_HELPER_SHA),
        ('desktop_label_platform_wheels.json',WHEELS_SHA),('desktop_label_browser_installed_files.json',INSTALLED_SHA)):
        h.check(rows['tools/'+name]['sha256']==sha,'AUTH6_UNCHANGED_BORROWED_HELPER_SDK')
    borrowed_platform,_=h.read_json(repo/'tools/desktop_label_browser_platform.json')
    h.check(borrowed_platform['trusted_platform_execution_admitted'] is False
        and borrowed_platform['execution_hold'] is not None
        and borrowed_platform['native_image_flags_inherited'] is False
        and borrowed_platform['independent_source_go_sha256'] is None
        and borrowed_platform['conditional_node_api_scope_sha256'] is None,'AUTH6_NO_UI16_TEMPLATE_AUTHORITY_INHERITED')
    h.check(Path(__file__).resolve() == repo / 'tools/auth_native6_host.py', 'MANUAL36_ACTUAL_HOST_PATH')
    runroot, delivery = temporary / ('s-' + metadata['nonce']), temporary / ('auth-native6-evidence-' + metadata['nonce'])
    h.check(max(len(os.fsencode(runroot/'tmp'/name/'SingletonSocket')) for name in
        ('com.google.Chrome.XXXXXX','org.chromium.Chromium.XXXXXX'))<108,'AUTH6_SYSTEM_CHROME_SOCKET_PATH')
    h.check(not os.path.lexists(runroot) and not os.path.lexists(delivery), 'MANUAL36_FRESH_ROOTS')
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
    try:
        for chosen in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(chosen, lambda *_: h.check(False, 'MANUAL36_HOST_INTERRUPTED'))
        tools = [h.pin(Path('/usr/bin/' + name).resolve(strict=True), 32 * 1024 * 1024) for name in ('git', 'curl', 'setpriv')]
        tools.append(h.pin(Path(sys.executable).resolve(strict=True), 32 * 1024 * 1024))
        tools.append(h.pin(Path('/opt/google/chrome/chrome'),384*1024*1024))
        h.check(h.command(['/usr/bin/git', '-C', str(repo), 'rev-parse', '--verify', 'HEAD'], tool_env, 10).decode('ascii').strip()
                == metadata['source_sha'], 'MANUAL36_ACTUAL_CHECKOUT')
        subreaper = h.subreaper()
        native = subreaper['pre_prctl_provider_files']

        bootstrap={'successful':True,'metadata':metadata,'metadata_pin':metadata_pin,
            'root_grant':grant_pin,'source_manifest':manifest_pin,'host_process':h.process(os.getpid()),
            'tool_files':tools,'subreaper':subreaper,'python_version':sys.version,
            'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'observed_bootstrap_native_providers':native,
            'bootstrap_scope':'Fresh native6 source/VM custody only; not a signature, app acceptance or old UI16 authority.'}
        bootstrap_pin=h.save(runroot/'runtime/host-bootstrap.json',bootstrap)
        h.copy_exact(Path(bootstrap_pin['path']),delivery/'host-bootstrap.json',bootstrap_pin,mode=0o400)
        inputs,_=h.read_json(repo/'tools/auth_native6_inputs.json')
        cases,_=h.read_json(repo/'tools/auth_native6_cases.json')
        h.check(set(inputs)=={'format','sources'} and inputs['format']=='stock-and-sleeve:auth-native6-inputs:v1'
            and len(inputs['sources'])==120,'AUTH6_EXACT120_INPUTS')
        h.check(set(cases)=={'format','expected_ids'} and cases['format']=='stock-and-sleeve:auth-native6-cases:v1'
            and len(cases['expected_ids'])==len(set(cases['expected_ids']))==6,'AUTH6_SIX_IDS')
        wheel_spec, _ = h.read_json(repo / 'tools/desktop_label_platform_wheels.json', WHEELS_SHA)
        ledger, _ = h.read_json(repo / 'tools/desktop_label_browser_installed_files.json', INSTALLED_SHA)
        h.check(len(ledger['files']) == 1202 and len(ledger['distributions']) == 18 and ledger['install_root'] == 'packages'
            and wheel_spec['count'] == len(wheel_spec['wheels']) == 18 and wheel_spec['regular_members'] == 1202
            and wheel_spec['format'] == 'stock-and-sleeve:fixed-platform-wheel-inputs:v1'
            and sum(row['bytes'] for row in wheel_spec['wheels']) == wheel_spec['archive_bytes'] == 78114066
            and sum(row['bytes'] for row in ledger['files']) == wheel_spec['uncompressed_bytes'] == 235349482
            and {(row['name'], row['version']) for row in wheel_spec['wheels']} == {(row['name'], row['version']) for row in ledger['distributions']},
            'MANUAL36_UNCHANGED18_1202_GRAPH')
        source_rows = {}
        for row in inputs['sources']:
            h.check(set(row) == {'path', 'bytes', 'sha256'} and type(row['bytes']) is int and row['bytes'] >= 0, 'MANUAL36_SOURCE_ROW')
            name = h.canonical(row['path'])
            h.check(name.casefold() not in source_rows, 'MANUAL36_UNIQUE_SOURCE_NAME')
            source_rows[name.casefold()] = row
            stage_pins.append(h.copy_exact(repo / name, source / name, row))
        h.check(next(row for row in inputs['sources'] if row['path']=='tools/test_cloud_races.py')
            ==manifest_rows['tools/test_cloud_races.py'],'AUTH6_NATIVE_TEST_PROFILE_JOIN')
        for name, row in rows.items():
            if name.casefold() in source_rows:
                h.check(source_rows[name.casefold()] == row, 'MANUAL36_SOURCE_CONTROL_CONFLICT')
            else:
                stage_pins.append(h.copy_exact(repo / name, source / name, row))
        stage_pins.append(h.copy_exact(controls_path, source / 'tools/auth_native6_controls.json', controls_pin))
        stage_pins.append(h.copy_exact(manifest_path,source/'tools/desktop_label_platform_host_source.json',manifest_pin))
        for wheel in wheel_spec['wheels']:
            archive = runroot / 'archives' / (h.digest(wheel['sha256']) + '.whl-data')
            actual = h.acquire(wheel, archive, tool_env)
            downloads.append(dict(actual, name=wheel['name'], version=wheel['version']))
            h.install_wheel(archive, wheel, ledger['files'], packages, installed)
            h.check(h.pin(archive, 128 * 1024 * 1024) == actual, 'MANUAL36_ARCHIVE_BOOKEND')
        h.check(set(installed) == {row['path'] for row in ledger['files']} and len(installed) == 1202, 'MANUAL36_COMPLETE_PACKAGE_NAMESPACE')
        for path in sorted((p for p in packages.rglob('*') if p.is_dir()), key=lambda p: len(p.parts), reverse=True):
            os.chmod(path, 0o555)
        stage_pins += list(installed.values())
        h.save(delivery / 'auth-native6-stage.json', {'source_inputs': 120, 'distributions': 18, 'package_files': 1202,
            'source_and_package_pins': stage_pins, 'archives': downloads, 'controls_pin': controls_pin})
        child_env = {'PATH': '/usr/bin:/bin', 'HOME': str(runroot / 'home'), 'USER': 'ss-ci', 'LOGNAME': 'ss-ci',
            'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8', 'TMPDIR': str(runroot / 'tmp'),
            'SS_CI_SOURCE_SHA': metadata['source_sha'], 'SS_AUTH6_CONTROLS_SHA256': controls_pin['sha256'],
            'SS_PLATFORM_RUNTIME_SHA256': rows['tools/auth_native6_runtime.py']['sha256'],
            'SS_AUTH6_STATIC_MANIFEST_SHA256': manifest_pin['sha256'],
            'SS_AUTH_PROTOCOL_NATIVE_ACCEPTANCE':'1','SS_AUTH_NATIVE_BOOTSTRAP_PATH':bootstrap_pin['path'],
            'SS_AUTH_NATIVE_BOOTSTRAP_SHA256':bootstrap_pin['sha256'],
            'SS_DESKTOP_OWNER_NONCE': metadata['nonce'], 'SS_PLATFORM_RUNNER_TEMP': str(temporary),
            'SS_PLATFORM_IMAGE_VERSION': metadata['image_version'], 'SS_PLATFORM_JOB_ID': metadata['job_id']}
        argv = ['/usr/bin/setpriv', '--no-new-privs', str(Path(sys.executable).resolve(strict=True)), '-I', '-S', '-B',
                str(source / 'tools/auth_native6_runtime.py')]
        h.check(h.TOOL_CHILDREN_CLEAN, 'MANUAL36_NO_OUTSTANDING_TOOL_CHILDREN')
        started = True
        cleanup=h.runtime_run(argv,child_env,source,runroot,delivery)
        child_result={'runtime_successful':cleanup['runtime_successful'],'cleanup_successful':cleanup['successful']}
        h.check(cleanup['runtime_successful'],'AUTH6_RUNTIME_AND_OUTER_CLEANUP')
        acceptance=validate_evidence(h,evidence,cases,metadata['source_sha'],bootstrap_pin,manifest_pin)
        h.save(delivery/'auth-native6-functional-acceptance.json',acceptance)
        success = True
    except BaseException as error:
        primary = h.safe_error(error)
    finally:
        for item in stage_pins + pins + [metadata_pin, grant_pin, controls_pin, manifest_pin] + ([bootstrap_pin] if 'bootstrap_pin' in locals() else []) + locals().get('tools', []) + locals().get('native', []):
            try:
                h.check(h.pin(item['path'], 384 * 1024 * 1024) == item, 'MANUAL36_HOST_FINAL_BOOKEND')
            except BaseException as error:
                post_errors.append(h.safe_error(error))
        for path in sorted(evidence.iterdir(), key=lambda p: p.name):
            try:
                h.check(path.name in CHILD_REPORTS, 'MANUAL36_UNEXPECTED_EVIDENCE')
                h.copy_exact(path, delivery / path.name, h.pin(path, 4 * 1024 * 1024), mode=0o400)
            except BaseException as error:
                post_errors.append(h.safe_error(error))
        cleaned = None
        try:
            if cleanup is not None and cleanup['successful'] or not started and h.TOOL_CHILDREN_CLEAN:
                cleaned = h.remove_owned_tree(runroot, identity)
            else:
                h.check(False, 'MANUAL36_CLEANUP_NOT_PROVEN_NO_DELETE')
        except BaseException as error:
            post_errors.append(h.safe_error(error))
        success = success and primary is None and not post_errors and cleaned is not None and cleaned['successful']
        h.save(delivery/'host-tool-results.json',{'successful':h.TOOL_CHILDREN_CLEAN,'commands':h.TOOL_RESULTS,
            'raw_tool_output_preserved_privately_not_exported':True})
        h.save(delivery / 'auth-native6-host-summary.json', {'successful': success, 'primary_error': primary,
            'postflight_errors': post_errors, 'child_runtime_result': child_result, 'source_sha': metadata['source_sha'], 'run_id': metadata['run_id'],
            'job_id': metadata['job_id'], 'job_key': metadata['job_key'], 'cleanup': cleaned,
            'normal_platform_network_not_egress_isolation': True, 'consumer_ready_claim': False})
        names = sorted(path.name for path in delivery.iterdir() if path.name in CHILD_REPORTS|HOST_REPORTS)
        h.emit(delivery, names, success)
    h.check(success, 'MANUAL36_ACCEPTANCE_FAILED')


if __name__ == '__main__':
    main()

