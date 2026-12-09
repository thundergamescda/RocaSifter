"""Fixed portable183 host in legacy manual36 paths; a new external grant is mandatory."""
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
HELPER_SHA = '8f1846edafdcfcbbaaf007c07bbba750bce4f74eb0d8367e70720d18b3c2af11'
RUNTIME_HELPER_SHA = '90810e98f0b56a4e35804262758bb54fcf297a37bab86bd1ff67e374e528de97'
WHEELS_SHA = '781797d1865dd982fa87a9f41d0bf72c758eaa9a4af3756c394ff7c16ea96fc9'
INSTALLED_SHA = '4cf1ea2652049a7d5e6ff30141c1413813c076093ce30a7b4f38de5e85249d96'
CONTROL_NAMES = frozenset('tools/' + name for name in (
    'manual_recovery36_host.py', 'manual_recovery36_runtime.py', 'scanner_intake79_desktop_host_helper.py',
    'scanner_intake79_desktop_runtime_helper.py', 'desktop_label_platform_wheels.json',
    'desktop_label_browser_installed_files.json', 'manual_recovery36_inputs.json', 'manual_recovery36_cases.json',
    'manual_recovery36_spawn.py'))
CHILD_REPORTS = frozenset(('manual36-summary.json', 'manual36-cases.json',
    'manual36-custody-before.json', 'manual36-custody-after.json', 'manual36-processes.json'))


def helper():
    path = ROOT / 'tools/scanner_intake79_desktop_host_helper.py'
    if not path.is_absolute() or any(p.is_symlink() for p in (path, *path.parents)):
        raise RuntimeError('MANUAL36_HELPER_PATH')
    before = path.stat()
    raw = path.read_bytes()
    after = path.stat()
    stable_fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid',
                     'st_size', 'st_mtime_ns', 'st_ctime_ns')
    if not (stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and len(raw) == 53361
            and hashlib.sha256(raw).hexdigest() == HELPER_SHA
            and all(getattr(after, field) == getattr(before, field) for field in stable_fields)):
        raise RuntimeError('MANUAL36_HELPER_PIN')
    module = ModuleType('_manual36_host_helpers')
    module.__file__ = str(path)
    module.__package__ = ''
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), module.__dict__)
    module.START = time.monotonic()
    module.TOOL_RESULTS = []
    module.TOOL_CHILDREN_CLEAN = True
    # Explicit effective budgets; inherited1000 is never used by this sibling.
    module.RUNTIME_SECONDS = 900
    module.TOTAL_SECONDS = 1800
    return module


def run_child(h, argv, environment, source, delivery):
    logs = {name: (delivery / ('manual36-' + name + '.log-data')).open('xb') for name in ('stdout', 'stderr')}
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        cwd=source, env=environment, close_fds=True, start_new_session=True)
    children, selected, result, failure = None, selectors.DefaultSelector(), None, None
    sizes = {'stdout': 0, 'stderr': 0}
    post_errors = []
    cleanup = {'successful': False, 'error_code': 'CHILD_IDENTITY_BINDING_INCOMPLETE'}
    try:
        children = h.Children(proc)
        for name in sizes:
            stream = getattr(proc, name)
            os.set_blocking(stream.fileno(), False)
            selected.register(stream, selectors.EVENT_READ, name)
        stop = time.monotonic() + h.RUNTIME_SECONDS
        while selected.get_map() or proc.poll() is None:
            h.deadline()
            h.check(time.monotonic() < stop, 'MANUAL36_RUNTIME_TIMEOUT')
            children.census()
            for key, _ in selected.select(0.1):
                raw = os.read(key.fd, h.CHUNK)
                if not raw:
                    selected.unregister(key.fileobj)
                    continue
                sizes[key.data] += len(raw)
                h.check(sizes[key.data] <= 16 * 1024 * 1024, 'MANUAL36_STDIO_BOUND')
                logs[key.data].write(raw)
        result = proc.wait(timeout=5)
    except BaseException as error:
        failure = h.safe_error(error)
    finally:
        selected.close()
        try:
            if children is not None:
                cleanup = children.terminate()
            elif proc.poll() is None:
                row = h.process(proc.pid)
                h.check(row['ppid'] == os.getpid() and row['uid'] == os.geteuid()
                        and row['sid'] == row['pgid'] == proc.pid, 'UNBOUND_MANUAL36_DIRECT_CHILD')
                fd = h.pidfd(proc.pid, row)
                try:
                    h.signal_owned(fd, row, signal.SIGKILL)
                    proc.wait(timeout=5)
                finally:
                    os.close(fd)
        except BaseException as error:
            cleanup = {'successful': False, 'failure': h.safe_error(error)}
        for stream in (proc.stdout, proc.stderr, *logs.values()):
            try:
                stream.close()
            except BaseException as error:
                post_errors.append(h.safe_error(error))
        tracked = []
        exact_one_original_child = False
        if children is not None:
            root_key = h.identity(children.root)
            tracked = [{'first': item['first'], 'ownership': item['ownership']} for item in children.records.values()]
            try:
                proof, _ = h.read_json(source.parent / 'evidence/manual36-processes.json')
                roles = proof['records']
                known = {(children.root['pid'], int(children.root['start_ticks']))}
                known.update((row['identity']['pid'], int(row['identity']['start_ticks'])) for row in roles)
                observed = {(item['first']['pid'], int(item['first']['start_ticks'])) for item in children.records.values()}
                exact_one_original_child = (proof['successful'] is True and proof['worker_births'] == 13
                    and proof['tracker_births'] == 1 and len(roles) == 14 and len(known) == 15
                    and proof['direct_test_payloads'] == 13 and proof['named_expected_crashes'] == 3
                    and proof['root_identity']['pid'] == children.root['pid']
                    and int(proof['root_identity']['start_ticks']) == int(children.root['start_ticks'])
                    and root_key in children.records and len(children.records) <= 15 and observed <= known)
            except BaseException as error:
                post_errors.append(h.safe_error(error))
        cleanup['tracked_births'] = tracked
        cleanup['exact_finite_root_thirteen_payloads_one_tracker'] = exact_one_original_child
        cleanup['total_birth_bound'] = 15
        cleanup['effective_child_budget_seconds'] = 900
        cleanup['cleanup_signal_budgets_seconds'] = [3, 7, 1]
        try:
            h.save(delivery / 'manual36-process-cleanup.json', cleanup)
        except BaseException as error:
            post_errors.append(h.safe_error(error))
        raw_pins = []
        for name in sizes:
            try:
                raw_pins.append(h.pin(delivery / ('manual36-' + name + '.log-data'), 16 * 1024 * 1024))
            except BaseException as error:
                post_errors.append(h.safe_error(error))
        outcome = {'successful': result == 0 and failure is None and cleanup['successful'] and exact_one_original_child and not post_errors,
            'returncode_before_cleanup': result, 'failure': failure, 'cleanup_successful': cleanup['successful'],
            'postflight_errors': post_errors, 'raw_logs_preserved_privately_not_exported': True, 'raw_log_pins': raw_pins}
        try:
            h.save(delivery / 'manual36-runtime-result.json', outcome)
        except BaseException as error:
            post_errors.append(h.safe_error(error))
            outcome['successful'] = False
    return outcome['successful'], cleanup, outcome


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
        and metadata['job_key'] == os.environ['GITHUB_JOB'] == 'manual_recovery36'
        and metadata['run_id'] == os.environ['GITHUB_RUN_ID'] and metadata['image_version'] == os.environ['ImageVersion']
        and re.fullmatch(r'[0-9]{8}\.[0-9]+\.[0-9]+', metadata['image_version']), 'MANUAL36_SAME_RUN_BINDING')
    grant_path = external.parent / 'root-grant.json'
    h.check(grant_path.lstat().st_uid == os.geteuid() and stat.S_IMODE(grant_path.lstat().st_mode) == 0o600
        and metadata['root_grant_sha256'] == h.digest(os.environ['SS_PLATFORM_ROOT_GRANT_SHA256']), 'MANUAL36_PRIVATE_GRANT')
    grant, grant_pin = h.read_json(grant_path, metadata['root_grant_sha256'])
    h.check(set(grant) == {'format', 'execution_hold', 'host_execution_admitted', 'controls_sha256',
                         'source_review_sha256', 'runtime_source_review_sha256', 'foundation_scope'}
        and grant['format'] == 'stock-and-sleeve:portable-auth183-root-grant:v1'
        and grant['execution_hold'] is None and grant['host_execution_admitted'] is True
        and grant['foundation_scope'] == 'fresh-github-ubuntu24-portable-auth183-functional-only', 'MANUAL36_NEW_GRANT_REQUIRED')
    for key in ('source_review_sha256', 'runtime_source_review_sha256'):
        h.digest(grant[key])
    controls_path = repo / 'tools/manual_recovery36_controls.json'
    controls, controls_pin = h.read_json(controls_path, grant['controls_sha256'])
    h.check(set(controls) == {'format', 'source_count', 'files'} and controls['format'] == 'stock-and-sleeve:portable-auth183-controls:v1'
        and type(controls['source_count']) is int and controls['source_count'] == 119
        and type(controls['files']) is list and len(controls['files']) == 9
        and {row['path'] for row in controls['files']} == CONTROL_NAMES, 'MANUAL36_EXACT_CONTROLS')
    pins, rows = [], {}
    for row in controls['files']:
        h.check(set(row) == {'path', 'bytes', 'sha256'} and type(row['bytes']) is int and row['bytes'] >= 0, 'MANUAL36_CONTROL_ROW')
        h.canonical(row['path'])
        actual = h.pin(repo / row['path'], 4 * 1024 * 1024)
        h.check(actual['sha256'] == h.digest(row['sha256']) and actual['bytes'] == row['bytes'], 'MANUAL36_CONTROL_BYTES')
        rows[row['path']] = row
        pins.append(actual)
    for name, expected in (('scanner_intake79_desktop_host_helper.py', HELPER_SHA), ('scanner_intake79_desktop_runtime_helper.py', RUNTIME_HELPER_SHA),
                           ('desktop_label_platform_wheels.json', WHEELS_SHA), ('desktop_label_browser_installed_files.json', INSTALLED_SHA)):
        h.check(rows['tools/' + name]['sha256'] == expected, 'MANUAL36_UNCHANGED_HELPER_AND_PACKAGE_CONTROLS')
    h.check(Path(__file__).resolve() == repo / 'tools/manual_recovery36_host.py', 'MANUAL36_ACTUAL_HOST_PATH')
    runroot, delivery = temporary / ('manual36-' + metadata['nonce']), temporary / ('manual36-evidence-' + metadata['nonce'])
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
        h.check(h.command(['/usr/bin/git', '-C', str(repo), 'rev-parse', '--verify', 'HEAD'], tool_env, 10).decode('ascii').strip()
                == metadata['source_sha'], 'MANUAL36_ACTUAL_CHECKOUT')
        subreaper = h.subreaper()
        native = subreaper['pre_prctl_provider_files']
        h.save(delivery / 'manual36-bootstrap.json', {'metadata': metadata, 'metadata_pin': metadata_pin,
            'grant_pin': grant_pin, 'controls_pin': controls_pin, 'subreaper': subreaper, 'tools': tools})
        inputs, _ = h.read_json(repo / 'tools/manual_recovery36_inputs.json')
        cases, _ = h.read_json(repo / 'tools/manual_recovery36_cases.json')
        h.check(set(inputs) == {'format', 'sources'} and inputs['format'] == 'stock-and-sleeve:portable-auth183-inputs:v1'
            and type(inputs['sources']) is list and len(inputs['sources']) == 119, 'MANUAL36_SOURCE115')
        h.check(set(cases) == {'format', 'expected_ids', 'required_windows_ids'} and cases['format'] == 'stock-and-sleeve:portable-auth183-cases:v1'
            and type(cases['expected_ids']) is list and len(cases['expected_ids']) == len(set(cases['expected_ids'])) == 183
            and cases['required_windows_ids'] == ['test_station_cloud.CloudTests.test_windows_vault_encrypts_staff_session_and_reopens']
            and not set(cases['expected_ids']).intersection(cases['required_windows_ids']), 'MANUAL36_IDS36')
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
        for name, row in rows.items():
            if name.casefold() in source_rows:
                h.check(source_rows[name.casefold()] == row, 'MANUAL36_SOURCE_CONTROL_CONFLICT')
            else:
                stage_pins.append(h.copy_exact(repo / name, source / name, row))
        stage_pins.append(h.copy_exact(controls_path, source / 'tools/manual_recovery36_controls.json', controls_pin))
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
        h.save(delivery / 'manual36-stage.json', {'source_inputs': 119, 'distributions': 18, 'package_files': 1202,
            'source_and_package_pins': stage_pins, 'archives': downloads, 'controls_pin': controls_pin})
        child_env = {'PATH': '/usr/bin:/bin', 'HOME': str(runroot / 'home'), 'USER': 'ss-ci', 'LOGNAME': 'ss-ci',
            'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8', 'TMPDIR': str(runroot / 'tmp'),
            'SS_CI_SOURCE_SHA': metadata['source_sha'], 'SS_MANUAL36_CONTROLS_SHA256': controls_pin['sha256'],
            'SS_MANUAL36_RUNTIME_SHA256': rows['tools/manual_recovery36_runtime.py']['sha256'],
            'SS_DESKTOP_OWNER_NONCE': metadata['nonce'], 'SS_PLATFORM_RUNNER_TEMP': str(temporary),
            'SS_PLATFORM_IMAGE_VERSION': metadata['image_version'], 'SS_PLATFORM_JOB_ID': metadata['job_id']}
        argv = ['/usr/bin/setpriv', '--no-new-privs', str(Path(sys.executable).resolve(strict=True)), '-I', '-S', '-B',
                str(source / 'tools/manual_recovery36_runtime.py')]
        h.check(h.TOOL_CHILDREN_CLEAN, 'MANUAL36_NO_OUTSTANDING_TOOL_CHILDREN')
        started = True
        child_ok, cleanup, child_result = run_child(h, argv, child_env, source, delivery)
        summary, _ = h.read_json(evidence / 'manual36-summary.json')
        observed_cases, _ = h.read_json(evidence / 'manual36-cases.json')
        h.check({p.name for p in evidence.iterdir()} == CHILD_REPORTS, 'MANUAL36_EXACT_CHILD_REPORTS')
        h.check(child_ok and summary['successful'] is True and summary['primary_outcome'] == 'PASS'
            and summary['source_sha'] == metadata['source_sha'] and summary['counts']['run'] == 183
            and summary['loaded_ids'] == cases['expected_ids'] and not summary['postflight_errors']
            and summary['required_windows_ids'] == cases['required_windows_ids']
            and summary['windows_acceptance'] == 'REQUIRED_OPEN_SEPARATE_PLATFORM'
            and observed_cases['expected_ids'] == cases['expected_ids']
            and [row['id'] for row in observed_cases['records']] == cases['expected_ids']
            and all(row['stop'] is not None and row['outcomes'] == ['PASS'] for row in observed_cases['records'])
            and not observed_cases['extra_events'], 'MANUAL36_EXACT_FINAL_PASS')
        success = True
    except BaseException as error:
        primary = h.safe_error(error)
    finally:
        for item in stage_pins + pins + [metadata_pin, grant_pin, controls_pin] + locals().get('tools', []) + locals().get('native', []):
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
        h.save(delivery / 'manual36-host-summary.json', {'successful': success, 'primary_error': primary,
            'postflight_errors': post_errors, 'child_runtime_result': child_result, 'source_sha': metadata['source_sha'], 'run_id': metadata['run_id'],
            'job_id': metadata['job_id'], 'job_key': metadata['job_key'], 'cleanup': cleaned,
            'normal_platform_network_not_egress_isolation': True, 'consumer_ready_claim': False})
        names = sorted(path.name for path in delivery.iterdir() if path.suffix == '.json' and path.name.startswith('manual36-'))
        h.emit(delivery, names, success)
    h.check(success, 'MANUAL36_ACCEPTANCE_FAILED')


if __name__ == '__main__':
    main()

