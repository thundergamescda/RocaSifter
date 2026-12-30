"""Native update source tests: pure/fault oracles, not real update acceptance.

All tests are UNRUN at source authoring. The NU15 unit schedules can exercise
two verified release descriptions and owned adapters; they do not substitute
for two genuine compiled Windows releases, real ShellLinks or native acceptance.
No test fixture supplies a production publisher policy or product bypass API.
"""
import base64
from contextlib import ExitStack, contextmanager
import copy
import hashlib
import json
import os
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
import unittest
from unittest.mock import ANY, Mock, patch

import station_native_update as update
import station_installer as installer


# RFC8032 section7.1 public verification vector. No private key or signer exists
# in this source. Its empty-message signature is NOT a signed release descriptor.
RFC8032_PUBLIC = bytes.fromhex(
    'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
RFC8032_EMPTY_SIGNATURE = bytes.fromhex(
    'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f'
    'b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b')
FILETIME_FIXTURE = 134100000000000001


def canonical(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True,
        separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def tree_snapshot(root, *, gate_capability=None, locked_gate=None):
    root = Path(root)
    if gate_capability is not None and locked_gate is not None:
        raise AssertionError('Snapshot must select exactly one gate ownership mode')
    gate = None
    if gate_capability is not None:
        update._owned(gate_capability)
        gate = gate_capability.startup.origin.installation.profile / 'station_data/update.lock'
    elif locked_gate is not None:
        gate = Path(locked_gate)
    rows, gate_seen = [], False
    for path in root.rglob('*'):
        if gate is not None and path == gate:
            gate_seen = True
            if gate_capability is not None:
                update._owned(gate_capability)
                stream = gate_capability._stream
                original_fd, position = stream.fileno(), stream.tell()
                try:
                    stream.seek(0)
                    raw = stream.read(2)
                    if raw != b'\x00':
                        raise AssertionError('Original locked gate must contain exactly one NUL')
                finally:
                    stream.seek(position)
                update._owned(gate_capability)
                if (gate_capability._stream is not stream or stream.closed
                        or stream.fileno() != original_fd or stream.tell() != position):
                    raise AssertionError('Snapshot changed the original gate descriptor or cursor')
                value = digest(raw)
            else:
                # A foreign process owns the byte: inspect the same path API's
                # metadata only. NU02 separately hashes the full tree before
                # acquisition and after the original child has closed/joined.
                info = installer._normal(path, directory=False)
                value = ('foreign-locked-gate-metadata', tuple(getattr(info, key, None) for key in (
                    'st_mode', 'st_dev', 'st_ino', 'st_nlink', 'st_size',
                    'st_mtime_ns', 'st_ctime_ns', 'st_birthtime_ns',
                    'st_file_attributes', 'st_reparse_tag')))
        else:
            value = 'directory' if path.is_dir() else digest(path.read_bytes())
        rows.append((path.relative_to(root).as_posix(), value))
    if gate is not None and not gate_seen:
        raise AssertionError('Selected locked gate was omitted from the snapshot')
    return tuple(sorted(rows))


def fixture_policy(*, revoked=(), rollback=False):
    # Test-only replacement of the compiled constant, never a product argument.
    return MappingProxyType({'enabled': True, 'channel': 'private-pilot',
        'keys': MappingProxyType({'rfc8032-test-only': RFC8032_PUBLIC}),
        'revoked': revoked, 'allow_unstarted_rollback': rollback})


def payload(**changes):
    value = {'format': update.PAYLOAD_FORMAT, 'product': 'StockAndSleeve',
        'channel': 'private-pilot', 'platform': 'windows-amd64',
        'release_id': '2' * 32, 'version': '2.6.1', 'build_id': 'b' * 64,
        'archive_sha256': 'c' * 64, 'archive_bytes': 1024,
        'package_sha256': 'd' * 64, 'program_manifest_sha256': 'e' * 64,
        'origin_schema_min': 2, 'origin_schema_max': 2,
        'control_schema_min': 1, 'control_schema_max': 1,
        'profile_protocol_min': 1, 'profile_protocol_max': 1,
        'capability': update.CAPABILITY, 'migration': 'none',
        'sequence': 1, 'not_before': 100, 'expires_at': 200}
    value.update(changes)
    return value


def envelope(payload_raw, **changes):
    value = {'format': update.ENVELOPE_FORMAT, 'algorithm': 'Ed25519',
        'key_id': 'rfc8032-test-only',
        'payload_b64': base64.b64encode(payload_raw).decode('ascii'),
        'signature_b64': base64.b64encode(RFC8032_EMPTY_SIGNATURE).decode('ascii')}
    value.update(changes)
    return value


def structural_origin(root):
    """Only the value-validator fixture; not an authenticated Startup/capability."""
    local = Path(root) / 'LocalAppData'
    transaction = '1' * 32
    tag = '2.6.0-' + transaction[:12]
    profile = local / 'StockAndSleeve' / 'Profiles' / tag
    program = local / 'Programs' / 'StockAndSleeve' / tag / 'StockAndSleeve' / 'StockAndSleeve.exe'
    record = {'schema': 2, 'launcher_kind': 'direct-exe-v2',
        'transaction_id': transaction, 'tag': tag, 'workspace_label': 'Fictional Update QA',
        'version': '2.6.0', 'build_id': 'a' * 64, 'program': str(program),
        'profile': str(profile), 'port': 24567, 'shortcuts': [],
        'package_metadata_sha256': 'f' * 64, 'program_manifest_sha256': '1' * 64}
    installation = SimpleNamespace(profile=profile, program=program,
        tag=tag, build_id='a' * 64, port=24567,
        record_path=profile / 'native-install.json', workspace_label='Fictional Update QA')
    return SimpleNamespace(installation=installation, record=record,
        record_raw=canonical(record), receipt_raw=b'original immutable receipt\n',
        package_raw=b'original immutable package\n', manifest_raw=b'original immutable manifest\n')


def control(origin, **changes):
    value = {'format': update.CONTROL_FORMAT,
        'original_record_sha256': digest(origin.record_raw), 'revision': 1,
        'release_generation': 1, 'phase': 'COMMITTED_UNSTARTED',
        'transaction_id': '1' * 32, 'current_release': update._origin_release(origin),
        'candidate_release': None, 'previous_release': None,
        'first_admission_generation': 0, 'last_terminal_receipt_sha256': None}
    value.update(changes)
    return value


def next_release(origin, **changes):
    value = dict(update._origin_release(origin),
        program_root='Programs/StockAndSleeve/u-' + '2' * 32,
        version='2.6.1', build_id='b' * 64, descriptor_sha256='c' * 64,
        package_sha256='d' * 64, program_manifest_sha256='e' * 64, sequence=1)
    value.update(changes)
    return value


def write_bundle_fixture(root, *, version='2.6.1', build_id=None,
        release_id='2' * 32, sequence=1):
    """Construct only inert ZIP DATA; never claim these bytes are a real EXE."""
    import stat
    import zipfile
    root = Path(root)
    root.mkdir(parents=True, exist_ok=False)
    inputs = {name: digest(('inert-fixture:' + version + ':' + name).encode('ascii')) for name in
        ('station_desktop.py', 'station_installer.py', 'station_windows_shell.py',
         'station_native_update.py', 'roca_to_square.py')}
    if build_id is None:
        build_id = digest(json.dumps(inputs, sort_keys=True,
            separators=(',', ':')).encode('utf-8'))
    build = {'format_version': 1, 'channel': 'private-pilot', 'build_id': build_id,
        'native_installer_protocol': 'stock-and-sleeve.native-install-entry.v1',
        'input_sha256': inputs}
    # Only the minimum parser header. There is no executable code, loader-ready
    # image, signing or process invocation in this inert ZIP DATA fixture.
    image = bytearray(128)
    image[:2] = b'MZ'
    image[0x3c:0x40] = (64).to_bytes(4, 'little')
    image[64:68] = b'PE\x00\x00'
    image[68:70] = (0x8664).to_bytes(2, 'little')
    image[88:90] = (0x20b).to_bytes(2, 'little')
    program = {'StockAndSleeve.exe': bytes(image),
        '_internal/desktop_build.json': canonical(build),
        '_internal/assets/stock-and-sleeve.ico': b'INERT ICON HASH FIXTURE\n'}
    hashes = {name: digest(raw) for name, raw in program.items()}
    manifest_raw = canonical(hashes)
    package_raw = canonical({'schema': 2, 'kind': 'shared-native',
        'version': version, 'build_id': build_id})
    marker_raw = canonical({'format': 'stock-and-sleeve.native-install-entry.v1',
        'entry_mode': 'prompt-on-verified-distribution', 'build_id': build_id,
        'program_manifest_sha256': digest(manifest_raw), 'record_schema': 2,
        'launcher_kind': 'direct-exe-v2'})
    members = {'StockAndSleeve/' + name: raw for name, raw in program.items()}
    members.update({'ProgramSHA256.json': manifest_raw, 'EvidenceSHA256.json': b'{}\n',
        'package.json': package_raw, 'NativeInstall.json': marker_raw,
        'READ ME FIRST.txt': b'Private inert test data; not a compiled release.\n'})
    archive = root / 'fixture.zip'
    with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_STORED) as zipped:
        for name, raw in members.items():
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o600) << 16
            zipped.writestr(info, raw)
    archive_raw = archive.read_bytes()
    value = payload(version=version, build_id=build_id, release_id=release_id,
        sequence=sequence, archive_sha256=digest(archive_raw), archive_bytes=len(archive_raw),
        package_sha256=digest(package_raw), program_manifest_sha256=digest(manifest_raw))
    descriptor = root / 'fixture.update.json'
    descriptor.write_bytes(canonical(envelope(canonical(value))))
    return SimpleNamespace(archive=archive, descriptor=descriptor, payload=value,
        members=members, program=program, hashes=hashes, package_raw=package_raw,
        manifest_raw=manifest_raw, marker_raw=marker_raw)


def repack_bundle_fixture(fixture, members):
    """Repack inert DATA and update only its public digest description."""
    import stat
    import zipfile
    fixture.archive.unlink()
    with zipfile.ZipFile(fixture.archive, 'x', compression=zipfile.ZIP_STORED) as zipped:
        for name, raw in members.items():
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o600) << 16
            zipped.writestr(info, raw)
    archive_raw = fixture.archive.read_bytes()
    value = dict(fixture.payload, archive_sha256=digest(archive_raw), archive_bytes=len(archive_raw))
    fixture.descriptor.write_bytes(canonical(envelope(canonical(value))))
    return value


class InstalledFixture:
    """Owned inert files plus explicit unit adapters for the origin/image APIs.

    File hashes, the existing gate, selector, canonical metadata and actual OS
    lock are real. Known-folder/origin classification and the running image are
    fixture adapters; no native EXE, ShellLink, process wait or trust is claimed.
    The platform adapter exists only during classify_startup. It never changes
    sys.executable or the OS backend used by the actual gate lock/spawn helpers.
    """
    def __init__(self, root, *, seed=True):
        self.root = Path(root)
        self.local = self.root / 'LocalAppData'
        self.transaction = '1' * 32
        self.tag = '2.6.0-' + self.transaction[:12]
        self.profile = self.local / 'StockAndSleeve' / 'Profiles' / self.tag
        self.version_root = self.local / 'Programs' / 'StockAndSleeve' / self.tag
        self.program = self.version_root / 'StockAndSleeve' / 'StockAndSleeve.exe'
        self.record_path = self.profile / 'native-install.json'
        self.receipt_path = self.local / 'StockAndSleeve' / 'InstallReceipts' / (self.transaction + '.json')
        self.gate = self.profile / 'station_data' / 'update.lock'
        self.control_path = self.profile / 'active-release.json'
        self.capability_path = self.profile / 'native-update-capability.json'
        self.current_image = self.program
        self.original_inputs = {name: digest(('original-inert-fixture:' + name).encode('ascii'))
            for name in ('station_native_update.py', 'station_desktop.py',
                         'station_installer.py', 'roca_to_square.py')}
        self.build_id = digest(json.dumps(self.original_inputs, sort_keys=True,
            separators=(',', ':')).encode('utf-8'))
        self.seed = seed
        self.stack = ExitStack()

    def _origin(self, record_path):
        if Path(record_path) != self.record_path:
            raise installer.InstallerError('INSTALL_RECORD_INVALID')
        record_raw = self.record_path.read_bytes()
        value = installer._record_shape(installer._object(record_raw, 16384))
        if Path(value['profile']) != self.profile or Path(value['program']) != self.program:
            raise installer.InstallerError('INSTALL_RECORD_INVALID')
        receipt_raw = self.receipt_path.read_bytes()
        installer._successful_receipt(receipt_raw, record_raw, value)
        package_raw = (self.version_root / 'package.json').read_bytes()
        manifest_raw = (self.version_root / 'ProgramSHA256.json').read_bytes()
        if digest(package_raw) != value['package_metadata_sha256'] or digest(manifest_raw) != value['program_manifest_sha256']:
            raise installer.InstallerError('INSTALL_RECORD_INVALID')
        installation = installer.ValidatedInstall(self.record_path, self.program,
            self.profile, value['port'], value['build_id'], value['tag'], value['workspace_label'])
        return installer.ValidatedOrigin(installation, record_raw, receipt_raw, package_raw, manifest_raw)

    @property
    def origin(self):
        return self._origin(self.record_path)

    def _seed(self):
        self.root.mkdir(parents=True, exist_ok=False)
        self.profile.mkdir(parents=True)
        self.program.parent.mkdir(parents=True)
        fixture_build = {'format_version': 1, 'build_id': self.build_id,
            'channel': 'private-pilot',
            'native_installer_protocol': 'stock-and-sleeve.native-install-entry.v1',
            'input_sha256': self.original_inputs}
        program_files = {'StockAndSleeve.exe': b'ORIGINAL INERT UNIT FIXTURE; NEVER EXECUTE\n',
            '_internal/desktop_build.json': canonical(fixture_build),
            '_internal/assets/stock-and-sleeve.ico': b'INERT UNIT ICON\n'}
        for name, raw in program_files.items():
            destination = self.program.parent.joinpath(*name.split('/'))
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(raw)
        manifest_raw = canonical({name: digest(raw) for name, raw in program_files.items()})
        package_raw = canonical({'schema': 2, 'kind': 'shared-native',
            'version': '2.6.0', 'build_id': self.build_id})
        (self.version_root / 'ProgramSHA256.json').write_bytes(manifest_raw)
        (self.version_root / 'package.json').write_bytes(package_raw)
        links = []
        for location in ('desktop', 'programs'):
            folder = self.root / location
            folder.mkdir()
            for mode in ('start', 'stop'):
                path = folder / ('Fictional Update QA ' + mode + '.lnk')
                path.write_bytes(('INERT ORIGINAL LINK ' + location + ' ' + mode).encode('ascii'))
                links.append({'location': location, 'mode': mode, 'path': str(path)})
        record = {'schema': 2, 'launcher_kind': 'direct-exe-v2',
            'transaction_id': self.transaction, 'tag': self.tag,
            'workspace_label': 'Fictional Update QA', 'version': '2.6.0',
            'build_id': self.build_id, 'program': str(self.program), 'profile': str(self.profile),
            'port': 24567, 'package_metadata_sha256': digest(package_raw),
            'program_manifest_sha256': digest(manifest_raw), 'shortcuts': links}
        record_raw = canonical(record)
        self.record_path.write_bytes(record_raw)
        receipt = {'format': 'stock-and-sleeve.native-install-receipt.v1', 'schema': 1,
            'transaction_id': self.transaction, 'successful': True, 'stage': 'COMPLETE',
            'code': None, 'build_id': self.build_id, 'installation_record_sha256': digest(record_raw),
            'initializer': {'started': True, 'pid': 2222, 'waited': True, 'returncode': 0,
                'timed_out': False, 'terminated': False},
            'rollback': {'attempted': False, 'complete': True, 'retained_owned_entries': 0},
            'profile_path_state': 'normal-directory', 'program_path_state': 'normal-directory',
            'update_supported': False}
        self.receipt_path.parent.mkdir(parents=True)
        self.receipt_path.write_bytes(canonical(receipt))
        self.gate.parent.mkdir()
        self.gate.write_bytes(b'\x00')
        info = self.gate.stat()
        capability = {'format': update.CAPABILITY_FORMAT, 'capability': update.CAPABILITY,
            'original_record_sha256': digest(record_raw),
            'original_receipt_sha256': digest(canonical(receipt)),
            'gate_relative': 'station_data/update.lock',
            'gate_identity': {'dev': info.st_dev, 'ino': info.st_ino}, 'profile_protocol': 1}
        self.capability_path.write_bytes(canonical(capability))
        self.control_path.write_bytes(canonical(control(self.origin)))
        (self.profile / 'native-update-transactions').mkdir()
        for name in ('cloud.pending', 'cloud.session', 'cloud.receiving', 'fictional-ledger.sqlite3'):
            (self.profile / name).write_bytes(('FICTIONAL IMMUTABLE JOURNAL ' + name).encode('ascii'))

    def __enter__(self):
        # Only test adapters: the product exposes no profile/policy bypass option.
        try:
            self.stack.enter_context(patch.object(installer, '_absolute', side_effect=lambda value: Path(value)))
            self.stack.enter_context(patch.object(installer, 'validate_native_origin', side_effect=self._origin))
            self.stack.enter_context(patch.object(update, '_current_image', side_effect=lambda: self.current_image))
            if self.seed:
                self._seed()
        except BaseException:
            self.stack.close()
            raise
        return self

    def __exit__(self, *args):
        return self.stack.__exit__(*args)

    def startup(self, *, profile=None, running=None):
        proxy = SimpleNamespace(**dict(vars(os), name='nt'))
        with patch.object(update, 'os', proxy), patch.object(update.sys, 'frozen', True, create=True):
            return update.classify_startup(record_path=self.record_path,
                profile=profile, running_executable=self.current_image if running is None else running)

    def protected(self):
        paths = [self.record_path, self.receipt_path]
        paths.extend(self.profile / name for name in
            ('cloud.pending', 'cloud.session', 'cloud.receiving', 'fictional-ledger.sqlite3'))
        return {str(path): path.read_bytes() for path in paths}


def gate_schedule_child(root, commands, results):
    """One real owned fixture process; bounded commands and no process killing."""
    try:
        with InstalledFixture(root, seed=False) as fixture:
            cap = None
            try:
                for _ in range(3):
                    command = commands.get(timeout=15)
                    if command == 'close':
                        if cap is not None:
                            cap.close()
                            cap = None
                        results.put(('closed', os.getpid()))
                        return
                    if command != 'acquire':
                        raise AssertionError('Unknown finite fixture command')
                    actual_read = update._read

                    def metadata_read(path, limit):
                        if Path(path) == fixture.gate:
                            raise AssertionError('Classification cannot read the locked gate by path')
                        return actual_read(path, limit)

                    try:
                        with patch.object(update, '_read', side_effect=metadata_read):
                            cap = update.GateCapability(update._TOKEN, fixture.startup())
                    except update.NativeUpdateError as error:
                        results.put((error.code, os.getpid()))
                    else:
                        results.put(('acquired', os.getpid()))
            finally:
                if cap is not None:
                    cap.close()
    except BaseException:
        results.put(('FIXTURE_CHILD_FAILED', os.getpid()))
        raise


class InertShell:
    """Pure ShellLink adapter: real bytes, no COM or Windows link validity."""
    def __init__(self, fixture):
        from station_windows_shell import ShellError, ShortcutInfo, quote_arguments
        self.fixture, self.ShellError, self.ShortcutInfo = fixture, ShellError, ShortcutInfo
        self.quote_arguments = quote_arguments
        self.created = []
        self.inspected = []
        self.before_inspect = None

    def known_folders(self):
        return SimpleNamespace(local_app_data=self.fixture.local,
            desktop=self.fixture.root / 'desktop', programs=self.fixture.root / 'programs')

    def _info(self, target, arguments, working_directory, icon_path, icon_index,
            description, show_command):
        return self.ShortcutInfo(Path(target), arguments, Path(working_directory),
            Path(icon_path), icon_index, description, show_command)

    def create_shortcut(self, path, **properties):
        info = self._info(**properties)
        value = {name: str(getattr(info, name)) if name in
            ('target', 'working_directory', 'icon_path') else getattr(info, name)
            for name in ('target', 'arguments', 'working_directory', 'icon_path',
                         'icon_index', 'description', 'show_command')}
        with Path(path).open('xb') as stream:
            stream.write(canonical(value))
        self.created.append((Path(path), info))
        return info

    def inspect_shortcut(self, path):
        path = Path(path)
        if self.before_inspect is not None:
            self.before_inspect(path)
        self.inspected.append(path)
        raw = path.read_bytes()
        if raw.startswith(b'INERT ORIGINAL LINK '):
            location, mode = raw.decode('ascii')[len('INERT ORIGINAL LINK '):].split(' ')
            args = ['--installed-record', str(self.fixture.record_path)]
            if mode == 'stop':
                args.append('--stop')
            return self._info(self.fixture.program, self.quote_arguments(args),
                self.fixture.program.parent, self.fixture.program, 0,
                installer.TITLE + ' workspace - Fictional Update QA' +
                    (' (stop)' if mode == 'stop' else ''), 1)
        return self._info(**json.loads(raw))


def runtime_fixture(fixture):
    return {'instance': '3' * 48, 'shutdownToken': '4' * 64,
        'port': 24567, 'version': '2.6.0', 'pid': 132,
        'build': 'package:' + fixture.build_id}


def browser_fixture(fixture, record, *, sealed=False):
    image = fixture.root / 'inert-chrome.exe'
    if not image.exists():
        image.write_bytes(b'INERT BROWSER IMAGE; NEVER EXECUTE')
    return {'format': update.BROWSER_FORMAT, 'original_record_sha256': digest(fixture.origin.record_raw),
        'release_generation': 1, 'runtime_instance': record['instance'], 'revision': 2 if sealed else 1,
        'job_name': 'Local\\StockAndSleeve.NU.' + fixture.transaction + '.' + '5' * 32,
        'job_policy': update.JOB_POLICY,
        'root': {'pid': 133, 'tid': 134, 'created': FILETIME_FIXTURE, 'image': str(image),
            'image_sha256': digest(image.read_bytes()), 'argv_sha256': '6' * 64,
            'browser_profile_sha256': '7' * 64},
        'launch_requested': True, 'launch_returned': True, 'eligible': True,
        'sealed': sealed, 'reason': None, 'job_active_count': 0 if sealed else 1,
        'original_root_terminal': sealed, 'original_root_exitcode': 0 if sealed else None,
        'window_witness': True, 'handoff_root': None,
        'launch_pid': 133, 'launch_tid': 134, 'launch_created': FILETIME_FIXTURE,
        'primary_code': None, 'secondary_codes': []}


def release_for_bundle(fixture, bundle):
    value = bundle.payload
    return dict(update._origin_release(fixture.origin),
        program_root='Programs/StockAndSleeve/u-' + value['release_id'],
        version=value['version'], build_id=value['build_id'],
        descriptor_sha256=digest(bundle.descriptor_raw),
        package_sha256=value['package_sha256'],
        program_manifest_sha256=value['program_manifest_sha256'], sequence=value['sequence'])


def transaction_fixture(fixture, cap, candidate, *, transaction_id='a' * 32, stop_runtime_raw=None):
    """Prepare real bounded intent bytes; never select a release by this file."""
    initial_raw = fixture.control_path.read_bytes()
    initial = json.loads(initial_raw)
    origin = fixture.origin
    plan = update._plan_links(origin, initial['current_release'], candidate, transaction_id)
    intent = {'format': update.INTENT_FORMAT, 'transaction_id': transaction_id,
        'original_record_sha256': digest(origin.record_raw),
        'initial_revision': initial['revision'], 'initial_control_sha256': digest(initial_raw),
        'initial_control_b64': base64.b64encode(initial_raw).decode('ascii'),
        'old_generation': initial['release_generation'], 'new_generation': initial['release_generation'] + 1,
        'old_release': initial['current_release'], 'candidate_release': candidate,
        'descriptor_sha256': candidate['descriptor_sha256'], 'link_plan': plan,
        'stop_runtime_instance': None if stop_runtime_raw is None else json.loads(stop_runtime_raw)['instance'],
        'stop_runtime_sha256': None if stop_runtime_raw is None else digest(stop_runtime_raw)}
    root = update._txroot(origin, transaction_id)
    if not root.parent.exists():
        update._mkdir_new(root.parent)
    update._mkdir_new(root)
    raw = canonical(intent)
    update._write_new(root / 'intent.json', raw)
    actual, actual_raw, actual_initial = update._intent(origin, transaction_id)
    if actual != intent or actual_raw != raw or actual_initial != initial:
        raise AssertionError('Intent fixture did not pass the actual product validator')
    return intent, raw, root


@contextmanager
def updater_adapters(fixture, *, rollback=False):
    """Unit-only publisher/COM/kernel adapters, never native acceptance."""
    shell = InertShell(fixture)
    native = SimpleNamespace(close=Mock(return_value=[]), cleanup_failures=[])
    with patch.object(update, 'TRUST_POLICY', fixture_policy(rollback=rollback)), \
            patch.object(update.time, 'time', return_value=150), \
            patch.object(update, '_verify_signature'), \
            patch.object(update, '_shell', return_value=shell), \
            patch.object(update, '_NativeOps', return_value=native):
        yield shell, native


class InjectedDurableFault(BaseException):
    """Fault after an actual durable DATA write; no real process crash claimed."""


class NativeUpdatePureContractTests(unittest.TestCase):
    def assert_code(self, code, operation):
        with self.assertRaises(update.NativeUpdateError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)

    def test_NU01_unprovisioned_or_ambiguous_origin_never_creates_managed_state(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix='ss-update-eligibility-') as temporary:
            root = Path(temporary)
            for missing in ('record_path', 'control_path', 'capability_path', 'gate'):
                with self.subTest(missing=missing), InstalledFixture(root / missing) as fixture:
                    absent = getattr(fixture, missing)
                    absent.unlink()
                    before = tree_snapshot(fixture.root)
                    if missing == 'gate':
                        self.assert_code('NU_GATE_CHANGED', fixture.startup)
                    else:
                        with self.assertRaises(update.NativeUpdateError):
                            fixture.startup()
                    self.assertFalse(absent.exists())
                    self.assertEqual(tree_snapshot(fixture.root), before)
            with InstalledFixture(root / 'gate-metadata-error') as fixture:
                before = tree_snapshot(fixture.root)
                actual_normal = installer._normal

                def failed_gate_metadata(path, *, directory=None):
                    if Path(path) == fixture.gate:
                        raise installer.InstallerError('INSTALL_PATH_INVALID')
                    return actual_normal(path, directory=directory)

                with patch.object(installer, '_normal', side_effect=failed_gate_metadata):
                    self.assert_code('NU_GATE_CHANGED', lambda: update._capability(fixture.origin))
                self.assertEqual(tree_snapshot(fixture.root), before)
            with InstalledFixture(root / 'poisoned-profile') as fixture:
                before = tree_snapshot(fixture.root)
                self.assert_code('NU_AMBIGUOUS', lambda: fixture.startup(profile=root / 'not-created'))
                self.assertFalse((root / 'not-created').exists())
                self.assertEqual(tree_snapshot(fixture.root), before)
                original = json.loads(fixture.record_path.read_bytes())
                original.update(schema=1, launcher_kind='vbs-v1')
                fixture.record_path.write_bytes(canonical(original))
                before = tree_snapshot(fixture.root)
                self.assert_code('NU_ORIGIN', fixture.startup)
                self.assertEqual(tree_snapshot(fixture.root), before)

            # Candidate-free detection must not depend on unrelated folders.
            # All native APIs are replaced before classification; inert owned
            # records/images and before/after file snapshots retain their roles.
            import station_windows_shell as shell
            with InstalledFixture(root / 'startup-local-only') as fixture:
                legacy_profile = fixture.root / 'legacy-uninstalled-profile'
                download = fixture.root / 'download' / 'StockAndSleeve.exe'
                fixture.current_image = download  # Same inert running-image adapter.
                proxy = SimpleNamespace(**dict(vars(os), name='nt'))
                def classify(*, record=None, profile=legacy_profile, running=download):
                    with patch.object(update, 'os', proxy), \
                            patch.object(update.sys, 'frozen', True, create=True):
                        return update.classify_startup(record_path=record,
                            profile=profile, running_executable=running)
                before = tree_snapshot(fixture.root)
                with patch.object(shell, 'known_local_app_data', return_value=fixture.local) as local, \
                        patch.object(shell, 'known_folders',
                            side_effect=AssertionError('Full folder set is irrelevant to legacy detection')) as full:
                    value = classify()
                    self.assertEqual(value.kind, 'legacy')
                    self.assertIsNone(value.origin)
                    self.assertEqual(value.profile, legacy_profile)
                    local.assert_called_once_with()
                    full.assert_not_called()
                self.assertFalse(legacy_profile.exists())
                self.assertEqual(tree_snapshot(fixture.root), before)
                denied = shell.ShellError('SHELL_KNOWN_FOLDER')
                with patch.object(shell, 'known_local_app_data', side_effect=denied) as local, \
                        patch.object(shell, 'known_folders',
                            side_effect=AssertionError('No full-folder fallback is permitted')) as full:
                    with self.assertRaises(shell.ShellError) as caught:
                        classify()
                    self.assertIs(caught.exception, denied)
                    local.assert_called_once_with()
                    full.assert_not_called()
                self.assertEqual(tree_snapshot(fixture.root), before)
                uncommitted_program = (fixture.local / 'Programs' / 'StockAndSleeve' /
                    'uncommitted' / 'StockAndSleeve' / 'StockAndSleeve.exe')
                uncommitted_profile = fixture.local / 'StockAndSleeve' / 'Profiles' / 'uncommitted'
                with patch.object(shell, 'known_local_app_data', return_value=fixture.local) as local:
                    self.assert_code('NU_AMBIGUOUS', lambda: classify(running=uncommitted_program))
                    self.assert_code('NU_ORIGIN', lambda: classify(profile=uncommitted_profile))
                    self.assertEqual(local.call_count, 2)
                self.assertFalse(uncommitted_profile.exists())
                self.assertEqual(tree_snapshot(fixture.root), before)
                for marker in ('native-install.json', 'active-release.json', 'native-update-capability.json'):
                    marked_profile = fixture.root / ('marked-' + marker)
                    marked_profile.mkdir()
                    (marked_profile / marker).write_bytes(b'FICTIONAL INVALID MARKER')
                    marked_before = tree_snapshot(fixture.root)
                    with patch.object(shell, 'known_local_app_data',
                            side_effect=AssertionError('Marker must select managed validation')) as local:
                        self.assert_code('NU_ORIGIN', lambda: classify(profile=marked_profile))
                        local.assert_not_called()
                    self.assertEqual(tree_snapshot(fixture.root), marked_before)
                explicit_before = tree_snapshot(fixture.root)
                fixture.current_image = fixture.program
                with patch.object(shell, 'known_local_app_data',
                        side_effect=AssertionError('Explicit record must retain managed validation')) as local:
                    self.assert_code('NU_ORIGIN', lambda: classify(
                        record=fixture.root / 'missing' / 'native-install.json'))
                    value = classify(record=fixture.record_path,
                        profile=fixture.profile, running=fixture.program)
                    self.assertEqual(value.kind, 'managed')
                    local.assert_not_called()
                self.assertEqual(tree_snapshot(fixture.root), explicit_before)


    def test_NU02_real_two_process_gate_orders_keep_original_owner_and_block_new_admission(self):
        import multiprocessing
        import tempfile
        context = multiprocessing.get_context('spawn')
        # Exactly two prospective payload children, one for each ordering. This
        # is source-only until a separate managed process permission admits it.
        with tempfile.TemporaryDirectory(prefix='ss-update-real-gate-') as temporary:
            for ordering in ('start_wins', 'update_wins'):
                with self.subTest(ordering=ordering), InstalledFixture(Path(temporary) / ordering) as fixture:
                    protected = fixture.protected()
                    commands, results = context.Queue(), context.Queue()
                    process = context.Process(target=gate_schedule_child,
                        args=(str(fixture.root), commands, results))
                    parent_cap = None
                    try:
                        if ordering == 'start_wins':
                            parent_cap = update.acquire_startup(fixture.startup())
                            update.begin_admission(parent_cap)
                            actual_read = update._read

                            def metadata_read(path, limit):
                                if Path(path) == fixture.gate:
                                    raise AssertionError('Held gate classification must use metadata only')
                                return actual_read(path, limit)

                            with patch.object(update, '_read', side_effect=metadata_read):
                                self.assertEqual(fixture.startup().kind, 'managed')
                        unlocked_before = tree_snapshot(fixture.root) if ordering == 'update_wins' else None
                        process.start()  # Original real child object is retained.
                        self.assertIsNotNone(process.pid)
                        commands.put('acquire')
                        result, pid = results.get(timeout=15)
                        self.assertEqual(pid, process.pid)
                        if ordering == 'start_wins':
                            self.assertEqual(result, 'NU_BUSY')
                            self.assertEqual(update.verify_admission_capability(parent_cap,
                                profile=fixture.profile).profile, fixture.profile)
                            original_fd = parent_cap._stream.fileno()
                            self.assertFalse(parent_cap._stream.closed)
                            self.assertEqual(parent_cap._stream.fileno(), original_fd)
                            update.complete_cli(parent_cap)
                            parent_cap = None
                            commands.put('acquire')
                            result, pid = results.get(timeout=15)
                            self.assertEqual((result, pid), ('acquired', process.pid))
                        else:
                            self.assertEqual(result, 'acquired')
                            actual_open, actual_read = Path.open, update._read

                            def no_gate_snapshot_open(path, *args, **kwargs):
                                if Path(path) == fixture.gate:
                                    raise AssertionError('Foreign-held gate snapshot cannot reopen its byte')
                                return actual_open(path, *args, **kwargs)

                            def no_gate_byte_read(path, limit):
                                if Path(path) == fixture.gate:
                                    raise AssertionError('Contender classification cannot read the held gate byte')
                                return actual_read(path, limit)

                            with patch.object(Path, 'open', no_gate_snapshot_open):
                                before = tree_snapshot(fixture.root, locked_gate=fixture.gate)
                            with patch.object(update, '_read', side_effect=no_gate_byte_read):
                                self.assert_code('NU_BUSY', lambda: update.acquire_startup(fixture.startup()))
                            with patch.object(Path, 'open', no_gate_snapshot_open):
                                self.assertEqual(tree_snapshot(fixture.root, locked_gate=fixture.gate), before)
                        commands.put('close')
                        self.assertEqual(results.get(timeout=15), ('closed', process.pid))
                        process.join(timeout=15)
                        self.assertFalse(process.is_alive())
                        self.assertEqual(process.exitcode, 0)
                        if ordering == 'update_wins':
                            self.assertEqual(tree_snapshot(fixture.root), unlocked_before)
                            parent_cap = update.acquire_startup(fixture.startup())
                            update.begin_admission(parent_cap)
                            update.complete_cli(parent_cap)
                            parent_cap = None
                        self.assertEqual(fixture.protected(), protected)
                    finally:
                        if parent_cap is not None:
                            parent_cap.close()
                        if process.pid is not None and process.is_alive():
                            commands.put('close')
                            process.join(timeout=15)
                        # No terminate/kill or synthetic terminal fact. A stuck
                        # owned child remains a genuine failed cleanup oracle.
                        if process.pid is not None:
                            self.assertFalse(process.is_alive())
                            self.assertEqual(process.exitcode, 0)
                        commands.close()
                        results.close()
                        commands.join_thread()
                        results.join_thread()

    def test_NU03_private_same_descriptor_capability_rejects_fakes_stale_and_inactive_images(self):
        import pickle
        import tempfile
        import threading
        with tempfile.TemporaryDirectory(prefix='ss-update-ownership-') as temporary, \
                InstalledFixture(Path(temporary) / 'installation') as fixture:
            startup = fixture.startup()
            self.assertEqual(update.selected_installation(startup).program, fixture.program)
            with self.assertRaises(TypeError):
                pickle.dumps(startup)
            self.assert_code('NU_CAPABILITY', lambda: update.selected_installation({'kind': 'managed'}))
            self.assert_code('NU_CAPABILITY', lambda: update.Startup(object(),
                'managed', fixture.origin, fixture.profile, fixture.record_path, fixture.program, None))
            real_lock = update._lock_descriptor
            with patch.object(update, '_lock_descriptor', wraps=real_lock) as lock:
                cap = update.acquire_startup(startup)
                original_stream, original_fd = cap._stream, cap._stream.fileno()
                try:
                    self.assertEqual(lock.call_count, 1)
                    update.begin_admission(cap)
                    self.assertEqual(update.verify_admission_capability(cap,
                        profile=fixture.profile).program, fixture.program)
                    actual_read, actual_fstat = update._read, os.fstat

                    def metadata_read(path, limit):
                        if Path(path) == fixture.gate:
                            raise AssertionError('No second gate-path reader while original descriptor owns the byte')
                        return actual_read(path, limit)

                    original_stream.seek(1)
                    with patch.object(update, '_read', side_effect=metadata_read):
                        self.assertEqual(fixture.startup().kind, 'managed')
                        with patch.object(update.os, 'fstat', wraps=actual_fstat) as fstat:
                            self.assertIs(update._owned(cap), cap)
                        self.assertEqual([call.args for call in fstat.call_args_list],
                            [(original_fd,), (original_fd,)])
                    self.assertEqual(original_stream.tell(), 1)
                    self.assertIs(cap._stream, original_stream)
                    self.assertEqual(cap._stream.fileno(), original_fd)
                    self.assertEqual(lock.call_count, 1)  # No legacy self-probe/reopen.
                    for fake in ({'descriptor': original_fd}, True, SimpleNamespace(_stream=original_stream),
                            object.__new__(update.GateCapability)):
                        with self.subTest(fake_type=type(fake).__name__):
                            self.assert_code('NU_CAPABILITY', lambda: update.verify_admission_capability(
                                fake, profile=fixture.profile))
                    with self.assertRaises(TypeError):
                        pickle.dumps(cap)
                    observed = []

                    def foreign_thread():
                        try:
                            update.verify_admission_capability(cap, profile=fixture.profile)
                        except update.NativeUpdateError as error:
                            observed.append(error.code)

                    thread = threading.Thread(target=foreign_thread)
                    thread.start()
                    thread.join(timeout=5)
                    self.assertFalse(thread.is_alive())
                    self.assertEqual(observed, ['NU_CAPABILITY'])
                finally:
                    cap.close()
                self.assertTrue(original_stream.closed)
                self.assertEqual(lock.call_count, 2)  # One original acquire + unlock.
                cap.close()
                self.assertEqual(lock.call_count, 2)
                self.assert_code('NU_CAPABILITY', lambda: update.verify_admission_capability(
                    cap, profile=fixture.profile))
            capability_raw = fixture.capability_path.read_bytes()
            capability = json.loads(capability_raw)
            wide_identity = {'dev': 2 ** 96 + 17, 'ino': 2 ** 120 + 29}
            changed_capability = dict(capability, gate_identity=wide_identity)
            identity_view = SimpleNamespace(st_dev=wide_identity['dev'], st_ino=wide_identity['ino'], st_size=1)
            origin = fixture.origin
            try:
                fixture.capability_path.write_bytes(canonical(changed_capability))
                # Isolate only the metadata identity predicate; no actual OS
                # lock is acquired using these synthetic uint128 file IDs.
                with patch.object(update, '_read', side_effect=lambda path, limit: Path(path).read_bytes()), \
                        patch.object(installer, '_normal', return_value=identity_view):
                    value, raw, gate = update._capability(origin)
                    self.assertEqual(value['gate_identity'], wide_identity)
                    self.assertEqual(raw, canonical(changed_capability))
                    self.assertEqual(gate, fixture.gate)
                    wrong = dict(changed_capability, gate_identity=dict(wide_identity, ino=wide_identity['ino'] + 1))
                    fixture.capability_path.write_bytes(canonical(wrong))
                    self.assert_code('NU_GATE_CHANGED', lambda: update._capability(origin))
                    for invalid in (True, 0, -1, 2 ** 128, float(wide_identity['ino'])):
                        wrong = dict(changed_capability, gate_identity=dict(wide_identity, ino=invalid))
                        fixture.capability_path.write_bytes(canonical(wrong))
                        self.assert_code('NU_CAPABILITY', lambda: update._capability(origin))
            finally:
                fixture.capability_path.write_bytes(capability_raw)
            changed = control(fixture.origin, revision=4, release_generation=2,
                current_release=next_release(fixture.origin), previous_release=update._origin_release(fixture.origin))
            fixture.control_path.write_bytes(canonical(changed))
            selected_new = update._release_program(fixture.origin, changed['current_release'])
            with patch.object(update, '_verify_release_files', return_value=selected_new):
                # Component-isolated image comparison; not a real new EXE.
                self.assert_code('NU_INACTIVE', fixture.startup)

        with tempfile.TemporaryDirectory(prefix='ss-update-owned-gate-content-') as temporary, \
                InstalledFixture(Path(temporary) / 'installed') as fixture:
            protected = fixture.protected()
            cap = update.acquire_startup(fixture.startup())
            try:
                # Deliberately isolate the exact NUL-content predicate from
                # the independently retained path/fd metadata guard. The bad
                # byte is written/read only through the original held stream.
                cap._stream.seek(0)
                cap._stream.write(b'X')
                cap._stream.flush()
                os.fsync(cap._stream.fileno())
                actual_read = update._read

                def metadata_read(path, limit):
                    if Path(path) == fixture.gate:
                        raise AssertionError('Bad gate content must be read through original owner descriptor')
                    return actual_read(path, limit)

                with patch.object(installer, '_file_views_match', return_value=True), \
                        patch.object(update, '_read', side_effect=metadata_read):
                    self.assert_code('NU_GATE_CHANGED', lambda: update._owned(cap))
            finally:
                cap._stream.seek(0)
                cap._stream.write(b'\x00')
                cap._stream.flush()
                os.fsync(cap._stream.fileno())
                cap.close()
            self.assertEqual(fixture.gate.read_bytes(), b'\x00')
            self.assertEqual(fixture.protected(), protected)

    def test_NU04_default_off_and_exact_domain_signature_protocol_fail_closed(self):
        raw = canonical(envelope(canonical(payload())))
        disabled = MappingProxyType({'enabled': False, 'channel': None,
            'keys': MappingProxyType({}), 'revoked': (), 'allow_unstarted_rollback': False})
        with patch.object(update, 'TRUST_POLICY', disabled), \
                patch.object(update, '_verify_signature') as verification:
            self.assertFalse(update.publisher_enabled())
            for supplied in (raw, b'not json', b'', b'{' * 32769):
                with self.subTest(disabled_bytes=len(supplied)):
                    self.assert_code('NU_DISABLED', lambda: update._verify_descriptor(supplied))
            verification.assert_not_called()
        value = payload()
        payload_raw = canonical(value)
        # This spy validates the protocol's verification boundary, not Ed25519
        # mathematics or an actual trusted release. The public vector is tested
        # independently below; no generated signature is used here.
        with patch.object(update, 'TRUST_POLICY', fixture_policy()), \
                patch.object(update.time, 'time', return_value=150), \
                patch.object(update, '_verify_signature') as verification:
            self.assertEqual(update._verify_descriptor(canonical(envelope(payload_raw))), value)
            verification.assert_called_once_with(RFC8032_PUBLIC,
                RFC8032_EMPTY_SIGNATURE, b'StockAndSleeve/native-update/v1\x00' + payload_raw)
            for changes in ({'key_id': 'unknown'}, {'algorithm': 'future'}, {'extra': True},
                    {'payload_b64': envelope(payload_raw)['payload_b64'] + '\n'},
                    {'signature_b64': base64.b64encode(b'x' * 63).decode('ascii')}):
                with self.subTest(envelope_change=changes), self.assertRaises(update.NativeUpdateError):
                    update._verify_descriptor(canonical(envelope(payload_raw, **changes)))
            for changes in ({'product': 'other'}, {'channel': 'other'}, {'platform': 'other'},
                    {'migration': 'rewrite'}, {'sequence': 0}, {'sequence': True},
                    {'archive_bytes': 0}, {'archive_bytes': 2 * 1024 ** 3 + 1},
                    {'release_id': 'not-a-release'}, {'capability': 'other'},
                    {'origin_schema_min': 3}, {'control_schema_max': 0},
                    {'not_before': 151}, {'expires_at': 150}, {'unknown': 'field'}):
                with self.subTest(payload_change=changes), self.assertRaises(update.NativeUpdateError):
                    update._verify_descriptor(canonical(envelope(canonical(payload(**changes)))))
            for bad in (b'{"sequence":1,"sequence":2}', b'{"sequence":NaN}',
                    b'\xef\xbb\xbf{}', b'[]', b' ' * 16385):
                with self.subTest(payload_bytes=len(bad)), self.assertRaises(update.NativeUpdateError):
                    update._verify_descriptor(canonical(envelope(bad)))
        with patch.object(update, 'TRUST_POLICY', fixture_policy(revoked=('rfc8032-test-only',))), \
                patch.object(update, '_verify_signature') as verification:
            self.assert_code('NU_TRUST', lambda: update._verify_descriptor(raw))
            verification.assert_not_called()
        with patch.object(update, 'TRUST_POLICY', fixture_policy()), \
                patch.object(update, '_object', wraps=update._object) as object_reader, \
                patch.object(update, '_verify_signature', side_effect=update.NativeUpdateError('NU_TRUST')):
            self.assert_code('NU_TRUST', lambda: update._verify_descriptor(canonical(envelope(b'{not parsed'))))
            self.assertEqual(object_reader.call_count, 1)  # envelope only, before signed payload JSON
        update._verify_signature(RFC8032_PUBLIC, RFC8032_EMPTY_SIGNATURE, b'')
        for key, signature, message in ((RFC8032_PUBLIC, RFC8032_EMPTY_SIGNATURE, b'changed'),
                (b'\x00' * 32, RFC8032_EMPTY_SIGNATURE, b''),
                (RFC8032_PUBLIC, RFC8032_EMPTY_SIGNATURE[:-1] + b'\x00', b'')):
            with self.subTest(vector_message=message), self.assertRaises(update.NativeUpdateError):
                update._verify_signature(key, signature, message)

        # Python's JSON exponent conversion must not smuggle nested infinity
        # past parse_constant, or coerce genuine uint128 file IDs to floats.
        for invalid in (b'{"nested":[{"overflow":1e309}]}',
                b'{"nested":[{"overflow":-1e309}]}', b'{"nested":[1,Infinity]}'):
            self.assert_code('NU_CONTROL', lambda: update._object(invalid))
        finite = {'nested': [{'file_id': 2 ** 127 + 19, 'fraction': 1.25}]}
        parsed = update._object(canonical(finite))
        self.assertEqual(parsed, finite)
        self.assertIs(type(parsed['nested'][0]['file_id']), int)

    def test_NU05_real_inert_bundle_maps_metadata_paths_and_space_are_bound_before_effects(self):
        import pickle
        import tempfile
        with tempfile.TemporaryDirectory(prefix='ss-update-bundle-') as temporary:
            root = Path(temporary)
            with InstalledFixture(root / 'installed') as fixture, \
                    patch.object(update, 'TRUST_POLICY', fixture_policy()), \
                    patch.object(update.time, 'time', return_value=150), \
                    patch.object(update, '_verify_signature') as signature:
                data = write_bundle_fixture(root / 'good')
                protected = fixture.protected()
                before = tree_snapshot(fixture.root)
                bundle = update.verify_bundle(data.archive, data.descriptor)
                self.assertIs(type(bundle), update.VerifiedBundle)
                self.assertEqual(dict(bundle.program_hashes), data.hashes)
                self.assertEqual(bundle.archive_sha256, digest(data.archive.read_bytes()))
                self.assertEqual(bundle.archive_bytes, len(data.archive.read_bytes()))
                self.assertEqual(bundle.program_bytes, sum(map(len, data.program.values())))
                with self.assertRaises(TypeError):
                    bundle.payload['version'] = 'forged'
                with self.assertRaises(TypeError):
                    pickle.dumps(bundle)
                signature.assert_called_with(RFC8032_PUBLIC, RFC8032_EMPTY_SIGNATURE,
                    update.DOMAIN + canonical(data.payload))
                unsigned = update.descriptor_payload_for_archive(data.archive,
                    release_id='3' * 32, sequence=2, channel='private-pilot',
                    not_before=100, expires_at=200)
                self.assertEqual(json.loads(unsigned)['build_id'], data.payload['build_id'])
                self.assertEqual(tree_snapshot(fixture.root), before)

                changed = dict(data.payload, archive_sha256='0' * 64)
                data.descriptor.write_bytes(canonical(envelope(canonical(changed))))
                self.assert_code('NU_ARCHIVE', lambda: update.verify_bundle(data.archive, data.descriptor))
                data.descriptor.write_bytes(canonical(envelope(canonical(data.payload))))
                archive_before = data.archive.read_bytes()
                data.archive.write_bytes(archive_before + b'changed-after-signing')
                self.assert_code('NU_ARCHIVE', lambda: update.verify_bundle(data.archive, data.descriptor))
                data.archive.write_bytes(archive_before)

                for label, mutate, code in (
                        ('extra', lambda members: members.update({'unselected.txt': b'no'}), 'NU_ARCHIVE'),
                        ('missing', lambda members: members.pop('NativeInstall.json'), 'NU_ARCHIVE'),
                        ('percent', lambda members: members.update({'bad%20name': b'no'}), 'NU_PATH'),
                        ('traversal', lambda members: members.update({'../outside.txt': b'no'}), 'NU_PATH'),
                        ('case-alias', lambda members: members.update({'PACKAGE.JSON': b'no'}), 'NU_ARCHIVE'),
                        ('bad-hash', lambda members: members.update({'StockAndSleeve/StockAndSleeve.exe': b'changed'}), 'NU_ARCHIVE')):
                    with self.subTest(label=label):
                        case = write_bundle_fixture(root / label)
                        members = dict(case.members)
                        mutate(members)
                        repack_bundle_fixture(case, members)
                        self.assert_code(code, lambda: update.verify_bundle(case.archive, case.descriptor))
                        self.assertEqual(tree_snapshot(fixture.root), before)
                wrong_build = write_bundle_fixture(root / 'wrong-build', build_id='b' * 64)
                self.assert_code('NU_INCOMPATIBLE', lambda: update.verify_bundle(
                    wrong_build.archive, wrong_build.descriptor))
                self.assert_code('NU_INCOMPATIBLE', lambda: update.descriptor_payload_for_archive(
                    data.archive, release_id='3' * 32, sequence=2, channel='future-pilot',
                    not_before=100, expires_at=200))
                channel_case = write_bundle_fixture(root / 'channel-binding')
                members = dict(channel_case.members)
                build = json.loads(members['StockAndSleeve/_internal/desktop_build.json'])
                build['channel'] = 'future-pilot'
                build_raw = canonical(build)
                members['StockAndSleeve/_internal/desktop_build.json'] = build_raw
                hashes = dict(channel_case.hashes, **{'_internal/desktop_build.json': digest(build_raw)})
                manifest_raw = canonical(hashes)
                members['ProgramSHA256.json'] = manifest_raw
                marker = json.loads(channel_case.marker_raw)
                marker['program_manifest_sha256'] = digest(manifest_raw)
                members['NativeInstall.json'] = canonical(marker)
                channel_case.payload = dict(channel_case.payload, program_manifest_sha256=digest(manifest_raw))
                repack_bundle_fixture(channel_case, members)
                self.assertEqual(update._inspect_archive(channel_case.archive)['channel'], 'future-pilot')
                # The signed channel still matches the test compiled policy,
                # and every changed archive/map/marker hash is internally exact.
                # Only the signed-versus-compiled release channel disagrees.
                self.assert_code('NU_ARCHIVE', lambda: update.verify_bundle(
                    channel_case.archive, channel_case.descriptor))
                for label, offset, replacement in (
                        ('pe-magic', 0, b'NO'), ('pe-machine', 68, b'\x4c\x01'),
                        ('pe-optional', 88, b'\x0b\x01'),
                        ('pe-offset', 60, (63).to_bytes(4, 'little'))):
                    with self.subTest(header=label):
                        case = write_bundle_fixture(root / label)
                        image = bytearray(case.program['StockAndSleeve.exe'])
                        image[offset:offset + len(replacement)] = replacement
                        members = dict(case.members)
                        members['StockAndSleeve/StockAndSleeve.exe'] = bytes(image)
                        hashes = dict(case.hashes, **{'StockAndSleeve.exe': digest(bytes(image))})
                        manifest_raw = canonical(hashes)
                        members['ProgramSHA256.json'] = manifest_raw
                        marker = json.loads(case.marker_raw)
                        marker['program_manifest_sha256'] = digest(manifest_raw)
                        members['NativeInstall.json'] = canonical(marker)
                        case.payload = dict(case.payload, program_manifest_sha256=digest(manifest_raw))
                        repack_bundle_fixture(case, members)
                        # Hashes/entry marker are internally consistent; this
                        # must fail the x64 PE predicate, not a stale digest.
                        self.assert_code('NU_INCOMPATIBLE', lambda: update.verify_bundle(
                            case.archive, case.descriptor))

                # Synthetic central-directory bounds reject before any member
                # read; no 512MiB/2GiB allocation is needed in this unit oracle.
                infos = [SimpleNamespace(filename=name, file_size=len(raw),
                    external_attr=0, flag_bits=0, is_dir=lambda: False)
                    for name, raw in data.members.items()]
                infos[0].file_size = 512 * 1024 ** 2 + 1
                zipped = Mock()
                zipped.infolist.return_value = infos
                with patch.object(update.zipfile, 'ZipFile') as factory:
                    factory.return_value.__enter__.return_value = zipped
                    self.assert_code('NU_ARCHIVE', lambda: update._inspect_archive(data.archive))
                zipped.read.assert_not_called()
                for declared, chunks, calls in ((1, [b'two', b''], 1),
                        (5, [b'ab', b''], 2), (512 * 1024 ** 2 + 1, [b'x', b''], 2)):
                    with self.subTest(stream_declared=declared):
                        stream = SimpleNamespace(read=Mock(side_effect=chunks))

                        @contextmanager
                        def member(row, mode):
                            self.assertEqual(mode, 'r')
                            yield stream

                        archive = SimpleNamespace(open=Mock(side_effect=member))
                        row = SimpleNamespace(file_size=declared)
                        self.assert_code('NU_ARCHIVE', lambda: update._member_hash(archive, row, pe=True))
                        archive.open.assert_called_once_with(row, 'r')
                        self.assertEqual(stream.read.call_count, calls)
                        self.assertTrue(all(call.args == (1024 * 1024,) for call in stream.read.call_args_list))
                # Prefix retention stays bounded even when all streamed bytes
                # and their complete hash are needed for a larger PE member.
                chunk = b'x' * (1024 * 1024)
                stream = SimpleNamespace(read=Mock(side_effect=[chunk, chunk, b'']))

                @contextmanager
                def member(row, mode):
                    yield stream

                row = SimpleNamespace(file_size=2 * len(chunk))
                hashed, length, prefix = update._member_hash(SimpleNamespace(open=member), row, pe=True)
                self.assertEqual((hashed, length), (digest(chunk + chunk), 2 * len(chunk)))
                self.assertEqual(len(prefix), 1024 * 1024 + 26)
                with patch.object(update.shutil, 'disk_usage', return_value=SimpleNamespace(free=0)):
                    self.assert_code('NU_SPACE', lambda: update.preview_offline_update(
                        fixture.startup(), data.archive, data.descriptor))
                self.assertEqual(tree_snapshot(fixture.root), before)

                import io
                import struct

                def directory_archive(*, count=1, cd_size=None, cd_offset=30,
                        disk=0, disk_count=None, comment=0, central_records=1,
                        zip64=False, record_size=44, locator_disk=0, locator_disks=1,
                        needed=45, classic_count=None):
                    # EOCD geometry DATA only: these records are not a valid
                    # distribution or an executable/self-extracting archive.
                    header = bytearray(46)
                    header[:4] = b'PK\x01\x02'
                    header[28:30] = struct.pack('<H', 1)
                    central = (bytes(header) + b'x') * central_records
                    cd_size = len(central) if cd_size is None else cd_size
                    local = b'PK\x03\x04' + bytes(26)
                    records = local + central
                    if zip64:
                        offset64 = len(records)
                        records += struct.pack('<4sQHHLLQQQQ', b'PK\x06\x06', record_size,
                            45, needed, disk, 0, count if disk_count is None else disk_count,
                            count, cd_size, cd_offset)
                        records += struct.pack('<4sLQL', b'PK\x06\x07', locator_disk, offset64, locator_disks)
                        total = 0xffff if classic_count is None else classic_count
                        end = struct.pack('<4s4H2LH', b'PK\x05\x06', 0, 0, 0xffff,
                            total, 0xffffffff, 0xffffffff, comment)
                    else:
                        end = struct.pack('<4s4H2LH', b'PK\x05\x06', disk, 0,
                            count if disk_count is None else disk_count, count,
                            cd_size, cd_offset, comment)
                    return records + end

                class TrackingStream(io.BytesIO):
                    def __init__(stream, raw):
                        super().__init__(raw)
                        stream.requests = []

                    def read(stream, size=-1):
                        self.assertGreaterEqual(size, 0)
                        stream.requests.append(size)
                        return super().read(size)

                for encoded in (directory_archive(), directory_archive(zip64=True),
                        directory_archive(zip64=True, classic_count=1)):
                    stream = TrackingStream(encoded)
                    self.assertEqual(update._zip_preflight(stream, len(encoded)), 1)
                    self.assertLessEqual(max(stream.requests), 65557)
                invalid_archives = [
                    directory_archive(count=0), directory_archive(count=8193),
                    directory_archive(cd_size=8 * 1024 ** 2 + 1),
                    directory_archive(cd_offset=5), directory_archive(disk=1),
                    directory_archive(disk_count=2), directory_archive(comment=1),
                    directory_archive(central_records=2), directory_archive(zip64=True, record_size=45),
                    directory_archive(zip64=True, locator_disk=1), directory_archive(zip64=True, locator_disks=2),
                    directory_archive(zip64=True, needed=64), directory_archive(zip64=True, classic_count=2),
                    directory_archive()[:-1], directory_archive() + b'trailing', b'prefix' + directory_archive()]
                rebased_prefix = bytearray(b'prefix' + directory_archive())
                struct.pack_into('<L', rebased_prefix, 6 + 30 + 42, 6)
                struct.pack_into('<L', rebased_prefix, len(rebased_prefix) - 22 + 16, 36)
                invalid_archives.append(bytes(rebased_prefix))
                for index, encoded in enumerate(invalid_archives):
                    with self.subTest(central_directory=index):
                        stream = TrackingStream(encoded)
                        self.assert_code('NU_ARCHIVE', lambda: update._zip_preflight(stream, len(encoded)))
                        self.assertLessEqual(max(stream.requests), 65557)
                        malformed = root / ('bad-central-' + str(index) + '.zip')
                        malformed.write_bytes(encoded)
                        with patch.object(update.zipfile, 'ZipFile') as constructor:
                            with self.assertRaises(update.NativeUpdateError):
                                with update._bounded_zip(malformed):
                                    self.fail('Rejected EOCD reached archive body')
                            constructor.assert_not_called()
                # Stage's second constructor must repeat the same preflight,
                # even if a prior inspection was valid before a file changed.
                stage_case = write_bundle_fixture(root / 'stage-preflight')
                stage_bundle = update.verify_bundle(stage_case.archive, stage_case.descriptor)
                inspected = update._inspect_archive(stage_case.archive)
                stage_case.archive.write_bytes(directory_archive(count=8193))
                cap = update.acquire_startup(fixture.startup())
                try:
                    with patch.object(update, '_inspect_archive', return_value=inspected), \
                            patch.object(update.zipfile, 'ZipFile') as constructor:
                        self.assert_code('NU_ARCHIVE', lambda: update._stage_program(
                            cap, stage_bundle, update._release_for_bundle(stage_bundle)))
                        constructor.assert_not_called()
                finally:
                    cap.close()
                self.assertEqual(fixture.protected(), protected)

    def test_NU06_existing_destinations_and_unowned_path_or_link_changes_are_not_overwritten(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix='ss-update-namespace-') as temporary:
            root = Path(temporary)
            # An ordinary local path containing OneDrive is supported. This
            # does not claim a reparse/UNC/remote-provider compatibility proof.
            with InstalledFixture(root / 'OneDrive' / 'owned') as fixture, \
                    patch.object(update, 'TRUST_POLICY', fixture_policy()), \
                    patch.object(update.time, 'time', return_value=150), \
                    patch.object(update, '_verify_signature'):
                data = write_bundle_fixture(root / 'bundle')
                before = tree_snapshot(fixture.root)
                preview = update.preview_offline_update(fixture.startup(), data.archive, data.descriptor)
                self.assertIs(type(preview), update.UpdatePreview)
                self.assertEqual(preview.workspace_label, 'Fictional Update QA')
                self.assertEqual(tree_snapshot(fixture.root), before)
                shell = InertShell(fixture)
                original_inspect = shell.inspect_shortcut

                def foreign_target(path):
                    info = original_inspect(path)
                    return SimpleNamespace(**dict(vars(info), target=Path(temporary) / 'unrelated.exe'))

                with patch.object(update, '_shell', return_value=shell), \
                        patch.object(shell, 'inspect_shortcut', side_effect=foreign_target):
                    self.assert_code('NU_LINK', lambda: update._plan_links(fixture.origin,
                        update._origin_release(fixture.origin), next_release(fixture.origin), 'a' * 32))
                self.assertEqual(tree_snapshot(fixture.root), before)
                destination = fixture.local / 'Programs' / 'StockAndSleeve' / ('u-' + data.payload['release_id'])
                destination.mkdir()
                unrelated = destination / 'unrelated.txt'
                unrelated.write_bytes(b'KEEP FOREIGN DATA')
                before = tree_snapshot(fixture.root)
                self.assert_code('NU_DESTINATION', lambda: update.preview_offline_update(
                    fixture.startup(), data.archive, data.descriptor))
                self.assertEqual(unrelated.read_bytes(), b'KEEP FOREIGN DATA')
                self.assertEqual(tree_snapshot(fixture.root), before)
                self.assertEqual(destination, fixture.local / 'Programs/StockAndSleeve' /
                    ('u-' + data.payload['release_id']))
        for unsafe in ('//server/share/program', '\\\\server\\share\\program',
                'C:/foreign/program', 'Programs/StockAndSleeve/../other',
                'Programs/StockAndSleeve/name%20escaped', 'Programs/StockAndSleeve/NUL.txt'):
            with self.subTest(unsafe=unsafe):
                self.assert_code('NU_PATH', lambda: update._relative(unsafe))

    def test_NU07_original_process_handles_and_job_active_count_are_required_for_stop(self):
        # Exercise the actual private adapter's guard/ownership code without
        # calling its WinDLL constructor or any operating-system function.
        image = Path('fictional-owned-image.exe')
        for fault in ('wrong-pid', 'wrong-image', 'wrong-birth', 'observer-exception'):
            with self.subTest(process_fault=fault):
                ops = object.__new__(update._NativeOps)
                ops.handles, ops.cleanup_failures = set(), []
                ops.k = SimpleNamespace(OpenProcess=Mock(return_value=77),
                    GetProcessId=Mock(return_value=132), CloseHandle=Mock(return_value=True))
                ops.image = Mock(return_value=image)
                ops.birth = Mock(return_value=FILETIME_FIXTURE)
                if fault == 'wrong-pid':
                    ops.k.GetProcessId.return_value = 133
                elif fault == 'wrong-image':
                    ops.image.return_value = Path('another-image.exe')
                elif fault == 'wrong-birth':
                    ops.birth.return_value = FILETIME_FIXTURE + 1
                else:
                    ops.image.side_effect = OSError('private observer failure')
                with patch.object(update, '_absolute', side_effect=Path):
                    with self.assertRaises((update.NativeUpdateError, OSError)):
                        ops.process(132, image, created=FILETIME_FIXTURE)
                ops.k.CloseHandle.assert_called_once_with(77)
                self.assertEqual(ops.handles, set())
            self.assertEqual(ops.cleanup_failures, [])
        ops = object.__new__(update._NativeOps)
        ops.handles, ops.cleanup_failures = set(), []
        ops.k = SimpleNamespace(OpenProcess=Mock(return_value=77),
            GetProcessId=Mock(return_value=132), CloseHandle=Mock(return_value=False))
        primary = OSError('PRIVATE OBSERVER FAILURE')
        ops.birth = Mock(return_value=FILETIME_FIXTURE)
        ops.image = Mock(side_effect=primary)
        with patch.object(update, '_absolute', side_effect=Path):
            with self.assertRaises(OSError) as raised:
                ops.process(132, image, created=FILETIME_FIXTURE)
        self.assertIs(raised.exception, primary)
        self.assertEqual(ops.handles, {77})
        self.assertEqual(ops.cleanup_failures, ['NU_PROCESS'])
        self.assertEqual(ops.close(), ['NU_PROCESS', 'NU_PROCESS'])
        self.assertEqual(ops.k.CloseHandle.call_count, 2)
        ops = object.__new__(update._NativeOps)
        ops.k = SimpleNamespace(WaitForSingleObject=Mock(return_value=258))
        ops.exitcode = Mock(return_value=0)
        self.assert_code('NU_STOP_TIMEOUT', lambda: ops.wait_zero(77, 1))
        ops.exitcode.assert_not_called()
        ops.k.WaitForSingleObject.return_value = 0
        ops.exitcode.return_value = 7
        self.assert_code('NU_STOP', lambda: ops.wait_zero(77, 1))
        ops.exitcode.return_value = 0
        self.assertIsNone(ops.wait_zero(77, 1))
        self.assert_code('NU_PROCESS', lambda: ops.wait_zero(77, True))

        # Root exit is deliberately positive while the same job still reports
        # an active member. Query the original job accounting, not a job wait.
        ops.c = SimpleNamespace(byref=lambda value: value, sizeof=lambda value: 48)
        ops.LIMIT = lambda: SimpleNamespace(flags=0)
        ops.ACCOUNT = lambda: SimpleNamespace(terminated=0, active=1)
        ops.k.QueryInformationJobObject = Mock(return_value=True)
        self.assertEqual(ops.exitcode(77), 0)
        self.assertEqual(ops.job_active(88), 1)
        self.assertEqual([call.args[1] for call in ops.k.QueryInformationJobObject.call_args_list], [2, 1])
        ops.LIMIT = lambda: SimpleNamespace(flags=0x2000)
        self.assert_code('NU_BROWSER', lambda: ops.job_active(88))
        ops.LIMIT = lambda: SimpleNamespace(flags=0)
        ops.ACCOUNT = lambda: SimpleNamespace(terminated=1, active=0)
        self.assert_code('NU_BROWSER', lambda: ops.job_active(88))
        ops.w = SimpleNamespace(FILETIME=lambda: SimpleNamespace(dwHighDateTime=0, dwLowDateTime=0))

        def times(handle, created, ended, kernel, user):
            created.dwHighDateTime = FILETIME_FIXTURE >> 32
            created.dwLowDateTime = FILETIME_FIXTURE & 0xffffffff
            return True

        ops.k.GetProcessTimes = Mock(side_effect=times)
        self.assertEqual(ops.birth(77), FILETIME_FIXTURE)
        self.assertIs(type(ops.birth(77)), int)

        import tempfile
        import threading
        from station_runtime import RuntimeControl

        def make_runtime_control(fixture, record):
            control = object.__new__(RuntimeControl)
            control.record, control.path, control.stopping = record, update._runtime_path(fixture.origin.installation), threading.Event()
            socket = SimpleNamespace(fileno=Mock(return_value=11))
            socket.close = Mock(side_effect=lambda: setattr(socket.fileno, 'return_value', -1))
            control.server = SimpleNamespace(socket=socket)
            control.server.runtime_control = control
            return control

        def quiescence_value(fixture, cap, record, primary, primary_raw, runtime_raw):
            auxiliary = update._browser_auxiliaries(fixture.origin, primary)
            current = json.loads(cap._control_raw)
            kind = 'OWNED_GATE' if current['phase'] in update.START_PHASES else 'UPDATER_PENDING_PHASE'
            return {'format': update.QUIESCENCE_FORMAT,
                'original_record_sha256': digest(fixture.origin.record_raw),
                'release_generation': primary['release_generation'], 'runtime_instance': record['instance'],
                'runtime_sha256': digest(runtime_raw), 'job_name': primary['job_name'], 'job_policy': update.JOB_POLICY,
                'primary_sha256': digest(primary_raw), 'primary_b64': base64.b64encode(primary_raw).decode('ascii'),
                'auxiliaries': [{'index': row[0], 'sha256': digest(row[3])} for row in auxiliary],
                'fence': update._fence_value(fixture.origin, current, cap._control_raw, kind,
                    record['instance'], digest(runtime_raw)), 'job_active_count': 0,
                'terminals': [update._terminal_fact(root) for root in update._expected_roots(primary, auxiliary)]}

        for fault, expected_code in ((None, None), ('live-job', 'NU_BROWSER'),
                ('wait-timeout', 'NU_STOP_TIMEOUT'), ('pid-reuse', 'NU_PROCESS'),
                ('wrong-build', 'NU_PROCESS'), ('wrong-job', 'NU_BROWSER'),
                ('owner-change', 'NU_BROWSER'), ('uncertain', 'NU_BROWSER')):
            with self.subTest(stop_fault=fault), tempfile.TemporaryDirectory(prefix='ss-update-stop-') as temporary, \
                    InstalledFixture(Path(temporary) / 'installed') as fixture, updater_adapters(fixture):
                protected = fixture.protected()
                cap = update.acquire_startup(fixture.startup())
                try:
                    update.begin_admission(cap)
                    record = runtime_fixture(fixture)
                    status_reply = {'instance': record['instance'], 'version': record['version'],
                        'build': record['build'], 'stopping': False}
                    if fault is None:
                        self.assertIsNone(update._running_reply(status_reply, record))
                        for malformed in (
                                {key: value for key, value in status_reply.items() if key != 'version'},
                                dict(status_reply, extra=True), dict(status_reply, stopping=True),
                                dict(status_reply, stopping=0), dict(status_reply, version='other-version')):
                            self.assert_code('NU_PROCESS', lambda: update._running_reply(malformed, record))
                    runtime_path = update._runtime_path(cap.installation)
                    runtime_path.write_bytes(canonical(dict(record, build='package:' + 'f' * 64)
                        if fault == 'wrong-build' else record))
                    intent, intent_raw, txroot = transaction_fixture(fixture, cap,
                        next_release(fixture.origin), stop_runtime_raw=canonical(record))
                    current = json.loads(cap._control_raw)
                    update._cas_control(cap, cap._control_raw, dict(current,
                        revision=current['revision'] + 1, phase='STOPPING', transaction_id=intent['transaction_id'],
                        candidate_release=intent['candidate_release'], previous_release=current['current_release']))
                    before = browser_fixture(fixture, record)
                    self.assertEqual(update._browser_shape(copy.deepcopy(before), fixture.origin), before)
                    for invalid_birth in (float(FILETIME_FIXTURE), True, 0, 2 ** 64):
                        invalid = copy.deepcopy(before)
                        invalid['root']['created'] = invalid_birth
                        self.assert_code('NU_BROWSER', lambda: update._browser_shape(invalid, fixture.origin))
                    browser_path = update._browser_path(fixture.profile)
                    browser_path.write_bytes(canonical(before))
                    if fault == 'uncertain':
                        marker = fixture.profile / ('station_data/native-browser-' + record['instance'] + '.uncertain.json')
                        marker.write_bytes(b'OWNERSHIP MUST REMAIN UNCERTAIN')
                    native = SimpleNamespace(process=Mock(side_effect=lambda pid, image, created=None:
                            101 if pid == record['pid'] else 102),
                        exitcode=Mock(side_effect=lambda handle: None if handle == 101 else 0),
                        open_job=Mock(return_value=88), close_handle=Mock(),
                        in_job=Mock(return_value=fault != 'wrong-job'),
                        wait_zero=Mock(), job_active=Mock(return_value=1 if fault == 'live-job' else 0))
                    if fault == 'pid-reuse':
                        native.process.side_effect = update.NativeUpdateError('NU_PROCESS')
                    if fault == 'wait-timeout':
                        native.wait_zero.side_effect = update.NativeUpdateError('NU_STOP_TIMEOUT')
                    http_calls = []

                    def reply(actual, path, *, stop=False):
                        self.assertEqual(actual, record)
                        http_calls.append((path, stop))
                        if not stop:
                            return {'instance': record['instance'], 'version': record['version'],
                                'build': record['build'], 'stopping': False}
                        self.assertEqual(path, '/api/shutdown')
                        runtime_path.unlink()
                        after = browser_fixture(fixture, record, sealed=True)
                        if fault == 'owner-change':
                            after['root']['created'] += 1
                        browser_path.write_bytes(canonical(after))
                        proof = quiescence_value(fixture, cap, record, after, canonical(after), canonical(record))
                        update._quiescence_path(fixture.profile, record['instance']).write_bytes(canonical(proof))
                        return {'status': 'stopping'}

                    with patch.object(update, '_runtime_http', side_effect=reply), \
                            patch.object(update.time, 'monotonic', side_effect=[0, 11]), \
                            patch.object(update.time, 'sleep'):
                        if expected_code is None:
                            self.assertIsNone(update._stop_owned(cap, native))
                            self.assertEqual(http_calls, [('/api/runtime', False), ('/api/shutdown', True)])
                            native.wait_zero.assert_called_once_with(101, 109)
                            native.process.assert_any_call(133, Path(before['root']['image']), FILETIME_FIXTURE)
                            native.open_job.assert_called_once_with(before['job_name'])
                            native.job_active.assert_called_once_with(88)
                            native.close_handle.assert_called_once_with(102)
                        else:
                            self.assert_code(expected_code, lambda: update._stop_owned(cap, native))
                            if fault in ('pid-reuse', 'wrong-build', 'wrong-job', 'uncertain'):
                                self.assertEqual(http_calls, [])
                    # Even when the runtime file has vanished, the original
                    # timeout and live-job failures must remain failures.
                    if fault in ('wait-timeout', 'live-job'):
                        self.assertFalse(runtime_path.exists())
                    self.assertEqual(fixture.protected(), protected)
                    self.assertEqual(json.loads(fixture.control_path.read_bytes())['release_generation'], 1)
                finally:
                    cap.close()

        def deferred_threads(order):
            workers = []

            class DeferredProof:
                # This is a deterministic source-test scheduler. It never
                # constructs a real Thread or calls a Win32/native function.
                def __init__(worker, *, target, name, daemon):
                    self.assertEqual(name, 'ss-native-browser-proof')
                    self.assertIs(daemon, False)
                    worker.target, worker.started, worker.alive = target, False, False
                    worker.completed, worker.joins, worker.run_on_join = 0, [], False
                    workers.append(worker)

                def start(worker):
                    self.assertFalse(worker.started)
                    worker.started, worker.alive = True, True
                    order.append('proof-worker-started')

                def complete(worker):
                    self.assertTrue(worker.started)
                    self.assertTrue(worker.alive)
                    try:
                        worker.target()
                    finally:
                        worker.alive = False
                        worker.completed += 1

                def join(worker, timeout=None):
                    worker.joins.append(timeout)
                    if worker.alive and (worker.run_on_join or timeout == 0.05 and
                            getattr(worker, 'finish_on_custody', False)) and worker.target.__self__._probe_stop.is_set():
                        worker.complete()

                def is_alive(worker):
                    return worker.alive

            return DeferredProof, workers

        import station_browser
        for fault in ('success', 'partial-creation', 'partial-no-birth', 'window-not-owned',
                'cancel-pending', 'join-timeout', 'cleanup-failure'):
            with self.subTest(browser_custody=fault), tempfile.TemporaryDirectory(prefix='ss-update-custody-') as temporary, \
                    InstalledFixture(Path(temporary) / 'installed') as fixture:
                cap = update.acquire_startup(fixture.startup())
                owner = None
                try:
                    update.begin_admission(cap)
                    record = dict(runtime_fixture(fixture), pid=os.getpid())
                    runtime_raw = canonical(record)
                    runtime_path = update._runtime_path(cap.installation)
                    runtime_path.write_bytes(runtime_raw)
                    control = make_runtime_control(fixture, record)
                    image = fixture.root / 'inert-browser.exe'
                    image.write_bytes(b'INERT CUSTODY IMAGE; NEVER EXECUTE')
                    order, state = [], {'exited': False, 'closed': set(), 'manual_ticks': 0}
                    thread_type, workers = deferred_threads(order)

                    def close_handle(handle):
                        state['closed'].add(handle)
                        order.append(('close-handle', handle))

                    def active(job):
                        self.assertEqual(job, 88)
                        order.append(('query-job', tuple(sorted(state['closed']))))
                        needed = {77, 79} if fault in ('success', 'cleanup-failure') else {77}
                        return 0 if needed <= state['closed'] else 1

                    native = SimpleNamespace(new_job=Mock(return_value=88),
                        owned_window=Mock(return_value=True), job_active=Mock(side_effect=active),
                        exitcode=Mock(side_effect=lambda handle: 0 if state['exited'] else None),
                        close_handle=Mock(side_effect=close_handle), process=Mock(return_value=79),
                        in_job=Mock(return_value=True), close=Mock(return_value=[]))

                    def launch(job, argv, facts):
                        facts.update(launch_requested=True, launch_returned=True, pid=133, tid=134,
                            process_handle=77, setup_handles=[78])
                        if fault != 'partial-no-birth':
                            facts['created'] = FILETIME_FIXTURE
                        if fault in ('partial-creation', 'partial-no-birth'):
                            raise update.NativeUpdateError('NU_PROCESS')
                        order.append('original-kernel-launch-returned')
                        return 77

                    native.launch = Mock(side_effect=launch)
                    if fault == 'window-not-owned':
                        native.owned_window.side_effect = update.NativeUpdateError('NU_BROWSER')
                    with patch.object(update, '_NativeOps', return_value=native), \
                            patch.object(update.threading, 'Thread', thread_type), \
                            patch.dict(os.environ, {'HOME': str(fixture.root), 'LOCALAPPDATA': str(fixture.local)}):
                        plan = station_browser.browser_profile_plan(fixture.profile, fixture.program.parent,
                            fixture.program.parent, lexical_data_home=fixture.profile)
                        argv = station_browser.browser_command(str(image), 'http://127.0.0.1:24567', plan.data_directory)
                        self.assert_code('NU_CAPABILITY', lambda: update.browser_observer(cap, record))
                        wrong = make_runtime_control(fixture, dict(record))
                        self.assert_code('NU_CAPABILITY', lambda: update.browser_observer(
                            cap, record, _runtime_control=wrong))
                        owner = update.browser_observer(cap, record, _runtime_control=control)
                        if fault in ('partial-creation', 'partial-no-birth'):
                            self.assert_code('NU_PROCESS', lambda: owner.launch(argv))
                            self.assertEqual(workers, [])
                            self.assertEqual(owner.process, 77)
                            self.assertEqual(owner._setup_handles, [78])
                        else:
                            owner.launch(argv)
                            pending = json.loads(update._browser_path(fixture.profile).read_bytes())
                            self.assertFalse(pending['eligible'])
                            self.assertFalse(pending['window_witness'])
                            native.owned_window.assert_not_called()
                            self.assertEqual(order, ['original-kernel-launch-returned',
                                ('query-job', ()), 'proof-worker-started'])
                            native.job_active.assert_called_once_with(88)
                            if fault == 'window-not-owned':
                                with patch.object(update.time, 'monotonic', side_effect=[0, 11]):
                                    workers[0].complete()
                            elif fault == 'cancel-pending':
                                workers[0].run_on_join = True
                            elif fault == 'join-timeout':
                                workers[0].finish_on_custody = True
                            else:
                                workers[0].complete()
                        control.stopping.set()
                        if fault in ('success', 'cleanup-failure'):
                            auxiliary = copy.deepcopy(owner.facts)
                            auxiliary.update(sealed=True, revision=auxiliary['revision'] + 1,
                                launch_pid=233, launch_tid=234, launch_created=FILETIME_FIXTURE + 1)
                            auxiliary['root'].update(pid=233, tid=234, created=FILETIME_FIXTURE + 1)
                            update._browser_aux_path(fixture.profile, record['instance'], 0).write_bytes(canonical(auxiliary))

                        def manual_close(seconds):
                            self.assertEqual(seconds, 0.05)
                            state['manual_ticks'] += 1
                            self.assertLessEqual(state['manual_ticks'], 2)
                            self.assertTrue(runtime_path.exists())
                            self.assertEqual(control.server.socket.fileno(), 11)
                            self.assertFalse(cap._closed)
                            native.close.assert_not_called()
                            self.assertNotIn(88, state['closed'])
                            state['exited'] = True

                        with patch.object(update, '_lock_descriptor', side_effect=AssertionError('Borrowed cap must never relock')), \
                                patch.object(update.time, 'sleep', side_effect=manual_close):
                            if fault in ('success', 'cleanup-failure'):
                                owner.finish_runtime()
                            else:
                                with self.assertRaises(update.NativeUpdateError):
                                    owner.finish_runtime()
                        self.assertTrue(state['exited'])
                        self.assertIn(77, state['closed'])
                        self.assertIn(78, state['closed'])
                        self.assertNotIn(88, state['closed'])
                        native.close.assert_not_called()
                        self.assertEqual(control.server.socket.fileno(), 11)
                        self.assertTrue(runtime_path.exists())
                        self.assertIs(owner._fence_cap, cap)
                        proof_path = update._quiescence_path(fixture.profile, record['instance'])
                        if fault in ('success', 'cleanup-failure'):
                            self.assertTrue(owner._runtime_finished)
                            primary, primary_raw = update._read_browser(update._browser_path(fixture.profile), fixture.origin)
                            value, proof_raw = update._validate_quiescence(fixture.origin, primary, primary_raw,
                                runtime_raw=runtime_raw)
                            self.assertEqual(set(value), set(update.QUIESCENCE_KEYS))
                            self.assertEqual(value['fence']['kind'], 'OWNED_GATE')
                            self.assertEqual(value['job_active_count'], 0)
                            self.assertEqual(len(value['auxiliaries']), 1)
                            self.assertEqual(len(value['terminals']), 2)
                            self.assertEqual(base64.b64decode(value['primary_b64']), primary_raw)
                            owner.finish_runtime()
                            self.assertEqual(proof_path.read_bytes(), proof_raw)
                            mutants = [dict(value, job_active_count=1), dict(value, job_active_count=False),
                                dict(value, extra=True), dict(value, runtime_sha256='0' * 64),
                                dict(value, primary_sha256='0' * 64), dict(value, auxiliaries=[]),
                                dict(value, primary_b64=base64.b64encode(b'{}').decode('ascii')),
                                dict(value, terminals=[]), dict(value, fence=dict(value['fence'], intent_sha256='0' * 64))]
                            bad_terminal = copy.deepcopy(value)
                            bad_terminal['terminals'][0]['exitcode'] = 1
                            mutants.append(bad_terminal)
                            for mutant in mutants:
                                proof_path.write_bytes(canonical(mutant))
                                with self.assertRaises(update.NativeUpdateError):
                                    update._validate_quiescence(fixture.origin, primary, primary_raw, runtime_raw=runtime_raw)
                            proof_path.write_bytes(proof_raw)
                            changed_primary = dict(primary, revision=primary['revision'] + 1)
                            update._browser_path(fixture.profile).write_bytes(canonical(changed_primary))
                            current, current_raw = update._read_browser(update._browser_path(fixture.profile), fixture.origin)
                            with self.assertRaises(update.NativeUpdateError):
                                update._validate_quiescence(fixture.origin, current, current_raw, runtime_raw=runtime_raw)
                            update._browser_path(fixture.profile).write_bytes(primary_raw)
                            auxiliary_path = update._browser_aux_path(fixture.profile, record['instance'], 0)
                            auxiliary_raw = auxiliary_path.read_bytes()
                            changed_auxiliary = json.loads(auxiliary_raw)
                            changed_auxiliary['revision'] += 1
                            auxiliary_path.write_bytes(canonical(changed_auxiliary))
                            with self.assertRaises(update.NativeUpdateError):
                                update._validate_quiescence(fixture.origin, primary, primary_raw, runtime_raw=runtime_raw)
                            auxiliary_path.write_bytes(auxiliary_raw)
                        else:
                            self.assertFalse(proof_path.exists())
                            self.assertFalse(owner.facts['eligible'])
                        control.close()  # Actual original record-removal implementation; inert file only.
                        control.server.socket.close()
                        if fault == 'cleanup-failure':
                            native.close.return_value = ['NU_PROCESS']
                            self.assert_code('NU_PROCESS', owner.close)
                            self.assertEqual(proof_path.read_bytes(), proof_raw)
                            self.assertEqual(update._browser_path(fixture.profile).read_bytes(), primary_raw)
                            self.assertTrue((fixture.profile / ('station_data/native-browser-' + record['instance'] + '.uncertain.json')).exists())
                            with self.assertRaises(update.NativeUpdateError):
                                update._validate_quiescence(fixture.origin, primary, primary_raw)
                        elif fault == 'success':
                            owner.close()
                            self.assertEqual(update._browser_path(fixture.profile).read_bytes(), primary_raw)
                        else:
                            with self.assertRaises(update.NativeUpdateError):
                                owner.close()
                        native.close.assert_called_once_with(last=88)
                        self.assertTrue(cap._closed)
                finally:
                    if owner is not None and not owner._closed:
                        try:
                            owner.close()
                        except update.NativeUpdateError:
                            pass
                    cap.close()

        for early in ('not-stopping', 'fence-error'):
            with self.subTest(finalized_after_finish_error=early), tempfile.TemporaryDirectory(prefix='ss-update-finalized-error-') as temporary, \
                    InstalledFixture(Path(temporary) / 'installed') as fixture:
                cap = update.acquire_startup(fixture.startup())
                update.begin_admission(cap)
                record = dict(runtime_fixture(fixture), pid=os.getpid())
                update._runtime_path(cap.installation).write_bytes(canonical(record))
                control = make_runtime_control(fixture, record)
                order = []
                thread_type, workers = deferred_threads(order)
                native = SimpleNamespace(new_job=Mock(return_value=88), job_active=Mock(return_value=1),
                    owned_window=Mock(return_value=True), exitcode=Mock(return_value=None), close=Mock(return_value=[]))

                def launch(job, argv, facts):
                    facts.update(launch_requested=True, launch_returned=True, pid=133, tid=134,
                        created=FILETIME_FIXTURE, process_handle=77)
                    return 77

                native.launch = Mock(side_effect=launch)
                with patch.object(update, '_NativeOps', return_value=native), \
                        patch.object(update.threading, 'Thread', thread_type), \
                        patch.dict(os.environ, {'HOME': str(fixture.root), 'LOCALAPPDATA': str(fixture.local)}):
                    owner = update.browser_observer(cap, record, _runtime_control=control)
                    image = fixture.root / 'inert-browser.exe'
                    image.write_bytes(b'INERT; NEVER EXECUTE')
                    plan = station_browser.browser_profile_plan(fixture.profile, fixture.program.parent,
                        fixture.program.parent, lexical_data_home=fixture.profile)
                    owner.launch(station_browser.browser_command(str(image), 'http://127.0.0.1:24567', plan.data_directory))
                    workers[0].complete()
                    if early == 'fence-error':
                        control.stopping.set()
                        with patch.object(update, '_core_stop_fence', side_effect=update.NativeUpdateError('NU_BUSY')):
                            self.assert_code('NU_BUSY', owner.finish_runtime)
                    else:
                        self.assert_code('NU_CAPABILITY', owner.finish_runtime)
                    self.assertTrue(owner._primary_finalized)
                    control.close()
                    control.server.socket.close()
                    cap.close()
                    primary_path = update._browser_path(fixture.profile)
                    old_primary, old_raw = update._read_browser(primary_path, fixture.origin)
                    newer = b'NEW OWNER PRIMARY MUST SURVIVE ALL OLD FINALIZERS'
                    primary_path.write_bytes(newer)
                    owner._save()
                    owner._uncertain('NU_PROCESS')
                    with self.assertRaises(update.NativeUpdateError):
                        owner.close()
                    self.assertEqual(primary_path.read_bytes(), newer)
                    self.assertTrue((fixture.profile / ('station_data/native-browser-' + record['instance'] + '.uncertain.json')).exists())
                    with self.assertRaises(update.NativeUpdateError):
                        update._validate_quiescence(fixture.origin, old_primary, old_raw)
                    self.assertFalse(update._quiescence_path(fixture.profile, record['instance']).exists())

        # A real finite two-thread source fixture discriminates the R5 mutex
        # barrier from a flag assignment that races an already-entered save.
        # No Thread, project code or native call is executed during authoring.
        with tempfile.TemporaryDirectory(prefix='ss-update-finalize-barrier-') as temporary, \
                InstalledFixture(Path(temporary) / 'installed') as fixture:
            real_thread = threading.Thread
            published, finish_go, save_inside = threading.Event(), threading.Event(), threading.Event()
            barrier_attempt, release_save, finished = threading.Event(), threading.Event(), threading.Event()
            box, errors = {}, []
            proof_type, proof_workers = deferred_threads([])
            native = SimpleNamespace(new_job=Mock(return_value=88), job_active=Mock(return_value=1),
                owned_window=Mock(return_value=True), exitcode=Mock(return_value=None), close=Mock(return_value=[]))

            def launch(job, argv, facts):
                facts.update(launch_requested=True, launch_returned=True, pid=133, tid=134,
                    created=FILETIME_FIXTURE, process_handle=77)
                return 77

            native.launch = Mock(side_effect=launch)
            original_replace = update._replace_private

            def paused_replace(path, value, limit):
                if threading.current_thread().name == 'ss-old-save':
                    save_inside.set()
                    if not release_save.wait(5):
                        raise AssertionError('Owned old save was not released')
                return original_replace(path, value, limit)

            def coordinator():
                cap = None
                try:
                    cap = update.acquire_startup(fixture.startup())
                    update.begin_admission(cap)
                    record = dict(runtime_fixture(fixture), pid=os.getpid())
                    update._runtime_path(cap.installation).write_bytes(canonical(record))
                    control = make_runtime_control(fixture, record)
                    owner = update.browser_observer(cap, record, _runtime_control=control)
                    image = fixture.root / 'inert-browser.exe'
                    image.write_bytes(b'INERT MUTEX FIXTURE; NEVER EXECUTE')
                    plan = station_browser.browser_profile_plan(fixture.profile, fixture.program.parent,
                        fixture.program.parent, lexical_data_home=fixture.profile)
                    owner.launch(station_browser.browser_command(str(image), 'http://127.0.0.1:24567', plan.data_directory))
                    proof_workers[0].complete()
                    original_mutex = owner._mutex

                    class ObservedMutex:
                        def __enter__(mutex):
                            if threading.current_thread().name == 'ss-finish-owner' and save_inside.is_set() and not release_save.is_set() and not box.get('finish_returned', False):
                                barrier_attempt.set()
                            return original_mutex.__enter__()

                        def __exit__(mutex, *args):
                            return original_mutex.__exit__(*args)

                    owner._mutex = ObservedMutex()
                    box.update(owner=owner, control=control)
                    published.set()
                    if not finish_go.wait(5):
                        raise AssertionError('Finish schedule did not begin')
                    control.stopping.set()
                    with patch.object(update, '_core_stop_fence', side_effect=update.NativeUpdateError('NU_BUSY')):
                        self.assert_code('NU_BUSY', owner.finish_runtime)
                    box['finish_returned'] = True
                    self.assertTrue(owner._primary_finalized)
                    control.close()
                    control.server.socket.close()
                    cap.close()
                    primary_path = update._browser_path(fixture.profile)
                    sentinel = b'NEW PRIMARY AFTER COMPLETED MUTEX BARRIER'
                    primary_path.write_bytes(sentinel)
                    owner._save()
                    with self.assertRaises(update.NativeUpdateError):
                        owner.close()
                    self.assertEqual(primary_path.read_bytes(), sentinel)
                except BaseException as error:
                    errors.append(type(error).__name__)
                finally:
                    if cap is not None:
                        cap.close()
                    published.set()
                    finished.set()

            def old_save():
                try:
                    box['owner']._save()
                except BaseException as error:
                    errors.append(type(error).__name__)

            with patch.object(update, '_NativeOps', return_value=native), \
                    patch.object(update.threading, 'Thread', proof_type), \
                    patch.object(update, '_replace_private', side_effect=paused_replace), \
                    patch.dict(os.environ, {'HOME': str(fixture.root), 'LOCALAPPDATA': str(fixture.local)}):
                owner_thread = real_thread(target=coordinator, name='ss-finish-owner')
                save_thread = None
                owner_thread.start()
                try:
                    self.assertTrue(published.wait(5))
                    self.assertEqual(errors, [])
                    save_thread = real_thread(target=old_save, name='ss-old-save')
                    save_thread.start()
                    self.assertTrue(save_inside.wait(5))
                    finish_go.set()
                    self.assertTrue(barrier_attempt.wait(5))
                    self.assertFalse(finished.is_set())
                    release_save.set()
                finally:
                    release_save.set()
                    finish_go.set()
                    if save_thread is not None:
                        save_thread.join(timeout=10)
                        self.assertFalse(save_thread.is_alive())
                    owner_thread.join(timeout=10)
                    self.assertFalse(owner_thread.is_alive())
                self.assertTrue(finished.is_set())
                self.assertEqual(errors, [])

        # A reused Start keeps the live Core's original, often-unsealed
        # primary capsule byte-exact, then reserves its own bounded auxiliary
        # proof. Its prior root must belong to the same original job/profile.
        for same_job in (True, False):
            with self.subTest(same_job_handoff=same_job), tempfile.TemporaryDirectory(prefix='ss-update-handoff-') as temporary, \
                    InstalledFixture(Path(temporary) / 'installed') as fixture:
                cap = update.acquire_startup(fixture.startup())
                owner = None
                try:
                    update.begin_admission(cap)
                    record = dict(runtime_fixture(fixture), pid=132 if os.getpid() != 132 else 131)
                    update._runtime_path(cap.installation).write_bytes(canonical(record))
                    browser_image = fixture.root / 'inert-browser.exe'
                    browser_image.write_bytes(b'INERT SAME-JOB BROWSER; NEVER EXECUTE')
                    with patch.dict(os.environ, {'HOME': str(fixture.root), 'LOCALAPPDATA': str(fixture.local)}):
                        plan = station_browser.browser_profile_plan(fixture.profile,
                            fixture.program.parent, fixture.program.parent,
                            lexical_data_home=fixture.profile)
                        argv = station_browser.browser_command(str(browser_image), 'http://127.0.0.1:24567', plan.data_directory)
                        prior = browser_fixture(fixture, record, sealed=False)
                        prior['root'].update(pid=233, tid=234, created=FILETIME_FIXTURE + 1000,
                            image=str(browser_image), image_sha256=digest(browser_image.read_bytes()),
                            argv_sha256=digest(canonical(list(argv))), browser_profile_sha256=plan.profile_sha256)
                        prior.update(launch_pid=233, launch_tid=234, launch_created=FILETIME_FIXTURE + 1000)
                        primary_path = update._browser_path(fixture.profile)
                        primary_raw = canonical(prior)
                        primary_path.write_bytes(primary_raw)
                        native_handles = {88, 177, 178}
                        native = SimpleNamespace(open_job=Mock(return_value=88),
                            new_job=Mock(return_value=99), job_active=Mock(return_value=1),
                            process=Mock(return_value=178), in_job=Mock(return_value=same_job),
                            exitcode=Mock(side_effect=lambda handle: None if handle == 178 else 0),
                            handles=native_handles, close=Mock(return_value=[]),
                            close_handle=Mock(side_effect=native_handles.remove), wait_zero=Mock())
                        order = []
                        thread_type, workers = deferred_threads(order)

                        def launch(job, actual_argv, facts):
                            facts.update(launch_requested=True, launch_returned=True,
                                pid=133, tid=134, created=FILETIME_FIXTURE)
                            order.append('original-kernel-launch-returned')
                            return 177

                        def window(tid, pid, process, job):
                            if (tid, pid, process, job) != (234, 233, 178, 88):
                                raise update.NativeUpdateError('NU_BROWSER')
                            return True

                        native.launch, native.owned_window = Mock(side_effect=launch), Mock(side_effect=window)
                        with patch.object(update, '_NativeOps', return_value=native), \
                                patch.object(update.threading, 'Thread', thread_type):
                            owner = update.browser_observer(cap, record)
                            auxiliary_path = update._browser_aux_path(fixture.profile, record['instance'], 0)
                            self.assertEqual(owner._record_path, auxiliary_path)
                            if same_job:
                                owner.launch(argv)
                                self.assertEqual(primary_path.read_bytes(), primary_raw)
                                pending = json.loads(auxiliary_path.read_bytes())
                                self.assertFalse(pending['eligible'])
                                self.assertFalse(pending['sealed'])
                                self.assertEqual(len(workers), 1)
                                self.assertEqual(order, ['original-kernel-launch-returned', 'proof-worker-started'])
                                native.owned_window.assert_not_called()
                                workers[0].complete()
                                observed = json.loads(auxiliary_path.read_bytes())
                                self.assertEqual(observed['job_name'], prior['job_name'])
                                self.assertEqual(observed['handoff_root'], prior['root'])
                                self.assertEqual(observed['root']['pid'], 133)
                                self.assertEqual(observed['launch_pid'], 133)
                                self.assertTrue(observed['eligible'])
                                native.launch.assert_called_once_with(88, tuple(argv), ANY)
                                owner.close()
                                self.assertEqual(workers[0].joins, [10.5])
                                native.wait_zero.assert_called_once_with(177, 10)
                                self.assertTrue(json.loads(auxiliary_path.read_bytes())['sealed'])
                            else:
                                self.assert_code('NU_BROWSER', lambda: owner.launch(argv))
                                native.launch.assert_not_called()
                                self.assertEqual(workers, [])
                                self.assert_code('NU_BROWSER', owner.close)
                            self.assertEqual(primary_path.read_bytes(), primary_raw)
                            native.new_job.assert_not_called()
                            native.process.assert_called_once_with(233, str(browser_image), FILETIME_FIXTURE + 1000)
                finally:
                    if owner is not None and not owner._closed:
                        try:
                            owner.close()
                        except update.NativeUpdateError:
                            pass
                    cap.close()

        for role in ('original', 'reuse'):
            with self.subTest(no_browser_attempt=role), tempfile.TemporaryDirectory(prefix='ss-update-no-attempt-') as temporary, \
                    InstalledFixture(Path(temporary) / 'installed') as fixture:
                cap = update.acquire_startup(fixture.startup())
                update.begin_admission(cap)
                record = dict(runtime_fixture(fixture), pid=os.getpid() if role == 'original' else
                    (132 if os.getpid() != 132 else 131))
                update._runtime_path(cap.installation).write_bytes(canonical(record))
                control = make_runtime_control(fixture, record)
                primary_path = update._browser_path(fixture.profile)
                auxiliary_path = update._browser_aux_path(fixture.profile, record['instance'], 0)
                primary_path.write_bytes(b'PRIOR PRIMARY MUST REMAIN EXACT WITHOUT ANY ATTEMPT')
                auxiliary_path.write_bytes(b'PRIOR AUXILIARY MUST REMAIN EXACT')
                old_primary, old_auxiliary = primary_path.read_bytes(), auxiliary_path.read_bytes()
                native = SimpleNamespace(handles=set(), cleanup_failures=[], close=Mock(return_value=[]))
                owner = None
                try:
                    with patch.object(update, '_NativeOps', return_value=native):
                        owner = update.browser_observer(cap, record,
                            _runtime_control=control if role == 'original' else None)
                    self.assertTrue(update._proven_no_browser_attempt(owner))
                    native.handles.add(77)
                    self.assertFalse(update._proven_no_browser_attempt(owner))
                    native.handles.clear()
                    native.cleanup_failures.append('NU_PROCESS')
                    self.assertFalse(update._proven_no_browser_attempt(owner))
                    native.cleanup_failures.clear()
                    owner.facts['launch_requested'] = True
                    self.assertFalse(update._proven_no_browser_attempt(owner))
                    owner.facts['launch_requested'] = False
                    owner._save()
                    owner._uncertain('NU_BROWSER')
                    owner.seal()
                    if role == 'original':
                        control.stopping.set()
                        owner.finish_runtime()
                        self.assertFalse(cap._closed)
                        control.close()
                        control.server.socket.close()
                    owner.close()
                    self.assertEqual(primary_path.read_bytes(), old_primary)
                    self.assertEqual(auxiliary_path.read_bytes(), old_auxiliary)
                    self.assertFalse(update._quiescence_path(fixture.profile, record['instance']).exists())
                    native.close.assert_called_once_with(last=None)
                finally:
                    cap.close()

        for mismatch in ('missing', 'wrong-runtime', 'wrong-generation'):
            with self.subTest(reused_start=mismatch), tempfile.TemporaryDirectory(prefix='ss-update-reuse-refusal-') as temporary, \
                    InstalledFixture(Path(temporary) / 'installed') as fixture:
                cap = update.acquire_startup(fixture.startup())
                try:
                    update.begin_admission(cap)
                    record = dict(runtime_fixture(fixture), pid=132 if os.getpid() != 132 else 131)
                    update._runtime_path(cap.installation).write_bytes(canonical(record))
                    primary_path = update._browser_path(fixture.profile)
                    if mismatch != 'missing':
                        prior = browser_fixture(fixture, record)
                        prior['runtime_instance' if mismatch == 'wrong-runtime' else 'release_generation'] = \
                            '8' * 48 if mismatch == 'wrong-runtime' else 2
                        primary_path.write_bytes(canonical(prior))
                    before = tree_snapshot(fixture.root, gate_capability=cap)
                    native = SimpleNamespace(handles=set(), cleanup_failures=[],
                        new_job=Mock(), open_job=Mock(), close=Mock(return_value=[]))
                    with patch.object(update, '_NativeOps', return_value=native), \
                            patch.dict(os.environ, {'HOME': str(fixture.root), 'LOCALAPPDATA': str(fixture.local)}):
                        owner = update.browser_observer(cap, record)
                        plan = station_browser.browser_profile_plan(fixture.profile, fixture.program.parent,
                            fixture.program.parent, lexical_data_home=fixture.profile)
                        argv = station_browser.browser_command(str(fixture.root / 'never-launched.exe'),
                            'http://127.0.0.1:24567', plan.data_directory)
                        self.assert_code('NU_BROWSER_RESTART', lambda: owner.launch(argv))
                        native.new_job.assert_not_called()
                        native.open_job.assert_not_called()
                        owner.close()
                    self.assertEqual(tree_snapshot(fixture.root, gate_capability=cap), before)
                finally:
                    cap.close()

        for mode in ('ordinary', 'updater-pending', 'busy-is-not-proof'):
            with self.subTest(core_stop_fence=mode), tempfile.TemporaryDirectory(prefix='ss-update-core-fence-') as temporary, \
                    InstalledFixture(Path(temporary) / 'installed') as fixture, updater_adapters(fixture):
                admission = update.acquire_startup(fixture.startup())
                update.begin_admission(admission)
                record = dict(runtime_fixture(fixture), pid=os.getpid())
                runtime_raw = canonical(record)
                update._runtime_path(admission.installation).write_bytes(runtime_raw)
                control = make_runtime_control(fixture, record)
                control.stopping.set()
                startup = fixture.startup()
                update.complete_cli(admission)
                holder = None
                owner = SimpleNamespace(_admission_cap=admission, _runtime_control=control,
                    origin=fixture.origin, generation=1, record=record, _startup=startup, _fence_cap=None)
                try:
                    if mode != 'ordinary':
                        holder = update.GateCapability(update._TOKEN, startup)
                    if mode == 'updater-pending':
                        intent, intent_raw, txroot = transaction_fixture(fixture, holder,
                            next_release(fixture.origin), stop_runtime_raw=runtime_raw)
                        current = json.loads(holder._control_raw)
                        update._cas_control(holder, holder._control_raw, dict(current,
                            revision=current['revision'] + 1, phase='STOPPING', transaction_id=intent['transaction_id'],
                            candidate_release=intent['candidate_release'], previous_release=current['current_release']))
                    if mode == 'busy-is-not-proof':
                        with patch.object(update.time, 'sleep', side_effect=InjectedDurableFault('CUSTODY_RETAINED')):
                            with self.assertRaises(InjectedDurableFault):
                                update._core_stop_fence(owner, digest(runtime_raw))
                        self.assertIsNone(owner._fence_cap)
                        self.assertEqual(control.server.socket.fileno(), 11)
                    else:
                        fence = update._core_stop_fence(owner, digest(runtime_raw))
                        self.assertEqual(fence['kind'], 'OWNED_GATE' if mode == 'ordinary' else 'UPDATER_PENDING_PHASE')
                        if mode == 'ordinary':
                            self.assertIsNot(owner._fence_cap, admission)
                            self.assertFalse(owner._fence_cap._closed)
                        else:
                            self.assertEqual(fence['intent_sha256'], digest(intent_raw))
                            self.assertIsNone(owner._fence_cap)
                            with self.assertRaises(update.NativeUpdateError):
                                update._pending_runtime(fixture.origin, json.loads(holder._control_raw), record['instance'], '0' * 64)
                finally:
                    if owner._fence_cap is not None:
                        owner._fence_cap.close()
                    if holder is not None:
                        holder.close()

    def test_NU08_four_link_properties_and_each_publication_fault_preserve_owned_recovery(self):
        import tempfile
        for failure_index in (None, 0, 1, 2, 3):
            with self.subTest(publication=failure_index), tempfile.TemporaryDirectory(prefix='ss-update-links-') as temporary, \
                    InstalledFixture(Path(temporary) / 'installed') as fixture:
                cap = update.acquire_startup(fixture.startup())
                shell = InertShell(fixture)
                try:
                    old_control = fixture.control_path.read_bytes()
                    protected = fixture.protected()
                    old_links = {row['path']: Path(row['path']).read_bytes() for row in fixture.origin.shortcuts}
                    candidate = next_release(fixture.origin)
                    with patch.object(update, '_shell', return_value=shell):
                        intent, intent_raw, txroot = transaction_fixture(fixture, cap, candidate)
                        prepared = update._prepare_links(cap, txroot, intent, intent_raw)
                        observed, prepared_raw = update._prepared(fixture.origin, intent, intent_raw)
                        self.assertEqual(observed, prepared)
                        self.assertEqual(prepared_raw, canonical(prepared))
                        self.assertEqual(prepared['intent_sha256'], digest(intent_raw))
                        self.assertEqual(len(prepared['links']), 4)
                        self.assertEqual(len(shell.created), 4)
                        self.assertEqual({(row['location'], row['mode']) for row in prepared['links']},
                            {('desktop', 'start'), ('desktop', 'stop'), ('programs', 'start'), ('programs', 'stop')})
                        for row, proof in zip(intent['link_plan'], prepared['links']):
                            original = Path(row['path'])
                            self.assertEqual(original.read_bytes(), old_links[str(original)])
                            self.assertEqual((txroot / row['backup_relative']).read_bytes(), old_links[str(original)])
                            staged = Path(row['staged_path'])
                            self.assertEqual(digest(staged.read_bytes()), proof['new_sha256'])
                            info = shell.inspect_shortcut(staged)
                            target = update._release_program(fixture.origin, candidate)
                            self.assertEqual((info.target, info.working_directory, info.icon_path),
                                (target, target.parent, target))
                            expected_args = ['--installed-record', str(fixture.record_path)]
                            if row['mode'] == 'stop':
                                expected_args.append('--stop')
                            self.assertEqual(info.arguments, shell.quote_arguments(expected_args))
                            self.assertEqual((info.icon_index, info.show_command), (0, 1))
                        original_replace = update.os.replace
                        count = [0]

                        def replace(source, destination):
                            if Path(source).name.startswith('.stock-sleeve-update-'):
                                index = count[0]
                                count[0] += 1
                                if index == failure_index:
                                    raise OSError('INJECTED OWNED LINK PUBLICATION FAILURE')
                            return original_replace(source, destination)

                        with patch.object(update.os, 'replace', side_effect=replace):
                            if failure_index is None:
                                update._publish_links(cap, intent, prepared)
                            else:
                                with self.assertRaises(OSError):
                                    update._publish_links(cap, intent, prepared)
                        for index, (row, proof) in enumerate(zip(intent['link_plan'], prepared['links'])):
                            expected = proof['new_sha256'] if failure_index is None or index < failure_index else proof['old_sha256']
                            self.assertEqual(digest(Path(row['path']).read_bytes()), expected)
                        update._restore_links(cap, intent, prepared)
                        self.assertEqual({path: Path(path).read_bytes() for path in old_links}, old_links)
                        self.assertEqual(fixture.control_path.read_bytes(), old_control)
                        self.assertEqual(fixture.protected(), protected)
                        # Caller-mutated link bytes are neither an owned old
                        # nor prepared new fingerprint and cannot be restored.
                        foreign_path = Path(intent['link_plan'][0]['path'])
                        foreign_path.write_bytes(b'FOREIGN LINK MUST NOT BE OVERWRITTEN')
                        self.assert_code('NU_LINK', lambda: update._restore_links(cap, intent, prepared))
                        self.assertEqual(foreign_path.read_bytes(), b'FOREIGN LINK MUST NOT BE OVERWRITTEN')
                finally:
                    cap.close()

    def test_NU09_each_precommit_durable_fault_recovers_old_selection_without_profile_changes(self):
        import tempfile
        for stage in ('intent', 'PREPARED', 'STOPPING', 'prepared-proof', 'LINKS_PREPARED', 'partial-links'):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory(prefix='ss-update-precommit-') as temporary, \
                    InstalledFixture(Path(temporary) / 'installed') as fixture, updater_adapters(fixture):
                data = write_bundle_fixture(Path(temporary) / 'bundle')
                preview = update.preview_offline_update(fixture.startup(), data.archive, data.descriptor)
                protected = fixture.protected()
                old_release = copy.deepcopy(json.loads(fixture.control_path.read_bytes())['current_release'])
                old_links = {row['path']: Path(row['path']).read_bytes() for row in fixture.origin.shortcuts}
                real_cas, real_write, real_replace = update._cas_control, update._write_new, update.os.replace
                faulted, replacements = [False], [0]

                def cas(cap, expected, value):
                    result = real_cas(cap, expected, value)
                    if value['phase'] == stage and not faulted[0]:
                        faulted[0] = True
                        raise InjectedDurableFault(stage)
                    return result

                def write(path, raw):
                    result = real_write(path, raw)
                    target = 'intent.json' if stage == 'intent' else 'prepared.json' if stage == 'prepared-proof' else None
                    if Path(path).name == target and not faulted[0]:
                        faulted[0] = True
                        raise InjectedDurableFault(stage)
                    return result

                def replace(source, destination):
                    if stage == 'partial-links' and Path(source).name.startswith('.stock-sleeve-update-'):
                        replacements[0] += 1
                        if replacements[0] == 3:
                            faulted[0] = True
                            raise InjectedDurableFault(stage)
                    return real_replace(source, destination)

                with patch.object(update, '_cas_control', side_effect=cas), \
                        patch.object(update, '_write_new', side_effect=write), \
                        patch.object(update.os, 'replace', side_effect=replace):
                    with self.assertRaises(InjectedDurableFault):
                        update.perform_update(preview, consent=True)
                self.assertTrue(faulted[0])
                pending = json.loads(fixture.control_path.read_bytes())
                self.assertEqual(pending['current_release'], old_release)
                self.assertEqual(pending['release_generation'], 1)
                self.assertEqual(fixture.protected(), protected)
                if stage != 'intent':
                    self.assertEqual(pending['phase'], 'RECOVERY_REQUIRED')
                    with self.assertRaises(update.NativeUpdateError):
                        update.acquire_startup(fixture.startup())
                outcome = update.recover_update(fixture.startup(), consent=True)
                self.assertEqual(outcome.status, 'NO_CHANGE' if stage == 'intent' else 'RECOVERED_OLD')
                self.assertFalse(outcome.committed)
                recovered = fixture.control_path.read_bytes()
                value = json.loads(recovered)
                self.assertEqual(value['current_release'], old_release)
                self.assertEqual(value['release_generation'], 1)
                self.assertEqual(value['first_admission_generation'], 0)
                self.assertEqual({path: Path(path).read_bytes() for path in old_links}, old_links)
                self.assertEqual(fixture.protected(), protected)
                replay = update.recover_update(fixture.startup(), consent=True)
                self.assertEqual(replay.status, 'NO_CHANGE' if stage == 'intent' else 'RECOVERED_OLD')
                self.assertEqual(fixture.control_path.read_bytes(), recovered)

        # Preparation is intentionally tested with an existing live-runtime
        # metadata fixture. Any program/link/proof preparation fault must leave
        # it byte-exact and must never reach STOPPING or the Stop adapter.
        for preparation_fault in ('program-stage', 'link-0', 'link-1', 'link-2', 'link-3', 'prepared-proof'):
            with self.subTest(preparation_fault=preparation_fault), \
                    tempfile.TemporaryDirectory(prefix='ss-update-prepare-before-stop-') as temporary, \
                    InstalledFixture(Path(temporary) / 'installed') as fixture, updater_adapters(fixture) as (shell, native):
                admission = update.acquire_startup(fixture.startup())
                update.begin_admission(admission)
                update.complete_cli(admission)
                record = runtime_fixture(fixture)
                runtime_path = update._runtime_path(fixture.origin.installation)
                runtime_raw = canonical(record)
                runtime_path.write_bytes(runtime_raw)
                protected = fixture.protected()
                old_links = {row['path']: Path(row['path']).read_bytes() for row in fixture.origin.shortcuts}
                data = write_bundle_fixture(Path(temporary) / 'bundle')
                preview = update.preview_offline_update(fixture.startup(), data.archive, data.descriptor)
                trace, link_index = [], [0]
                real_cas, real_stage, real_write = update._cas_control, update._stage_program, update._write_new
                real_create = shell.create_shortcut

                def cas(cap, expected, value):
                    result = real_cas(cap, expected, value)
                    trace.append(('selector', value['phase']))
                    return result

                def stage_program(cap, bundle, release):
                    self.assertEqual(json.loads(fixture.control_path.read_bytes())['phase'], 'PREPARED')
                    trace.append(('program', 'begin-PREPARED'))
                    result = real_stage(cap, bundle, release)
                    trace.append(('program', 'verified'))
                    if preparation_fault == 'program-stage':
                        raise InjectedDurableFault(preparation_fault)
                    return result

                def create_shortcut(path, **properties):
                    self.assertEqual(json.loads(fixture.control_path.read_bytes())['phase'], 'PREPARED')
                    index = link_index[0]
                    link_index[0] += 1
                    result = real_create(path, **properties)
                    trace.append(('link-native-created', index))
                    if preparation_fault == 'link-' + str(index):
                        raise InjectedDurableFault(preparation_fault)
                    return result

                def write(path, raw):
                    result = real_write(path, raw)
                    if Path(path).name == 'prepared.json':
                        self.assertEqual(json.loads(fixture.control_path.read_bytes())['phase'], 'PREPARED')
                        trace.append(('prepared-proof', 'durable'))
                        if preparation_fault == 'prepared-proof':
                            raise InjectedDurableFault(preparation_fault)
                    return result

                stop = Mock(side_effect=lambda *args: trace.append(('stop', 'CALLED')))
                with patch.object(update, '_cas_control', side_effect=cas), \
                        patch.object(update, '_stage_program', side_effect=stage_program), \
                        patch.object(update, '_write_new', side_effect=write), \
                        patch.object(shell, 'create_shortcut', side_effect=create_shortcut), \
                        patch.object(update, '_stop_owned', stop):
                    with self.assertRaises(InjectedDurableFault):
                        update.perform_update(preview, consent=True)
                stop.assert_not_called()
                self.assertEqual(trace[0], ('selector', 'PREPARED'))
                self.assertIn(('program', 'begin-PREPARED'), trace)
                self.assertIn(('program', 'verified'), trace)
                self.assertNotIn(('selector', 'STOPPING'), trace)
                self.assertNotIn(('stop', 'CALLED'), trace)
                self.assertEqual(trace[-1], ('selector', 'RECOVERY_REQUIRED'))
                expected_links = 0 if preparation_fault == 'program-stage' else \
                    4 if preparation_fault == 'prepared-proof' else int(preparation_fault[-1]) + 1
                self.assertEqual([item[1] for item in trace if item[0] == 'link-native-created'],
                    list(range(expected_links)))
                self.assertEqual(runtime_path.read_bytes(), runtime_raw)
                self.assertEqual({path: Path(path).read_bytes() for path in old_links}, old_links)
                self.assertEqual(fixture.protected(), protected)
                self.assert_code('NU_BUSY', lambda: update.recover_update(fixture.startup(), consent=True))
                self.assertEqual(runtime_path.read_bytes(), runtime_raw)
                from station_runtime import RuntimeControl
                record_owner = object.__new__(RuntimeControl)
                record_owner.record, record_owner.path = record, runtime_path
                record_owner.close()  # Separate original fixture owner stops; no native wait claimed.
                self.assertFalse(runtime_path.exists())
                recovered = update.recover_update(fixture.startup(), consent=True)
                self.assertEqual((recovered.status, recovered.release_generation), ('RECOVERED_OLD', 1))
                self.assertFalse(recovered.committed)
                self.assertFalse(runtime_path.exists())
                self.assertEqual({path: Path(path).read_bytes() for path in old_links}, old_links)
                self.assertEqual(fixture.protected(), protected)

    def test_NU10_postcommit_receipt_loss_recovers_original_generation_or_preserves_conflict(self):
        import tempfile
        for fault in ('missing', 'written', 'conflicting-partial'):
            with self.subTest(receipt_fault=fault), tempfile.TemporaryDirectory(prefix='ss-update-postcommit-') as temporary, \
                    InstalledFixture(Path(temporary) / 'installed') as fixture, updater_adapters(fixture):
                data = write_bundle_fixture(Path(temporary) / 'bundle')
                preview = update.preview_offline_update(fixture.startup(), data.archive, data.descriptor)
                protected = fixture.protected()
                original_write = update._write_terminal

                def write(origin, selected, raw):
                    if fault == 'written':
                        original_write(origin, selected, raw)
                    elif fault == 'conflicting-partial':
                        path = update._txroot(origin, selected['transaction_id']) / 'terminal.json'
                        path.write_bytes(b'PARTIAL CONFLICT MUST BE PRESERVED')
                    raise InjectedDurableFault(fault)

                with patch.object(update, '_write_terminal', side_effect=write):
                    with self.assertRaises(InjectedDurableFault):
                        update.perform_update(preview, consent=True)
                selected_raw = fixture.control_path.read_bytes()
                selected = json.loads(selected_raw)
                self.assertEqual((selected['phase'], selected['release_generation']), ('COMMITTED_UNSTARTED', 2))
                self.assertEqual(selected['first_admission_generation'], 0)
                self.assertIsNotNone(selected['last_terminal_receipt_sha256'])
                fixture.current_image = update._release_program(fixture.origin, selected['current_release'])
                terminal = update._txroot(fixture.origin, selected['transaction_id']) / 'terminal.json'
                if fault != 'written':
                    def admit():
                        cap = update.acquire_startup(fixture.startup())
                        try:
                            update.begin_admission(cap)
                        finally:
                            cap.close()

                    with self.assertRaises(update.NativeUpdateError):
                        admit()
                    self.assertEqual(fixture.control_path.read_bytes(), selected_raw)
                if fault == 'conflicting-partial':
                    self.assert_code('NU_RECEIPT', lambda: update.recover_update(fixture.startup(), consent=True))
                    self.assertEqual(terminal.read_bytes(), b'PARTIAL CONFLICT MUST BE PRESERVED')
                else:
                    result = update.recover_update(fixture.startup(), consent=True)
                    self.assertEqual(result.status, 'RECOVERED_COMMITTED')
                    self.assertTrue(result.committed)
                    self.assertEqual(result.release_generation, 2)
                    self.assertEqual(result.transaction_id, selected['transaction_id'])
                    self.assertEqual(digest(terminal.read_bytes()), selected['last_terminal_receipt_sha256'])
                    self.assertEqual(json.loads(terminal.read_bytes())['prepared_sha256'],
                        digest((terminal.parent / 'prepared.json').read_bytes()))
                    replay = update.recover_update(fixture.startup(), consent=True)
                    self.assertEqual(replay.status, 'RECOVERED_COMMITTED')
                    self.assertTrue(replay.committed)
                    self.assertEqual(replay.release_generation, 2)
                    self.assertEqual(replay.transaction_id, selected['transaction_id'])
                self.assertEqual(fixture.control_path.read_bytes(), selected_raw)
                self.assertEqual(fixture.protected(), protected)

    def test_NU11_closed_control_counter_and_phase_validation_preserve_original_values(self):
        origin = structural_origin(Path('fictional-test-root'))
        good = control(origin)
        immutable = copy.deepcopy(good)
        self.assertEqual(update._validate_control(copy.deepcopy(good), origin), good)
        for changes in ({'revision': True}, {'revision': 0}, {'revision': 9007199254740992},
                {'release_generation': False}, {'release_generation': 0},
                {'first_admission_generation': 2}, {'original_record_sha256': 'f' * 64},
                {'phase': 'unknown'}, {'phase': 'FIRST_ADMISSION'},
                {'phase': 'PREPARED'}, {'transaction_id': 'bad'},
                {'last_terminal_receipt_sha256': 'bad'}, {'extra': 'not accepted'}):
            with self.subTest(control_change=changes), self.assertRaises(update.NativeUpdateError):
                update._validate_control(dict(copy.deepcopy(good), **changes), origin)
        candidate = next_release(origin)
        prepared = control(origin, phase='PREPARED', candidate_release=candidate,
            previous_release=copy.deepcopy(good['current_release']))
        self.assertEqual(update._validate_control(prepared, origin), prepared)
        for changes in ({'program_root': '../outside'}, {'program_root': 'Programs/StockAndSleeve/u-%'},
                {'program_root': 'Programs/Other/u-' + '2' * 32}, {'profile_protocol': True},
                {'profile_protocol': 2}, {'sequence': True}, {'sequence': 0},
                {'descriptor_sha256': None}, {'executable': 'cmd.exe'}, {'extra': True}):
            wrong = copy.deepcopy(prepared)
            wrong['candidate_release'].update(changes)
            with self.subTest(release_change=changes), self.assertRaises(update.NativeUpdateError):
                update._validate_control(wrong, origin)
        self.assertEqual(good, immutable)
        for invalid in (b'{"a":1,"a":2}', b'{"a":Infinity}', b'\xef\xbb\xbf{}', b'[]'):
            with self.subTest(invalid=invalid), self.assertRaises(update.NativeUpdateError):
                update._object(invalid)
        self.assertEqual(update._object(update._encoded(good)), good)
        self.assertEqual(update._encoded(good), canonical(good))
        import tempfile
        with tempfile.TemporaryDirectory(prefix='ss-update-cas-') as temporary, \
                InstalledFixture(Path(temporary) / 'installation') as fixture:
            protected = fixture.protected()
            unlocked_before = tree_snapshot(fixture.root)
            cap = update.acquire_startup(fixture.startup())
            try:
                original_stream, original_fd = cap._stream, cap._stream.fileno()
                original_stream.seek(1)
                actual_open = Path.open

                def no_gate_path_open(path, *args, **kwargs):
                    if Path(path) == fixture.gate:
                        raise AssertionError('Owned snapshot must use the retained original descriptor')
                    return actual_open(path, *args, **kwargs)

                def original_descriptor_snapshot():
                    with patch.object(Path, 'open', no_gate_path_open):
                        value = tree_snapshot(fixture.root, gate_capability=cap)
                    self.assertIs(cap._stream, original_stream)
                    self.assertFalse(original_stream.closed)
                    self.assertEqual(original_stream.fileno(), original_fd)
                    self.assertEqual(original_stream.tell(), 1)
                    return value

                actual, raw = update._control(fixture.origin)
                successor = dict(actual, revision=actual['revision'] + 1, phase='IDLE')
                before = original_descriptor_snapshot()
                self.assertEqual(before, unlocked_before)
                unrelated = dict(actual, transaction_id='9' * 32)
                self.assert_code('NU_CAS', lambda: update._cas_control(
                    cap, canonical(unrelated), successor))
                self.assertEqual(original_descriptor_snapshot(), before)
                selected_raw = update._cas_control(cap, raw, successor)
                self.assertEqual(selected_raw, canonical(successor))
                self.assertEqual(fixture.control_path.read_bytes(), selected_raw)
                self.assertEqual(cap._control_raw, selected_raw)
                self.assert_code('NU_CAS', lambda: update._cas_control(cap, raw, successor))
                self.assertEqual(fixture.control_path.read_bytes(), selected_raw)
                for mutation in ({'revision': successor['revision']},
                        {'revision': successor['revision'] + 2},
                        {'revision': successor['revision'] + 1,
                         'release_generation': successor['release_generation'] + 2}):
                    with self.subTest(cas_mutation=mutation):
                        invalid = dict(successor, **mutation)
                        self.assert_code('NU_CAS', lambda: update._cas_control(cap, selected_raw, invalid))
                        self.assertEqual(fixture.control_path.read_bytes(), selected_raw)
            finally:
                cap.close()
            self.assertEqual(fixture.protected(), protected)

    def test_NU12_first_admission_is_sticky_before_caller_effects_and_after_startup_failure(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix='ss-update-admission-') as temporary, \
                InstalledFixture(Path(temporary) / 'installation') as fixture:
            protected = fixture.protected()
            cap = update.acquire_startup(fixture.startup())
            try:
                installation = update.begin_admission(cap)
                witnessed = json.loads(fixture.control_path.read_bytes())
                self.assertEqual(witnessed['phase'], 'FIRST_ADMISSION')
                self.assertEqual(witnessed['first_admission_generation'], witnessed['release_generation'])
                self.assertEqual(witnessed['revision'], 2)
                self.assertEqual(update.verify_admission_capability(cap,
                    profile=fixture.profile), installation)
                self.assert_code('NU_ADMISSION', lambda: update.verify_admission_capability(
                    cap, profile=Path(temporary) / 'foreign'))
                # Model an exception in the caller immediately after begin;
                # close must not erase the admission/rollback barrier.
            finally:
                cap.close()
            self.assertEqual(json.loads(fixture.control_path.read_bytes()), witnessed)
            cap = update.acquire_startup(fixture.startup())
            try:
                update.begin_admission(cap)
                self.assertEqual(json.loads(fixture.control_path.read_bytes()), witnessed)
            finally:
                cap.close()
            self.assertEqual(fixture.protected(), protected)

    def test_NU13_explicit_unstarted_rollback_is_new_generation_and_admission_forbids_it(self):
        import tempfile
        for admitted in (False, True):
            with self.subTest(admitted=admitted), tempfile.TemporaryDirectory(prefix='ss-update-rollback-') as temporary, \
                    InstalledFixture(Path(temporary) / 'installed') as fixture, updater_adapters(fixture, rollback=True):
                protected = fixture.protected()
                original = copy.deepcopy(json.loads(fixture.control_path.read_bytes())['current_release'])
                data = write_bundle_fixture(Path(temporary) / 'bundle')
                preview = update.preview_offline_update(fixture.startup(), data.archive, data.descriptor)
                committed = update.perform_update(preview, consent=True)
                self.assertEqual(committed.release_generation, 2)
                selected = json.loads(fixture.control_path.read_bytes())
                fixture.current_image = update._release_program(fixture.origin, selected['current_release'])
                startup = fixture.startup()
                before = fixture.control_path.read_bytes()
                self.assert_code('NU_CONSENT', lambda: update.rollback_unstarted(startup, consent=False))
                with patch.object(update, 'TRUST_POLICY', fixture_policy(rollback=False)):
                    self.assert_code('NU_ROLLBACK', lambda: update.rollback_unstarted(startup, consent=True))
                self.assertEqual(fixture.control_path.read_bytes(), before)
                if admitted:
                    cap = update.acquire_startup(startup)
                    try:
                        update.begin_admission(cap)
                    finally:
                        cap.close()
                    before = fixture.control_path.read_bytes()
                    self.assert_code('NU_ROLLBACK', lambda: update.rollback_unstarted(fixture.startup(), consent=True))
                    self.assertEqual(fixture.control_path.read_bytes(), before)
                    self.assertEqual(json.loads(before)['first_admission_generation'], 2)
                else:
                    rolled = update.rollback_unstarted(startup, consent=True)
                    self.assertEqual(rolled.status, 'ROLLED_BACK_UNSTARTED')
                    self.assertEqual(rolled.release_generation, 3)
                    value = json.loads(fixture.control_path.read_bytes())
                    self.assertEqual(value['current_release'], original)
                    self.assertEqual(value['release_generation'], 3)
                    self.assertEqual(value['first_admission_generation'], 0)
                    self.assertNotEqual(value['transaction_id'], committed.transaction_id)
                    terminal = update._txroot(fixture.origin, value['transaction_id']) / 'terminal.json'
                    self.assertEqual(json.loads(terminal.read_bytes())['outcome'], 'ROLLED_BACK_UNSTARTED')
                    self.assertEqual(digest(terminal.read_bytes()), value['last_terminal_receipt_sha256'])
                    # The just-rolled-back image is now inactive. Only the
                    # original active image may use the next startup gate.
                    self.assert_code('NU_INACTIVE', fixture.startup)
                    fixture.current_image = fixture.program
                    cap = update.acquire_startup(fixture.startup())
                    cap.close()
                self.assertEqual(fixture.protected(), protected)

    def test_NU14_owner_restart_lost_reply_and_repeated_consent_do_not_replay_update(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix='ss-update-owner-restart-') as temporary, \
                InstalledFixture(Path(temporary) / 'installed') as fixture, updater_adapters(fixture):
            data = write_bundle_fixture(Path(temporary) / 'bundle')
            original_no_change = update.recover_update(fixture.startup(), consent=True)
            self.assertEqual(original_no_change.status, 'NO_CHANGE')
            self.assertFalse(original_no_change.committed)
            preview = update.preview_offline_update(fixture.startup(), data.archive, data.descriptor)
            before = tree_snapshot(fixture.root)
            self.assert_code('NU_CONSENT', lambda: update.perform_update(preview))
            self.assert_code('NU_CONSENT', lambda: update.perform_update(preview, consent=1))
            self.assertEqual(tree_snapshot(fixture.root), before)
            protected = fixture.protected()
            result = update.perform_update(preview, consent=True)
            committed_raw = fixture.control_path.read_bytes()
            committed = json.loads(committed_raw)
            intent_root = update._txroot(fixture.origin, result.transaction_id)
            intent_raw = (intent_root / 'intent.json').read_bytes()
            terminal_raw = (intent_root / 'terminal.json').read_bytes()
            with self.assertRaises(update.NativeUpdateError):
                update.perform_update(preview, consent=True)
            self.assertEqual(fixture.control_path.read_bytes(), committed_raw)
            self.assertEqual((intent_root / 'intent.json').read_bytes(), intent_raw)
            self.assertEqual((intent_root / 'terminal.json').read_bytes(), terminal_raw)
            fixture.current_image = update._release_program(fixture.origin, committed['current_release'])
            # Fresh Startup and held descriptor represent the next owner.
            # The persisted original intent identifies replay, not a time or
            # caller retry counter; protected financial journals remain exact.
            restarted = fixture.startup()
            self.assert_code('NU_CONSENT', lambda: update.recover_update(restarted))
            again = update.recover_update(restarted, consent=True)
            self.assertEqual((again.status, again.transaction_id, again.release_generation),
                ('RECOVERED_COMMITTED', result.transaction_id, 2))
            self.assertTrue(again.committed)
            self.assertEqual(fixture.control_path.read_bytes(), committed_raw)
            self.assertEqual(fixture.protected(), protected)
            self.assertEqual(len(tuple((fixture.profile / 'native-update-transactions').iterdir())), 1)

    def test_NU15_two_verified_versions_rebind_four_links_and_same_profile_without_claiming_native_QA(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix='ss-update-two-versions-') as temporary, \
                InstalledFixture(Path(temporary) / 'installed') as fixture, updater_adapters(fixture) as (shell, native):
            protected = fixture.protected()
            builds, transactions = [], []
            for version, release_id, sequence in (('2.6.1', '2' * 32, 1), ('2.6.2', '3' * 32, 2)):
                data = write_bundle_fixture(Path(temporary) / ('bundle-' + str(sequence)),
                    version=version, release_id=release_id, sequence=sequence)
                verified = update.verify_bundle(data.archive, data.descriptor)
                self.assertEqual(dict(verified.metadata)['version'], version)
                preview = update.preview_offline_update(fixture.startup(), data.archive, data.descriptor)
                result = update.perform_update(preview, consent=True)
                self.assertTrue(result.committed)
                self.assertEqual(result.release_generation, sequence + 1)
                selected = json.loads(fixture.control_path.read_bytes())
                image = update._release_program(fixture.origin, selected['current_release'])
                self.assertEqual(image.read_bytes(), data.program['StockAndSleeve.exe'])
                self.assertEqual(selected['current_release']['build_id'], verified.payload['build_id'])
                self.assertEqual(update._verify_release_files(fixture.origin, selected['current_release']), image)
                self.assert_code('NU_INACTIVE', fixture.startup)
                for row in fixture.origin.shortcuts:
                    info = shell.inspect_shortcut(Path(row['path']))
                    self.assertEqual((info.target, info.icon_path, info.working_directory),
                        (image, image, image.parent))
                    expected = ['--installed-record', str(fixture.record_path)]
                    if row['mode'] == 'stop':
                        expected.append('--stop')
                    self.assertEqual(info.arguments, shell.quote_arguments(expected))
                fixture.current_image = image
                cap = update.acquire_startup(fixture.startup())
                cap.close()
                builds.append(verified.payload['build_id'])
                transactions.append(result.transaction_id)
                self.assertEqual(fixture.protected(), protected)
            self.assertEqual(len(set(builds)), 2)
            self.assertEqual(len(set(transactions)), 2)
            self.assertEqual(len(shell.created), 8)
            self.assertEqual(native.close.call_count, 2)
            # These were inert byte fixtures plus explicit COM/kernel adapters.
            # Two actual compiled EXEs, genuine four ShellLinks, Google browser,
            # original process waits and same-user native QA remain UNRUN.

    def test_NU16_error_alias_and_safe_copy_do_not_confer_update_readiness(self):
        self.assertIs(update.UpdateError, update.NativeUpdateError)
        disabled = update.NativeUpdateError('NU_DISABLED')
        self.assertEqual(update.safe_message(disabled), 'Updates aren’t available for this installation yet.')
        private = RuntimeError('C:\\Fictional\\profile customer=never-export secret=never-export')
        self.assertEqual(update.safe_message(private), update.MESSAGES['NU_INTERNAL'])
        self.assertNotIn('never-export', update.safe_message(private))
        self.assertEqual(update.NativeUpdateError('unknown').code, 'NU_INTERNAL')
        self.assertFalse(update.publisher_enabled())


        # R21 observes a failed process check only. Public labels never reveal
        # exception text, private process identity, return codes or a cause.
        expected_observations = {
            'PLATFORM': 'The workspace process platform could not be verified.',
            'HANDLE': 'The workspace process handle could not be verified.',
            'CLOSE': 'The workspace process handle closure could not be confirmed.',
            'BIRTH': 'The original workspace process creation time could not be verified.',
            'IMAGE': 'The original workspace program could not be verified.',
            'IDENTITY': 'The original workspace process identity could not be verified.',
            'EXIT': 'The original workspace process exit could not be verified.',
            'SETUP': 'The workspace process setup could not be confirmed.',
            'RECORD': 'The workspace runtime record could not be verified.',
            'REPLY': 'The workspace runtime reply could not be verified.',
            'STATE': 'The original workspace process state could not be verified.',
            'CLEANUP': 'The workspace update cleanup could not be confirmed.',
        }
        self.assertEqual(dict(update.PROCESS_OBSERVATION_MESSAGES), expected_observations)
        self.assertEqual(len(set(expected_observations.values())), 12)
        self.assertFalse(set(expected_observations.values()) & set(update.MESSAGES.values()))
        with self.assertRaises(TypeError):
            update.PROCESS_OBSERVATION_MESSAGES['UNKNOWN'] = 'not admitted'

        def observation(label, action):
            with self.assertRaises(update.NativeUpdateError) as raised:
                action()
            error = raised.exception
            self.assertIs(type(error), update.NativeUpdateError)
            self.assertEqual(error.code, 'NU_PROCESS')
            self.assertEqual(error._process_observation, label)
            self.assertEqual(update.safe_message(error), expected_observations[label])
            self.assertEqual(str(error), 'NU_PROCESS')
            return error

        for label in expected_observations:
            with self.subTest(process_observation=label):
                error = observation(label, lambda: update._process_fail(label))
                self.assertEqual(error.secondary_codes, ())
                self.assertIsNone(update._process_require(True, label))
                observation(label, lambda: update._process_require(False, label))

        class HostileValue:
            def __hash__(self):
                raise AssertionError('untrusted observation hash')
            def __eq__(self, unused):
                raise AssertionError('untrusted observation equality')
            def __bool__(self):
                raise AssertionError('untrusted observation truth')
            def __str__(self):
                raise AssertionError('FICTIONAL_PRIVATE_PROCESS_OBSERVATION')
            __repr__ = __str__

        class HostileString(str):
            def __hash__(self):
                raise AssertionError('untrusted string hash')
            def __eq__(self, unused):
                raise AssertionError('untrusted string equality')
            def __str__(self):
                raise AssertionError('FICTIONAL_PRIVATE_PROCESS_STRING')
            __repr__ = __str__

        class HostileError(update.NativeUpdateError):
            def __getattribute__(self, unused):
                raise AssertionError('subclass attribute hook')

        class HostileUnexpected(RuntimeError):
            def __getattribute__(self, unused):
                raise AssertionError('unexpected attribute hook')

        for label in (None, 1, True, 'UNKNOWN', 'FICTIONAL_PRIVATE_LABEL',
                HostileValue(), HostileString('IMAGE')):
            self.assertIsNone(update._process_require(True, label))
            with self.assertRaises(update.NativeUpdateError) as raised:
                update._process_require(False, label)
            error = raised.exception
            self.assertIs(type(error), update.NativeUpdateError)
            self.assertEqual(error.code, 'NU_PROCESS')
            self.assertFalse(hasattr(error, '_process_observation'))
            self.assertEqual(update.safe_message(error), update.MESSAGES['NU_PROCESS'])
            error._process_observation = label
            self.assertEqual(update.safe_message(error), update.MESSAGES['NU_PROCESS'])
        for code, text in update.MESSAGES.items():
            error = update.NativeUpdateError(code)
            if code == 'NU_PROCESS':
                self.assertEqual(update.safe_message(error), text)
            else:
                error._process_observation = 'IMAGE'
                self.assertEqual(update.safe_message(error), text)
        for code in (HostileValue(), HostileString('NU_PROCESS'), None, 1):
            error = update.NativeUpdateError('NU_PROCESS')
            error.code = code
            error._process_observation = 'IMAGE'
            self.assertEqual(update.safe_message(error), update.MESSAGES['NU_INTERNAL'])
        for hostile_type in (HostileError, HostileUnexpected):
            error = RuntimeError.__new__(hostile_type)
            self.assertEqual(update.safe_message(error), update.MESSAGES['NU_INTERNAL'])

        image = Path('fictional-owned-image.exe')

        def owned_ops():
            ops = object.__new__(update._NativeOps)
            ops.handles, ops.cleanup_failures = set(), []
            ops.c = SimpleNamespace(byref=lambda value: value,
                create_unicode_buffer=lambda unused: SimpleNamespace(value=str(image)))
            ops.w = SimpleNamespace(DWORD=lambda value=0: SimpleNamespace(value=value),
                FILETIME=lambda: SimpleNamespace(dwHighDateTime=0, dwLowDateTime=0))
            def times(handle, created, exited, kernel, user):
                created.dwHighDateTime = FILETIME_FIXTURE >> 32
                created.dwLowDateTime = FILETIME_FIXTURE & 0xffffffff
                return True
            def query(handle, flags, buffer, size):
                size.value = len(str(image))
                return True
            def exit_code(handle, code):
                code.value = 0
                return True
            ops.k = SimpleNamespace(OpenProcess=Mock(return_value=77),
                GetProcessId=Mock(return_value=132), CloseHandle=Mock(return_value=True),
                GetProcessTimes=Mock(side_effect=times),
                QueryFullProcessImageNameW=Mock(side_effect=query),
                WaitForSingleObject=Mock(return_value=0),
                GetExitCodeProcess=Mock(side_effect=exit_code))
            return ops

        # The actual constructor fails at its unchanged first platform guard,
        # before ctypes/WinDLL setup; all other adapters bypass that constructor.
        with patch.object(update.os, 'name', 'posix'):
            observation('PLATFORM', update._NativeOps)

        ops = owned_ops()
        observation('HANDLE', lambda: ops._register(0))
        self.assertEqual(ops.handles, set())
        self.assertEqual(ops._register(77), 77)
        ops.k.CloseHandle.return_value = False
        observation('CLOSE', lambda: ops.close_handle(77))
        self.assertEqual(ops.handles, {77})
        ops.k.CloseHandle.return_value = True
        self.assertIsNone(ops.close_handle(77))
        self.assertEqual(ops.handles, set())

        ops = owned_ops()
        ops.k.GetProcessTimes.side_effect = None
        ops.k.GetProcessTimes.return_value = False
        observation('BIRTH', lambda: ops.birth(77))
        ops = owned_ops()
        self.assertEqual(ops.birth(77), FILETIME_FIXTURE)
        ops.k.QueryFullProcessImageNameW.side_effect = None
        ops.k.QueryFullProcessImageNameW.return_value = False
        observation('IMAGE', lambda: ops.image(77))
        ops = owned_ops()
        with patch.object(update, '_absolute', side_effect=Path):
            self.assertEqual(ops.image(77), image)

        ops = owned_ops()
        observation('IDENTITY', lambda: ops.process(True, image))
        ops.k.OpenProcess.assert_not_called()
        ops.k.GetProcessId.return_value = 133
        with patch.object(update, '_absolute', side_effect=Path):
            observation('IDENTITY', lambda: ops.process(132, image, FILETIME_FIXTURE))
        ops.k.QueryFullProcessImageNameW.assert_not_called()  # Same short circuit.
        ops.k.CloseHandle.assert_called_once_with(77)
        ops = owned_ops()
        with patch.object(update, '_absolute', side_effect=Path):
            self.assertEqual(ops.process(132, image, FILETIME_FIXTURE), 77)
        self.assertEqual(ops.handles, {77})

        # An inner observation failure stays primary through outer identity
        # validation and failed handle cleanup; no later retag overwrites it.
        for earlier in ('BIRTH', 'IMAGE'):
            with self.subTest(nested_observation=earlier):
                ops = owned_ops()
                selected = (ops.k.GetProcessTimes if earlier == 'BIRTH'
                    else ops.k.QueryFullProcessImageNameW)
                selected.side_effect, selected.return_value = None, False
                ops.k.CloseHandle.return_value = False
                with patch.object(update, '_absolute', side_effect=Path):
                    error = observation(earlier, lambda: ops.process(132, image, FILETIME_FIXTURE))
                self.assertEqual(error._process_observation, earlier)
                self.assertEqual(ops.cleanup_failures, ['NU_PROCESS'])
                ops.k.CloseHandle.assert_called_once_with(77)

        ops = owned_ops()
        ops.k.WaitForSingleObject.return_value = 999
        observation('EXIT', lambda: ops.exitcode(77))
        ops.k.GetExitCodeProcess.assert_not_called()
        ops.k.WaitForSingleObject.return_value = 258
        self.assertIsNone(ops.exitcode(77))
        ops.k.GetExitCodeProcess.assert_not_called()
        ops.k.WaitForSingleObject.return_value = 0
        ops.k.GetExitCodeProcess.side_effect = None
        ops.k.GetExitCodeProcess.return_value = False
        observation('EXIT', lambda: ops.exitcode(77))
        ops = owned_ops()
        self.assertEqual(ops.exitcode(77), 0)
        ops.k.WaitForSingleObject.reset_mock()
        observation('EXIT', lambda: ops.wait_zero(77, True))
        ops.k.WaitForSingleObject.assert_not_called()

        # Real launch setup reaches only the first attribute sizing guard;
        # every SDK adapter is inert and no process creation is attempted.
        ops = owned_ops()
        ops.SA = lambda *unused: SimpleNamespace()
        ops.c.sizeof = lambda unused: 24
        ops.c.c_size_t = lambda: SimpleNamespace(value=0)
        ops.c.set_last_error = Mock()
        ops.c.get_last_error = Mock(return_value=122)
        ops.k.CreateFileW = Mock(return_value=88)
        ops.k.InitializeProcThreadAttributeList = Mock(return_value=True)
        ops.k.CreateProcessW = Mock()
        facts = {}
        with patch.object(update, '_absolute', side_effect=Path):
            observation('SETUP', lambda: ops.launch(99, (str(image), '--fixture'), facts))
        ops.k.CreateProcessW.assert_not_called()
        ops.k.CloseHandle.assert_called_once_with(88)
        self.assertEqual(ops.handles, set())
        self.assertNotIn('launch_requested', facts)

        installation = SimpleNamespace(port=8123, build_id='fixture-build',
            profile=Path('fictional-owned-profile'))
        record = {'instance': 'a' * 48, 'shutdownToken': 'b' * 64,
            'port': installation.port, 'version': 'fixture', 'pid': 132,
            'build': 'package:' + installation.build_id}
        self.assertIs(update._runtime(record, installation), record)
        observation('RECORD', lambda: update._runtime(dict(record, build='wrong'), installation))
        reply = {key: record[key] for key in ('instance', 'version', 'build')}
        reply['stopping'] = False
        self.assertIsNone(update._running_reply(reply, record))
        observation('REPLY', lambda: update._running_reply(dict(reply, stopping=True), record))

        cap = SimpleNamespace(installation=installation, startup=SimpleNamespace(origin=object()),
            _control_raw=b'{"first_admission_generation":1}')
        ops = SimpleNamespace(process=Mock())
        with patch.object(update.os.path, 'lexists', return_value=False) as exists:
            observation('STATE', lambda: update._stop_owned(cap, ops))
            self.assertEqual(exists.call_count, 1)  # Unchanged admission short circuit.
            ops.process.assert_not_called()
        cap._control_raw = b'{"first_admission_generation":0}'
        with patch.object(update.os.path, 'lexists', return_value=False) as exists:
            self.assertIsNone(update._stop_owned(cap, ops))
            self.assertEqual(exists.call_count, 2)
            ops.process.assert_not_called()

        cleanup_ops = SimpleNamespace(close=Mock(return_value=['NU_PROCESS']))
        cleanup_cap = SimpleNamespace(close=Mock())
        observation('CLEANUP', lambda: update._cleanup(cleanup_ops, cleanup_cap, None))
        cleanup_ops.close.return_value = []
        self.assertIsNone(update._cleanup(cleanup_ops, cleanup_cap, None))
        primary = observation('IMAGE', lambda: update._process_fail('IMAGE'))
        cleanup_ops.close.side_effect = OSError('FICTIONAL_PRIVATE_CLEANUP')
        self.assertIsNone(update._cleanup(cleanup_ops, cleanup_cap, primary))
        self.assertEqual(primary.code, 'NU_PROCESS')
        self.assertEqual(primary._process_observation, 'IMAGE')
        self.assertEqual(primary.secondary_codes, ('NU_PROCESS',))
        self.assertEqual(update.safe_message(primary), expected_observations['IMAGE'])

        # R23 keeps the existing retained-handle model. A newly observed
        # terminal zero belongs only to this same original; no token/lifetime,
        # OS-image, global census or historical failure claim is invented.
        import tempfile
        for fault in ('success', 'live', 'nonzero', 'bool-zero', 'poll-error',
                'wrong-handle', 'root-replaced', 'root-drift', 'launch-drift',
                'close-error', 'close-drift', 'argv-drift-at-job-query', 'missing-initial',
                'missing-at-poll', 'handles-replaced', 'close-noop', 'tid-drift',
                'profile-drift', 'job-handle-at-poll', 'job-handle-at-close',
                'job-handle-at-query', 'job-missing-initial', 'job-missing-at-poll',
                'job-missing-at-close', 'job-missing-at-query', 'record-path-at-poll',
                'job-name-at-close', 'runtime-at-query', 'generation-at-poll',
                'record-sha-at-close'):
            with self.subTest(terminal_original=fault), tempfile.TemporaryDirectory(
                    prefix='ss-terminal-record-') as temporary, \
                    InstalledFixture(Path(temporary) / 'installed') as fixture, updater_adapters(fixture):
                cap, owner = update.acquire_startup(fixture.startup()), None
                try:
                    update.begin_admission(cap)
                    record = dict(runtime_fixture(fixture), pid=132 if os.getpid() != 132 else 131)
                    update._runtime_path(cap.installation).write_bytes(canonical(record))
                    counts, publications, sealed_before_fault = {'poll': 0, 'job': 0}, [], []
                    native = SimpleNamespace(handles={77, 88}, close=Mock(return_value=[]),
                        image=Mock(), birth=Mock(), process=Mock(), wait_zero=Mock())
                    with patch.object(update, '_NativeOps', return_value=native):
                        owner = update.browser_observer(cap, record)
                    owner.job, owner.process = 88, 77
                    owner.facts = browser_fixture(fixture, record)
                    protected = fixture.protected()
                    if fault == 'missing-initial':
                        native.handles.remove(77)
                    elif fault == 'job-missing-initial':
                        native.handles.remove(88)

                    def exit_observation(handle):
                        self.assertEqual(handle, 77)
                        counts['poll'] += 1
                        if counts['poll'] == 1:
                            return None  # The actual seal observes this original live.
                        self.assertEqual(counts['poll'], 2)
                        if fault == 'poll-error':
                            raise OSError('FICTIONAL_PRIVATE_TERMINAL_POLL')
                        if fault == 'wrong-handle':
                            owner.process = 79
                        elif fault == 'root-replaced':
                            owner.facts['root'] = copy.deepcopy(owner.facts['root'])
                        elif fault == 'root-drift':
                            owner.facts['root']['created'] += 1
                        elif fault == 'launch-drift':
                            owner.facts['launch_pid'] += 1
                        elif fault == 'missing-at-poll':
                            native.handles.remove(77)
                        elif fault == 'handles-replaced':
                            native.handles = set(native.handles)
                        elif fault == 'tid-drift':
                            owner.facts['root']['tid'] += 1
                        elif fault == 'profile-drift':
                            owner.facts['root']['browser_profile_sha256'] = '8' * 64
                        elif fault == 'job-handle-at-poll':
                            owner.job = 99
                        elif fault == 'job-missing-at-poll':
                            native.handles.remove(88)
                        elif fault == 'record-path-at-poll':
                            owner._record_path = fixture.profile / 'station_data/drifted-selected-record.json'
                        elif fault == 'generation-at-poll':
                            owner.facts['release_generation'] += 1
                        return None if fault == 'live' else 7 if fault == 'nonzero' else False if fault == 'bool-zero' else 0

                    def close_original(handle):
                        self.assertEqual(handle, 77)
                        self.assertFalse(owner.facts['original_root_terminal'])
                        self.assertIsNone(owner.facts['original_root_exitcode'])
                        if fault == 'close-error':
                            raise update.NativeUpdateError('NU_PROCESS')
                        if fault == 'close-noop':
                            return  # Same as close_handle's absent/no-op outcome.
                        native.handles.remove(handle)
                        if fault == 'close-drift':
                            owner.facts['root']['image_sha256'] = '8' * 64
                        elif fault == 'job-handle-at-close':
                            owner.job = 99
                        elif fault == 'job-missing-at-close':
                            native.handles.remove(88)
                        elif fault == 'job-name-at-close':
                            owner.facts['job_name'] = owner.facts['job_name'][:-1] + '6'
                        elif fault == 'record-sha-at-close':
                            sealed_before_fault.append(owner._record_path.read_bytes())
                            owner.facts['original_record_sha256'] = '8' * 64

                    def job_observation(job):
                        self.assertEqual(job, 88)
                        counts['job'] += 1
                        if counts['job'] == 2:
                            if fault == 'argv-drift-at-job-query':
                                owner.facts['root']['argv_sha256'] = '8' * 64
                            elif fault == 'job-handle-at-query':
                                owner.job = 99
                            elif fault == 'job-missing-at-query':
                                native.handles.remove(88)
                            elif fault == 'runtime-at-query':
                                owner.facts['runtime_instance'] = '8' * 48
                        return 0

                    native.exitcode = Mock(side_effect=exit_observation)
                    native.close_handle = Mock(side_effect=close_original)
                    native.job_active = Mock(side_effect=job_observation)
                    private_write = update._replace_private

                    def publish(path, value, limit):
                        if path == owner._record_path:
                            publications.append(copy.deepcopy(value))
                        return private_write(path, value, limit)

                    with patch.object(update, '_replace_private', side_effect=publish):
                        if fault in ('success', 'live'):
                            self.assertIsNone(owner.close())
                        elif fault == 'poll-error':
                            with self.assertRaises(OSError):
                                owner.close()
                        else:
                            self.assert_code('NU_PROCESS' if fault == 'close-error' else 'NU_BROWSER', owner.close)
                    self.assertEqual(counts['poll'], 1 if fault in (
                        'missing-initial', 'job-missing-initial') else 2)
                    expected_jobs = 2 if fault in ('success', 'live', 'argv-drift-at-job-query',
                        'job-handle-at-query', 'job-missing-at-query', 'runtime-at-query') else 1
                    self.assertEqual(counts['job'], expected_jobs)
                    self.assertEqual([item.args for item in native.job_active.call_args_list],
                        [(88,)] * expected_jobs)  # Captured job only, including adverse callback drift.
                    # Membership, close and publication use the SAME existing poll.
                    self.assertTrue(publications)
                    self.assertFalse(publications[0]['original_root_terminal'])
                    self.assertIsNone(publications[0]['original_root_exitcode'])
                    saved = json.loads(owner._record_path.read_bytes())
                    if fault == 'success':
                        self.assertTrue(saved['original_root_terminal'])
                        self.assertEqual(saved['original_root_exitcode'], 0)
                        self.assertTrue(saved['eligible'])
                        native.close_handle.assert_called_once_with(77)
                    else:
                        self.assertFalse(any(value['original_root_terminal'] for value in publications))
                        self.assertIsNone(saved['original_root_exitcode'])
                        if fault == 'record-sha-at-close':
                            # The real seal was persisted before this invalid-origin
                            # mutation. The unchanged validator refuses the later
                            # uncertain save, so the last valid capsule stays exact.
                            self.assertEqual(len(sealed_before_fault), 1)
                            self.assertEqual(owner._record_path.read_bytes(), sealed_before_fault[0])
                            self.assertTrue(saved['sealed'])
                            self.assertTrue(saved['eligible'])
                        elif fault != 'live':
                            self.assertFalse(saved['eligible'])
                        if fault in ('live', 'nonzero', 'bool-zero', 'poll-error',
                                'wrong-handle', 'root-replaced', 'root-drift', 'launch-drift',
                                'missing-initial', 'missing-at-poll', 'handles-replaced',
                                'tid-drift', 'profile-drift', 'job-missing-initial',
                                'job-handle-at-poll', 'job-missing-at-poll',
                                'record-path-at-poll', 'generation-at-poll'):
                            native.close_handle.assert_not_called()
                    for name in ('image', 'birth', 'process', 'wait_zero'):
                        getattr(native, name).assert_not_called()
                    native.close.assert_called_once_with(last=owner.job)
                    self.assertEqual(fixture.protected(), protected)
                finally:
                    if owner is not None and not owner._closed:
                        owner.close()
                    cap.close()

        # Cross-record zero facts must cover the same full root, including a
        # later handoff occurrence. Runtime wait, HTTP, protected state and
        # final job-zero proof remain mandatory even when no browser is reopened.
        root_fields = ('pid', 'tid', 'created', 'image', 'image_sha256',
            'argv_sha256', 'browser_profile_sha256')
        stop_cases = [(fault, field, False) for fault, field in (
            [(None, None), ('live-job', None), ('missing-proof', None),
             ('unsealed', None), ('nonzero', None), ('bool-zero', None),
             ('foreign-record', None)] + [('different-root', field) for field in root_fields])]
        stop_cases += [('later-witness', None, reverse) for reverse in (False, True)]
        stop_cases += [('witness-conflict', field, reverse)
            for field in ('tid', 'image_sha256') for reverse in (False, True)]
        for fault, changed_field, reverse_rows in stop_cases:
            with self.subTest(terminal_handoff=fault, root_field=changed_field,
                    reverse_rows=reverse_rows), \
                    tempfile.TemporaryDirectory(prefix='ss-terminal-handoff-') as temporary, \
                    InstalledFixture(Path(temporary) / 'installed') as fixture, updater_adapters(fixture):
                cap = update.acquire_startup(fixture.startup())
                try:
                    update.begin_admission(cap)
                    protected = fixture.protected()
                    record = runtime_fixture(fixture)
                    runtime_raw = canonical(record)
                    runtime_path = update._runtime_path(cap.installation)
                    runtime_path.write_bytes(runtime_raw)
                    intent, intent_raw, unused = transaction_fixture(fixture, cap,
                        next_release(fixture.origin), stop_runtime_raw=runtime_raw)
                    current = json.loads(cap._control_raw)
                    update._cas_control(cap, cap._control_raw, dict(current,
                        revision=current['revision'] + 1, phase='STOPPING',
                        transaction_id=intent['transaction_id'],
                        candidate_release=intent['candidate_release'],
                        previous_release=current['current_release']))
                    before = browser_fixture(fixture, record, sealed=True)
                    auxiliary = copy.deepcopy(before)
                    auxiliary['root'].update(pid=233, tid=234, created=FILETIME_FIXTURE + 1)
                    auxiliary.update(launch_pid=233, launch_tid=234,
                        launch_created=FILETIME_FIXTURE + 1)
                    auxiliary['handoff_root'] = copy.deepcopy(before['root'])
                    witness = None
                    if fault in ('later-witness', 'witness-conflict'):
                        witness = copy.deepcopy(before)
                        before.update(original_root_terminal=False, original_root_exitcode=None)
                        if fault == 'witness-conflict':
                            if changed_field == 'tid':
                                witness['root']['tid'] += 1
                                witness['launch_tid'] = witness['root']['tid']
                            else:
                                witness['root'][changed_field] = '8' * 64
                    if fault == 'missing-proof':
                        before.update(original_root_terminal=False, original_root_exitcode=None)
                    elif fault == 'unsealed':
                        before['sealed'] = False
                    elif fault == 'nonzero':
                        before['original_root_exitcode'] = 7
                    elif fault == 'bool-zero':
                        before['original_root_exitcode'] = False
                    elif fault == 'foreign-record':
                        auxiliary['original_record_sha256'] = '0' * 64
                    elif fault == 'different-root':
                        root = auxiliary['handoff_root']
                        if changed_field in ('pid', 'tid', 'created'):
                            root[changed_field] += 1
                        elif changed_field == 'image':
                            root[changed_field] = str(fixture.root / 'other-inert-browser.exe')
                        else:
                            root[changed_field] = '8' * 64
                    browser_path = update._browser_path(fixture.profile)
                    browser_path.write_bytes(canonical(before))
                    owned_rows = [auxiliary] if witness is None else [auxiliary, witness]
                    if reverse_rows:
                        owned_rows.reverse()
                    for index, row in enumerate(owned_rows):
                        update._browser_aux_path(fixture.profile, record['instance'], index).write_bytes(canonical(row))
                    http_calls = []

                    def original_process(pid, image, created=None):
                        if pid != record['pid']:
                            raise update.NativeUpdateError('NU_PROCESS')
                        self.assertEqual(image, cap.installation.program)
                        self.assertIsNone(created)
                        return 101

                    native = SimpleNamespace(process=Mock(side_effect=original_process),
                        exitcode=Mock(return_value=None), open_job=Mock(return_value=88),
                        in_job=Mock(), close_handle=Mock(), wait_zero=Mock(),
                        job_active=Mock(return_value=1 if fault == 'live-job' else 0))

                    def stop_reply(actual, path, *, stop=False):
                        self.assertEqual(actual, record)
                        http_calls.append((path, stop))
                        if not stop:
                            return {key: record[key] for key in ('instance', 'version', 'build')} | {'stopping': False}
                        self.assertEqual(path, '/api/shutdown')
                        runtime_path.unlink()
                        after = dict(before, revision=before['revision'] + 1,
                            original_root_terminal=True, original_root_exitcode=0)
                        after_raw = canonical(after)
                        browser_path.write_bytes(after_raw)
                        rows = update._browser_auxiliaries(fixture.origin, after)
                        control = json.loads(cap._control_raw)
                        proof = {'format': update.QUIESCENCE_FORMAT,
                            'original_record_sha256': digest(fixture.origin.record_raw),
                            'release_generation': after['release_generation'],
                            'runtime_instance': record['instance'], 'runtime_sha256': digest(runtime_raw),
                            'job_name': after['job_name'], 'job_policy': update.JOB_POLICY,
                            'primary_sha256': digest(after_raw),
                            'primary_b64': base64.b64encode(after_raw).decode('ascii'),
                            'auxiliaries': [{'index': row[0], 'sha256': digest(row[3])} for row in rows],
                            'fence': update._fence_value(fixture.origin, control, cap._control_raw,
                                'UPDATER_PENDING_PHASE', record['instance'], digest(runtime_raw)),
                            'job_active_count': 0,
                            'terminals': [update._terminal_fact(root)
                                for root in update._expected_roots(after, rows)]}
                        update._quiescence_path(fixture.profile, record['instance']).write_bytes(canonical(proof))
                        return {'status': 'stopping'}

                    with patch.object(update, '_runtime_http', side_effect=stop_reply), \
                            patch.object(update.time, 'monotonic', side_effect=[0, 1]), \
                            patch.object(update.time, 'sleep') as sleep:
                        if fault in (None, 'later-witness'):
                            self.assertIsNone(update._stop_owned(cap, native))
                        else:
                            conflict = fault == 'witness-conflict' or (
                                fault == 'different-root' and changed_field not in ('pid', 'created'))
                            self.assert_code('NU_PROCESS' if fault == 'missing-proof' or (
                                fault == 'different-root' and not conflict) else 'NU_BROWSER',
                                lambda: update._stop_owned(cap, native))
                    if fault in (None, 'live-job', 'later-witness'):
                        native.process.assert_called_once_with(record['pid'], cap.installation.program)
                        native.exitcode.assert_called_once_with(101)
                        native.wait_zero.assert_called_once_with(101, 119)
                        native.job_active.assert_called_once_with(88)
                        self.assertEqual(http_calls, [('/api/runtime', False), ('/api/shutdown', True)])
                        self.assertFalse(runtime_path.exists())
                    else:
                        self.assertEqual(http_calls, [])
                        native.wait_zero.assert_not_called()
                        native.job_active.assert_not_called()
                        self.assertTrue(runtime_path.exists())
                        if fault == 'missing-proof' or (
                                fault == 'different-root' and changed_field in ('pid', 'created')):
                            self.assertEqual(native.process.call_count, 2)
                        else:
                            native.process.assert_called_once_with(record['pid'], cap.installation.program)
                    native.in_job.assert_not_called()
                    native.close_handle.assert_not_called()
                    sleep.assert_not_called()
                    self.assertEqual(fixture.protected(), protected)
                    self.assertEqual(json.loads(cap._control_raw)['release_generation'], 1)
                finally:
                    cap.close()


        # R24 labels only the two existing stop-owned IMAGE call locations.
        # Existing internal code/observation, predicates and reads remain exact.
        expected_contexts = {
            'STOP_RUNTIME_REOPEN': 'The workspace runtime program could not be verified before the stop request.',
            'STOP_BROWSER_ROOT_REOPEN': 'The workspace browser program could not be verified before the stop request.',
        }
        self.assertEqual(dict(update.PROCESS_IMAGE_CONTEXT_MESSAGES), expected_contexts)
        self.assertEqual(len(set(expected_contexts.values())), 2)
        self.assertFalse(set(expected_contexts.values()) & set(expected_observations.values()))
        self.assertFalse(set(expected_contexts.values()) & set(update.MESSAGES.values()))
        with self.assertRaises(TypeError):
            update.PROCESS_IMAGE_CONTEXT_MESSAGES['UNKNOWN'] = 'not admitted'
        for context, text in expected_contexts.items():
            error = update.NativeUpdateError('NU_PROCESS')
            error._process_observation = 'IMAGE'
            error.secondary_codes = ('NU_PROCESS',)
            self.assertIsNone(update._tag_stop_image_context(error, context))
            self.assertEqual(error.code, 'NU_PROCESS')
            self.assertEqual(error._process_observation, 'IMAGE')
            self.assertEqual(error.secondary_codes, ('NU_PROCESS',))
            self.assertEqual(str(error), 'NU_PROCESS')
            self.assertEqual(update.safe_message(error), text)
        for context in (None, True, 1, 'UNKNOWN', HostileValue(),
                HostileString('STOP_RUNTIME_REOPEN')):
            error = update.NativeUpdateError('NU_PROCESS')
            error._process_observation = 'IMAGE'
            self.assertIsNone(update._tag_stop_image_context(error, context))
            self.assertNotIn('_process_image_context', vars(error))
            error._process_image_context = context
            self.assertEqual(update.safe_message(error), expected_observations['IMAGE'])
        for label in ('BIRTH', 'IDENTITY', 'UNKNOWN', HostileValue(), HostileString('IMAGE')):
            error = update.NativeUpdateError('NU_PROCESS')
            error._process_observation = label
            self.assertIsNone(update._tag_stop_image_context(error, 'STOP_RUNTIME_REOPEN'))
            self.assertNotIn('_process_image_context', vars(error))
            error._process_image_context = 'STOP_RUNTIME_REOPEN'
            expected = expected_observations.get(label, update.MESSAGES['NU_PROCESS']) if type(label) is str else update.MESSAGES['NU_PROCESS']
            self.assertEqual(update.safe_message(error), expected)
        for code, text in update.MESSAGES.items():
            if code != 'NU_PROCESS':
                error = update.NativeUpdateError(code)
                error._process_observation = 'IMAGE'
                self.assertIsNone(update._tag_stop_image_context(error, 'STOP_RUNTIME_REOPEN'))
                self.assertNotIn('_process_image_context', vars(error))
                error._process_image_context = 'STOP_RUNTIME_REOPEN'
                self.assertEqual(update.safe_message(error), text)
        for code in (None, True, 1, HostileValue(), HostileString('NU_PROCESS')):
            error = update.NativeUpdateError('NU_PROCESS')
            error.code, error._process_observation = code, 'IMAGE'
            self.assertIsNone(update._tag_stop_image_context(error, 'STOP_RUNTIME_REOPEN'))
            self.assertNotIn('_process_image_context', vars(error))
            self.assertEqual(update.safe_message(error), update.MESSAGES['NU_INTERNAL'])
        for hostile_type in (HostileError, HostileUnexpected):
            error = RuntimeError.__new__(hostile_type)
            self.assertIsNone(update._tag_stop_image_context(error, 'STOP_RUNTIME_REOPEN'))
            self.assertEqual(update.safe_message(error), update.MESSAGES['NU_INTERNAL'])
        generic_ops = owned_ops()
        generic_ops.k.QueryFullProcessImageNameW.side_effect = None
        generic_ops.k.QueryFullProcessImageNameW.return_value = False
        generic = observation('IMAGE', lambda: generic_ops.image(77))
        self.assertNotIn('_process_image_context', vars(generic))
        generic_ops.k.QueryFullProcessImageNameW.assert_called_once()

        # Actual _stop_owned plus real NativeOps.process/image, with only inert
        # SDK adapters. The selected failure prevents HTTP/input/wait effects.
        real_faults = ('IMAGE', 'BIRTH', 'IDENTITY', 'OS_ERROR')
        faults = real_faults + ('OTHER_CODE', 'UNKNOWN_OBSERVATION',
            'HOSTILE_OBSERVATION', 'HOSTILE_CODE', 'SUBCLASS', 'UNEXPECTED')
        for context in expected_contexts:
            for fault in faults:
                native = owned_ops()  # Capture the real class before updater_adapters.
                with self.subTest(stop_image_context=context, fault=fault), \
                        tempfile.TemporaryDirectory(prefix='ss-stop-image-context-') as temporary, \
                        InstalledFixture(Path(temporary) / 'installed') as fixture, updater_adapters(fixture):
                    cap = update.acquire_startup(fixture.startup())
                    try:
                        update.begin_admission(cap)
                        record = runtime_fixture(fixture)
                        runtime_raw = canonical(record)
                        runtime_path = update._runtime_path(cap.installation)
                        runtime_path.write_bytes(runtime_raw)
                        intent, unused_raw, unused_root = transaction_fixture(fixture, cap,
                            next_release(fixture.origin), stop_runtime_raw=runtime_raw)
                        current = json.loads(cap._control_raw)
                        update._cas_control(cap, cap._control_raw, dict(current,
                            revision=current['revision'] + 1, phase='STOPPING',
                            transaction_id=intent['transaction_id'],
                            candidate_release=intent['candidate_release'],
                            previous_release=current['current_release']))
                        before = browser_fixture(fixture, record, sealed=False)
                        browser_path = update._browser_path(fixture.profile)
                        browser_raw = canonical(before)
                        browser_path.write_bytes(browser_raw)
                        protected = fixture.protected()
                        browser_location = context == 'STOP_BROWSER_ROOT_REOPEN'
                        target = 202 if browser_location else 101
                        prefix = int(browser_location)
                        pid_by_handle = {101: record['pid'], 202: before['root']['pid']}
                        image_by_handle = {101: str(cap.installation.program),
                            202: before['root']['image']}

                        def open_original(rights, inherit, pid):
                            self.assertEqual((rights, inherit), (0x00101000, False))
                            self.assertIn(pid, pid_by_handle.values())
                            return 101 if pid == record['pid'] else 202

                        def original_times(handle, created, exited, kernel, user):
                            if handle == target and fault == 'BIRTH':
                                return False
                            created.dwHighDateTime = FILETIME_FIXTURE >> 32
                            created.dwLowDateTime = FILETIME_FIXTURE & 0xffffffff
                            return True

                        def original_pid(handle):
                            value = pid_by_handle[handle]
                            return value + 1 if handle == target and fault == 'IDENTITY' else value

                        def original_image(handle, flags, buffer, size):
                            self.assertEqual(flags, 0)
                            if handle == target and fault == 'OS_ERROR':
                                raise OSError('FICTIONAL_PRIVATE_IMAGE_ERROR')
                            if handle == target and fault == 'IMAGE':
                                return False
                            buffer.value = image_by_handle[handle]
                            size.value = len(buffer.value)
                            return True

                        native.k.OpenProcess.side_effect = open_original
                        native.k.GetProcessTimes.side_effect = original_times
                        native.k.GetProcessId.side_effect = original_pid
                        native.k.QueryFullProcessImageNameW.side_effect = original_image
                        native.image = Mock(wraps=native.image)
                        native.close_handle = Mock(wraps=native.close_handle)
                        real_process = native.process
                        injected = None
                        if fault == 'OTHER_CODE':
                            injected = update.NativeUpdateError('NU_BROWSER')
                            injected._process_observation = 'IMAGE'
                        elif fault in ('UNKNOWN_OBSERVATION', 'HOSTILE_OBSERVATION', 'HOSTILE_CODE'):
                            injected = update.NativeUpdateError('NU_PROCESS')
                            injected._process_observation = ('UNKNOWN' if fault == 'UNKNOWN_OBSERVATION'
                                else HostileString('IMAGE') if fault == 'HOSTILE_OBSERVATION' else 'IMAGE')
                            if fault == 'HOSTILE_CODE':
                                injected.code = HostileString('NU_PROCESS')
                        elif fault == 'SUBCLASS':
                            injected = RuntimeError.__new__(HostileError)
                        elif fault == 'UNEXPECTED':
                            injected = RuntimeError.__new__(HostileUnexpected)
                        produced = []

                        def original_process(pid, selected_image, created=None):
                            selected_handle = 101 if pid == record['pid'] else 202
                            try:
                                if selected_handle == target and injected is not None:
                                    raise injected
                                return real_process(pid, selected_image, created)
                            except BaseException as error:
                                produced.append(error)
                                raise

                        native.process = Mock(side_effect=original_process)
                        native.exitcode = Mock(return_value=None)
                        native.open_job = Mock(return_value=88)
                        native.in_job, native.wait_zero, native.job_active = Mock(), Mock(), Mock()
                        with patch.object(update, '_runtime_snapshot', wraps=update._runtime_snapshot) as snapshots, \
                                patch.object(update, '_read_browser', wraps=update._read_browser) as browser_reads, \
                                patch.object(update, '_runtime_http') as http, \
                                patch.object(update.time, 'sleep') as sleep:
                            caught = []
                            try:
                                update._stop_owned(cap, native)
                            except BaseException as stopped_error:
                                caught.append(stopped_error)
                        self.assertEqual(len(caught), 1)
                        error = caught[0]
                        self.assertEqual(len(produced), 1)
                        self.assertIs(error, produced[0])  # Original error is re-raised unchanged.
                        if injected is not None:
                            self.assertIs(error, injected)
                        if fault == 'IMAGE':
                            self.assertIs(type(error), update.NativeUpdateError)
                            self.assertEqual(error.code, 'NU_PROCESS')
                            self.assertEqual(error._process_observation, 'IMAGE')
                            self.assertEqual(error._process_image_context, context)
                            self.assertEqual(error.secondary_codes, ())
                            self.assertEqual(str(error), 'NU_PROCESS')
                            self.assertEqual(update.safe_message(error), expected_contexts[context])
                        else:
                            if type(error) is update.NativeUpdateError:
                                self.assertNotIn('_process_image_context', vars(error))
                            expected = (expected_observations[fault] if fault in ('BIRTH', 'IDENTITY')
                                else update.MESSAGES['NU_BROWSER'] if fault == 'OTHER_CODE'
                                else update.MESSAGES['NU_PROCESS'] if fault in
                                    ('UNKNOWN_OBSERVATION', 'HOSTILE_OBSERVATION')
                                else update.MESSAGES['NU_INTERNAL'])
                            self.assertEqual(update.safe_message(error), expected)
                        self.assertNotIn('FICTIONAL_PRIVATE', update.safe_message(error))
                        snapshots.assert_called_once_with(cap.installation)
                        self.assertEqual(browser_reads.call_count, prefix)
                        self.assertEqual(native.process.call_count, 1 + prefix)
                        self.assertEqual(native.process.call_args_list[0].args,
                            (record['pid'], cap.installation.program))
                        if browser_location:
                            self.assertEqual(native.process.call_args_list[1].args,
                                (before['root']['pid'], Path(before['root']['image']), before['root']['created']))
                            native.exitcode.assert_called_once_with(101)
                            native.open_job.assert_called_once_with(before['job_name'])
                        else:
                            native.exitcode.assert_not_called()
                            native.open_job.assert_not_called()
                        target_native = int(fault in real_faults)
                        self.assertEqual(native.k.OpenProcess.call_count, prefix + target_native)
                        self.assertEqual(native.k.GetProcessTimes.call_count, prefix + target_native)
                        self.assertEqual(native.k.GetProcessId.call_count,
                            prefix + int(fault in real_faults and fault != 'BIRTH'))
                        expected_images = prefix + int(fault in ('IMAGE', 'OS_ERROR'))
                        self.assertEqual(native.image.call_count, expected_images)
                        self.assertEqual(native.k.QueryFullProcessImageNameW.call_count, expected_images)
                        self.assertEqual(native.close_handle.call_count, target_native)
                        self.assertEqual(native.k.CloseHandle.call_count, target_native)
                        self.assertEqual(native.handles, {101} if browser_location else set())
                        for observer in (http, sleep, native.in_job, native.wait_zero,
                                native.job_active, native.k.WaitForSingleObject,
                                native.k.GetExitCodeProcess):
                            observer.assert_not_called()
                        self.assertEqual(runtime_path.read_bytes(), runtime_raw)
                        self.assertEqual(browser_path.read_bytes(), browser_raw)
                        self.assertEqual(fixture.protected(), protected)
                        self.assertEqual(json.loads(cap._control_raw)['release_generation'], 1)
                    finally:
                        cap.close()
