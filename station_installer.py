"""Native, per-user, fresh-workspace installer for a verified distribution.

Importing this module performs no installation, GUI or Windows API call. The
windowed executable calls run_install_wizard before importing the application.
Existing installations are never adopted, upgraded, migrated or removed here.
"""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import secrets
import socket
import stat
import subprocess
import sys
import threading
from types import MappingProxyType
import uuid


TITLE = 'Stock & Sleeve'
RECORD_NAME = 'native-install.json'
RECORD_SCHEMA = 2
LAUNCHER_KIND = 'direct-exe-v2'
ENTRY_FORMAT = 'stock-and-sleeve.native-install-entry.v1'
ENTRY_KEYS = frozenset(('format', 'entry_mode', 'build_id',
                       'program_manifest_sha256', 'record_schema', 'launcher_kind'))
PACKAGE_KEYS = frozenset(('schema', 'kind', 'version', 'build_id'))
PACKAGE_PROFILES = frozenset(((1, 'shared-pilot'), (2, 'shared-native')))
RECORD_KEYS = frozenset(('schema', 'launcher_kind', 'transaction_id', 'tag',
    'workspace_label', 'version', 'build_id', 'program', 'profile', 'port',
    'package_metadata_sha256', 'program_manifest_sha256', 'shortcuts'))
MAX_FILES = 4096
MAX_PROGRAM_BYTES = 2 * 1024 * 1024 * 1024
MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_METADATA = 2 * 1024 * 1024
VERSION = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9-]+)?\Z')
HASH = re.compile(r'[a-f0-9]{64}\Z')
TRANSACTION = re.compile(r'[a-f0-9]{32}\Z')
STAGES = frozenset(('VERIFICATION', 'COPYING', 'INITIALIZING', 'SHORTCUTS',
                    'COMMITTING', 'COMPLETE', 'FAILED'))
CHILD_KEYS = frozenset(('started', 'pid', 'waited', 'returncode', 'timed_out', 'terminated'))
RECEIPT_KEYS = frozenset(('format', 'schema', 'transaction_id', 'successful', 'stage',
    'code', 'build_id', 'initializer', 'rollback', 'profile_path_state',
    'program_path_state', 'update_supported', 'installation_record_sha256'))
FORBIDDEN_PARTS = frozenset(('.git', '.venv', '__pycache__', 'station_data',
    'outputs', 'backups', 'profiles', 'profile', 'merchant', 'merchant_data',
    'merchant-data', 'merchantdata', 'cloud.session', 'cloud.pending',
    'cloud.intake', 'cloud.receiving', 'square.secret', 'vault.key',
    'roca_settings.json', 'installed_release.json', 'runtime.json', 'runtime.lock'))
FORBIDDEN_SUFFIXES = frozenset(('.db', '.sqlite', '.sqlite3', '.csv', '.log',
    '.secret', '.key', '.token', '.pfx', '.p12', '.pdf', '.zpl'))
PROGRAM_JSON = frozenset(('_internal/desktop_build.json', '_internal/product_brand.json',
    '_internal/roca_edition.json', '_internal/third_party_notices/source-manifest.json',
    '_internal/cryptography-50.0.2.dist-info/sboms/sbom.json',
    '_internal/cryptography-50.0.2.dist-info/sboms/cryptography-rust.cyclonedx.json'))
MESSAGES = {
    'INSTALL_SOURCE_INVALID': 'Open the setup from the complete extracted download.',
    'INSTALL_MARKER_INVALID': 'This download is not a verified native installation package.',
    'INSTALL_PAYLOAD_INVALID': 'The program files did not match this download. Extract it again.',
    'INSTALL_METADATA_INVALID': 'The package information could not be verified.',
    'INSTALL_PATH_INVALID': 'The Windows installation folders could not be used safely.',
    'INSTALL_PATH_LIMIT': 'The installation path is longer than this build supports.',
    'INSTALL_MODE_UNSUPPORTED': 'This installer creates a separate new workspace. Updates and migration are not available yet.',
    'INSTALL_CONSENT_REQUIRED': 'Confirm that you want a separate new workspace before installing.',
    'INSTALL_LABEL_INVALID': 'Choose a workspace name without Windows path characters or %.',
    'INSTALL_DESTINATION_EXISTS': 'This installation name already exists. Existing work was kept.',
    'INSTALL_COPY_FAILED': 'The program could not be copied. Existing work was kept.',
    'INSTALL_PORT_UNAVAILABLE': 'An unused local connection could not be reserved. No other app was stopped.',
    'INSTALL_INITIALIZER_FAILED': 'The new workspace could not be initialized. Its partial files were kept.',
    'INSTALL_INITIALIZER_TIMEOUT': 'New workspace initialization took too long. Its partial files were kept.',
    'INSTALL_INITIALIZER_STOP_UNKNOWN': 'Initialization did not finish or confirm it stopped. Its files were kept.',
    'INSTALL_INITIALIZER_ACK_INVALID': 'The installed program did not confirm this exact new workspace.',
    'INSTALL_LINK_FAILED': 'The Windows shortcuts could not be completed.',
    'INSTALL_RECORD_INVALID': 'This installation record does not match this program and workspace.',
    'INSTALL_NOT_COMMITTED': 'This workspace has not been confirmed by setup. Wait for setup to finish before opening the shortcut.',
    'INSTALL_SETUP_FAILED': 'Setup reported an incomplete installation. Its files were kept for recovery.',
    'INSTALL_UNEXPECTED': 'Installation could not finish. Existing work was kept.',
    'INSTALL_WINDOWS_REQUIRED': 'This installation mode requires Windows.',
    'INSTALL_COMPILED_REQUIRED': 'Use the complete compiled Windows download to install.',
}


class InstallerError(RuntimeError):
    def __init__(self, code):
        self.code = code if code in MESSAGES else 'INSTALL_UNEXPECTED'
        super().__init__(self.code)


def safe_message(error):
    """Fixed consumer copy; callers must not display arbitrary exception text."""
    return MESSAGES[error.code] if isinstance(error, InstallerError) else MESSAGES['INSTALL_UNEXPECTED']


@dataclass(frozen=True)
class VerifiedDistribution:
    root: Path
    program_root: Path
    executable: Path
    version: str
    build_id: str
    hashes: object
    package_raw: bytes
    manifest_raw: bytes
    marker_raw: bytes


@dataclass(frozen=True)
class ValidatedInstall:
    record_path: Path
    program: Path
    profile: Path
    port: int
    build_id: str
    tag: str
    workspace_label: str

    @property
    def environment(self):
        return {'ROCA_DATA_HOME': str(self.profile), 'ROCA_STATION_PORT': str(self.port)}


@dataclass(frozen=True)
class ValidatedOrigin:
    """Immutable original installation evidence; not active-image authority."""
    installation: ValidatedInstall
    record_raw: bytes
    receipt_raw: bytes
    package_raw: bytes
    manifest_raw: bytes

    @property
    def record(self):
        value = _record_shape(_object(self.record_raw, 16384))
        value['shortcuts'] = tuple(MappingProxyType(dict(row)) for row in value['shortcuts'])
        return MappingProxyType(value)

    @property
    def shortcuts(self):
        return self.record['shortcuts']

    @property
    def record_sha256(self):
        return _digest_bytes(self.record_raw)


@dataclass(frozen=True)
class InstallOutcome:
    record_path: Path
    receipt_path: Path
    workspace_label: str


def _fail(code):
    raise InstallerError(code)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _fail('INSTALL_METADATA_INVALID')
        result[key] = value
    return result


def _object(raw, limit=MAX_METADATA):
    if type(raw) is not bytes or not 0 < len(raw) <= limit:
        _fail('INSTALL_METADATA_INVALID')
    try:
        result = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique,
            parse_constant=lambda _: _fail('INSTALL_METADATA_INVALID'))
    except (ValueError, UnicodeError, RecursionError):
        _fail('INSTALL_METADATA_INVALID')
    if type(result) is not dict:
        _fail('INSTALL_METADATA_INVALID')
    return result


def _encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'),
                       ensure_ascii=True, allow_nan=False) + '\n').encode('ascii')


def _digest_bytes(raw):
    return hashlib.sha256(raw).hexdigest()


def _relative(name, *, payload=True):
    if (type(name) is not str or not name or len(name) > 512 or '\\' in name
            or ':' in name or PurePosixPath(name).as_posix() != name
            or PurePosixPath(name).is_absolute()):
        _fail('INSTALL_PAYLOAD_INVALID')
    for part in name.split('/'):
        if (not part or part in ('.', '..') or part.endswith(('.', ' '))
                or re.search(r'[\x00-\x1f\x7f<>"|?*]', part)
                or re.fullmatch(r'(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])(?:\..*)?', part, re.I)):
            _fail('INSTALL_PAYLOAD_INVALID')
        if payload and (part.casefold() in FORBIDDEN_PARTS
                or re.match(r'^(?:\.env(?:$|\.)|testprofile-|merchant[-_])', part, re.I)):
            _fail('INSTALL_PAYLOAD_INVALID')
    if payload:
        suffix = PurePosixPath(name).suffix.casefold()
        if suffix in FORBIDDEN_SUFFIXES or (suffix == '.pem' and name != '_internal/certifi/cacert.pem'):
            _fail('INSTALL_PAYLOAD_INVALID')
        if suffix == '.json' and name not in PROGRAM_JSON:
            _fail('INSTALL_PAYLOAD_INVALID')
    return name


def _normal(path, *, directory=None):
    info = path.lstat()
    tag = getattr(info, 'st_reparse_tag', 0)
    # Local OneDrive placeholders are not name-surrogate links. Unknown
    # reparse types remain refused; this is not an adversarial path-race fence.
    cloud = tag & 0xFFFF0FFF == 0x9000001A
    if (path.is_symlink() or getattr(path, 'is_junction', lambda: False)()
            or tag & 0x20000000 or (tag and not cloud)
            or (getattr(info, 'st_file_attributes', 0) & 0x400 and not cloud)):
        _fail('INSTALL_PATH_INVALID')
    if directory is True and not stat.S_ISDIR(info.st_mode):
        _fail('INSTALL_PATH_INVALID')
    if directory is False and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
        _fail('INSTALL_PATH_INVALID')
    return info


def _absolute(path):
    try:
        value = os.fspath(path)
    except TypeError:
        _fail('INSTALL_PATH_INVALID')
    win = PureWindowsPath(value)
    if (type(value) is not str or value != value.strip() or not win.is_absolute()
            or not re.fullmatch(r'[A-Za-z]:', win.drive)
            or any(p in ('.', '..') for p in value.replace('\\', '/').split('/'))
            or any(ord(c) < 32 for c in value)):
        _fail('INSTALL_PATH_INVALID')
    for part in win.parts[1:]:
        _relative(part, payload=False)
    return Path(value)


def _ancestors(path, *, leaf=True):
    for parent in reversed(path.parents):
        _normal(parent, directory=True)
    if leaf:
        _normal(path)


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _file_views_match(before, opened, finished, after):
    # CPython Windows path stat adds suffix execute bits and exposes birthtime
    # as ctime; descriptor stat has attribute mode and metadata ChangeTime.
    # Preserve every original field within each API, never normalize an ID.
    try:
        if (not all(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    for info in (before, opened, finished, after))
                or _stamp(before) != _stamp(after)
                or _stamp(opened) != _stamp(finished)):
            return False
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size',
                  'st_mtime_ns', 'st_ctime_ns')
        if os.name == 'nt':
            fields = ('st_dev', 'st_ino', 'st_nlink', 'st_size',
                      'st_mtime_ns', 'st_birthtime_ns')
        return all(getattr(before, field) == getattr(info, field)
                   for field in fields for info in (opened, finished, after))
    except (AttributeError, TypeError, ValueError):
        return False


def _read(path, limit):
    _ancestors(path)
    before = _normal(path, directory=False)
    if not 0 < before.st_size <= limit:
        _fail('INSTALL_METADATA_INVALID')
    with path.open('rb') as stream:
        opened = os.fstat(stream.fileno())
        if not _file_views_match(before, opened, opened, before):
            _fail('INSTALL_PATH_INVALID')
        raw = stream.read(limit + 1)
        finished = os.fstat(stream.fileno())
    if len(raw) != before.st_size or not _file_views_match(before, opened, finished, _normal(path, directory=False)):
        _fail('INSTALL_PATH_INVALID')
    return raw


def _hash_file(path):
    before = _normal(path, directory=False)
    if not 0 <= before.st_size <= MAX_FILE_BYTES:
        _fail('INSTALL_PAYLOAD_INVALID')
    hashed = hashlib.sha256()
    total = 0
    with path.open('rb') as stream:
        opened = os.fstat(stream.fileno())
        if not _file_views_match(before, opened, opened, before):
            _fail('INSTALL_PATH_INVALID')
        while chunk := stream.read(1024 * 1024):
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                _fail('INSTALL_PAYLOAD_INVALID')
            hashed.update(chunk)
        finished = os.fstat(stream.fileno())
    if total != before.st_size or not _file_views_match(before, opened, finished, _normal(path, directory=False)):
        _fail('INSTALL_PATH_INVALID')
    return hashed.hexdigest(), total


def _manifest(raw):
    result = _object(raw)
    if not 1 <= len(result) <= MAX_FILES:
        _fail('INSTALL_METADATA_INVALID')
    folded = set()
    for name, hashed in result.items():
        _relative(name)
        if (name != 'StockAndSleeve.exe' and not name.startswith('_internal/')):
            _fail('INSTALL_PAYLOAD_INVALID')
        if name.casefold() in folded or type(hashed) is not str or HASH.fullmatch(hashed) is None:
            _fail('INSTALL_METADATA_INVALID')
        folded.add(name.casefold())
    if not {'StockAndSleeve.exe', '_internal/desktop_build.json', '_internal/assets/stock-and-sleeve.ico'} <= set(result):
        _fail('INSTALL_PAYLOAD_INVALID')
    return result


def _package(raw):
    value = _object(raw, 4096)
    if (set(value) != PACKAGE_KEYS or type(value['schema']) is not int or type(value['kind']) is not str
            or (value['schema'], value['kind']) not in PACKAGE_PROFILES
            or type(value['version']) is not str or VERSION.fullmatch(value['version']) is None
            or len(value['version']) > 40 or type(value['build_id']) is not str
            or HASH.fullmatch(value['build_id']) is None):
        _fail('INSTALL_METADATA_INVALID')
    return value


def _entry(raw, package, manifest_raw):
    value = _object(raw, 4096)
    expected = {'format': ENTRY_FORMAT, 'entry_mode': 'prompt-on-verified-distribution',
        'build_id': package['build_id'], 'program_manifest_sha256': _digest_bytes(manifest_raw),
        'record_schema': RECORD_SCHEMA, 'launcher_kind': LAUNCHER_KIND}
    if (set(value) != ENTRY_KEYS or type(value['record_schema']) is not int or value != expected):
        _fail('INSTALL_MARKER_INVALID')
    return value


def _verify_program(root, hashes, build_id):
    _ancestors(root)
    _normal(root, directory=True)
    found, folded, total, entries = {}, set(), 0, 0
    todo = [root]
    while todo:
        folder = todo.pop()
        _normal(folder, directory=True)
        for path in folder.iterdir():
            entries += 1
            if entries > 8192:
                _fail('INSTALL_PAYLOAD_INVALID')
            name = path.relative_to(root).as_posix()
            _relative(name)
            if name != '_internal' and name != 'StockAndSleeve.exe' and not name.startswith('_internal/'):
                _fail('INSTALL_PAYLOAD_INVALID')
            info = _normal(path)
            if stat.S_ISDIR(info.st_mode):
                todo.append(path)
                continue
            if name not in hashes or name.casefold() in folded:
                _fail('INSTALL_PAYLOAD_INVALID')
            actual, size = _hash_file(path)
            if actual != hashes[name]:
                _fail('INSTALL_PAYLOAD_INVALID')
            total += size
            if total > MAX_PROGRAM_BYTES:
                _fail('INSTALL_PAYLOAD_INVALID')
            found[name] = actual
            folded.add(name.casefold())
    if set(found) != set(hashes):
        _fail('INSTALL_PAYLOAD_INVALID')
    build = _object(_read(root / '_internal/desktop_build.json', MAX_METADATA))
    inputs = build.get('input_sha256')
    if (type(build.get('format_version')) is not int or build['format_version'] != 1
            or build.get('channel') != 'private-pilot' or build.get('build_id') != build_id
            or type(inputs) is not dict or not inputs or len(inputs) > MAX_FILES
            or any(type(k) is not str or type(v) is not str or HASH.fullmatch(v) is None for k, v in inputs.items())
            or _digest_bytes(json.dumps(inputs, sort_keys=True, separators=(',', ':')).encode()) != build_id):
        _fail('INSTALL_METADATA_INVALID')
    return total


def validate_distribution(package_root, *, running_executable):
    """Verify directory consistency, not publisher trust or original ZIP custody."""
    if os.name != 'nt':
        _fail('INSTALL_WINDOWS_REQUIRED')
    if getattr(sys, 'frozen', False) is not True:
        _fail('INSTALL_COMPILED_REQUIRED')
    root = _absolute(package_root)
    executable = _absolute(running_executable)
    _ancestors(root)
    _normal(root, directory=True)
    expected = root / 'StockAndSleeve' / 'StockAndSleeve.exe'
    if executable != expected or executable != _absolute(sys.executable):
        _fail('INSTALL_SOURCE_INVALID')
    package_raw = _read(root / 'package.json', 4096)
    manifest_raw = _read(root / 'ProgramSHA256.json', MAX_METADATA)
    marker_raw = _read(root / 'NativeInstall.json', 4096)
    package, hashes = _package(package_raw), _manifest(manifest_raw)
    _entry(marker_raw, package, manifest_raw)
    _verify_program(expected.parent, hashes, package['build_id'])
    return VerifiedDistribution(root, expected.parent, expected, package['version'],
        package['build_id'], MappingProxyType(hashes), package_raw, manifest_raw, marker_raw)


def _workspace_label(value):
    if (type(value) is not str or value != value.strip() or not 1 <= len(value) <= 40
            or re.search(r'[\x00-\x1f\x7f<>:"/\\|?*%]', value) or value.endswith(('.', ' '))):
        _fail('INSTALL_LABEL_INVALID')
    try:
        value.encode('utf-16-le', 'strict')
        value.encode('utf-8', 'strict')
    except UnicodeError:
        _fail('INSTALL_LABEL_INVALID')
    return value


def _completion_bytes(profile, build_id):
    if type(build_id) is not str or HASH.fullmatch(build_id) is None:
        _fail('INSTALL_INITIALIZER_ACK_INVALID')
    return _encoded({'auth_generation': 0, 'auth_phase': 'SIGNED_OUT', 'auth_state': 'READY',
        'build_id': build_id, 'format': 'stock-and-sleeve:new-pilot-profile-ready:v1',
        'profile_mode': 'hosted', 'protocol_epoch': 1,
        'requested_profile_sha256': _digest_bytes(str(profile).encode('utf-8')),
        'session_present': False, 'store_bound': False, 'version': 1})


def _record_shape(value):
    if (type(value) is not dict or set(value) != RECORD_KEYS or type(value['schema']) is not int
            or value['schema'] != RECORD_SCHEMA or value['launcher_kind'] != LAUNCHER_KIND
            or type(value['transaction_id']) is not str or TRANSACTION.fullmatch(value['transaction_id']) is None
            or type(value['version']) is not str or len(value['version']) > 40 or VERSION.fullmatch(value['version']) is None
            or value['tag'] != value['version'] + '-' + value['transaction_id'][:12]
            or any(type(value[k]) is not str or HASH.fullmatch(value[k]) is None
                   for k in ('build_id', 'package_metadata_sha256', 'program_manifest_sha256'))
            or type(value['port']) is not int or not 1024 <= value['port'] <= 65535 or value['port'] in (8765, 8876)):
        _fail('INSTALL_RECORD_INVALID')
    _workspace_label(value['workspace_label'])
    for key in ('program', 'profile'):
        _absolute(value[key])
    links = value['shortcuts']
    if type(links) is not list or len(links) != 4:
        _fail('INSTALL_RECORD_INVALID')
    pairs, names = set(), set()
    for link in links:
        if (type(link) is not dict or set(link) != {'location', 'mode', 'path'}
                or link['location'] not in ('desktop', 'programs') or link['mode'] not in ('start', 'stop')
                or type(link['path']) is not str):
            _fail('INSTALL_RECORD_INVALID')
        path = _absolute(link['path'])
        pair = (link['location'], link['mode'])
        if pair in pairs or str(path).casefold() in names or path.suffix.casefold() != '.lnk':
            _fail('INSTALL_RECORD_INVALID')
        pairs.add(pair)
        names.add(str(path).casefold())
    return value


def _child_fact_valid(value, *, completed=False):
    if (type(value) is not dict or set(value) != CHILD_KEYS
            or any(type(value[k]) is not bool for k in ('started', 'waited', 'timed_out', 'terminated'))):
        return False
    if not value['started']:
        return bool(not completed and value == {'started': False, 'pid': None, 'waited': False,
                    'returncode': None, 'timed_out': False, 'terminated': False})
    if type(value['pid']) is not int or value['pid'] <= 0:
        return False
    if value['waited']:
        if type(value['returncode']) is not int:
            return False
    elif value['returncode'] is not None:
        return False
    if value['terminated'] and not value['timed_out']:
        return False
    return bool(not completed or value['waited'] and value['returncode'] == 0
                and not value['timed_out'] and not value['terminated'])


def _successful_receipt(raw, record_raw, record):
    value = _object(raw, 8192)
    rollback = value.get('rollback')
    if (set(value) != RECEIPT_KEYS or value['format'] != 'stock-and-sleeve.native-install-receipt.v1'
            or type(value['schema']) is not int or value['schema'] != 1
            or value['successful'] is not True or value['stage'] != 'COMPLETE' or value['code'] is not None
            or value['transaction_id'] != record['transaction_id'] or value['build_id'] != record['build_id']
            or value['installation_record_sha256'] != _digest_bytes(record_raw)
            or not _child_fact_valid(value['initializer'], completed=True)
            or type(rollback) is not dict or set(rollback) != {'attempted', 'complete', 'retained_owned_entries'}
            or rollback['attempted'] is not False or rollback['complete'] is not True
            or type(rollback['retained_owned_entries']) is not int or rollback['retained_owned_entries'] != 0
            or value['profile_path_state'] != 'normal-directory' or value['program_path_state'] != 'normal-directory'
            or value['update_supported'] is not False):
        _fail('INSTALL_RECORD_INVALID')
    return value


def validate_native_origin(record_path):
    """Validate the immutable origin without substituting a current EXE or writing."""
    if os.name != 'nt' or getattr(sys, 'frozen', False) is not True:
        _fail('INSTALL_COMPILED_REQUIRED')
    from station_windows_shell import known_folders
    folders = known_folders()
    record_path = _absolute(record_path)
    profile_base = _absolute(folders.local_app_data) / 'StockAndSleeve' / 'Profiles'
    if record_path.name != RECORD_NAME or record_path.parent.parent != profile_base:
        _fail('INSTALL_RECORD_INVALID')
    try:
        record_raw = _read(record_path, 16384)
    except FileNotFoundError:
        _fail('INSTALL_NOT_COMMITTED')
    value = _record_shape(_object(record_raw, 16384))
    profile = _absolute(folders.local_app_data) / 'StockAndSleeve' / 'Profiles' / value['tag']
    version_root = _absolute(folders.local_app_data) / 'Programs' / 'StockAndSleeve' / value['tag']
    program = version_root / 'StockAndSleeve' / 'StockAndSleeve.exe'
    if (record_path != profile / RECORD_NAME or _absolute(value['program']) != program
            or _absolute(value['profile']) != profile):
        _fail('INSTALL_RECORD_INVALID')
    receipt_root = _absolute(folders.local_app_data) / 'StockAndSleeve' / 'InstallReceipts'
    if (receipt_root / (value['transaction_id'] + '-failure.json')).exists():
        _fail('INSTALL_SETUP_FAILED')
    try:
        receipt_raw = _read(receipt_root / (value['transaction_id'] + '.json'), 8192)
    except FileNotFoundError:
        _fail('INSTALL_NOT_COMMITTED')
    _successful_receipt(receipt_raw, record_raw, value)
    for link in value['shortcuts']:
        folder = _absolute(getattr(folders, link['location']))
        if _absolute(link['path']).parent != folder:
            _fail('INSTALL_RECORD_INVALID')
    package_raw = _read(version_root / 'package.json', 4096)
    manifest_raw = _read(version_root / 'ProgramSHA256.json', MAX_METADATA)
    package = _package(package_raw)
    if (package['build_id'] != value['build_id'] or package['version'] != value['version']
            or _digest_bytes(package_raw) != value['package_metadata_sha256']
            or _digest_bytes(manifest_raw) != value['program_manifest_sha256']):
        _fail('INSTALL_RECORD_INVALID')
    _verify_program(program.parent, _manifest(manifest_raw), value['build_id'])
    _ancestors(profile)
    _normal(profile, directory=True)
    installation = ValidatedInstall(record_path, program, profile, value['port'], value['build_id'],
                                    value['tag'], value['workspace_label'])
    return ValidatedOrigin(installation, record_raw, receipt_raw, package_raw, manifest_raw)

def validate_installed_record(record_path, running_executable):
    """Bind the actual process to the selected release, preserving origin evidence."""
    if os.name != 'nt' or getattr(sys, 'frozen', False) is not True:
        _fail('INSTALL_COMPILED_REQUIRED')
    import station_native_update as native_update
    try:
        startup = native_update.classify_startup(record_path=record_path,
                                                running_executable=running_executable)
        installation = native_update.selected_installation(startup)
    except native_update.NativeUpdateError:
        _fail('INSTALL_RECORD_INVALID')
    if (type(installation) is not ValidatedInstall
            or _absolute(running_executable) != installation.program
            or _absolute(sys.executable) != installation.program):
        _fail('INSTALL_RECORD_INVALID')
    return installation



def _path_budget(path, limit=258):
    if len(str(path).encode('utf-16-le')) // 2 > limit:
        _fail('INSTALL_PATH_LIMIT')


class _OwnedFiles:
    """Only exact new files/directories created by this transaction may roll back."""
    def __init__(self):
        self.files, self.dirs = [], []

    def directory(self, path, *, new=False):
        if path.exists():
            if new:
                _fail('INSTALL_DESTINATION_EXISTS')
            _ancestors(path)
            _normal(path, directory=True)
            return
        if path.parent == path:
            _fail('INSTALL_PATH_INVALID')
        self.directory(path.parent)
        path.mkdir(mode=0o700, exist_ok=False)
        info = _normal(path, directory=True)
        self.dirs.append((path, (info.st_dev, info.st_ino)))

    def write(self, path, raw):
        self.directory(path.parent)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0), 0o600)
        with os.fdopen(descriptor, 'wb') as stream:
            info = os.fstat(stream.fileno())
            row = [path, (info.st_dev, info.st_ino), None]
            self.files.append(row)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        row[2] = _digest_bytes(raw)
        if _hash_file(path)[0] != row[2]:
            _fail('INSTALL_COPY_FAILED')

    def copy(self, source, target, expected):
        self.directory(target.parent)
        before = _normal(source, directory=False)
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0), 0o600)
        hashed, total = hashlib.sha256(), 0
        with os.fdopen(descriptor, 'wb') as output:
            info = os.fstat(output.fileno())
            row = [target, (info.st_dev, info.st_ino), None]
            self.files.append(row)
            with source.open('rb') as original:
                opened = os.fstat(original.fileno())
                if not _file_views_match(before, opened, opened, before):
                    _fail('INSTALL_COPY_FAILED')
                while chunk := original.read(1024 * 1024):
                    total += len(chunk)
                    if total > MAX_FILE_BYTES:
                        _fail('INSTALL_COPY_FAILED')
                    output.write(chunk)
                    hashed.update(chunk)
                finished = os.fstat(original.fileno())
                if not _file_views_match(before, opened, finished, before):
                    _fail('INSTALL_COPY_FAILED')
            output.flush()
            os.fsync(output.fileno())
        if total != before.st_size or hashed.hexdigest() != expected or not _file_views_match(before, opened, finished, _normal(source, directory=False)):
            _fail('INSTALL_COPY_FAILED')
        row[2] = expected
        if _hash_file(target)[0] != expected:
            _fail('INSTALL_COPY_FAILED')

    def remember_native_file(self, path):
        info = _normal(path, directory=False)
        self.files.append([path, (info.st_dev, info.st_ino), _hash_file(path)[0]])

    def publish(self, source, target):
        # Windows rename fails if the destination exists. No replace/unlink of
        # an existing user's link or record is used, including across retries.
        if os.name != 'nt' or target.exists():
            _fail('INSTALL_DESTINATION_EXISTS')
        row = next((r for r in self.files if r[0] == source), None)
        if row is None or row[2] is None or _hash_file(source)[0] != row[2]:
            _fail('INSTALL_PATH_INVALID')
        info = _normal(source, directory=False)
        if (info.st_dev, info.st_ino) != row[1]:
            _fail('INSTALL_PATH_INVALID')
        _ancestors(target.parent)
        os.rename(source, target)
        row[0] = target
        after = _normal(target, directory=False)
        if (after.st_dev, after.st_ino) != row[1] or _hash_file(target)[0] != row[2]:
            _fail('INSTALL_PATH_INVALID')

    def discard(self, path):
        row = next((r for r in self.files if r[0] == path), None)
        if row is None or row[2] is None:
            _fail('INSTALL_PATH_INVALID')
        info = _normal(path, directory=False)
        if (info.st_dev, info.st_ino) != row[1] or _hash_file(path)[0] != row[2]:
            _fail('INSTALL_PATH_INVALID')
        path.unlink()
        self.files.remove(row)

    def rollback(self, *, protected=()):
        retained = 0
        for path, identity, expected in reversed(self.files):
            try:
                if not path.exists():
                    continue
                info = _normal(path, directory=False)
                if expected is None or (info.st_dev, info.st_ino) != identity or _hash_file(path)[0] != expected:
                    retained += 1
                    continue
                path.unlink()
            except (OSError, InstallerError):
                retained += 1
        for path, identity in reversed(self.dirs):
            if any(path == p or path in p.parents for p in protected):
                continue  # A genuine initializer's partial profile is retained.
            try:
                if not path.exists():
                    continue
                info = _normal(path, directory=True)
                if (info.st_dev, info.st_ino) != identity:
                    retained += 1
                    continue
                path.rmdir()  # Only an empty original owned directory.
            except (OSError, InstallerError):
                retained += 1
        return retained


def _folder_paths(folders):
    paths = {key: _absolute(getattr(folders, key)) for key in
             ('profile', 'local_app_data', 'roaming_app_data', 'desktop', 'programs')}
    if any('%' in str(path) for path in paths.values()):
        _fail('INSTALL_PATH_INVALID')
    return paths


def _child_environment(folders, profile, temporary):
    paths = _folder_paths(folders)
    windows = _absolute(os.environ.get('SystemRoot', ''))
    _ancestors(windows)
    _normal(windows, directory=True)
    _normal(windows / 'System32', directory=True)
    # Fresh allowlist: no inherited Python/PyInstaller state, token, URL or
    # application profile is forwarded from the running distribution process.
    return {'SystemRoot': str(windows), 'WINDIR': str(windows),
        'SYSTEMDRIVE': windows.drive, 'PATH': str(windows / 'System32') + ';' + str(windows),
        'USERPROFILE': str(paths['profile']), 'HOMEDRIVE': paths['profile'].drive,
        'HOMEPATH': str(paths['profile'])[len(paths['profile'].drive):],
        'LOCALAPPDATA': str(paths['local_app_data']), 'APPDATA': str(paths['roaming_app_data']),
        'TEMP': str(temporary), 'TMP': str(temporary), 'ROCA_DATA_HOME': str(profile)}


def _shortcut_matches(value, *, target, arguments, working_directory, description):
    return bool(value.target == target and value.arguments == arguments
        and value.working_directory == working_directory and value.icon_path == target
        and type(value.icon_index) is int and value.icon_index == 0
        and value.description == description and type(value.show_command) is int
        and value.show_command == 1)


def _presence(path):
    try:
        _normal(path, directory=True)
        return 'normal-directory'
    except FileNotFoundError:
        return 'absent'
    except (OSError, InstallerError):
        return 'unverified'


class InstallTransaction:
    """Fresh installation only. prepare is worker-safe; publish is main-thread."""
    def __init__(self, bundle, folders, *, workspace_label, consent, mode='new', progress=None):
        if type(consent) is not bool or consent is not True:
            _fail('INSTALL_CONSENT_REQUIRED')
        if mode != 'new':
            _fail('INSTALL_MODE_UNSUPPORTED')
        if type(bundle) is not VerifiedDistribution:
            _fail('INSTALL_SOURCE_INVALID')
        self.bundle, self.folders = bundle, folders
        self.label = _workspace_label(workspace_label)
        self.txid = uuid.uuid4().hex
        self.tag = bundle.version + '-' + self.txid[:12]
        local = _folder_paths(folders)['local_app_data']
        self.data_base = local / 'StockAndSleeve'
        self.profile_base = self.data_base / 'Profiles'
        self.profile = self.profile_base / self.tag
        self.version_root = local / 'Programs' / 'StockAndSleeve' / self.tag
        self.program_root = self.version_root / 'StockAndSleeve'
        self.program = self.program_root / 'StockAndSleeve.exe'
        self.record_path = self.profile / RECORD_NAME
        self.receipt_path = self.data_base / 'InstallReceipts' / (self.txid + '.json')
        self.files = _OwnedFiles()
        self.prepared = self.finished = self.publish_attempted = self.failure_attempted = False
        self.commit_published = False
        self.record_raw = None
        self.child_may_live = False
        self.child = {'started': False, 'pid': None, 'waited': False,
            'returncode': None, 'timed_out': False, 'terminated': False}
        self.process = None
        self.port = None
        self.stage = 'VERIFICATION'
        self.progress = progress

    def _step(self, stage):
        if stage not in STAGES:
            _fail('INSTALL_UNEXPECTED')
        self.stage = stage
        if self.progress is not None:
            try:
                self.progress(stage)
            except Exception:
                pass  # UI metadata never replaces the installation outcome.

    def _reserve_port(self):
        port_root = self.data_base / 'PortReservationsV2'
        self.files.directory(port_root)
        # Old unpublished VBS pilots still own their reservations even when
        # they have no live listener. Do not inspect customer profile contents.
        legacy = self.data_base / 'Pilots' / '.ports'
        if legacy.exists():
            _ancestors(legacy)
            _normal(legacy, directory=True)
        for _ in range(100):
            port = 20000 + secrets.randbelow(40000)
            if (legacy / str(port)).exists():
                continue
            claim = port_root / (str(port) + '.json')
            try:
                self.files.write(claim, _encoded({'format': 'stock-and-sleeve.port-claim.v2',
                    'transaction_id': self.txid, 'port': port}))
            except FileExistsError:
                continue
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                    probe.bind(('127.0.0.1', port))
                return port
            except OSError:
                self.files.discard(claim)
        _fail('INSTALL_PORT_UNAVAILABLE')

    def _verify_copies(self):
        if (_read(self.bundle.root / 'package.json', 4096) != self.bundle.package_raw
                or _read(self.bundle.root / 'ProgramSHA256.json', MAX_METADATA) != self.bundle.manifest_raw
                or _read(self.bundle.root / 'NativeInstall.json', 4096) != self.bundle.marker_raw
                or _read(self.version_root / 'package.json', 4096) != self.bundle.package_raw
                or _read(self.version_root / 'ProgramSHA256.json', MAX_METADATA) != self.bundle.manifest_raw):
            _fail('INSTALL_PAYLOAD_INVALID')
        _verify_program(self.program_root, self.bundle.hashes, self.bundle.build_id)
        _verify_program(self.bundle.program_root, self.bundle.hashes, self.bundle.build_id)

    def _initialize(self, temporary):
        if self.profile.exists():
            _fail('INSTALL_DESTINATION_EXISTS')
        environment = _child_environment(self.folders, self.profile, temporary)
        process = subprocess.Popen([str(self.program), '--initialize-new-pilot-profile'],
            cwd=str(self.program_root), env=environment, shell=False, close_fds=True,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW)
        self.process = process  # Retain the original handle, never rediscover by PID/name.
        self.child.update(started=True, pid=process.pid)
        self.child_may_live = True
        try:
            result = process.wait(timeout=120)
        except subprocess.TimeoutExpired:
            self.child['timed_out'] = True
            try:
                process.terminate()  # Only this original owned initializer handle.
                self.child['terminated'] = True
                result = process.wait(timeout=15)
            except (OSError, subprocess.TimeoutExpired):
                _fail('INSTALL_INITIALIZER_STOP_UNKNOWN')
            self.child.update(waited=True, returncode=result)
            self.child_may_live = False
            _fail('INSTALL_INITIALIZER_TIMEOUT')
        self.child.update(waited=True, returncode=result)
        self.child_may_live = False
        if type(result) is not int or result != 0:
            _fail('INSTALL_INITIALIZER_FAILED')
        if _read(self.profile / 'pilot-provision.json', 4096) != _completion_bytes(self.profile, self.bundle.build_id):
            _fail('INSTALL_INITIALIZER_ACK_INVALID')
        _normal(self.profile, directory=True)

    def prepare(self):
        if os.name != 'nt' or getattr(sys, 'frozen', False) is not True:
            _fail('INSTALL_COMPILED_REQUIRED')
        if self.prepared or self.finished:
            _fail('INSTALL_RECORD_INVALID')
        self._step('VERIFICATION')
        verified = validate_distribution(self.bundle.root, running_executable=self.bundle.executable)
        if (verified.package_raw != self.bundle.package_raw or verified.manifest_raw != self.bundle.manifest_raw
                or verified.marker_raw != self.bundle.marker_raw):
            _fail('INSTALL_SOURCE_INVALID')
        paths = _folder_paths(self.folders)
        for path in paths.values():
            _ancestors(path)
            _normal(path, directory=True)
        _path_budget(self.program)
        for name in verified.hashes:
            _path_budget(self.program_root / name)
        _path_budget(self.record_path)
        self.files.directory(self.version_root, new=True)
        self.files.directory(self.program_root, new=True)
        self.files.directory(self.profile_base)
        if self.profile.exists():
            _fail('INSTALL_DESTINATION_EXISTS')
        self._step('COPYING')
        for name, expected in verified.hashes.items():
            self.files.copy(verified.program_root / name, self.program_root / name, expected)
        self.files.write(self.version_root / 'package.json', verified.package_raw)
        self.files.write(self.version_root / 'ProgramSHA256.json', verified.manifest_raw)
        self._verify_copies()
        self.port = self._reserve_port()
        temporary = self.version_root / '.installer-temp'
        self.files.directory(temporary, new=True)
        self._step('INITIALIZING')
        self._initialize(temporary)
        self.prepared = True
        self._step('SHORTCUTS')

    def _link_path(self, folder, mode):
        base = ('Stop ' if mode == 'stop' else '') + TITLE + ' - ' + self.label
        target = folder / (base + '.lnk')
        if target.exists():
            target = folder / (base + ' (' + self.tag + ').lnk')
        _path_budget(target, 259)
        if target.exists():
            _fail('INSTALL_DESTINATION_EXISTS')
        return target

    def _receipt(self, successful, code, rollback):
        if (type(successful) is not bool or self.stage not in STAGES
                or (code is not None and code not in MESSAGES)
                or (successful and (code is not None or self.stage != 'COMPLETE'))
                or (not successful and (code is None or self.stage != 'FAILED'))
                or not _child_fact_valid(self.child, completed=successful)):
            _fail('INSTALL_RECORD_INVALID')
        report = {'format': 'stock-and-sleeve.native-install-receipt.v1', 'schema': 1,
            'transaction_id': self.txid, 'successful': successful, 'stage': self.stage,
            'code': code, 'build_id': self.bundle.build_id, 'initializer': dict(self.child),
            'rollback': rollback, 'profile_path_state': _presence(self.profile),
            'program_path_state': _presence(self.version_root), 'update_supported': False,
            'installation_record_sha256': _digest_bytes(self.record_raw) if self.record_raw is not None else None}
        raw = _encoded(report)
        if len(raw) > 8192:
            _fail('INSTALL_RECORD_INVALID')
        receipts = _OwnedFiles()
        destination = (self.receipt_path.with_name(self.txid + '-failure.json')
                       if self.commit_published and not successful else self.receipt_path)
        staging = destination.with_name('.' + destination.name + '.stage')
        receipts.write(staging, raw)
        if successful:
            _successful_receipt(raw, self.record_raw, _record_shape(_object(self.record_raw, 16384)))
            # The original receipt remains immutable. Fresh gate/control
            # provisioning must finish before its success is made visible.
            import station_native_update as native_update
            native_update._provision_fresh(self, self.record_raw, raw)
            # Point of no destructive rollback. A user can launch as soon as
            # this complete receipt is atomically visible. Any later failure
            # keeps the program/profile/links and records an adverse sidecar.
            self.commit_published = True
        receipts.publish(staging, destination)
        if _read(destination, 8192) != raw:
            _fail('INSTALL_RECORD_INVALID')

    def failure(self, error):
        if self.finished or self.failure_attempted:
            return
        self.failure_attempted = True
        code = error.code if isinstance(error, InstallerError) else 'INSTALL_UNEXPECTED'
        protected = (self.profile,) if _presence(self.profile) != 'absent' else ()
        preserve = self.child_may_live or self.commit_published
        retained = len(self.files.files) if preserve else self.files.rollback(protected=protected)
        self.stage = 'FAILED'
        try:
            self._receipt(False, code, {'attempted': not preserve,
                'complete': not preserve and retained == 0, 'retained_owned_entries': retained})
        except (OSError, InstallerError):
            pass  # Preserve primary failure and any original partial receipt.

    def publish(self, shell):
        if threading.current_thread() is not threading.main_thread():
            _fail('INSTALL_LINK_FAILED')
        if not self.prepared or self.finished or self.publish_attempted:
            _fail('INSTALL_RECORD_INVALID')
        if (not _child_fact_valid(self.child, completed=True) or self.process is None
                or self.process.pid != self.child['pid'] or type(self.process.returncode) is not int
                or self.process.returncode != 0):
            _fail('INSTALL_INITIALIZER_FAILED')
        self.publish_attempted = True
        links = []
        native_temp = self.version_root / '.installer-links'
        self.files.directory(native_temp, new=True)
        for location in ('desktop', 'programs'):
            folder = _absolute(getattr(self.folders, location))
            self.files.directory(folder)
            for mode in ('start', 'stop'):
                final = self._link_path(folder, mode)
                args = ['--installed-record', str(self.record_path)] + (['--stop'] if mode == 'stop' else [])
                arguments = shell.quote_arguments(args)
                description = TITLE + ' workspace - ' + self.label + (' (stop)' if mode == 'stop' else '')
                temporary = native_temp / (str(len(links) + 1) + '.lnk')
                shell.create_shortcut(temporary, target=self.program, arguments=arguments,
                    working_directory=self.program_root, icon_path=self.program, icon_index=0,
                    description=description, show_command=1)
                self.files.remember_native_file(temporary)
                if not _shortcut_matches(shell.inspect_shortcut(temporary), target=self.program,
                        arguments=arguments, working_directory=self.program_root, description=description):
                    _fail('INSTALL_LINK_FAILED')
                # Native Save stays in the private owned version directory. A
                # cross-volume OneDrive Desktop gets an exclusive verified copy
                # followed by same-directory nonoverwriting Windows rename.
                staged = folder / ('.stock-sleeve-' + self.txid + '-' + str(len(links) + 1) + '.lnk')
                _path_budget(staged, 259)
                self.files.copy(temporary, staged, _hash_file(temporary)[0])
                if not _shortcut_matches(shell.inspect_shortcut(staged), target=self.program,
                        arguments=arguments, working_directory=self.program_root, description=description):
                    _fail('INSTALL_LINK_FAILED')
                self.files.publish(staged, final)
                if not _shortcut_matches(shell.inspect_shortcut(final), target=self.program,
                        arguments=arguments, working_directory=self.program_root, description=description):
                    _fail('INSTALL_LINK_FAILED')
                links.append({'location': location, 'mode': mode, 'path': str(final)})
                self.files.discard(temporary)
        self._step('COMMITTING')
        record = _record_shape({'schema': RECORD_SCHEMA, 'launcher_kind': LAUNCHER_KIND,
            'transaction_id': self.txid, 'tag': self.tag, 'workspace_label': self.label,
            'version': self.bundle.version, 'build_id': self.bundle.build_id,
            'program': str(self.program), 'profile': str(self.profile), 'port': self.port,
            'package_metadata_sha256': _digest_bytes(self.bundle.package_raw),
            'program_manifest_sha256': _digest_bytes(self.bundle.manifest_raw), 'shortcuts': links})
        raw = _encoded(record)
        if len(raw) > 16384 or self.record_path.exists():
            _fail('INSTALL_RECORD_INVALID')
        self.record_raw = raw
        staging = self.profile / ('.native-install-' + self.txid + '.stage')
        self.files.write(staging, raw)
        self._verify_copies()
        if _read(self.profile / 'pilot-provision.json', 4096) != _completion_bytes(self.profile, self.bundle.build_id):
            _fail('INSTALL_INITIALIZER_ACK_INVALID')
        self.files.publish(staging, self.record_path)
        if _read(self.record_path, 16384) != raw:
            _fail('INSTALL_RECORD_INVALID')
        self._step('COMPLETE')
        self._receipt(True, None, {'attempted': False, 'complete': True, 'retained_owned_entries': 0})
        self.finished = True
        return InstallOutcome(self.record_path, self.receipt_path, self.label)


def install_new(package_root, *, running_executable, workspace_label, consent, mode='new', shell=None):
    """Synchronous integration API; a Tk caller should use the split phases below."""
    if shell is None:
        import station_windows_shell as shell
    bundle = validate_distribution(package_root, running_executable=running_executable)
    transaction = InstallTransaction(bundle, shell.known_folders(), workspace_label=workspace_label,
                                     consent=consent, mode=mode)
    try:
        transaction.prepare()
        return transaction.publish(shell)
    except BaseException as error:
        _record_failure(transaction, error)
        if isinstance(error, InstallerError):
            raise
        raise InstallerError('INSTALL_UNEXPECTED') from None


def _record_failure(transaction, primary):
    try:
        transaction.failure(primary)
    except BaseException:
        # Failure to persist/clean up is not permission to publish success or
        # replace the primary error with a private exception dump. An absent
        # or partial receipt remains adverse for the separate QA consumer.
        pass


def run_install_wizard(package_root, *, running_executable):
    """Visible consent, responsive verification/copy/init, main-thread COM phase.

    Returns 0 only on complete installation, 1 on failure and 2 on cancel. This
    function never launches the installed workspace or edits a security policy.
    """
    if threading.current_thread() is not threading.main_thread():
        _fail('INSTALL_LINK_FAILED')
    import queue
    import tkinter as tk
    from tkinter import ttk
    import station_windows_shell as shell
    root = tk.Tk()
    root.title('Stock & Sleeve Setup - Checking download')
    root.geometry('620x470')
    root.minsize(560, 440)
    root.resizable(True, True)
    result, events, state = {'exit': 2}, queue.Queue(), {
        'busy': True, 'bundle': None, 'transaction': None, 'done': False}
    frame = ttk.Frame(root, padding=24)
    frame.pack(fill='both', expand=True)
    ttk.Label(frame, text=TITLE, font=('Segoe UI', 21, 'bold')).pack(anchor='w')
    ttk.Label(frame, text='Install a new workspace for this Windows account.',
              font=('Segoe UI', 11)).pack(anchor='w', pady=(4, 14))
    ttk.Label(frame, text='The program and your shop data use separate folders. Existing workspaces,\n'
        'customer data and shortcuts stay in place. This build does not update or migrate them.',
        wraplength=550).pack(anchor='w')
    ttk.Label(frame, text='Workspace name (this PC)', underline=0, padding=(0, 16, 0, 3)).pack(anchor='w')
    name = tk.StringVar(value='My shop')
    entry = ttk.Entry(frame, textvariable=name)
    entry.pack(fill='x')
    # Standard Windows text interop for this existing nonsecret name only.
    # The original StringVar, editing, validation and consent handlers remain
    # authoritative; an unavailable native mirror never substitutes a value.
    native_name_text = shell.mirror_installer_workspace_name(entry, name)
    consent = tk.BooleanVar(value=False)
    check = ttk.Checkbutton(frame, variable=consent,
        text='Create a separate new workspace and add Desktop and Start menu shortcuts.', underline=0)
    check.pack(anchor='w', pady=(14, 8))
    status = tk.StringVar(value='Verifying this complete download…')
    ttk.Label(frame, textvariable=status, wraplength=550).pack(anchor='w', pady=(8, 5))
    progress = ttk.Progressbar(frame, mode='indeterminate')
    progress.pack(fill='x')
    progress.start(20)
    buttons = ttk.Frame(frame)
    buttons.pack(fill='x', side='bottom', pady=(15, 0))
    install = ttk.Button(buttons, text='Install for me', underline=0, state='disabled')
    install.pack(side='right')
    cancel = ttk.Button(buttons, text='Not now', underline=0)
    cancel.pack(side='right', padx=(0, 8))

    def close():
        if state['busy']:
            status.set('Please wait while the current installation step finishes.')
            return
        root.destroy()

    cancel.configure(command=close)
    root.protocol('WM_DELETE_WINDOW', close)

    def verify_worker():
        try:
            events.put(('verified', validate_distribution(package_root, running_executable=running_executable)))
        except BaseException as error:
            events.put(('error', error))

    def prepare_worker(transaction):
        try:
            transaction.prepare()
            events.put(('prepared', transaction))
        except BaseException as error:
            _record_failure(transaction, error)
            events.put(('error', error))

    def begin():
        if state['busy'] or state['bundle'] is None:
            return
        try:
            transaction = InstallTransaction(state['bundle'], shell.known_folders(),
                workspace_label=name.get(), consent=consent.get(), progress=lambda stage: events.put(('stage', stage)))
        except BaseException as error:
            code = error.code if isinstance(error, InstallerError) else 'INSTALL_UNEXPECTED'
            status.set(MESSAGES[code])
            return
        state.update(busy=True, transaction=transaction)
        install.configure(state='disabled')
        entry.configure(state='disabled')
        check.configure(state='disabled')
        cancel.configure(state='disabled')
        root.title('Stock & Sleeve Setup - Installing')
        progress.start(20)
        threading.Thread(target=prepare_worker, args=(transaction,), daemon=False,
                         name='stock-sleeve-installer-copy').start()

    install.configure(command=begin)

    def focus_workspace(_event):
        if not entry.instate(('disabled',)):
            entry.focus_set()
        return 'break'

    def invoke_control(control):
        control.invoke()
        return 'break'

    root.bind('<Alt-KeyPress-w>', focus_workspace)
    root.bind('<Alt-KeyPress-W>', focus_workspace)
    root.bind('<Alt-KeyPress-c>', lambda _event: invoke_control(check))
    root.bind('<Alt-KeyPress-C>', lambda _event: invoke_control(check))
    root.bind('<Alt-KeyPress-i>', lambda _event: invoke_control(install))
    root.bind('<Alt-KeyPress-I>', lambda _event: invoke_control(install))
    root.bind('<Alt-KeyPress-n>', lambda _event: invoke_control(cancel))
    root.bind('<Alt-KeyPress-N>', lambda _event: invoke_control(cancel))
    root.bind('<Escape>', lambda _event: invoke_control(cancel))

    def poll():
        try:
            while True:
                kind, value = events.get_nowait()
                if kind == 'verified':
                    state.update(bundle=value, busy=False)
                    progress.stop()
                    status.set('Verified download. Choose a workspace name and confirm a separate installation.')
                    install.configure(state='normal')
                    root.title('Stock & Sleeve Setup - Choose workspace')
                elif kind == 'stage':
                    if not state['done']:
                        status.set({'VERIFICATION': 'Checking the download again…', 'COPYING': 'Copying verified program files…',
                            'INITIALIZING': 'Creating the new workspace with the installed program…',
                            'SHORTCUTS': 'Preparing native Windows shortcuts…', 'COMMITTING': 'Confirming the installation…',
                            'COMPLETE': 'Installation complete.'}.get(value, 'Completing installation…'))
                elif kind == 'prepared':
                    try:
                        value.publish(shell)  # All known-folder/COM calls stay on the Tk/main thread.
                        result['exit'] = 0
                        root.title('Stock & Sleeve Setup - Installed')
                        status.set('Installed. Open the Stock & Sleeve shortcut for this workspace to sign in.\n'
                                   'Existing workspaces and their data were kept.')
                        cancel.configure(text='Done', underline=2, state='normal')
                    except BaseException as error:
                        _record_failure(value, error)
                        code = error.code if isinstance(error, InstallerError) else 'INSTALL_UNEXPECTED'
                        result['exit'] = 1
                        root.title('Stock & Sleeve Setup - Attention needed')
                        status.set(MESSAGES[code] + '\nReference: ' + value.txid[:12])
                        cancel.configure(text='Close (Alt+N)', underline=11, state='normal')
                    state.update(busy=False, done=True)
                    progress.stop()
                elif kind == 'error':
                    code = value.code if isinstance(value, InstallerError) else 'INSTALL_UNEXPECTED'
                    result['exit'] = 1
                    root.title('Stock & Sleeve Setup - Attention needed')
                    state.update(busy=False, done=True)
                    progress.stop()
                    status.set(MESSAGES[code])
                    cancel.configure(text='Close (Alt+N)', underline=11, state='normal')
                    install.configure(state='disabled')
        except queue.Empty:
            pass
        if root.winfo_exists():
            root.after(80, poll)

    threading.Thread(target=verify_worker, daemon=False, name='stock-sleeve-installer-verify').start()
    root.after(80, poll)
    root.mainloop()
    return result['exit']
