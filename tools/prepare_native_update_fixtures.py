"""QA ONLY: copied public-test-trust variants and sealed actual-build fixtures.

No command-line entry, builder, process, network, native API or owner-key input.
This helper MUST remain outside both copied product roots. Its RFC test seed is
public test material, never a production key and never an output artifact.
Execution, genuine compilation and in-memory signing need a separate QA scope.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import time
import zipfile

APPROVED_SELECTION_SHA256 = 'c43a35349a2a9142cf3be174ee7ada8942329926b3351590e88ef2a6c414a44a'
APPROVED_HANDOFF_SHA256 = '1597c393586eddc9bbde4b8abfa565e1e31876e7866806dc6e032e8117d6104d'
SOURCE_LEAVES = 728
VERSIONS = {'A': '2.6.0-ci-a', 'B': '2.6.1-ci-b'}
WORKSPACE = 'QA_ONLY_KNOWN_PUBLIC_TEST_TRUST'
PREPARE_NAME = 'QA_ONLY_PREPARE_REQUEST.json'
SEAL_NAME = 'QA_ONLY_SEAL_REQUEST.json'
PREPARED_NAME = 'QA_ONLY_PREPARED.json'
SEALED_NAME = 'QA_ONLY_SEALED.json'
CHANNEL = 'private-pilot'
KEY_ID = 'rfc8032-test-only'
DOMAIN = b'StockAndSleeve/native-update/v1\x00'
# Published RFC 8032 section 7.1 TEST 1, NOT secret/owner/production material.
# https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1
QA_ONLY_KNOWN_PUBLIC_RFC8032_SEED = bytes.fromhex(
    '9d61b19deffd5a60ba844af492ec2cc444449c5697b326919703bac031cae7f60')
QA_ONLY_KNOWN_PUBLIC_RFC8032_KEY = bytes.fromhex(
    'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
PUBLIC_HEX = QA_ONLY_KNOWN_PUBLIC_RFC8032_KEY.hex()
EMPTY_POLICY = ("TRUST_POLICY = MappingProxyType({'enabled': False, 'channel': None,\n"
    "    'keys': MappingProxyType({}), 'revoked': (), 'allow_unstarted_rollback': False})")
FIXTURE_POLICY = ("TRUST_POLICY = MappingProxyType({'enabled': True, 'channel': 'private-pilot',\n"
    "    'keys': MappingProxyType({'rfc8032-test-only': bytes.fromhex('" + PUBLIC_HEX
    + "')}), 'revoked': (), 'allow_unstarted_rollback': True})")
OVERLAY_PATHS = ('station_native_update.py', 'roca_to_square.py', 'station.js')
DESCRIPTOR_NAMES = (
    'QA_ONLY_B_MAIN.release.json', 'QA_ONLY_B_ROLLBACK.release.json',
    'QA_ONLY_B_RECOVERY.release.json', 'QA_ONLY_NEGATIVE_BAD_SIGNATURE.release.json',
    'QA_ONLY_NEGATIVE_UNKNOWN_KEY.release.json', 'QA_ONLY_NEGATIVE_EXPIRED.release.json',
    'QA_ONLY_NEGATIVE_WRONG_CHANNEL.release.json', 'QA_ONLY_NEGATIVE_WRONG_ARCHIVE.release.json')
MAX_FILE = 16 * 1024**2
MAX_SOURCE = 64 * 1024**2
MAX_JSON = 4 * 1024**2
MAX_PREPARED = 8 * 1024**2
MAX_ARCHIVE = 128 * 1024**2
MAX_PROGRAM = 256 * 1024**2
MAX_PROGRAM_FILES = 4096
MAX_CENTRAL = 8 * 1024**2
MAX_WORKSPACE = 12 * 1024**3
MAX_WORKSPACE_FILES = 20000
MAX_DESCRIPTOR = 32768
MAX_COUNTER = 9007199254740991
REPARSE = 0x400
HEX = re.compile(r'[0-9a-f]{64}\Z')
NONCE = re.compile(r'[0-9a-f]{32}\Z')
PREPARE_KEYS = frozenset(('format', 'source_root', 'source_selection',
    'source_selection_sha256', 'source_handoff', 'source_handoff_sha256', 'nonce'))
SEAL_KEYS = frozenset(('format', 'prepared_sha256', 'actual_a_receipt_sha256',
    'actual_b_receipt_sha256', 'not_before', 'expires_at'))
ACTUAL_KEYS = frozenset(('format', 'variant', 'prepare_request_sha256',
    'prepared_sha256', 'source_snapshot_sha256', 'version', 'build_id',
    'build_input_sha256', 'program_manifest_sha256', 'archive_sha256',
    'executable_sha256', 'builder_source_sha256', 'packager_source_sha256',
    'build_original_returncode', 'build_original_wait_completed', 'build_timed_out',
    'build_termination_attempted', 'package_original_returncode',
    'package_original_wait_completed', 'package_timed_out',
    'package_termination_attempted', 'source_bookends_equal'))
PREPARED_KEYS = frozenset(('format', 'qa_only', 'workspace', 'prepare_request',
    'prepare_request_sha256', 'source_root', 'source_selection',
    'source_selection_sha256', 'source_handoff', 'source_handoff_sha256',
    'nonce', 'source_map', 'variants', 'scope'))
VARIANT_KEYS = frozenset(('version', 'source', 'source_map', 'source_snapshot_sha256',
    'build_input_sha256', 'build_id', 'overlays', 'program', 'archive', 'actual_receipt'))


class FixtureError(RuntimeError):
    """Fixed diagnostic only; never include a private path, seed or raw exception."""
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _require(condition, code='QA_INPUT'):
    if not condition:
        raise FixtureError(code)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _git(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest()


def _canonical(value, limit=MAX_JSON):
    try:
        raw = (json.dumps(value, sort_keys=True, separators=(',', ':'),
            ensure_ascii=True, allow_nan=False) + '\n').encode('ascii')
    except (TypeError, ValueError, RecursionError):
        raise FixtureError('QA_JSON') from None
    _require(len(raw) <= limit, 'QA_BOUND')
    return raw


def _object(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, 'QA_JSON')
        result[key] = value
    return result


def _json(raw, keys=None):
    try:
        value = json.loads(raw.decode('utf-8', errors='strict'),
            object_pairs_hook=_object,
            parse_constant=lambda _: (_ for _ in ()).throw(FixtureError('QA_JSON')))
    except (UnicodeError, ValueError, RecursionError):
        raise FixtureError('QA_JSON') from None
    _require(type(value) is dict and (keys is None or set(value) == keys), 'QA_JSON')
    return value


def _integer(value, minimum=0, maximum=MAX_COUNTER):
    return type(value) is int and minimum <= value <= maximum


def _hash(value):
    return type(value) is str and HEX.fullmatch(value) is not None


def _absolute(value):
    _require(type(value) in (str, Path) or isinstance(value, Path), 'QA_PATH')
    path = Path(value)
    _require(path.is_absolute() and not str(path).startswith(('\\\\', '//'))
        and str(path) == os.path.abspath(path)
        and '..' not in path.parts, 'QA_PATH')
    return path


def _relative(value):
    _require(type(value) is str and 0 < len(value) <= 1024
        and '\\' not in value and ':' not in value and '\x00' not in value, 'QA_PATH')
    pure = PurePosixPath(value)
    _require(not pure.is_absolute() and pure.as_posix() == value
        and all(part not in ('', '.', '..', '.git') for part in pure.parts), 'QA_PATH')
    _require(all(not part.endswith((' ', '.')) for part in pure.parts), 'QA_PATH')
    return value


def _regular(info):
    return stat.S_ISREG(info.st_mode) and not (getattr(info, 'st_file_attributes', 0) & REPARSE)


def _identity(info):
    # Full same-API stamps retain mode, metadata ChangeTime and optional birth
    # and reparse fields. Only the cross-API Windows comparison is specialized.
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
        info.st_mtime_ns, info.st_ctime_ns, getattr(info, 'st_birthtime_ns', None),
        getattr(info, 'st_file_attributes', 0), getattr(info, 'st_reparse_tag', 0))


def _file_views_match(before, opened, finished, after):
    try:
        if (not all(_regular(info) and info.st_nlink == 1
                    for info in (before, opened, finished, after))
                or _identity(before) != _identity(after)
                or _identity(opened) != _identity(finished)):
            return False
        fields = ('st_dev', 'st_ino', 'st_nlink', 'st_size', 'st_mtime_ns')
        if os.name == 'nt':
            # CPython3.14 Windows path/fd mode and ctime have different
            # representations. Birth and common identities must still join.
            fields += ('st_birthtime_ns',)
        else:
            fields += ('st_mode', 'st_ctime_ns')
        return all(getattr(before, field) == getattr(info, field)
            for field in fields for info in (opened, finished, after))
    except (AttributeError, TypeError, ValueError):
        return False


def _ancestors(path):
    path = _absolute(path)
    for parent in reversed(path.parents):
        info = parent.lstat()
        _require(stat.S_ISDIR(info.st_mode)
            and not (getattr(info, 'st_file_attributes', 0) & REPARSE), 'QA_PATH')
    return path


def _directory(path):
    _ancestors(path)
    info = path.lstat()
    _require(stat.S_ISDIR(info.st_mode)
        and not (getattr(info, 'st_file_attributes', 0) & REPARSE), 'QA_PATH')
    return path


def _read(path, limit=MAX_FILE):
    path = _ancestors(path)
    before = path.lstat()
    _require(_regular(before) and before.st_nlink == 1
        and 0 <= before.st_size <= limit, 'QA_FILE')
    with path.open('rb') as stream:
        opened = os.fstat(stream.fileno())
        _require(_file_views_match(before, opened, opened, before), 'QA_CHANGED')
        raw = stream.read(limit + 1)
        after_open = os.fstat(stream.fileno())
    after = path.lstat()
    _require(len(raw) <= limit and len(raw) == before.st_size
        and _file_views_match(before, opened, after_open, after), 'QA_CHANGED')
    return raw


def _mkdir(path):
    _ancestors(path)
    _require(not os.path.lexists(path), 'QA_EXISTS')
    path.mkdir()
    _directory(path)


def _parents(path, root):
    _require(path.is_relative_to(root), 'QA_PATH')
    for parent in reversed(path.relative_to(root).parents):
        if parent == Path('.'):
            continue
        target = root / parent
        if os.path.lexists(target):
            _directory(target)
        else:
            _mkdir(target)


def _write(path, raw, root):
    _require(type(raw) is bytes and len(raw) <= MAX_PROGRAM, 'QA_BOUND')
    _parents(path, root)
    _ancestors(path)
    _require(not os.path.lexists(path), 'QA_EXISTS')
    with path.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    _require(_read(path, len(raw)) == raw, 'QA_CHANGED')


def _pinned_json(path, expected, limit=MAX_JSON, keys=None):
    _require(_hash(expected), 'QA_PIN')
    raw = _read(path, limit)
    _require(_sha(raw) == expected, 'QA_PIN')
    return _json(raw, keys), raw


def _entry(raw, mode):
    return {'mode': mode, 'bytes': len(raw), 'sha256': _sha(raw), 'git_blob': _git(raw)}


def _selection(path, expected):
    _require(expected == APPROVED_SELECTION_SHA256, 'QA_PIN')
    value, raw = _pinned_json(path, expected)
    leaves = value.get('leaves')
    _require(type(leaves) is list and len(leaves) == SOURCE_LEAVES, 'QA_SELECTION')
    result = {}
    for row in leaves:
        _require(type(row) is dict and set(row) == {'path', 'mode', 'type', 'sha', 'size'},
            'QA_SELECTION')
        name = _relative(row['path'])
        _require(name not in result and row['type'] == 'blob'
            and row['mode'] in ('100644', '100755') and type(row['sha']) is str
            and re.fullmatch(r'[0-9a-f]{40}', row['sha']) and _integer(row['size'], 0, MAX_FILE),
            'QA_SELECTION')
        _require(name not in ('tools/prepare_native_update_fixtures.py',
            'test_prepare_native_update_fixtures.py'), 'QA_SEED_SHIPPING')
        result[name] = row
    _require(list(result) == sorted(result) and set(OVERLAY_PATHS) <= set(result), 'QA_SELECTION')
    return result


def _snapshot(root, leaves):
    result = {}
    total = 0
    for name, row in leaves.items():
        raw = _read(root / _relative(name))
        total += len(raw)
        _require(total <= MAX_SOURCE and len(raw) == row['size']
            and _git(raw) == row['sha'], 'QA_SOURCE')
        result[name] = _entry(raw, row['mode'])
    return result


def _check_map(root, expected):
    actual = {}
    total = 0
    for name, row in expected.items():
        _require(type(row) is dict and set(row) == {'mode', 'bytes', 'sha256', 'git_blob'},
            'QA_MANIFEST')
        raw = _read(root / _relative(name))
        total += len(raw)
        _require(total <= MAX_SOURCE and _entry(raw, row['mode']) == row, 'QA_SOURCE')
        actual[name] = row
    return actual


def _no_unselected_source(root, names):
    # Normal builder work/bytecode is not new selected product source.
    for path in root.rglob('*'):
        relative = path.relative_to(root).as_posix()
        info = path.lstat()
        _require(not (getattr(info, 'st_file_attributes', 0) & REPARSE)
            and not stat.S_ISLNK(info.st_mode), 'QA_PATH')
        if stat.S_ISDIR(info.st_mode):
            continue
        allowed_generated = relative.startswith('build/') or '__pycache__' in path.relative_to(root).parts
        _require(relative in names or allowed_generated, 'QA_SOURCE_EXTRA')


def _workspace_bound(root, *, extra_bytes=0, extra_files=0):
    _require(_integer(extra_bytes) and _integer(extra_files), 'QA_BOUND')
    count, total = extra_files, extra_bytes
    _require(count <= MAX_WORKSPACE_FILES and total <= MAX_WORKSPACE, 'QA_BOUND')
    for path in root.rglob('*'):
        info = path.lstat()
        _require(not (getattr(info, 'st_file_attributes', 0) & REPARSE)
            and not stat.S_ISLNK(info.st_mode), 'QA_PATH')
        if stat.S_ISDIR(info.st_mode):
            continue
        _require(_regular(info) and info.st_nlink == 1, 'QA_FILE')
        count += 1
        total += info.st_size
        _require(count <= MAX_WORKSPACE_FILES and total <= MAX_WORKSPACE, 'QA_BOUND')


def _replace(raw, before, after):
    old, new = before.encode('utf-8'), after.encode('utf-8')
    _require(raw.count(old) == 1 and old != new, 'QA_OVERLAY')
    start = raw.index(old)
    result = raw[:start] + new + raw[start + len(old):]
    _require(result[:start] + old + result[start + len(new):] == raw, 'QA_OVERLAY')
    return result, {'offset': start, 'before': before, 'after': after}


def _overlay(name, raw, version):
    _require(version in VERSIONS.values(), 'QA_OVERLAY')
    raw.decode('utf-8', errors='strict')
    if name == 'station_native_update.py':
        pairs = [(EMPTY_POLICY, FIXTURE_POLICY)]
    elif name == 'roca_to_square.py':
        pairs = [('APP_VERSION = "2.6.0"', 'APP_VERSION = "' + version + '"')]
    elif name == 'station.js':
        pairs = [("version.version!=='2.6.0'", "version.version!=='" + version + "'"),
            ('Stop it before opening Stock & Sleeve 2.6.0.',
             'Stop it before opening Stock & Sleeve ' + version + '.')]
    else:
        raise FixtureError('QA_OVERLAY')
    original, operations = raw, []
    for before, after in pairs:
        raw, operation = _replace(raw, before, after)
        operations.append(operation)
    inverse = raw
    for operation in reversed(operations):
        start = operation['offset']
        new, old = operation['after'].encode(), operation['before'].encode()
        _require(inverse[start:start + len(new)] == new, 'QA_OVERLAY')
        inverse = inverse[:start] + old + inverse[start + len(new):]
    _require(inverse == original, 'QA_OVERLAY')
    return raw, {'operations': operations,
        'before_base64': base64.b64encode(original).decode('ascii'),
        'after_base64': base64.b64encode(raw).decode('ascii'),
        'before_sha256': _sha(original), 'after_sha256': _sha(raw)}


def _services(source_map):
    # Normal reviewed imports only. No alternate loader or copied-source execution.
    import station_runtime as runtime
    import station_native_update as native
    from tools import package_preview as package
    for module, name in ((runtime, 'station_runtime.py'), (native, 'station_native_update.py'),
                         (package, 'tools/package_preview.py')):
        _require(_sha(_read(_absolute(module.__file__))) == source_map[name]['sha256'],
            'QA_SERVICE_PIN')
    policy = native.TRUST_POLICY
    _require(dict(policy) == {'enabled': False, 'channel': None, 'keys': {},
        'revoked': (), 'allow_unstarted_rollback': False}, 'QA_PRODUCTION_POLICY')
    return runtime, native, package


def _build_identity(inputs):
    _require(type(inputs) is dict and bool(inputs), 'QA_BUILD')
    for name, value in inputs.items():
        _relative(name)
        _require(_hash(value), 'QA_BUILD')
    # Matches normal producer: compact/sorted UTF-8 JSON, WITHOUT a trailing LF.
    return _sha(json.dumps(inputs, sort_keys=True, separators=(',', ':')).encode('utf-8'))


@dataclass(frozen=True)
class PreparedFixtures:
    workspace: Path
    manifest: Path
    manifest_sha256: str
    variant_a_source: Path
    variant_b_source: Path


@dataclass(frozen=True)
class SealedFixtures:
    workspace: Path
    manifest: Path
    manifest_sha256: str
    descriptor_paths: tuple


def prepare_variants(request_path, *, expected_request_sha256):
    """Create only new QA copied roots; never build or mutate production sources."""
    try:
        return _prepare(request_path, expected_request_sha256)
    except FixtureError:
        raise
    except Exception:
        raise FixtureError('QA_PREPARE_FAILED') from None


def _prepare(request_path, expected):
    request_path = _absolute(request_path)
    _require(request_path.name == PREPARE_NAME, 'QA_REQUEST_NAME')
    request, request_raw = _pinned_json(request_path, expected, keys=PREPARE_KEYS)
    _require(request['format'] == 'stock-sleeve:qa-only-native-update-prepare:v1'
        and type(request['nonce']) is str and NONCE.fullmatch(request['nonce']), 'QA_INPUT')
    source = _directory(_absolute(request['source_root']))
    selection = _absolute(request['source_selection'])
    handoff = _absolute(request['source_handoff'])
    _require(request['source_handoff_sha256'] == APPROVED_HANDOFF_SHA256, 'QA_PIN')
    _pinned_json(handoff, APPROVED_HANDOFF_SHA256)
    leaves = _selection(selection, request['source_selection_sha256'])
    original = _snapshot(source, leaves)
    _no_unselected_source(source, set(leaves))
    workspace = request_path.parent / WORKSPACE
    _require(not workspace.is_relative_to(source) and not source.is_relative_to(workspace)
        and not os.path.lexists(workspace), 'QA_EXISTS')
    # All declared inputs/defaultOFF and exact overlay spans validated before creation.
    prepared_overlays = {}
    for variant, version in VERSIONS.items():
        prepared_overlays[variant] = {name: _overlay(name, _read(source / name), version)
            for name in OVERLAY_PATHS}
    runtime, _, _ = _services(original)
    _mkdir(workspace)
    variants = {}
    for variant, version in VERSIONS.items():
        root = workspace / 'variants' / variant / 'source'
        _parents(root, workspace)
        _mkdir(root)
        copied = {}
        for name, row in original.items():
            raw = _read(source / name)
            _require(_entry(raw, row['mode']) == row, 'QA_SOURCE')
            if name in OVERLAY_PATHS:
                raw = prepared_overlays[variant][name][0]
            _write(root / name, raw, workspace)
            copied[name] = _entry(raw, row['mode'])
        _check_map(root, copied)
        _no_unselected_source(root, set(copied))
        inputs = runtime.build_input_hashes(root)
        _require(set(inputs) <= set(copied)
            and all(inputs[name] == copied[name]['sha256'] for name in inputs), 'QA_BUILD')
        relative = root.relative_to(workspace).as_posix()
        variants[variant] = {'version': version, 'source': relative, 'source_map': copied,
            'source_snapshot_sha256': _sha(_canonical(copied)),
            'build_input_sha256': inputs, 'build_id': _build_identity(inputs),
            'overlays': {name: prepared_overlays[variant][name][1] for name in OVERLAY_PATHS},
            'program': 'actual/' + variant + '/dist/StockAndSleeve',
            'archive': 'actual/' + variant + '/QA_ONLY_' + variant + '_NATIVE.zip',
            'actual_receipt': 'actual/' + variant + '/QA_ONLY_ACTUAL_BUILD.json'}
    _require(variants['A']['build_id'] != variants['B']['build_id'], 'QA_BUILD_DISTINCT')
    _require(_snapshot(source, leaves) == original, 'QA_SOURCE')
    value = {'format': 'stock-sleeve:qa-only-native-update-prepared:v1', 'qa_only': True,
        'workspace': str(workspace), 'prepare_request': str(request_path),
        'prepare_request_sha256': _sha(request_raw), 'source_root': str(source),
        'source_selection': str(selection), 'source_selection_sha256': request['source_selection_sha256'],
        'source_handoff': str(handoff), 'source_handoff_sha256': APPROVED_HANDOFF_SHA256,
        'nonce': request['nonce'], 'source_map': original, 'variants': variants,
        'scope': 'QA_ONLY_KNOWN_PUBLIC_TEST_TRUST_NOT_PRODUCTION_OR_EXECUTION_AUTHORITY'}
    raw = _canonical(value, MAX_PREPARED)
    _workspace_bound(workspace)
    _write(workspace / PREPARED_NAME, raw, workspace)
    return PreparedFixtures(workspace, workspace / PREPARED_NAME, _sha(raw),
        workspace / variants['A']['source'], workspace / variants['B']['source'])


def _receipt(value):
    _require(type(value) is dict and set(value) == ACTUAL_KEYS
        and value['format'] == 'stock-sleeve:qa-only-actual-native-build:v1', 'QA_RECEIPT')
    for prefix in ('build', 'package'):
        _require(type(value[prefix + '_original_returncode']) is int
            and value[prefix + '_original_returncode'] == 0
            and value[prefix + '_original_wait_completed'] is True
            and value[prefix + '_timed_out'] is False
            and value[prefix + '_termination_attempted'] is False, 'QA_ORIGINAL_WAIT')
    _require(value['source_bookends_equal'] is True, 'QA_RECEIPT')
    return value


def _prepared(workspace, expected):
    value, raw = _pinned_json(workspace / PREPARED_NAME, expected, MAX_PREPARED, PREPARED_KEYS)
    _require(value['format'] == 'stock-sleeve:qa-only-native-update-prepared:v1'
        and value['qa_only'] is True and value['workspace'] == str(workspace)
        and set(value['variants']) == set(VERSIONS), 'QA_MANIFEST')
    request_path = _absolute(value['prepare_request'])
    request, _ = _pinned_json(request_path, value['prepare_request_sha256'], keys=PREPARE_KEYS)
    _require(request_path.name == PREPARE_NAME and request_path.parent / WORKSPACE == workspace
        and value['nonce'] == request['nonce']
        and value['source_root'] == request['source_root']
        and value['source_selection'] == request['source_selection']
        and value['source_selection_sha256'] == request['source_selection_sha256']
        and value['source_handoff'] == request['source_handoff']
        and value['source_handoff_sha256'] == request['source_handoff_sha256'], 'QA_MANIFEST')
    leaves = _selection(_absolute(value['source_selection']), value['source_selection_sha256'])
    _require(value['source_handoff_sha256'] == APPROVED_HANDOFF_SHA256, 'QA_PIN')
    _pinned_json(_absolute(value['source_handoff']), APPROVED_HANDOFF_SHA256)
    original = _snapshot(_directory(_absolute(value['source_root'])), leaves)
    _require(original == value['source_map'], 'QA_SOURCE')
    for variant, version in VERSIONS.items():
        entry = value['variants'][variant]
        _require(type(entry) is dict and set(entry) == VARIANT_KEYS
            and entry['version'] == version and entry['source'] == 'variants/' + variant + '/source'
            and entry['program'] == 'actual/' + variant + '/dist/StockAndSleeve'
            and entry['archive'] == 'actual/' + variant + '/QA_ONLY_' + variant + '_NATIVE.zip'
            and entry['actual_receipt'] == 'actual/' + variant + '/QA_ONLY_ACTUAL_BUILD.json',
            'QA_MANIFEST')
        # Derive expected overlays anew from exact original bytes, not a supplied inverse.
        expected_map = dict(original)
        proofs = {}
        for name in OVERLAY_PATHS:
            changed, proof = _overlay(name, _read(_absolute(value['source_root']) / name), version)
            expected_map[name] = _entry(changed, original[name]['mode'])
            proofs[name] = proof
        _require(entry['source_map'] == expected_map and entry['overlays'] == proofs
            and entry['source_snapshot_sha256'] == _sha(_canonical(expected_map)), 'QA_MANIFEST')
        _check_map(workspace / entry['source'], expected_map)
        _no_unselected_source(workspace / entry['source'], set(expected_map))
    return value, raw


def _program(root):
    _directory(root)
    files, total = {}, 0
    for path in sorted(root.rglob('*')):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            _directory(path)
            continue
        name = _relative(path.relative_to(root).as_posix())
        raw = _read(path, MAX_PROGRAM)
        total += len(raw)
        _require(total <= MAX_PROGRAM and len(files) < MAX_PROGRAM_FILES, 'QA_BOUND')
        files[name] = _sha(raw)
    _require('StockAndSleeve.exe' in files and '_internal/desktop_build.json' in files, 'QA_PROGRAM')
    # PE structure is necessary, not a claim that a compiler ran.
    image = _read(root / 'StockAndSleeve.exe', MAX_PROGRAM)
    _require(len(image) >= 64 and image[:2] == b'MZ', 'QA_PE')
    offset = int.from_bytes(image[60:64], 'little')
    _require(64 <= offset <= len(image) - 6 and image[offset:offset + 4] == b'PE\0\0'
        and image[offset + 4:offset + 6] == b'\x64\x86', 'QA_PE')
    return files



def _zip_preflight(stream, size):
    """Bound actual central records BEFORE ZipFile allocates its directory.

    Single-disk standard ZIP and fixed ZIP64 end records are supported. Self-
    extracting prefixes, split volumes, extensible/ambiguous ZIP64 end layouts
    and extra data between central directory and end records are unsupported.
    """
    _require(type(size) is int and 22 <= size <= MAX_ARCHIVE, 'QA_ARCHIVE')
    tail_size = min(size, 65535 + 22)
    stream.seek(size - tail_size)
    tail = stream.read(tail_size)
    _require(len(tail) == tail_size, 'QA_ARCHIVE')
    found = tail.rfind(b'PK\x05\x06')
    _require(found >= 0 and found + 22 <= len(tail), 'QA_ARCHIVE')
    signature, disk, cd_disk, disk_count, count, cd_bytes, cd_offset, comment = struct.unpack_from('<4s4H2LH', tail, found)
    end_offset = size - tail_size + found
    _require(signature == b'PK\x05\x06' and disk == cd_disk == 0
        and found + 22 + comment == len(tail), 'QA_ARCHIVE')
    sentinel = count == 0xffff or disk_count == 0xffff or cd_bytes == 0xffffffff or cd_offset == 0xffffffff
    locator = b''
    if end_offset >= 20:
        stream.seek(end_offset - 20)
        locator = stream.read(20)
    central_end = end_offset
    if locator[:4] == b'PK\x06\x07':
        unused, locator_disk, zip64_offset, disks = struct.unpack('<4sLQL', locator)
        _require(locator_disk == 0 and disks == 1 and 0 <= zip64_offset <= end_offset - 76, 'QA_ARCHIVE')
        stream.seek(zip64_offset)
        record = stream.read(56)
        _require(len(record) == 56, 'QA_ARCHIVE')
        sig64, record_size, made, needed, disk64, cd_disk64, disk_count64, count64, bytes64, offset64 = struct.unpack('<4sQHHLLQQQQ', record)
        _require(sig64 == b'PK\x06\x06' and record_size == 44 and needed <= 63
            and disk64 == cd_disk64 == 0 and disk_count64 == count64
            and zip64_offset + 56 == end_offset - 20
            and disk_count in (0xffff, count64) and count in (0xffff, count64)
            and cd_bytes in (0xffffffff, bytes64) and cd_offset in (0xffffffff, offset64), 'QA_ARCHIVE')
        count, cd_bytes, cd_offset, central_end = count64, bytes64, offset64, zip64_offset
    else:
        _require(not sentinel and disk_count == count, 'QA_ARCHIVE')
    _require(1 <= count <= (MAX_PROGRAM_FILES + 32) and count * 46 <= cd_bytes <= MAX_CENTRAL
        and 0 <= cd_offset <= size and cd_offset + cd_bytes == central_end, 'QA_ARCHIVE')
    stream.seek(cd_offset)
    central = stream.read(cd_bytes)
    _require(len(central) == cd_bytes, 'QA_ARCHIVE')
    position, actual, minimum_local = 0, 0, None
    while position < len(central):
        _require(position + 46 <= len(central) and central[position:position + 4] == b'PK\x01\x02', 'QA_ARCHIVE')
        name, extra, note, volume = struct.unpack_from('<4H', central, position + 28)
        _require(name > 0 and volume == 0, 'QA_ARCHIVE')
        raw_name = central[position + 46:position + 46 + name]
        _require(len(raw_name) == name and b'\x00' not in raw_name, 'QA_ARCHIVE')
        local_offset = struct.unpack_from('<L', central, position + 42)[0]
        _require(local_offset != 0xffffffff and local_offset + 30 <= cd_offset, 'QA_ARCHIVE')
        minimum_local = local_offset if minimum_local is None else min(minimum_local, local_offset)
        position += 46 + name + extra + note
        actual += 1
        _require(position <= len(central) and actual <= (MAX_PROGRAM_FILES + 32), 'QA_ARCHIVE')
    _require(position == len(central) and actual == count and minimum_local == 0, 'QA_ARCHIVE')
    stream.seek(0)
    _require(stream.read(4) == b'PK\x03\x04', 'QA_ARCHIVE')
    return count


@contextmanager
def _bounded_zip(path):
    path = _ancestors(path)
    before = path.lstat()
    _require(_regular(before) and before.st_nlink == 1
        and 22 <= before.st_size <= MAX_ARCHIVE, 'QA_ARCHIVE')
    with path.open('rb') as stream:
        opened = os.fstat(stream.fileno())
        _require(_file_views_match(before, opened, opened, before), 'QA_CHANGED')
        expected = _zip_preflight(stream, before.st_size)
        with zipfile.ZipFile(stream) as archive:
            _require(len(archive.infolist()) == expected, 'QA_ARCHIVE')
            yield archive
        finished = os.fstat(stream.fileno())
    _require(_file_views_match(before, opened, finished, path.lstat()), 'QA_CHANGED')


def _archive_bounds(path):
    # Inspect declared expansion BEFORE the existing normal package verifier reads
    # members. A small compressed ZIP is not permission for an unbounded payload.
    with _bounded_zip(path) as bundle:
        infos = bundle.infolist()
        _require(0 < len(infos) <= MAX_PROGRAM_FILES + 32, 'QA_BOUND')
        seen, total = set(), 0
        for info in infos:
            name = _relative(info.filename)
            _require(name not in seen and not info.is_dir()
                and not (info.flag_bits & 1) and 0 <= info.file_size <= MAX_PROGRAM,
                'QA_ARCHIVE')
            seen.add(name)
            total += info.file_size
            _require(total <= MAX_PROGRAM + 8 * MAX_JSON, 'QA_BOUND')
            if not name.startswith('StockAndSleeve/'):
                _require(info.file_size <= MAX_JSON, 'QA_BOUND')

def _actual(workspace, prepared, variant, receipt_sha, prepared_sha, runtime, native, package):
    entry = prepared['variants'][variant]
    root = workspace / entry['source']
    inputs = runtime.build_input_hashes(root)
    _require(inputs == entry['build_input_sha256'] and _build_identity(inputs) == entry['build_id'],
        'QA_BUILD')
    receipt, _ = _pinned_json(workspace / entry['actual_receipt'], receipt_sha)
    _receipt(receipt)
    _require(receipt['variant'] == variant
        and receipt['prepare_request_sha256'] == prepared['prepare_request_sha256']
        and receipt['prepared_sha256'] == prepared_sha
        and receipt['source_snapshot_sha256'] == entry['source_snapshot_sha256']
        and receipt['version'] == VERSIONS[variant] and receipt['build_id'] == entry['build_id']
        and receipt['build_input_sha256'] == inputs
        and receipt['builder_source_sha256'] == entry['source_map']['tools/build_desktop.py']['sha256']
        and receipt['packager_source_sha256'] == entry['source_map']['tools/package_preview.py']['sha256'],
        'QA_RECEIPT')
    program = workspace / entry['program']
    files = _program(program)
    metadata = _json(_read(program / '_internal/desktop_build.json', MAX_JSON))
    _require(metadata.get('input_sha256') == inputs
        and metadata.get('build_id') == entry['build_id'] and metadata.get('channel') == CHANNEL,
        'QA_BUILD')
    selected_files = package.program_files(program)
    build_id, normal_inputs = package.validate_build(selected_files, root)
    _require(build_id == entry['build_id'] and normal_inputs == inputs, 'QA_BUILD')
    package.validate_native_build(metadata, build_id)
    archive = workspace / entry['archive']
    archive_raw = _read(archive, MAX_ARCHIVE)
    _archive_bounds(archive)
    payload_raw = native.descriptor_payload_for_archive(archive,
        release_id=_release_id(prepared['nonce'], variant), sequence=1,
        channel=CHANNEL, not_before=1, expires_at=2)
    payload = _json(payload_raw)
    with _bounded_zip(archive) as bundle:
        manifest_raw = bundle.read('ProgramSHA256.json')
        package_raw = bundle.read('package.json')
        manifest = _json(manifest_raw)
        package_metadata = _json(package_raw)
        _require(manifest == files and type(package_metadata.get('schema')) is int
            and package_metadata['schema'] == 2
            and package_metadata.get('kind') == 'shared-native'
            and package_metadata.get('version') == VERSIONS[variant]
            and package_metadata.get('build_id') == entry['build_id'], 'QA_ARCHIVE')
        for name, hashed in files.items():
            info = bundle.getinfo('StockAndSleeve/' + name)
            _require(info.file_size <= MAX_PROGRAM, 'QA_BOUND')
            _require(_sha(bundle.read(info)) == hashed, 'QA_ARCHIVE')
    _require(payload['archive_sha256'] == _sha(archive_raw)
        and payload['archive_bytes'] == len(archive_raw)
        and payload['build_id'] == entry['build_id'] and payload['version'] == VERSIONS[variant]
        and payload['program_manifest_sha256'] == _sha(manifest_raw), 'QA_ARCHIVE')
    expected = {'program_manifest_sha256': _sha(manifest_raw),
        'archive_sha256': _sha(archive_raw), 'executable_sha256': files['StockAndSleeve.exe']}
    _require(all(receipt[key] == hashed for key, hashed in expected.items()), 'QA_RECEIPT')
    # Recheck original path bytes, source and every program file after verifier reads.
    _require(_read(archive, MAX_ARCHIVE) == archive_raw
        and _program(program) == files, 'QA_CHANGED')
    _check_map(root, entry['source_map'])
    return {'variant': variant, 'version': VERSIONS[variant], 'build_id': entry['build_id'],
        'archive': entry['archive'], 'archive_bytes': len(archive_raw), **expected,
        'receipt_sha256': receipt_sha, 'source_snapshot_sha256': entry['source_snapshot_sha256'],
        'payload': payload}


def _release_id(nonce, role):
    _require(type(nonce) is str and NONCE.fullmatch(nonce)
        and role in ('A', 'B', 'main', 'rollback', 'recovery'), 'QA_RELEASE')
    return _sha(b'StockAndSleeve/QA-ONLY/release/v1\0'
        + nonce.encode('ascii') + b'/' + role.encode('ascii'))[:32]


def _sign_payload(raw):
    """Future explicitly scoped in-memory use of ONLY the published RFC seed."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey)
    private = Ed25519PrivateKey.from_private_bytes(QA_ONLY_KNOWN_PUBLIC_RFC8032_SEED)
    signature = private.sign(DOMAIN + raw)
    _require(type(signature) is bytes and len(signature) == 64, 'QA_SIGNATURE')
    Ed25519PublicKey.from_public_bytes(QA_ONLY_KNOWN_PUBLIC_RFC8032_KEY).verify(
        signature, DOMAIN + raw)
    return signature


def _envelope(payload):
    raw = _canonical(payload, 16384)
    signature = _sign_payload(raw)
    return {'format': 'stock-and-sleeve:native-update-descriptor:v1',
        'algorithm': 'Ed25519', 'key_id': KEY_ID,
        'payload_b64': base64.b64encode(raw).decode('ascii'),
        'signature_b64': base64.b64encode(signature).decode('ascii')}


def _descriptors(base, nonce, not_before, expires_at, now):
    positives = []
    for role in ('main', 'rollback', 'recovery'):
        payload = dict(base, release_id=_release_id(nonce, role), sequence=1,
            not_before=not_before, expires_at=expires_at)
        positives.append(_envelope(payload))
    _require(len({_json(base64.b64decode(item['payload_b64']))['release_id']
        for item in positives}) == 3, 'QA_RELEASE')
    payload = _json(base64.b64decode(positives[0]['payload_b64']))
    bad_signature = dict(positives[0])
    signature = bytearray(base64.b64decode(bad_signature['signature_b64']))
    signature[0] ^= 1
    bad_signature['signature_b64'] = base64.b64encode(signature).decode('ascii')
    unknown = dict(positives[0], key_id='qa-unknown-key')
    expired = _envelope(dict(payload, not_before=now - 7200, expires_at=now - 3600))
    wrong_channel = _envelope(dict(payload, channel='qa-wrong-channel'))
    wrong_hash = _envelope(dict(payload,
        archive_sha256=('0' if payload['archive_sha256'][0] != '0' else '1')
            + payload['archive_sha256'][1:]))
    values = positives + [bad_signature, unknown, expired, wrong_channel, wrong_hash]
    _require(len(values) == len(DESCRIPTOR_NAMES) == 8, 'QA_DESCRIPTOR')
    return dict(zip(DESCRIPTOR_NAMES, (_canonical(value, MAX_DESCRIPTOR) for value in values)))


def seal_actual_builds(request_path, *, expected_request_sha256):
    """Seal only after separately witnessed genuine builds; never run a producer."""
    try:
        return _seal(request_path, expected_request_sha256)
    except FixtureError:
        raise
    except Exception:
        raise FixtureError('QA_SEAL_FAILED') from None


def _seal(request_path, expected):
    request_path = _absolute(request_path)
    _require(request_path.name == SEAL_NAME and request_path.parent.name == WORKSPACE, 'QA_REQUEST_NAME')
    workspace = _directory(request_path.parent)
    request, _ = _pinned_json(request_path, expected, keys=SEAL_KEYS)
    _require(request['format'] == 'stock-sleeve:qa-only-native-update-seal:v1', 'QA_INPUT')
    now = int(time.time())
    _require(_integer(now, 7201) and _integer(request['not_before'])
        and _integer(request['expires_at'], 1)
        and request['not_before'] <= now < request['expires_at']
        and 0 < request['expires_at'] - request['not_before'] <= 7 * 86400, 'QA_TIME')
    _require(not os.path.lexists(workspace / 'descriptors')
        and not os.path.lexists(workspace / SEALED_NAME), 'QA_EXISTS')
    _workspace_bound(workspace)
    prepared, prepared_raw = _prepared(workspace, request['prepared_sha256'])
    runtime, native, package = _services(prepared['source_map'])
    actual = {}
    for variant, field in (('A', 'actual_a_receipt_sha256'), ('B', 'actual_b_receipt_sha256')):
        actual[variant] = _actual(workspace, prepared, variant, request[field],
            request['prepared_sha256'], runtime, native, package)
    for field in ('build_id', 'executable_sha256', 'archive_sha256'):
        _require(actual['A'][field] != actual['B'][field], 'QA_BUILD_DISTINCT')
    values = _descriptors(actual['B']['payload'], prepared['nonce'],
        request['not_before'], request['expires_at'], now)
    # Fully construct and size-check all eight before the first descriptor write.
    descriptor_map = {name: {'bytes': len(raw), 'sha256': _sha(raw)}
        for name, raw in values.items()}
    value = {'format': 'stock-sleeve:qa-only-native-update-sealed:v1',
        'qa_only': True, 'production_trust_enabled': False,
        'prepare_request_sha256': prepared['prepare_request_sha256'],
        'prepared_sha256': _sha(prepared_raw), 'seal_request_sha256': expected,
        'variants': {variant: {key: item for key, item in row.items() if key != 'payload'}
            for variant, row in actual.items()}, 'descriptors': descriptor_map,
        'workspace_release_ids': {role: _release_id(prepared['nonce'], role)
            for role in ('main', 'rollback', 'recovery')},
        'original_process_evidence': 'Controller-supplied typed observations; not inferred from PE or JSON.',
        'limits': 'Fixture-policy QA only; no production-defaultOFF acceptance transfer.'}
    sealed_raw = _canonical(value)
    # Revalidate both source roots, production EMPTY source, prepared bytes and
    # archive/program receipts immediately before publication. No build is invoked.
    _require(_prepared(workspace, request['prepared_sha256'])[1] == prepared_raw, 'QA_CHANGED')
    for variant, field in (('A', 'actual_a_receipt_sha256'), ('B', 'actual_b_receipt_sha256')):
        _require(_actual(workspace, prepared, variant, request[field],
            request['prepared_sha256'], runtime, native, package) == actual[variant], 'QA_CHANGED')
    _workspace_bound(workspace,
        extra_bytes=len(sealed_raw) + sum(len(values[name]) for name in DESCRIPTOR_NAMES),
        extra_files=len(DESCRIPTOR_NAMES) + 1)
    _mkdir(workspace / 'descriptors')
    for name in DESCRIPTOR_NAMES:
        _write(workspace / 'descriptors' / name, values[name], workspace)
    _write(workspace / SEALED_NAME, sealed_raw, workspace)
    _workspace_bound(workspace)
    return SealedFixtures(workspace, workspace / SEALED_NAME, _sha(sealed_raw),
        tuple(workspace / 'descriptors' / name for name in DESCRIPTOR_NAMES))


if __name__ == '__main__':
    # Import/call only under a separately reviewed caller. No env/CLI interface.
    raise SystemExit('QA_CALLABLE_API_ONLY')
