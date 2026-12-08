"""Source-only candidate for two genuine packaged provisioning invocations.

Call only from a separately reviewed managed Windows controller. This module
does not launch the normal app, import product modules, seed a profile, install
anything, delete evidence, or certify first-run UI/shortcut behavior.
"""
import ctypes
from ctypes import wintypes
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import uuid

REPORT_FORMAT = 'stock-and-sleeve:new-pilot-profile-ready:v1'
ENV_KEYS = frozenset(('SystemRoot', 'WINDIR', 'SystemDrive', 'ProgramData',
    'ALLUSERSPROFILE', 'COMSPEC', 'PATH', 'TEMP', 'TMP', 'USERPROFILE', 'HOME',
    'APPDATA', 'LOCALAPPDATA', 'PYTHONNOUSERSITE', 'PYTHONUTF8',
    'PYTHONDONTWRITEBYTECODE'))


class FrozenCLISmokeError(RuntimeError):
    def __init__(self, code, evidence=None):
        super().__init__(code)
        self.code = code
        self.evidence = evidence or {}


def require(value, code):
    if not value:
        raise FrozenCLISmokeError(code)


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'DUPLICATE_JSON_KEY')
        result[key] = value
    return result


def _json(raw):
    try:
        return json.loads(raw.decode('utf-8', errors='strict'),
            object_pairs_hook=_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (UnicodeError, ValueError, TypeError):
        raise FrozenCLISmokeError('STRICT_JSON_REQUIRED') from None


def _canonical(value, ascii=False):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
        ensure_ascii=ascii, allow_nan=False).encode('ascii' if ascii else 'utf-8')


def _uuid(value):
    try:
        require(type(value) is str and str(uuid.UUID(value)) == value,
                'CANONICAL_UUID_REQUIRED')
    except (ValueError, TypeError, AttributeError):
        raise FrozenCLISmokeError('CANONICAL_UUID_REQUIRED') from None


def _normal(path, directory=False):
    info = path.lstat()
    require(not stat.S_ISLNK(info.st_mode)
            and not getattr(info, 'st_file_attributes', 0) & 0x400
            and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
            and (directory or info.st_nlink == 1), 'NORMAL_OWNED_PATH_REQUIRED')
    return info


def _identity(info):
    return info.st_dev, info.st_ino, info.st_mode


def _lexical(path):
    raw = os.fspath(path)
    value = Path(raw)
    require(raw == raw.strip() and value.is_absolute()
            and not value.anchor.startswith(('\\\\', '//'))
            and not any(p in ('.', '..') for p in raw.replace('\\', '/').split('/')),
            'EXPLICIT_LOCAL_ABSOLUTE_PATH_REQUIRED')
    return value


def _ancestors(path, include_leaf=True):
    for ancestor in reversed(path.parents):
        _normal(ancestor, directory=True)
    if include_leaf:
        _normal(path, directory=True)


def _read(path, limit):
    before = _normal(path)
    require(before.st_size <= limit, 'FILE_READ_BOUND')
    with path.open('rb') as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(limit + 1)
        finished = os.fstat(stream.fileno())
    after = _normal(path)
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size',
              'st_mtime_ns', 'st_ctime_ns')
    # CPython Windows path stat exposes creation time as ctime and adds
    # suffix-derived execute bits; descriptor stat exposes ChangeTime and
    # attribute-derived mode. Preserve every field within each API.
    path_stable = all(getattr(before, key) == getattr(after, key) for key in fields)
    descriptor_stable = all(getattr(opened, key) == getattr(finished, key)
                            for key in fields)
    cross_fields = fields
    if os.name == 'nt':
        cross_fields = ('st_dev', 'st_ino', 'st_nlink', 'st_size',
                        'st_mtime_ns', 'st_birthtime_ns')
    require(len(raw) == before.st_size <= limit
            and path_stable and descriptor_stable
            and stat.S_ISREG(opened.st_mode) and stat.S_ISREG(finished.st_mode)
            and all(getattr(before, key) == getattr(item, key)
                    for key in cross_fields for item in (opened, finished, after)),
            'FILE_READ_BOOKEND_CHANGED')
    return raw


def _tree(root, file_limit, total_limit, max_files):
    _ancestors(root)
    identity = _identity(_normal(root, directory=True))
    files, directories, total = {}, [], 0
    for path in sorted(root.rglob('*')):
        relative = path.relative_to(root).as_posix()
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            _normal(path, directory=True)
            directories.append(relative)
            require(len(directories) <= 2048, 'DIRECTORY_COUNT_BOUND')
            continue
        _normal(path)
        require(len(files) < max_files and info.st_size <= file_limit,
                'FILE_COUNT_OR_SIZE_BOUND')
        total += info.st_size
        require(total <= total_limit, 'TOTAL_BYTE_BOUND')
        raw = _read(path, file_limit)
        files[relative] = {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
                          'identity': list(_identity(info))}
    require(_identity(_normal(root, directory=True)) == identity, 'TREE_OWNER_CHANGED')
    return {'files': files, 'directories': directories, 'root_identity': list(identity)}


def validate_report(raw, build_id, requested):
    expected = {'format': REPORT_FORMAT, 'version': 1, 'build_id': build_id,
        'requested_profile_sha256': hashlib.sha256(requested.encode('utf-8')).hexdigest(),
        'protocol_epoch': 1, 'auth_state': 'READY', 'auth_phase': 'SIGNED_OUT',
        'auth_generation': 0, 'profile_mode': 'hosted',
        'store_bound': False, 'session_present': False}
    require(len(raw) <= 4096 and raw == _canonical(expected, ascii=True) + b'\n',
            'EXACT_GENUINE_COMPLETION_REPORT_REQUIRED')
    return _json(raw)


def _durable_paths(profile):
    data = profile / 'station_data'
    return data / 'cloud.session', data / 'profile-policy.json'


def validate_durable(policy_raw, plain):
    policy = _json(policy_raw)
    require(type(policy) is dict and set(policy) == {'format_version', 'profile_id',
        'mode', 'created_at', 'evidence', 'binding', 'sha256', 'auth_intent_protocol'},
        'EXACT_NEW_PROFILE_POLICY_REQUIRED')
    unsigned = {key: value for key, value in policy.items() if key != 'sha256'}
    require(type(policy['sha256']) is str
            and policy['sha256'] == hashlib.sha256(_canonical(unsigned)).hexdigest(),
            'PROFILE_POLICY_DIGEST_REQUIRED')
    _uuid(policy['profile_id'])
    try:
        stamp = datetime.fromisoformat(policy['created_at'])
        require(stamp.tzinfo is not None and stamp.utcoffset().total_seconds() == 0,
                'UTC_PROFILE_CREATION_REQUIRED')
    except (TypeError, ValueError):
        raise FrozenCLISmokeError('UTC_PROFILE_CREATION_REQUIRED') from None
    marker = policy['auth_intent_protocol']
    require(type(policy['format_version']) is int and policy['format_version'] == 1
            and policy['mode'] == 'hosted' and policy['binding'] is None
            and policy['evidence'] == ['empty_or_drafts']
            and type(marker) is dict
            and set(marker) == {'epoch', 'installation_id', 'state', 'preimage_sha256'}
            and type(marker['epoch']) is int and marker['epoch'] == 1
            and marker['state'] == 'READY' and marker['preimage_sha256'] == 'ABSENT',
            'DURABLE_NEW_READY_UNBOUND_PROTOCOL_REQUIRED')
    _uuid(marker['installation_id'])
    envelope = _json(plain)
    require(type(envelope) is dict
            and set(envelope) == {'protocol_epoch', 'installation_id', 'generation', 'intent', 'session'}
            and type(envelope['protocol_epoch']) is int and envelope['protocol_epoch'] == 1
            and envelope['installation_id'] == marker['installation_id']
            and type(envelope['generation']) is int and envelope['generation'] == 0
            and envelope['session'] is None, 'DURABLE_SIGNED_OUT_ENVELOPE_REQUIRED')
    intent = envelope['intent']
    require(type(intent) is dict and set(intent) == {'id', 'kind', 'phase',
        'parent_generation', 'parent_context_sha256', 'parent_session_id', 'challenge_id', 'cleanup'}
        and intent['kind'] == 'logout' and intent['phase'] == 'SIGNED_OUT'
        and type(intent['parent_generation']) is int and intent['parent_generation'] == 0
        and intent['parent_context_sha256'] == '0' * 64
        and intent['parent_session_id'] is None and intent['challenge_id'] is None
        and intent['cleanup'] is None, 'DURABLE_INITIAL_INTENT_REQUIRED')
    _uuid(intent['id'])
    # No identifier, ciphertext, token, decrypted bytes or arbitrary policy value
    # leaves this validator. The evidence contains only these fixed projections.
    return {'protocol_state': 'READY', 'protocol_epoch': 1, 'auth_phase': 'SIGNED_OUT',
            'auth_generation': 0, 'session_present': False, 'store_bound': False}


def _unprotect(raw):
    require(os.name == 'nt' and raw[:3] == b'DP1'
            and 3 < len(raw) <= 256 * 1024, 'REAL_WINDOWS_DP1_VAULT_REQUIRED')
    class Blob(ctypes.Structure):
        _fields_ = [('size', wintypes.DWORD), ('data', ctypes.POINTER(ctypes.c_ubyte))]
    protected = raw[3:]
    buffer = ctypes.create_string_buffer(protected)
    source = Blob(len(protected), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte)))
    result = Blob()
    unprotect = ctypes.windll.crypt32.CryptUnprotectData
    unprotect.argtypes = [ctypes.POINTER(Blob), ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(Blob)]
    unprotect.restype = wintypes.BOOL
    free = ctypes.windll.kernel32.LocalFree
    free.argtypes, free.restype = [ctypes.c_void_p], ctypes.c_void_p
    require(unprotect(ctypes.byref(source), None, None, None, None, 1,
                      ctypes.byref(result)), 'REAL_DPAPI_READ_REQUIRED')
    try:
        require(bool(result.data) and 0 < result.size <= 64 * 1024, 'DPAPI_PLAINTEXT_BOUND')
        return ctypes.string_at(result.data, result.size)
    finally:
        free(result.data)


def _invoke(exe, environment, cwd, rows, phase):
    row = {'phase': phase, 'pid': None, 'returncode': None, 'wait_completed': False,
           'timeout': False, 'direct_child_kill_requested': False,
           'descendant_census': 'NOT_OBSERVED', 'started': time.monotonic()}
    rows.append(row)
    process = subprocess.Popen([str(exe), '--initialize-new-pilot-profile'],
        cwd=cwd, env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, close_fds=True, creationflags=subprocess.CREATE_NO_WINDOW)
    row['pid'] = process.pid
    try:
        row['returncode'] = process.wait(timeout=120)
        row['wait_completed'] = True
    except subprocess.TimeoutExpired:
        row['timeout'] = True
        row['direct_child_kill_requested'] = True
        process.kill()
        try:
            row['returncode'] = process.wait(timeout=10)
            row['wait_completed'] = True
        except subprocess.TimeoutExpired:
            pass
        raise FrozenCLISmokeError('GENUINE_CLI_WAIT_TIMEOUT', {'processes': rows}) from None
    finally:
        row['finished'] = time.monotonic()
    return row['returncode']


def run_genuine_frozen_cli_smoke(executable, expected_program_hashes, expected_build_id,
                                  owned_smoke_root, closed_environment):
    """No default paths or discovery; root supplies a verified compiled package."""
    require(sys.platform == 'win32' and os.name == 'nt', 'MANAGED_WINDOWS_ONLY')
    require(type(expected_build_id) is str and re.fullmatch(r'[a-f0-9]{64}', expected_build_id),
            'EXACT_VERIFIED_BUILD_ID_REQUIRED')
    require(type(expected_program_hashes) is dict and 1 <= len(expected_program_hashes) <= 2048
            and all(type(k) is str and type(v) is str and re.fullmatch(r'[a-f0-9]{64}', v)
                    for k, v in expected_program_hashes.items()), 'VERIFIED_FULL_PROGRAM_HASH_MAP_REQUIRED')
    exe, owned = _lexical(executable), _lexical(owned_smoke_root)
    require(exe.name == 'StockAndSleeve.exe', 'GENUINE_PROGRAM_NAME_REQUIRED')
    _ancestors(exe.parent)
    _normal(exe)
    _ancestors(owned, include_leaf=False)
    require(not os.path.lexists(owned) and not owned.is_relative_to(exe.parent)
            and not exe.parent.is_relative_to(owned), 'NEW_OWNED_SMOKE_ROOT_REQUIRED')
    program_before = _tree(exe.parent, 256 * 1024 * 1024, 512 * 1024 * 1024, 2048)
    require({k: v['sha256'] for k, v in program_before['files'].items()} == expected_program_hashes,
            'ACTUAL_PROGRAM_MATCHES_VERIFIED_PACKAGE_REQUIRED')
    manifest = _json(_read(exe.parent / '_internal' / 'desktop_build.json', 512 * 1024))
    require(type(manifest) is dict and type(manifest.get('format_version')) is int
            and manifest['format_version'] == 1 and manifest.get('channel') == 'private-pilot'
            and manifest.get('build_id') == expected_build_id, 'PROGRAM_BUILD_ID_BINDING_REQUIRED')
    require(type(closed_environment) is dict and set(closed_environment) == ENV_KEYS
            and all(type(v) is str and '\x00' not in v for v in closed_environment.values()),
            'REVIEWED_CLOSED_ENVIRONMENT_REQUIRED')
    owned.mkdir(mode=0o700, exist_ok=False)
    owner = _identity(_normal(owned, directory=True))
    profile = owned / 'new-profile'
    environment = dict(closed_environment)
    for relative in ('home', 'home/AppData/Roaming', 'home/AppData/Local', 'tmp'):
        (owned / relative).mkdir(parents=True, exist_ok=True)
    environment.update(ROCA_DATA_HOME=str(profile), USERPROFILE=str(owned / 'home'),
        HOME=str(owned / 'home'), APPDATA=str(owned / 'home/AppData/Roaming'),
        LOCALAPPDATA=str(owned / 'home/AppData/Local'), TEMP=str(owned / 'tmp'),
        TMP=str(owned / 'tmp'))
    rows = []
    # Only the genuine compiled program may create this exact lexical leaf.
    require(not os.path.lexists(profile), 'NEW_PROFILE_LEAF_REQUIRED')
    require(_invoke(exe, environment, owned, rows, 'fresh-profile') == 0,
            'GENUINE_NEW_PROFILE_CLI_MUST_SUCCEED')
    require(_identity(_normal(owned, directory=True)) == owner, 'SMOKE_ROOT_OWNER_CHANGED')
    validate_report(_read(profile / 'pilot-provision.json', 4096), expected_build_id, str(profile))
    vault_path, policy_path = _durable_paths(profile)
    raw = _read(vault_path, 256 * 1024)
    plain = _unprotect(raw)
    try:
        projection = validate_durable(_read(policy_path, 16384), plain)
    finally:
        del plain
    before_refusal = _tree(profile, 16 * 1024 * 1024, 32 * 1024 * 1024, 64)
    require(_invoke(exe, environment, owned, rows, 'existing-profile-refusal') == 1,
            'EXISTING_PROFILE_CLI_MUST_REFUSE')
    require(_tree(profile, 16 * 1024 * 1024, 32 * 1024 * 1024, 64) == before_refusal,
            'REFUSAL_MUST_PRESERVE_EXACT_PROFILE')
    require(_tree(exe.parent, 256 * 1024 * 1024, 512 * 1024 * 1024, 2048) == program_before,
            'COMPILED_PROGRAM_BOOKENDS_CHANGED')
    require(_identity(_normal(owned, directory=True)) == owner, 'SMOKE_ROOT_OWNER_CHANGED')
    return {'format': 'stock-and-sleeve:genuine-frozen-cli-smoke:v1',
        'build_id': expected_build_id, 'processes': rows, 'durable': projection,
        'program_file_count': len(program_before['files']),
        'profile_files': {k: {'bytes': v['bytes'], 'sha256': v['sha256']}
                          for k, v in before_refusal['files'].items()},
        'fresh_profile_cli_passed': True, 'existing_profile_refused_unchanged': True,
        'program_bookends_unchanged': True, 'normal_app_or_browser_launched': False,
        'dpapi_plaintext_exported': False, 'cleanup': 'NOT_PERFORMED_PRESERVED'}
