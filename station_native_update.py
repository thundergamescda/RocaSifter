"""Offline, explicit, same-profile native updates. Publisher trust is DEFAULT-OFF.

Source candidate only. Nothing at import time creates a profile, opens a gate,
loads crypto/native libraries or starts a process. Original install evidence
and customer data are never rewritten by this module.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import sys
import threading
import time
from types import MappingProxyType
import urllib.request
import uuid
import weakref
import zipfile


CAPABILITY = 'stock-and-sleeve.native-installed-update.v1'
CAPABILITY_FORMAT = 'stock-and-sleeve:native-gate-capability:v1'
CONTROL_FORMAT = 'stock-and-sleeve:native-active-release:v1'
ENVELOPE_FORMAT = 'stock-and-sleeve:native-update-descriptor:v1'
PAYLOAD_FORMAT = 'stock-and-sleeve:native-update-release:v1'
INTENT_FORMAT = 'stock-and-sleeve:native-update-intent:v1'
TERMINAL_FORMAT = 'stock-and-sleeve:native-update-terminal:v1'
DOMAIN = b'StockAndSleeve/native-update/v1\x00'
MAX_COUNTER = 9007199254740991
HASH = re.compile(r'[a-f0-9]{64}\Z')
UUID = re.compile(r'[a-f0-9]{32}\Z')
TRUST_POLICY = MappingProxyType({'enabled': False, 'channel': None,
    'keys': MappingProxyType({}), 'revoked': (), 'allow_unstarted_rollback': False})
MESSAGES = {
    'NU_DISABLED': 'Updates aren’t available for this installation yet.',
    'NU_ORIGIN': 'This installation is not eligible for this update.',
    'NU_AMBIGUOUS': 'The workspace installation could not be identified safely.',
    'NU_CONTROL': 'The workspace update record could not be verified.',
    'NU_BUSY': 'This workspace is starting or being updated. Try again after it finishes.',
    'NU_INACTIVE': 'Open this workspace using its current installed shortcut.',
    'NU_CAPABILITY': 'The workspace startup permission could not be verified.',
    'NU_ORIGIN_CHANGED': 'The original installation record changed. Existing work was kept.',
    'NU_GATE_CHANGED': 'The workspace update lock changed. Existing work was kept.',
    'NU_ADMISSION': 'Workspace startup has not been confirmed.',
    'NU_DESCRIPTOR': 'The selected update information could not be verified.',
    'NU_TRUST': 'The selected update is not an approved release.',
    'NU_INCOMPATIBLE': 'The selected update is not compatible with this workspace.',
    'NU_ARCHIVE': 'The selected update files did not match their approved release.',
    'NU_PATH': 'The installation files could not be used safely.',
    'NU_DESTINATION': 'That update destination already exists. Existing files were kept.',
    'NU_SPACE': 'There is not enough free space to prepare this update.',
    'NU_LINK': 'The workspace shortcuts changed. Existing files were kept.',
    'NU_STOP': 'The running workspace did not confirm a safe stop.',
    'NU_STOP_TIMEOUT': 'The running workspace has not finished stopping.',
    'NU_PROCESS': 'The original workspace process could not be verified.',
    'NU_BROWSER': 'Close this workspace browser before updating. Its ownership must be verified.',
    'NU_BROWSER_RESTART': 'Close the app, install Google Chrome, then start this workspace again.',
    'NU_RECOVERY': 'This update needs recovery before the workspace can start.',
    'NU_CAS': 'The update record changed. Review the current workspace state.',
    'NU_RECEIPT': 'The update result could not be verified. Existing files were kept.',
    'NU_CONSENT': 'Confirm the update before continuing.',
    'NU_ROLLBACK': 'This release cannot be rolled back automatically after workspace admission.',
    'NU_INTERNAL': 'The update could not finish. Existing work was kept.',
}
PROCESS_OBSERVATION_MESSAGES = MappingProxyType({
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
})

PROCESS_IMAGE_CONTEXT_MESSAGES = MappingProxyType({
    'STOP_RUNTIME_REOPEN': 'The workspace runtime program could not be verified before the stop request.',
    'STOP_BROWSER_ROOT_REOPEN': 'The workspace browser program could not be verified before the stop request.',
})

CONTROL_KEYS = frozenset(('format', 'original_record_sha256', 'revision',
    'release_generation', 'phase', 'transaction_id', 'current_release',
    'candidate_release', 'previous_release', 'first_admission_generation',
    'last_terminal_receipt_sha256'))
RELEASE_KEYS = frozenset(('program_root', 'executable', 'version', 'build_id',
    'descriptor_sha256', 'package_sha256', 'program_manifest_sha256', 'capability',
    'profile_protocol', 'sequence'))
PAYLOAD_KEYS = frozenset(('format', 'product', 'channel', 'platform', 'release_id',
    'version', 'build_id', 'archive_sha256', 'archive_bytes', 'package_sha256',
    'program_manifest_sha256', 'origin_schema_min', 'origin_schema_max',
    'control_schema_min', 'control_schema_max', 'profile_protocol_min',
    'profile_protocol_max', 'capability', 'migration', 'sequence', 'not_before', 'expires_at'))
PHASES = frozenset(('COMMITTED_UNSTARTED', 'IDLE', 'PREPARED', 'STOPPING',
                   'LINKS_PREPARED', 'FIRST_ADMISSION', 'RECOVERY_REQUIRED'))
START_PHASES = frozenset(('COMMITTED_UNSTARTED', 'IDLE', 'FIRST_ADMISSION'))
_TOKEN = object()
_STARTUPS = weakref.WeakValueDictionary()
_CAPABILITIES = weakref.WeakValueDictionary()
_PREVIEWS = weakref.WeakValueDictionary()
_BUNDLES = weakref.WeakValueDictionary()


class NativeUpdateError(RuntimeError):
    def __init__(self, code):
        self.code = code if type(code) is str and code in MESSAGES else 'NU_INTERNAL'
        self.secondary_codes = ()
        super().__init__(self.code)


UpdateError = NativeUpdateError


def safe_message(error):
    code = getattr(error, 'code', None) if type(error) is NativeUpdateError else None
    if type(code) is str and code == 'NU_PROCESS':
        observation = getattr(error, '_process_observation', None)
        if type(observation) is str and observation in PROCESS_OBSERVATION_MESSAGES:
            if observation == 'IMAGE':
                context = getattr(error, '_process_image_context', None)
                if type(context) is str and context in PROCESS_IMAGE_CONTEXT_MESSAGES:
                    return PROCESS_IMAGE_CONTEXT_MESSAGES[context]
            return PROCESS_OBSERVATION_MESSAGES[observation]
    return MESSAGES.get(code, MESSAGES['NU_INTERNAL']) if type(code) is str else MESSAGES['NU_INTERNAL']


def _fail(code):
    raise NativeUpdateError(code)


def _require(value, code):
    if not value:
        _fail(code)


def _process_fail(observation):
    error = NativeUpdateError('NU_PROCESS')
    if type(observation) is str and observation in PROCESS_OBSERVATION_MESSAGES:
        error._process_observation = observation
    raise error


def _process_require(value, observation):
    if not value:
        _process_fail(observation)


def _tag_stop_image_context(error, context):
    if type(error) is not NativeUpdateError:
        return
    code = getattr(error, 'code', None)
    observation = getattr(error, '_process_observation', None)
    if (type(code) is str and code == 'NU_PROCESS'
            and type(observation) is str and observation == 'IMAGE'
            and type(context) is str and context in PROCESS_IMAGE_CONTEXT_MESSAGES):
        error._process_image_context = context

def _installer():
    import station_installer
    return station_installer


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            _fail('NU_CONTROL')
        value[key] = item
    return value


def _object(raw, limit=32768):
    _require(type(raw) is bytes and 0 < len(raw) <= limit and not raw.startswith(b'\xef\xbb\xbf'), 'NU_CONTROL')
    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique,
                           parse_float=_finite_float,
                           parse_constant=lambda _: _fail('NU_CONTROL'))
    except (ValueError, UnicodeError, RecursionError):
        _fail('NU_CONTROL')
    _require(type(value) is dict, 'NU_CONTROL')
    return value


def _finite_float(text):
    value = float(text)
    _require(math.isfinite(value), 'NU_CONTROL')
    return value


def _encoded(value, limit=32768):
    try:
        raw = (json.dumps(value, sort_keys=True, ensure_ascii=True,
            separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')
    except (TypeError, ValueError, UnicodeError, RecursionError):
        _fail('NU_CONTROL')
    _require(0 < len(raw) <= limit, 'NU_CONTROL')
    return raw


def _integer(value, minimum=0, maximum=MAX_COUNTER):
    return type(value) is int and minimum <= value <= maximum


def _hash(value):
    return type(value) is str and HASH.fullmatch(value) is not None


def _relative(value):
    _require(type(value) is str and '%' not in value, 'NU_PATH')
    try:
        return _installer()._relative(value, payload=False)
    except Exception:
        _fail('NU_PATH')


def _read(path, limit):
    try:
        return _installer()._read(path, limit)
    except (OSError, _installer().InstallerError):
        _fail('NU_PATH')


def _absolute(path):
    try:
        return _installer()._absolute(path)
    except (OSError, TypeError, _installer().InstallerError):
        _fail('NU_PATH')


def _origin_sha(origin):
    return _sha(origin.record_raw)


def _local(origin):
    return origin.installation.profile.parent.parent.parent


def _origin_release(origin):
    original = origin.installation
    return {'program_root': original.program.parent.parent.relative_to(_local(origin)).as_posix(),
        'executable': 'StockAndSleeve/StockAndSleeve.exe', 'version': origin.record['version'],
        'build_id': original.build_id, 'descriptor_sha256': None,
        'package_sha256': _sha(origin.package_raw), 'program_manifest_sha256': _sha(origin.manifest_raw),
        'capability': CAPABILITY, 'profile_protocol': 1, 'sequence': 0}


def _release_program(origin, release):
    _relative(release['program_root'])
    parts = release['program_root'].split('/')
    _require(len(parts) == 3 and parts[:2] == ['Programs', 'StockAndSleeve']
        and (parts[2] == origin.installation.tag or re.fullmatch(r'u-[a-f0-9]{32}', parts[2]))
        and release['executable'] == 'StockAndSleeve/StockAndSleeve.exe', 'NU_PATH')
    return _local(origin).joinpath(*parts, 'StockAndSleeve', 'StockAndSleeve.exe')


def _validate_release(value, origin):
    _require(type(value) is dict and set(value) == RELEASE_KEYS, 'NU_CONTROL')
    _release_program(origin, value)
    _require(type(value['version']) is str and _installer().VERSION.fullmatch(value['version'])
        and len(value['version']) <= 40 and all(_hash(value[key]) for key in
            ('build_id', 'package_sha256', 'program_manifest_sha256'))
        and value['capability'] == CAPABILITY and type(value['profile_protocol']) is int
        and value['profile_protocol'] == 1 and _integer(value['sequence']), 'NU_CONTROL')
    if value['descriptor_sha256'] is None:
        _require(value == _origin_release(origin), 'NU_CONTROL')
    else:
        _require(_hash(value['descriptor_sha256']) and value['sequence'] > 0, 'NU_CONTROL')
    return value


def _validate_control(value, origin):
    _require(type(value) is dict and set(value) == CONTROL_KEYS
        and value['format'] == CONTROL_FORMAT and value['original_record_sha256'] == _origin_sha(origin)
        and _integer(value['revision'], 1) and _integer(value['release_generation'], 1)
        and _integer(value['first_admission_generation'])
        and value['first_admission_generation'] <= value['release_generation']
        and type(value['phase']) is str and value['phase'] in PHASES
        and type(value['transaction_id']) is str and UUID.fullmatch(value['transaction_id'])
        and (value['last_terminal_receipt_sha256'] is None or _hash(value['last_terminal_receipt_sha256'])), 'NU_CONTROL')
    _validate_release(value['current_release'], origin)
    for key in ('candidate_release', 'previous_release'):
        if value[key] is not None:
            _validate_release(value[key], origin)
    _require((value['phase'] not in ('PREPARED', 'STOPPING', 'LINKS_PREPARED')
              or value['candidate_release'] is not None and value['previous_release'] == value['current_release'])
        and (value['phase'] != 'FIRST_ADMISSION'
             or value['first_admission_generation'] == value['release_generation']), 'NU_CONTROL')
    return value


def _control(origin):
    raw = _read(origin.installation.profile / 'active-release.json', 32768)
    value = _validate_control(_object(raw), origin)
    _require(_encoded(value) == raw, 'NU_CONTROL')
    return value, raw


def publisher_enabled():
    policy = TRUST_POLICY
    return bool(type(policy) in (dict, MappingProxyType) and policy.get('enabled') is True
        and type(policy.get('channel')) is str and 0 < len(policy['channel']) <= 48
        and type(policy.get('keys')) in (dict, MappingProxyType) and 1 <= len(policy['keys']) <= 8
        and all(type(key) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,48}', key)
            and type(raw) is bytes and len(raw) == 32 for key, raw in policy['keys'].items())
        and type(policy.get('revoked')) is tuple and type(policy.get('allow_unstarted_rollback')) is bool)


def _base64(value, limit):
    _require(type(value) is str and value.isascii() and len(value) <= ((limit + 2) // 3) * 4, 'NU_DESCRIPTOR')
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, UnicodeError):
        _fail('NU_DESCRIPTOR')
    _require(len(raw) <= limit and base64.b64encode(raw).decode('ascii') == value, 'NU_DESCRIPTOR')
    return raw


def _verify_signature(key, signature, message):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
    except (InvalidSignature, ValueError, TypeError):
        _fail('NU_TRUST')


def _verify_descriptor(raw, *, preparing=True):
    _require(publisher_enabled(), 'NU_DISABLED')
    envelope = _object(raw, 32768)
    _require(set(envelope) == {'format', 'algorithm', 'key_id', 'payload_b64', 'signature_b64'}
        and envelope['format'] == ENVELOPE_FORMAT and envelope['algorithm'] == 'Ed25519'
        and type(envelope['key_id']) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,48}', envelope['key_id'])
        and envelope['key_id'] in TRUST_POLICY['keys'] and envelope['key_id'] not in TRUST_POLICY['revoked'], 'NU_TRUST')
    payload_raw = _base64(envelope['payload_b64'], 16384)
    signature = _base64(envelope['signature_b64'], 64)
    _require(len(signature) == 64, 'NU_DESCRIPTOR')
    # Verification precedes any interpretation of signed payload JSON.
    _verify_signature(TRUST_POLICY['keys'][envelope['key_id']], signature, DOMAIN + payload_raw)
    value = _object(payload_raw, 16384)
    _require(set(value) == PAYLOAD_KEYS and value['format'] == PAYLOAD_FORMAT
        and value['product'] == 'StockAndSleeve' and value['platform'] == 'windows-amd64'
        and value['channel'] == TRUST_POLICY['channel'] and value['capability'] == CAPABILITY
        and value['migration'] == 'none' and type(value['release_id']) is str and UUID.fullmatch(value['release_id'])
        and type(value['version']) is str and _installer().VERSION.fullmatch(value['version'])
        and all(_hash(value[key]) for key in ('build_id', 'archive_sha256', 'package_sha256', 'program_manifest_sha256'))
        and _integer(value['archive_bytes'], 1) and value['archive_bytes'] <= 2 * 1024 ** 3
        and _integer(value['sequence'], 1) and _integer(value['not_before']) and _integer(value['expires_at'], 1), 'NU_DESCRIPTOR')
    for prefix, supported in (('origin_schema', 2), ('control_schema', 1), ('profile_protocol', 1)):
        _require(_integer(value[prefix + '_min'], 1) and _integer(value[prefix + '_max'], 1)
            and value[prefix + '_min'] <= supported <= value[prefix + '_max'], 'NU_INCOMPATIBLE')
    now = int(time.time())
    _require(value['not_before'] < value['expires_at']
        and (not preparing or value['not_before'] <= now < value['expires_at'])
        and _encoded(value, 16384) == payload_raw
        and _encoded(envelope, 32768) == raw, 'NU_TRUST')
    return value


def _current_image():
    return Path(sys.executable)


def _verify_release_files(origin, release):
    program = _release_program(origin, release)
    root = program.parent.parent
    package_raw = _read(root / 'package.json', 4096)
    manifest_raw = _read(root / 'ProgramSHA256.json', 2 * 1024 ** 2)
    installer = _installer()
    try:
        package = installer._package(package_raw)
        hashes = installer._manifest(manifest_raw)
        _require(package['build_id'] == release['build_id'] and package['version'] == release['version']
            and _sha(package_raw) == release['package_sha256']
            and _sha(manifest_raw) == release['program_manifest_sha256'], 'NU_ARCHIVE')
        installer._verify_program(program.parent, hashes, release['build_id'])
    except installer.InstallerError:
        _fail('NU_ARCHIVE')
    if release['descriptor_sha256'] is not None:
        descriptor_raw = _read(root / 'UpdateDescriptor.json', 32768)
        _require(_sha(descriptor_raw) == release['descriptor_sha256'], 'NU_TRUST')
        payload = _verify_descriptor(descriptor_raw, preparing=False)
        _require(payload['build_id'] == release['build_id'] and payload['sequence'] == release['sequence']
            and payload['package_sha256'] == release['package_sha256']
            and payload['program_manifest_sha256'] == release['program_manifest_sha256'], 'NU_TRUST')
    return program


def _capability(origin):
    profile = origin.installation.profile
    raw = _read(profile / 'native-update-capability.json', 4096)
    value = _object(raw, 4096)
    _require(set(value) == {'format', 'capability', 'original_record_sha256', 'original_receipt_sha256',
        'gate_relative', 'gate_identity', 'profile_protocol'} and value['format'] == CAPABILITY_FORMAT
        and value['capability'] == CAPABILITY and value['original_record_sha256'] == _origin_sha(origin)
        and value['original_receipt_sha256'] == _sha(origin.receipt_raw)
        and value['gate_relative'] == 'station_data/update.lock'
        and type(value['profile_protocol']) is int and value['profile_protocol'] == 1
        and type(value['gate_identity']) is dict and set(value['gate_identity']) == {'dev', 'ino'}
        and all(type(value['gate_identity'][key]) is int and 0 < value['gate_identity'][key] < 2 ** 128
                for key in ('dev', 'ino')) and _encoded(value, 4096) == raw, 'NU_CAPABILITY')
    gate = profile / 'station_data/update.lock'
    try:
        info = _installer()._normal(gate, directory=False)
    except (OSError, _installer().InstallerError):
        _fail('NU_GATE_CHANGED')
    # Classification has no admission authority. In particular it must not open
    # or read the byte range held by another process (or the original caller).
    _require(info.st_size == 1 and (info.st_dev, info.st_ino)
        == (value['gate_identity']['dev'], value['gate_identity']['ino']), 'NU_GATE_CHANGED')
    return value, raw, gate


class _ReadOnly:
    __slots__ = ()

    def __setattr__(self, key, value):
        if hasattr(self, key):
            raise AttributeError('Validated update evidence is read-only.')
        object.__setattr__(self, key, value)


class Startup(_ReadOnly):
    __slots__ = ('kind', 'origin', 'profile', 'record_path', 'running_executable',
                 'installation', '_control_raw', '_capability_raw', '__weakref__')

    def __init__(self, token, kind, origin, profile, record_path, running, installation,
                 control_raw=None, capability_raw=None):
        _require(token is _TOKEN, 'NU_CAPABILITY')
        self.kind, self.origin, self.profile, self.record_path = kind, origin, profile, record_path
        self.running_executable, self.installation = running, installation
        self._control_raw, self._capability_raw = control_raw, capability_raw
        _STARTUPS[id(self)] = self

    def __reduce__(self):
        raise TypeError('Private startup ownership is not serializable.')


def _startup(value):
    _require(type(value) is Startup and _STARTUPS.get(id(value)) is value, 'NU_CAPABILITY')
    return value


def _selected(origin, control, running):
    program = _verify_release_files(origin, control['current_release'])
    _require(_absolute(running) == _absolute(_current_image()) == program, 'NU_INACTIVE')
    original = origin.installation
    return _installer().ValidatedInstall(original.record_path, program, original.profile,
        original.port, control['current_release']['build_id'], original.tag, original.workspace_label)


def classify_startup(*, record_path=None, profile=None, running_executable=None):
    running = _current_image() if running_executable is None else Path(running_executable)
    profile_path = None if profile is None else Path(profile)
    candidate = None if record_path is None else Path(record_path)
    markers = ('native-install.json', 'active-release.json', 'native-update-capability.json')
    if candidate is None and profile_path is not None:
        if any(os.path.lexists(profile_path / name) for name in markers):
            candidate = profile_path / 'native-install.json'
    if candidate is None and os.name == 'nt' and getattr(sys, 'frozen', False) is True:
        from station_windows_shell import known_local_app_data
        local_app_data = known_local_app_data()
        programs = local_app_data / 'Programs/StockAndSleeve'
        profiles = local_app_data / 'StockAndSleeve/Profiles'
        running_absolute = _absolute(running)
        if running_absolute.is_relative_to(programs):
            program_record = running_absolute.parent.parent / 'native-install.json'
            _require(os.path.lexists(program_record), 'NU_AMBIGUOUS')
            value = _installer()._record_shape(_object(_read(program_record, 16384), 16384))
            candidate = Path(value['profile']) / 'native-install.json'
        elif profile_path is not None and _absolute(profile_path).is_relative_to(profiles):
            candidate = profile_path / 'native-install.json'
    if candidate is None:
        return Startup(_TOKEN, 'legacy', None, profile_path, None, running, None)
    _require(os.name == 'nt' and getattr(sys, 'frozen', False) is True, 'NU_ORIGIN')
    try:
        origin = _installer().validate_native_origin(candidate)
    except (OSError, _installer().InstallerError):
        _fail('NU_ORIGIN')
    _require(type(origin) is _installer().ValidatedOrigin
        and (profile_path is None or _absolute(profile_path) == origin.installation.profile), 'NU_AMBIGUOUS')
    unused, capability_raw, unused_gate = _capability(origin)
    control, control_raw = _control(origin)
    installation = _selected(origin, control, running)
    # Pending phases remain visible for an active image's explicit recovery UI.
    return Startup(_TOKEN, 'managed', origin, installation.profile, installation.record_path,
                   running, installation, control_raw, capability_raw)


def selected_installation(startup):
    value = _startup(startup)
    _require(value.kind == 'managed' and type(value.installation) is _installer().ValidatedInstall, 'NU_ORIGIN')
    return value.installation


def _lock_descriptor(stream, acquire):
    stream.seek(0)
    if os.name == 'nt':
        import msvcrt
        msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK if acquire else msvcrt.LK_UNLCK, 1)
    else:
        # Only the separately scoped, real two-process fixture uses this path.
        import fcntl
        fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB if acquire else fcntl.LOCK_UN)


class GateCapability:
    __slots__ = ('startup', '_stream', '_pid', '_thread', '_closed', '_prepared',
                 '_gate_info', '_gate_opened', '_control_raw', 'installation', '__weakref__')

    def __init__(self, token, startup):
        _require(token is _TOKEN and _startup(startup).kind == 'managed', 'NU_CAPABILITY')
        self.startup, self._pid, self._thread = startup, os.getpid(), threading.get_ident()
        self._stream, self._closed, self._prepared = None, False, False
        self.installation = startup.installation
        unused, capability_raw, gate = _capability(startup.origin)
        _require(capability_raw == startup._capability_raw, 'NU_CAPABILITY')
        before = _installer()._normal(gate, directory=False)
        stream = gate.open('r+b', buffering=0)  # Existing file only: NEVER a+b/create/bootstrap.
        try:
            opened = os.fstat(stream.fileno())
            _require(_installer()._file_views_match(before, opened, opened, before), 'NU_GATE_CHANGED')
            _lock_descriptor(stream, True)
        except OSError:
            stream.close()
            _fail('NU_BUSY')
        except BaseException:
            stream.close()
            raise
        self._stream, self._gate_info, self._gate_opened = stream, before, opened
        _CAPABILITIES[id(self)] = self
        try:
            _refresh_gate(self)
        except BaseException as error:
            try:
                self.close()
            except BaseException:
                _secondary(error)
            raise

    def __enter__(self):
        _owned(self)
        return self

    def __exit__(self, unused_type, unused_value, unused_traceback):
        try:
            self.close()
        except BaseException:
            if unused_value is None:
                raise
            _secondary(unused_value)

    def __reduce__(self):
        raise TypeError('Original gate ownership is not serializable.')

    def close(self):
        if self._closed:
            return
        _require(self._pid == os.getpid() and self._thread == threading.get_ident(), 'NU_CAPABILITY')
        self._closed = True
        _CAPABILITIES.pop(id(self), None)
        if self._stream is not None:
            try:
                _lock_descriptor(self._stream, False)
            finally:
                self._stream.close()


def _owned(cap):
    _require(type(cap) is GateCapability and _CAPABILITIES.get(id(cap)) is cap
        and not cap._closed and cap._pid == os.getpid() and cap._thread == threading.get_ident()
        and cap._stream is not None and not cap._stream.closed, 'NU_CAPABILITY')
    gate = cap.startup.origin.installation.profile / 'station_data/update.lock'
    after = _installer()._normal(gate, directory=False)
    opened = os.fstat(cap._stream.fileno())
    _require(_installer()._file_views_match(cap._gate_info, cap._gate_opened, opened, after), 'NU_GATE_CHANGED')
    position = cap._stream.tell()
    try:
        cap._stream.seek(0)
        _require(cap._stream.read(2) == b'\x00', 'NU_GATE_CHANGED')
    finally:
        cap._stream.seek(position)
    finished = os.fstat(cap._stream.fileno())
    _require(_installer()._file_views_match(cap._gate_info, cap._gate_opened,
        finished, _installer()._normal(gate, directory=False)), 'NU_GATE_CHANGED')
    return cap


def _secondary(error):
    if type(error) is NativeUpdateError:
        error.secondary_codes = (*error.secondary_codes[:7], 'NU_PROCESS')


def _cleanup(ops, cap, primary):
    failures = []
    if ops is not None:
        try:
            failures.extend(ops.close())
        except BaseException:
            failures.append('NU_PROCESS')
    try:
        cap.close()
    except BaseException:
        failures.append('NU_PROCESS')
    if failures:
        if primary is None:
            _process_fail('CLEANUP')
        _secondary(primary)


def _refresh_gate(cap):
    _owned(cap)
    try:
        origin = _installer().validate_native_origin(cap.startup.record_path)
    except (OSError, _installer().InstallerError):
        _fail('NU_ORIGIN_CHANGED')
    _require(origin.record_raw == cap.startup.origin.record_raw
        and origin.receipt_raw == cap.startup.origin.receipt_raw, 'NU_ORIGIN_CHANGED')
    unused, raw, unused_gate = _capability(origin)
    _require(raw == cap.startup._capability_raw, 'NU_CAPABILITY')
    value, control_raw = _control(origin)
    cap._control_raw = control_raw
    return value


def acquire_startup(startup):
    cap = GateCapability(_TOKEN, _startup(startup))
    try:
        control = _object(cap._control_raw)
        _require(control['phase'] in START_PHASES, 'NU_RECOVERY')
        _check_terminal(cap.startup.origin, control)
        return cap
    except BaseException as error:
        try:
            cap.close()
        except BaseException:
            _secondary(error)
        raise


def _cas_control(cap, expected_raw, value):
    _owned(cap)
    origin = cap.startup.origin
    old = _validate_control(_object(expected_raw), origin)
    _validate_control(value, origin)
    _require(value['revision'] == old['revision'] + 1
        and old['release_generation'] <= value['release_generation'] <= old['release_generation'] + 1
        and value['first_admission_generation'] >= old['first_admission_generation'], 'NU_CAS')
    raw = _encoded(value)  # Fully encode and bound BEFORE any publication effect.
    destination = origin.installation.profile / 'active-release.json'
    _require(_read(destination, 32768) == expected_raw, 'NU_CAS')
    temporary = destination.with_name('.active-release-' + uuid.uuid4().hex + '.tmp')
    _require(not os.path.lexists(temporary), 'NU_DESTINATION')
    with temporary.open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    _require(_read(temporary, 32768) == raw and _read(destination, 32768) == expected_raw, 'NU_CAS')
    _owned(cap)
    os.replace(temporary, destination)
    _require(_read(destination, 32768) == raw, 'NU_CAS')
    cap._control_raw = raw
    return raw


def begin_admission(capability):
    cap = _owned(capability)
    control = _refresh_gate(cap)
    _require(control['phase'] in START_PHASES, 'NU_RECOVERY')
    _check_terminal(cap.startup.origin, control)
    cap.installation = _selected(cap.startup.origin, control, cap.startup.running_executable)
    if control['first_admission_generation'] != control['release_generation']:
        value = dict(control, revision=control['revision'] + 1, phase='FIRST_ADMISSION',
                     first_admission_generation=control['release_generation'])
        _cas_control(cap, cap._control_raw, value)
    cap._prepared = True
    return cap.installation


def verify_admission_capability(capability, *, profile, running_executable=None):
    cap = _owned(capability)
    _require(cap._prepared and _absolute(profile) == cap.installation.profile
        and _absolute(_current_image() if running_executable is None else running_executable)
            == cap.installation.program, 'NU_ADMISSION')
    expected = cap._control_raw
    control = _refresh_gate(cap)
    raw = cap._control_raw
    _require(raw == expected and control['phase'] in START_PHASES
        and control['first_admission_generation'] == control['release_generation'], 'NU_ADMISSION')
    return cap.installation


def _provision_fresh(transaction, record_raw, prepared_success_receipt_raw):
    installer = _installer()
    _require(type(transaction) is installer.InstallTransaction and type(transaction.files) is installer._OwnedFiles
        and transaction.prepared is True and transaction.commit_published is False
        and transaction.record_raw == record_raw and installer._child_fact_valid(transaction.child, completed=True)
        and _read(transaction.record_path, 16384) == record_raw
        and not os.path.lexists(transaction.receipt_path), 'NU_ORIGIN')
    record = installer._record_shape(installer._object(record_raw, 16384))
    installer._successful_receipt(prepared_success_receipt_raw, record_raw, record)
    build = installer._object(_read(transaction.program_root / '_internal/desktop_build.json', 2 * 1024 ** 2), 2 * 1024 ** 2)
    _require(type(build.get('input_sha256')) is dict and {'station_native_update.py', 'station_desktop.py',
        'station_installer.py', 'roca_to_square.py'} <= set(build['input_sha256']), 'NU_ORIGIN')
    profile = transaction.profile
    paths = (profile / 'station_data/update.lock', profile / 'native-update-capability.json',
             profile / 'active-release.json', profile / 'native-update-transactions')
    _require(all(not os.path.lexists(path) for path in paths), 'NU_DESTINATION')
    transaction.files.write(paths[0], b'\x00')
    info = installer._normal(paths[0], directory=False)
    capability = {'format': CAPABILITY_FORMAT, 'capability': CAPABILITY,
        'original_record_sha256': _sha(record_raw), 'original_receipt_sha256': _sha(prepared_success_receipt_raw),
        'gate_relative': 'station_data/update.lock', 'gate_identity': {'dev': info.st_dev, 'ino': info.st_ino},
        'profile_protocol': 1}
    original = {'program_root': transaction.version_root.relative_to(transaction.folders.local_app_data).as_posix(),
        'executable': 'StockAndSleeve/StockAndSleeve.exe', 'version': transaction.bundle.version,
        'build_id': transaction.bundle.build_id, 'descriptor_sha256': None,
        'package_sha256': _sha(transaction.bundle.package_raw),
        'program_manifest_sha256': _sha(transaction.bundle.manifest_raw),
        'capability': CAPABILITY, 'profile_protocol': 1, 'sequence': 0}
    control = {'format': CONTROL_FORMAT, 'original_record_sha256': _sha(record_raw), 'revision': 1,
        'release_generation': 1, 'phase': 'COMMITTED_UNSTARTED', 'transaction_id': transaction.txid,
        'current_release': original, 'candidate_release': None, 'previous_release': None,
        'first_admission_generation': 0, 'last_terminal_receipt_sha256': None}
    transaction.files.write(paths[1], _encoded(capability, 4096))
    transaction.files.write(paths[2], _encoded(control))
    transaction.files.directory(paths[3], new=True)


class VerifiedBundle(_ReadOnly):
    __slots__ = ('archive', 'descriptor_raw', 'payload', 'metadata', 'program_hashes',
        'manifest_raw', 'package_raw', 'marker_raw', 'archive_sha256', 'archive_bytes',
        'program_bytes', '__weakref__')

    def __init__(self, token, archive, descriptor_raw, payload, inspected):
        _require(token is _TOKEN, 'NU_DESCRIPTOR')
        self.archive, self.descriptor_raw = archive, descriptor_raw
        self.payload = MappingProxyType(dict(payload))
        self.metadata = MappingProxyType(inspected['metadata'])
        self.program_hashes = MappingProxyType(inspected['hashes'])
        self.manifest_raw, self.package_raw, self.marker_raw = (
            inspected[key] for key in ('manifest_raw', 'package_raw', 'marker_raw'))
        self.archive_sha256, self.archive_bytes = inspected['archive_sha256'], inspected['archive_bytes']
        self.program_bytes = inspected['program_bytes']
        _BUNDLES[id(self)] = self

    def __reduce__(self):
        raise TypeError('Verified bundle ownership is not serializable.')


def _pe_x64(raw):
    if len(raw) < 128 or raw[:2] != b'MZ':
        return False
    offset = int.from_bytes(raw[60:64], 'little')
    return bool(64 <= offset <= 1024 * 1024 and offset + 26 <= len(raw)
        and raw[offset:offset + 4] == b'PE\x00\x00'
        and int.from_bytes(raw[offset + 4:offset + 6], 'little') == 0x8664
        and int.from_bytes(raw[offset + 24:offset + 26], 'little') == 0x20b)


def _hash_path(path, limit):
    installer = _installer()
    before = installer._normal(path, directory=False)
    _require(0 <= before.st_size <= limit, 'NU_ARCHIVE')
    digest, total = hashlib.sha256(), 0
    with path.open('rb') as stream:
        opened = os.fstat(stream.fileno())
        _require(installer._file_views_match(before, opened, opened, before), 'NU_PATH')
        while chunk := stream.read(1024 * 1024):
            total += len(chunk)
            _require(total <= limit and total <= before.st_size, 'NU_ARCHIVE')
            digest.update(chunk)
        finished = os.fstat(stream.fileno())
    _require(total == before.st_size and installer._file_views_match(before, opened, finished,
        installer._normal(path, directory=False)), 'NU_PATH')
    return digest.hexdigest(), total


def _member_hash(archive, row, *, pe=False):
    digest, total, prefix = hashlib.sha256(), 0, bytearray()
    with archive.open(row, 'r') as stream:
        while chunk := stream.read(1024 * 1024):
            total += len(chunk)
            _require(total <= row.file_size and total <= 512 * 1024 ** 2, 'NU_ARCHIVE')
            digest.update(chunk)
            if pe and len(prefix) < 1024 * 1024 + 26:
                prefix.extend(chunk[:1024 * 1024 + 26 - len(prefix)])
    # Reading through EOF also requires ZipExtFile's original CRC check.
    _require(total == row.file_size, 'NU_ARCHIVE')
    return digest.hexdigest(), total, bytes(prefix)


def _zip_preflight(stream, size):
    """Bound actual central records BEFORE ZipFile allocates its directory.

    Single-disk standard ZIP and fixed ZIP64 end records are supported. Self-
    extracting prefixes, split volumes, extensible/ambiguous ZIP64 end layouts
    and extra data between central directory and end records are unsupported.
    """
    _require(type(size) is int and 22 <= size <= 2 * 1024 ** 3, 'NU_ARCHIVE')
    tail_size = min(size, 65535 + 22)
    stream.seek(size - tail_size)
    tail = stream.read(tail_size)
    _require(len(tail) == tail_size, 'NU_ARCHIVE')
    found = tail.rfind(b'PK\x05\x06')
    _require(found >= 0 and found + 22 <= len(tail), 'NU_ARCHIVE')
    signature, disk, cd_disk, disk_count, count, cd_bytes, cd_offset, comment = struct.unpack_from('<4s4H2LH', tail, found)
    end_offset = size - tail_size + found
    _require(signature == b'PK\x05\x06' and disk == cd_disk == 0
        and found + 22 + comment == len(tail), 'NU_ARCHIVE')
    sentinel = count == 0xffff or disk_count == 0xffff or cd_bytes == 0xffffffff or cd_offset == 0xffffffff
    locator = b''
    if end_offset >= 20:
        stream.seek(end_offset - 20)
        locator = stream.read(20)
    central_end = end_offset
    if locator[:4] == b'PK\x06\x07':
        unused, locator_disk, zip64_offset, disks = struct.unpack('<4sLQL', locator)
        _require(locator_disk == 0 and disks == 1 and 0 <= zip64_offset <= end_offset - 76, 'NU_ARCHIVE')
        stream.seek(zip64_offset)
        record = stream.read(56)
        _require(len(record) == 56, 'NU_ARCHIVE')
        sig64, record_size, made, needed, disk64, cd_disk64, disk_count64, count64, bytes64, offset64 = struct.unpack('<4sQHHLLQQQQ', record)
        _require(sig64 == b'PK\x06\x06' and record_size == 44 and needed <= 63
            and disk64 == cd_disk64 == 0 and disk_count64 == count64
            and zip64_offset + 56 == end_offset - 20
            and disk_count in (0xffff, count64) and count in (0xffff, count64)
            and cd_bytes in (0xffffffff, bytes64) and cd_offset in (0xffffffff, offset64), 'NU_ARCHIVE')
        count, cd_bytes, cd_offset, central_end = count64, bytes64, offset64, zip64_offset
    else:
        _require(not sentinel and disk_count == count, 'NU_ARCHIVE')
    _require(1 <= count <= 8192 and count * 46 <= cd_bytes <= 8 * 1024 ** 2
        and 0 <= cd_offset <= size and cd_offset + cd_bytes == central_end, 'NU_ARCHIVE')
    stream.seek(cd_offset)
    central = stream.read(cd_bytes)
    _require(len(central) == cd_bytes, 'NU_ARCHIVE')
    position, actual, minimum_local = 0, 0, None
    while position < len(central):
        _require(position + 46 <= len(central) and central[position:position + 4] == b'PK\x01\x02', 'NU_ARCHIVE')
        name, extra, note, volume = struct.unpack_from('<4H', central, position + 28)
        _require(name > 0 and volume == 0, 'NU_ARCHIVE')
        raw_name = central[position + 46:position + 46 + name]
        _require(len(raw_name) == name and b'\x00' not in raw_name, 'NU_ARCHIVE')
        local_offset = struct.unpack_from('<L', central, position + 42)[0]
        _require(local_offset != 0xffffffff and local_offset + 30 <= cd_offset, 'NU_ARCHIVE')
        minimum_local = local_offset if minimum_local is None else min(minimum_local, local_offset)
        position += 46 + name + extra + note
        actual += 1
        _require(position <= len(central) and actual <= 8192, 'NU_ARCHIVE')
    _require(position == len(central) and actual == count and minimum_local == 0, 'NU_ARCHIVE')
    stream.seek(0)
    _require(stream.read(4) == b'PK\x03\x04', 'NU_ARCHIVE')
    return count


@contextmanager
def _bounded_zip(path):
    installer = _installer()
    before = installer._normal(path, directory=False)
    with path.open('rb') as stream:
        opened = os.fstat(stream.fileno())
        _require(installer._file_views_match(before, opened, opened, before), 'NU_PATH')
        expected = _zip_preflight(stream, before.st_size)
        with zipfile.ZipFile(stream) as archive:
            _require(len(archive.infolist()) == expected, 'NU_ARCHIVE')
            yield archive
        finished = os.fstat(stream.fileno())
    _require(installer._file_views_match(before, opened, finished,
        installer._normal(path, directory=False)), 'NU_PATH')


def _inspect_archive(archive):
    installer = _installer()
    archive_sha, archive_bytes = _hash_path(archive, 2 * 1024 ** 3)
    try:
        with _bounded_zip(archive) as bundle:
            infos = bundle.infolist()
            _require(1 <= len(infos) <= 8192 and len({row.filename.casefold() for row in infos}) == len(infos)
                and all(not row.is_dir() and not row.flag_bits & 1
                    and stat.S_IFMT(row.external_attr >> 16) in (0, stat.S_IFREG)
                    and 0 <= row.file_size <= 512 * 1024 ** 2 for row in infos)
                and sum(row.file_size for row in infos) <= 2 * 1024 ** 3, 'NU_ARCHIVE')
            table = {row.filename: row for row in infos}
            for name in table:
                _relative(name)
            for name, limit in (('package.json', 4096), ('NativeInstall.json', 4096),
                    ('ProgramSHA256.json', 2 * 1024 ** 2), ('EvidenceSHA256.json', 2 * 1024 ** 2),
                    ('StockAndSleeve/_internal/desktop_build.json', 2 * 1024 ** 2), ('READ ME FIRST.txt', 1024 ** 2)):
                _require(name in table and table[name].file_size <= limit, 'NU_ARCHIVE')
            package_raw, manifest_raw, marker_raw = (bundle.read(name) for name in
                ('package.json', 'ProgramSHA256.json', 'NativeInstall.json'))
            metadata, hashes = installer._package(package_raw), installer._manifest(manifest_raw)
            installer._entry(marker_raw, metadata, manifest_raw)
            _require(metadata['schema'] == 2 and metadata['kind'] == 'shared-native', 'NU_INCOMPATIBLE')
            evidence = _object(bundle.read('EvidenceSHA256.json'), 2 * 1024 ** 2)
            _require(len(evidence) <= 128 and all(_hash(item) for item in evidence.values()), 'NU_ARCHIVE')
            for name in evidence:
                _relative(name)
            top = {'package.json', 'ProgramSHA256.json', 'NativeInstall.json', 'EvidenceSHA256.json', 'READ ME FIRST.txt'}
            _require(set(table) == top | {'StockAndSleeve/' + name for name in hashes}
                | {'Test results/' + name for name in evidence}, 'NU_ARCHIVE')
            program_bytes = 0
            for row in infos:
                hashed, length, prefix = _member_hash(bundle, row,
                    pe=row.filename == 'StockAndSleeve/StockAndSleeve.exe')
                if row.filename.startswith('StockAndSleeve/'):
                    name = row.filename[len('StockAndSleeve/'):]
                    _require(hashed == hashes[name], 'NU_ARCHIVE')
                    program_bytes += length
                    if name == 'StockAndSleeve.exe':
                        _require(_pe_x64(prefix), 'NU_INCOMPATIBLE')
                elif row.filename.startswith('Test results/'):
                    _require(hashed == evidence[row.filename[len('Test results/'):]], 'NU_ARCHIVE')
            build = _object(bundle.read('StockAndSleeve/_internal/desktop_build.json'), 2 * 1024 ** 2)
            inputs = build.get('input_sha256')
            _require(type(build.get('format_version')) is int and build['format_version'] == 1
                and type(build.get('channel')) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,48}', build['channel'])
                and build.get('build_id') == metadata['build_id']
                and build.get('native_installer_protocol') == 'stock-and-sleeve.native-install-entry.v1'
                and type(inputs) is dict and 1 <= len(inputs) <= 4096
                and {'station_native_update.py', 'station_desktop.py', 'station_installer.py', 'roca_to_square.py'} <= set(inputs)
                and all(type(name) is str and _hash(item) for name, item in inputs.items()), 'NU_INCOMPATIBLE')
            for name in inputs:
                _relative(name)
            _require(_sha(json.dumps(inputs, sort_keys=True, separators=(',', ':')).encode('utf-8'))
                == metadata['build_id'], 'NU_INCOMPATIBLE')
    except NativeUpdateError:
        raise
    except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError, UnicodeError, ValueError, installer.InstallerError):
        _fail('NU_ARCHIVE')
    _require(_hash_path(archive, 2 * 1024 ** 3) == (archive_sha, archive_bytes), 'NU_ARCHIVE')
    return {'metadata': metadata, 'channel': build['channel'], 'hashes': hashes, 'manifest_raw': manifest_raw,
        'package_raw': package_raw, 'marker_raw': marker_raw, 'archive_sha256': archive_sha,
        'archive_bytes': archive_bytes, 'program_bytes': program_bytes}


def verify_bundle(archive_path, descriptor_path):
    descriptor_raw = _read(_absolute(descriptor_path), 32768)
    payload = _verify_descriptor(descriptor_raw)
    archive = _absolute(archive_path)
    inspected = _inspect_archive(archive)
    _require(payload['archive_sha256'] == inspected['archive_sha256']
        and payload['archive_bytes'] == inspected['archive_bytes']
        and payload['channel'] == inspected['channel']
        and payload['build_id'] == inspected['metadata']['build_id']
        and payload['version'] == inspected['metadata']['version']
        and payload['package_sha256'] == _sha(inspected['package_raw'])
        and payload['program_manifest_sha256'] == _sha(inspected['manifest_raw']), 'NU_ARCHIVE')
    return VerifiedBundle(_TOKEN, archive, descriptor_raw, payload, inspected)


def descriptor_payload_for_archive(archive_path, *, release_id, sequence, channel, not_before, expires_at):
    _require(type(release_id) is str and UUID.fullmatch(release_id) and _integer(sequence, 1)
        and type(channel) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,48}', channel)
        and _integer(not_before) and _integer(expires_at, 1) and not_before < expires_at, 'NU_DESCRIPTOR')
    inspected = _inspect_archive(_absolute(archive_path))
    _require(channel == inspected['channel'], 'NU_INCOMPATIBLE')
    value = {'format': PAYLOAD_FORMAT, 'product': 'StockAndSleeve', 'channel': channel,
        'platform': 'windows-amd64', 'release_id': release_id, 'version': inspected['metadata']['version'],
        'build_id': inspected['metadata']['build_id'], 'archive_sha256': inspected['archive_sha256'],
        'archive_bytes': inspected['archive_bytes'], 'package_sha256': _sha(inspected['package_raw']),
        'program_manifest_sha256': _sha(inspected['manifest_raw']), 'origin_schema_min': 2,
        'origin_schema_max': 2, 'control_schema_min': 1, 'control_schema_max': 1,
        'profile_protocol_min': 1, 'profile_protocol_max': 1, 'capability': CAPABILITY,
        'migration': 'none', 'sequence': sequence, 'not_before': not_before, 'expires_at': expires_at}
    return _encoded(value, 16384)


class UpdatePreview(_ReadOnly):
    __slots__ = ('startup', 'bundle', '_control_raw', 'workspace_label', 'current_build_id',
                 'current_version', 'candidate_build_id', 'candidate_version', '__weakref__')

    def __init__(self, token, startup, bundle, control, raw):
        _require(token is _TOKEN, 'NU_CAPABILITY')
        self.startup, self.bundle, self._control_raw = startup, bundle, raw
        self.workspace_label = startup.installation.workspace_label
        self.current_build_id, self.current_version = (control['current_release'][name] for name in ('build_id', 'version'))
        self.candidate_build_id, self.candidate_version = bundle.payload['build_id'], bundle.payload['version']
        _PREVIEWS[id(self)] = self

    def __reduce__(self):
        raise TypeError('Update approval is not serializable.')


def preview_offline_update(startup, archive_path, descriptor_path):
    startup = _startup(startup)
    _require(startup.kind == 'managed' and publisher_enabled(), 'NU_DISABLED')
    control, raw = _control(startup.origin)
    _require(control['phase'] in START_PHASES, 'NU_RECOVERY')
    _selected(startup.origin, control, startup.running_executable)
    bundle = verify_bundle(archive_path, descriptor_path)
    _require(bundle.payload['sequence'] > max(control['current_release']['sequence'],
            0 if control['previous_release'] is None else control['previous_release']['sequence'])
        and bundle.payload['build_id'] != control['current_release']['build_id'], 'NU_INCOMPATIBLE')
    target = _local(startup.origin) / 'Programs/StockAndSleeve' / ('u-' + bundle.payload['release_id'])
    _require(not os.path.lexists(target), 'NU_DESTINATION')
    _installer()._ancestors(target, leaf=False)
    _installer()._path_budget(target / 'StockAndSleeve/StockAndSleeve.exe')
    _require(shutil.disk_usage(target.parent).free >= bundle.program_bytes * 2 + 16 * 1024 ** 2, 'NU_SPACE')
    return UpdatePreview(_TOKEN, startup, bundle, control, raw)


@dataclass(frozen=True)
class UpdateOutcome:
    status: str
    committed: bool
    revision: int
    release_generation: int
    transaction_id: str | None
    code: str | None


class _NativeOps:
    """Lazy x64 Win32 bindings. Every returned handle is owned immediately.

    No global process enumeration, assignment after launch, termination, window
    messages, suspended launch, breakaway or kill-on-close policy is used.
    """
    def __init__(self):
        _process_require(os.name == 'nt' and sys.getwindowsversion().major >= 10, 'PLATFORM')
        import ctypes as c
        from ctypes import wintypes as w
        _process_require(c.sizeof(c.c_void_p) == 8, 'PLATFORM')
        self.c, self.w, self.handles, self.cleanup_failures = c, w, set(), []
        self.k = c.WinDLL('kernel32', use_last_error=True, winmode=0x00000800)
        self.u = c.WinDLL('user32', use_last_error=True, winmode=0x00000800)
        class SA(c.Structure):
            _fields_ = [('length', w.DWORD), ('descriptor', c.c_void_p), ('inherit', w.BOOL)]
        class SI(c.Structure):
            _fields_ = [('cb', w.DWORD), ('reserved', w.LPWSTR), ('desktop', w.LPWSTR),
                ('title', w.LPWSTR), ('x', w.DWORD), ('y', w.DWORD), ('xs', w.DWORD),
                ('ys', w.DWORD), ('xc', w.DWORD), ('yc', w.DWORD), ('fill', w.DWORD),
                ('flags', w.DWORD), ('show', w.WORD), ('reserved2size', w.WORD),
                ('reserved2', c.c_void_p), ('stdin', w.HANDLE), ('stdout', w.HANDLE), ('stderr', w.HANDLE)]
        class SIX(c.Structure):
            _fields_ = [('si', SI), ('attributes', c.c_void_p)]
        class PI(c.Structure):
            _fields_ = [('process', w.HANDLE), ('thread', w.HANDLE), ('pid', w.DWORD), ('tid', w.DWORD)]
        class ACCOUNT(c.Structure):
            _fields_ = [('user', c.c_longlong), ('kernel', c.c_longlong),
                ('period_user', c.c_longlong), ('period_kernel', c.c_longlong),
                ('faults', w.DWORD), ('total', w.DWORD), ('active', w.DWORD), ('terminated', w.DWORD)]
        class LIMIT(c.Structure):
            _fields_ = [('process_time', c.c_longlong), ('job_time', c.c_longlong),
                ('flags', w.DWORD), ('min_ws', c.c_size_t), ('max_ws', c.c_size_t),
                ('active_limit', w.DWORD), ('affinity', c.c_size_t),
                ('priority', w.DWORD), ('scheduling', w.DWORD)]
        class GUI(c.Structure):
            _fields_ = [('cb', w.DWORD), ('flags', w.DWORD), ('active', w.HWND),
                ('focus', w.HWND), ('capture', w.HWND), ('menu', w.HWND),
                ('move', w.HWND), ('caret', w.HWND), ('rect', w.RECT)]
        _process_require(tuple(c.sizeof(x) for x in (SA, SI, SIX, PI, ACCOUNT, LIMIT, GUI))
            == (24, 104, 112, 24, 48, 64, 72), 'PLATFORM')
        self.SA, self.SIX, self.PI, self.ACCOUNT, self.LIMIT, self.GUI = SA, SIX, PI, ACCOUNT, LIMIT, GUI
        bindings = (
            ('CreateJobObjectW', [c.c_void_p, w.LPCWSTR], w.HANDLE),
            ('OpenJobObjectW', [w.DWORD, w.BOOL, w.LPCWSTR], w.HANDLE),
            ('QueryInformationJobObject', [w.HANDLE, c.c_int, c.c_void_p, w.DWORD, c.c_void_p], w.BOOL),
            ('IsProcessInJob', [w.HANDLE, w.HANDLE, c.POINTER(w.BOOL)], w.BOOL),
            ('InitializeProcThreadAttributeList', [c.c_void_p, w.DWORD, w.DWORD, c.POINTER(c.c_size_t)], w.BOOL),
            ('UpdateProcThreadAttribute', [c.c_void_p, w.DWORD, c.c_size_t, c.c_void_p, c.c_size_t, c.c_void_p, c.c_void_p], w.BOOL),
            ('DeleteProcThreadAttributeList', [c.c_void_p], None),
            ('CreateFileW', [w.LPCWSTR, w.DWORD, w.DWORD, c.POINTER(SA), w.DWORD, w.DWORD, w.HANDLE], w.HANDLE),
            ('CreateProcessW', [w.LPCWSTR, w.LPWSTR, c.c_void_p, c.c_void_p, w.BOOL, w.DWORD, c.c_void_p, w.LPCWSTR, c.POINTER(SIX), c.POINTER(PI)], w.BOOL),
            ('OpenProcess', [w.DWORD, w.BOOL, w.DWORD], w.HANDLE),
            ('GetProcessId', [w.HANDLE], w.DWORD),
            ('GetProcessTimes', [w.HANDLE, c.POINTER(w.FILETIME), c.POINTER(w.FILETIME), c.POINTER(w.FILETIME), c.POINTER(w.FILETIME)], w.BOOL),
            ('QueryFullProcessImageNameW', [w.HANDLE, w.DWORD, w.LPWSTR, c.POINTER(w.DWORD)], w.BOOL),
            ('WaitForSingleObject', [w.HANDLE, w.DWORD], w.DWORD),
            ('GetExitCodeProcess', [w.HANDLE, c.POINTER(w.DWORD)], w.BOOL),
            ('CloseHandle', [w.HANDLE], w.BOOL))
        for name, args, result in bindings:
            function = getattr(self.k, name); function.argtypes, function.restype = args, result
        for name, args, result in (
            ('GetGUIThreadInfo', [w.DWORD, c.POINTER(GUI)], w.BOOL),
            ('GetWindowThreadProcessId', [w.HWND, c.POINTER(w.DWORD)], w.DWORD),
            ('GetClassNameW', [w.HWND, w.LPWSTR, c.c_int], c.c_int)):
            function = getattr(self.u, name); function.argtypes, function.restype = args, result

    def _register(self, handle):
        value = int(handle or 0)
        _process_require(value not in (0, 2 ** 64 - 1), 'HANDLE')
        self.handles.add(value)
        return value

    def close_handle(self, handle):
        if handle in self.handles:
            _process_require(bool(self.k.CloseHandle(handle)), 'CLOSE')
            self.handles.remove(handle)

    def close(self, *, last=None):
        failures = list(self.cleanup_failures)
        for handle in sorted(tuple(self.handles), key=lambda value: value == last):
            try:
                self.close_handle(handle)
            except NativeUpdateError:
                failures.append('NU_PROCESS')
        return failures

    def birth(self, handle):
        values = [self.w.FILETIME() for unused in range(4)]
        _process_require(self.k.GetProcessTimes(handle, *(self.c.byref(value) for value in values)), 'BIRTH')
        return (values[0].dwHighDateTime << 32) | values[0].dwLowDateTime

    def image(self, handle):
        size = self.w.DWORD(32768); buffer = self.c.create_unicode_buffer(size.value)
        _process_require(self.k.QueryFullProcessImageNameW(handle, 0, buffer, self.c.byref(size))
            and 0 < size.value < 32768, 'IMAGE')
        return _absolute(buffer.value)

    def process(self, pid, image, created=None):
        _process_require(type(pid) is int and 0 < pid <= 0xffffffff, 'IDENTITY')
        handle = self._register(self.k.OpenProcess(0x00101000, False, pid))
        try:
            actual_birth = self.birth(handle)
            _process_require(self.k.GetProcessId(handle) == pid and self.image(handle) == _absolute(image)
                and _integer(actual_birth, 1, 2 ** 64 - 1)
                and (created is None or actual_birth == created), 'IDENTITY')
            return handle
        except BaseException:
            try:
                self.close_handle(handle)
            except NativeUpdateError:
                self.cleanup_failures.append('NU_PROCESS')
            raise

    def exitcode(self, handle):
        status = self.k.WaitForSingleObject(handle, 0)
        _process_require(status in (0, 258), 'EXIT')
        if status == 258:
            return None
        code = self.w.DWORD()
        _process_require(self.k.GetExitCodeProcess(handle, self.c.byref(code)), 'EXIT')
        return code.value

    def wait_zero(self, handle, seconds=120):
        _process_require(type(seconds) is int and 0 <= seconds <= 120, 'EXIT')
        result = self.k.WaitForSingleObject(handle, seconds * 1000)
        _require(result == 0, 'NU_STOP_TIMEOUT')
        _require(self.exitcode(handle) == 0, 'NU_STOP')

    def job_active(self, job):
        limits, account = self.LIMIT(), self.ACCOUNT()
        _require(self.k.QueryInformationJobObject(job, 2, self.c.byref(limits), self.c.sizeof(limits), None)
            and limits.flags == 0, 'NU_BROWSER')
        _require(self.k.QueryInformationJobObject(job, 1, self.c.byref(account), self.c.sizeof(account), None)
            and account.terminated == 0, 'NU_BROWSER')
        return account.active

    def new_job(self, name):
        self.c.set_last_error(0)
        handle = self._register(self.k.CreateJobObjectW(None, name))
        _require(self.c.get_last_error() != 183 and self.job_active(handle) == 0, 'NU_BROWSER')
        return handle

    def open_job(self, name):
        return self._register(self.k.OpenJobObjectW(0x0005, False, name))

    def in_job(self, process, job):
        result = self.w.BOOL()
        _require(self.k.IsProcessInJob(process, job, self.c.byref(result)), 'NU_BROWSER')
        return bool(result.value)

    def owned_window(self, tid, pid, process, job):
        info, owner = self.GUI(), self.w.DWORD()
        info.cb = self.c.sizeof(info)
        _require(self.u.GetGUIThreadInfo(tid, self.c.byref(info)) and info.active, 'NU_BROWSER')
        actual_tid = self.u.GetWindowThreadProcessId(info.active, self.c.byref(owner))
        name = self.c.create_unicode_buffer(128)
        count = self.u.GetClassNameW(info.active, name, len(name))
        _require(actual_tid == tid and owner.value == pid and 0 < count < len(name)
            and name.value == 'Chrome_WidgetWin_1' and self.in_job(process, job)
            and self.exitcode(process) is None, 'NU_BROWSER')
        return True

    def launch(self, job, argv, facts):
        import subprocess
        _require(type(argv) is tuple and 2 <= len(argv) <= 32
            and all(type(item) is str and item and '\x00' not in item for item in argv), 'NU_BROWSER')
        image = _absolute(argv[0]); command = subprocess.list2cmdline(list(argv))
        _require(len(command.encode('utf-16-le')) // 2 + 1 <= 32767, 'NU_BROWSER')
        c, w = self.c, self.w
        attributes, initialized, thread, nul = None, False, None, None
        primary = None
        try:
            security = self.SA(c.sizeof(self.SA), None, True)
            nul = self._register(self.k.CreateFileW('NUL', 0xc0000000, 3, c.byref(security), 3, 0x80, None))
            size = c.c_size_t()
            c.set_last_error(0)
            _process_require(not self.k.InitializeProcThreadAttributeList(None, 2, 0, c.byref(size))
                and c.get_last_error() == 122 and 0 < size.value <= 65536, 'SETUP')
            attributes = c.create_string_buffer(size.value)
            _process_require(self.k.InitializeProcThreadAttributeList(attributes, 2, 0, c.byref(size)), 'SETUP')
            initialized = True
            jobs, inherit = (w.HANDLE * 1)(job), (w.HANDLE * 1)(nul)
            _process_require(self.k.UpdateProcThreadAttribute(attributes, 0, 0x0002000d,
                jobs, c.sizeof(jobs), None, None), 'SETUP')
            _process_require(self.k.UpdateProcThreadAttribute(attributes, 0, 0x00020002,
                inherit, c.sizeof(inherit), None, None), 'SETUP')
            startup, result = self.SIX(), self.PI()
            startup.si.cb, startup.si.flags = c.sizeof(startup), 0x100
            startup.si.stdin = startup.si.stdout = startup.si.stderr = nul
            startup.attributes = c.cast(attributes, c.c_void_p)
            facts['launch_requested'] = True
            success = self.k.CreateProcessW(str(image), c.create_unicode_buffer(command), None, None,
                True, 0x00080000 | 0x00000400, None, str(image.parent), c.byref(startup), c.byref(result))
            # Register every returned resource BEFORE observers/formatting can fail.
            process = self._register(result.process) if result.process else None
            facts['process_handle'] = process  # Internal original ownership, never serialized.
            thread = self._register(result.thread) if result.thread else None
            facts['pid'], facts['tid'], facts['launch_returned'] = int(result.pid), int(result.tid), bool(success)
            _require(success and process is not None and thread is not None and result.pid > 0, 'NU_BROWSER')
            facts['created'] = self.birth(process)
            _require(self.k.GetProcessId(process) == result.pid and self.image(process) == image
                and self.in_job(process, job), 'NU_BROWSER')
            return process
        except BaseException as error:
            primary = error
            raise
        finally:
            if initialized:
                self.k.DeleteProcThreadAttributeList(attributes)
            for handle in (thread, nul):
                if handle is not None:
                    try:
                        self.close_handle(handle)
                    except NativeUpdateError:
                        facts.setdefault('secondary_codes', []).append('NU_PROCESS')
                        facts.setdefault('setup_handles', []).append(handle)
            if primary is None and facts.get('secondary_codes'):
                _process_fail('SETUP')


def _replace_private(path, value, limit):
    """Pre-encoded bounded private evidence, never a capability supplied by a caller."""
    raw = _encoded(value, limit)
    _installer()._ancestors(path, leaf=False)
    if os.path.lexists(path):
        _installer()._normal(path, directory=False)
    temporary = path.with_name('.' + path.name + '-' + uuid.uuid4().hex)
    with temporary.open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    _require(_read(temporary, limit) == raw, 'NU_RECEIPT')
    os.replace(temporary, path)
    _require(_read(path, limit) == raw, 'NU_RECEIPT')


def _runtime(value, installation):
    _process_require(type(value) is dict and set(value) == {'instance', 'shutdownToken', 'port', 'version', 'pid', 'build'}
        and type(value['instance']) is str and re.fullmatch('[a-f0-9]{48}', value['instance'])
        and type(value['shutdownToken']) is str and re.fullmatch('[a-f0-9]{64}', value['shutdownToken'])
        and type(value['port']) is int and value['port'] == installation.port
        and type(value['pid']) is int and 0 < value['pid'] <= 0xffffffff
        and type(value['version']) is str and 0 < len(value['version']) <= 64
        and value['build'] == 'package:' + installation.build_id, 'RECORD')
    return value


def _runtime_path(installation):
    return installation.profile / 'station_data/runtime.json'


def _read_runtime(installation):
    return _runtime_snapshot(installation)[0]


def _runtime_snapshot(installation):
    raw = _read(_runtime_path(installation), 4096)
    return _runtime(_object(raw, 4096), installation), raw


def _stop_binding(installation):
    if not os.path.lexists(_runtime_path(installation)):
        return None, None
    record, raw = _runtime_snapshot(installation)
    return record['instance'], _sha(raw)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _fail('NU_STOP')


def _runtime_http(record, path, *, stop=False):
    # Fixed loopback origin, no proxy, redirect, arbitrary path or exported error.
    _require(path in ('/api/runtime', '/api/shutdown'), 'NU_STOP')
    data = _encoded({'token': record['shutdownToken']}, 1024).rstrip(b'\n') if stop else None
    request = urllib.request.Request('http://127.0.0.1:' + str(record['port']) + path,
        data=data, method='POST' if stop else 'GET',
        headers={'Content-Type': 'application/json'} if stop else {})
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        with opener.open(request, timeout=5) as reply:
            _require(reply.status == (202 if stop else 200) and reply.geturl() == request.full_url, 'NU_STOP')
            raw = reply.read(4097)
            _require(len(raw) <= 4096, 'NU_STOP')
            return _object(raw, 4096)
    except (OSError, ValueError, urllib.error.HTTPError):
        _fail('NU_STOP')


def _running_reply(reply, record):
    _process_require(type(reply) is dict and set(reply) == {'instance', 'version', 'build', 'stopping'}
        and all(reply[key] == record[key] for key in ('instance', 'version', 'build'))
        and reply['stopping'] is False, 'REPLY')


def complete_admission(capability, runtime_record, *, reused=False):
    cap = _owned(capability)
    installation = verify_admission_capability(cap, profile=cap.installation.profile)
    record = _runtime(runtime_record, installation)
    _require(_read_runtime(installation) == record and type(reused) is bool, 'NU_ADMISSION')
    ops = _NativeOps()
    primary = None
    try:
        process = ops.process(record['pid'], installation.program)
        _require(ops.exitcode(process) is None and (reused or record['pid'] == os.getpid()), 'NU_ADMISSION')
        if reused:
            reply = _runtime_http(record, '/api/runtime')
            _running_reply(reply, record)
        # New owner has bound/published its real server but has not served yet;
        # an HTTP self-probe here would deadlock startup. Kernel/file proof is used.
    except BaseException as error:
        primary = error
        raise
    finally:
        _cleanup(ops, cap, primary)


def complete_cli(capability):
    cap = _owned(capability)
    verify_admission_capability(cap, profile=cap.installation.profile)
    cap.close()


_OBSERVERS = weakref.WeakValueDictionary()
BROWSER_FORMAT = 'stock-and-sleeve:native-browser-job-owner:v1'
BROWSER_KEYS = frozenset(('format', 'original_record_sha256', 'release_generation',
    'runtime_instance', 'revision', 'job_name', 'job_policy', 'root', 'launch_requested',
    'launch_returned', 'eligible', 'sealed', 'reason', 'job_active_count',
    'original_root_terminal', 'original_root_exitcode', 'window_witness', 'handoff_root',
    'launch_pid', 'launch_tid', 'launch_created', 'primary_code', 'secondary_codes'))
JOB_POLICY = 'creation-time-job-list-no-breakaway-no-kill-v1'


def _browser_path(profile):
    return profile / 'station_data/native-browser-owner.json'


def _browser_aux_path(profile, instance, index):
    _require(type(instance) is str and re.fullmatch('[a-f0-9]{48}', instance)
        and type(index) is int and 0 <= index < 16, 'NU_BROWSER')
    return profile / ('station_data/native-browser-reuse-' + instance + '-' + str(index) + '.json')


def _read_browser(path, origin):
    raw = _read(path, 16384)
    value = _browser_shape(_object(raw, 16384), origin)
    _require(_encoded(value, 16384) == raw, 'NU_BROWSER')
    return value, raw


def _browser_shape(value, origin):
    _require(type(value) is dict and set(value) == BROWSER_KEYS and value['format'] == BROWSER_FORMAT
        and value['original_record_sha256'] == _origin_sha(origin)
        and _integer(value['release_generation'], 1) and _integer(value['revision'], 1)
        and type(value['runtime_instance']) is str and re.fullmatch('[a-f0-9]{48}', value['runtime_instance'])
        and type(value['job_name']) is str and re.fullmatch(r'Local\\StockAndSleeve\.NU\.[a-f0-9]{32}\.[a-f0-9]{32}', value['job_name'])
        and value['job_policy'] == JOB_POLICY
        and all(type(value[key]) is bool for key in ('launch_requested', 'launch_returned', 'eligible',
            'sealed', 'original_root_terminal', 'window_witness'))
        and (value['reason'] is None or value['reason'] in ('NU_BROWSER', 'NU_PROCESS'))
        and (value['primary_code'] is None or value['primary_code'] in ('NU_BROWSER', 'NU_PROCESS'))
        and type(value['secondary_codes']) is list and len(value['secondary_codes']) <= 8
        and all(item == 'NU_PROCESS' for item in value['secondary_codes'])
        and all(value[key] is None or _integer(value[key], 1, 0xffffffff) for key in ('launch_pid', 'launch_tid'))
        and (value['launch_created'] is None or _integer(value['launch_created'], 1, 2 ** 64 - 1))
        and (value['job_active_count'] is None or _integer(value['job_active_count'], 0, 0xffffffff))
        and (value['original_root_exitcode'] is None or _integer(value['original_root_exitcode'], 0, 0xffffffff)), 'NU_BROWSER')
    for root in (value['root'], value['handoff_root']):
        if root is None:
            continue
        _require(type(root) is dict and set(root) == {'pid', 'tid', 'created', 'image',
            'image_sha256', 'argv_sha256', 'browser_profile_sha256'}
            and _integer(root['pid'], 1, 0xffffffff) and _integer(root['tid'], 1, 0xffffffff)
            and _integer(root['created'], 1, 2 ** 64 - 1) and type(root['image']) is str
            and all(_hash(root[key]) for key in ('image_sha256', 'argv_sha256', 'browser_profile_sha256')), 'NU_BROWSER')
        _absolute(root['image'])
    _require(not value['eligible'] or (value['launch_requested'] and value['launch_returned']
        and value['root'] is not None and value['window_witness'] and value['reason'] is None
        and value['primary_code'] is None and not value['secondary_codes']), 'NU_BROWSER')
    if value['eligible']:
        _require(all(value['launch_' + key] == value['root'][key]
            for key in ('pid', 'tid', 'created')), 'NU_BROWSER')
    _require(value['original_root_terminal'] == (value['original_root_exitcode'] is not None), 'NU_BROWSER')
    return value


def _browser_root_identity(root):
    _require(type(root) is dict and all(type(key) is str for key in root)
        and set(root) == {'pid', 'tid', 'created', 'image', 'image_sha256',
            'argv_sha256', 'browser_profile_sha256'}, 'NU_BROWSER')
    _require(_integer(root['pid'], 1, 0xffffffff) and _integer(root['tid'], 1, 0xffffffff)
        and _integer(root['created'], 1, 2 ** 64 - 1)
        and type(root['image']) is str and bool(root['image'])
        and all(_hash(root[key]) for key in ('image_sha256', 'argv_sha256',
            'browser_profile_sha256')), 'NU_BROWSER')
    return tuple(root[key] for key in ('pid', 'tid', 'created', 'image',
        'image_sha256', 'argv_sha256', 'browser_profile_sha256'))


class BrowserOwner:
    __slots__ = ('origin', 'installation', 'record', 'generation', 'ops', 'job', 'process',
        'facts', '_prior_root', '_pid', '_thread', '_sealed', '_closed', '_record_path',
        '_reuse', '_probe', '_probe_stop', '_mutex', '_startup', '_admission_cap',
        '_runtime_control', '_fence_cap', '_runtime_finished', '_setup_handles',
        '_primary_finalized', '_no_attempt_finished', '__weakref__')

    def __init__(self, token, cap, record, runtime_control=None):
        _require(token is _TOKEN, 'NU_CAPABILITY')
        self.origin, self.installation = cap.startup.origin, cap.installation
        self.record = dict(_runtime(record, cap.installation))
        _require(_read_runtime(self.installation) == self.record, 'NU_BROWSER')
        self._startup, self._admission_cap = cap.startup, cap
        self._runtime_control = runtime_control
        self._reuse = self.record['pid'] != os.getpid()
        if self._reuse:
            _require(runtime_control is None, 'NU_CAPABILITY')
        else:
            from station_runtime import RuntimeControl
            _require(type(runtime_control) is RuntimeControl and runtime_control.record is record
                and runtime_control.server.runtime_control is runtime_control, 'NU_CAPABILITY')
        self._fence_cap, self._runtime_finished, self._setup_handles = None, False, []
        self._primary_finalized, self._no_attempt_finished = False, False
        self.generation = _object(cap._control_raw)['release_generation']
        self._pid, self._thread, self._sealed, self._closed = os.getpid(), threading.get_ident(), False, False
        self.ops, self.job, self.process, self._prior_root = _NativeOps(), None, None, None
        self._record_path = _browser_path(self.installation.profile)
        if self._reuse:
            # Reserve a finite auxiliary proof while the original startup gate
            # is still owned. Never replace another live Core owner's capsule.
            for index in range(16):
                path = _browser_aux_path(self.installation.profile, self.record['instance'], index)
                if not os.path.lexists(path):
                    self._record_path = path
                    break
            else:
                _fail('NU_BROWSER')
        self._probe, self._probe_stop, self._mutex = None, threading.Event(), threading.RLock()
        self.facts = {'format': BROWSER_FORMAT, 'original_record_sha256': _origin_sha(self.origin),
            'release_generation': self.generation, 'runtime_instance': record['instance'], 'revision': 1,
            'job_name': 'Local\\StockAndSleeve.NU.' + self.origin.record['transaction_id'] + '.' + uuid.uuid4().hex,
            'job_policy': JOB_POLICY, 'root': None, 'launch_requested': False, 'launch_returned': False,
            'eligible': False, 'sealed': False, 'reason': None, 'job_active_count': None,
            'original_root_terminal': False, 'original_root_exitcode': None, 'window_witness': False,
            'handoff_root': None, 'launch_pid': None, 'launch_tid': None, 'launch_created': None,
            'primary_code': None, 'secondary_codes': []}
        _OBSERVERS[id(self)] = self

    def _owned(self):
        _require(_OBSERVERS.get(id(self)) is self and not self._closed
            and self._pid == os.getpid() and self._thread == threading.get_ident(), 'NU_CAPABILITY')

    def _save(self):
        with self._mutex:
            if _proven_no_browser_attempt(self):
                return
            if not self._reuse and self._primary_finalized:
                # RuntimeControl.close may already have unlinked the old file
                # and admitted another Core. Never write its shared primary.
                self._uncertain(self.facts['primary_code'] or 'NU_PROCESS')
                return
            _browser_shape(self.facts, self.origin)
            _replace_private(self._record_path, self.facts, 16384)

    def _uncertain(self, code):
        self.facts.update(eligible=False, reason=code, primary_code=code)
        if _proven_no_browser_attempt(self):
            return
        path = self.installation.profile / ('station_data/native-browser-' + self.record['instance'] + '.uncertain.json')
        _replace_private(path, {'format': 'stock-and-sleeve:native-browser-uncertain:v1',
            'original_record_sha256': _origin_sha(self.origin), 'runtime_instance': self.record['instance'],
            'reason': code}, 4096)

    def launch(self, argv):
        self._owned()
        _require(not self._sealed and not self.facts['launch_requested'] and type(argv) in (list, tuple)
            and 2 <= len(argv) <= 32 and all(type(item) is str and item and '\x00' not in item for item in argv), 'NU_BROWSER')
        import station_browser
        plan = station_browser.browser_profile_plan(self.installation.profile,
            self.installation.program.parent, self.installation.program.parent,
            lexical_data_home=self.installation.profile)
        expected = station_browser.browser_command(str(_absolute(argv[0])),
            'http://127.0.0.1:' + str(self.installation.port), plan.data_directory)
        _require(list(argv) == list(expected), 'NU_BROWSER')
        primary = None
        try:
            prior_path = _browser_path(self.installation.profile)
            _require(not self._reuse or os.path.lexists(prior_path), 'NU_BROWSER_RESTART')
            if os.path.lexists(prior_path):
                prior, unused_raw = _read_browser(prior_path, self.origin)
                _require(not self._reuse or (prior['runtime_instance'] == self.record['instance']
                    and prior['release_generation'] == self.generation), 'NU_BROWSER_RESTART')
                _require(prior['eligible'] and (prior['sealed'] or self._reuse
                    and prior['runtime_instance'] == self.record['instance']
                    and prior['release_generation'] == self.generation), 'NU_BROWSER')
                receipt_path = _quiescence_path(self.installation.profile, prior['runtime_instance'])
                if os.path.lexists(receipt_path):
                    _require(not self._reuse, 'NU_BROWSER')
                    _validate_quiescence(self.origin, prior, unused_raw)
                    # This actual fenced-zero receipt is the proof. The old
                    # name's presence/absence is never consulted as quiescence.
                else:
                    prior_job = self.ops.open_job(prior['job_name'])
                    if self.ops.job_active(prior_job) == 0:
                        _require(not self._reuse, 'NU_BROWSER')
                        self.ops.close_handle(prior_job)
                    else:
                        root = prior['handoff_root'] or prior['root']
                        _require(root is not None and root['browser_profile_sha256'] == plan.profile_sha256
                            and root['argv_sha256'] == _sha(_encoded(list(argv), 65536))
                            and root['image_sha256'] == _hash_path(Path(root['image']), 512 * 1024 ** 2)[0], 'NU_BROWSER')
                        handle = self.ops.process(root['pid'], root['image'], root['created'])
                        _require(self.ops.in_job(handle, prior_job) and self.ops.exitcode(handle) is None, 'NU_BROWSER')
                        self.job, self._prior_root = prior_job, (dict(root), handle)
                        self.facts['job_name'] = prior['job_name']
            image_sha = _hash_path(Path(argv[0]), 512 * 1024 ** 2)[0]
            if self.job is None:
                self.job = self.ops.new_job(self.facts['job_name'])
            self._save()  # Durable job identity before any process effect.
            launch = {'secondary_codes': []}
            try:
                self.process = self.ops.launch(self.job, tuple(argv), launch)
            finally:
                if self.process is None:
                    self.process = launch.get('process_handle')
                self._setup_handles.extend(launch.get('setup_handles', []))
                self.facts['launch_requested'] = launch.get('launch_requested', False)
                self.facts['launch_returned'] = launch.get('launch_returned', False)
                self.facts['launch_pid'] = launch.get('pid') or None
                self.facts['launch_tid'] = launch.get('tid') or None
                self.facts['launch_created'] = launch.get('created') or None
                self.facts['secondary_codes'].extend(launch['secondary_codes'])
                if launch.get('pid', 0) > 0 and launch.get('created', 0) > 0:
                    self.facts['root'] = {'pid': launch['pid'], 'tid': launch['tid'],
                        'created': launch['created'], 'image': str(_absolute(argv[0])),
                        'image_sha256': image_sha, 'argv_sha256': _sha(_encoded(list(argv), 65536)),
                        'browser_profile_sha256': plan.profile_sha256}
            self.facts['job_active_count'] = self.ops.job_active(self.job)
            self._save()
            # Do not wait for a GUI/HTTP response before Core enters its server
            # loop. This private bounded worker observes ONLY original threads.
            # Creation success is not eligibility, GUI or application readiness.
            self._probe = threading.Thread(target=self._prove_window,
                name='ss-native-browser-proof', daemon=False)
            self._probe.start()
            return None
        except BaseException as error:
            primary = error
            try:
                self._uncertain('NU_BROWSER')
            except BaseException:
                self.facts['secondary_codes'].append('NU_PROCESS')
            raise
        finally:
            if primary is not None:
                self.facts['revision'] += 1
                try:
                    self._save()
                except BaseException:
                    self.facts['secondary_codes'].append('NU_PROCESS')

    def _prove_window(self):
        # Deliberately no inherited startup capability or public callback.
        # All Win32 identities and handles came from this original owner.
        try:
            deadline = time.monotonic() + 10
            while True:
                _require(not self._probe_stop.is_set(), 'NU_BROWSER')
                root = self.facts['root']
                try:
                    self.ops.owned_window(root['tid'], root['pid'], self.process, self.job)
                    handoff = None
                    break
                except NativeUpdateError:
                    if self._prior_root is not None:
                        prior, handle = self._prior_root
                        try:
                            self.ops.owned_window(prior['tid'], prior['pid'], handle, self.job)
                            _require(self.ops.exitcode(self.process) in (None, 0), 'NU_BROWSER')
                            handoff = prior
                            break
                        except NativeUpdateError:
                            pass
                    _require(time.monotonic() < deadline and self.ops.exitcode(self.process) is None, 'NU_BROWSER')
                    self._probe_stop.wait(0.05)
            with self._mutex:
                self.facts.update(eligible=True, window_witness=True, handoff_root=handoff,
                    job_active_count=self.ops.job_active(self.job), revision=self.facts['revision'] + 1)
                self._save()
        except BaseException:
            with self._mutex:
                try:
                    self._uncertain('NU_BROWSER')
                    self.facts['revision'] += 1
                    self._save()
                except BaseException:
                    self.facts.update(eligible=False, reason='NU_BROWSER', primary_code='NU_BROWSER')
                    self.facts['secondary_codes'].append('NU_PROCESS')
            # Never emit an unhandled thread traceback/message/private path.

    def seal(self):
        self._owned()
        if _proven_no_browser_attempt(self):
            return
        if self._sealed:
            return
        if self._probe is not None:
            self._probe.join(timeout=10.5)
            if self._probe.is_alive():
                self._probe_stop.set()
                self._probe.join(timeout=0.5)
            if self._probe.is_alive():
                self._uncertain('NU_BROWSER')
                self._save()
                _fail('NU_BROWSER')
        self._probe_stop.set()
        self._sealed, self.facts['sealed'] = True, True  # No future launches on this owner.
        primary = None
        try:
            if self.job is not None:
                self.facts['job_active_count'] = self.ops.job_active(self.job)
            if self.process is not None:
                if self.facts['handoff_root'] is not None:
                    self.ops.wait_zero(self.process, 10)
                code = self.ops.exitcode(self.process)
                self.facts.update(original_root_terminal=code is not None, original_root_exitcode=code)
                _require(code in (None, 0), 'NU_BROWSER')
            _require(self.facts['eligible'], 'NU_BROWSER')
        except BaseException as error:
            primary = error
            try:
                self._uncertain('NU_BROWSER')
            except BaseException:
                self.facts['secondary_codes'].append('NU_PROCESS')
            raise
        finally:
            self.facts['revision'] += 1
            try:
                self._save()
            except BaseException:
                if primary is None:
                    raise

    def close(self):
        if self._closed:
            return
        self._owned()
        primary = None
        teardown_done = self._reuse or self._fence_cap is None or (
            not os.path.lexists(_runtime_path(self.installation))
            and self._runtime_control.server.socket.fileno() == -1)
        try:
            if _proven_no_browser_attempt(self):
                _require(teardown_done, 'NU_BROWSER')
                return
            if not self._reuse and self.job is not None:
                _require(self._runtime_finished and not os.path.lexists(_runtime_path(self.installation))
                    and self._runtime_control.server.socket.fileno() == -1, 'NU_BROWSER')
            if self._runtime_finished:
                return  # Final receipt pins the primary: never rewrite a clean snapshot.
            self.seal()
            if self.job is not None:
                members = {self.process} if self.process is not None else set()
                if self._prior_root is not None:
                    members.add(self._prior_root[1])
                original = None
                if self.process is not None:
                    handles = getattr(self.ops, 'handles', None)
                    _require(type(handles) is set, 'NU_BROWSER')
                    original = (self.ops, handles, self.facts, self.facts['root'],
                        self.process, _browser_root_identity(self.facts['root']),
                        self.job, self._record_path,
                        tuple(self.facts[key] for key in ('job_name', 'runtime_instance',
                            'release_generation', 'original_record_sha256')))

                def same_original(*, closed=False):
                    return (original is not None and self._reuse is True
                        and self._closed is False and self._sealed is True
                        and self.ops is original[0]
                        and getattr(self.ops, 'handles', None) is original[1]
                        and self.facts is original[2]
                        and type(self.job) is int and self.job > 0
                        and self.job == original[6] and original[6] in original[1]
                        and self._record_path is original[7]
                        and type(self.facts['job_name']) is str
                        and type(self.facts['runtime_instance']) is str
                        and type(self.facts['release_generation']) is int
                        and type(self.facts['original_record_sha256']) is str
                        and tuple(self.facts[key] for key in ('job_name', 'runtime_instance',
                            'release_generation', 'original_record_sha256')) == original[8]
                        and type(self.process) is int and self.process > 0
                        and self.process == original[4]
                        and (original[4] not in original[1] if closed
                            else original[4] in original[1])
                        and self.facts['root'] is original[3]
                        and _browser_root_identity(original[3]) == original[5]
                        and all(type(self.facts['launch_' + key]) is int
                            for key in ('pid', 'tid', 'created'))
                        and tuple(self.facts['launch_' + key]
                            for key in ('pid', 'tid', 'created')) == original[5][:3])

                if original is not None:
                    _require(same_original(), 'NU_BROWSER')
                terminal_original = False
                for handle in members:
                    code = self.ops.exitcode(handle)
                    if original is not None and handle == original[4]:
                        _require(same_original(), 'NU_BROWSER')
                    if code is not None:
                        _require(type(code) is int and code == 0, 'NU_BROWSER')
                        self.ops.close_handle(handle)
                        if original is not None and handle == original[4]:
                            _require(same_original(closed=True), 'NU_BROWSER')
                            terminal_original = True
                # Keep the job owned. Query AFTER terminal member references
                # are released, then durably save this actual final snapshot.
                # A live member remains live; no wait/close/zero is fabricated.
                if original is not None:
                    _require(same_original(closed=terminal_original), 'NU_BROWSER')
                active = (original[0].job_active(original[6]) if original is not None
                    else self.ops.job_active(self.job))
                if original is not None:
                    _require(same_original(closed=terminal_original), 'NU_BROWSER')
                if terminal_original:
                    self.facts.update(original_root_terminal=True, original_root_exitcode=0)
                self.facts['job_active_count'] = active
                self.facts['revision'] += 1
                self._save()
        except BaseException as error:
            primary = error
            try:
                self._uncertain(self.facts['primary_code'] or 'NU_PROCESS')
                self._save()
            except BaseException:
                self.facts['secondary_codes'].append('NU_PROCESS')
            raise
        finally:
            worker_live = self._probe is not None and self._probe.is_alive()
            if worker_live:
                # Never close a handle still used by a nonterminal observer or
                # pretend a join. The original process retains it; ineligible.
                failures = ['NU_PROCESS']
            else:
                try:
                    failures = self.ops.close(last=self.job)
                except BaseException:
                    failures = ['NU_PROCESS']
            self._closed = not worker_live
            if self._closed:
                _OBSERVERS.pop(id(self), None)
            if failures:
                self.facts['secondary_codes'].extend(failures[:8])
                self.facts['eligible'] = False
                try:
                    self._save()
                except BaseException:
                    failures.append('NU_PROCESS')
            if self._fence_cap is not None and teardown_done:
                try:
                    self._fence_cap.close()
                except BaseException:
                    failures.append('NU_PROCESS')
                    self.facts.update(eligible=False, reason=self.facts['reason'] or 'NU_PROCESS',
                        primary_code=self.facts['primary_code'] or 'NU_PROCESS')
                    self.facts['secondary_codes'].append('NU_PROCESS')
                    try:
                        self._save()
                    except BaseException:
                        pass
            elif self._fence_cap is not None:
                failures.append('NU_PROCESS')
            if primary is None and failures:
                _process_fail('CLEANUP')

    def finish_runtime(self):
        self._owned()
        try:
            _require(not self._reuse and self.record['pid'] == os.getpid()
                and self._runtime_control is not None
                and self._runtime_control.stopping.is_set() is True, 'NU_CAPABILITY')
            return _finish_browser_runtime(self)
        finally:
            if not self._reuse:
                # Core may tear down on ANY finish error. All later writes
                # belong only to this runtime's uncertainty file, never to a
                # future Core's shared primary. NoAttempt remains a no-op.
                with self._mutex:
                    self._primary_finalized = True

    def __reduce__(self):
        raise TypeError('Browser ownership is not serializable.')


def browser_observer(capability, runtime_record, *, _runtime_control=None):
    cap = _owned(capability)
    verify_admission_capability(cap, profile=cap.installation.profile)
    return BrowserOwner(_TOKEN, cap, runtime_record, _runtime_control)


def _proven_no_browser_attempt(owner):
    return bool(owner.job is None and owner.process is None and owner._probe is None
        and owner._prior_root is None and not owner._setup_handles
        and type(getattr(owner.ops, 'handles', None)) is set and not owner.ops.handles
        and not owner.ops.cleanup_failures
        and owner.facts['root'] is None and owner.facts['handoff_root'] is None
        and owner.facts['launch_requested'] is False and owner.facts['launch_returned'] is False
        and all(owner.facts[key] is None for key in ('launch_pid', 'launch_tid', 'launch_created')))


QUIESCENCE_FORMAT = 'stock-and-sleeve:native-browser-quiescence:v1'
QUIESCENCE_KEYS = frozenset(('format', 'original_record_sha256', 'release_generation',
    'runtime_instance', 'runtime_sha256', 'job_name', 'job_policy', 'primary_sha256',
    'primary_b64', 'auxiliaries', 'fence', 'job_active_count', 'terminals'))


def _quiescence_path(profile, instance):
    _require(type(instance) is str and re.fullmatch('[a-f0-9]{48}', instance), 'NU_BROWSER')
    return profile / ('station_data/native-browser-quiescence-' + instance + '.json')


def _browser_auxiliaries(origin, primary):
    rows, gap = [], False
    for index in range(16):
        path = _browser_aux_path(origin.installation.profile, primary['runtime_instance'], index)
        if not os.path.lexists(path):
            gap = True
            continue
        _require(not gap, 'NU_BROWSER')
        value, raw = _read_browser(path, origin)
        _require(value['sealed'] and value['eligible'] and all(value[key] == primary[key]
            for key in ('original_record_sha256', 'runtime_instance', 'release_generation', 'job_name', 'job_policy')), 'NU_BROWSER')
        rows.append((index, path, value, raw))
    return rows


def _expected_roots(primary, auxiliary):
    result = {}
    for value in [primary, *(row[2] for row in auxiliary)]:
        for root in (value['root'], value['handoff_root']):
            if root is None:
                continue
            key = (root['pid'], root['created'])
            _require(key not in result or result[key] == root, 'NU_BROWSER')
            result[key] = root
    return [result[key] for key in sorted(result)]


def _terminal_fact(root):
    return {'pid': root['pid'], 'created': root['created'],
        'image_sha256': root['image_sha256'], 'exitcode': 0}


def _pending_runtime(origin, control, runtime_instance, runtime_sha):
    intent, raw, unused = _intent(origin, control['transaction_id'])
    _require(control['phase'] not in START_PHASES
        and control['release_generation'] == intent['old_generation']
        and control['current_release'] == intent['old_release']
        and control['candidate_release'] == intent['candidate_release']
        and control['revision'] > intent['initial_revision']
        and intent['stop_runtime_instance'] == runtime_instance
        and intent['stop_runtime_sha256'] == runtime_sha, 'NU_BROWSER')
    return _sha(raw)


def _fence_value(origin, control, raw, kind, instance, runtime_sha):
    _require(kind in ('OWNED_GATE', 'UPDATER_PENDING_PHASE'), 'NU_BROWSER')
    intent_sha = None if control['phase'] in START_PHASES else _pending_runtime(
        origin, control, instance, runtime_sha)
    if kind == 'UPDATER_PENDING_PHASE':
        _require(control['phase'] in ('STOPPING', 'RECOVERY_REQUIRED') and intent_sha is not None, 'NU_BROWSER')
    return {'kind': kind, 'control_sha256': _sha(raw),
        'control_b64': base64.b64encode(raw).decode('ascii'), 'intent_sha256': intent_sha}


def _core_stop_fence(owner, runtime_sha):
    # A partial launch still owns the directly retained original admission cap.
    # Do not reopen/probe/relock it. Ordinary completed admission closed that
    # cap; only then may this original Core acquire a new existing descriptor.
    cap = owner._admission_cap
    if not cap._closed:
        _owned(cap)
        control = _refresh_gate(cap)
        _require(control['release_generation'] == owner.generation, 'NU_BROWSER')
        owner._fence_cap = cap
        return _fence_value(owner.origin, control, cap._control_raw, 'OWNED_GATE',
            owner.record['instance'], runtime_sha)
    while True:
        _require(owner._runtime_control.stopping.is_set() is True, 'NU_BROWSER')
        control, raw = _control(owner.origin)
        _require(control['release_generation'] == owner.generation, 'NU_BROWSER')
        if control['phase'] in ('STOPPING', 'RECOVERY_REQUIRED'):
            # Positive transaction/runtime proof, never an inference from Busy.
            try:
                value = _fence_value(owner.origin, control, raw, 'UPDATER_PENDING_PHASE',
                    owner.record['instance'], runtime_sha)
            except NativeUpdateError:
                value = None
            if value is not None:
                _require(_control(owner.origin)[1] == raw, 'NU_BROWSER')
                return value
        try:
            cap = GateCapability(_TOKEN, owner._startup)
        except NativeUpdateError as error:
            if error.code != 'NU_BUSY':
                raise
            # Another entry can still be finishing a real admitted launch.
            # Keep the socket/job and wait: Busy never means "the updater".
            time.sleep(0.05)
            continue
        owner._fence_cap = cap
        control = _refresh_gate(cap)
        _require(control['release_generation'] == owner.generation, 'NU_BROWSER')
        return _fence_value(owner.origin, control, cap._control_raw, 'OWNED_GATE',
            owner.record['instance'], runtime_sha)


def _validate_quiescence(origin, primary, primary_raw, *, runtime_raw=None):
    uncertain = origin.installation.profile / ('station_data/native-browser-'
        + primary['runtime_instance'] + '.uncertain.json')
    _require(not os.path.lexists(uncertain), 'NU_BROWSER')
    raw = _read(_quiescence_path(origin.installation.profile, primary['runtime_instance']), 16384)
    value = _object(raw, 16384)
    _require(set(value) == QUIESCENCE_KEYS and value['format'] == QUIESCENCE_FORMAT
        and _encoded(value, 16384) == raw
        and value['original_record_sha256'] == _origin_sha(origin)
        and value['release_generation'] == primary['release_generation']
        and type(value['release_generation']) is int
        and value['runtime_instance'] == primary['runtime_instance']
        and _hash(value['runtime_sha256'])
        and value['job_name'] == primary['job_name'] and value['job_policy'] == JOB_POLICY
        and type(value['job_active_count']) is int and value['job_active_count'] == 0
        and value['primary_sha256'] == _sha(primary_raw)
        and _base64(value['primary_b64'], 16384) == primary_raw
        and primary['sealed'] and primary['eligible'] and primary['job_active_count'] == 0, 'NU_BROWSER')
    _require(_encoded(_browser_shape(_object(primary_raw, 16384), origin), 16384) == primary_raw, 'NU_BROWSER')
    if runtime_raw is not None:
        _require(value['runtime_sha256'] == _sha(runtime_raw), 'NU_BROWSER')
    auxiliary = _browser_auxiliaries(origin, primary)
    expected_aux = [{'index': row[0], 'sha256': _sha(row[3])} for row in auxiliary]
    _require(type(value['auxiliaries']) is list and len(value['auxiliaries']) <= 16
        and all(type(row) is dict and set(row) == {'index', 'sha256'}
            and type(row['index']) is int and 0 <= row['index'] < 16 and _hash(row['sha256'])
            for row in value['auxiliaries']) and value['auxiliaries'] == expected_aux, 'NU_BROWSER')
    fence = value['fence']
    _require(type(fence) is dict and set(fence) == {'kind', 'control_sha256', 'control_b64', 'intent_sha256'}
        and fence['kind'] in ('OWNED_GATE', 'UPDATER_PENDING_PHASE'), 'NU_BROWSER')
    control_raw = _base64(fence['control_b64'], 32768)
    control = _validate_control(_object(control_raw), origin)
    _require(_encoded(control) == control_raw and _sha(control_raw) == fence['control_sha256']
        and control['release_generation'] == value['release_generation']
        and _fence_value(origin, control, control_raw, fence['kind'], value['runtime_instance'],
            value['runtime_sha256']) == fence, 'NU_BROWSER')
    expected_terminals = [_terminal_fact(root) for root in _expected_roots(primary, auxiliary)]
    _require(type(value['terminals']) is list and len(value['terminals']) <= 34
        and all(type(row) is dict and set(row) == {'pid', 'created', 'image_sha256', 'exitcode'}
            and _integer(row['pid'], 1, 0xffffffff) and _integer(row['created'], 1, 2 ** 64 - 1)
            and _hash(row['image_sha256']) and type(row['exitcode']) is int and row['exitcode'] == 0
            for row in value['terminals']) and value['terminals'] == expected_terminals, 'NU_BROWSER')
    return value, raw


def _finish_browser_runtime(owner):
    if owner._no_attempt_finished:
        _require(_proven_no_browser_attempt(owner), 'NU_BROWSER')
        return None
    if owner._runtime_finished:
        primary, raw = _read_browser(_browser_path(owner.installation.profile), owner.origin)
        _validate_quiescence(owner.origin, primary, raw)
        return None
    control = owner._runtime_control
    _require(control.server.runtime_control is control and control.record == owner.record
        and control.server.socket.fileno() >= 0, 'NU_BROWSER')
    record, runtime_raw = _runtime_snapshot(owner.installation)
    _require(record == owner.record, 'NU_BROWSER')
    fence = _core_stop_fence(owner, _sha(runtime_raw))
    _require(_runtime_snapshot(owner.installation)[1] == runtime_raw, 'NU_BROWSER')
    if _proven_no_browser_attempt(owner):
        # No group, eligibility, primary, auxiliary or zero receipt is invented.
        # The exact borrowed/owned gate is still released only after teardown.
        owner._no_attempt_finished = True
        return None
    primary_error = None
    try:
        owner.seal()  # Bounded proof-worker join, no future launch by this owner.
    except BaseException as error:
        primary_error = error
    if owner._probe is not None:
        owner._probe_stop.set()
        while owner._probe.is_alive():
            # No handle may be closed while that original observer still uses
            # it. A stuck native observation is adverse, never a claimed join.
            owner._probe.join(timeout=0.05)
    _require(owner.job is not None, 'NU_BROWSER')
    auxiliary = []
    try:
        auxiliary = _browser_auxiliaries(owner.origin, owner.facts)
    except NativeUpdateError as error:
        primary_error = primary_error or error
    for handle in owner._setup_handles:
        try:
            owner.ops.close_handle(handle)
        except NativeUpdateError as error:
            primary_error = primary_error or error
    handles, facts = {}, {}
    own = {}
    if owner.process is not None:
        own[(owner.facts['launch_pid'], owner.facts['launch_created'])] = owner.process
    if owner._prior_root is not None:
        root, handle = owner._prior_root
        own[(root['pid'], root['created'])] = handle
    try:
        expected = _expected_roots(owner.facts, auxiliary)
        for root in expected:
            key = (root['pid'], root['created'])
            handle = own.get(key)
            if handle is None:
                terminal = any(value['root'] == root and value['original_root_terminal']
                    and value['original_root_exitcode'] == 0
                    for value in [owner.facts, *(row[2] for row in auxiliary)])
                if terminal:
                    facts[key] = _terminal_fact(root)
                    continue
                handle = owner.ops.process(root['pid'], root['image'], root['created'])
                _require(owner.ops.in_job(handle, owner.job), 'NU_BROWSER')
            handles[handle] = root
    except NativeUpdateError as error:
        primary_error = primary_error or error
    # Partial creation may have returned a handle before a complete root DTO.
    # Keep its original identity/resource, release only after actual terminal.
    for key, handle in own.items():
        if handle not in handles:
            handles[handle] = None
    while True:
        for handle, root in tuple(handles.items()):
            code = owner.ops.exitcode(handle)
            if code is None:
                continue
            if code != 0:
                primary_error = primary_error or NativeUpdateError('NU_BROWSER')
            if root is not None and code == 0:
                facts[(root['pid'], root['created'])] = _terminal_fact(root)
            owner.ops.close_handle(handle)
            handles.pop(handle)
        active = owner.ops.job_active(owner.job)
        if active == 0 and not handles:
            break
        # Manual close of this workspace browser controls this lifetime. No
        # total Core-exit deadline, forced close, kill or synthetic zero exists.
        time.sleep(0.05)
    owner.facts.update(job_active_count=0, revision=owner.facts['revision'] + 1)
    if owner.facts['root'] is not None:
        root = owner.facts['root']
        if (root['pid'], root['created']) in facts:
            owner.facts.update(original_root_terminal=True, original_root_exitcode=0)
    owner._save()
    owner._primary_finalized = True  # The last possible shared-primary write.
    if primary_error is not None:
        raise primary_error
    _require(owner.facts['eligible'] and owner.facts['sealed'], 'NU_BROWSER')
    primary, primary_raw = _read_browser(_browser_path(owner.installation.profile), owner.origin)
    _require(primary == owner.facts and _runtime_snapshot(owner.installation)[1] == runtime_raw
        and control.stopping.is_set() is True, 'NU_BROWSER')
    _require([facts[key] for key in sorted(facts)]
        == [_terminal_fact(root) for root in _expected_roots(primary, auxiliary)], 'NU_BROWSER')
    value = {'format': QUIESCENCE_FORMAT, 'original_record_sha256': _origin_sha(owner.origin),
        'release_generation': owner.generation, 'runtime_instance': record['instance'],
        'runtime_sha256': _sha(runtime_raw), 'job_name': primary['job_name'], 'job_policy': JOB_POLICY,
        'primary_sha256': _sha(primary_raw), 'primary_b64': base64.b64encode(primary_raw).decode('ascii'),
        'auxiliaries': [{'index': row[0], 'sha256': _sha(row[3])} for row in auxiliary],
        'fence': fence, 'job_active_count': 0, 'terminals': [facts[key] for key in sorted(facts)]}
    raw = _encoded(value, 16384)  # Complete bounded receipt before publication.
    path = _quiescence_path(owner.installation.profile, record['instance'])
    if os.path.lexists(path):
        _require(_read(path, 16384) == raw, 'NU_RECEIPT')
    else:
        _write_new(path, raw)
    _validate_quiescence(owner.origin, primary, primary_raw, runtime_raw=runtime_raw)
    owner._runtime_finished = True
    return None


def _stop_owned(cap, ops):
    """Pin the actual runtime + original browser job BEFORE authenticated Stop."""
    installation, origin = cap.installation, cap.startup.origin
    runtime_path, browser_path = _runtime_path(installation), _browser_path(installation.profile)
    if not os.path.lexists(runtime_path):
        # A never-admitted fresh workspace has no browser or runtime to stop.
        control = _object(cap._control_raw)
        _process_require(control['first_admission_generation'] == 0 and not os.path.lexists(browser_path), 'STATE')
        return
    record, runtime_raw = _runtime_snapshot(installation)
    intent, unused_intent_raw, unused_initial = _intent(origin, _object(cap._control_raw)['transaction_id'])
    _require(intent['stop_runtime_instance'] == record['instance']
        and intent['stop_runtime_sha256'] == _sha(runtime_raw), 'NU_BROWSER')
    try:
        process = ops.process(record['pid'], installation.program)
    except NativeUpdateError as error:
        _tag_stop_image_context(error, 'STOP_RUNTIME_REOPEN')
        raise
    _process_require(ops.exitcode(process) is None, 'STATE')
    before, unused_raw = _read_browser(browser_path, origin)
    _require(before['eligible'] and before['runtime_instance'] == record['instance']
        and before['release_generation'] == _object(cap._control_raw)['release_generation']
        and before['root'] is not None, 'NU_BROWSER')
    uncertain = installation.profile / ('station_data/native-browser-' + record['instance'] + '.uncertain.json')
    _require(not os.path.lexists(uncertain), 'NU_BROWSER')
    job = ops.open_job(before['job_name'])
    owned_records, auxiliary = [before], []
    gap = False
    for index in range(16):
        path = _browser_aux_path(installation.profile, record['instance'], index)
        if not os.path.lexists(path):
            gap = True
            continue
        _require(not gap, 'NU_BROWSER')
        item, raw = _read_browser(path, origin)
        _require(item['eligible'] and item['sealed'] and all(item[key] == before[key]
            for key in ('job_name', 'runtime_instance', 'release_generation', 'original_record_sha256')), 'NU_BROWSER')
        auxiliary.append((path, raw))
        owned_records.append(item)
    # Reject a conflicting full DTO before any browser PID is reopened.
    _expected_roots(before, [(index, None, item, None)
        for index, item in enumerate(owned_records[1:])])
    terminal_roots = tuple(_browser_root_identity(item['root'])
        for item in owned_records if item['sealed'] is True
        and item['original_root_terminal'] is True
        and type(item['original_root_exitcode']) is int
        and item['original_root_exitcode'] == 0 and item['root'] is not None)
    # A live root is pinned by original birth/image. An already-terminal root
    # requires the original owner's sealed zero-exit record, never PID adoption.
    browser_handles = []
    identities = set()
    for item in owned_records:
        for root, terminal in ((item['root'], item['original_root_terminal']), (item['handoff_root'], False)):
            if root is None:
                continue
            identity = (root['pid'], root['created'], root['image'])
            if terminal:
                _require(item['sealed'] is True
                    and type(item['original_root_exitcode']) is int
                    and item['original_root_exitcode'] == 0, 'NU_BROWSER')
            root_identity = _browser_root_identity(root)
            if root_identity in terminal_roots:
                continue
            if identity not in identities:
                try:
                    browser_process = ops.process(root['pid'], Path(root['image']), root['created'])
                except NativeUpdateError as error:
                    _tag_stop_image_context(error, 'STOP_BROWSER_ROOT_REOPEN')
                    raise
                _require(ops.in_job(browser_process, job), 'NU_BROWSER')
                browser_handles.append(browser_process)
                identities.add(identity)
    _process_require(_read_runtime(installation) == record, 'STATE')
    reply = _runtime_http(record, '/api/runtime')
    _running_reply(reply, record)
    response = _runtime_http(record, '/api/shutdown', stop=True)
    _require(response == {'status': 'stopping'}, 'NU_STOP')
    deadline = time.monotonic() + 120
    # Release this updater's terminal-member references BEFORE APP wait. Core
    # is retaining its job until actual group zero and cannot finish otherwise.
    pending_handles = list(browser_handles)
    while pending_handles:
        for handle in tuple(pending_handles):
            code = ops.exitcode(handle)
            if code is None:
                continue
            _require(code == 0, 'NU_BROWSER')
            ops.close_handle(handle)
            pending_handles.remove(handle)
        if pending_handles:
            _require(time.monotonic() < deadline, 'NU_STOP_TIMEOUT')
            time.sleep(0.05)
    ops.wait_zero(process, max(0, min(120, int(deadline - time.monotonic()))))
    _require(not os.path.lexists(runtime_path), 'NU_STOP')
    after, unused_raw = _read_browser(browser_path, origin)
    _require(after['sealed'] and after['eligible'] and after['revision'] >= before['revision']
        and all(after[key] == before[key] for key in ('job_name', 'root', 'handoff_root', 'runtime_instance',
            'release_generation', 'original_record_sha256')) and not os.path.lexists(uncertain), 'NU_BROWSER')
    _require(all(_read(path, 16384) == raw for path, raw in auxiliary), 'NU_BROWSER')
    _validate_quiescence(origin, after, unused_raw, runtime_raw=runtime_raw)
    # Once the original runtime is terminal, the sealed owner cannot launch.
    # Query the still-owned job; root exit alone is never an all-Chrome proof.
    _require(ops.job_active(job) == 0, 'NU_BROWSER')


def _shell():
    import station_windows_shell
    _require(threading.current_thread() is threading.main_thread(), 'NU_LINK')
    return station_windows_shell


def _write_new(path, raw):
    _require(type(raw) is bytes and not os.path.lexists(path), 'NU_DESTINATION')
    _installer()._ancestors(path, leaf=False)
    with path.open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    _require(_read(path, max(1, len(raw))) == raw, 'NU_PATH')


def _mkdir_new(path):
    _require(not os.path.lexists(path), 'NU_DESTINATION')
    _installer()._ancestors(path, leaf=False)
    path.mkdir(mode=0o700, exist_ok=False)
    _installer()._normal(path, directory=True)


def _shortcut_spec(origin, release, row):
    shell, program = _shell(), _release_program(origin, release)
    arguments = shell.quote_arguments(['--installed-record', str(origin.installation.record_path)]
        + (['--stop'] if row['mode'] == 'stop' else []))
    description = 'Stock & Sleeve workspace - ' + origin.installation.workspace_label
    if row['mode'] == 'stop':
        description += ' (stop)'
    return {'target': str(program), 'arguments': arguments, 'working_directory': str(program.parent),
        'icon_path': str(program), 'icon_index': 0, 'description': description, 'show_command': 1}


def _shortcut_equal(info, spec):
    return bool(info.target == Path(spec['target']) and info.arguments == spec['arguments']
        and info.working_directory == Path(spec['working_directory'])
        and info.icon_path == Path(spec['icon_path']) and type(info.icon_index) is int
        and info.icon_index == spec['icon_index'] and info.description == spec['description']
        and type(info.show_command) is int and info.show_command == spec['show_command'])


def _plan_links(origin, old_release, new_release, txid):
    _require(UUID.fullmatch(txid), 'NU_CONTROL')
    shell, result = _shell(), []
    for index, source in enumerate(origin.shortcuts):
        row = dict(source)
        path = _absolute(row['path'])
        old_raw = _read(path, 1024 * 1024)
        old_spec, new_spec = _shortcut_spec(origin, old_release, row), _shortcut_spec(origin, new_release, row)
        _require(_shortcut_equal(shell.inspect_shortcut(path), old_spec), 'NU_LINK')
        staged = path.with_name('.stock-sleeve-update-' + txid + '-' + str(index) + '.lnk')
        _installer()._path_budget(staged, 259)
        _require(not os.path.lexists(staged), 'NU_DESTINATION')
        result.append({'index': index, 'location': row['location'], 'mode': row['mode'],
            'path': str(path), 'old_sha256': _sha(old_raw),
            'backup_relative': 'links/' + str(index) + '.old.lnk',
            'native_relative': 'links/' + str(index) + '.new.lnk', 'staged_path': str(staged),
            'desired_properties_sha256': _sha(_encoded(new_spec, 16384))})
    _require(len(result) == 4 and len({(r['location'], r['mode']) for r in result}) == 4, 'NU_LINK')
    return result


def _validate_plan(origin, plan, txid, old_release, new_release):
    _require(type(plan) is list and len(plan) == 4, 'NU_LINK')
    for index, (row, original) in enumerate(zip(plan, origin.shortcuts)):
        path = _absolute(original['path'])
        _require(type(row) is dict and set(row) == {'index', 'location', 'mode', 'path',
            'old_sha256', 'backup_relative', 'native_relative', 'staged_path', 'desired_properties_sha256'}
            and type(row['index']) is int and row['index'] == index
            and all(row[key] == original[key] for key in ('location', 'mode', 'path'))
            and _hash(row['old_sha256']) and row['backup_relative'] == 'links/' + str(index) + '.old.lnk'
            and row['native_relative'] == 'links/' + str(index) + '.new.lnk'
            and row['staged_path'] == str(path.with_name('.stock-sleeve-update-' + txid + '-' + str(index) + '.lnk'))
            and row['desired_properties_sha256'] == _sha(_encoded(_shortcut_spec(origin, new_release, row), 16384)), 'NU_LINK')
    return plan


def _txroot(origin, txid):
    _require(type(txid) is str and UUID.fullmatch(txid), 'NU_CONTROL')
    root = origin.installation.profile / 'native-update-transactions' / txid
    _installer()._ancestors(root, leaf=False)
    return root


INTENT_KEYS = frozenset(('format', 'transaction_id', 'original_record_sha256', 'initial_revision',
    'initial_control_sha256', 'initial_control_b64', 'old_generation', 'new_generation',
    'old_release', 'candidate_release', 'descriptor_sha256', 'link_plan',
    'stop_runtime_instance', 'stop_runtime_sha256'))
PREPARED_FORMAT = 'stock-and-sleeve:native-update-prepared:v1'


def _intent(origin, txid):
    raw = _read(_txroot(origin, txid) / 'intent.json', 65536)
    value = _object(raw, 65536)
    _require(set(value) == INTENT_KEYS and value['format'] == INTENT_FORMAT
        and value['transaction_id'] == txid and value['original_record_sha256'] == _origin_sha(origin)
        and _integer(value['initial_revision'], 1) and _hash(value['initial_control_sha256'])
        and _integer(value['old_generation'], 1) and value['new_generation'] == value['old_generation'] + 1
        and (value['descriptor_sha256'] is None or _hash(value['descriptor_sha256']))
        and ((value['stop_runtime_instance'] is None and value['stop_runtime_sha256'] is None)
            or type(value['stop_runtime_instance']) is str
                and re.fullmatch('[a-f0-9]{48}', value['stop_runtime_instance'])
                and _hash(value['stop_runtime_sha256']))
        and _encoded(value, 65536) == raw, 'NU_RECOVERY')
    initial_raw = _base64(value['initial_control_b64'], 32768)
    initial = _validate_control(_object(initial_raw), origin)
    _require(_encoded(initial) == initial_raw and _sha(initial_raw) == value['initial_control_sha256']
        and initial['revision'] == value['initial_revision']
        and initial['release_generation'] == value['old_generation']
        and initial['current_release'] == value['old_release'] and initial['phase'] in START_PHASES, 'NU_RECOVERY')
    _validate_release(value['candidate_release'], origin)
    _require(value['descriptor_sha256'] == value['candidate_release']['descriptor_sha256'], 'NU_RECOVERY')
    _validate_plan(origin, value['link_plan'], txid, value['old_release'], value['candidate_release'])
    return value, raw, initial


def _prepared(origin, intent, intent_raw):
    raw = _read(_txroot(origin, intent['transaction_id']) / 'prepared.json', 65536)
    value = _object(raw, 65536)
    _require(set(value) == {'format', 'transaction_id', 'intent_sha256', 'links'}
        and value['format'] == PREPARED_FORMAT and value['transaction_id'] == intent['transaction_id']
        and value['intent_sha256'] == _sha(intent_raw) and type(value['links']) is list
        and len(value['links']) == 4 and _encoded(value, 65536) == raw, 'NU_RECOVERY')
    for index, row in enumerate(value['links']):
        plan = intent['link_plan'][index]
        _require(type(row) is dict and set(row) == {'index', 'location', 'mode', 'old_sha256', 'new_sha256'}
            and type(row['index']) is int and row['index'] == index
            and all(row[key] == plan[key] for key in ('location', 'mode', 'old_sha256'))
            and _hash(row['new_sha256']), 'NU_RECOVERY')
    return value, raw


def _stage_program(cap, bundle, release):
    _require(type(bundle) is VerifiedBundle and _BUNDLES.get(id(bundle)) is bundle, 'NU_ARCHIVE')
    # Re-verify signed bytes and every ZIP member immediately before extraction.
    _require(_verify_descriptor(bundle.descriptor_raw) == dict(bundle.payload), 'NU_TRUST')
    current = _inspect_archive(bundle.archive)
    _require(current['archive_sha256'] == bundle.archive_sha256
        and current['archive_bytes'] == bundle.archive_bytes, 'NU_ARCHIVE')
    program = _release_program(cap.startup.origin, release)
    root = program.parent.parent
    _mkdir_new(root)
    files = _installer()._OwnedFiles()
    with _bounded_zip(bundle.archive) as archive:
        for name, expected in sorted(bundle.program_hashes.items()):
            target = program.parent.joinpath(*_relative(name).split('/'))
            files.directory(target.parent)
            row, digest, total = archive.getinfo('StockAndSleeve/' + name), hashlib.sha256(), 0
            _require(0 <= row.file_size <= 512 * 1024 ** 2, 'NU_ARCHIVE')
            with archive.open(row, 'r') as source, target.open('xb') as output:
                while chunk := source.read(1024 * 1024):
                    total += len(chunk)
                    _require(total <= row.file_size and total <= 512 * 1024 ** 2, 'NU_ARCHIVE')
                    digest.update(chunk); output.write(chunk)
                output.flush(); os.fsync(output.fileno())
            _require(total == row.file_size and digest.hexdigest() == expected
                and _hash_path(target, 512 * 1024 ** 2) == (expected, total), 'NU_ARCHIVE')
    _require(_hash_path(bundle.archive, 2 * 1024 ** 3)
        == (bundle.archive_sha256, bundle.archive_bytes), 'NU_ARCHIVE')
    for name, raw in (('package.json', bundle.package_raw), ('ProgramSHA256.json', bundle.manifest_raw),
            ('NativeInstall.json', bundle.marker_raw), ('UpdateDescriptor.json', bundle.descriptor_raw),
            ('native-install.json', cap.startup.origin.record_raw)):
        files.write(root / name, raw)
    _verify_release_files(cap.startup.origin, release)
    # No installer prepare()/initializer/database/profile copy is reachable here.


def _prepare_links(cap, txroot, intent, intent_raw):
    origin, shell, rows = cap.startup.origin, _shell(), []
    _mkdir_new(txroot / 'links')
    files = _installer()._OwnedFiles()
    for row in intent['link_plan']:
        path, stage = _absolute(row['path']), _absolute(row['staged_path'])
        old = _read(path, 1024 * 1024)
        _require(_sha(old) == row['old_sha256'] and _shortcut_equal(shell.inspect_shortcut(path),
            _shortcut_spec(origin, intent['old_release'], row)), 'NU_LINK')
        _write_new(txroot / row['backup_relative'], old)
        spec = _shortcut_spec(origin, intent['candidate_release'], row)
        native = txroot / row['native_relative']
        shell.create_shortcut(native, target=Path(spec['target']), arguments=spec['arguments'],
            working_directory=Path(spec['working_directory']), icon_path=Path(spec['icon_path']),
            icon_index=0, description=spec['description'], show_command=1)
        _require(_shortcut_equal(shell.inspect_shortcut(native), spec), 'NU_LINK')
        new_raw = _read(native, 1024 * 1024)
        files.copy(native, stage, _sha(new_raw))  # Cross-volume Desktop uses verified owned copy.
        _require(_shortcut_equal(shell.inspect_shortcut(stage), spec), 'NU_LINK')
        rows.append({'index': row['index'], 'location': row['location'], 'mode': row['mode'],
            'old_sha256': row['old_sha256'], 'new_sha256': _sha(new_raw)})
    value = {'format': PREPARED_FORMAT, 'transaction_id': intent['transaction_id'],
        'intent_sha256': _sha(intent_raw), 'links': rows}
    _write_new(txroot / 'prepared.json', _encoded(value, 65536))
    _prepared(origin, intent, intent_raw)  # Closed durable proof precedes first link replacement.
    return value


def _publish_links(cap, intent, prepared):
    origin, shell = cap.startup.origin, _shell()
    for plan, proof in zip(intent['link_plan'], prepared['links']):
        path, stage = _absolute(plan['path']), _absolute(plan['staged_path'])
        _require(_sha(_read(path, 1024 * 1024)) == proof['old_sha256']
            and _shortcut_equal(shell.inspect_shortcut(path), _shortcut_spec(origin, intent['old_release'], plan))
            and _sha(_read(stage, 1024 * 1024)) == proof['new_sha256']
            and _shortcut_equal(shell.inspect_shortcut(stage), _shortcut_spec(origin, intent['candidate_release'], plan)), 'NU_LINK')
        _owned(cap)
        os.replace(stage, path)  # Only exact own old link, same-directory stage.
        _require(_sha(_read(path, 1024 * 1024)) == proof['new_sha256']
            and _shortcut_equal(shell.inspect_shortcut(path), _shortcut_spec(origin, intent['candidate_release'], plan)), 'NU_LINK')


def _restore_links(cap, intent, prepared):
    origin, shell, txroot = cap.startup.origin, _shell(), _txroot(cap.startup.origin, intent['transaction_id'])
    for plan, proof in zip(intent['link_plan'], prepared['links']):
        path = _absolute(plan['path'])
        actual = _sha(_read(path, 1024 * 1024))
        _require(actual in (proof['old_sha256'], proof['new_sha256']), 'NU_LINK')
        if actual == proof['new_sha256']:
            backup = _read(txroot / plan['backup_relative'], 1024 * 1024)
            _require(_sha(backup) == proof['old_sha256'], 'NU_LINK')
            temporary = path.with_name('.stock-sleeve-restore-' + intent['transaction_id'] + '-' + str(plan['index']) + '.lnk')
            _write_new(temporary, backup)
            _owned(cap)
            os.replace(temporary, path)
        _require(_sha(_read(path, 1024 * 1024)) == proof['old_sha256']
            and _shortcut_equal(shell.inspect_shortcut(path), _shortcut_spec(origin, intent['old_release'], plan)), 'NU_LINK')


def _release_for_bundle(bundle):
    return {'program_root': 'Programs/StockAndSleeve/u-' + bundle.payload['release_id'],
        'executable': 'StockAndSleeve/StockAndSleeve.exe', 'version': bundle.payload['version'],
        'build_id': bundle.payload['build_id'], 'descriptor_sha256': _sha(bundle.descriptor_raw),
        'package_sha256': _sha(bundle.package_raw), 'program_manifest_sha256': _sha(bundle.manifest_raw),
        'capability': CAPABILITY, 'profile_protocol': 1, 'sequence': bundle.payload['sequence']}


def _terminal_value(origin, control, intent_raw, prepared_raw, outcome):
    _require(outcome in ('COMMITTED_UNSTARTED', 'RECOVERED_OLD', 'ROLLED_BACK_UNSTARTED'), 'NU_RECEIPT')
    value = {'format': TERMINAL_FORMAT, 'transaction_id': control['transaction_id'],
        'original_record_sha256': _origin_sha(origin), 'outcome': outcome,
        'control_revision': control['revision'], 'release_generation': control['release_generation'],
        'current_release_sha256': _sha(_encoded(control['current_release'])),
        'intent_sha256': _sha(intent_raw), 'prepared_sha256': None if prepared_raw is None else _sha(prepared_raw)}
    return value, _encoded(value, 16384)


def _check_terminal(origin, control):
    if control['last_terminal_receipt_sha256'] is None:
        _require(control['release_generation'] == 1 and control['current_release'] == _origin_release(origin), 'NU_RECEIPT')
        return
    txid = control['transaction_id']
    intent, intent_raw, unused = _intent(origin, txid)
    path = _txroot(origin, txid) / 'terminal.json'
    raw = _read(path, 16384)
    value = _object(raw, 16384)
    _require(set(value) == {'format', 'transaction_id', 'original_record_sha256', 'outcome',
        'control_revision', 'release_generation', 'current_release_sha256', 'intent_sha256', 'prepared_sha256'}
        and _sha(raw) == control['last_terminal_receipt_sha256'] and _encoded(value, 16384) == raw
        and value['format'] == TERMINAL_FORMAT and value['transaction_id'] == txid
        and value['original_record_sha256'] == _origin_sha(origin)
        and value['release_generation'] == control['release_generation']
        and _integer(value['control_revision'], 1) and value['control_revision'] <= control['revision']
        and value['current_release_sha256'] == _sha(_encoded(control['current_release']))
        and value['intent_sha256'] == _sha(intent_raw)
        and value['outcome'] in ('COMMITTED_UNSTARTED', 'RECOVERED_OLD', 'ROLLED_BACK_UNSTARTED'), 'NU_RECEIPT')
    if value['prepared_sha256'] is not None:
        unused_prepared, prepared_raw = _prepared(origin, intent, intent_raw)
        _require(value['prepared_sha256'] == _sha(prepared_raw), 'NU_RECEIPT')
    else:
        _require(value['outcome'] == 'RECOVERED_OLD', 'NU_RECEIPT')
    return value


def _write_terminal(origin, control, raw):
    _require(_sha(raw) == control['last_terminal_receipt_sha256'], 'NU_RECEIPT')
    path = _txroot(origin, control['transaction_id']) / 'terminal.json'
    if os.path.lexists(path):
        _require(_read(path, 16384) == raw, 'NU_RECEIPT')
    else:
        _write_new(path, raw)
    _check_terminal(origin, control)


def _finish_commit(cap, intent, intent_raw, prepared_raw, outcome='COMMITTED_UNSTARTED'):
    control = _object(cap._control_raw)
    value = dict(control, revision=control['revision'] + 1, release_generation=intent['new_generation'],
        phase='COMMITTED_UNSTARTED', transaction_id=intent['transaction_id'],
        current_release=intent['candidate_release'], candidate_release=None,
        previous_release=intent['old_release'])
    unused, terminal_raw = _terminal_value(cap.startup.origin, value, intent_raw, prepared_raw, outcome)
    value['last_terminal_receipt_sha256'] = _sha(terminal_raw)
    _encoded(value)  # Bound both complete records before selector commit.
    _cas_control(cap, cap._control_raw, value)
    _write_terminal(cap.startup.origin, value, terminal_raw)
    return value


def _outcome(control, status):
    return UpdateOutcome(status, status in ('COMMITTED_UNSTARTED', 'RECOVERED_COMMITTED'),
        control['revision'], control['release_generation'], control['transaction_id'], None)


def _recover_locked(cap):
    control = _refresh_gate(cap)
    origin, txid = cap.startup.origin, control['transaction_id']
    if control['phase'] in START_PHASES:
        try:
            terminal = _check_terminal(origin, control)
            if terminal is None:
                return _outcome(control, 'NO_CHANGE')
            status = {'COMMITTED_UNSTARTED': 'RECOVERED_COMMITTED',
                'RECOVERED_OLD': 'RECOVERED_OLD', 'ROLLED_BACK_UNSTARTED': 'ROLLED_BACK_UNSTARTED'}[terminal['outcome']]
            return _outcome(control, status)
        except NativeUpdateError:
            _require(control['last_terminal_receipt_sha256'] is not None, 'NU_RECOVERY')
        # Selector is already committed. Receipt loss is reconstructed from its
        # exact precommitted digest; no generation increment or repeat update.
        intent, intent_raw, unused = _intent(origin, txid)
        prepared, prepared_raw = _prepared(origin, intent, intent_raw)
        _require(control['current_release'] == intent['candidate_release']
            and control['release_generation'] == intent['new_generation']
            and control['first_admission_generation'] < control['release_generation'], 'NU_RECOVERY')
        _verify_release_files(origin, control['current_release'])
        _verify_new_links(origin, intent, prepared)
        rolled_back = intent['candidate_release']['sequence'] < intent['old_release']['sequence']
        label = 'ROLLED_BACK_UNSTARTED' if rolled_back else 'COMMITTED_UNSTARTED'
        unused_value, raw = _terminal_value(origin, control, intent_raw, prepared_raw, label)
        _write_terminal(origin, control, raw)
        return _outcome(control, 'ROLLED_BACK_UNSTARTED' if rolled_back else 'RECOVERED_COMMITTED')
    intent, intent_raw, initial = _intent(origin, txid)
    _require(not os.path.lexists(_runtime_path(cap.installation)), 'NU_BUSY')
    _require(control['release_generation'] == intent['old_generation']
        and control['current_release'] == intent['old_release']
        and control['revision'] > intent['initial_revision'], 'NU_RECOVERY')
    prepared_path = _txroot(origin, txid) / 'prepared.json'
    prepared_raw = None
    if os.path.lexists(prepared_path):
        prepared, prepared_raw = _prepared(origin, intent, intent_raw)
        _restore_links(cap, intent, prepared)
    else:
        # No final-link write is allowed before prepared.json. Preserve any
        # partial new files and prove all originals still match the intent.
        for plan in intent['link_plan']:
            path = _absolute(plan['path'])
            _require(_sha(_read(path, 1024 * 1024)) == plan['old_sha256']
                and _shortcut_equal(_shell().inspect_shortcut(path),
                    _shortcut_spec(origin, intent['old_release'], plan)), 'NU_LINK')
    restored = dict(initial, revision=control['revision'] + 1, phase='IDLE', transaction_id=txid,
        candidate_release=None, first_admission_generation=control['first_admission_generation'])
    unused, terminal_raw = _terminal_value(origin, restored, intent_raw, prepared_raw, 'RECOVERED_OLD')
    restored['last_terminal_receipt_sha256'] = _sha(terminal_raw)
    _cas_control(cap, cap._control_raw, restored)
    _write_terminal(origin, restored, terminal_raw)
    return _outcome(restored, 'RECOVERED_OLD')


def _verify_new_links(origin, intent, prepared):
    for plan, proof in zip(intent['link_plan'], prepared['links']):
        path = _absolute(plan['path'])
        _require(_sha(_read(path, 1024 * 1024)) == proof['new_sha256']
            and _shortcut_equal(_shell().inspect_shortcut(path),
                _shortcut_spec(origin, intent['candidate_release'], plan)), 'NU_LINK')


def perform_update(preview, *, consent=False):
    _require(type(preview) is UpdatePreview and _PREVIEWS.get(id(preview)) is preview, 'NU_CAPABILITY')
    _require(type(consent) is bool and consent, 'NU_CONSENT')
    _require(publisher_enabled(), 'NU_DISABLED')
    startup, bundle = _startup(preview.startup), preview.bundle
    cap = GateCapability(_TOKEN, startup)  # Selection/consent held no startup lock.
    ops, primary = None, None
    try:
        control = _refresh_gate(cap)
        _require(cap._control_raw == preview._control_raw and control['phase'] in START_PHASES, 'NU_CAS')
        _check_terminal(startup.origin, control)
        cap.installation = _selected(startup.origin, control, startup.running_executable)
        _require(_verify_descriptor(bundle.descriptor_raw) == dict(bundle.payload), 'NU_TRUST')
        release = _release_for_bundle(bundle)
        _validate_release(release, startup.origin)
        _require(release['sequence'] > max(control['current_release']['sequence'],
            0 if control['previous_release'] is None else control['previous_release']['sequence']), 'NU_INCOMPATIBLE')
        inspected = _inspect_archive(bundle.archive)
        _require(inspected['archive_sha256'] == bundle.archive_sha256
            and inspected['archive_bytes'] == bundle.archive_bytes, 'NU_ARCHIVE')
        target = _release_program(startup.origin, release).parent.parent
        _require(not os.path.lexists(target), 'NU_DESTINATION')
        _installer()._ancestors(target, leaf=False)
        _require(shutil.disk_usage(target.parent).free >= bundle.program_bytes * 2 + 16 * 1024 ** 2, 'NU_SPACE')
        txid = uuid.uuid4().hex
        stop_instance, stop_sha = _stop_binding(cap.installation)
        plan = _plan_links(startup.origin, control['current_release'], release, txid)
        intent = {'format': INTENT_FORMAT, 'transaction_id': txid,
            'original_record_sha256': _origin_sha(startup.origin), 'initial_revision': control['revision'],
            'initial_control_sha256': _sha(cap._control_raw),
            'initial_control_b64': base64.b64encode(cap._control_raw).decode('ascii'),
            'old_generation': control['release_generation'], 'new_generation': control['release_generation'] + 1,
            'old_release': control['current_release'], 'candidate_release': release,
            'descriptor_sha256': release['descriptor_sha256'], 'link_plan': plan,
            'stop_runtime_instance': stop_instance, 'stop_runtime_sha256': stop_sha}
        intent_raw = _encoded(intent, 65536)
        root = _txroot(startup.origin, txid)
        _mkdir_new(root)
        _write_new(root / 'intent.json', intent_raw)
        prepared_control = dict(control, revision=control['revision'] + 1, phase='PREPARED',
            transaction_id=txid, candidate_release=release, previous_release=control['current_release'])
        _cas_control(cap, cap._control_raw, prepared_control)
        _stage_program(cap, bundle, release)
        prepared = _prepare_links(cap, root, intent, intent_raw)
        prepared, prepared_raw = _prepared(startup.origin, intent, intent_raw)
        stopping = dict(prepared_control, revision=prepared_control['revision'] + 1, phase='STOPPING')
        _cas_control(cap, cap._control_raw, stopping)
        ops = _NativeOps()
        _stop_owned(cap, ops)
        linking = dict(stopping, revision=stopping['revision'] + 1, phase='LINKS_PREPARED')
        _cas_control(cap, cap._control_raw, linking)
        _publish_links(cap, intent, prepared)
        _verify_new_links(startup.origin, intent, prepared)
        result = _finish_commit(cap, intent, intent_raw, prepared_raw)
        return _outcome(result, 'COMMITTED_UNSTARTED')
    except BaseException as error:
        primary = error
        # No automatic reversion after the commit point. Retain durable partial
        # files and intent; explicit recovery owns all subsequent decisions.
        if cap._control_raw is not None:
            current = _object(cap._control_raw)
            if current['phase'] not in START_PHASES:
                try:
                    blocked = dict(current, revision=current['revision'] + 1, phase='RECOVERY_REQUIRED')
                    _cas_control(cap, cap._control_raw, blocked)
                except BaseException:
                    pass  # Original failure is primary, selector remains fail-closed.
        raise
    finally:
        _cleanup(ops, cap, primary)


def recover_update(startup, *, consent=False):
    _require(type(consent) is bool and consent, 'NU_CONSENT')
    startup = _startup(startup)
    _require(startup.kind == 'managed' and publisher_enabled(), 'NU_DISABLED')
    with GateCapability(_TOKEN, startup) as cap:
        # Active-image identity is validated without requiring the pending
        # phase to be startable. Inactive EXEs cannot authorize recovery.
        control = _refresh_gate(cap)
        cap.installation = _selected(startup.origin, control, startup.running_executable)
        return _recover_locked(cap)


def rollback_unstarted(startup, *, consent=False):
    _require(type(consent) is bool and consent, 'NU_CONSENT')
    startup = _startup(startup)
    _require(startup.kind == 'managed' and publisher_enabled()
        and TRUST_POLICY.get('allow_unstarted_rollback') is True, 'NU_ROLLBACK')
    with GateCapability(_TOKEN, startup) as cap:
        control = _refresh_gate(cap)
        _check_terminal(startup.origin, control)
        _require(control['phase'] == 'COMMITTED_UNSTARTED'
            and control['first_admission_generation'] < control['release_generation']
            and control['previous_release'] is not None
            and not os.path.lexists(_runtime_path(startup.installation)), 'NU_ROLLBACK')
        cap.installation = _selected(startup.origin, control, startup.running_executable)
        target = control['previous_release']
        _verify_release_files(startup.origin, target)
        txid = uuid.uuid4().hex
        intent = {'format': INTENT_FORMAT, 'transaction_id': txid,
            'original_record_sha256': _origin_sha(startup.origin), 'initial_revision': control['revision'],
            'initial_control_sha256': _sha(cap._control_raw),
            'initial_control_b64': base64.b64encode(cap._control_raw).decode('ascii'),
            'old_generation': control['release_generation'], 'new_generation': control['release_generation'] + 1,
            'old_release': control['current_release'], 'candidate_release': target,
            'descriptor_sha256': target['descriptor_sha256'],
            'stop_runtime_instance': None, 'stop_runtime_sha256': None,
            'link_plan': _plan_links(startup.origin, control['current_release'], target, txid)}
        raw, root = _encoded(intent, 65536), _txroot(startup.origin, txid)
        _mkdir_new(root); _write_new(root / 'intent.json', raw)
        pending = dict(control, revision=control['revision'] + 1, phase='PREPARED',
            transaction_id=txid, candidate_release=target, previous_release=control['current_release'])
        _cas_control(cap, cap._control_raw, pending)
        prepared = _prepare_links(cap, root, intent, raw)
        prepared, prepared_raw = _prepared(startup.origin, intent, raw)
        _publish_links(cap, intent, prepared)
        _verify_new_links(startup.origin, intent, prepared)
        result = _finish_commit(cap, intent, raw, prepared_raw, 'ROLLED_BACK_UNSTARTED')
        return _outcome(result, 'ROLLED_BACK_UNSTARTED')
