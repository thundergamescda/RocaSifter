"""Create one new, unpublished pilot profile before any desktop consumer.

This is not an upgrader or an old-process detector. Existing profile paths,
including partial failed provisioning, are deliberately never reused here.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

from station_paths import pilot_build_id, resolve_paths

REPORT_NAME = 'pilot-provision.json'
REPORT_FORMAT = 'stock-and-sleeve:new-pilot-profile-ready:v1'


class PilotProvisioningError(RuntimeError):
    pass


def _normal_directory(path):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or path.is_symlink()
            or (hasattr(path, 'is_junction') and path.is_junction())
            or getattr(info, 'st_reparse_tag', 0) & 0x20000000):
        raise PilotProvisioningError('PROFILE_PARENT_REQUIRED')
    return info


def _owned_directory(path, identity):
    info = _normal_directory(path)
    if (info.st_dev, info.st_ino, info.st_mode) != identity:
        raise PilotProvisioningError('PROFILE_OWNERSHIP_CHANGED')


def initialize_new_pilot():
    """Provision only the directory atomically created by this invocation."""
    if getattr(sys, 'frozen', False) is not True:
        raise PilotProvisioningError('PACKAGED_PILOT_REQUIRED')
    requested = os.environ.get('ROCA_DATA_HOME', '')
    if (not requested or requested != requested.strip()
            or not Path(requested).is_absolute()
            or Path(requested).anchor.startswith(('\\\\', '//'))
            or any(part in ('.', '..') for part in requested.replace('\\', '/').split('/'))):
        raise PilotProvisioningError('EXPLICIT_NEW_PROFILE_REQUIRED')
    paths = resolve_paths()
    if not paths.packaged:
        raise PilotProvisioningError('PACKAGED_PILOT_REQUIRED')
    build_id = pilot_build_id(paths.resources)
    profile = Path(requested).resolve()
    program = Path(sys.executable).resolve().parent
    if (profile != paths.data or profile == program or program in profile.parents
            or profile == paths.resources or paths.resources in profile.parents):
        raise PilotProvisioningError('PROFILE_OUTSIDE_PROGRAM_REQUIRED')
    # Inspect the original lexical ancestors too: resolve() is not a link guard.
    for ancestor in reversed(Path(requested).parents):
        _normal_directory(ancestor)
    try:
        Path(requested).mkdir(mode=0o700, exist_ok=False)
    except FileExistsError:
        raise PilotProvisioningError('NEW_PROFILE_REQUIRED') from None
    info = _normal_directory(profile)
    identity = (info.st_dev, info.st_ino, info.st_mode)
    service = None
    try:
        # No server or CloudClient consumer exists before the real installer
        # path at the beginning of StationService.__init__ completes.
        import roca_to_square as core
        if (Path(core.SETTINGS_FILE).resolve() != profile / 'roca_settings.json'
                or Path(core.APP_DIR).resolve() != paths.resources):
            raise PilotProvisioningError('PROFILE_PATH_CHANGED')
        from station_service import StationService
        service = StationService(core, auth_protocol_quiescent=True)
        marker = service.profile.auth_protocol()
        snapshot = service.profile.safe_snapshot()
        context = service.cloud.auth_context()
        if (not marker or marker.get('state') != 'READY'
                or type(marker.get('epoch')) is not int or marker['epoch'] != 1
                or context.get('version') != 1
                or context.get('installationId') != marker.get('installation_id')
                or type(context.get('generation')) is not int or context['generation'] != 0
                or context.get('phase') != 'SIGNED_OUT' or context.get('sessionId') is not None
                or context.get('settled') is not True
                or snapshot.get('profileMode') != 'hosted' or snapshot.get('storeBound') is not False
                or service.watcher is not None or service.pricing.worker is not None):
            raise PilotProvisioningError('NEW_PROFILE_NOT_READY')
        service.cloud.transport.close()
        service = None
        _owned_directory(profile, identity)
        report = {
            'format': REPORT_FORMAT, 'version': 1, 'build_id': build_id,
            'requested_profile_sha256': hashlib.sha256(requested.encode('utf-8')).hexdigest(),
            'protocol_epoch': 1, 'auth_state': 'READY', 'auth_phase': 'SIGNED_OUT',
            'auth_generation': 0, 'profile_mode': 'hosted',
            'store_bound': False, 'session_present': False,
        }
        raw = (json.dumps(report, sort_keys=True, separators=(',', ':'),
                          ensure_ascii=True, allow_nan=False) + '\n').encode('ascii')
        if len(raw) > 4096:
            raise PilotProvisioningError('PROVISION_REPORT_INVALID')
        descriptor = os.open(profile / REPORT_NAME, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        _owned_directory(profile, identity)
        return report
    except BaseException:
        if service is not None:
            try:
                service.cloud.transport.close()
            except BaseException:
                pass
        # Never delete/reinitialize this now-owned path or conceal the original
        # failure. A later installation must choose a genuinely new leaf.
        raise
