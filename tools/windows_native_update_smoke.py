"""QA-only ordinary-input acceptance of two genuine compiled native releases.

Source authored, UNRUN. This helper cannot enable product trust or invoke an
updater/installer Python handler. A separately reviewed caller must supply an
exact request pin, actual normal-baseline acceptance and sealed A/B fixtures.
All installed workspaces/programs/links survive every outcome. No process kill.
"""
from contextlib import contextmanager
from dataclasses import dataclass, field
import base64
import hashlib
import html
import http.client
import importlib
import json
import math
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import threading
import time


ROOT = Path(__file__).resolve().parents[1]
FORMAT = 'stock-sleeve:compiled-native-update-actual:v1'
REQUEST_FORMAT = 'stock-sleeve:qa-only-native-update-actor-request:v1'
REQUEST_NAME = 'QA_ONLY_NATIVE_UPDATE_ACTOR_REQUEST.json'
OUTPUT_NAME = 'QA_ONLY_NATIVE_UPDATE_ACTUAL'
HASH = re.compile(r'[a-f0-9]{64}\Z')
HEX32 = re.compile(r'[a-f0-9]{32}\Z')
CASES = tuple('CU%02d' % number for number in range(8))
MENU = {'MENU_UPDATE': 'Choose offline update',
        'MENU_RECOVER': 'Recover interrupted update',
        'MENU_ROLLBACK': 'Roll back an unstarted update', 'MENU_CANCEL': 'Not now'}
STATUS = {
    'COMMITTED_UNSTARTED': 'The update is installed. Open the workspace shortcut when you are ready. It has not been restarted.',
    'RECOVERED_COMMITTED': 'The completed update has been recovered. Open the workspace shortcut when you are ready.',
    'RECOVERED_OLD': 'The previous release has been recovered. Your saved workspace was kept. It has not been restarted.',
    'ROLLED_BACK_UNSTARTED': 'The unstarted update was rolled back. Open the workspace shortcut when you are ready.',
    'NO_CHANGE': 'No update was installed. Your current workspace was kept.',
    'UNAVAILABLE': 'Updates aren’t available for this installation yet.',
    'FAILED': 'Stock & Sleeve could not finish this update. Your saved workspace was kept. Do not replace or remove its files. Use this update window to recover an interrupted update.',
}
UPDATE_FAILURE_REASONS = {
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
    'NU_PROCESS_OBSERVATION_PLATFORM': "The workspace process platform could not be verified.",
    'NU_PROCESS_OBSERVATION_HANDLE': "The workspace process handle could not be verified.",
    'NU_PROCESS_OBSERVATION_CLOSE': "The workspace process handle closure could not be confirmed.",
    'NU_PROCESS_OBSERVATION_BIRTH': "The original workspace process creation time could not be verified.",
    'NU_PROCESS_OBSERVATION_IMAGE': "The original workspace program could not be verified.",
    'NU_PROCESS_OBSERVATION_IDENTITY': "The original workspace process identity could not be verified.",
    'NU_PROCESS_OBSERVATION_EXIT': "The original workspace process exit could not be verified.",
    'NU_PROCESS_OBSERVATION_SETUP': "The workspace process setup could not be confirmed.",
    'NU_PROCESS_OBSERVATION_RECORD': "The workspace runtime record could not be verified.",
    'NU_PROCESS_OBSERVATION_REPLY': "The workspace runtime reply could not be verified.",
    'NU_PROCESS_OBSERVATION_STATE': "The original workspace process state could not be verified.",
    'NU_PROCESS_OBSERVATION_CLEANUP': "The workspace update cleanup could not be confirmed.",
    'NU_PROCESS_IMAGE_STOP_RUNTIME_REOPEN': 'The workspace runtime program could not be verified before the stop request.',
    'NU_PROCESS_IMAGE_STOP_BROWSER_ROOT_REOPEN': 'The workspace browser program could not be verified before the stop request.',
}
RECOVER_BODY = 'Close this workspace’s browser windows before continuing. Recover this workspace’s interrupted update? The workspace will not restart automatically.'
ROLLBACK_BODY = 'Close this workspace’s browser windows before continuing. Return to the retained release only if this update has never opened the workspace? Saved work will not be restored or replaced. The workspace will not restart automatically.'
READY_TITLE = 'Stock & Sleeve Setup - Choose workspace'
DONE_TITLE = 'Stock & Sleeve Setup - Installed'
ERRORS = frozenset(('CU_INPUT', 'CU_BINDING', 'CU_PREPARER', 'CU_BASELINE',
    'CU_CHANGED', 'CU_BOUND', 'CU_OWNER', 'CU_FOCUS', 'CU_TEXT', 'CU_PROVIDER',
    'CU_OWNER_OBSERVATION_CONTROL_DTO',
    'CU_OWNER_OBSERVATION_TEXT_CONTEXT',
    'CU_OWNER_OBSERVATION_TEXT_FOCUS_BOOKEND',
    'CU_OWNER_OBSERVATION_TAB_FOCUS_BOOKEND',
    'CU_OWNER_OBSERVATION_KEYBOARD_CONTEXT',
    'CU_OWNER_OBSERVATION_KEYBOARD_BOOKEND',
    'CU_OWNER_OBSERVATION_HANDLE_REGISTER',
    'CU_OWNER_OBSERVATION_HANDLE_CLOSE',
    'CU_OWNER_OBSERVATION_BIRTH_API',
    'CU_OWNER_OBSERVATION_IMAGE_API',
    'CU_OWNER_OBSERVATION_EXIT_API',
    'CU_OWNER_OBSERVATION_OWNER_RECORD',
    'CU_OWNER_OBSERVATION_OWNER_PID',
    'CU_OWNER_OBSERVATION_OWNER_BIRTH',
    'CU_OWNER_OBSERVATION_OWNER_IMAGE',
    'CU_OWNER_OBSERVATION_OWNER_FILE',
    'CU_OWNER_OBSERVATION_SHELL_START',
    'CU_OWNER_OBSERVATION_SNAPSHOT_RECORD',
    'CU_OWNER_OBSERVATION_SNAPSHOT_PIN',
    'CU_OWNER_OBSERVATION_WAIT_PROOF_TABLE',
    'CU_OWNER_OBSERVATION_WAIT_HANDLE_TOKEN',
    'CU_OWNER_OBSERVATION_WAIT_BOOKEND',
    'CU_OWNER_OBSERVATION_TERMINAL_PROOF_TABLE',
    'CU_OWNER_OBSERVATION_TERMINAL_PROOF_RECORD',
    'CU_OWNER_OBSERVATION_TERMINAL_PROOF_IDENTITY',
    'CU_OWNER_OBSERVATION_TERMINAL_PID',
    'CU_OWNER_OBSERVATION_TERMINAL_BIRTH',
    'CU_OWNER_OBSERVATION_TERMINAL_WAIT',
    'CU_OWNER_OBSERVATION_TERMINAL_EXIT',
    'CU_OWNER_OBSERVATION_TERMINAL_BOOKEND',
    'CU_OWNER_OBSERVATION_WINDOW_THREAD',
    'CU_OWNER_OBSERVATION_WINDOW_PARENT',
    'CU_OWNER_OBSERVATION_WINDOW_CONTEXT',
    'CU_OWNER_OBSERVATION_WINDOW_UNIQUE',
    'CU_OWNER_OBSERVATION_TARGET_IDENTITY',
    'CU_OWNER_OBSERVATION_NATIVE_FOCUS_OWNER',
    'CU_OWNER_OBSERVATION_SEND_BOOKEND',
    'CU_OWNER_OBSERVATION_CLOSE_ALL',
    'CU_OWNER_OBSERVATION_OBSERVED_BIRTH',
    'CU_OWNER_OBSERVATION_RUNTIME_BIRTH',
    'CU_OWNER_OBSERVATION_RUNTIME_PARENT',
    'CU_OWNER_OBSERVATION_RUNTIME_CHAIN_LIMIT',
    'CU_OWNER_OBSERVATION_RUNTIME_LISTENER',
    'CU_OWNER_OBSERVATION_CHOOSER_CONTEXT',
    'CU_OWNER_OBSERVATION_BROWSER_COMMAND',
    'CU_FINAL_OWNER_RECORD', 'CU_FINAL_OWNER_PID', 'CU_FINAL_OWNER_BIRTH',
    'CU_FINAL_OWNER_IMAGE', 'CU_FINAL_OWNER_FILE', 'CU_FINAL_OWNER_EXIT',
    'CU_INPUT_PARTIAL', 'CU_TIMEOUT', 'CU_WAIT', 'CU_CONTROL', 'CU_RECEIPT',
    'CU_LINK', 'CU_JOB', 'CU_STAGE', 'CU_PROFILE', 'CU_CANCELLED', 'CU_UNEXPECTED',
    'CU_PROFILE_EMPTY', 'CU_PROFILE_SET', 'CU_PROFILE_BYTES', 'CU_PROFILE_SHA',
    'CU_PROFILE_PATH', 'CU_PROFILE_IDENTITY', 'CU_PROFILE_MTIME',
    'CU_NAME_CLASS', 'CU_NAME_EMPTY', 'CU_NAME_OTHER', 'CU_TEXT_NOT_READY',
    'CU_ACK_SNAPSHOT', 'CU_ACK_BUTTONS',
    'CU_TEXT_TYPE', 'CU_TEXT_EXPECTED', 'CU_TEXT_ACK', 'CU_TEXT_STOP',
    'CU_TEXT_CAPTION', 'CU_TEXT_NATIVE', 'CU_TEXT_UNITS',
    'CU_TEXT_MESSAGE_EMPTY', 'CU_TEXT_MESSAGE_COUNT',
    'CU_TEXT_MESSAGE_CRLF', 'CU_TEXT_MESSAGE_OTHER',
    'CU_ACK_TEXT_EMPTY', 'CU_ACK_TEXT_COUNT', 'CU_ACK_TEXT_OTHER',
    'CU_ACK_BODY_COMMITTED', 'CU_ACK_BODY_RECOVERED_COMMITTED',
    'CU_ACK_BODY_RECOVERED_OLD', 'CU_ACK_BODY_ROLLED_BACK',
    'CU_ACK_BODY_NO_CHANGE', 'CU_ACK_BODY_UNAVAILABLE', 'CU_ACK_BODY_FAILED',
    'CU_ACK_UPDATE_NU_DISABLED',
    'CU_ACK_UPDATE_NU_ORIGIN',
    'CU_ACK_UPDATE_NU_AMBIGUOUS',
    'CU_ACK_UPDATE_NU_CONTROL',
    'CU_ACK_UPDATE_NU_BUSY',
    'CU_ACK_UPDATE_NU_INACTIVE',
    'CU_ACK_UPDATE_NU_CAPABILITY',
    'CU_ACK_UPDATE_NU_ORIGIN_CHANGED',
    'CU_ACK_UPDATE_NU_GATE_CHANGED',
    'CU_ACK_UPDATE_NU_ADMISSION',
    'CU_ACK_UPDATE_NU_DESCRIPTOR',
    'CU_ACK_UPDATE_NU_TRUST',
    'CU_ACK_UPDATE_NU_INCOMPATIBLE',
    'CU_ACK_UPDATE_NU_ARCHIVE',
    'CU_ACK_UPDATE_NU_PATH',
    'CU_ACK_UPDATE_NU_DESTINATION',
    'CU_ACK_UPDATE_NU_SPACE',
    'CU_ACK_UPDATE_NU_LINK',
    'CU_ACK_UPDATE_NU_STOP',
    'CU_ACK_UPDATE_NU_STOP_TIMEOUT',
    'CU_ACK_UPDATE_NU_PROCESS',
    'CU_ACK_UPDATE_NU_PROCESS_OBSERVATION_PLATFORM',
    'CU_ACK_UPDATE_NU_PROCESS_OBSERVATION_HANDLE',
    'CU_ACK_UPDATE_NU_PROCESS_OBSERVATION_CLOSE',
    'CU_ACK_UPDATE_NU_PROCESS_OBSERVATION_BIRTH',
    'CU_ACK_UPDATE_NU_PROCESS_OBSERVATION_IMAGE',
    'CU_ACK_UPDATE_NU_PROCESS_OBSERVATION_IDENTITY',
    'CU_ACK_UPDATE_NU_PROCESS_OBSERVATION_EXIT',
    'CU_ACK_UPDATE_NU_PROCESS_OBSERVATION_SETUP',
    'CU_ACK_UPDATE_NU_PROCESS_OBSERVATION_RECORD',
    'CU_ACK_UPDATE_NU_PROCESS_OBSERVATION_REPLY',
    'CU_ACK_UPDATE_NU_PROCESS_OBSERVATION_STATE',
    'CU_ACK_UPDATE_NU_PROCESS_OBSERVATION_CLEANUP',
    'CU_ACK_UPDATE_NU_PROCESS_IMAGE_STOP_RUNTIME_REOPEN',
    'CU_ACK_UPDATE_NU_PROCESS_IMAGE_STOP_BROWSER_ROOT_REOPEN',
    'CU_ACK_UPDATE_NU_BROWSER',
    'CU_ACK_UPDATE_NU_BROWSER_RESTART',
    'CU_ACK_UPDATE_NU_RECOVERY',
    'CU_ACK_UPDATE_NU_CAS',
    'CU_ACK_UPDATE_NU_RECEIPT',
    'CU_ACK_UPDATE_NU_CONSENT',
    'CU_ACK_UPDATE_NU_ROLLBACK',
    'CU_ACK_UPDATE_NU_INTERNAL'))
OWNER_OBSERVATIONS = frozenset((
    'CONTROL_DTO',
    'TEXT_CONTEXT',
    'TEXT_FOCUS_BOOKEND',
    'TAB_FOCUS_BOOKEND',
    'KEYBOARD_CONTEXT',
    'KEYBOARD_BOOKEND',
    'HANDLE_REGISTER',
    'HANDLE_CLOSE',
    'BIRTH_API',
    'IMAGE_API',
    'EXIT_API',
    'OWNER_RECORD',
    'OWNER_PID',
    'OWNER_BIRTH',
    'OWNER_IMAGE',
    'OWNER_FILE',
    'SHELL_START',
    'SNAPSHOT_RECORD',
    'SNAPSHOT_PIN',
    'WAIT_PROOF_TABLE',
    'WAIT_HANDLE_TOKEN',
    'WAIT_BOOKEND',
    'TERMINAL_PROOF_TABLE',
    'TERMINAL_PROOF_RECORD',
    'TERMINAL_PROOF_IDENTITY',
    'TERMINAL_PID',
    'TERMINAL_BIRTH',
    'TERMINAL_WAIT',
    'TERMINAL_EXIT',
    'TERMINAL_BOOKEND',
    'WINDOW_THREAD',
    'WINDOW_PARENT',
    'WINDOW_CONTEXT',
    'WINDOW_UNIQUE',
    'TARGET_IDENTITY',
    'NATIVE_FOCUS_OWNER',
    'SEND_BOOKEND',
    'CLOSE_ALL',
    'OBSERVED_BIRTH',
    'RUNTIME_BIRTH',
    'RUNTIME_PARENT',
    'RUNTIME_CHAIN_LIMIT',
    'RUNTIME_LISTENER',
    'CHOOSER_CONTEXT',
    'BROWSER_COMMAND',
))

HELPER_PINS = {
    'station_installer.py': '6aec39f920e000b1ac2e694fa5ee4bab3f2e2a6dbace7adb44ef898592fb6bc7',
    'station_native_update.py': 'fdd114eaa0f93bbd62dcda87b80085c35b958513eee846e42d3d936cf934817f',
    'station_windows_shell.py': '4778a3a018b776b6cc4c61fbc7ae62eda657552dc330576d9c7f633fa9ad695a',
    'tools/prepare_native_update_fixtures.py': '61efd6f30e0eda1c1a0542847630972da93d6fe61722c4a05016aaac79246388',
    'station_browser.py': 'da21fc896df4feb3fb6ade7e1d388da4af44906871b3410b0dafced45c33b1a2',
    'tools/windows_cold_restart_smoke.py': '82474b73b542e752981280b37ae016661e47e15600437b1db58333be7ff127b8',
    'tools/windows_native_installer_smoke.py': 'dd1c0fd986a428ad86a961033c0aa3e60e646c9488391698c67db2b0071124f5',
}
_HELPER_CACHE = None
PREPARER_GO = 'e31e00a9dfc42e288ad0ae81ba5276074a73251879350359eff9dd588eee3eec'
REQUEST_KEYS = frozenset(('format', 'sealed_manifest', 'sealed_manifest_sha256',
    'baseline_archive', 'baseline_archive_sha256', 'baseline_source_root',
    'baseline_acceptance', 'baseline_acceptance_sha256', 'provider_receipt',
    'baseline_native_input', 'baseline_native_input_sha256',
    'provider_receipt_sha256', 'chrome_executable', 'chrome_sha256',
    'standard_program_directories', 'run_id', 'job_key', 'run_attempt', 'source_sha', 'include_cu07'))


class ActorError(RuntimeError):
    def __init__(self, code):
        if type(code) is not str or code not in ERRORS:
            code = 'CU_UNEXPECTED'
        self.code = code
        super().__init__(code)


def require(condition, code):
    if not condition:
        raise ActorError(code)


def failure_code(error):
    # Exact identity only; no incoming metaclass hash/equality/name lookup.
    if type(error) is ActorError:
        code = error.__dict__.get('code')
        if type(code) is str and code in ERRORS:
            return code
    return 'CU_UNEXPECTED'


def _owner_failure(code, observation):
    error = ActorError(code)
    if type(code) is str and code == 'CU_OWNER' and type(observation) is str \
            and observation in OWNER_OBSERVATIONS:
        error.__dict__['_owner_observation'] = observation
    return error


def _owner_require(condition, code, observation):
    if not condition:
        raise _owner_failure(code, observation)


def primary_owner_failure_code(error):
    code = failure_code(error)
    if type(error) is ActorError and code == 'CU_OWNER':
        observation = error.__dict__.get('_owner_observation')
        if type(observation) is str and observation in OWNER_OBSERVATIONS:
            return 'CU_OWNER_OBSERVATION_' + observation
    return code


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True,
        separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')


def closed_json(raw, limit=4 * 1024 ** 2):
    require(type(raw) is bytes and 0 < len(raw) <= limit
        and not raw.startswith(b'\xef\xbb\xbf'), 'CU_INPUT')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, 'CU_INPUT')
            result[key] = value
        return result
    def number(text):
        value = float(text)
        require(math.isfinite(value), 'CU_INPUT')
        return value
    def constant(unused):
        raise ActorError('CU_INPUT')
    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=unique,
                           parse_float=number, parse_constant=constant)
    except (ValueError, UnicodeError):
        raise ActorError('CU_INPUT') from None
    require(type(value) is dict, 'CU_INPUT')
    return value


def _helpers():
    global _HELPER_CACHE
    if _HELPER_CACHE is not None:
        return _HELPER_CACHE
    result = {}
    for name, expected in HELPER_PINS.items():
        path = ROOT.joinpath(*name.split('/'))
        require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 1024 ** 2
            and digest(path.read_bytes()) == expected, 'CU_BINDING')
        module = importlib.import_module(name[:-3].replace('/', '.'))
        require(Path(module.__file__).resolve() == path.resolve(), 'CU_BINDING')
        result[name] = module
    product = result['station_native_update.py']
    require(product.TRUST_POLICY['enabled'] is False
        and not product.TRUST_POLICY['keys'], 'CU_BINDING')
    _HELPER_CACHE = (result['station_installer.py'], product,
        result['station_windows_shell.py'], result['tools/prepare_native_update_fixtures.py'],
        result['tools/windows_cold_restart_smoke.py'], result['tools/windows_native_installer_smoke.py'])
    return _HELPER_CACHE


def file_pin(path, limit=512 * 1024 ** 2):
    path = Path(path)
    installer = _helpers()[0]
    installer._ancestors(path)
    before = installer._normal(path, directory=False)
    require(before.st_size <= limit, 'CU_BOUND')
    hashed, count = installer._hash_file(path)
    after = installer._normal(path, directory=False)
    require(installer._file_views_match(before, before, after, after), 'CU_CHANGED')
    return {'path': str(path.resolve()), 'bytes': count, 'sha256': hashed,
        'device': before.st_dev, 'inode': before.st_ino,
        'mtime_ns': before.st_mtime_ns}


def read_file(path, limit=4 * 1024 ** 2):
    try:
        return _helpers()[0]._read(Path(path), limit)
    except ActorError:
        raise
    except Exception:
        raise ActorError('CU_CHANGED') from None


def write_new(path, raw, limit=4 * 1024 ** 2):
    require(type(raw) is bytes and len(raw) <= limit and not os.path.lexists(path), 'CU_BOUND')
    _helpers()[0]._ancestors(Path(path), leaf=False)
    with Path(path).open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    require(read_file(path, max(1, len(raw))) == raw, 'CU_CHANGED')


def absolute_path(value):
    require(type(value) is str and 0 < len(value.encode('utf-16-le')) // 2 <= 512
        and '\x00' not in value and not any(ord(c) < 32 for c in value), 'CU_INPUT')
    path = Path(value)
    require(path.is_absolute() and str(path.resolve(strict=True)) == value,
            'CU_INPUT')
    return path


@dataclass(frozen=True)
class Control:
    hwnd: int
    parent: int
    pid: int
    thread: int
    root: int
    class_name: str
    text: str
    control_id: int
    visible: bool = True
    enabled: bool = True


def owned_control(control, owner, top):
    _owner_require(type(control) is Control and control.hwnd > 0 and control.visible
        and control.pid == owner.pid and control.thread == top.thread
        and control.root == top.hwnd, 'CU_OWNER', 'CONTROL_DTO')


def _require_installer_workspace_name(ui, owner, entry, top):
    # Same existing one class query and one owned bounded text read. Fixed
    # failure labels distinguish unavailable/other text without exporting it.
    require(ui._class(entry) in ('Edit', 'TEntry', 'TkChild'), 'CU_NAME_CLASS')
    value = ui.read_text(owner, entry, top)
    require(value == 'My shop', 'CU_NAME_EMPTY' if value == '' else 'CU_NAME_OTHER')


def _wait_owned_exact_text(ui, owner, entry, top, expected):
    # SendInput confirms insertion, not that the target consumed the keys.
    # Only complete, owned observations may converge; input is never repeated.
    require(type(entry) is int and entry > 0 and type(top) is Control
        and type(expected) is str and 0 < len(expected) <= 512
        and '\x00' not in expected
        and not any(ord(c) < 32 or 0xd800 <= ord(c) <= 0xdfff for c in expected)
        and len(expected.encode('utf-16-le')) // 2 <= 512, 'CU_INPUT')
    require(type(ui.deadline) in (int, float)
        and 0 < ui.deadline < float('inf'), 'CU_TIMEOUT')
    _owner_require(all(type(value) is int and value > 0 for value in
        (owner.handle, owner.pid, owner.created, owner.thread))
        and type(owner.image_pin) is dict and top.pid == owner.pid
        and top.thread == owner.thread and top.root == top.hwnd, 'CU_OWNER', 'TEXT_CONTEXT')
    identity = (owner.handle, owner.pid, owner.created, owner.thread)
    image_pin = dict(owner.image_pin)
    until = min(ui.deadline, time.monotonic() + 2.0)

    def owned_focused():
        _owner_require((owner.handle, owner.pid, owner.created, owner.thread) == identity
            and owner.image_pin == image_pin, 'CU_OWNER', 'TEXT_FOCUS_BOOKEND')
        ui._target(owner, entry, top)
        require(ui.u.IsWindowVisible(top.hwnd) and ui.u.IsWindowEnabled(top.hwnd)
            and ui.u.IsWindowVisible(entry) and ui.u.IsWindowEnabled(entry), 'CU_FOCUS')
        require(ui.focus(owner, top) == entry, 'CU_FOCUS')
        ui._target(owner, entry, top)

    for attempt in range(50):
        require(time.monotonic() < until, 'CU_TEXT_NOT_READY')
        owned_focused()
        require(time.monotonic() < until, 'CU_TEXT_NOT_READY')
        value = ui.read_text(owner, entry, top)
        require(time.monotonic() < until, 'CU_TEXT_NOT_READY')
        require(type(value) is str, 'CU_TEXT_TYPE')
        owned_focused()
        require(time.monotonic() < until, 'CU_TEXT_NOT_READY')
        if value == expected:
            return
        require(attempt < 49, 'CU_TEXT_NOT_READY')
        time.sleep(min(0.02, max(0.0, until - time.monotonic())))
    raise ActorError('CU_TEXT_NOT_READY')


def _wait_owned_focus_change(ui, owner, top, target, previous, *, identity, image_pin, deadline):
    # One inserted Tab is not proof that its queued focus transition ran.
    # Wait only on valid, unchanged observations; never repeat that input.
    require(type(top) is Control and type(target) is Control
        and type(previous) is int and previous > 0,
            'CU_INPUT')
    until = min(deadline, time.monotonic() + 1.0)

    def bookend():
        _owner_require((owner.handle, owner.pid, owner.created, owner.thread) == identity
            and owner.image_pin == image_pin, 'CU_OWNER', 'TAB_FOCUS_BOOKEND')
        require(ui.deadline == deadline, 'CU_TIMEOUT')
        ui._target(owner, top.hwnd, top)
        ui._target(owner, target.hwnd, top)
        require(ui.u.IsWindowVisible(top.hwnd) and ui.u.IsWindowEnabled(top.hwnd)
            and ui.u.IsWindowVisible(target.hwnd) and ui.u.IsWindowEnabled(target.hwnd),
                'CU_FOCUS')

    for attempt in range(50):
        require(time.monotonic() < until, 'CU_FOCUS')
        bookend()
        require(time.monotonic() < until, 'CU_FOCUS')
        focused = ui.focus(owner, top)
        require(time.monotonic() < until, 'CU_FOCUS')
        require(type(focused) is int and focused > 0, 'CU_FOCUS')
        bookend()
        require(time.monotonic() < until, 'CU_FOCUS')
        if focused != previous:
            return focused
        require(attempt < 49, 'CU_FOCUS')
        time.sleep(min(0.02, max(0.0, until - time.monotonic())))
    raise ActorError('CU_FOCUS')


def menu_target(controls, action):
    require(type(action) is str and action in MENU, 'CU_INPUT')
    buttons = [row for row in controls if row.text in MENU.values()]
    require(len(buttons) == 4 and {row.text for row in buttons} == set(MENU.values())
        and len({row.hwnd for row in buttons}) == 4
        and all(row.enabled and row.visible and row.class_name in
                ('Button', 'TButton', 'TkChild') for row in buttons), 'CU_PROVIDER')
    return next(row for row in buttons if row.text == MENU[action])


def file_edit_target(controls):
    # This is a positive English common-dialog qualification, not a guess.
    labels = [row for row in controls if row.class_name == 'Static'
              and row.text in ('File name:', 'File &name:')]
    parents = {row.hwnd for row in controls if row.control_id == 1148
               and row.class_name in ('ComboBox', 'ComboBoxEx32')}
    edits = [row for row in controls if row.class_name == 'Edit'
             and row.enabled and row.parent in parents and row.control_id in (1001, 1148)]
    require(len(labels) == 1 and len(edits) == 1, 'CU_PROVIDER')
    return edits[0]


def _message_text_failure(controls, expected_body, affirmative=True, yes_no=False):
    """Failure-only categories; no mismatching text becomes acceptance."""
    if (type(controls) not in (list, tuple) or len(controls) > 128
            or type(expected_body) is not str or not 0 < len(expected_body) <= 2048
            or type(affirmative) is not bool or type(yes_no) is not bool):
        return 'CU_TEXT_MESSAGE_OTHER'
    nonempty = []
    for row in controls:
        if (type(row) is not Control or type(row.class_name) is not str
                or type(row.text) is not str):
            return 'CU_TEXT_MESSAGE_OTHER'
        if row.class_name == 'Static' and row.text:
            nonempty.append(row.text)
    if not nonempty:
        return 'CU_TEXT_MESSAGE_EMPTY'
    if len(nonempty) != 1:
        return 'CU_TEXT_MESSAGE_COUNT'
    if not ('\r' not in expected_body and '\n' in expected_body
            and nonempty[0] == expected_body.replace('\n', '\r\n')):
        return 'CU_TEXT_MESSAGE_OTHER'
    # Qualify only this CRLF category using the SAME returned DTO snapshot.
    # NativeIO.controls performed the original-owner/native bookends upstream.
    # This in-memory shape check is not another OS observation or census.
    identity, seen, buttons = None, set(), []
    for row in controls:
        if (row.class_name not in ('Static', 'Button') or row.visible is not True
                or type(row.enabled) is not bool
                or any(type(value) is not int or value <= 0 for value in
                       (row.hwnd, row.parent, row.pid, row.thread, row.root))
                or type(row.control_id) is not int or row.hwnd == row.root
                or row.hwnd in seen):
            return 'CU_TEXT_MESSAGE_OTHER'
        seen.add(row.hwnd)
        current = (row.pid, row.thread, row.root)
        if identity is None:
            identity = current
        elif current != identity:
            return 'CU_TEXT_MESSAGE_OTHER'
        if row.class_name == 'Button':
            buttons.append(row)
    required = {6, 7} if yes_no else {1}
    if (len(buttons) != len(required)
            or {row.control_id for row in buttons} != required
            or any(row.enabled is not True for row in buttons)):
        return 'CU_TEXT_MESSAGE_OTHER'
    # Still adverse: never normalize or accept the observed text.
    return 'CU_TEXT_MESSAGE_CRLF'

def message_target(controls, expected_body, affirmative=True, yes_no=False):
    require(type(expected_body) is str and 0 < len(expected_body) <= 2048, 'CU_TEXT_EXPECTED')
    body = [row for row in controls if row.class_name == 'Static' and row.text == expected_body]
    if len(body) != 1:
        raise ActorError(_message_text_failure(controls, expected_body, affirmative, yes_no))
    required = {6, 7} if yes_no else {1}
    buttons = [row for row in controls if row.class_name == 'Button'
               and row.control_id in required and row.enabled]
    require(len(buttons) == len(required) and {row.control_id for row in buttons} == required,
            'CU_PROVIDER')
    target = (6 if affirmative else 7) if yes_no else 1
    return next(row for row in buttons if row.control_id == target)


def _acknowledgement_text_failure(controls):
    # Called only after acknowledgement_target qualified the SAME returned
    # owned-visible DTOs. Categories remain adverse; no second native read.
    messages = [row.text for row in controls if row.class_name == 'Static' and row.text]
    if not messages:
        return 'CU_ACK_TEXT_EMPTY'
    if len(messages) != 1:
        return 'CU_ACK_TEXT_COUNT'
    buttons = [row for row in controls if row.class_name == 'Button']
    if (len(buttons) != 1 or buttons[0].enabled is not True
            or buttons[0].control_id not in (1, 2)):
        return 'CU_ACK_TEXT_OTHER'
    categories = (
        ('COMMITTED_UNSTARTED', 'CU_ACK_BODY_COMMITTED'),
        ('RECOVERED_COMMITTED', 'CU_ACK_BODY_RECOVERED_COMMITTED'),
        ('RECOVERED_OLD', 'CU_ACK_BODY_RECOVERED_OLD'),
        ('ROLLED_BACK_UNSTARTED', 'CU_ACK_BODY_ROLLED_BACK'),
        ('NO_CHANGE', 'CU_ACK_BODY_NO_CHANGE'),
        ('UNAVAILABLE', 'CU_ACK_BODY_UNAVAILABLE'),
        ('FAILED', 'CU_ACK_BODY_FAILED'),
    )
    for status, code in categories:
        if messages[0] == STATUS[status]:
            return code
    for reason, message in UPDATE_FAILURE_REASONS.items():
        if messages[0] == STATUS['FAILED'] + ' ' + message:
            return 'CU_ACK_UPDATE_' + reason
    return 'CU_ACK_TEXT_OTHER'


def acknowledgement_target(controls, owner, top, expected_body, *, allow_failed_reason=False):
    # Direct informational/error MessageBox status is a dismissal role. The
    # observed child ID is not a MessageBox return-value or caption inference.
    require(type(expected_body) is str and 0 < len(expected_body) <= 2048
        and type(allow_failed_reason) is bool, 'CU_INPUT')
    require(type(controls) is list and len(controls) <= 128
        and type(top) is Control and type(top.hwnd) is int and top.hwnd > 0
        and type(top.pid) is int and top.pid > 0
        and type(top.thread) is int and top.thread > 0
        and type(top.class_name) is str and type(top.text) is str
        and top.class_name == '#32770' and top.text == 'Stock & Sleeve'
        and top.visible is True and top.enabled is True, 'CU_ACK_SNAPSHOT')
    owned_control(top, owner, top)
    require(all(type(row) is Control and type(row.hwnd) is int and row.hwnd > 0
        and type(row.pid) is int and row.pid > 0
        and type(row.thread) is int and row.thread > 0
        and type(row.root) is int and row.root > 0
        and type(row.class_name) is str and type(row.text) is str
        and type(row.control_id) is int and row.visible is True
        and row.class_name in ('Static', 'Button')
        for row in controls), 'CU_ACK_SNAPSHOT')
    for row in controls:
        owned_control(row, owner, top)
    require(len({row.hwnd for row in controls}) == len(controls), 'CU_ACK_SNAPSHOT')
    messages = [row for row in controls if row.class_name == 'Static' and row.text]
    expected_failure_reason = (allow_failed_reason is True and expected_body == STATUS['FAILED']
        and len(messages) == 1 and any(messages[0].text == expected_body + ' ' + message
            for message in UPDATE_FAILURE_REASONS.values()))
    if len(messages) != 1 or (messages[0].text != expected_body and not expected_failure_reason):
        raise ActorError(_acknowledgement_text_failure(controls))
    buttons = [row for row in controls if row.class_name == 'Button']
    require(len(buttons) == 1 and buttons[0].enabled is True
        and buttons[0].control_id in (1, 2), 'CU_ACK_BUTTONS')
    return buttons[0]


def stop_message_target(controls, owner, top, expected_body, *, complete=False):
    # Stop has a separate provider contract from updater Yes/No questions.
    # All HWNDs/IDs below come from the ONE existing child-control snapshot.
    require(type(complete) is bool and type(expected_body) is str
        and 0 < len(expected_body) <= 2048, 'CU_INPUT')
    require(type(controls) is list and len(controls) <= 128
        and type(top) is Control and type(top.hwnd) is int and top.hwnd > 0
        and type(top.pid) is int and top.pid > 0
        and type(top.thread) is int and top.thread > 0
        and type(top.class_name) is str and type(top.text) is str
        and top.class_name == '#32770' and top.text == 'Stock & Sleeve'
        and top.visible is True and top.enabled is True, 'CU_PROVIDER')
    owned_control(top, owner, top)
    require(all(type(row) is Control and type(row.hwnd) is int and row.hwnd > 0
        and type(row.pid) is int and row.pid > 0
        and type(row.thread) is int and row.thread > 0
        and type(row.root) is int and row.root > 0
        and type(row.class_name) is str and type(row.text) is str
        and type(row.control_id) is int and row.visible is True
        for row in controls), 'CU_PROVIDER')
    for row in controls:
        owned_control(row, owner, top)
    require(len({row.hwnd for row in controls}) == len(controls), 'CU_PROVIDER')
    messages = [row for row in controls if row.class_name == 'Static' and row.text]
    require(len(messages) == 1 and messages[0].text == expected_body, 'CU_TEXT_STOP')
    buttons = [row for row in controls if row.class_name == 'Button']
    require(all(row.enabled is True for row in buttons), 'CU_PROVIDER')
    ids = sorted(row.control_id for row in buttons)
    require((ids == [1] or ids == [2]) if complete else ids == [1, 2], 'CU_PROVIDER')
    return buttons[0] if complete else next(row for row in buttons if row.control_id == 1)


@dataclass
class InputBudget:
    total: int = 0
    entry: int = 0
    reads: int = 0
    entries: int = 0
    def new_entry(self):
        self.entry = 0
        self.entries += 1
    def add(self, expected, actual):
        require(type(expected) is int and 0 < expected <= 4096
            and type(actual) is int and 0 <= actual <= expected, 'CU_INPUT_PARTIAL')
        self.total += actual
        self.entry += actual
        require(self.total <= 65536 and self.entry <= 4096, 'CU_BOUND')
        require(actual == expected, 'CU_INPUT_PARTIAL')


class KeyboardActor:
    """All target selection is observed; only the fixed ordinary actions send."""
    def __init__(self, ui, budget):
        self.ui, self.budget = ui, budget
    def focus(self, owner, top, target, bound):
        require(bound in (8, 12), 'CU_INPUT')
        owned_control(target, owner, top)
        _owner_require(all(type(value) is int and value > 0 for value in
            (owner.handle, owner.pid, owner.created, owner.thread))
            and type(owner.image_pin) is dict, 'CU_OWNER', 'KEYBOARD_CONTEXT')
        deadline = self.ui.deadline
        require(type(deadline) in (int, float) and 0 < deadline < float('inf')
            and time.monotonic() < deadline, 'CU_TIMEOUT')
        identity = (owner.handle, owner.pid, owner.created, owner.thread)
        image_pin = dict(owner.image_pin)
        seen = set()
        previous = None
        for index in range(bound + 1):
            self.ui.check_owner(owner)
            if index == 0:
                focused = self.ui.focus(owner, top)
            else:
                focused = _wait_owned_focus_change(self.ui, owner, top, target, previous,
                    identity=identity, image_pin=image_pin, deadline=deadline)
            _owner_require((owner.handle, owner.pid, owner.created, owner.thread) == identity
                and owner.image_pin == image_pin, 'CU_OWNER', 'KEYBOARD_BOOKEND')
            require(self.ui.deadline == deadline and time.monotonic() < deadline,
                    'CU_TIMEOUT')
            if focused == target.hwnd:
                return
            require(focused not in seen and index < bound, 'CU_FOCUS')
            seen.add(focused)
            self.ui.send(owner, top, 'TAB', self.budget)
            previous = focused
        raise ActorError('CU_FOCUS')
    def menu(self, owner, action):
        top = self.ui.find(owner, 'Stock & Sleeve update')
        target = menu_target(self.ui.controls(owner, top), action)
        self.focus(owner, top, target, 8)
        if action == 'MENU_CANCEL':
            self.ui.send(owner, top, 'SPACE', self.budget, target=target.hwnd, closing=True)
        else:
            self.ui.send(owner, top, 'SPACE', self.budget, target=target.hwnd)
    def choose_file(self, owner, title, path, expected_pin):
        require(title in ('Choose the offline update package',
                         'Choose the update release description'), 'CU_INPUT')
        require(file_pin(path) == expected_pin, 'CU_CHANGED')
        top = self.ui.find(owner, title)
        target = file_edit_target(self.ui.controls(owner, top))
        self.focus(owner, top, target, 12)
        self.ui.send(owner, top, 'CTRL_A', self.budget, target=target.hwnd)
        self.ui.send(owner, top, 'UNICODE_PATH', self.budget,
                     target=target.hwnd, text=str(path))
        _wait_owned_exact_text(self.ui, owner, target.hwnd, top, str(path))
        require(file_pin(path) == expected_pin, 'CU_CHANGED')
        self.ui.send(owner, top, 'ENTER', self.budget, target=target.hwnd, closing=True)
    def stop_dialog(self, owner, top, controls, expected_body, *, complete=False):
        target = stop_message_target(controls, owner, top, expected_body, complete=complete)
        if complete:
            # No navigation repairs a completion focus mismatch. Join the
            # already observed focus HWND to this SAME sole Control/ID record.
            focused = self.ui.focus(owner, top)
            same_snapshot = [row for row in controls if row.hwnd == focused]
            require(len(same_snapshot) == 1 and same_snapshot[0] is target
                and same_snapshot[0].control_id == target.control_id, 'CU_FOCUS')
        else:
            self.focus(owner, top, target, 12)  # Existing observed bounded TAB path.
        # NativeIO.send repeats its original immediate owner/foreground/focus
        # checks before inserting this one existing targeted ordinary batch.
        self.ui.send(owner, top, 'ENTER' if complete else 'SPACE',
                     self.budget, target=target.hwnd, closing=True)

    def consent(self, owner, title, body, affirmative=True):
        require(title in ('Install workspace update', 'Recover interrupted update',
                          'Roll back unstarted update'), 'CU_INPUT')
        top = self.ui.find(owner, title)
        target = message_target(self.ui.controls(owner, top), body, affirmative, True)
        self.focus(owner, top, target, 12)
        self.ui.send(owner, top, 'SPACE', self.budget, target=target.hwnd, closing=True)
    def acknowledge(self, owner, code, *, body=None):
        require(code in STATUS or code == 'BIND_REFUSED', 'CU_INPUT')
        expected = STATUS[code] if code != 'BIND_REFUSED' else body
        top = self.ui.find(owner, 'Stock & Sleeve', ownerless=True)
        controls = self.ui.controls(owner, top)
        target = acknowledgement_target(controls, owner, top, expected,
            allow_failed_reason=code == 'FAILED')
        focused = self.ui.focus(owner, top)
        same_snapshot = [row for row in controls if row.hwnd == focused]
        require(len(same_snapshot) == 1 and same_snapshot[0] is target, 'CU_FOCUS')
        # No TAB repair or implicit default. NativeIO.send repeats the immediate
        # original-owner/foreground/exact-focus checks before this one batch.
        self.ui.send(owner, top, 'ENTER', self.budget, target=target.hwnd, closing=True)


def preview_body(label, current, candidate):
    return ('Workspace: ' + label + '\n\nCurrent release: ' + current
        + '\nNew release: ' + candidate + '\n\n'
        + 'Close this workspace’s browser windows before continuing. '
        + 'Leave its background service running; the update will stop it after accepted work finishes. '
        + 'Install this update for the same workspace? Saved work stays in place. '
        + 'The workspace will not restart automatically.')


@dataclass
class OriginalOwner:
    handle: int
    pid: int
    created: int
    image_pin: dict
    process: object = None
    thread: int = 0
    requested: bool = True
    waited: bool = False
    returncode: object = None


class NativeIO:
    """Win64 original-handle observations and ordinary User32 input only.

    Imported/constructed only by a separately admitted managed Windows call.
    No native invocation occurs while this source is authored or imported.
    """
    def __init__(self):
        require(os.name == 'nt', 'CU_PROVIDER')
        import ctypes as c
        from ctypes import wintypes as w
        self.c, self.w = c, w
        self.k = c.WinDLL('kernel32', use_last_error=True)
        self.u = c.WinDLL('user32', use_last_error=True)
        self.shell = c.WinDLL('shell32', use_last_error=True)
        self.handles, self.effects = [], []
        self._handle_tokens, self._wait_proofs = {}, {}
        self.text_reads, self.deadline = 0, None
        class GUI(c.Structure):
            _fields_ = [('size', w.DWORD), ('flags', w.DWORD),
                ('active', w.HWND), ('focus', w.HWND), ('capture', w.HWND),
                ('menu', w.HWND), ('move', w.HWND), ('caret', w.HWND), ('rect', w.RECT)]
        class KEY(c.Structure):
            _fields_ = [('vk', w.WORD), ('scan', w.WORD), ('flags', w.DWORD),
                       ('time', w.DWORD), ('extra', c.c_size_t)]
        class MOUSE(c.Structure):
            _fields_ = [('dx', w.LONG), ('dy', w.LONG), ('data', w.DWORD),
                       ('flags', w.DWORD), ('time', w.DWORD), ('extra', c.c_size_t)]
        class UNION(c.Union):
            _fields_ = [('key', KEY), ('mouse', MOUSE)]
        class INPUT(c.Structure):
            _anonymous_ = ('value',)
            _fields_ = [('kind', w.DWORD), ('value', UNION)]
        class EXEC(c.Structure):
            _fields_ = [('size', w.DWORD), ('mask', w.ULONG), ('window', w.HWND),
                ('verb', w.LPCWSTR), ('file', w.LPCWSTR), ('parameters', w.LPCWSTR),
                ('directory', w.LPCWSTR), ('show', c.c_int), ('instance', w.HINSTANCE),
                ('idlist', c.c_void_p), ('class_name', w.LPCWSTR), ('class_key', w.HKEY),
                ('hotkey', w.DWORD), ('icon', w.HANDLE), ('process', w.HANDLE)]
        class ACCOUNT(c.Structure):
            _fields_ = [('user', c.c_int64), ('kernel', c.c_int64),
                ('period_user', c.c_int64), ('period_kernel', c.c_int64),
                ('faults', w.DWORD), ('total', w.DWORD), ('active', w.DWORD),
                ('terminated', w.DWORD)]
        require(c.sizeof(c.c_void_p) == 8 and (c.sizeof(GUI), c.sizeof(INPUT),
            c.sizeof(EXEC), c.sizeof(ACCOUNT)) == (72, 40, 112, 48), 'CU_PROVIDER')
        self.GUI, self.INPUT, self.EXEC, self.ACCOUNT = GUI, INPUT, EXEC, ACCOUNT
        self.ENUM = c.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
        for name, args, result in (
            ('OpenProcess', [w.DWORD, w.BOOL, w.DWORD], w.HANDLE),
            ('GetProcessId', [w.HANDLE], w.DWORD),
            ('GetProcessTimes', [w.HANDLE, c.POINTER(w.FILETIME), c.POINTER(w.FILETIME), c.POINTER(w.FILETIME), c.POINTER(w.FILETIME)], w.BOOL),
            ('QueryFullProcessImageNameW', [w.HANDLE, w.DWORD, w.LPWSTR, c.POINTER(w.DWORD)], w.BOOL),
            ('WaitForSingleObject', [w.HANDLE, w.DWORD], w.DWORD),
            ('GetExitCodeProcess', [w.HANDLE, c.POINTER(w.DWORD)], w.BOOL),
            ('CloseHandle', [w.HANDLE], w.BOOL),
            ('OpenJobObjectW', [w.DWORD, w.BOOL, w.LPCWSTR], w.HANDLE),
            ('QueryInformationJobObject', [w.HANDLE, c.c_int, c.c_void_p, w.DWORD, c.c_void_p], w.BOOL),
            ('IsProcessInJob', [w.HANDLE, w.HANDLE, c.POINTER(w.BOOL)], w.BOOL),
            ('CreateFileW', [w.LPCWSTR, w.DWORD, w.DWORD, c.c_void_p, w.DWORD, w.DWORD, w.HANDLE], w.HANDLE)):
            fn = getattr(self.k, name); fn.argtypes, fn.restype = args, result
        for name, args, result in (
            ('EnumWindows', [self.ENUM, w.LPARAM], w.BOOL),
            ('EnumChildWindows', [w.HWND, self.ENUM, w.LPARAM], w.BOOL),
            ('GetWindowThreadProcessId', [w.HWND, c.POINTER(w.DWORD)], w.DWORD),
            ('GetWindowTextW', [w.HWND, w.LPWSTR, c.c_int], c.c_int),
            ('GetClassNameW', [w.HWND, w.LPWSTR, c.c_int], c.c_int),
            ('GetParent', [w.HWND], w.HWND), ('GetWindow', [w.HWND, w.UINT], w.HWND),
            ('GetAncestor', [w.HWND, w.UINT], w.HWND), ('GetDlgCtrlID', [w.HWND], c.c_int),
            ('IsWindowVisible', [w.HWND], w.BOOL), ('IsWindowEnabled', [w.HWND], w.BOOL),
            ('IsChild', [w.HWND, w.HWND], w.BOOL),
            ('GetForegroundWindow', [], w.HWND), ('SetForegroundWindow', [w.HWND], w.BOOL),
            ('GetGUIThreadInfo', [w.DWORD, c.POINTER(GUI)], w.BOOL),
            ('GetAsyncKeyState', [c.c_int], c.c_short),
            ('SendMessageTimeoutW', [w.HWND, w.UINT, c.c_size_t, c.c_void_p, w.UINT, w.UINT, c.POINTER(c.c_size_t)], c.c_ssize_t),
            ('SendInput', [w.UINT, c.POINTER(INPUT), c.c_int], w.UINT)):
            fn = getattr(self.u, name); fn.argtypes, fn.restype = args, result
        self.shell.ShellExecuteExW.argtypes = [c.POINTER(EXEC)]
        self.shell.ShellExecuteExW.restype = w.BOOL

    def register(self, handle):
        value = int(handle or 0)
        _owner_require(value not in (0, -1, 2 ** 64 - 1), 'CU_OWNER', 'HANDLE_REGISTER')
        self.handles.append(value)  # Before identity/facts/callbacks can fail.
        if not hasattr(self, '_handle_tokens'):
            self._handle_tokens = {}
        self._handle_tokens[value] = object()
        return value

    def close_handle(self, handle):
        # Even an adverse close attempt permanently invalidates this lifetime.
        getattr(self, '_handle_tokens', {}).pop(handle, None)
        _owner_require(handle in self.handles and self.k.CloseHandle(handle), 'CU_OWNER', 'HANDLE_CLOSE')
        self.handles.remove(handle)

    def birth(self, handle):
        values = [self.w.FILETIME() for unused in range(4)]
        _owner_require(self.k.GetProcessTimes(handle, *(self.c.byref(v) for v in values)), 'CU_OWNER', 'BIRTH_API')
        return (int(values[0].dwHighDateTime) << 32) | int(values[0].dwLowDateTime)

    def image(self, handle):
        buffer = self.c.create_unicode_buffer(32768); count = self.w.DWORD(len(buffer))
        _owner_require(self.k.QueryFullProcessImageNameW(handle, 0, buffer, self.c.byref(count))
            and 0 < count.value < len(buffer), 'CU_OWNER', 'IMAGE_API')
        return Path(buffer.value).resolve(strict=True)

    def exitcode(self, handle):
        code = self.w.DWORD()
        _owner_require(self.k.GetExitCodeProcess(handle, self.c.byref(code)), 'CU_OWNER', 'EXIT_API')
        return None if code.value == 259 else int(code.value)

    def check_owner(self, owner):
        # Fixed observation location only; acceptance and call order are unchanged.
        self._owner_phase = 'RECORD'
        _owner_require(type(owner) is OriginalOwner and owner.handle in self.handles, 'CU_OWNER', 'OWNER_RECORD')
        self._owner_phase = 'PID'
        _owner_require(self.k.GetProcessId(owner.handle) == owner.pid, 'CU_OWNER', 'OWNER_PID')
        self._owner_phase = 'BIRTH'
        _owner_require(self.birth(owner.handle) == owner.created, 'CU_OWNER', 'OWNER_BIRTH')
        self._owner_phase = 'IMAGE'
        _owner_require(str(self.image(owner.handle)) == owner.image_pin['path'], 'CU_OWNER', 'OWNER_IMAGE')
        self._owner_phase = 'FILE'
        _owner_require(file_pin(Path(owner.image_pin['path'])) == owner.image_pin, 'CU_OWNER', 'OWNER_FILE')
        self._owner_phase = None

    def launch(self, executable, arguments, environment, budget):
        require(type(arguments) is tuple and arguments in (('--install',),)
            or type(arguments) is tuple and len(arguments) in (2, 3)
            and arguments[0] == '--installed-record'
            and (len(arguments) == 2 or arguments[2] == '--update'), 'CU_INPUT')
        image = file_pin(executable)
        effect = {'requested': True, 'returned': False, 'pid': None,
                  'handle_registered': False, 'identity_verified': False}
        self.effects.append(effect)
        process = subprocess.Popen([str(executable), *arguments], cwd=executable.parent,
            env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, close_fds=True)
        effect.update(returned=True, pid=process.pid)  # Preserve immediate partial facts.
        handle = self.register(self.k.OpenProcess(0x00101000, False, process.pid))
        effect['handle_registered'] = True
        owner = OriginalOwner(handle, process.pid, self.birth(handle), image, process)
        self.check_owner(owner)
        effect['identity_verified'] = True
        budget.new_entry()
        return owner

    def shell_start(self, link, expected_image, budget):
        require(link.suffix.casefold() == '.lnk' and file_pin(link)['bytes'] <= 1024 ** 2, 'CU_LINK')
        image = file_pin(expected_image)
        effect = {'shell_requested': True, 'returned': False, 'pid': None,
                  'handle_registered': False, 'identity_verified': False}
        self.effects.append(effect)
        item = self.EXEC(); item.size = self.c.sizeof(item); item.mask = 0x140
        item.verb, item.file, item.directory, item.show = 'open', str(link), str(link.parent), 1
        returned = self.shell.ShellExecuteExW(self.c.byref(item))
        handle = self.register(item.process) if item.process else None
        effect.update(returned=bool(returned), handle_registered=handle is not None)
        _owner_require(returned and handle is not None, 'CU_OWNER', 'SHELL_START')
        pid = int(self.k.GetProcessId(handle)); effect['pid'] = pid
        owner = OriginalOwner(handle, pid, self.birth(handle), image)
        self.check_owner(owner)  # A shell handle is not assumed to be the APP.
        effect['identity_verified'] = True
        budget.new_entry()
        return owner

    @staticmethod
    def _terminal_snapshot(owner):
        _owner_require(type(owner) is OriginalOwner
            and all(type(value) is int and value > 0
                for value in (owner.handle, owner.pid, owner.created))
            and type(owner.thread) is int and owner.thread >= 0
            and type(owner.image_pin) is dict and 3 <= len(owner.image_pin) <= 16,
            'CU_OWNER', 'SNAPSHOT_RECORD')
        pin = owner.image_pin
        _owner_require(all(type(key) is str and type(value) in (str, int)
                for key, value in pin.items())
            and type(pin.get('path')) is str and type(pin.get('bytes')) is int
            and type(pin.get('sha256')) is str, 'CU_OWNER', 'SNAPSHOT_PIN')
        return (owner.handle, owner.pid, owner.created, owner.thread,
            tuple(sorted(pin.items())))

    def wait(self, owner, expected, seconds=180):
        if not hasattr(self, '_wait_proofs'):
            self._wait_proofs = {}
        proofs = self._wait_proofs
        _owner_require(type(proofs) is dict, 'CU_OWNER', 'WAIT_PROOF_TABLE')
        # A newer attempt must not be overwritten by this in-flight wait.
        attempt = (owner, None)
        proofs[id(owner)] = attempt
        self.check_owner(owner)
        require(type(expected) is int and expected in (0, 1, 2)
            and type(seconds) is int and 0 < seconds <= 180, 'CU_INPUT')
        snapshot = self._terminal_snapshot(owner)
        handle, process = snapshot[0], owner.process
        token = getattr(self, '_handle_tokens', {}).get(handle)
        _owner_require(token is not None and handle in self.handles, 'CU_OWNER', 'WAIT_HANDLE_TOKEN')
        require(self.k.WaitForSingleObject(handle, seconds * 1000) == 0, 'CU_TIMEOUT')
        code = self.exitcode(handle)
        if process is not None:
            require(process.wait(timeout=1) == code, 'CU_WAIT')
        owner.waited, owner.returncode = True, code
        require(type(code) is int and code == expected, 'CU_WAIT')
        _owner_require(self._wait_proofs is proofs and proofs.get(id(owner)) is attempt
            and self._terminal_snapshot(owner) == snapshot and owner.process is process
            and handle in self.handles
            and getattr(self, '_handle_tokens', {}).get(handle) is token, 'CU_OWNER', 'WAIT_BOOKEND')
        proofs[id(owner)] = (owner, snapshot, process, token, code)

    def proved_terminal(self, owner):
        # Finalization only: this proves an original exit, not current file state.
        self._owner_phase = 'RECORD'
        proofs = getattr(self, '_wait_proofs', {})
        _owner_require(type(proofs) is dict, 'CU_OWNER', 'TERMINAL_PROOF_TABLE')
        if id(owner) not in proofs:
            self._owner_phase = None
            return False
        proof = proofs[id(owner)]
        _owner_require(type(proof) is tuple and len(proof) == 5 and proof[0] is owner,
            'CU_OWNER', 'TERMINAL_PROOF_RECORD')
        unused_owner, snapshot, process, token, expected = proof
        _owner_require(self._terminal_snapshot(owner) == snapshot and owner.process is process
            and owner.handle in self.handles
            and getattr(self, '_handle_tokens', {}).get(owner.handle) is token
            and owner.waited is True and type(owner.returncode) is int
            and owner.returncode == expected
            and type(expected) is int and expected in (0, 1, 2), 'CU_OWNER', 'TERMINAL_PROOF_IDENTITY')
        handle = snapshot[0]
        self._owner_phase = 'PID'
        _owner_require(self.k.GetProcessId(handle) == snapshot[1], 'CU_OWNER', 'TERMINAL_PID')
        self._owner_phase = 'BIRTH'
        _owner_require(self.birth(handle) == snapshot[2], 'CU_OWNER', 'TERMINAL_BIRTH')
        self._owner_phase = 'EXIT'
        result = self.k.WaitForSingleObject(handle, 0)
        _owner_require(type(result) is int and result == 0, 'CU_OWNER', 'TERMINAL_WAIT')
        code = self.exitcode(handle)
        _owner_require(type(code) is int and code == expected, 'CU_OWNER', 'TERMINAL_EXIT')
        _owner_require(self._wait_proofs is proofs and proofs.get(id(owner)) is proof
            and self._terminal_snapshot(owner) == snapshot and owner.process is process
            and handle in self.handles
            and getattr(self, '_handle_tokens', {}).get(handle) is token
            and owner.waited is True and type(owner.returncode) is int
            and owner.returncode == code, 'CU_OWNER', 'TERMINAL_BOOKEND')
        self._owner_phase = None
        return True

    def open_job(self, name):
        require(type(name) is str and re.fullmatch(
            r'Local\\StockAndSleeve\.NU\.[a-f0-9]{32}\.[a-f0-9]{32}', name), 'CU_JOB')
        return self.register(self.k.OpenJobObjectW(4, False, name))

    def active(self, job):
        require(job in self.handles, 'CU_JOB')
        value = self.ACCOUNT()
        require(self.k.QueryInformationJobObject(job, 1, self.c.byref(value),
                self.c.sizeof(value), None), 'CU_JOB')
        return int(value.active)

    def member(self, process, job):
        result = self.w.BOOL()
        require(self.k.IsProcessInJob(process, job, self.c.byref(result)), 'CU_JOB')
        return bool(result.value)

    def readonly_no_delete(self, path):
        # QA-only exact owned ShellLink fault. No writing or cleanup deletion.
        return self.register(self.k.CreateFileW(str(path), 0x80000000, 3,
            None, 3, 0x80, None))

    def _ids(self, hwnd):
        pid = self.w.DWORD(); thread = int(self.u.GetWindowThreadProcessId(hwnd, self.c.byref(pid)))
        return int(pid.value), thread

    def _class(self, hwnd):
        buffer = self.c.create_unicode_buffer(257)
        count = self.u.GetClassNameW(hwnd, buffer, len(buffer))
        require(0 < count < 256, 'CU_PROVIDER')
        return buffer.value

    def _caption(self, hwnd):
        buffer = self.c.create_unicode_buffer(257)
        count = self.u.GetWindowTextW(hwnd, buffer, len(buffer))
        require(0 <= count < 256, 'CU_TEXT_CAPTION')
        return buffer.value

    def _enumerate(self, parent=None):
        handles, error = [], []
        limit = 512 if parent is None else 128
        def collect(hwnd, unused):
            try:
                if len(handles) >= limit:
                    error.append('CU_BOUND')
                    return False
                handles.append(int(hwnd))
                return True
            except BaseException:
                error.append('CU_PROVIDER')
                return False
        callback = self.ENUM(collect)
        if parent is None:
            result = self.u.EnumWindows(callback, 0)
            require(result or error, 'CU_PROVIDER')
        else:
            self.u.EnumChildWindows(parent, callback, 0)
        require(not error, error[0] if error else 'CU_PROVIDER')
        return handles

    def find(self, owner, title, timeout=60, ownerless=False):
        require(type(title) is str and 0 < len(title) <= 256
            and 0 < timeout <= 60, 'CU_INPUT')
        deadline = time.monotonic() + timeout
        while True:
            self.check_owner(owner)
            matches = []
            for hwnd in self._enumerate():
                pid, thread = self._ids(hwnd)
                # No unowned title/text is ever read.
                if pid != owner.pid or not self.u.IsWindowVisible(hwnd):
                    continue
                if self._caption(hwnd) != title:
                    continue
                _owner_require(thread > 0 and (not owner.thread or owner.thread == thread), 'CU_OWNER', 'WINDOW_THREAD')
                parent = int(self.u.GetWindow(hwnd, 4) or 0)
                if parent:
                    _owner_require(self._ids(parent)[0] == owner.pid, 'CU_OWNER', 'WINDOW_PARENT')
                _owner_require(parent or ownerless or title in
                    ('Stock & Sleeve update', 'Stock & Sleeve workspace', READY_TITLE, DONE_TITLE), 'CU_OWNER', 'WINDOW_CONTEXT')
                matches.append(Control(hwnd, parent, pid, thread, hwnd, self._class(hwnd), title,
                                       int(self.u.GetDlgCtrlID(hwnd))))
            _owner_require(len(matches) <= 1, 'CU_OWNER', 'WINDOW_UNIQUE')
            if matches:
                owner.thread = matches[0].thread
                self.deadline = deadline
                require(self.u.SetForegroundWindow(matches[0].hwnd)
                    or int(self.u.GetForegroundWindow() or 0) == matches[0].hwnd, 'CU_FOCUS')
                self.focus(owner, matches[0])
                return matches[0]
            require(self.exitcode(owner.handle) is None and time.monotonic() < deadline, 'CU_TIMEOUT')
            time.sleep(0.05)

    def _target(self, owner, hwnd, top):
        self.check_owner(owner)
        pid, thread = self._ids(hwnd)
        _owner_require(pid == owner.pid and thread == top.thread
            and (hwnd == top.hwnd or self.u.IsChild(top.hwnd, hwnd)), 'CU_OWNER', 'TARGET_IDENTITY')
        require(self.deadline is not None and time.monotonic() < self.deadline, 'CU_TIMEOUT')

    def read_text(self, owner, hwnd, top):
        self._target(owner, hwnd, top)
        self.text_reads += 1
        require(self.text_reads <= 65536, 'CU_BOUND')
        buffer = self.c.create_unicode_buffer(2049); copied = self.c.c_size_t()
        returned = self.u.SendMessageTimeoutW(hwnd, 0x000D, len(buffer),
            self.c.cast(buffer, self.c.c_void_p), 0x0002 | 0x0020, 500, self.c.byref(copied))
        require(returned and copied.value < 2048, 'CU_TEXT_NATIVE')
        text = buffer.value
        require(len(text.encode('utf-16-le')) // 2 == copied.value, 'CU_TEXT_UNITS')
        self._target(owner, hwnd, top)
        return text

    def controls(self, owner, top):
        result = []
        for hwnd in self._enumerate(top.hwnd):
            pid, thread = self._ids(hwnd)
            if pid != owner.pid or not self.u.IsWindowVisible(hwnd):
                continue
            self._target(owner, hwnd, top)
            result.append(Control(hwnd, int(self.u.GetParent(hwnd) or 0), pid, thread,
                top.hwnd, self._class(hwnd), self.read_text(owner, hwnd, top),
                int(self.u.GetDlgCtrlID(hwnd)), True, bool(self.u.IsWindowEnabled(hwnd))))
        return result

    def focus(self, owner, top):
        self._target(owner, top.hwnd, top)
        require(int(self.u.GetForegroundWindow() or 0) == top.hwnd, 'CU_FOCUS')
        info = self.GUI(); info.size = self.c.sizeof(info)
        require(self.u.GetGUIThreadInfo(top.thread, self.c.byref(info)), 'CU_FOCUS')
        focused = int(info.focus or 0)
        require(focused and (focused == top.hwnd or self.u.IsChild(top.hwnd, focused)), 'CU_FOCUS')
        _owner_require(self._ids(focused) == (owner.pid, top.thread), 'CU_OWNER', 'NATIVE_FOCUS_OWNER')
        return focused

    def send(self, owner, top, action, budget, target=None, text=None, *, closing=False):
        require(type(closing) is bool, 'CU_INPUT')
        if closing:
            require(type(action) is str and text is None and (
                action in ('ALT_N', 'ALT_S', 'ALT_F4') and target is None
                or action in ('SPACE', 'ENTER') and type(target) is int and target > 0),
                'CU_INPUT')
        self._target(owner, top.hwnd, top)
        focused = self.focus(owner, top)
        if target is not None:
            require(focused == target and self.u.IsWindowEnabled(target), 'CU_FOCUS')
        require(all(not (self.u.GetAsyncKeyState(key) & 0x8000)
            for key in (0x10, 0x11, 0x12, 0x5B, 0x5C)), 'CU_FOCUS')
        keys = {'TAB': (9,), 'SPACE': (32,), 'ENTER': (13,),
            'CTRL_A': (0x11, 65), 'ALT_S': (0x12, 83), 'ALT_U': (0x12, 85),
            'ALT_N': (0x12, 78), 'ALT_W': (0x12, 87), 'ALT_C': (0x12, 67),
            'ALT_I': (0x12, 73), 'ALT_F4': (0x12, 0x73), 'SHIFT_TAB': (0x10, 9)}
        events = []
        if action in ('UNICODE_PATH', 'UNICODE_LABEL'):
            require(target is not None and type(text) is str and '\x00' not in text
                and not any(ord(char) < 32 for char in text), 'CU_INPUT')
            units = text.encode('utf-16-le')
            require(0 < len(units) // 2 <= (512 if action == 'UNICODE_PATH' else 40), 'CU_BOUND')
            for index in range(0, len(units), 2):
                scan = int.from_bytes(units[index:index+2], 'little')
                events.extend(((0, scan, 4), (0, scan, 6)))
        else:
            require(action in keys and text is None, 'CU_INPUT')
            sequence = keys[action]
            events.extend((key, 0, 0) for key in sequence)
            events.extend((key, 0, 2) for key in reversed(sequence))
        require(budget.entry + len(events) <= 4096 and budget.total + len(events) <= 65536, 'CU_BOUND')
        array = (self.INPUT * len(events))()
        for index, (key, scan, flags) in enumerate(events):
            array[index].kind = 1
            array[index].key.vk, array[index].key.scan, array[index].key.flags = key, scan, flags
        identity = (owner.handle, owner.pid, owner.created, owner.thread)
        image_pin = dict(owner.image_pin)
        deadline = self.deadline
        inserted = int(self.u.SendInput(len(array), array, self.c.sizeof(self.INPUT)))
        budget.add(len(events), inserted)
        _owner_require((owner.handle, owner.pid, owner.created, owner.thread) == identity
            and owner.image_pin == image_pin, 'CU_OWNER', 'SEND_BOOKEND')
        if closing:
            # A qualified dismissal can destroy its old HWND before SendInput
            # returns. This is only an insertion result, never an exit or
            # transition proof: the caller still owes its exact next owned
            # dialog/state or original-handle wait and receipt/file predicates.
            self.check_owner(owner)
            require(self.deadline == deadline and time.monotonic() < deadline, 'CU_TIMEOUT')
        else:
            self._target(owner, top.hwnd, top)
        return inserted

    def close(self):
        errors = []
        for handle in tuple(reversed(self.handles)):
            try:
                self.close_handle(handle)
            except Exception:
                errors.append('CU_OWNER')
        _owner_require(not errors, 'CU_OWNER', 'CLOSE_ALL')


CHECKS = {
    'CU00': ('default_off_install', 'unavailable_original_exit2', 'no_auto_launch', 'unchanged'),
    'CU01': ('genuine_A', 'owned_runtime_browser', 'five_UI_negatives', 'unchanged'),
    'CU02': ('prepared_before_stop', 'original_A_exit0', 'retained_job_zero',
        'committed_generation2', 'four_links_B', 'protected', 'no_restart'),
    'CU03': ('owned_terminal_loss', 'reconstructed_exact', 'idempotent_committed_replay', 'protected'),
    'CU04': ('B_started', 'sticky_generation2', 'rollback_denied', 'original_B_exit0', 'retained_job_zero'),
    'CU05': ('separate_install', 'B_unstarted', 'rolled_back_generation3',
        'retained_A_started', 'original_stop_exit0', 'protected'),
    'CU06': ('separate_install', 'actual_poststop_fault', 'recovered_old', 'four_old_links_exact', 'protected'),
    'CU07': ('actual_bind_refusal', 'sticky', 'rollback_denied', 'fixture_listener_released'),
}
PUBLIC_KEYS = frozenset(('format', 'qa_only', 'production_trust_enabled', 'successful',
    'safe_code', 'stage', 'request_sha256', 'preparer_source_GO', 'cases', 'processes',
    'counts', 'input', 'cleanup', 'limits'))
ROLES = frozenset(('INSTALLER', 'UPDATE', 'RUNTIME', 'STOP'))
STAGES = frozenset(('INPUT', 'FIXTURES', 'CU00', 'CU01', 'CU02', 'CU03', 'CU04',
                    'CU05', 'CU06', 'CU07', 'FINAL', 'CLEANUP'))


def validate_request(value):
    require(type(value) is dict and set(value) == REQUEST_KEYS
        and value['format'] == REQUEST_FORMAT, 'CU_INPUT')
    paths = ('sealed_manifest', 'baseline_archive', 'baseline_source_root',
             'baseline_acceptance', 'provider_receipt', 'chrome_executable', 'baseline_native_input')
    def lexical(text):
        return (type(text) is str and '\x00' not in text and not any(ord(c) < 32 for c in text)
            and not text.startswith(('\\\\', '//'))
            and 0 < len(text.encode('utf-16-le')) // 2 <= 512 and Path(text).is_absolute())
    require(all(lexical(value[name]) for name in paths)
        and all(type(value[name]) is str and HASH.fullmatch(value[name]) for name in
            ('sealed_manifest_sha256', 'baseline_archive_sha256',
             'baseline_acceptance_sha256', 'provider_receipt_sha256', 'chrome_sha256'))
        and type(value['baseline_native_input_sha256']) is str and HASH.fullmatch(value['baseline_native_input_sha256'])
        and type(value['standard_program_directories']) is dict
        and set(value['standard_program_directories']) == {'PROGRAMFILES', 'PROGRAMFILES(X86)'}
        and all(lexical(row) for row in value['standard_program_directories'].values())
        and type(value['run_id']) is int and 0 < value['run_id'] < 2 ** 53
        and value['job_key'] == 'managed_windows_build' and type(value['job_key']) is str
        and type(value['run_attempt']) is int and value['run_attempt'] == 1
        and type(value['source_sha']) is str and re.fullmatch('[a-f0-9]{40}', value['source_sha'])
        and type(value['include_cu07']) is bool, 'CU_INPUT')
    return value


def scenario_order(include_cu07):
    require(type(include_cu07) is bool, 'CU_INPUT')
    return ('CU00', 'CU01', 'CU02', 'CU03') + (('CU07',) if include_cu07 else ()) + ('CU04', 'CU05', 'CU06')


def preserve_failure(primary, cleanup_errors):
    require(type(cleanup_errors) in (tuple, list) and len(cleanup_errors) <= 8, 'CU_BOUND')
    return {'primary': None if primary is None else primary_owner_failure_code(primary),
            'secondary': [failure_code(error) for error in cleanup_errors]}


def receipt_template(request_sha256, include_cu07):
    require(type(request_sha256) is str and HASH.fullmatch(request_sha256), 'CU_INPUT')
    scenario_order(include_cu07)
    return {'format': FORMAT, 'qa_only': True, 'production_trust_enabled': False,
        'successful': False, 'safe_code': 'CU_UNEXPECTED', 'stage': 'INPUT',
        'request_sha256': request_sha256, 'preparer_source_GO': PREPARER_GO,
        'cases': [{'id': case, 'status': 'NOT_STARTED' if case != 'CU07' or include_cu07 else 'NOT_SELECTED',
            'safe_code': None, 'elapsed_ms': None,
            'checks': {key: False for key in CHECKS[case]}} for case in CASES],
        'processes': [], 'counts': {'installs': 0, 'initializer_source_attestations': 0,
            'outer_initializer_exit_ledger_available': False, 'links_created': 0,
            'update_entries': 0, 'runtime_roots': 0, 'external_stop_entries': 0},
        'input': {'entries': 0, 'events': 0, 'control_text_reads': 0},
        'cleanup': {'actor_handles_closed': False, 'remaining_original_roots': None,
            'unresolved_launches': 0,
            'secondary_codes': [], 'product_workspaces_preserved': True,
            'unrelated_processes_signalled': False},
        'limits': {'fixture_trust_QA_only': True, 'production_publisher_or_release_accepted': False,
            'nonempty_financial_journal_semantics_accepted': False,
            'contended_financial_drain_accepted': False, 'global_process_census_claimed': False,
            'private_paths_tokens_bodies_or_messages_exported': False,
            'shutdown_HTTP202_is_executed_source_assertion': True,
            'input_deadlines_are_cooperative': True, 'hardware_or_live_provider_accepted': False}}


def validate_public_receipt(value, *, require_pass=False):
    require(type(require_pass) is bool and type(value) is dict and set(value) == PUBLIC_KEYS,
            'CU_RECEIPT')
    require(value['format'] == FORMAT and value['qa_only'] is True
        and value['production_trust_enabled'] is False
        and value['preparer_source_GO'] == PREPARER_GO
        and type(value['successful']) is bool and type(value['stage']) is str and value['stage'] in STAGES
        and type(value['safe_code']) is str and (value['safe_code'] == 'PASS' or value['safe_code'] in ERRORS)
        and type(value['request_sha256']) is str and HASH.fullmatch(value['request_sha256']), 'CU_RECEIPT')
    expected = receipt_template(value['request_sha256'], True)
    require(type(value['limits']) is dict and value['limits'] == expected['limits']
        and all(type(flag) is bool for flag in value['limits'].values())
        and type(value['cases']) is list and len(value['cases']) == 8, 'CU_RECEIPT')
    for actual, case in zip(value['cases'], CASES):
        require(type(actual) is dict and set(actual) == {'id', 'status', 'safe_code', 'elapsed_ms', 'checks'}
            and actual['id'] == case and actual['status'] in ('NOT_STARTED', 'NOT_SELECTED', 'PASS', 'FAIL')
            and (actual['status'] != 'NOT_SELECTED' or case == 'CU07')
            and (actual['safe_code'] is None or actual['safe_code'] in ERRORS)
            and (actual['elapsed_ms'] is None or type(actual['elapsed_ms']) is int
                and 0 <= actual['elapsed_ms'] <= 10800000)
            and type(actual['checks']) is dict and set(actual['checks']) == set(CHECKS[case])
            and all(type(flag) is bool for flag in actual['checks'].values())
            and (actual['status'] != 'PASS' or all(actual['checks'].values()) and actual['safe_code'] is None),
            'CU_RECEIPT')
    counts, inputs, cleanup = value['counts'], value['input'], value['cleanup']
    require(type(counts) is dict and set(counts) == set(expected['counts'])
        and counts['outer_initializer_exit_ledger_available'] is False
        and all(type(counts[key]) is int and 0 <= counts[key] <= cap for key, cap in
            (('installs', 4), ('initializer_source_attestations', 4), ('links_created', 16),
             ('update_entries', 16), ('runtime_roots', 8), ('external_stop_entries', 3)))
        and type(inputs) is dict and set(inputs) == set(expected['input'])
        and all(type(inputs[key]) is int and 0 <= inputs[key] <= cap for key, cap in
            (('entries', 32), ('events', 65536), ('control_text_reads', 262144)))
        and type(cleanup) is dict and set(cleanup) == set(expected['cleanup'])
        and type(cleanup['actor_handles_closed']) is bool
        and type(cleanup['unresolved_launches']) is int and 0 <= cleanup['unresolved_launches'] <= 32
        and (cleanup['remaining_original_roots'] is None or type(cleanup['remaining_original_roots']) is int
             and 0 <= cleanup['remaining_original_roots'] <= 32)
        and cleanup['product_workspaces_preserved'] is True and cleanup['unrelated_processes_signalled'] is False
        and type(cleanup['secondary_codes']) is list and len(cleanup['secondary_codes']) <= 8
        and all(code in ERRORS for code in cleanup['secondary_codes']), 'CU_RECEIPT')
    require(type(value['processes']) is list and len(value['processes']) <= 32, 'CU_RECEIPT')
    identities = set()
    role_counts = {role: 0 for role in ROLES}
    for row in value['processes']:
        require(type(row) is dict and set(row) == {'role', 'identity_sha256', 'image_sha256',
            'original_waited', 'returncode'} and row['role'] in ROLES
            and all(type(row[key]) is str and HASH.fullmatch(row[key])
                for key in ('identity_sha256', 'image_sha256'))
            and row['identity_sha256'] not in identities and type(row['original_waited']) is bool
            and (row['returncode'] is None or type(row['returncode']) is int
                and 0 <= row['returncode'] <= 0xffffffff)
            and (not row['original_waited'] or row['returncode'] is not None), 'CU_RECEIPT')
        identities.add(row['identity_sha256'])
        role_counts[row['role']] += 1
    selected_optional = value['cases'][7]['status'] != 'NOT_SELECTED'
    exit_histogram = {role: {code: sum(row['role'] == role and row['returncode'] == code
        for row in value['processes']) for code in (0, 1, 2)} for role in ROLES}
    passed = bool(value['safe_code'] == 'PASS' and value['stage'] == 'FINAL'
        and all(row['status'] in ('PASS', 'NOT_SELECTED') for row in value['cases'])
        and counts['installs'] == counts['initializer_source_attestations'] == 4
        and counts['links_created'] == 16 and cleanup['actor_handles_closed']
        and counts['update_entries'] == 14 + int(selected_optional)
        and counts['runtime_roots'] == 5 + int(selected_optional)
        and counts['external_stop_entries'] == 2
        and role_counts == {'INSTALLER': 4, 'UPDATE': counts['update_entries'],
            'RUNTIME': counts['runtime_roots'], 'STOP': 2}
        and exit_histogram == {'INSTALLER': {0: 4, 1: 0, 2: 0},
            'UPDATE': {0: 6, 1: 7 + int(selected_optional), 2: 1},
            'RUNTIME': {0: 5, 1: int(selected_optional), 2: 0}, 'STOP': {0: 2, 1: 0, 2: 0}}
        and cleanup['remaining_original_roots'] == 0 and not cleanup['secondary_codes']
        and cleanup['unresolved_launches'] == 0
        and all(row['original_waited'] and row['returncode'] in (0, 1, 2) for row in value['processes']))
    require(value['successful'] == passed and (not require_pass or passed)
        and len(canonical(value)) <= 32768, 'CU_RECEIPT')
    return value


def _poll(action, seconds=60):
    require(type(seconds) is int and 0 < seconds <= 180, 'CU_BOUND')
    end = time.monotonic() + seconds
    while True:
        value = action()  # An adverse observation is never swallowed/retried.
        if value is not None and value is not False:
            return value
        require(time.monotonic() < end, 'CU_TIMEOUT')
        time.sleep(.05)


def _pinned_json(path, expected, limit=4 * 1024 ** 2):
    raw = read_file(path, limit)
    require(type(expected) is str and HASH.fullmatch(expected) and digest(raw) == expected, 'CU_BINDING')
    return closed_json(raw, limit), raw


def _snapshot(root):
    """Finite exact persistent-file set. No station_data-wide exclusion."""
    installer = _helpers()[0]
    result, total, entries = {}, 0, 0
    for path in sorted(root.rglob('*')):
        entries += 1
        require(entries <= 20000, 'CU_BOUND')
        info = installer._normal(path)
        if stat.S_ISDIR(info.st_mode):
            continue
        name = path.relative_to(root).as_posix()
        # Only source-owned control/custody/log files and closed tx layouts.
        transient = name in ('active-release.json', 'station_data/runtime.json',
            'station_data/native-browser-owner.json', 'station_data/station.log',
            'station_data/station.log.1', 'station_data/station.log.2', 'station_data/station.log.3')
        transient |= bool(re.fullmatch(r'station_data/native-browser-(?:quiescence-[a-f0-9]{48}\.json|'
            r'reuse-[a-f0-9]{48}-[0-9]{1,2}\.json|[a-f0-9]{48}\.uncertain\.json)', name))
        transient |= bool(re.fullmatch(r'native-update-transactions/[a-f0-9]{32}/'
            r'(?:intent|prepared|terminal)\.json|native-update-transactions/[a-f0-9]{32}/links/[0-3]\.(?:old|new)\.lnk', name))
        if transient:
            continue
        pin = file_pin(path)
        total += pin['bytes']; require(total <= 512 * 1024 ** 2, 'CU_BOUND')
        result[name] = pin
    require(result, 'CU_PROFILE_EMPTY')
    return result


def _profile_snapshot_failure(actual, expected):
    # Diagnostic only, after the unchanged whole-dictionary equality failed.
    # Exact primitive shapes prevent hooks; no re-read or values are exported.
    fields = {'path', 'bytes', 'sha256', 'device', 'inode', 'mtime_ns'}
    for snapshot in (actual, expected):
        if type(snapshot) is not dict or not 1 <= len(snapshot) <= 20000:
            return 'CU_PROFILE'
        for name, row in snapshot.items():
            if type(name) is not str or type(row) is not dict or len(row) != 6:
                return 'CU_PROFILE'
            if not all(type(key) is str for key in row) or set(row) != fields:
                return 'CU_PROFILE'
            if (type(row['path']) is not str or type(row['sha256']) is not str
                    or any(type(row[field]) is not int
                        for field in ('bytes', 'device', 'inode', 'mtime_ns'))):
                return 'CU_PROFILE'
    if set(actual) != set(expected):
        return 'CU_PROFILE_SET'
    # Global component priority, not a claim that later components agree.
    if any(actual[name]['bytes'] != expected[name]['bytes'] for name in expected):
        return 'CU_PROFILE_BYTES'
    if any(actual[name]['sha256'] != expected[name]['sha256'] for name in expected):
        return 'CU_PROFILE_SHA'
    if any(actual[name]['path'] != expected[name]['path'] for name in expected):
        return 'CU_PROFILE_PATH'
    if any((actual[name]['device'], actual[name]['inode'])
            != (expected[name]['device'], expected[name]['inode']) for name in expected):
        return 'CU_PROFILE_IDENTITY'
    if any(actual[name]['mtime_ns'] != expected[name]['mtime_ns'] for name in expected):
        return 'CU_PROFILE_MTIME'
    return 'CU_PROFILE'


def _check_snapshot(root, expected):
    current = _snapshot(root)
    if current == expected:
        return
    raise ActorError(_profile_snapshot_failure(current, expected))


def _empty_transaction_store(workspace, expected=None):
    """Bookend the provisioned empty store; never create, repair, or adopt it."""
    root = workspace.installation.profile / 'native-update-transactions'
    installer = _helpers()[0]

    def view(info):
        birth = getattr(info, 'st_birthtime_ns', None)
        require(stat.S_ISDIR(info.st_mode) and type(info.st_ino) is int and info.st_ino != 0
            and not getattr(info, 'st_reparse_tag', 0)
            and not (getattr(info, 'st_file_attributes', 0) & 0x400)
            and (os.name != 'nt' or type(birth) is int and birth > 0), 'CU_CHANGED')
        return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns, birth)

    try:
        installer._ancestors(root)
        before = view(installer._normal(root, directory=True))
        with os.scandir(root) as entries:
            require(next(entries, None) is None, 'CU_CHANGED')
        installer._ancestors(root)
        after = view(installer._normal(root, directory=True))
        require(before == after and (expected is None or after == expected), 'CU_CHANGED')
        return after
    except ActorError:
        raise
    except Exception:
        raise ActorError('CU_CHANGED') from None


@dataclass
class Workspace:
    origin: object
    role: str
    frozen_files: dict
    original_links: tuple
    active_runtime: object = None
    @property
    def installation(self):
        return self.origin.installation


def _observed_origin(record_path, folders, metadata, metadata_raw, manifest_raw, label):
    """Read-only origin verification, NOT the compiled current-image entry guard.

    This QA source process is not a frozen EXE. It deliberately does not call
    validate_native_origin/validate_installed_record with a pretend running image.
    Pure DTO construction follows the selected immutable record/receipt checks.
    """
    installer = _helpers()[0]
    raw = read_file(record_path, 16384)
    record = installer._record_shape(closed_json(raw, 16384))
    profile = folders.local_app_data / 'StockAndSleeve/Profiles' / record['tag']
    program_root = folders.local_app_data / 'Programs/StockAndSleeve' / record['tag']
    program = program_root / 'StockAndSleeve/StockAndSleeve.exe'
    require(record_path == profile / 'native-install.json' and Path(record['profile']) == profile
        and Path(record['program']) == program and record['workspace_label'] == label
        and record['build_id'] == metadata['build_id'] and record['version'] == metadata['version']
        and record['package_metadata_sha256'] == digest(metadata_raw)
        and record['program_manifest_sha256'] == digest(manifest_raw), 'CU_BINDING')
    receipt_path = folders.local_app_data / 'StockAndSleeve/InstallReceipts' / (record['transaction_id'] + '.json')
    require(not os.path.lexists(receipt_path.with_name(record['transaction_id'] + '-failure.json')), 'CU_RECEIPT')
    receipt_raw = read_file(receipt_path, 8192)
    installer._successful_receipt(receipt_raw, raw, record)
    require(read_file(program_root / 'package.json', 4096) == metadata_raw
        and read_file(program_root / 'ProgramSHA256.json', 2 * 1024 ** 2) == manifest_raw
        and read_file(profile / 'pilot-provision.json', 4096)
            == installer._completion_bytes(profile, record['build_id']), 'CU_RECEIPT')
    installer._verify_program(program.parent, installer._manifest(manifest_raw), metadata['build_id'])
    require(all(Path(row['path']).parent == getattr(folders, row['location']) for row in record['shortcuts']), 'CU_LINK')
    installation = installer.ValidatedInstall(record_path, program, profile, record['port'],
        record['build_id'], record['tag'], label)
    return installer.ValidatedOrigin(installation, raw, receipt_raw, metadata_raw, manifest_raw)


def _extract(archive, expected, target, source_root):
    installer, unused, unused_shell, preparer, unused_cold, unused_native = _helpers()
    before = file_pin(archive, 128 * 1024 ** 2)
    require(before['sha256'] == expected and not os.path.lexists(target), 'CU_BINDING')
    preparer._archive_bounds(archive)  # Existing bounded pre-central-directory reader.
    with preparer._bounded_zip(archive) as bundle:
        manifest_raw = bundle.read('ProgramSHA256.json')
        metadata_raw = bundle.read('package.json')
        manifest, metadata = installer._manifest(manifest_raw), installer._package(metadata_raw)
        installer._entry(bundle.read('NativeInstall.json'), metadata, manifest_raw)
        require(metadata['schema'] == 2 and metadata['kind'] == 'shared-native', 'CU_BINDING')
        evidence = closed_json(bundle.read('EvidenceSHA256.json'), 2 * 1024 ** 2)
        require(len(evidence) <= 128 and all(type(key) is str and type(value) is str
            and HASH.fullmatch(value) for key, value in evidence.items()), 'CU_BINDING')
        top = {'package.json', 'NativeInstall.json', 'ProgramSHA256.json', 'EvidenceSHA256.json', 'READ ME FIRST.txt'}
        expected_names = top | {'StockAndSleeve/' + key for key in manifest} | {'Test results/' + key for key in evidence}
        infos = bundle.infolist()
        require({item.filename for item in infos} == expected_names
            and len(infos) == len(expected_names), 'CU_BINDING')
        target.mkdir()
        total = 0
        for item in infos:
            name = item.filename
            installer._relative(name, payload=False)
            require(not item.is_dir() and not item.flag_bits & 1 and '\\' not in name
                and '%' not in name and ':' not in name
                and stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
                and 0 <= item.file_size <= 256 * 1024 ** 2, 'CU_BOUND')
            destination = target.joinpath(*name.split('/'))
            destination.parent.mkdir(parents=True, exist_ok=True)
            hashed, copied = hashlib.sha256(), 0
            with bundle.open(item) as original, destination.open('xb') as output:
                while chunk := original.read(1024 ** 2):
                    copied += len(chunk); total += len(chunk)
                    require(copied <= item.file_size and total <= 264 * 1024 ** 2, 'CU_BOUND')
                    output.write(chunk); hashed.update(chunk)
                output.flush(); os.fsync(output.fileno())
            require(copied == item.file_size and file_pin(destination)['sha256'] == hashed.hexdigest(), 'CU_CHANGED')
            expected_hash = manifest.get(name.removeprefix('StockAndSleeve/')) if name.startswith('StockAndSleeve/') else (
                evidence.get(name.removeprefix('Test results/')) if name.startswith('Test results/') else None)
            require(expected_hash is None or hashed.hexdigest() == expected_hash, 'CU_BINDING')
    installer._verify_program(target / 'StockAndSleeve', manifest, metadata['build_id'])
    compiled = closed_json(read_file(target / 'StockAndSleeve/_internal/desktop_build.json', 2 * 1024 ** 2))
    inputs = compiled.get('input_sha256')
    require(compiled.get('build_id') == metadata['build_id']
        and compiled.get('native_installer_protocol') == 'stock-and-sleeve.native-install-entry.v1'
        and type(inputs) is dict and 1 <= len(inputs) <= 4096
        and all(type(key) is str and type(value) is str and HASH.fullmatch(value)
                for key, value in inputs.items()), 'CU_BINDING')
    for name, hashed in inputs.items():
        installer._relative(name, payload=False)
        require(file_pin(source_root.joinpath(*name.split('/')))['sha256'] == hashed, 'CU_BINDING')
    require(file_pin(archive, 128 * 1024 ** 2) == before, 'CU_CHANGED')
    return metadata, metadata_raw, manifest_raw


def _four_links(workspace, selected, *, exact=None):
    shell = _helpers()[2]
    rows = []
    for row in workspace.origin.shortcuts:
        path = Path(row['path'])
        expected_args = shell.quote_arguments(['--installed-record', str(workspace.installation.record_path)]
            + (['--stop'] if row['mode'] == 'stop' else []))
        observed = shell.inspect_shortcut(path)  # Actual readonly main-thread COM.
        require(Path(observed.target) == selected and observed.arguments == expected_args
            and Path(observed.working_directory) == selected.parent
            and Path(observed.icon_path) == selected and observed.icon_index == 0
            and observed.show_command == 1, 'CU_LINK')
        rows.append((row['location'], row['mode'], file_pin(path)))
    require(len(rows) == 4 and len({row[:2] for row in rows}) == 4
        and (exact is None or tuple(rows) == exact), 'CU_LINK')
    return tuple(rows)


def _control(workspace):
    return _helpers()[1]._control(workspace.origin)


def _selected(workspace, control):
    # Read-only release-path validation. No selected-image permission is granted.
    return _helpers()[1]._release_program(workspace.origin, control['current_release'])


def _runtime(workspace, executable, owner):
    path = workspace.installation.profile / 'station_data/runtime.json'
    if not os.path.lexists(path):
        return None
    raw = read_file(path, 4096)
    value = closed_json(raw, 4096)
    require(set(value) == {'instance', 'shutdownToken', 'port', 'version', 'pid', 'build'}
        and type(value['pid']) is int and 0 < value['pid'] <= 0xffffffff
        and type(value['port']) is int and value['port'] == workspace.installation.port
        and type(value['instance']) is str and re.fullmatch('[a-f0-9]{48}', value['instance'])
        and type(value['shutdownToken']) is str and re.fullmatch('[a-f0-9]{64}', value['shutdownToken'])
        and value['build'] == 'package:' + _control(workspace)[0]['current_release']['build_id'], 'CU_BINDING')
    return value, raw


def _loopback(record, route):
    require(route in ('/api/runtime', '/api/cloud/auth-context', '/api/cloud/setup-status', '/'), 'CU_INPUT')
    connection = http.client.HTTPConnection('127.0.0.1', record['port'], timeout=2)
    try:
        connection.request('GET', route, headers={'Host': '127.0.0.1:' + str(record['port'])})
        reply = connection.getresponse()
        require(reply.status == 200 and reply.getheader('Location') is None, 'CU_CONTROL')
        length = reply.getheader('Content-Length')
        require(length is not None and length.isdecimal() and int(length) <= 1024 ** 2, 'CU_BOUND')
        body = reply.read(1024 ** 2 + 1)
        require(len(body) == int(length), 'CU_BOUND')
        return body if route == '/' else closed_json(body)
    finally:
        connection.close()


class Acceptance:
    def __init__(self, request, raw, output, receipt):
        self.request, self.request_raw, self.output, self.receipt = request, raw, output, receipt
        self.installer, self.product, self.shell, self.fixtures, self.cold, self.native = _helpers()
        self.ui, self.budget = None, InputBudget()
        self.keyboard = None
        self.owners, self.workspaces, self.browser_handles = [], [], []
        self.environment = dict(os.environ)  # Exact original user's context; never rewrite HOME.
        self.folders, self.prepared, self.sealed = None, None, None
        self.fixture_root = Path(request['sealed_manifest']).parent
        self.stages, self.protected, self.staged = {}, {}, {}
        self.owned_fault = None

    def load(self):
        require(threading.current_thread() is threading.main_thread() and os.name == 'nt', 'CU_PROVIDER')
        self.folders = self.shell.known_folders()
        for name, env in (('profile', 'USERPROFILE'), ('local_app_data', 'LOCALAPPDATA'),
                          ('roaming_app_data', 'APPDATA')):
            require(str(getattr(self.folders, name)) == self.environment.get(env), 'CU_BINDING')
        manifest_path = absolute_path(self.request['sealed_manifest'])
        require(manifest_path.name == 'QA_ONLY_SEALED.json'
            and self.fixture_root.name == 'QA_ONLY_KNOWN_PUBLIC_TEST_TRUST'
            and not self.output.is_relative_to(ROOT) and not self.output.is_relative_to(self.fixture_root)
            and not ROOT.is_relative_to(self.output) and not self.fixture_root.is_relative_to(self.output), 'CU_PREPARER')
        self.sealed, unused = _pinned_json(manifest_path, self.request['sealed_manifest_sha256'])
        sealed = self.sealed
        require(set(sealed) == {'format', 'qa_only', 'production_trust_enabled', 'prepare_request_sha256',
            'prepared_sha256', 'seal_request_sha256', 'variants', 'descriptors', 'workspace_release_ids',
            'original_process_evidence', 'limits'}
            and sealed['format'] == 'stock-sleeve:qa-only-native-update-sealed:v1'
            and sealed['qa_only'] is True and sealed['production_trust_enabled'] is False
            and type(sealed['variants']) is dict and set(sealed['variants']) == {'A', 'B'}
            and type(sealed['workspace_release_ids']) is dict
            and set(sealed['workspace_release_ids']) == {'main', 'rollback', 'recovery'}
            and len(set(sealed['workspace_release_ids'].values())) == 3
            and all(type(value) is str and HEX32.fullmatch(value)
                for value in sealed['workspace_release_ids'].values()), 'CU_PREPARER')
        self.prepared, unused = self.fixtures._prepared(self.fixture_root, sealed['prepared_sha256'])
        require(self.prepared['prepare_request_sha256'] == sealed['prepare_request_sha256']
            and type(sealed['descriptors']) is dict
            and set(sealed['descriptors']) == set(self.fixtures.DESCRIPTOR_NAMES), 'CU_PREPARER')
        for name, row in sealed['descriptors'].items():
            require(type(row) is dict and set(row) == {'bytes', 'sha256'}
                and type(row['bytes']) is int and 0 < row['bytes'] <= 32768, 'CU_PREPARER')
            raw = read_file(self.fixture_root / 'descriptors' / name, 32768)
            require(len(raw) == row['bytes'] and digest(raw) == row['sha256'], 'CU_PREPARER')
        for variant in ('A', 'B'):
            row = sealed['variants'][variant]
            require(type(row) is dict and set(row) == {'variant', 'version', 'build_id', 'archive',
                'archive_bytes', 'program_manifest_sha256', 'archive_sha256', 'executable_sha256',
                'receipt_sha256', 'source_snapshot_sha256'}
                and row['variant'] == variant and row['version'] == self.fixtures.VERSIONS[variant]
                and row['archive'] == 'actual/' + variant + '/QA_ONLY_' + variant + '_NATIVE.zip', 'CU_PREPARER')
            actual, unused = _pinned_json(self.fixture_root / 'actual' / variant / 'QA_ONLY_ACTUAL_BUILD.json', row['receipt_sha256'])
            self.fixtures._receipt(actual)
            require(actual['prepared_sha256'] == sealed['prepared_sha256']
                and actual['source_snapshot_sha256'] == row['source_snapshot_sha256']
                and all(actual[key] == row[key] for key in ('variant', 'build_id', 'version',
                    'program_manifest_sha256', 'archive_sha256', 'executable_sha256')), 'CU_PREPARER')
            archive_pin = file_pin(self.fixture_root / row['archive'], 128 * 1024 ** 2)
            require((archive_pin['bytes'], archive_pin['sha256']) == (row['archive_bytes'], row['archive_sha256']), 'CU_PREPARER')
        require(sealed['variants']['A']['build_id'] != sealed['variants']['B']['build_id'], 'CU_PREPARER')
        # No owner or fixture signing is performed by this actor.
        normal, unused = _pinned_json(absolute_path(self.request['provider_receipt']), self.request['provider_receipt_sha256'], 16384)
        native, unused = _pinned_json(absolute_path(self.request['baseline_acceptance']), self.request['baseline_acceptance_sha256'], 16384)
        self.native.validate_public_receipt(native, require_pass=True)
        require(normal.get('format') == 'stock-and-sleeve:managed-normal-cold-control:v1'
            and set(normal) == {'format', 'successful', 'safe_code', 'metadata_process', 'provider', 'normal',
                'diagnostic', 'os_powershell_provider', 'complete_process_census', 'owned_work_preserved',
                'private_URL_token_or_payload_exported'}
            and normal.get('successful') is True and normal.get('safe_code') == 'PASS'
            and normal.get('private_URL_token_or_payload_exported') is False
            and type(normal.get('normal')) is dict and normal['normal'].get('successful') is True
            and normal['normal'].get('normal_starts_requested') == 2
            and type(normal['normal'].get('cycles')) is list and len(normal['normal']['cycles']) == 2
            and all(row.get('successful') is True and row.get('original_app_returncode') == 0
                for row in normal['normal']['cycles']),
            'CU_BASELINE')
        chrome = absolute_path(self.request['chrome_executable'])
        chrome_pin = file_pin(chrome, 128 * 1024 ** 2)
        require(chrome_pin['sha256'] == self.request['chrome_sha256'], 'CU_PROVIDER')
        self.cold.validate_provider_metadata(normal['provider'], chrome_pin['bytes'], chrome_pin['sha256'])
        require(self.cold._production_chrome(self.request['standard_program_directories']) == chrome,
            'CU_PROVIDER')
        self.chrome_pin = chrome_pin
        baseline = self.staged_download('CU00', absolute_path(self.request['baseline_archive']),
            self.request['baseline_archive_sha256'], absolute_path(self.request['baseline_source_root']))
        native_input, unused = _pinned_json(absolute_path(self.request['baseline_native_input']),
            self.request['baseline_native_input_sha256'], 2 * 1024 ** 2)
        require(set(native_input) == set(self.native.INPUT_KEYS), 'CU_BASELINE')
        native_provider, unused = _pinned_json(absolute_path(native_input['provider_receipt']),
            native_input['provider_receipt_sha256'], 16384)
        require(set(native_input) == set(self.native.INPUT_KEYS)
            and native_input['control_sha256'] == HELPER_PINS['tools/windows_native_installer_smoke.py']
            and absolute_path(native_input['project_root']) == ROOT
            and native_input['archive_sha256'] == self.request['baseline_archive_sha256']
            and absolute_path(native_input['archive']) == absolute_path(self.request['baseline_archive'])
            and native_input['program_hashes'] == self.installer._manifest(baseline[2])
            and native_input['build_id'] == baseline[0]['build_id'] == normal['normal']['build_id']
            and native_input['chrome_sha256'] == self.request['chrome_sha256']
            and absolute_path(native_input['chrome_executable']) == chrome
            and native_input['standard_program_directories'] == self.request['standard_program_directories']
            and native_provider == normal['provider'], 'CU_BASELINE')
        for variant in ('A', 'B'):
            row = sealed['variants'][variant]
            staged = self.staged_download(variant, self.fixture_root / row['archive'],
                row['archive_sha256'], self.fixture_root / ('variants/' + variant + '/source'))
            require(staged[0]['build_id'] == row['build_id'] and staged[0]['version'] == row['version']
                and digest(staged[2]) == row['program_manifest_sha256'], 'CU_PREPARER')
        self.ui = NativeIO()
        self.keyboard = KeyboardActor(self.ui, self.budget)
        self.resource_bound()

    def resource_bound(self):
        roots = {self.output, self.fixture_root}
        for workspace in self.workspaces:
            roots.update((workspace.installation.profile, workspace.installation.program.parent.parent))
            profile_hash = hashlib.sha256(os.path.normcase(str(workspace.installation.profile)).encode('utf-8')).hexdigest()
            roots.add(self.folders.local_app_data / ('StockAndSleeve/BrowserProfiles/' + profile_hash))
        if self.sealed is not None:
            roots.update(self.folders.local_app_data / ('Programs/StockAndSleeve/u-' + release_id)
                for release_id in self.sealed['workspace_release_ids'].values())
        # The shared QA fixture + only these newly-owned resources, never the
        # entire user's LocalAppData or other installation/profile namespaces.
        roots = {root for root in roots if not any(root != other and root.is_relative_to(other) for other in roots)}
        count, total = 0, 0
        for root in roots:
            if not os.path.lexists(root):
                continue
            todo = [root]
            while todo:
                path = todo.pop(); info = path.lstat(); count += 1
                require(count <= 65536 and not stat.S_ISLNK(info.st_mode)
                    and not getattr(info, 'st_file_attributes', 0) & 0x400, 'CU_BOUND')
                if stat.S_ISDIR(info.st_mode):
                    children = list(path.iterdir()); require(len(children) <= 8192, 'CU_BOUND')
                    todo.extend(children)
                else:
                    require(stat.S_ISREG(info.st_mode) and 0 <= info.st_size <= 512 * 1024 ** 2, 'CU_BOUND')
                    total += info.st_size; require(total <= 12 * 1024 ** 3, 'CU_BOUND')

    def staged_download(self, role, archive, expected, source_root):
        target = self.output / ('staged-' + role)
        result = _extract(archive, expected, target, source_root)
        self.staged[role] = (result[0], result[1], result[2], target / 'StockAndSleeve/StockAndSleeve.exe')
        return self.staged[role]

    def track(self, role, owner):
        require(role in ROLES and len(self.owners) < 32, 'CU_BOUND')
        self.owners.append((role, owner))
        return owner

    def launch(self, role, executable, arguments):
        if role == 'UPDATE':
            self.receipt['counts']['update_entries'] += 1
            require(self.receipt['counts']['update_entries'] <= 16, 'CU_BOUND')
        return self.track(role, self.ui.launch(executable, arguments, self.environment, self.budget))

    def namespace(self):
        roots = (self.folders.local_app_data / 'Programs/StockAndSleeve',
            self.folders.local_app_data / 'StockAndSleeve/Profiles',
            self.folders.local_app_data / 'StockAndSleeve/InstallReceipts',
            self.folders.local_app_data / 'StockAndSleeve/PortReservationsV2')
        result = []
        for root in roots:
            names = tuple(sorted(path.name for path in root.iterdir())) if root.exists() else ()
            require(len(names) <= 8192, 'CU_BOUND')
            result.append(names)
        return tuple(result)

    def install(self, role, variant):
        require(role in ('default', 'main', 'rollback', 'recovery')
            and len(self.workspaces) < 4, 'CU_BOUND')
        metadata, metadata_raw, manifest_raw, executable = self.staged[variant]
        label = 'Update QA ' + digest(self.request_raw + role.encode('ascii'))[:12]
        for location in ('desktop', 'programs'):
            for mode in ('start', 'stop'):
                prefix = ('Stop ' if mode == 'stop' else '')
                require(not os.path.lexists(getattr(self.folders, location) /
                    (prefix + 'Stock & Sleeve - ' + label + '.lnk')), 'CU_LINK')
        before = self.namespace()
        owner = self.launch('INSTALLER', executable, ('--install',))
        top = self.ui.find(owner, READY_TITLE)
        self.ui.send(owner, top, 'ALT_I', self.budget)  # Existing consent guard, not disabled-state claim.
        until = time.monotonic() + 1
        while time.monotonic() < until:
            require(self.namespace() == before and self.ui.exitcode(owner.handle) is None
                and self.ui._caption(top.hwnd) == READY_TITLE, 'CU_CHANGED')
            time.sleep(.05)
        self.ui.send(owner, top, 'ALT_W', self.budget)
        entry = self.ui.focus(owner, top)
        _require_installer_workspace_name(self.ui, owner, entry, top)
        self.ui.send(owner, top, 'CTRL_A', self.budget, target=entry)
        self.ui.send(owner, top, 'UNICODE_LABEL', self.budget, target=entry, text=label)
        _wait_owned_exact_text(self.ui, owner, entry, top, label)
        self.ui.send(owner, top, 'ALT_C', self.budget)
        self.ui.send(owner, top, 'ALT_I', self.budget)
        self.ui.find(owner, DONE_TITLE, timeout=60)
        profiles = self.folders.local_app_data / 'StockAndSleeve/Profiles'
        new_tags = set(path.name for path in profiles.iterdir()) - set(before[1])
        require(len(new_tags) == 1, 'CU_BINDING')
        record_path = profiles / next(iter(new_tags)) / 'native-install.json'
        origin = _observed_origin(record_path, self.folders, metadata, metadata_raw, manifest_raw, label)
        top = self.ui.find(owner, DONE_TITLE)
        self.ui.send(owner, top, 'ALT_N', self.budget, closing=True)
        self.ui.wait(owner, 0)
        require(not os.path.lexists(origin.installation.profile / 'station_data/runtime.json')
            and not os.path.lexists(origin.installation.profile / 'station_data/native-browser-owner.json'), 'CU_CHANGED')
        workspace = Workspace(origin, role, {}, ())
        workspace.original_links = _four_links(workspace, origin.installation.program)
        workspace.frozen_files = _snapshot(origin.installation.profile)
        self.workspaces.append(workspace)
        self.receipt['counts']['installs'] += 1
        self.receipt['counts']['initializer_source_attestations'] += 1
        self.receipt['counts']['links_created'] += 4
        self.resource_bound()
        return workspace

    def protect(self, workspace):
        _check_snapshot(workspace.installation.profile, workspace.frozen_files)
        require(read_file(workspace.installation.record_path, 16384) == workspace.origin.record_raw,
                'CU_CHANGED')
        # Includes source-created original SUCCESS and complete original program map.
        record = workspace.origin.record
        success = self.folders.local_app_data / 'StockAndSleeve/InstallReceipts' / (record['transaction_id'] + '.json')
        require(read_file(success, 8192) == workspace.origin.receipt_raw, 'CU_CHANGED')
        self.installer._verify_program(workspace.installation.program.parent,
            self.installer._manifest(workspace.origin.manifest_raw), workspace.installation.build_id)

    def update_entry(self, workspace):
        control, unused = _control(workspace)
        variant = ('CU00' if workspace.role == 'default' else
            ('A' if control['current_release']['build_id'] == workspace.installation.build_id else 'B'))
        selected = self.verify_selected_release(workspace, control, variant)
        return self.launch('UPDATE', selected,
            ('--installed-record', str(workspace.installation.record_path), '--update'))

    def unavailable(self, workspace):
        before = _snapshot(workspace.installation.profile)
        links = _four_links(workspace, workspace.installation.program)
        control_raw = read_file(workspace.installation.profile / 'active-release.json', 32768)
        transaction_store = _empty_transaction_store(workspace)
        owner = self.update_entry(workspace)
        self.keyboard.acknowledge(owner, 'UNAVAILABLE')
        self.ui.wait(owner, 2)
        require(not os.path.lexists(workspace.installation.profile / 'station_data/runtime.json')
            and not os.path.lexists(workspace.installation.profile / 'station_data/native-browser-owner.json')
            and read_file(workspace.installation.profile / 'active-release.json', 32768) == control_raw,
            'CU_CHANGED')
        _empty_transaction_store(workspace, transaction_store)
        _check_snapshot(workspace.installation.profile, before)
        _four_links(workspace, workspace.installation.program, exact=links)
        self.protect(workspace)
        self.resource_bound()

    def _observe_process(self, pid, image, expected_created=None):
        handle = self.ui.register(self.ui.k.OpenProcess(0x00101000, False, pid))
        owner = OriginalOwner(handle, pid, self.ui.birth(handle), file_pin(image))
        _owner_require(expected_created is None or owner.created == expected_created, 'CU_OWNER', 'OBSERVED_BIRTH')
        self.ui.check_owner(owner)
        return owner

    def _owned_runtime(self, record, root, executable):
        if record['pid'] == root.pid:
            return root
        # At most four actual same-image parent links, ending in the retained
        # original ShellExecute process. Never adopt a PID from a name or file.
        import psutil
        observed = self._observe_process(record['pid'], executable)
        _owner_require(observed.created >= root.created, 'CU_OWNER', 'RUNTIME_BIRTH')
        process = psutil.Process(record['pid'])
        seen = {process.pid}
        for unused in range(4):
            parent = process.parent()
            _owner_require(parent is not None and parent.pid not in seen
                and Path(parent.exe()).resolve(strict=True) == executable, 'CU_OWNER', 'RUNTIME_PARENT')
            if parent.pid == root.pid:
                self.ui.check_owner(root); self.ui.check_owner(observed)
                return observed
            seen.add(parent.pid); process = parent
        raise _owner_failure('CU_OWNER', 'RUNTIME_CHAIN_LIMIT')

    def _listener(self, record, owner):
        import psutil
        self.ui.check_owner(owner)
        rows = psutil.Process(owner.pid).net_connections(kind='inet')
        _owner_require(len(rows) <= 256 and any(row.status == 'LISTEN' and row.laddr
            and row.laddr.ip == '127.0.0.1' and row.laddr.port == record['port'] for row in rows), 'CU_OWNER', 'RUNTIME_LISTENER')
        self.ui.check_owner(owner)

    def start(self, workspace, location='desktop', *, fail_bind=False):
        control, unused = _control(workspace)
        selected = _selected(workspace, control)
        self.verify_selected_release(workspace, control,
            'A' if control['current_release']['build_id'] == workspace.installation.build_id else 'B')
        require(not os.path.lexists(workspace.installation.profile / 'station_data/runtime.json'), 'CU_CONTROL')
        _four_links(workspace, selected)
        path = next(Path(row['path']) for row in workspace.origin.shortcuts
                    if row['location'] == location and row['mode'] == 'start')
        root = self.track('RUNTIME', self.ui.shell_start(path, selected, self.budget))
        self.receipt['counts']['runtime_roots'] += 1
        require(self.receipt['counts']['runtime_roots'] <= 8, 'CU_BOUND')
        top = self.ui.find(root, 'Stock & Sleeve workspace')
        # This chooser already has an ordinary, source-defined Alt+S binding.
        # Bind its original window/native GUI thread/foreground/current focus;
        # do not invent native text for its unmirrored ttk Start button.
        self.ui.check_owner(root)
        _owner_require(top.pid == root.pid and top.thread == root.thread, 'CU_OWNER', 'CHOOSER_CONTEXT')
        self.ui.focus(root, top)
        self.ui.send(root, top, 'ALT_S', self.budget, closing=True)
        if fail_bind:
            self._bind_failure(workspace, root, control['current_release']['version'])
            return root
        record, raw = _poll(lambda: _runtime(workspace, selected, root))
        runtime = self._owned_runtime(record, root, selected)
        self._listener(record, runtime)
        expected = {'instance': record['instance'], 'version': control['current_release']['version'],
                    'build': record['build'], 'stopping': False}
        require(_loopback(record, '/api/runtime') == expected, 'CU_CONTROL')
        # This is a genuine signed-out local setup, not an injected session.
        expected_context, unused_auth, unused_policy = self.cold._auth(workspace.installation.profile)
        self.cold._empty_work(workspace.installation.profile)
        self.cold.validate_signed_out_readiness(_loopback(record, '/api/cloud/auth-context'),
            _loopback(record, '/api/cloud/setup-status'), expected_context)
        expected_html = read_file(selected.parent / '_internal/roca_square_label_app.html', 2 * 1024 ** 2)
        brand = closed_json(read_file(selected.parent / '_internal/product_brand.json', 4096), 4096)
        expected_html = expected_html.decode('utf-8').replace('{{PRODUCT_NAME}}', html.escape(brand['display_name'])).encode('utf-8')
        require(_loopback(record, '/') == expected_html, 'CU_CONTROL')
        browser, browser_raw = _poll(lambda: self._browser_ready(workspace, record))
        job = self.ui.open_job(browser['job_name'])
        require(self.ui.active(job) > 0, 'CU_JOB')
        roots = []
        plan = self.cold.browser_profile_plan(workspace.installation.profile,
            selected.parent / '_internal', selected.parent,
            lexical_data_home=str(workspace.installation.profile), environ=self.environment, system='Windows')
        expected_argv = [self.request['chrome_executable'], '--user-data-dir=' + str(plan.data_directory),
            *self.cold.CHROME_FLAGS, '--app=http://127.0.0.1:' + str(record['port']), '--window-size=1150,820']
        for fact in (browser['root'], browser['handoff_root']):
            if fact is None or any(owner.pid == fact['pid'] and owner.created == fact['created'] for owner in roots):
                continue
            if fact is browser['root'] and browser['original_root_terminal']:
                require(browser['original_root_exitcode'] == 0, 'CU_JOB')
                continue
            require(fact['image_sha256'] == self.request['chrome_sha256']
                and Path(fact['image']) == Path(self.request['chrome_executable'])
                and fact['browser_profile_sha256'] == plan.profile_sha256
                and fact['argv_sha256'] == digest(canonical(expected_argv)), 'CU_PROVIDER')
            item = self._observe_process(fact['pid'], Path(fact['image']), fact['created'])
            item.thread = fact['tid']
            import psutil
            _owner_require(psutil.Process(item.pid).cmdline() == expected_argv, 'CU_OWNER', 'BROWSER_COMMAND')
            self.ui.check_owner(item)
            require(self.ui.member(item.handle, job), 'CU_JOB')
            roots.append(item); self.browser_handles.append(item)
        require(roots, 'CU_JOB')
        group = {'root': root, 'runtime': runtime, 'record': record, 'runtime_raw': raw,
            'browser': browser, 'browser_raw': browser_raw, 'job': job, 'browser_roots': roots,
            'closed_browser': False}
        self.chrome_window(group)  # Actual same-job original Chrome window proof.
        workspace.active_runtime = group
        return group

    def _browser_ready(self, workspace, record):
        path = workspace.installation.profile / 'station_data/native-browser-owner.json'
        if not os.path.lexists(path):
            return None
        value, raw = self.product._read_browser(path, workspace.origin)
        require(value['runtime_instance'] == record['instance']
            and value['release_generation'] == _control(workspace)[0]['release_generation'], 'CU_JOB')
        return (value, raw) if value['eligible'] else None

    def chrome_window(self, group):
        matches = []
        for owner in group['browser_roots']:
            self.ui.check_owner(owner)
            if self.ui.exitcode(owner.handle) is not None:
                continue
            for hwnd in self.ui._enumerate():
                if self.ui._ids(hwnd) != (owner.pid, owner.thread) or not self.ui.u.IsWindowVisible(hwnd):
                    continue
                if self.ui._class(hwnd) != 'Chrome_WidgetWin_1':
                    continue
                require(self.ui.member(owner.handle, group['job']), 'CU_JOB')
                matches.append((owner, Control(hwnd, 0, owner.pid, owner.thread, hwnd,
                    'Chrome_WidgetWin_1', '', 0)))
        require(len(matches) == 1, 'CU_PROVIDER')
        return matches[0]

    def close_browser(self, workspace):
        group = workspace.active_runtime
        require(group is not None and not group['closed_browser'], 'CU_JOB')
        owner, top = self.chrome_window(group)
        require(self.ui.u.SetForegroundWindow(top.hwnd)
            or int(self.ui.u.GetForegroundWindow() or 0) == top.hwnd, 'CU_FOCUS')
        self.ui.deadline = time.monotonic() + 60
        self.ui.send(owner, top, 'ALT_F4', self.budget, closing=True)
        for item in group['browser_roots']:
            self.ui.wait(item, 0, seconds=120)
            self.ui.close_handle(item.handle)  # Release member references BEFORE Job accounting/APP wait.
        group['closed_browser'] = True

    def stopped(self, workspace):
        group = workspace.active_runtime
        require(group is not None and group['closed_browser'], 'CU_JOB')
        if group['runtime'] is not group['root']:
            self.ui.wait(group['runtime'], 0, 120)
            self.ui.close_handle(group['runtime'].handle)
        self.ui.wait(group['root'], 0, 120)
        require(not os.path.lexists(workspace.installation.profile / 'station_data/runtime.json')
            and self.ui.active(group['job']) == 0, 'CU_JOB')
        primary, primary_raw = self.product._read_browser(
            workspace.installation.profile / 'station_data/native-browser-owner.json', workspace.origin)
        require(primary['sealed'] and primary['eligible'] and primary['job_active_count'] == 0
            and primary['job_name'] == group['browser']['job_name']
            and primary['runtime_instance'] == group['record']['instance'], 'CU_JOB')
        self.product._validate_quiescence(workspace.origin, primary, primary_raw, runtime_raw=group['runtime_raw'])
        self.ui.close_handle(group['job'])
        workspace.active_runtime = None

    def stop_link(self, workspace, location='programs'):
        group = workspace.active_runtime
        self.close_browser(workspace)
        selected = _selected(workspace, _control(workspace)[0])
        _four_links(workspace, selected)
        link = next(Path(row['path']) for row in workspace.origin.shortcuts
                    if row['location'] == location and row['mode'] == 'stop')
        owner = self.track('STOP', self.ui.shell_start(link, selected, self.budget))
        self.receipt['counts']['external_stop_entries'] += 1
        require(self.receipt['counts']['external_stop_entries'] <= 3, 'CU_BOUND')
        top = self.ui.find(owner, 'Stock & Sleeve', ownerless=True)
        self.keyboard.stop_dialog(owner, top, self.ui.controls(owner, top),
                                  self.native.STOP_CONFIRM)
        def completed_dialog():
            top = self.ui.find(owner, 'Stock & Sleeve', ownerless=True)
            controls = self.ui.controls(owner, top)
            if any(type(row) is Control and row.class_name == 'Static'
                    and type(row.text) is str and row.text == self.native.STOP_CONFIRM
                    for row in controls):
                return None  # Known earlier dialog still closing; no repeated input.
            stop_message_target(controls, owner, top, self.native.STOP_COMPLETE, complete=True)
            return top, controls
        top, controls = _poll(completed_dialog, 60)
        self.keyboard.stop_dialog(owner, top, controls, self.native.STOP_COMPLETE, complete=True)
        self.ui.wait(owner, 0)
        require(workspace.active_runtime is group, 'CU_CONTROL')
        self.stopped(workspace)

    def _bind_failure(self, workspace, owner, version):
        port = workspace.installation.port
        detail = ('Cannot start Roca ' + version + ': port ' + str(port)
            + ' is already in use. Use Stop Roca from the running station\'s folder, '
            + 'or close the older Roca/Python console window, then try again.')
        log_path = workspace.installation.profile / 'station_data/station.log'
        body = ('Stock & Sleeve could not complete this action.\n\n' + detail + '\n\n'
            + 'Check ' + str(log_path) + ' for details. '
            + 'Extract the complete pilot download again if files are missing.\n\n'
            + 'Keep station_data and outputs; they contain your saved work.')
        self.keyboard.acknowledge(owner, 'BIND_REFUSED', body=body)
        self.ui.wait(owner, 1)
        require(not os.path.lexists(workspace.installation.profile / 'station_data/runtime.json'), 'CU_CONTROL')

    def descriptor(self, name):
        require(name in self.fixtures.DESCRIPTOR_NAMES, 'CU_INPUT')
        path = self.fixture_root / 'descriptors' / name
        pin = file_pin(path, 32768)
        expected = self.sealed['descriptors'][name]
        require((pin['bytes'], pin['sha256']) == (expected['bytes'], expected['sha256']), 'CU_CHANGED')
        return path, pin

    def choose_update(self, owner, descriptor):
        self.keyboard.menu(owner, 'MENU_UPDATE')
        archive = self.fixture_root / self.sealed['variants']['B']['archive']
        archive_pin = file_pin(archive, 128 * 1024 ** 2)
        require(archive_pin['sha256'] == self.sealed['variants']['B']['archive_sha256'], 'CU_CHANGED')
        self.keyboard.choose_file(owner, 'Choose the offline update package', archive, archive_pin)
        path, pin = self.descriptor(descriptor)
        self.keyboard.choose_file(owner, 'Choose the update release description', path, pin)

    def negative_descriptors(self, workspace):
        before, before_raw = _control(workspace)
        links = _four_links(workspace, _selected(workspace, before))
        snapshot = _snapshot(workspace.installation.profile)
        group = workspace.active_runtime
        require(group is not None, 'CU_STAGE')
        for name in self.fixtures.DESCRIPTOR_NAMES[3:]:
            owner = self.update_entry(workspace)
            self.choose_update(owner, name)
            self.keyboard.acknowledge(owner, 'FAILED')
            self.ui.wait(owner, 1)
            require(_control(workspace)[1] == before_raw
                and read_file(workspace.installation.profile / 'station_data/runtime.json', 4096) == group['runtime_raw']
                and self.ui.exitcode(group['root'].handle) is None
                and self.ui.exitcode(group['runtime'].handle) is None
                and self.ui.active(group['job']) > 0, 'CU_CHANGED')
            _four_links(workspace, _selected(workspace, before), exact=links)
            _check_snapshot(workspace.installation.profile, snapshot)
        # No candidate per-user release directory may have been created.
        for release_id in self.sealed['workspace_release_ids'].values():
            require(not os.path.lexists(self.folders.local_app_data /
                ('Programs/StockAndSleeve/u-' + release_id)), 'CU_CHANGED')

    def _prepared_proof(self, workspace, control, group):
        intent, intent_raw, initial = self.product._intent(workspace.origin, control['transaction_id'])
        prepared, prepared_raw = self.product._prepared(workspace.origin, intent, intent_raw)
        require(intent['stop_runtime_instance'] == group['record']['instance']
            and intent['stop_runtime_sha256'] == digest(group['runtime_raw'])
            and initial['release_generation'] == group['browser']['release_generation'], 'CU_STAGE')
        for plan, proof in zip(intent['link_plan'], prepared['links']):
            root = self.product._txroot(workspace.origin, control['transaction_id'])
            require(file_pin(root / plan['backup_relative'], 1024 ** 2)['sha256'] == proof['old_sha256'], 'CU_LINK')
            # Successful publication moves .new to final; the prepared immutable
            # digest and final COM observation are joined after actual commit.
            staged = Path(plan['staged_path'])
            if os.path.lexists(staged):
                require(file_pin(staged, 1024 ** 2)['sha256'] == proof['new_sha256'], 'CU_LINK')
        require(len(prepared['links']) == 4 and prepared_raw, 'CU_STAGE')
        return intent, intent_raw, prepared, prepared_raw

    def verify_selected_release(self, workspace, control, variant):
        selected = _selected(workspace, control)
        metadata, metadata_raw, manifest_raw, unused_exe = self.staged[variant]
        require(control['current_release']['build_id'] == metadata['build_id']
            and control['current_release']['version'] == metadata['version']
            and read_file(selected.parent.parent / 'package.json', 4096) == metadata_raw
            and read_file(selected.parent.parent / 'ProgramSHA256.json', 2 * 1024 ** 2) == manifest_raw,
            'CU_BINDING')
        self.installer._verify_program(selected.parent, self.installer._manifest(manifest_raw), metadata['build_id'])
        if variant == 'B':
            require(selected.parent.parent == self.folders.local_app_data /
                ('Programs/StockAndSleeve/u-' + self.sealed['workspace_release_ids'][workspace.role]), 'CU_BINDING')
            descriptor_path, descriptor_pin = self.descriptor('QA_ONLY_B_' + workspace.role.upper() + '.release.json')
            require(control['current_release']['descriptor_sha256'] == descriptor_pin['sha256']
                and read_file(selected.parent.parent / 'UpdateDescriptor.json', 32768)
                    == read_file(descriptor_path, 32768), 'CU_BINDING')
        _four_links(workspace, selected)
        return selected

    def commit(self, workspace, role, *, fault=False):
        require(role in ('main', 'rollback', 'recovery') and workspace.role == role, 'CU_INPUT')
        group = workspace.active_runtime
        require(group is not None, 'CU_STAGE')
        before, unused = _control(workspace)
        require(before['release_generation'] == 1, 'CU_STAGE')
        self.protect(workspace)
        owner = self.update_entry(workspace)
        descriptor = 'QA_ONLY_B_' + role.upper() + '.release.json'
        self.choose_update(owner, descriptor)
        # Observe the exact preview before any input asks to stop/install.
        title = 'Install workspace update'
        top = self.ui.find(owner, title)
        body = preview_body(workspace.installation.workspace_label,
            before['current_release']['version'], self.sealed['variants']['B']['version'])
        message_target(self.ui.controls(owner, top), body, True, True)
        self.close_browser(workspace)  # User action requested by the real dialog.
        if fault:
            first = Path(workspace.origin.shortcuts[0]['path'])
            self.owned_fault = self.ui.readonly_no_delete(first)
        self.keyboard.consent(owner, title, body)
        expected = 'FAILED' if fault else 'COMMITTED_UNSTARTED'
        self.keyboard.acknowledge(owner, expected)
        self.ui.wait(owner, 1 if fault else 0)
        current, current_raw = _control(workspace)
        # Production order is source-asserted: immutable PREPARED proof is
        # published before its only authenticated Stop. This is not a fabricated
        # wall-clock or an independently captured HTTP202 transcript.
        self._prepared_proof(workspace, current, group)
        self.stopped(workspace)
        self.protect(workspace)
        if fault:
            require(current['phase'] == 'RECOVERY_REQUIRED'
                and current['release_generation'] == 1
                and current['current_release'] == before['current_release'], 'CU_STAGE')
            return current
        require(current['phase'] == 'COMMITTED_UNSTARTED'
            and current['release_generation'] == 2 and current['first_admission_generation'] < 2,
            'CU_STAGE')
        self.product._check_terminal(workspace.origin, current)
        selected = self.verify_selected_release(workspace, current, 'B')
        expected_root = self.folders.local_app_data / ('Programs/StockAndSleeve/u-' + self.sealed['workspace_release_ids'][role])
        require(selected.parent.parent == expected_root
            and not os.path.lexists(workspace.installation.profile / 'station_data/runtime.json'), 'CU_BINDING')
        return current

    def recover(self, workspace, status):
        owner = self.update_entry(workspace)
        self.keyboard.menu(owner, 'MENU_RECOVER')
        self.keyboard.consent(owner, 'Recover interrupted update', RECOVER_BODY)
        self.keyboard.acknowledge(owner, status)
        self.ui.wait(owner, 0)
        current, unused = _control(workspace)
        self.product._check_terminal(workspace.origin, current)
        self.protect(workspace)
        return current

    def missing_terminal(self, workspace):
        current, raw = _control(workspace)
        require(current['phase'] == 'COMMITTED_UNSTARTED' and current['release_generation'] == 2
            and current['first_admission_generation'] < 2, 'CU_STAGE')
        self.product._check_terminal(workspace.origin, current)
        path = self.product._txroot(workspace.origin, current['transaction_id']) / 'terminal.json'
        original = read_file(path, 16384)
        pin = file_pin(path, 16384)
        require(pin['sha256'] == current['last_terminal_receipt_sha256'], 'CU_RECEIPT')
        # This sole deletion is the explicit owned-receipt-loss QA fault.
        write_new(self.output / 'CU03-terminal-preserved.json', original, 16384)
        require(file_pin(path, 16384) == pin, 'CU_CHANGED')
        path.unlink()
        recovered = self.recover(workspace, 'RECOVERED_COMMITTED')
        require(read_file(path, 16384) == original and _control(workspace)[1] == raw
            and recovered == current, 'CU_RECEIPT')
        replay = self.recover(workspace, 'RECOVERED_COMMITTED')
        require(replay == current and _control(workspace)[1] == raw
            and read_file(path, 16384) == original, 'CU_RECEIPT')
        self.verify_selected_release(workspace, current, 'B')

    def rollback(self, workspace, *, denied=False):
        current, raw = _control(workspace)
        selected = _selected(workspace, current)
        links = _four_links(workspace, selected)
        snapshot = _snapshot(workspace.installation.profile)
        owner = self.update_entry(workspace)
        self.keyboard.menu(owner, 'MENU_ROLLBACK')
        self.keyboard.consent(owner, 'Roll back unstarted update', ROLLBACK_BODY)
        self.keyboard.acknowledge(owner, 'FAILED' if denied else 'ROLLED_BACK_UNSTARTED')
        self.ui.wait(owner, 1 if denied else 0)
        after, after_raw = _control(workspace)
        _check_snapshot(workspace.installation.profile, snapshot)
        self.protect(workspace)
        if denied:
            require(after_raw == raw, 'CU_CHANGED')
            _four_links(workspace, selected, exact=links)
        else:
            require(after['phase'] == 'IDLE' and after['release_generation'] == 3
                and after['first_admission_generation'] < 2
                and after['current_release']['build_id'] == workspace.installation.build_id
                and not os.path.lexists(workspace.installation.profile / 'station_data/runtime.json'), 'CU_STAGE')
            self.product._check_terminal(workspace.origin, after)
            self.verify_selected_release(workspace, after, 'A')
        return after

    def recovery_fault(self, workspace):
        links = _four_links(workspace, workspace.installation.program)
        failed = self.commit(workspace, 'recovery', fault=True)
        require(self.owned_fault is not None, 'CU_STAGE')
        self.ui.close_handle(self.owned_fault); self.owned_fault = None
        restored = self.recover(workspace, 'RECOVERED_OLD')
        require(restored['phase'] == 'IDLE' and restored['release_generation'] == 1
            and restored['current_release'] == failed['current_release'], 'CU_STAGE')
        _four_links(workspace, workspace.installation.program, exact=links)
        self.protect(workspace)

    def bind_fault(self, workspace):
        control, unused = _control(workspace)
        require(control['release_generation'] == 2 and control['first_admission_generation'] < 2, 'CU_STAGE')
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            listener.bind(('127.0.0.1', workspace.installation.port)); listener.listen(1)
            self.start(workspace, 'programs', fail_bind=True)
            after, unused = _control(workspace)
            require(after['release_generation'] == after['first_admission_generation'] == 2, 'CU_STAGE')
            self.rollback(workspace, denied=True)
        finally:
            listener.close()  # Only this exact QA socket; never touch another listener.

    def run_case(self, case, action):
        require(case in scenario_order(self.request['include_cu07']), 'CU_INPUT')
        row = self.receipt['cases'][int(case[2:])]
        self.receipt['stage'] = case
        start = time.monotonic()
        try:
            action()
            for key in row['checks']:
                row['checks'][key] = True  # Only after every actual case oracle returns.
            row['status'] = 'PASS'
        except BaseException as error:
            row['status'], row['safe_code'] = 'FAIL', primary_owner_failure_code(error)
            raise
        finally:
            row['elapsed_ms'] = int((time.monotonic() - start) * 1000)

    def execute(self):
        self.load()
        default = None
        def default_case():
            nonlocal default
            default = self.install('default', 'CU00')
            self.unavailable(default)
        self.run_case('CU00', default_case)
        main = None
        def main_case():
            nonlocal main
            main = self.install('main', 'A')
            self.start(main)
            self.negative_descriptors(main)
        self.run_case('CU01', main_case)
        self.run_case('CU02', lambda: self.commit(main, 'main'))
        self.run_case('CU03', lambda: self.missing_terminal(main))
        if self.request['include_cu07']:
            self.run_case('CU07', lambda: self.bind_fault(main))
        def admitted_B():
            self.start(main, 'programs')
            value, unused = _control(main)
            require(value['release_generation'] == value['first_admission_generation'] == 2, 'CU_STAGE')
            self.rollback(main, denied=True)
            self.stop_link(main)
        self.run_case('CU04', admitted_B)
        def unstarted_rollback():
            workspace = self.install('rollback', 'A')
            self.start(workspace)
            self.commit(workspace, 'rollback')
            self.rollback(workspace)
            self.start(workspace)
            self.stop_link(workspace)
            self.protect(workspace)
        self.run_case('CU05', unstarted_rollback)
        def recover_old():
            workspace = self.install('recovery', 'A')
            self.start(workspace)
            self.recovery_fault(workspace)
        self.run_case('CU06', recover_old)
        for workspace in self.workspaces:
            self.protect(workspace)
        require(file_pin(Path(self.request['chrome_executable']), 128 * 1024 ** 2) == self.chrome_pin,
            'CU_PROVIDER')
        self.resource_bound()
        for name, expected in HELPER_PINS.items():
            require(file_pin(ROOT.joinpath(*name.split('/')), 1024 ** 2)['sha256'] == expected, 'CU_BINDING')

    def finalize(self):
        errors, remaining = [], 0
        if self.ui is not None:
            for unused_role, owner in self.owners:
                phase = None
                try:
                    self.ui._owner_phase = None  # Never reuse another owner's observation.
                    if type(self.ui) is not NativeIO or not self.ui.proved_terminal(owner):
                        self.ui.check_owner(owner)
                        phase = 'EXIT'
                        if self.ui.exitcode(owner.handle) is None:
                            remaining += 1
                except BaseException as error:
                    if phase != 'EXIT':
                        try:
                            phase = getattr(self.ui, '_owner_phase', None)
                        except BaseException:
                            phase = None
                    if type(error) is ActorError and error.code == 'CU_OWNER' and type(phase) is str:
                        code = {'RECORD': 'CU_FINAL_OWNER_RECORD', 'PID': 'CU_FINAL_OWNER_PID',
                            'BIRTH': 'CU_FINAL_OWNER_BIRTH', 'IMAGE': 'CU_FINAL_OWNER_IMAGE',
                            'FILE': 'CU_FINAL_OWNER_FILE', 'EXIT': 'CU_FINAL_OWNER_EXIT'}.get(phase)
                        if code is not None:
                            error = ActorError(code)
                    errors.append(error)
                    remaining += 1
            if self.owned_fault is not None:
                try:
                    self.ui.close_handle(self.owned_fault); self.owned_fault = None
                except BaseException as error:
                    errors.append(error)
            try:
                self.ui.close()  # No app/job/browser termination, no file cleanup.
                self.receipt['cleanup']['actor_handles_closed'] = True
            except BaseException as error:
                errors.append(error)
            self.receipt['input'] = {'entries': self.budget.entries, 'events': self.budget.total,
                'control_text_reads': self.ui.text_reads}
            unresolved = sum(not effect['identity_verified'] for effect in self.ui.effects)
            self.receipt['cleanup']['unresolved_launches'] = unresolved
            self.receipt['cleanup']['remaining_original_roots'] = None if unresolved else remaining
        for role, owner in self.owners:
            self.receipt['processes'].append({'role': role,
                'identity_sha256': digest(canonical({'pid': owner.pid, 'created': owner.created,
                    'image_sha256': owner.image_pin['sha256']})),
                'image_sha256': owner.image_pin['sha256'],
                'original_waited': owner.waited, 'returncode': owner.returncode})
        return errors[:8]


def run_acceptance(request_path, *, expected_request_sha256):
    """ONE separately scoped call. No env/CLI execution, retry or implicit grant.

    Outputs are closed receipts plus the explicitly safe CU03 terminal proof.
    Workspaces, staged downloads, links, journals and any live products remain.
    A failure never invokes a guessed cancellation or an updater Python handler.
    """
    path = absolute_path(str(request_path))
    require(path.name == REQUEST_NAME, 'CU_INPUT')
    raw = read_file(path, 32768)
    require(digest(raw) == expected_request_sha256, 'CU_BINDING')
    request = validate_request(closed_json(raw, 32768))
    output = path.parent / OUTPUT_NAME
    require(not os.path.lexists(output), 'CU_BOUND')
    _helpers()[0]._ancestors(output.parent)
    output.mkdir()
    receipt = receipt_template(expected_request_sha256, request['include_cu07'])
    context, primary, secondary = None, None, []
    try:
        context = Acceptance(request, raw, output, receipt)
        receipt['stage'] = 'FIXTURES'
        context.execute()
    except BaseException as error:
        primary = error
    finally:
        if context is not None:
            try:
                secondary = context.finalize()
            except BaseException as error:
                secondary.append(error)
        failures = preserve_failure(primary, secondary[:8])
        receipt['cleanup']['secondary_codes'] = failures['secondary']
        if primary is None and not secondary:
            receipt['stage'], receipt['safe_code'], receipt['successful'] = 'FINAL', 'PASS', True
        else:
            receipt['safe_code'] = failures['primary'] or failures['secondary'][0]
        try:
            validate_public_receipt(receipt, require_pass=receipt['successful'])
        except BaseException as error:
            receipt['successful'] = False
            if primary is None:
                receipt['safe_code'] = failure_code(error)
            receipt['cleanup']['secondary_codes'] = (receipt['cleanup']['secondary_codes']
                + [failure_code(error)])[:8]
            validate_public_receipt(receipt)
        write_new(output / 'native-update-actual.json', canonical(receipt), 32768)
    return receipt


if __name__ == '__main__':
    raise SystemExit('QA_CALLABLE_API_ONLY')
