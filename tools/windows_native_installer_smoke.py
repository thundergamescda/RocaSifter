"""Source-only candidate for one future, explicitly scoped Windows native journey.

This module has no import-time Win32/COM/process effects. Its managed entry is
not a grant: an external controller must pin the source, inputs and one-use
scope before invoking it. Installed programs, profiles and links are retained
on every result. No installer API, script engine or shutdown HTTP substitute
is used to perform the user journey.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import hashlib
import html
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import threading
import time
import zipfile


TITLE = 'Stock & Sleeve Setup - Choose workspace'
INSTALLED_TITLE = 'Stock & Sleeve Setup - Installed'
STOP_TITLE = 'Stock & Sleeve'
STOP_CONFIRM = ('Save your card edits and close the Stock & Sleeve window before stopping.\n\n'
                'Stop this installed workspace? Accepted work will finish first.')
STOP_COMPLETE = 'Stock & Sleeve has stopped. Saved receipts and settings are kept.'
STOP_PUBLIC_FAILURE = ('Stock & Sleeve could not confirm that this workspace stopped. Use Quit app inside its window, and wait before updating or moving files.')
FORMAT = 'stock-and-sleeve:native-installer-managed-smoke:v2'
HASH = re.compile(r'[a-f0-9]{64}\Z')
LABEL = re.compile(r'Native QA [a-f0-9]{12}\Z')
HELPER_PINS = {
    'tools/windows_frozen_cli_smoke.py': 'e00aff4d84bf65fae06bb178f706c44a59fc8bfc4a11b6da0cee78414fa9e6e8',
    'tools/windows_cold_restart_smoke.py': 'e9244058ca001392b6f25261f582d9c6f7c6d476da45b5f6bee6354b3f512672',
    'station_windows_shell.py': 'ddf5a4a79e83d7c37dd818c522e91a495f6eb8831cdea3eda1ba6f239502b29d',
    'station_installer.py': '6aec39f920e000b1ac2e694fa5ee4bab3f2e2a6dbace7adb44ef898592fb6bc7',
    'station_desktop.py': '85b6b2bfba62bef0ecb2bb135381999ba8614ea72cc7c30948691ade23241f29',
}
RECORD_KEYS = frozenset(('schema', 'launcher_kind', 'transaction_id', 'tag',
    'workspace_label', 'version', 'build_id', 'program', 'profile', 'port',
    'package_metadata_sha256', 'program_manifest_sha256', 'shortcuts'))
RECEIPT_KEYS = frozenset(('format', 'schema', 'transaction_id', 'successful',
    'stage', 'code', 'build_id', 'initializer', 'rollback', 'profile_path_state',
    'program_path_state', 'update_supported', 'installation_record_sha256'))
FOCUS_KEYS = frozenset(('pid', 'birth', 'image_sha256', 'visible', 'foreground',
                       'focus_owned', 'title', 'class_name', 'button_ids'))
INPUT_KEYS = frozenset(('format', 'control_sha256', 'project_root', 'archive',
    'archive_sha256', 'program_hashes', 'build_id', 'nonce', 'output_directory',
    'environment', 'standard_program_directories', 'chrome_executable',
    'chrome_sha256', 'provider_receipt', 'provider_receipt_sha256'))
TOP_FILES = frozenset(('ProgramSHA256.json', 'EvidenceSHA256.json', 'package.json',
                       'NativeInstall.json', 'READ ME FIRST.txt'))
STAGING_STAGES = frozenset((
    'STAGING_ARCHIVE_PATH', 'STAGING_ARCHIVE_PIN', 'STAGING_ZIP_TABLE',
    'STAGING_PACKAGE_METADATA', 'STAGING_ENTRY_EVIDENCE', 'STAGING_MEMBER_COPY',
    'STAGING_ARCHIVE_BOOKEND', 'STAGING_PROGRAM_VERIFY', 'STAGING_COMPILED_METADATA',
    'STAGING_COMPILED_SOURCE_ROWS', 'STAGING_COMPILED_ROLE_BIND',
    'STAGING_WORKING_DIRECTORY', 'STAGING_PROVIDER_SELECTION',
    'STAGING_WIN32_LIBRARIES', 'STAGING_WIN32_FUNCTIONS', 'STAGING_WIN32_STRUCTURES'))
PUBLIC_STAGES = STAGING_STAGES | frozenset(('INPUT', 'STAGING', 'INSTALLER_WINDOW',
    'PRECONSENT', 'CONSENT_INSTALL', 'INSTALLER_CLOSE', 'SHORTCUT_INSPECTION',
    'DESKTOP_LINK', 'OWNED_BROWSER', 'STOP_LINK', 'COMPLETE', 'CANCELLED', 'ENTRY'))
PRIMARY_CLASSES = frozenset(('NativeInstallerSmokeError', 'FrozenCLISmokeError',
    'InstallerError', 'ColdRestartSmokeError', 'OSError', 'TimeoutExpired',
    'ProcessLookupError', 'AccessDenied', 'NoSuchProcess', 'AttributeError',
    'TypeError', 'KeyError', 'ValueError', 'RuntimeError', 'ImportError',
    'FileNotFoundError', 'PermissionError', 'NotADirectoryError', 'IsADirectoryError',
    'BadZipFile', 'LargeZipFile', 'ArgumentError', 'UnexpectedError'))
COMPLETION_SNAPSHOT_MARKERS = frozenset((
    'STOP_COMPLETE_SNAPSHOT_RETURNED', 'STOP_COMPLETE_SNAPSHOT_NOT_RETURNED'))
COMPLETION_STATIC_BUCKETS = frozenset((
    'STOP_COMPLETE_STATIC_UNREACHED', 'STOP_COMPLETE_STATIC_ZERO',
    'STOP_COMPLETE_STATIC_ONE', 'STOP_COMPLETE_STATIC_MANY'))
COMPLETION_GUARD_LABELS = (
    ('CLOSED_ADVERSE_FOCUS_ROLE_REQUIRED', 'STOP_COMPLETE_GUARD_ADVERSE_ROLE'),
    ('ORIGINAL_WINDOW_PROCESS_REQUIRED', 'STOP_COMPLETE_GUARD_ORIGINAL_PROCESS'),
    ('OWNED_FOCUS_QUERY_REQUIRED', 'STOP_COMPLETE_GUARD_FOCUS_QUERY'),
    ('EXACT_FOREGROUND_FOCUS_OWNER_REQUIRED', 'STOP_COMPLETE_GUARD_FOCUS_OWNER'),
    ('WINDOW_CALLBACK_COMPLETION_REQUIRED', 'STOP_COMPLETE_GUARD_CALLBACK'),
    ('BOUNDED_OWNED_WINDOW_ENUMERATION_REQUIRED', 'STOP_COMPLETE_GUARD_ENUM_BOUND'),
    ('DIALOG_CHILD_OWNER_REQUIRED', 'STOP_COMPLETE_GUARD_CHILD_OWNER'),
    ('OWNED_WINDOW_CLASS_REQUIRED', 'STOP_COMPLETE_GUARD_WINDOW_CLASS'),
    ('OWNED_WINDOW_TEXT_BOUND', 'STOP_COMPLETE_GUARD_TEXT_BOUND'),
    ('OWNED_WINDOW_TEXT_READ_REQUIRED', 'STOP_COMPLETE_GUARD_TEXT_READ'),
    ('EXACT_DIALOG_STATIC_REQUIRED', 'STOP_COMPLETE_GUARD_STATIC'),
    ('FOCUSED_OWNED_IDOK_REQUIRED', 'STOP_COMPLETE_GUARD_FOCUS_BUTTON'),
    ('CLOSED_FOCUS_REQUIRED', 'STOP_COMPLETE_GUARD_FOCUS_SHAPE'),
    ('EXPECTED_OWNER_REQUIRED', 'STOP_COMPLETE_GUARD_EXPECTED_OWNER'),
    ('EXACT_WINDOW_CONTRACT_REQUIRED', 'STOP_COMPLETE_GUARD_WINDOW_CONTRACT'),
    ('FINAL_KEY_OWNER_REQUIRED', 'STOP_COMPLETE_GUARD_FINAL_OWNER'),
)
COMPLETION_EXCEPTION_LABELS = (
    ('FrozenCLISmokeError', 'STOP_COMPLETE_ERROR_FROZEN_CLI'),
    ('InstallerError', 'STOP_COMPLETE_ERROR_INSTALLER'),
    ('ColdRestartSmokeError', 'STOP_COMPLETE_ERROR_COLD'),
    ('OSError', 'STOP_COMPLETE_ERROR_OS'),
    ('TimeoutExpired', 'STOP_COMPLETE_ERROR_TIMEOUT'),
    ('ProcessLookupError', 'STOP_COMPLETE_ERROR_PROCESS_LOOKUP'),
    ('AccessDenied', 'STOP_COMPLETE_ERROR_ACCESS_DENIED'),
    ('NoSuchProcess', 'STOP_COMPLETE_ERROR_NO_SUCH_PROCESS'),
    ('AttributeError', 'STOP_COMPLETE_ERROR_ATTRIBUTE'),
    ('TypeError', 'STOP_COMPLETE_ERROR_TYPE'),
    ('KeyError', 'STOP_COMPLETE_ERROR_KEY'),
    ('ValueError', 'STOP_COMPLETE_ERROR_VALUE'),
    ('RuntimeError', 'STOP_COMPLETE_ERROR_RUNTIME'),
    ('ImportError', 'STOP_COMPLETE_ERROR_IMPORT'),
    ('FileNotFoundError', 'STOP_COMPLETE_ERROR_FILE_NOT_FOUND'),
    ('PermissionError', 'STOP_COMPLETE_ERROR_PERMISSION'),
    ('NotADirectoryError', 'STOP_COMPLETE_ERROR_NOT_DIRECTORY'),
    ('IsADirectoryError', 'STOP_COMPLETE_ERROR_IS_DIRECTORY'),
    ('BadZipFile', 'STOP_COMPLETE_ERROR_BAD_ZIP'),
    ('LargeZipFile', 'STOP_COMPLETE_ERROR_LARGE_ZIP'),
    ('ArgumentError', 'STOP_COMPLETE_ERROR_ARGUMENT'),
    ('UnexpectedError', 'STOP_COMPLETE_ERROR_UNEXPECTED'),
)
COMPLETION_DETAIL_LABELS = frozenset((
    'STOP_COMPLETE_FOLLOWUP_CONFIRM_FAMILY',
    'STOP_COMPLETE_FOLLOWUP_COMPLETE_FAMILY',
    'STOP_COMPLETE_FOLLOWUP_PUBLIC_FAILURE',
    'STOP_COMPLETE_FOLLOWUP_VALID_UNRECOGNIZED_FAMILY',
    'STOP_COMPLETE_NATIVE_ERROR_OPAQUE',
    *(label for unused, label in COMPLETION_GUARD_LABELS),
    *(label for unused, label in COMPLETION_EXCEPTION_LABELS)))
COMPLETION_FOCUS_DIAGNOSTICS = (
    COMPLETION_SNAPSHOT_MARKERS | COMPLETION_DETAIL_LABELS | COMPLETION_STATIC_BUCKETS)
COMPLETION_FAULT_DIAGNOSTICS = COMPLETION_FOCUS_DIAGNOSTICS
# Frozen public presentation corpus; matches never prove origin or readiness.
COMPLETION_PUBLIC_MESSAGES = (
    ("Save your card edits and close the Stock & Sleeve window before stopping.\n\nStop this installed workspace? Accepted work will finish first.", 'STOP_COMPLETE_VALID_MESSAGE_M001_LF'),
    ("Save your card edits and close the Stock & Sleeve window before stopping.\r\n\r\nStop this installed workspace? Accepted work will finish first.", 'STOP_COMPLETE_VALID_MESSAGE_M001_CRLF'),
    ("Stock & Sleeve has stopped. Saved receipts and settings are kept.", 'STOP_COMPLETE_VALID_MESSAGE_M002'),
    ("No background station is running for this installed workspace.", 'STOP_COMPLETE_VALID_MESSAGE_M003'),
    ("Stock & Sleeve could not confirm that this workspace stopped. Use Quit app inside its window, and wait before updating or moving files.", 'STOP_COMPLETE_VALID_MESSAGE_M004'),
    ("Stock & Sleeve could not verify this installation. Use its original download or installed workspace shortcut.", 'STOP_COMPLETE_VALID_MESSAGE_M005'),
    ("Stock & Sleeve could not open this workspace safely. Keep its saved files unchanged and use its installed shortcut or recovery window.", 'STOP_COMPLETE_VALID_MESSAGE_M006'),
    ("Open the setup from the complete extracted download.", 'STOP_COMPLETE_VALID_MESSAGE_M007'),
    ("This download is not a verified native installation package.", 'STOP_COMPLETE_VALID_MESSAGE_M008'),
    ("The program files did not match this download. Extract it again.", 'STOP_COMPLETE_VALID_MESSAGE_M009'),
    ("The package information could not be verified.", 'STOP_COMPLETE_VALID_MESSAGE_M010'),
    ("The Windows installation folders could not be used safely.", 'STOP_COMPLETE_VALID_MESSAGE_M011'),
    ("The installation path is longer than this build supports.", 'STOP_COMPLETE_VALID_MESSAGE_M012'),
    ("This installer creates a separate new workspace. Updates and migration are not available yet.", 'STOP_COMPLETE_VALID_MESSAGE_M013'),
    ("Confirm that you want a separate new workspace before installing.", 'STOP_COMPLETE_VALID_MESSAGE_M014'),
    ("Choose a workspace name without Windows path characters or %.", 'STOP_COMPLETE_VALID_MESSAGE_M015'),
    ("This installation name already exists. Existing work was kept.", 'STOP_COMPLETE_VALID_MESSAGE_M016'),
    ("The program could not be copied. Existing work was kept.", 'STOP_COMPLETE_VALID_MESSAGE_M017'),
    ("An unused local connection could not be reserved. No other app was stopped.", 'STOP_COMPLETE_VALID_MESSAGE_M018'),
    ("The new workspace could not be initialized. Its partial files were kept.", 'STOP_COMPLETE_VALID_MESSAGE_M019'),
    ("New workspace initialization took too long. Its partial files were kept.", 'STOP_COMPLETE_VALID_MESSAGE_M020'),
    ("Initialization did not finish or confirm it stopped. Its files were kept.", 'STOP_COMPLETE_VALID_MESSAGE_M021'),
    ("The installed program did not confirm this exact new workspace.", 'STOP_COMPLETE_VALID_MESSAGE_M022'),
    ("The Windows shortcuts could not be completed.", 'STOP_COMPLETE_VALID_MESSAGE_M023'),
    ("This installation record does not match this program and workspace.", 'STOP_COMPLETE_VALID_MESSAGE_M024'),
    ("This workspace has not been confirmed by setup. Wait for setup to finish before opening the shortcut.", 'STOP_COMPLETE_VALID_MESSAGE_M025'),
    ("Setup reported an incomplete installation. Its files were kept for recovery.", 'STOP_COMPLETE_VALID_MESSAGE_M026'),
    ("Installation could not finish. Existing work was kept.", 'STOP_COMPLETE_VALID_MESSAGE_M027'),
    ("This installation mode requires Windows.", 'STOP_COMPLETE_VALID_MESSAGE_M028'),
    ("Use the complete compiled Windows download to install.", 'STOP_COMPLETE_VALID_MESSAGE_M029'),
    ("Updates aren’t available for this installation yet.", 'STOP_COMPLETE_VALID_MESSAGE_M030'),
    ("This installation is not eligible for this update.", 'STOP_COMPLETE_VALID_MESSAGE_M031'),
    ("The workspace installation could not be identified safely.", 'STOP_COMPLETE_VALID_MESSAGE_M032'),
    ("The workspace update record could not be verified.", 'STOP_COMPLETE_VALID_MESSAGE_M033'),
    ("This workspace is starting or being updated. Try again after it finishes.", 'STOP_COMPLETE_VALID_MESSAGE_M034'),
    ("Open this workspace using its current installed shortcut.", 'STOP_COMPLETE_VALID_MESSAGE_M035'),
    ("The workspace startup permission could not be verified.", 'STOP_COMPLETE_VALID_MESSAGE_M036'),
    ("The original installation record changed. Existing work was kept.", 'STOP_COMPLETE_VALID_MESSAGE_M037'),
    ("The workspace update lock changed. Existing work was kept.", 'STOP_COMPLETE_VALID_MESSAGE_M038'),
    ("Workspace startup has not been confirmed.", 'STOP_COMPLETE_VALID_MESSAGE_M039'),
    ("The selected update information could not be verified.", 'STOP_COMPLETE_VALID_MESSAGE_M040'),
    ("The selected update is not an approved release.", 'STOP_COMPLETE_VALID_MESSAGE_M041'),
    ("The selected update is not compatible with this workspace.", 'STOP_COMPLETE_VALID_MESSAGE_M042'),
    ("The selected update files did not match their approved release.", 'STOP_COMPLETE_VALID_MESSAGE_M043'),
    ("The installation files could not be used safely.", 'STOP_COMPLETE_VALID_MESSAGE_M044'),
    ("That update destination already exists. Existing files were kept.", 'STOP_COMPLETE_VALID_MESSAGE_M045'),
    ("There is not enough free space to prepare this update.", 'STOP_COMPLETE_VALID_MESSAGE_M046'),
    ("The workspace shortcuts changed. Existing files were kept.", 'STOP_COMPLETE_VALID_MESSAGE_M047'),
    ("The running workspace did not confirm a safe stop.", 'STOP_COMPLETE_VALID_MESSAGE_M048'),
    ("The running workspace has not finished stopping.", 'STOP_COMPLETE_VALID_MESSAGE_M049'),
    ("The original workspace process could not be verified.", 'STOP_COMPLETE_VALID_MESSAGE_M050'),
    ("Close this workspace browser before updating. Its ownership must be verified.", 'STOP_COMPLETE_VALID_MESSAGE_M051'),
    ("Close the app, install Google Chrome, then start this workspace again.", 'STOP_COMPLETE_VALID_MESSAGE_M052'),
    ("This update needs recovery before the workspace can start.", 'STOP_COMPLETE_VALID_MESSAGE_M053'),
    ("The update record changed. Review the current workspace state.", 'STOP_COMPLETE_VALID_MESSAGE_M054'),
    ("The update result could not be verified. Existing files were kept.", 'STOP_COMPLETE_VALID_MESSAGE_M055'),
    ("Confirm the update before continuing.", 'STOP_COMPLETE_VALID_MESSAGE_M056'),
    ("This release cannot be rolled back automatically after workspace admission.", 'STOP_COMPLETE_VALID_MESSAGE_M057'),
    ("The update could not finish. Existing work was kept.", 'STOP_COMPLETE_VALID_MESSAGE_M058'),
)
COMPLETION_VALID_MESSAGE_LABELS = frozenset((
    'STOP_COMPLETE_VALID_MESSAGE_UNRECOGNIZED',
    *(label for unused, label in COMPLETION_PUBLIC_MESSAGES)))
COMPLETION_VALID_BUTTON_LABELS = frozenset((
    'STOP_COMPLETE_VALID_BUTTONS_OK_ONLY', 'STOP_COMPLETE_VALID_BUTTONS_OK_CANCEL',
    'STOP_COMPLETE_VALID_BUTTONS_CANCEL_ONLY', 'STOP_COMPLETE_VALID_BUTTONS_EMPTY',
    'STOP_COMPLETE_VALID_BUTTONS_OTHER'))
COMPLETION_VALID_FOCUS_LABELS = frozenset((
    'STOP_COMPLETE_VALID_FOCUS_OK', 'STOP_COMPLETE_VALID_FOCUS_CANCEL',
    'STOP_COMPLETE_VALID_FOCUS_UNAVAILABLE'))
COMPLETION_FOCUS_DIAGNOSTICS = (COMPLETION_FAULT_DIAGNOSTICS
    | COMPLETION_VALID_MESSAGE_LABELS | COMPLETION_VALID_BUTTON_LABELS
    | COMPLETION_VALID_FOCUS_LABELS)
STAGING_METADATA_FORMAT = 'stock-and-sleeve:native-staging-artifact-metadata:v1'
STAGING_METADATA_LIMIT = 2 * 1024 * 1024


class NativeInstallerSmokeError(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def require(value, code):
    if not value:
        raise NativeInstallerSmokeError(code)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _stage(receipt, value):
    # Fixed last-entered regions only; never a failed-conjunct assertion.
    require(type(value) is str and value in STAGING_STAGES, 'CLOSED_STAGING_PHASE_REQUIRED')
    receipt['stage'] = value


def _phase(callback, value):
    require(type(value) is str and value in STAGING_STAGES, 'CLOSED_STAGING_PHASE_REQUIRED')
    if callback is not None:
        callback(value)


def _exception_class(error):
    # Exact objects only: subclasses, name spoofs and unknown types are opaque.
    types = [(NativeInstallerSmokeError, 'NativeInstallerSmokeError'),
        (OSError, 'OSError'), (subprocess.TimeoutExpired, 'TimeoutExpired'),
        (ProcessLookupError, 'ProcessLookupError'), (AttributeError, 'AttributeError'),
        (TypeError, 'TypeError'), (KeyError, 'KeyError'), (ValueError, 'ValueError'),
        (RuntimeError, 'RuntimeError'), (ImportError, 'ImportError'),
        (FileNotFoundError, 'FileNotFoundError'), (PermissionError, 'PermissionError'),
        (NotADirectoryError, 'NotADirectoryError'), (IsADirectoryError, 'IsADirectoryError'),
        (zipfile.BadZipFile, 'BadZipFile'), (zipfile.LargeZipFile, 'LargeZipFile'),
        (ctypes.ArgumentError, 'ArgumentError')]
    # These modules are already imported by the real entry. Do not import a
    # module while processing a failure, and do not trust a type's name/module.
    for module_name, attribute, label in (
            ('tools.windows_frozen_cli_smoke', 'FrozenCLISmokeError', 'FrozenCLISmokeError'),
            ('station_installer', 'InstallerError', 'InstallerError'),
            ('tools.windows_cold_restart_smoke', 'ColdRestartSmokeError', 'ColdRestartSmokeError'),
            ('psutil', 'AccessDenied', 'AccessDenied'), ('psutil', 'NoSuchProcess', 'NoSuchProcess')):
        module = sys.modules.get(module_name)
        candidate = getattr(module, attribute, None) if module is not None else None
        if isinstance(candidate, type):
            types.append((candidate, label))
    actual = type(error)
    # An incoming exception's metaclass must never participate in hashing or
    # equality. Even hostile __hash__/__eq__ implementations stay uncalled.
    for known_class, label in types:
        if actual is known_class:
            return label
    return 'UnexpectedError'


def _number(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def _callback_step(callback, item, state, limit):
    if not state['successful']:
        return False
    if len(state['values']) >= limit:
        state.update(successful=False, error='CALLBACK_BOUND')
        return False
    try:
        state['values'].append(callback(item))
    except BaseException:
        state.update(successful=False, error='CALLBACK_EXCEPTION')
        return False
    return True


def collect_callback(callback, items, limit):
    """Use the same sticky boundary used by the real Win32 enumerator."""
    state = {'successful': True, 'values': [], 'error': None}
    for item in items:
        if not _callback_step(callback, item, state, limit):
            break
    return state


def validate_focus(value, expected_pid, expected_birth, expected_image_sha, dialog=False):
    keys = FOCUS_KEYS | ({'message'} if dialog else set())
    require(type(value) is dict and set(value) == keys, 'CLOSED_FOCUS_REQUIRED')
    require(type(expected_pid) is int and expected_pid > 0 and _number(expected_birth)
        and type(expected_image_sha) is str and HASH.fullmatch(expected_image_sha),
        'EXPECTED_OWNER_REQUIRED')
    require(type(value['pid']) is int and value['pid'] == expected_pid
        and _number(value['birth']) and value['birth'] == expected_birth
        and value['image_sha256'] == expected_image_sha
        and all(value[k] is True for k in ('visible', 'foreground', 'focus_owned')),
        'EXACT_FOREGROUND_FOCUS_OWNER_REQUIRED')
    require((value['title'] == STOP_TITLE if dialog else value['title'] in (TITLE, INSTALLED_TITLE))
        and type(value['class_name']) is str
        and (value['class_name'] == '#32770' if dialog else value['class_name'].startswith('Tk'))
        and type(value['button_ids']) is list
        and all(type(x) is int for x in value['button_ids'])
        and (dialog or value['button_ids'] == []), 'EXACT_WINDOW_CONTRACT_REQUIRED')
    return True


def validate_dialog(value, pid, birth, image_sha, phase):
    require(phase in ('confirm', 'complete'), 'STOP_DIALOG_PHASE_REQUIRED')
    validate_focus(value, pid, birth, image_sha, dialog=True)
    if (phase == 'confirm' and type(value['message']) is str
            and value['message'] == STOP_PUBLIC_FAILURE and value['button_ids'] == [1]):
        raise NativeInstallerSmokeError('STOP_DIALOG_KNOWN_PUBLIC_FAILURE')
    expected_message = STOP_CONFIRM if phase == 'confirm' else STOP_COMPLETE
    message_matches = type(value['message']) is str and value['message'] == expected_message
    buttons_match = (value['button_ids'] == [1, 2] if phase == 'confirm'
        else value['button_ids'] == [1] or value['button_ids'] == [2])
    if not message_matches or not buttons_match:
        if not message_matches and not buttons_match:
            code = 'STOP_DIALOG_MESSAGE_AND_BUTTONS_MISMATCH'
        elif not message_matches:
            code = ('STOP_DIALOG_MESSAGE_CRLF_MISMATCH'
                if type(value['message']) is str and '\n' in expected_message
                and value['message'] == expected_message.replace('\n', '\r\n')
                else 'STOP_DIALOG_MESSAGE_MISMATCH')
        else:
            code = 'STOP_DIALOG_BUTTONS_MISMATCH'
        raise NativeInstallerSmokeError(code)
    return True


def _completion_focus_family(value, pid, birth, image_sha, focus_bucket=None):
    # VALID means returned and DTO-validated for processing only. Neither
    # this corpus nor focus/button buckets establish readiness, old phase/cause,
    # producer identity or post-confirmation reachability of a public fallback.
    validate_focus(value, pid, birth, image_sha, dialog=True)
    require(type(value['message']) is str, 'EXACT_DIALOG_STATIC_REQUIRED')
    message_label = 'STOP_COMPLETE_VALID_MESSAGE_UNRECOGNIZED'
    for text, label in COMPLETION_PUBLIC_MESSAGES:
        if value['message'] == text:
            message_label = label
            break
    buttons = value['button_ids']
    if buttons == [1]:
        button_label = 'STOP_COMPLETE_VALID_BUTTONS_OK_ONLY'
    elif buttons == [1, 2]:
        button_label = 'STOP_COMPLETE_VALID_BUTTONS_OK_CANCEL'
    elif buttons == [2]:
        button_label = 'STOP_COMPLETE_VALID_BUTTONS_CANCEL_ONLY'
    elif buttons == []:
        button_label = 'STOP_COMPLETE_VALID_BUTTONS_EMPTY'
    else:
        button_label = 'STOP_COMPLETE_VALID_BUTTONS_OTHER'
    focus_label = (focus_bucket if type(focus_bucket) is str
        and focus_bucket in COMPLETION_VALID_FOCUS_LABELS
        else 'STOP_COMPLETE_VALID_FOCUS_UNAVAILABLE')
    return message_label, button_label, focus_label


def _completion_focus_error_label(error):
    if type(error) is NativeInstallerSmokeError:
        args = error.args
        if type(args) is tuple and len(args) == 1 and type(args[0]) is str:
            for guard, label in COMPLETION_GUARD_LABELS:
                if args[0] == guard:
                    return label
        return 'STOP_COMPLETE_NATIVE_ERROR_OPAQUE'
    # The existing classifier uses exact type identity, never incoming
    # class hash/equality or arbitrary exception attributes/names/messages.
    try:
        kind = _exception_class(error)
    except BaseException:
        return 'STOP_COMPLETE_ERROR_UNEXPECTED'
    if type(kind) is str:
        for trusted, label in COMPLETION_EXCEPTION_LABELS:
            if kind == trusted:
                return label
    return 'STOP_COMPLETE_ERROR_UNEXPECTED'


def action_keys(action, label=''):
    plans = {
        'WIZARD_PRECONSENT': (('ALT', 'I'),),
        'WIZARD_CONSENT_INSTALL': (('ALT', 'C'), ('ALT', 'I')),
        'WIZARD_CLOSE': (('ALT', 'N'),),
        'STOP_CONFIRM': (('ENTER',),), 'STOP_COMPLETE': (('ENTER',),),
    }
    if action == 'WIZARD_NAME':
        require(type(label) is str and LABEL.fullmatch(label), 'OWNED_WORKSPACE_LABEL_REQUIRED')
        return (('ALT', 'W'), ('CTRL', 'A'), ('TEXT', label))
    require(label == '' and action in plans, 'CLOSED_USER_ACTION_REQUIRED')
    return plans[action]


def validate_initializer_success(value, record_raw, record):
    require(type(value) is dict and set(value) == RECEIPT_KEYS, 'CLOSED_SUCCESS_RECEIPT_REQUIRED')
    child = value.get('initializer')
    require(type(child) is dict and set(child) == {'started', 'pid', 'waited', 'returncode',
        'timed_out', 'terminated'} and child['started'] is True and child['waited'] is True
        and type(child['pid']) is int and child['pid'] > 0
        and type(child['returncode']) is int and child['returncode'] == 0
        and child['timed_out'] is False and child['terminated'] is False,
        'GENUINE_INITIALIZER_SOURCE_ATTESTED_WAIT_ZERO_REQUIRED')
    require(value['format'] == 'stock-and-sleeve.native-install-receipt.v1'
        and type(value['schema']) is int and value['schema'] == 1
        and value['successful'] is True and value['stage'] == 'COMPLETE' and value['code'] is None
        and value['transaction_id'] == record['transaction_id'] and value['build_id'] == record['build_id']
        and value['installation_record_sha256'] == digest(record_raw)
        and value['profile_path_state'] == 'normal-directory'
        and value['program_path_state'] == 'normal-directory' and value['update_supported'] is False,
        'ACTUAL_COMMITTED_INSTALL_RECEIPT_REQUIRED')
    rollback = value['rollback']
    require(type(rollback) is dict and set(rollback) == {'attempted', 'complete', 'retained_owned_entries'}
        and rollback['attempted'] is False and rollback['complete'] is True
        and type(rollback['retained_owned_entries']) is int and rollback['retained_owned_entries'] == 0,
        'NO_ROLLBACK_SUCCESS_REQUIRED')
    return value


def _link_path(folders, label, location, mode):
    return getattr(folders, location) / (('Stop ' if mode == 'stop' else '')
                                       + STOP_TITLE + ' - ' + label + '.lnk')


def validate_record(value, folders, metadata, workspace_label, manifest_sha):
    require(type(value) is dict and set(value) == RECORD_KEYS, 'CLOSED_NATIVE_RECORD_REQUIRED')
    require(type(value['schema']) is int and value['schema'] == 2
        and value['launcher_kind'] == 'direct-exe-v2'
        and type(value['transaction_id']) is str and re.fullmatch('[a-f0-9]{32}', value['transaction_id'])
        and value['version'] == metadata['version'] and value['build_id'] == metadata['build_id']
        and value['tag'] == value['version'] + '-' + value['transaction_id'][:12]
        and value['workspace_label'] == workspace_label and LABEL.fullmatch(workspace_label)
        and value['program_manifest_sha256'] == manifest_sha
        and type(value['package_metadata_sha256']) is str and HASH.fullmatch(value['package_metadata_sha256'])
        and type(value['port']) is int and 1024 <= value['port'] <= 65535 and value['port'] not in (8765, 8876),
        'NATIVE_RECORD_IDENTITY_REQUIRED')
    local = folders.local_app_data
    require(value['profile'] == str(local / 'StockAndSleeve' / 'Profiles' / value['tag'])
        and value['program'] == str(local / 'Programs' / 'StockAndSleeve' / value['tag']
                                   / 'StockAndSleeve' / 'StockAndSleeve.exe'),
        'FRESH_INSTALLED_PATH_BINDING_REQUIRED')
    links = value['shortcuts']
    require(type(links) is list and len(links) == 4, 'FOUR_NATIVE_LINKS_REQUIRED')
    pairs = set()
    for link in links:
        require(type(link) is dict and set(link) == {'location', 'mode', 'path'}
            and link['location'] in ('desktop', 'programs') and link['mode'] in ('start', 'stop'),
            'CLOSED_NATIVE_LINK_BINDING_REQUIRED')
        pair = (link['location'], link['mode'])
        require(pair not in pairs and link['path'] == str(_link_path(folders, workspace_label, *pair)),
                'EXACT_FRESH_NATIVE_LINK_PATH_REQUIRED')
        pairs.add(pair)
    require(len(pairs) == 4, 'FOUR_DISTINCT_NATIVE_LINKS_REQUIRED')
    return value


def validate_shortcut(value, record, folders, location, mode):
    from station_windows_shell import quote_arguments
    require(location in ('desktop', 'programs') and mode in ('start', 'stop'), 'NATIVE_LINK_ROLE_REQUIRED')
    require(type(value) is dict and set(value) == {'target', 'arguments', 'working_directory',
        'icon_path', 'icon_index', 'description', 'show_command'}, 'CLOSED_SHORTCUT_INFO_REQUIRED')
    exe = Path(record['program'])
    args = ['--installed-record', str(Path(record['profile']) / 'native-install.json')]
    if mode == 'stop':
        args.append('--stop')
    require(str(value['target']) == str(exe) and value['arguments'] == quote_arguments(args)
        and str(value['working_directory']) == str(exe.parent) and str(value['icon_path']) == str(exe)
        and type(value['icon_index']) is int and value['icon_index'] == 0
        and type(value['show_command']) is int and value['show_command'] == 1
        and value['description'] == 'Stock & Sleeve workspace - ' + record['workspace_label']
            + (' (stop)' if mode == 'stop' else ''), 'GENUINE_DIRECT_EXE_SHORTCUT_REQUIRED')
    require(any(x == {'location': location, 'mode': mode, 'path': str(_link_path(
        folders, record['workspace_label'], location, mode))} for x in record['shortcuts']),
        'SHORTCUT_RECORD_JOIN_REQUIRED')
    return True


class _Win32:
    """Lazy fixed Windows API role. No global process/window title export."""
    def __init__(self, ps, provision, cold, phase=None):
        self.ps, self.provision, self.cold = ps, provision, cold
        _phase(phase, 'STAGING_WIN32_LIBRARIES')
        self.user = ctypes.WinDLL('user32', use_last_error=True, winmode=0x800)
        self.kernel = ctypes.WinDLL('kernel32', use_last_error=True, winmode=0x800)
        self.shell = ctypes.WinDLL('shell32', use_last_error=True, winmode=0x800)
        _phase(phase, 'STAGING_WIN32_FUNCTIONS')
        self.callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        for name, args, result in (
            ('EnumWindows', [self.callback_type, wintypes.LPARAM], wintypes.BOOL),
            ('EnumChildWindows', [wintypes.HWND, self.callback_type, wintypes.LPARAM], wintypes.BOOL),
            ('GetWindowThreadProcessId', [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)], wintypes.DWORD),
            ('IsWindowVisible', [wintypes.HWND], wintypes.BOOL),
            ('GetWindowTextLengthW', [wintypes.HWND], ctypes.c_int),
            ('GetWindowTextW', [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int], ctypes.c_int),
            ('GetClassNameW', [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int], ctypes.c_int),
            ('GetForegroundWindow', [], wintypes.HWND),
            ('SetForegroundWindow', [wintypes.HWND], wintypes.BOOL),
            ('IsChild', [wintypes.HWND, wintypes.HWND], wintypes.BOOL),
            ('GetDlgCtrlID', [wintypes.HWND], ctypes.c_int),
        ):
            function = getattr(self.user, name)
            function.argtypes, function.restype = args, result
        self.kernel.GetProcessId.argtypes = [wintypes.HANDLE]
        self.kernel.GetProcessId.restype = wintypes.DWORD
        self.kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        self.kernel.OpenProcess.restype = wintypes.HANDLE
        self.kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        self.kernel.WaitForSingleObject.restype = wintypes.DWORD
        self.kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        self.kernel.GetExitCodeProcess.restype = wintypes.BOOL
        self.kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        self.kernel.CloseHandle.restype = wintypes.BOOL
        _phase(phase, 'STAGING_WIN32_STRUCTURES')
        class GUI(ctypes.Structure):
            _fields_ = [('cbSize', wintypes.DWORD), ('flags', wintypes.DWORD),
                ('hwndActive', wintypes.HWND), ('hwndFocus', wintypes.HWND),
                ('hwndCapture', wintypes.HWND), ('hwndMenuOwner', wintypes.HWND),
                ('hwndMoveSize', wintypes.HWND), ('hwndCaret', wintypes.HWND), ('rcCaret', wintypes.RECT)]
        self.gui_type = GUI
        self.user.GetGUIThreadInfo.argtypes = [wintypes.DWORD, ctypes.POINTER(GUI)]
        self.user.GetGUIThreadInfo.restype = wintypes.BOOL
        class KEY(ctypes.Structure):
            _fields_ = [('wVk', wintypes.WORD), ('wScan', wintypes.WORD),
                ('dwFlags', wintypes.DWORD), ('time', wintypes.DWORD), ('dwExtraInfo', ctypes.c_size_t)]
        class MOUSE(ctypes.Structure):
            _fields_ = [('dx', wintypes.LONG), ('dy', wintypes.LONG), ('mouseData', wintypes.DWORD),
                ('dwFlags', wintypes.DWORD), ('time', wintypes.DWORD), ('dwExtraInfo', ctypes.c_size_t)]
        class HARDWARE(ctypes.Structure):
            _fields_ = [('uMsg', wintypes.DWORD), ('wParamL', wintypes.WORD), ('wParamH', wintypes.WORD)]
        class UNION(ctypes.Union):
            _fields_ = [('ki', KEY), ('mi', MOUSE), ('hi', HARDWARE)]
        class INPUT(ctypes.Structure):
            _anonymous_ = ('u',)
            _fields_ = [('type', wintypes.DWORD), ('u', UNION)]
        self.key_type, self.input_type = KEY, INPUT
        self.user.SendInput.argtypes = [wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int]
        self.user.SendInput.restype = wintypes.UINT
        require(ctypes.sizeof(INPUT) == 40, 'WINDOWS_X64_INPUT_ABI_REQUIRED')
        self.input_events = 0
        self.confirmation_navigation_requested = False
        self.confirmation_navigation_completed = False
        self.confirmation_navigation_events = 0
        self._completion_focus_secondary = None

    def _pid(self, hwnd):
        pid = wintypes.DWORD()
        thread = self.user.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        return pid.value, thread

    def _text(self, hwnd, bound=2048):
        count = self.user.GetWindowTextLengthW(hwnd)
        require(0 <= count <= bound, 'OWNED_WINDOW_TEXT_BOUND')
        value = ctypes.create_unicode_buffer(count + 1)
        require(self.user.GetWindowTextW(hwnd, value, count + 1) == count,
                'OWNED_WINDOW_TEXT_READ_REQUIRED')
        return value.value

    def _class(self, hwnd):
        value = ctypes.create_unicode_buffer(128)
        count = self.user.GetClassNameW(hwnd, value, len(value))
        require(0 < count < len(value) - 1, 'OWNED_WINDOW_CLASS_REQUIRED')
        return value.value

    def _enum(self, parent=None):
        state = {'successful': True, 'values': [], 'error': None}
        @self.callback_type
        def callback(hwnd, unused):
            return _callback_step(lambda value: value, hwnd, state, 128 if parent else 512)
        ok = (self.user.EnumWindows(callback, 0) if parent is None
              else self.user.EnumChildWindows(parent, callback, 0))
        # EnumChildWindows has no documented success return; sticky callback
        # state is authoritative there. EnumWindows false is adverse.
        require(state['successful'] and (parent is not None or ok), 'WINDOW_CALLBACK_COMPLETION_REQUIRED')
        return state['values']

    def find(self, pid, birth, exe, title, *, dialog=False, timeout=30):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            require(self.cold._same(self.ps, pid, birth, exe), 'ORIGINAL_WINDOW_PROCESS_REQUIRED')
            found = []
            for hwnd in self._enum():
                # Do not read any unrelated window title or child contents.
                if self._pid(hwnd)[0] != pid or not self.user.IsWindowVisible(hwnd):
                    continue
                if self._text(hwnd, 256) == title and (not dialog or self._class(hwnd) == '#32770'):
                    found.append(hwnd)
            require(len(found) <= 1, 'UNIQUE_OWNED_WINDOW_REQUIRED')
            if found:
                return found[0]
            time.sleep(.1)
        raise NativeInstallerSmokeError('OWNED_WINDOW_DEADLINE')

    def _wait_dialog_focus(self, hwnd, pid, birth, exe, *, allow_confirm_cancel=False,
            allow_complete_ack=False):
        # Observation only: at most the ONE original foreground request was
        # made before this pass. Post-navigation rejoin never activates again.
        require(type(allow_confirm_cancel) is bool and type(allow_complete_ack) is bool
            and not (allow_confirm_cancel and allow_complete_ack),
            'CLOSED_CONFIRM_FOCUS_ROLE_REQUIRED')
        deadline = time.monotonic() + 2
        for sample in range(21):
            require(self.cold._same(self.ps, pid, birth, exe)
                and self._pid(hwnd)[0] == pid, 'ORIGINAL_WINDOW_PROCESS_REQUIRED')
            require(self._text(hwnd, 256) == STOP_TITLE and self._class(hwnd) == '#32770',
                    'EXACT_WINDOW_CONTRACT_REQUIRED')
            owner, thread = self._pid(hwnd)
            require(owner == pid and type(thread) is int and thread > 0,
                    'ORIGINAL_WINDOW_PROCESS_REQUIRED')
            gui = self.gui_type()
            gui.cbSize = ctypes.sizeof(gui)
            require(self.user.GetGUIThreadInfo(thread, ctypes.byref(gui)), 'OWNED_FOCUS_QUERY_REQUIRED')
            focus = gui.hwndFocus
            ready = False
            if not self.user.IsWindowVisible(hwnd):
                code = 'STOP_DIALOG_NOT_VISIBLE'
            elif self.user.GetForegroundWindow() != hwnd:
                code = 'STOP_DIALOG_NOT_FOREGROUND'
            elif not focus:
                code = 'STOP_DIALOG_FOCUS_NULL'
            elif not (self._pid(focus)[0] == pid
                      and (focus == hwnd or self.user.IsChild(hwnd, focus))):
                code = 'STOP_DIALOG_FOCUS_UNOWNED'
            elif self._class(focus) != 'Button':
                code = 'STOP_DIALOG_FOCUS_NONBUTTON'
            else:
                button = self.user.GetDlgCtrlID(focus)
                if button == 1 or button == 2 and (allow_confirm_cancel or allow_complete_ack):
                    ready = True
                    code = 'STOP_DIALOG_READY_DEADLINE'
                elif button == 2:
                    code = 'STOP_DIALOG_FOCUS_CANCEL'
                else:
                    code = 'STOP_DIALOG_FOCUS_OTHER_BUTTON'
            now = time.monotonic()
            if ready and now <= deadline:
                return
            if sample == 20 or now >= deadline:
                raise NativeInstallerSmokeError(code)
            time.sleep(.1)


    def focus(self, hwnd, pid, birth, exe, image_sha, *, dialog=False,
            confirmation_choice=False, activate=True, expected_phase=None):
        require(type(confirmation_choice) is bool and type(activate) is bool
            and (not confirmation_choice or dialog)
            and (expected_phase is None or type(expected_phase) is str
                and expected_phase == 'complete' and dialog and not confirmation_choice),
            'CLOSED_CONFIRM_FOCUS_ROLE_REQUIRED')
        if expected_phase == 'complete':
            self._completion_focus_secondary = None
        require(self.cold._same(self.ps, pid, birth, exe) and self._pid(hwnd)[0] == pid,
                'ORIGINAL_WINDOW_PROCESS_REQUIRED')
        require(digest(self.provision._read(exe, 512 * 1024 * 1024)) == image_sha,
                'WINDOW_IMAGE_BOOKEND_REQUIRED')
        if activate and self.user.GetForegroundWindow() != hwnd:
            require(self.user.SetForegroundWindow(hwnd), 'SET_OWNED_FOREGROUND_REQUIRED')
        if dialog:
            try:
                self._wait_dialog_focus(hwnd, pid, birth, exe,
                    allow_confirm_cancel=confirmation_choice,
                    allow_complete_ack=expected_phase == 'complete')
            except BaseException as error:
                args = error.args if type(error) is NativeInstallerSmokeError else ()
                if (expected_phase == 'complete' and type(error) is NativeInstallerSmokeError
                        and type(args) is tuple and len(args) == 1
                        and type(args[0]) is str and args[0] == 'STOP_DIALOG_FOCUS_CANCEL'):
                    returned = False
                    self._completion_static_bucket = 'STOP_COMPLETE_STATIC_UNREACHED'
                    self._completion_focus_bucket = 'STOP_COMPLETE_VALID_FOCUS_UNAVAILABLE'
                    try:
                        value = self._focus_snapshot(hwnd, pid, birth, exe, image_sha,
                            dialog=True, adverse_cancel=True)
                        returned = True
                        labels = _completion_focus_family(value, pid, birth, image_sha,
                            self.__dict__.get('_completion_focus_bucket'))
                    except BaseException as diagnostic_error:
                        detail = _completion_focus_error_label(diagnostic_error)
                        bucket = self.__dict__.get('_completion_static_bucket')
                        if type(bucket) is not str or bucket not in COMPLETION_STATIC_BUCKETS:
                            bucket = 'STOP_COMPLETE_STATIC_UNREACHED'
                        marker = ('STOP_COMPLETE_SNAPSHOT_RETURNED' if returned
                            else 'STOP_COMPLETE_SNAPSHOT_NOT_RETURNED')
                        labels = (marker, detail, bucket)
                    self._completion_focus_secondary = (error, labels)
                raise
        return self._focus_snapshot(hwnd, pid, birth, exe, image_sha,
            dialog=dialog, confirmation_choice=confirmation_choice,
            completion_choice=expected_phase == 'complete')


    def _focus_snapshot(self, hwnd, pid, birth, exe, image_sha, *, dialog=False,
            confirmation_choice=False, adverse_cancel=False, completion_choice=False):
        if adverse_cancel is True:
            self._completion_static_bucket = 'STOP_COMPLETE_STATIC_UNREACHED'
            self._completion_focus_bucket = 'STOP_COMPLETE_VALID_FOCUS_UNAVAILABLE'
        require(type(adverse_cancel) is bool and type(completion_choice) is bool
            and (not adverse_cancel or dialog and not confirmation_choice and not completion_choice)
            and (not completion_choice or dialog and not confirmation_choice and not adverse_cancel),
            'CLOSED_ADVERSE_FOCUS_ROLE_REQUIRED')
        owner, thread = self._pid(hwnd)
        require(owner == pid and type(thread) is int and thread > 0,
                'ORIGINAL_WINDOW_PROCESS_REQUIRED')
        gui = self.gui_type()
        gui.cbSize = ctypes.sizeof(gui)
        require(self.user.GetGUIThreadInfo(thread, ctypes.byref(gui)), 'OWNED_FOCUS_QUERY_REQUIRED')
        focus = gui.hwndFocus
        focused = bool(focus and self._pid(focus)[0] == pid
                       and (focus == hwnd or self.user.IsChild(hwnd, focus)))
        if dialog:
            require(focused, 'EXACT_FOREGROUND_FOCUS_OWNER_REQUIRED')
        children = self._enum(hwnd) if dialog else []
        if adverse_cancel:
            require(type(children) is list and len(children) <= 128, 'BOUNDED_OWNED_WINDOW_ENUMERATION_REQUIRED')
        buttons, messages, button_handles = [], [], []
        for child in children:
            require(self._pid(child)[0] == pid, 'DIALOG_CHILD_OWNER_REQUIRED')
            kind = self._class(child)
            if kind == 'Button':
                buttons.append(self.user.GetDlgCtrlID(child))
                button_handles.append(child)
            elif kind == 'Static':
                text = self._text(child)
                if text:
                    messages.append(text)
        if adverse_cancel:
            self._completion_static_bucket = ('STOP_COMPLETE_STATIC_ZERO' if not messages
                else 'STOP_COMPLETE_STATIC_ONE' if len(messages) == 1
                else 'STOP_COMPLETE_STATIC_MANY')
        if completion_choice:
            require(len(buttons) == 1 and type(buttons[0]) is int,
                    'EXACT_COMPLETION_SOLE_BUTTON_FOCUS_REQUIRED')
        value = {'pid': owner, 'birth': birth, 'image_sha256': image_sha,
            'visible': bool(self.user.IsWindowVisible(hwnd)),
            'foreground': self.user.GetForegroundWindow() == hwnd, 'focus_owned': focused,
            'title': self._text(hwnd, 256), 'class_name': self._class(hwnd),
            'button_ids': sorted(buttons)}
        button = None
        if dialog:
            require(len(messages) == 1, 'EXACT_DIALOG_STATIC_REQUIRED')
            require(self._class(focus) == 'Button', 'FOCUSED_OWNED_IDOK_REQUIRED')
            button = self.user.GetDlgCtrlID(focus)
            if adverse_cancel:
                require(type(button) is int, 'FOCUSED_OWNED_IDOK_REQUIRED')
            if completion_choice:
                # Candidate readiness is not acceptance. Join the focused HWND
                # and its already read ID to the sole SAME-enumeration Button.
                require(type(button) is int and button in (1, 2)
                    and len(button_handles) == 1 and type(focus) is int
                    and type(button_handles[0]) is int and focus == button_handles[0]
                    and button == buttons[0], 'EXACT_COMPLETION_SOLE_BUTTON_FOCUS_REQUIRED')
            require(button in ((1, 2) if confirmation_choice or adverse_cancel or completion_choice else (1,)),
                    'FOCUSED_OWNED_IDOK_REQUIRED')
            if adverse_cancel:
                self._completion_focus_bucket = ('STOP_COMPLETE_VALID_FOCUS_OK' if button == 1
                    else 'STOP_COMPLETE_VALID_FOCUS_CANCEL')
            value['message'] = messages[0]
            if adverse_cancel or completion_choice:
                require(type(value['message']) is str, 'EXACT_DIALOG_STATIC_REQUIRED')
        validate_focus(value, pid, birth, image_sha, dialog=dialog)
        if confirmation_choice:
            # ID2 is eligible for the sole navigation only under the complete
            # original confirmation contract, never a title/focus-only match.
            validate_dialog(value, pid, birth, image_sha, 'confirm')
        require(self.cold._same(self.ps, pid, birth, exe), 'FINAL_KEY_OWNER_REQUIRED')
        return (value, button) if confirmation_choice else value


    def _publish_completion_focus_diagnostic(self, receipt, primary):
        value = self.__dict__.pop('_completion_focus_secondary', None)
        self.__dict__.pop('_completion_static_bucket', None)
        self.__dict__.pop('_completion_focus_bucket', None)
        if (type(value) is tuple and len(value) == 2
                and value[0] is primary and type(primary) is NativeInstallerSmokeError
                and type(value[1]) is tuple and len(value[1]) == 3
                and all(type(label) is str and label in COMPLETION_FOCUS_DIAGNOSTICS
                        for label in value[1])
                and type(receipt) is dict and type(receipt.get('secondary_codes')) is list):
            labels = value[1]
            fault_mode = (labels[0] in COMPLETION_SNAPSHOT_MARKERS
                and labels[1] in COMPLETION_DETAIL_LABELS
                and labels[2] in COMPLETION_STATIC_BUCKETS)
            valid_mode = (labels[0] in COMPLETION_VALID_MESSAGE_LABELS
                and labels[1] in COMPLETION_VALID_BUTTON_LABELS
                and labels[2] in COMPLETION_VALID_FOCUS_LABELS)
            if not (fault_mode or valid_mode):
                return
            # Validate one WHOLE mode before publishing its bounded prefix.
            # A clipped prefix does not establish diagnostic completeness.
            for label in labels:
                _failure(receipt, NativeInstallerSmokeError(label), secondary=True)


    def send(self, hwnd, pid, birth, exe, image_sha, token, *, phase=None):
        if phase is not None:
            require(token == ('ENTER',) and phase in ('confirm', 'complete'),
                    'CLOSED_KEY_TOKEN_REQUIRED')
        if phase == 'confirm':
            snapshot, focused_button = self.focus(hwnd, pid, birth, exe, image_sha,
                dialog=True, confirmation_choice=True)
        else:
            snapshot = self.focus(hwnd, pid, birth, exe, image_sha,
                dialog=phase is not None, expected_phase=phase)
            focused_button = None
        if phase is not None:
            validate_dialog(snapshot, pid, birth, image_sha, phase)

        def insert(selected, *, navigation=False):
            items = []
            def key(vk, scan=0, flags=0):
                item = self.input_type()
                item.type = 1
                item.ki = self.key_type(vk, scan, flags, 0, 0)
                items.append(item)
            if navigation:
                require(phase == 'confirm' and focused_button == 2
                    and selected == ('SHIFT_TAB',) and not self.confirmation_navigation_requested,
                    'SINGLE_CONFIRM_NAVIGATION_REQUIRED')
                key(0x10); key(0x09); key(0x09, flags=2); key(0x10, flags=2)
            elif selected[0] in ('ALT', 'CTRL'):
                modifier = 0x12 if selected[0] == 'ALT' else 0x11
                key(modifier); key(ord(selected[1])); key(ord(selected[1]), flags=2); key(modifier, flags=2)
            elif selected[0] == 'TEXT':
                require(LABEL.fullmatch(selected[1]), 'OWNED_WORKSPACE_LABEL_REQUIRED')
                raw = selected[1].encode('utf-16-le')
                for offset in range(0, len(raw), 2):
                    unit = int.from_bytes(raw[offset:offset + 2], 'little')
                    key(0, unit, 4); key(0, unit, 4 | 2)
            else:
                require(selected == ('ENTER',) and phase in ('confirm', 'complete'),
                        'CLOSED_KEY_TOKEN_REQUIRED')
                key(0x0D); key(0x0D, flags=2)
            require(items and self.input_events + len(items) <= 128, 'SENDINPUT_EVENT_BOUND')
            array = (self.input_type * len(items))(*items)
            require(self.user.GetForegroundWindow() == hwnd
                and self.cold._same(self.ps, pid, birth, exe), 'IMMEDIATE_KEY_OWNER_REQUIRED')
            if navigation:
                # A throwing API leaves a truthful unknown insertion count.
                # Completed means four accepted events, not a focus transition.
                self.confirmation_navigation_requested = True
                self.confirmation_navigation_events = None
            sent = self.user.SendInput(len(items), array, ctypes.sizeof(self.input_type))
            if navigation:
                self.confirmation_navigation_events = int(sent)
                self.confirmation_navigation_completed = sent == 4
            self.input_events += int(sent)
            require(sent == len(items), 'ORIGINAL_SENDINPUT_COMPLETE_REQUIRED')
            time.sleep(.15)

        if phase == 'confirm' and focused_button == 2:
            insert(('SHIFT_TAB',), navigation=True)
            # No extra SetForeground request. The observed transition must
            # independently reach IDOK under every original full dialog gate.
            snapshot = self.focus(hwnd, pid, birth, exe, image_sha, dialog=True, activate=False)
            validate_dialog(snapshot, pid, birth, image_sha, 'confirm')
        insert(token)


    def action(self, hwnd, pid, birth, exe, image_sha, action, label=''):
        for token in action_keys(action, label):
            require(self._text(hwnd, 256) == (INSTALLED_TITLE if action == 'WIZARD_CLOSE' else TITLE),
                    'EXACT_USER_ACTION_PHASE_REQUIRED')
            self.send(hwnd, pid, birth, exe, image_sha, token)

    def shell_open(self, link, directory):
        class EXECUTE(ctypes.Structure):
            _fields_ = [('cbSize', wintypes.DWORD), ('fMask', wintypes.ULONG),
                ('hwnd', wintypes.HWND), ('lpVerb', wintypes.LPCWSTR), ('lpFile', wintypes.LPCWSTR),
                ('lpParameters', wintypes.LPCWSTR), ('lpDirectory', wintypes.LPCWSTR),
                ('nShow', ctypes.c_int), ('hInstApp', wintypes.HINSTANCE), ('lpIDList', ctypes.c_void_p),
                ('lpClass', wintypes.LPCWSTR), ('hkeyClass', wintypes.HKEY), ('dwHotKey', wintypes.DWORD),
                ('hIcon', wintypes.HANDLE), ('hProcess', wintypes.HANDLE)]
        self.shell.ShellExecuteExW.argtypes = [ctypes.POINTER(EXECUTE)]
        self.shell.ShellExecuteExW.restype = wintypes.BOOL
        item = EXECUTE()
        item.cbSize, item.fMask = ctypes.sizeof(item), 0x40 | 0x100 | 0x400
        item.lpVerb, item.lpFile = 'open', str(link)
        item.lpDirectory, item.nShow = str(directory), 1
        require(self.shell.ShellExecuteExW(ctypes.byref(item)), 'GENUINE_NATIVE_LINK_OPEN_REQUIRED')
        return item.hProcess

    def process_handle(self, pid, birth, exe, registered):
        require(self.cold._same(self.ps, pid, birth, exe), 'OBSERVED_PROCESS_OWNER_REQUIRED')
        handle = self.kernel.OpenProcess(0x00100000 | 0x1000, False, pid)
        require(handle, 'OBSERVED_KERNEL_HANDLE_REQUIRED')
        # Register the genuine handle before any observer can fail/raise.
        # Its identity is not accepted until the following rejoin succeeds.
        registered.append(handle)
        require(self.cold._same(self.ps, pid, birth, exe), 'OBSERVED_KERNEL_HANDLE_REQUIRED')
        return handle

    def wait_zero(self, handle, timeout):
        require(handle and self.kernel.WaitForSingleObject(handle, int(timeout * 1000)) == 0,
                'ORIGINAL_KERNEL_WAIT_REQUIRED')
        code = wintypes.DWORD()
        require(self.kernel.GetExitCodeProcess(handle, ctypes.byref(code)) and code.value == 0,
                'ORIGINAL_KERNEL_EXIT_ZERO_REQUIRED')
        return 0

    def close_handle(self, handle):
        if handle:
            require(self.kernel.CloseHandle(handle), 'OWNED_KERNEL_HANDLE_CLOSE_REQUIRED')


def _poll(predicate, timeout, code):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(.1)
    raise NativeInstallerSmokeError(code)


def _paths_absent(paths):
    return all(not os.path.lexists(path) for path in paths)


def _extract(archive, expected_sha, expected_hashes, build_id, target, provision, installer, phase=None):
    _phase(phase, 'STAGING_ARCHIVE_PATH')
    require(not os.path.lexists(target), 'FRESH_CONTROL_STAGING_REQUIRED')
    provision._ancestors(target.parent)
    _phase(phase, 'STAGING_ARCHIVE_PIN')
    require(digest(provision._read(archive, 2 * 1024 * 1024 * 1024)) == expected_sha,
            'NATIVE_ARCHIVE_PIN_REQUIRED')
    with zipfile.ZipFile(archive) as package:
        _phase(phase, 'STAGING_ZIP_TABLE')
        infos = package.infolist()
        require(1 <= len(infos) <= 8192 and len({x.filename.casefold() for x in infos}) == len(infos)
            and all(not x.is_dir() and not x.flag_bits & 1
                and stat.S_IFMT(x.external_attr >> 16) in (0, stat.S_IFREG)
                and 0 <= x.file_size <= 512 * 1024 * 1024 for x in infos)
            and sum(x.file_size for x in infos) <= 2 * 1024 * 1024 * 1024, 'BOUNDED_NATIVE_ARCHIVE_REQUIRED')
        sizes = {x.filename: x.file_size for x in infos}
        require(sizes.get('package.json', 4097) <= 4096 and sizes.get('NativeInstall.json', 4097) <= 4096
            and sizes.get('ProgramSHA256.json', 2 * 1024 * 1024 + 1) <= 2 * 1024 * 1024
            and sizes.get('EvidenceSHA256.json', 2 * 1024 * 1024 + 1) <= 2 * 1024 * 1024
            and sizes.get('READ ME FIRST.txt', 1024 * 1024 + 1) <= 1024 * 1024,
            'NATIVE_METADATA_PRE_READ_BOUNDS_REQUIRED')
        _phase(phase, 'STAGING_PACKAGE_METADATA')
        manifest_raw = package.read('ProgramSHA256.json')
        hashes = installer._manifest(manifest_raw)
        metadata_raw = package.read('package.json')
        metadata = installer._package(metadata_raw)
        require(hashes == expected_hashes and metadata['schema'] == 2 and metadata['kind'] == 'shared-native'
            and metadata['build_id'] == build_id, 'NATIVE_PACKAGE_INPUT_BINDING_REQUIRED')
        _phase(phase, 'STAGING_ENTRY_EVIDENCE')
        installer._entry(package.read('NativeInstall.json'), metadata, manifest_raw)
        evidence = provision._json(package.read('EvidenceSHA256.json'))
        require(type(evidence) is dict and len(evidence) <= 128, 'BOUNDED_NATIVE_EVIDENCE_REQUIRED')
        expected = set(TOP_FILES) | {'StockAndSleeve/' + name for name in hashes}
        for name, hashed in evidence.items():
            installer._relative(name, payload=False)
            require(type(hashed) is str and HASH.fullmatch(hashed), 'EVIDENCE_HASH_REQUIRED')
            expected.add('Test results/' + name)
        require({x.filename for x in infos} == expected, 'CLOSED_NATIVE_ARCHIVE_FILES_REQUIRED')
        _phase(phase, 'STAGING_MEMBER_COPY')
        for info in infos:
            name = info.filename
            require('\\' not in name and '%' not in name and ':' not in name
                and not PurePosixPath(name).is_absolute() and all(x not in ('', '.', '..') for x in name.split('/')),
                'SAFE_NATIVE_ARCHIVE_MEMBER_REQUIRED')
            raw = package.read(info)
            if name.startswith('StockAndSleeve/'):
                require(digest(raw) == hashes[name.removeprefix('StockAndSleeve/')], 'PROGRAM_ARCHIVE_HASH_REQUIRED')
            elif name.startswith('Test results/'):
                require(digest(raw) == evidence[name.removeprefix('Test results/')], 'EVIDENCE_ARCHIVE_HASH_REQUIRED')
            destination = target.joinpath(*name.split('/'))
            destination.parent.mkdir(parents=True, exist_ok=True)
            with destination.open('xb') as stream:
                stream.write(raw); stream.flush(); os.fsync(stream.fileno())
            require(provision._read(destination, 512 * 1024 * 1024) == raw, 'STAGED_NATIVE_READBACK_REQUIRED')
    _phase(phase, 'STAGING_ARCHIVE_BOOKEND')
    require(digest(provision._read(archive, 2 * 1024 * 1024 * 1024)) == expected_sha,
            'NATIVE_ARCHIVE_BOOKEND_REQUIRED')
    _phase(phase, 'STAGING_PROGRAM_VERIFY')
    installer._verify_program(target / 'StockAndSleeve', hashes, build_id)
    return metadata, metadata_raw, manifest_raw


def _compiled_source_binding(stage, project, build_id, provision, installer, phase=None):
    _phase(phase, 'STAGING_COMPILED_METADATA')
    build = provision._json(provision._read(stage / 'StockAndSleeve/_internal/desktop_build.json', 2 * 1024 * 1024))
    inputs = build.get('input_sha256')
    require(build.get('native_installer_protocol') == 'stock-and-sleeve.native-install-entry.v1'
        and build.get('build_id') == build_id and type(inputs) is dict and 1 <= len(inputs) <= 4096,
        'COMPILED_NATIVE_ENTRY_MANIFEST_REQUIRED')
    _phase(phase, 'STAGING_COMPILED_SOURCE_ROWS')
    total = 0
    for name, expected in inputs.items():
        installer._relative(name, payload=False)
        require(type(expected) is str and HASH.fullmatch(expected), 'COMPILED_INPUT_HASH_REQUIRED')
        raw = provision._read(project.joinpath(*name.split('/')), 64 * 1024 * 1024)
        total += len(raw)
        require(total <= 2 * 1024 * 1024 * 1024 and digest(raw) == expected,
                'ACTUAL_COMPILED_INPUT_SOURCE_JOIN_REQUIRED')
    _phase(phase, 'STAGING_COMPILED_ROLE_BIND')
    require(all(inputs.get(name) == HELPER_PINS[name]
        for name in ('station_desktop.py', 'station_installer.py', 'station_windows_shell.py')),
        'COMPILED_ENTRY_TRANSACTION_AND_SHELL_REVISION_REQUIRED')


def _metadata_relative(name):
    require(type(name) is str and 0 < len(name) <= 512 and '\\' not in name
        and ':' not in name and '%' not in name and not PurePosixPath(name).is_absolute()
        and PurePosixPath(name).as_posix() == name, 'STAGING_METADATA_RELATIVE_NAME_REQUIRED')
    for part in name.split('/'):
        require(part not in ('', '.', '..') and not part.endswith(('.', ' '))
            and re.search(r'[\x00-\x1f\x7f<>"|?*]', part) is None
            and re.fullmatch(r'(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])(?:\..*)?', part, re.I) is None,
            'STAGING_METADATA_RELATIVE_NAME_REQUIRED')
    return name


def _metadata_hashes(value, limit):
    require(type(value) is dict and 1 <= len(value) <= limit, 'STAGING_METADATA_HASH_MAP_REQUIRED')
    folded = set()
    for name, hashed in value.items():
        _metadata_relative(name)
        require(name.casefold() not in folded and type(hashed) is str and HASH.fullmatch(hashed),
                'STAGING_METADATA_HASH_REQUIRED')
        folded.add(name.casefold())


def validate_staging_artifact_metadata(value, *, archive_sha256=None,
        program_hashes=None, build_id=None, input_hashes=None):
    require(type(value) is dict and set(value) == {'format', 'archive', 'central_directory',
        'package', 'native_entry', 'program_sha256', 'compiled_manifest'},
        'CLOSED_STAGING_ARTIFACT_METADATA_REQUIRED')
    require(value['format'] == STAGING_METADATA_FORMAT, 'STAGING_METADATA_FORMAT_REQUIRED')
    archive = value['archive']
    require(type(archive) is dict and set(archive) == {'bytes', 'sha256'}
        and type(archive['bytes']) is int and 0 < archive['bytes'] <= 2 * 1024 * 1024 * 1024
        and type(archive['sha256']) is str and HASH.fullmatch(archive['sha256']),
        'STAGING_METADATA_ARCHIVE_REQUIRED')
    rows = value['central_directory']
    require(type(rows) is list and 1 <= len(rows) <= 8192, 'STAGING_METADATA_DIRECTORY_BOUND')
    names, total = set(), 0
    for row in rows:
        require(type(row) is dict and set(row) == {'name', 'bytes', 'mode'},
                'CLOSED_STAGING_DIRECTORY_ROW_REQUIRED')
        _metadata_relative(row['name'])
        require(row['name'].casefold() not in names and type(row['bytes']) is int
            and 0 <= row['bytes'] <= 512 * 1024 * 1024 and type(row['mode']) is int
            and 0 <= row['mode'] <= 65535 and stat.S_IFMT(row['mode']) in (0, stat.S_IFREG),
            'STAGING_METADATA_DIRECTORY_ROW_REQUIRED')
        names.add(row['name'].casefold())
        total += row['bytes']
    require(total <= 2 * 1024 * 1024 * 1024, 'STAGING_METADATA_TOTAL_BOUND')
    package, entry, program, compiled = (value[key] for key in
        ('package', 'native_entry', 'program_sha256', 'compiled_manifest'))
    require(type(package) is dict and set(package) == {'schema', 'kind', 'version', 'build_id'}
        and type(package['schema']) is int and package['schema'] == 2 and package['kind'] == 'shared-native'
        and type(package['version']) is str and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9-]+)?', package['version'])
        and len(package['version']) <= 40 and type(package['build_id']) is str and HASH.fullmatch(package['build_id']),
        'STAGING_METADATA_PACKAGE_REQUIRED')
    require(type(program) is dict and set(program) == {'bytes', 'sha256', 'files'}
        and type(program['bytes']) is int and 0 < program['bytes'] <= 2 * 1024 * 1024
        and type(program['sha256']) is str and HASH.fullmatch(program['sha256']),
        'STAGING_METADATA_PROGRAM_MANIFEST_REQUIRED')
    _metadata_hashes(program['files'], 4096)
    require({'StockAndSleeve.exe', '_internal/desktop_build.json', '_internal/assets/stock-and-sleeve.ico'} <= set(program['files'])
        and all(name == 'StockAndSleeve.exe' or name.startswith('_internal/') for name in program['files']),
        'STAGING_METADATA_PROGRAM_NAMESPACE_REQUIRED')
    require(type(entry) is dict and set(entry) == {'format', 'entry_mode', 'build_id',
        'program_manifest_sha256', 'record_schema', 'launcher_kind'}
        and entry == {'format': 'stock-and-sleeve.native-install-entry.v1',
            'entry_mode': 'prompt-on-verified-distribution', 'build_id': package['build_id'],
            'program_manifest_sha256': program['sha256'], 'record_schema': 2, 'launcher_kind': 'direct-exe-v2'}
        and type(entry['record_schema']) is int, 'STAGING_METADATA_ENTRY_REQUIRED')
    require(type(compiled) is dict and set(compiled) == {'format_version', 'channel', 'build_id',
        'native_installer_protocol', 'input_sha256'} and type(compiled['format_version']) is int
        and compiled['format_version'] == 1 and compiled['channel'] == 'private-pilot'
        and compiled['build_id'] == package['build_id']
        and compiled['native_installer_protocol'] == 'stock-and-sleeve.native-install-entry.v1',
        'STAGING_METADATA_COMPILED_FORMAT_REQUIRED')
    _metadata_hashes(compiled['input_sha256'], 4096)
    require(digest(json.dumps(compiled['input_sha256'], sort_keys=True,
        separators=(',', ':')).encode('utf-8')) == package['build_id'], 'STAGING_METADATA_BUILD_ID_JOIN_REQUIRED')
    actual_names = {row['name'] for row in rows}
    require(TOP_FILES <= actual_names and {'StockAndSleeve/' + name for name in program['files']} <= actual_names
        and all(name in TOP_FILES or name.startswith('StockAndSleeve/') and name.removeprefix('StockAndSleeve/') in program['files']
            or name.startswith('Test results/') for name in actual_names), 'STAGING_METADATA_DIRECTORY_JOIN_REQUIRED')
    require(next(row['bytes'] for row in rows if row['name'] == 'ProgramSHA256.json') == program['bytes'],
            'STAGING_METADATA_MANIFEST_SIZE_JOIN_REQUIRED')
    require((archive_sha256 is None or archive['sha256'] == archive_sha256)
        and (program_hashes is None or program['files'] == program_hashes)
        and (build_id is None or package['build_id'] == build_id)
        and (input_hashes is None or compiled['input_sha256'] == input_hashes),
        'STAGING_METADATA_EXPECTED_BINDING_REQUIRED')
    return value


def encode_staging_artifact_metadata(value):
    validate_staging_artifact_metadata(value)
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')
    require(0 < len(raw) <= STAGING_METADATA_LIMIT, 'STAGING_METADATA_EXPORT_BOUND')
    return raw


def collect_staging_artifact_metadata(archive, expected_sha, expected_hashes, build_id,
        project, program, provision, installer):
    # DATA only. No extraction, executable body export, native launch or private
    # installation/runtime state. The already verified program copy supplies
    # only its compiled metadata, joined byte-for-byte to the archive member.
    archive_raw = provision._read(archive, 2 * 1024 * 1024 * 1024)
    require(digest(archive_raw) == expected_sha, 'STAGING_METADATA_ARCHIVE_PIN_REQUIRED')
    archive_bytes = len(archive_raw)
    del archive_raw
    with zipfile.ZipFile(archive) as package:
        infos = package.infolist()
        require(1 <= len(infos) <= 8192 and len({item.filename.casefold() for item in infos}) == len(infos)
            and all(not item.is_dir() and not item.flag_bits & 1
                and stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
                and 0 <= item.file_size <= 512 * 1024 * 1024 for item in infos)
            and sum(item.file_size for item in infos) <= 2 * 1024 * 1024 * 1024,
            'STAGING_METADATA_DIRECTORY_PREFLIGHT_REQUIRED')
        table = {item.filename: item for item in infos}
        for name in table:
            _metadata_relative(name)
        limits = {'ProgramSHA256.json': 2 * 1024 * 1024, 'EvidenceSHA256.json': 2 * 1024 * 1024,
            'package.json': 4096, 'NativeInstall.json': 4096, 'StockAndSleeve/_internal/desktop_build.json': 2 * 1024 * 1024}
        require(all(name in table and table[name].file_size <= bound for name, bound in limits.items()),
                'STAGING_METADATA_PRE_READ_BOUNDS_REQUIRED')
        manifest_raw = package.read('ProgramSHA256.json')
        hashes = installer._manifest(manifest_raw)
        metadata = installer._package(package.read('package.json'))
        entry = installer._entry(package.read('NativeInstall.json'), metadata, manifest_raw)
        evidence = provision._json(package.read('EvidenceSHA256.json'))
        require(type(evidence) is dict and len(evidence) <= 128, 'STAGING_METADATA_EVIDENCE_BOUND')
        for name, hashed in evidence.items():
            installer._relative(name, payload=False)
            _metadata_relative(name)
            require(type(hashed) is str and HASH.fullmatch(hashed), 'STAGING_METADATA_EVIDENCE_HASH_REQUIRED')
        require(set(table) == set(TOP_FILES) | {'StockAndSleeve/' + name for name in hashes}
            | {'Test results/' + name for name in evidence}, 'STAGING_METADATA_EXACT_DIRECTORY_REQUIRED')
        compiled_raw = package.read('StockAndSleeve/_internal/desktop_build.json')
        require(digest(compiled_raw) == hashes['_internal/desktop_build.json']
            and provision._read(program / '_internal/desktop_build.json', 2 * 1024 * 1024) == compiled_raw,
            'STAGING_METADATA_COMPILED_BYTES_JOIN_REQUIRED')
        build = provision._json(compiled_raw)
        require(type(build) is dict and all(name in build for name in ('format_version', 'channel', 'build_id',
            'native_installer_protocol', 'input_sha256')), 'STAGING_METADATA_COMPILED_FIELDS_REQUIRED')
        selected = {name: build[name] for name in ('format_version', 'channel', 'build_id',
            'native_installer_protocol', 'input_sha256')}
        _metadata_hashes(selected['input_sha256'], 4096)
        total = 0
        for name, expected in selected['input_sha256'].items():
            installer._relative(name, payload=False)
            raw = provision._read(project.joinpath(*name.split('/')), 64 * 1024 * 1024)
            total += len(raw)
            require(total <= 2 * 1024 * 1024 * 1024 and digest(raw) == expected,
                    'STAGING_METADATA_CURRENT_SOURCE_JOIN_REQUIRED')
        value = {'format': STAGING_METADATA_FORMAT, 'archive': {'bytes': archive_bytes, 'sha256': expected_sha},
            'central_directory': [{'name': item.filename, 'bytes': item.file_size, 'mode': item.external_attr >> 16} for item in infos],
            'package': metadata, 'native_entry': entry,
            'program_sha256': {'bytes': len(manifest_raw), 'sha256': digest(manifest_raw), 'files': hashes},
            'compiled_manifest': selected}
    require(digest(provision._read(archive, 2 * 1024 * 1024 * 1024)) == expected_sha,
            'STAGING_METADATA_ARCHIVE_BOOKEND_REQUIRED')
    validate_staging_artifact_metadata(value, archive_sha256=expected_sha, program_hashes=expected_hashes, build_id=build_id)
    encode_staging_artifact_metadata(value)
    return value


def _inspect_four(shell, record, folders):
    joined = []
    for location in ('desktop', 'programs'):
        for mode in ('start', 'stop'):
            path = _link_path(folders, record['workspace_label'], location, mode)
            info = shell.inspect_shortcut(path)  # Real readonly COM on this main thread.
            value = {key: getattr(info, key) for key in ('target', 'arguments', 'working_directory',
                'icon_path', 'icon_index', 'description', 'show_command')}
            validate_shortcut(value, record, folders, location, mode)
            joined.append(digest(path.read_bytes()))
    return joined


def _discover_install(folders, provision):
    root = folders.local_app_data / 'StockAndSleeve' / 'Profiles'
    if not root.exists():
        return None
    entries = list(root.iterdir())
    require(len(entries) <= 1, 'SINGLE_FRESH_OWNED_PROFILE_REQUIRED')
    if not entries:
        return None
    record = entries[0] / 'native-install.json'
    if not record.exists():
        return None
    return record, provision._read(record, 16384)


def _new_receipt():
    return {'format': FORMAT, 'successful': False, 'safe_code': 'NOT_COMPLETED', 'stage': 'INPUT',
        'primary_class': None, 'secondary_codes': [], 'finalized': False,
        'installer': {'requested': False, 'pid': None, 'birth': None, 'original_waited': False,
            'returncode': None, 'timed_out': False, 'preconsent_effects_absent': False,
            'workspace_key_contract': False, 'sendinput_events': 0},
        'installation': {'record_sha256': None, 'success_receipt_sha256': None, 'ack_sha256': None,
            'initializer_source_attested_original_wait_zero': False,
            'outer_initializer_birth_exit_ledger_available': False, 'actual_signed_out_profile': False,
            'program_manifest_verified': False, 'program_profile_preserved': True},
        'links': {'real_com_observations': 0, 'all_four_direct_exe': False, 'bookends_equal': False},
        'runtime': {'pid': None, 'birth': None, 'root_pid': None, 'root_birth': None,
            'opened_original_handles': 0, 'listener_owned': False, 'private_record_bound': False,
            'start_shell_handle_available': False, 'start_shell_wait_completed': False, 'start_shell_returncode': None,
            'signed_out_html': False, 'dedicated_browser': False, 'visible_windows': 0,
            'html_sha256': None, 'runtime_removed': False, 'original_waits': [],
            'durable_profile_unchanged': False, 'browser_closed': False},
        'stop': {'link_opened': False, 'returned_handle_available': False, 'pid': None, 'birth': None,
            'image_argv_bound': False, 'confirmation_enter_count': 0, 'completion_enter_count': 0,
            'confirmation_navigation_requested': False, 'confirmation_navigation_completed': False,
            'confirmation_navigation_events': 0,
            'original_waited': False, 'returncode': None},
        'cleanup': {'handles_closed': False, 'owned_processes_terminal': False,
            'program_profile_links_retained': True, 'staging_retained': True,
            'forced_termination_used': False, 'global_process_census_claimed': False},
        'limits': {'native_hardware_accepted': False, 'live_provider_accepted': False,
            'complete_process_census': False, 'download_or_customer_release': False,
            'private_paths_tokens_urls_or_messages_exported': False}}


def validate_public_receipt(value, require_pass=False):
    shape = _new_receipt()
    require(type(value) is dict and set(value) == set(shape), 'CLOSED_PUBLIC_RECEIPT_REQUIRED')
    for key in ('installer', 'installation', 'links', 'runtime', 'stop', 'cleanup', 'limits'):
        require(type(value[key]) is dict and set(value[key]) == set(shape[key]), 'CLOSED_PUBLIC_SECTION_REQUIRED')
    require(value['format'] == FORMAT and type(value['successful']) is bool and type(value['finalized']) is bool
        and type(value['secondary_codes']) is list and len(value['secondary_codes']) <= 8
        and all(type(x) is str and re.fullmatch('[A-Z0-9_]{1,96}', x) for x in value['secondary_codes'])
        and type(value['safe_code']) is str and re.fullmatch('[A-Z0-9_]{1,96}', value['safe_code'])
        and type(value['stage']) is str and value['stage'] in PUBLIC_STAGES
        and (value['primary_class'] is None or type(value['primary_class']) is str
             and value['primary_class'] in PRIMARY_CLASSES),
        'SAFE_PUBLIC_PROJECTION_REQUIRED')
    for section in ('installer', 'installation', 'links', 'runtime', 'stop', 'cleanup', 'limits'):
        for key, default in shape[section].items():
            current = value[section][key]
            if type(default) is bool:
                require(type(current) is bool, 'PUBLIC_BOOLEAN_REQUIRED')
            elif section == 'stop' and key == 'confirmation_navigation_events':
                require(current is None or type(current) is int and 0 <= current <= 4,
                        'PUBLIC_NAVIGATION_EVENT_COUNT_REQUIRED')
            elif type(default) is int:
                require(type(current) is int and 0 <= current <= 128, 'PUBLIC_COUNT_BOUND')
            elif default is None:
                if key.endswith('sha256'):
                    require(current is None or type(current) is str and HASH.fullmatch(current), 'PUBLIC_HASH_REQUIRED')
                else:
                    require(current is None or type(current) is int and current >= 0
                        or key.endswith('birth') and _number(current), 'PUBLIC_PROCESS_SCALAR_REQUIRED')
    navigation = value['stop']
    requested = navigation['confirmation_navigation_requested']
    completed = navigation['confirmation_navigation_completed']
    inserted = navigation['confirmation_navigation_events']
    require((requested or not completed and type(inserted) is int and inserted == 0)
        and (not completed or requested and type(inserted) is int and inserted == 4)
        and (inserted is not None or requested and not completed and value['successful'] is False),
        'PUBLIC_NAVIGATION_FACTS_REQUIRED')
    waits = value['runtime']['original_waits']
    require(type(waits) is list and len(waits) <= 2, 'BOUNDED_ORIGINAL_WAITS_REQUIRED')
    for row in waits:
        require(type(row) is dict and set(row) == {'pid', 'birth', 'original_waited', 'returncode'}
            and type(row['pid']) is int and row['pid'] > 0 and _number(row['birth'])
            and row['original_waited'] is True and type(row['returncode']) is int and row['returncode'] == 0,
            'REAL_ORIGINAL_WAIT_ROW_REQUIRED')
    if require_pass or value['successful']:
        require(value['successful'] is True and value['finalized'] is True and value['safe_code'] == 'PASS'
            and value['stage'] == 'COMPLETE' and value['primary_class'] is None and not value['secondary_codes'],
            'STRICT_NATIVE_INSTALLER_PASS_REQUIRED')
        for section, keys in {
            'installer': ('requested', 'original_waited', 'preconsent_effects_absent', 'workspace_key_contract'),
            'installation': ('initializer_source_attested_original_wait_zero', 'actual_signed_out_profile',
                             'program_manifest_verified', 'program_profile_preserved'),
            'links': ('all_four_direct_exe', 'bookends_equal'),
            'runtime': ('listener_owned', 'private_record_bound', 'signed_out_html', 'dedicated_browser',
                        'runtime_removed', 'durable_profile_unchanged', 'browser_closed'),
            'stop': ('link_opened', 'returned_handle_available', 'image_argv_bound', 'original_waited'),
            'cleanup': ('handles_closed', 'owned_processes_terminal', 'program_profile_links_retained', 'staging_retained'),
        }.items():
            require(all(value[section][k] is True for k in keys), 'NATIVE_PASS_EVIDENCE_REQUIRED')
        require(value['installer']['returncode'] == 0 and type(value['installer']['returncode']) is int
            and value['installer']['timed_out'] is False and value['stop']['returncode'] == 0
            and type(value['stop']['returncode']) is int and value['links']['real_com_observations'] == 8
            and value['stop']['confirmation_enter_count'] == value['stop']['completion_enter_count'] == 1
            and 1 <= len(waits) <= 2 and value['runtime']['visible_windows'] > 0
            and all(x is False for x in value['limits'].values())
            and value['installation']['outer_initializer_birth_exit_ledger_available'] is False
            and value['cleanup']['forced_termination_used'] is False
            and value['cleanup']['global_process_census_claimed'] is False, 'NATIVE_PASS_COUNTS_AND_LIMITS_REQUIRED')
        for section, pid_key, birth_key in (('installer', 'pid', 'birth'), ('runtime', 'pid', 'birth'),
                ('runtime', 'root_pid', 'root_birth'), ('stop', 'pid', 'birth')):
            require(type(value[section][pid_key]) is int and value[section][pid_key] > 0
                and _number(value[section][birth_key]), 'NATIVE_PASS_PROCESS_IDENTITY_REQUIRED')
        runtime = value['runtime']
        expected_identities = {(runtime['pid'], runtime['birth']), (runtime['root_pid'], runtime['root_birth'])}
        actual_identities = {(row['pid'], row['birth']) for row in waits}
        require((runtime['pid'] != runtime['root_pid'] or runtime['birth'] == runtime['root_birth'])
            and len(actual_identities) == len(waits) and actual_identities == expected_identities,
            'NATIVE_PASS_EXACT_RUNTIME_WAIT_IDENTITIES_REQUIRED')
        require(value['runtime']['opened_original_handles'] == len(waits)
            and requested == completed and type(inserted) is int
            and inserted == (4 if completed else 0)
            and value['installer']['sendinput_events'] == 72 + 4 * int(completed)
            and all(value['installation'][key] is not None for key in
                ('record_sha256', 'success_receipt_sha256', 'ack_sha256'))
            and value['runtime']['html_sha256'] is not None, 'NATIVE_PASS_IDENTITY_HASH_AND_KEY_COUNTS_REQUIRED')
        if value['runtime']['start_shell_handle_available']:
            require(value['runtime']['start_shell_wait_completed'] is True
                and type(value['runtime']['start_shell_returncode']) is int
                and value['runtime']['start_shell_returncode'] == 0, 'RETURNED_START_SHELL_HANDLE_WAIT_REQUIRED')
        else:
            require(value['runtime']['start_shell_wait_completed'] is False
                and value['runtime']['start_shell_returncode'] is None, 'NO_INVENTED_START_SHELL_HANDLE_FACTS')
    return value


def _failure(receipt, error, secondary=False):
    code = error.code if type(error) is NativeInstallerSmokeError else 'NATIVE_CONTROL_UNEXPECTED'
    if secondary:
        if len(receipt['secondary_codes']) < 8:
            receipt['secondary_codes'].append(code)
        return
    receipt['safe_code'] = code
    receipt['primary_class'] = _exception_class(error)


def _close_owned_handles(ui, handles, receipt):
    for handle in handles:
        try:
            ui.close_handle(handle)
        except BaseException as error:
            _failure(receipt, error, secondary=True)
    receipt['cleanup']['handles_closed'] = not receipt['secondary_codes']


def _start_installer(executable, environment, receipt):
    receipt['installer']['requested'] = True
    process = subprocess.Popen([str(executable), '--install'], cwd=str(executable.parent), env=environment,
        shell=False, close_fds=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    receipt['installer']['pid'] = process.pid
    return process  # The caller retains the original Popen before observation.


def _observe_installer(process, executable, receipt, ps, cold):
    owner = ps.Process(process.pid)
    birth = owner.create_time()
    require(_number(birth), 'ORIGINAL_INSTALLER_BIRTH_REQUIRED')
    receipt['installer']['birth'] = birth
    require(cold._same(ps, process.pid, birth, executable)
        and owner.cmdline()[1:] == ['--install'], 'ORIGINAL_COMPILED_INSTALLER_OWNER_REQUIRED')
    return birth


def _require_original_owned_terminals(observed, expected_original, completed_original,
        chrome, runtime_path, ps, cold):
    # Only exact original-handle zero waits discharge original identities.
    # A retained handle can leave a terminated original object observable.
    code = 'ORIGINAL_OWNED_TERMINALS_AND_RUNTIME_REMOVAL_REQUIRED'
    require(type(chrome) is type(Path()) and chrome.is_absolute()
        and type(runtime_path) is type(Path()) and runtime_path.is_absolute(), code)
    require(type(observed) is list and type(expected_original) is list
        and type(completed_original) is list
        and 3 <= len(expected_original) <= 4
        and 3 <= len(completed_original) <= 4
        and len(expected_original) < len(observed) <= 132, code)

    def identity(value):
        return (type(value) is tuple and len(value) == 3
            and type(value[0]) is int and value[0] > 0 and _number(value[1])
            and type(value[2]) is type(chrome) and value[2].is_absolute())

    require(all(identity(item) for rows in (observed, expected_original, completed_original)
        for item in rows), code)
    observed_set, expected_set, completed_set = (
        set(observed), set(expected_original), set(completed_original))
    require(len(observed_set) == len(observed)
        and len(expected_set) == len(expected_original)
        and len(completed_set) == len(completed_original)
        and expected_set <= observed_set and completed_set == expected_set
        and all(image != chrome for unused, unused_birth, image in expected_original), code)
    browsers = [item for item in observed if item not in expected_set]
    require(1 <= len(browsers) <= 128
        and all(image == chrome for unused, unused_birth, image in browsers), code)
    # Optional Start ShellExecute waits have no identity and discharge nothing.
    # Chrome has its earlier close proof but no original-handle wait witness.
    require(not os.path.lexists(runtime_path)
        and all(cold._gone(ps, pid, birth) for pid, birth, unused in browsers), code)

def run(value, output):
    # Native imports remain inside the separately scoped entry, never pure tests.
    from tools import windows_frozen_cli_smoke as provision
    from tools import windows_cold_restart_smoke as cold
    import station_installer as installer
    import station_windows_shell as shell
    import psutil as ps
    receipt = _new_receipt()
    ui = process = None
    primary_error = None
    handles, registered_runtime_handles, shell_handles, observed = [], [], [], []
    expected_original, completed_original = [], []
    installer_owner = None
    saved_environment = dict(os.environ)
    previous_cwd = Path.cwd()
    try:
        require(sys.platform == 'win32' and os.name == 'nt' and ps.__version__ == '7.2.2'
            and sys.implementation.name == 'cpython' and sys.version_info[:3] == (3, 14, 10)
            and ctypes.sizeof(ctypes.c_void_p) == 8 and threading.current_thread() is threading.main_thread(),
            'REVIEWED_NORMAL_WINDOWS_MAIN_THREAD_REQUIRED')
        require(type(value) is dict and set(value) == INPUT_KEYS and value['format'] == 'stock-and-sleeve:native-installer-input:v1',
                'CLOSED_NATIVE_INPUT_REQUIRED')
        project = provision._lexical(value['project_root'])
        for name, expected in HELPER_PINS.items():
            require(digest(provision._read(project / name, 2 * 1024 * 1024)) == expected,
                    'EXACT_REVIEWED_SOURCE_HELPER_REQUIRED')
        for module, name in ((provision, 'tools/windows_frozen_cli_smoke.py'),
                (cold, 'tools/windows_cold_restart_smoke.py'), (installer, 'station_installer.py'),
                (shell, 'station_windows_shell.py')):
            require(Path(module.__file__).resolve(strict=True) == (project / name).resolve(strict=True),
                    'ACTUAL_IMPORTED_SOURCE_LOCATION_REQUIRED')
        require(digest(provision._read(Path(__file__), 256 * 1024)) == value['control_sha256'],
                'ACTUAL_NATIVE_CONTROL_PIN_REQUIRED')
        require(type(value['nonce']) is str and re.fullmatch('[a-f0-9]{32}', value['nonce'])
            and type(value['build_id']) is str and HASH.fullmatch(value['build_id']), 'OWNED_CONTROL_IDENTITY_REQUIRED')
        environment = value['environment']
        require(type(environment) is dict and set(environment) == set(provision.ENV_KEYS)
            and all(type(v) is str and '\x00' not in v for v in environment.values())
            and environment['PYTHONNOUSERSITE'] == '1' and environment['PYTHONUTF8'] == '1'
            and environment['PYTHONDONTWRITEBYTECODE'] == '1', 'CLOSED_ACTUAL_USER_ENVIRONMENT_REQUIRED')
        # Actual known folders must agree: a redirected fake HOME is not an OS user profile.
        os.environ.clear(); os.environ.update(environment)
        folders = shell.known_folders()
        require(str(folders.profile) == environment['USERPROFILE']
            and str(folders.local_app_data) == environment['LOCALAPPDATA']
            and str(folders.roaming_app_data) == environment['APPDATA'], 'ACTUAL_OS_KNOWN_FOLDERS_REQUIRED')
        label = 'Native QA ' + value['nonce'][:12]
        roots = [folders.local_app_data / 'Programs/StockAndSleeve',
            folders.local_app_data / 'StockAndSleeve/Profiles',
            folders.local_app_data / 'StockAndSleeve/InstallReceipts',
            folders.local_app_data / 'StockAndSleeve/PortReservationsV2']
        links = [_link_path(folders, label, location, mode) for location in ('desktop', 'programs') for mode in ('start', 'stop')]
        require(_paths_absent(roots + links), 'ENTIRE_NEW_OWNED_NATIVE_SCENARIO_REQUIRED')
        chrome = provision._lexical(value['chrome_executable'])
        chrome_raw = provision._read(chrome, 128 * 1024 * 1024)
        require(digest(chrome_raw) == value['chrome_sha256'], 'EXACT_PREATTESTED_CHROME_REQUIRED')
        provider_raw = provision._read(provision._lexical(value['provider_receipt']), 16384)
        require(digest(provider_raw) == value['provider_receipt_sha256'], 'PRECEDING_OS_PROVIDER_RECEIPT_PIN_REQUIRED')
        cold.validate_provider_metadata(provision._json(provider_raw), len(chrome_raw), digest(chrome_raw))
        stage = output / 'staged-native-download'
        receipt['stage'] = 'STAGING'
        phase = lambda value: _stage(receipt, value)
        _stage(receipt, 'STAGING_ARCHIVE_PATH')
        metadata, metadata_raw, manifest_raw = _extract(provision._lexical(value['archive']), value['archive_sha256'],
            value['program_hashes'], value['build_id'], stage, provision, installer, phase)
        _compiled_source_binding(stage, project, value['build_id'], provision, installer, phase)
        executable = stage / 'StockAndSleeve/StockAndSleeve.exe'
        image_sha = value['program_hashes']['StockAndSleeve.exe']
        _stage(receipt, 'STAGING_WORKING_DIRECTORY')
        os.chdir(executable.parent)
        _stage(receipt, 'STAGING_PROVIDER_SELECTION')
        require(cold._production_chrome(value['standard_program_directories']) == chrome, 'PRODUCTION_PROVIDER_SELECTION_REQUIRED')
        ui = _Win32(ps, provision, cold, phase)
        receipt['stage'] = 'INSTALLER_WINDOW'
        process = _start_installer(executable, environment, receipt)
        birth = _observe_installer(process, executable, receipt, ps, cold)
        installer_owner = (process.pid, birth, executable)
        observed.append(installer_owner)
        expected_original.append(installer_owner)
        window = ui.find(process.pid, birth, executable, TITLE, timeout=60)
        receipt['stage'] = 'PRECONSENT'
        ui.action(window, process.pid, birth, executable, image_sha, 'WIZARD_PRECONSENT')
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline:
            require(_paths_absent(roots + links), 'PRECONSENT_MUST_NOT_CREATE_INSTALL_EFFECTS')
            require(process.poll() is None, 'PRECONSENT_INSTALLER_MUST_REMAIN_OPEN')
            require(ui._text(window, 256) == TITLE, 'PRECONSENT_FORM_MUST_REMAIN_EDITABLE')
            time.sleep(.1)
        receipt['installer']['preconsent_effects_absent'] = True
        receipt['stage'] = 'CONSENT_INSTALL'
        ui.action(window, process.pid, birth, executable, image_sha, 'WIZARD_NAME', label)
        ui.action(window, process.pid, birth, executable, image_sha, 'WIZARD_CONSENT_INSTALL')
        receipt['installer']['workspace_key_contract'] = True
        discovered = _poll(lambda: _discover_install(folders, provision), 180, 'COMMITTED_NATIVE_RECORD_DEADLINE')
        record_path, record_raw = discovered
        record = validate_record(provision._json(record_raw), folders, metadata, label, digest(manifest_raw))
        require(record['package_metadata_sha256'] == digest(metadata_raw), 'PACKAGE_METADATA_RECORD_JOIN_REQUIRED')
        require(record_path == Path(record['profile']) / 'native-install.json', 'RECORD_PROFILE_JOIN_REQUIRED')
        private_success = roots[2] / (record['transaction_id'] + '.json')
        _poll(lambda: private_success.exists(), 15, 'PRIVATE_SUCCESS_RECEIPT_DEADLINE')
        success_raw = provision._read(private_success, 8192)
        success = validate_initializer_success(provision._json(success_raw), record_raw, record)
        require(not os.path.lexists(private_success.with_name(record['transaction_id'] + '-failure.json')),
                'NO_ADVERSE_INSTALL_SIDECAR_REQUIRED')
        profile, installed_exe = Path(record['profile']), Path(record['program'])
        ack = provision._read(profile / 'pilot-provision.json', 4096)
        require(ack == installer._completion_bytes(profile, record['build_id']), 'ACTUAL_INITIALIZER_ACK_REQUIRED')
        installer._verify_program(installed_exe.parent, value['program_hashes'], record['build_id'])
        require(provision._read(installed_exe.parent.parent / 'package.json', 4096) == metadata_raw
            and provision._read(installed_exe.parent.parent / 'ProgramSHA256.json', 2 * 1024 * 1024) == manifest_raw,
            'INSTALLED_COPY_METADATA_BOOKENDS_REQUIRED')
        receipt['installation'].update(record_sha256=digest(record_raw), success_receipt_sha256=digest(success_raw),
            ack_sha256=digest(ack), initializer_source_attested_original_wait_zero=True, program_manifest_verified=True)
        # The actual private SUCCESS is source-backed evidence of the original
        # initializer wait. It is not an independent observer birth/exit ledger.
        receipt['stage'] = 'INSTALLER_CLOSE'
        window = ui.find(process.pid, birth, executable, INSTALLED_TITLE, timeout=30)
        ui.action(window, process.pid, birth, executable, image_sha, 'WIZARD_CLOSE')
        try:
            code = process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            receipt['installer']['timed_out'] = True
            raise
        receipt['installer'].update(original_waited=True, returncode=code)
        require(type(code) is int and code == 0, 'ORIGINAL_NATIVE_INSTALLER_WAIT_ZERO_REQUIRED')
        completed_original.append(installer_owner)
        receipt['stage'] = 'SHORTCUT_INSPECTION'
        before_links = _inspect_four(shell, record, folders)
        receipt['links'].update(real_com_observations=4, all_four_direct_exe=True)
        expected_context, auth_hash, policy_hash = cold._auth(profile)
        cold._empty_work(profile)
        receipt['installation']['actual_signed_out_profile'] = True
        plan = cold.browser_profile_plan(profile, installed_exe.parent / '_internal', installed_exe.parent,
            lexical_data_home=record['profile'], environ=environment, system='Windows')
        require(not os.path.lexists(plan.owner_directory), 'NEW_BROWSER_OWNER_REQUIRED')
        runtime_path = profile / 'station_data/runtime.json'
        require(not os.path.lexists(runtime_path), 'NO_PREEXISTING_INSTALLED_RUNTIME_REQUIRED')
        expected_html = provision._read(installed_exe.parent / '_internal/roca_square_label_app.html', 2 * 1024 * 1024)
        brand = provision._json(provision._read(installed_exe.parent / '_internal/product_brand.json', 4096))
        expected_html = expected_html.decode('utf-8').replace('{{PRODUCT_NAME}}', html.escape(brand['display_name'])).encode('utf-8')
        receipt['stage'] = 'DESKTOP_LINK'
        require(cold._production_chrome(value['standard_program_directories']) == chrome, 'PRESTART_PRODUCTION_PROVIDER_REQUIRED')
        dispatch = time.time()
        shell_handles.append(ui.shell_open(_link_path(folders, label, 'desktop', 'start'), installed_exe.parent))
        receipt['runtime']['start_shell_handle_available'] = bool(shell_handles[0])
        runtime_private = _poll(lambda: cold.validate_runtime_record(provision._read(runtime_path, 4096),
            record['build_id'], record['port']) if runtime_path.exists() else None, 60, 'ACTUAL_RUNTIME_DEADLINE')
        runtime = ps.Process(runtime_private['pid'])
        runtime_birth = runtime.create_time()
        require(runtime_birth >= dispatch and cold._same(ps, runtime.pid, runtime_birth, installed_exe),
                'FRESH_ACTUAL_RUNTIME_IMAGE_REQUIRED')
        app = runtime
        for unused in range(4):
            parent = app.parent()
            if parent is None or Path(parent.exe()).resolve(strict=True) != installed_exe:
                break
            require(parent.create_time() >= dispatch, 'FRESH_RUNTIME_ROOT_REQUIRED')
            app = parent
        app_birth = app.create_time()
        require(cold._runtime_owner(ps, app, installed_exe, runtime_private) == runtime_birth,
                'ACTUAL_INSTALLED_LISTENER_OWNER_REQUIRED')
        for item in {app.pid: app, runtime.pid: runtime}.values():
            identity = (item.pid, item.create_time(), installed_exe)
            handles.append((ui.process_handle(*identity, registered=registered_runtime_handles), identity))
            observed.append(identity)
            expected_original.append(identity)
        receipt['runtime'].update(pid=runtime.pid, birth=runtime_birth, root_pid=app.pid, root_birth=app_birth,
            opened_original_handles=len(handles), listener_owned=True, private_record_bound=True)
        status, unused, raw = cold._http(record['port'], 'GET', '/api/runtime', limit=4096)
        require(status == 200 and provision._json(raw) == {'instance': runtime_private['instance'],
            'version': metadata['version'], 'build': 'package:' + record['build_id'], 'stopping': False},
            'ACTUAL_INSTALLED_RUNTIME_HTTP_REQUIRED')
        status, content_type, raw = cold._http(record['port'], 'GET', '/')
        require(status == 200 and content_type.startswith('text/html') and raw == expected_html,
                'ACTUAL_INSTALLED_HTML_REQUIRED')
        receipt['runtime']['html_sha256'] = digest(raw)
        status, unused, auth = cold._http(record['port'], 'GET', '/api/cloud/auth-context', limit=16384)
        require(status == 200, 'ACTUAL_INSTALLED_AUTH_REQUIRED')
        status, unused, setup = cold._http(record['port'], 'GET', '/api/cloud/setup-status', limit=65536)
        require(status == 200, 'ACTUAL_INSTALLED_SETUP_REQUIRED')
        cold.validate_signed_out_readiness(provision._json(auth), provision._json(setup), expected_context)
        receipt['runtime']['signed_out_html'] = True
        receipt['stage'] = 'OWNED_BROWSER'
        def find_browser():
            candidate = cold._browser(ps, app, installed_exe, chrome,
                'http://127.0.0.1:' + str(record['port']), plan.data_directory)
            if candidate is None:
                return None
            current_birth = candidate.create_time()
            members = cold._browser_members(ps, candidate, current_birth, chrome)
            windows = cold._windows(ps, members, chrome)
            return (candidate, current_birth, members, windows) if windows else None
        browser, browser_birth, browser_members, windows = _poll(find_browser, 30, 'OWNED_CHROME_WINDOW_DEADLINE')
        require(digest(provision._read(chrome, 128 * 1024 * 1024)) == value['chrome_sha256'], 'CHROME_IMAGE_BOOKEND_REQUIRED')
        receipt['runtime'].update(dedicated_browser=True, visible_windows=len(windows))
        observed.extend((pid, seen_birth, chrome) for pid, seen_birth in browser_members.items())
        # Close the app-owned browser first, through its standard window close.
        # The Stop dialog explicitly tells the user to do so. No unrelated Chrome.
        cold._close_browser(ps, browser, browser_birth, chrome, browser_members)
        receipt['runtime']['browser_closed'] = True
        receipt['stage'] = 'STOP_LINK'
        dispatch = time.time()
        stop_handle = ui.shell_open(_link_path(folders, label, 'desktop', 'stop'), installed_exe.parent)
        shell_handles.append(stop_handle)
        receipt['stop'].update(link_opened=True, returned_handle_available=bool(stop_handle))
        require(stop_handle, 'STOP_ENTRY_ORIGINAL_SHELL_HANDLE_REQUIRED')
        stop_pid = int(ui.kernel.GetProcessId(stop_handle))
        stop_process = ps.Process(stop_pid)
        stop_birth = stop_process.create_time()
        expected_args = ['--installed-record', str(record_path), '--stop']
        require(stop_birth >= dispatch and cold._same(ps, stop_pid, stop_birth, installed_exe)
            and stop_process.cmdline()[1:] == expected_args, 'EXACT_ORIGINAL_STOP_ENTRY_REQUIRED')
        stop_owner = (stop_pid, stop_birth, installed_exe)
        observed.append(stop_owner)
        expected_original.append(stop_owner)
        receipt['stop'].update(pid=stop_pid, birth=stop_birth, image_argv_bound=True)
        confirmation = ui.find(stop_pid, stop_birth, installed_exe, STOP_TITLE, dialog=True)
        ui.send(confirmation, stop_pid, stop_birth, installed_exe, image_sha, ('ENTER',), phase='confirm')
        receipt['stop']['confirmation_enter_count'] = 1
        # Wait for the old dialog to disappear before accepting the distinct
        # completion. Never deliver a second Enter to the confirmation window.
        _poll(lambda: not ui.user.IsWindowVisible(confirmation), 5, 'STOP_CONFIRMATION_CLOSE_REQUIRED')
        completion = ui.find(stop_pid, stop_birth, installed_exe, STOP_TITLE, dialog=True, timeout=30)
        ui.send(completion, stop_pid, stop_birth, installed_exe, image_sha, ('ENTER',), phase='complete')
        receipt['stop']['completion_enter_count'] = 1
        ui.wait_zero(stop_handle, 30)
        completed_original.append(stop_owner)
        receipt['stop'].update(original_waited=True, returncode=0)
        waits = []
        for handle, identity in handles:
            ui.wait_zero(handle, 30)
            completed_original.append(identity)
            waits.append({'pid': identity[0], 'birth': identity[1], 'original_waited': True, 'returncode': 0})
        if shell_handles[0]:
            # This is only the actual ShellExecuteEx returned handle. Its PID
            # is never labeled as the app or substituted for runtime ownership.
            ui.wait_zero(shell_handles[0], 30)
            receipt['runtime'].update(start_shell_wait_completed=True, start_shell_returncode=0)
        _require_original_owned_terminals(observed, expected_original, completed_original,
            chrome, runtime_path, ps, cold)
        receipt['runtime'].update(original_waits=waits, runtime_removed=True)
        unused, final_auth, final_policy = cold._auth(profile)
        require((final_auth, final_policy) == (auth_hash, policy_hash), 'INSTALLED_DURABLE_PROFILE_CONTINUITY_REQUIRED')
        cold._empty_work(profile)
        receipt['runtime']['durable_profile_unchanged'] = True
        after_links = _inspect_four(shell, record, folders)
        require(after_links == before_links, 'FOUR_LINK_BYTES_UNCHANGED_REQUIRED')
        receipt['links'].update(real_com_observations=8, bookends_equal=True)
        require(provision._read(record_path, 16384) == record_raw
            and provision._read(private_success, 8192) == success_raw
            and provision._read(profile / 'pilot-provision.json', 4096) == ack,
            'INSTALLATION_COMMIT_ARTIFACTS_UNCHANGED_REQUIRED')
        receipt['cleanup']['owned_processes_terminal'] = True
        receipt.update(stage='COMPLETE', safe_code='PASS')
    except BaseException as error:
        primary_error = error
        _failure(receipt, error)
    finally:
        # No retry, shutdown-token POST, kill, arbitrary GUI dismissal or
        # destructive rollback. Incomplete owned programs remain recorded.
        if ui is not None:
            receipt['installer']['sendinput_events'] = ui.input_events
            receipt['stop'].update(confirmation_navigation_requested=ui.confirmation_navigation_requested,
                confirmation_navigation_completed=ui.confirmation_navigation_completed,
                confirmation_navigation_events=ui.confirmation_navigation_events)
            receipt['runtime']['opened_original_handles'] = len(registered_runtime_handles)
            _close_owned_handles(ui, shell_handles + registered_runtime_handles, receipt)
            ui._publish_completion_focus_diagnostic(receipt, primary_error)
        try:
            os.chdir(previous_cwd)
            os.environ.clear(); os.environ.update(saved_environment)
        except BaseException as error:
            _failure(receipt, error, secondary=True)
        receipt['finalized'] = True
        receipt['successful'] = receipt['safe_code'] == 'PASS' and not receipt['secondary_codes']
        try:
            validate_public_receipt(receipt, require_pass=receipt['successful'])
        except NativeInstallerSmokeError as error:
            receipt['successful'] = False
            if receipt['safe_code'] == 'PASS':
                _failure(receipt, error)
            else:
                _failure(receipt, error, secondary=True)
            validate_public_receipt(receipt)
    return receipt


def main():
    from tools import windows_frozen_cli_smoke as provision
    require(len(sys.argv) == 1 and not sys.flags.isolated and sys.dont_write_bytecode
        and sys.flags.no_user_site, 'NORMAL_PINNED_NO_ARGUMENT_ENTRY_REQUIRED')
    requested = provision._lexical(os.environ.get('SS_MANAGED_NATIVE_INSTALLER_INPUT', ''))
    expected = os.environ.get('SS_MANAGED_NATIVE_INSTALLER_INPUT_SHA256', '')
    require(HASH.fullmatch(expected), 'PINNED_NATIVE_INPUT_REQUIRED')
    raw = provision._read(requested, 2 * 1024 * 1024)
    require(digest(raw) == expected, 'PINNED_NATIVE_INPUT_REQUIRED')
    value = provision._json(raw)
    require(type(value) is dict and set(value) == INPUT_KEYS, 'CLOSED_NATIVE_INPUT_REQUIRED')
    output = provision._lexical(value['output_directory'])
    require(output.parent == requested.parent and output.name == 'native-installer-smoke-output'
        and not os.path.lexists(output), 'FRESH_FIXED_NATIVE_OUTPUT_REQUIRED')
    provision._ancestors(output.parent)
    output.mkdir()
    receipt = run(value, output)
    encoded = json.dumps(receipt, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')
    require(len(encoded) <= 16384, 'PUBLIC_NATIVE_RECEIPT_BOUND')
    destination = output / 'native-installer-smoke.json'
    with destination.open('xb') as stream:
        stream.write(encoded); stream.flush(); os.fsync(stream.fileno())
    require(provision._read(destination, 16384) == encoded, 'PUBLIC_NATIVE_RECEIPT_READBACK_REQUIRED')
    # Reuse the existing managed wrapper's exact two-field stdout protocol.
    # The complete closed receipt remains a separately pinned/read-back file.
    print(json.dumps({'successful': receipt['successful'], 'safe_code': receipt['safe_code']},
        sort_keys=True, separators=(',', ':'), ensure_ascii=True), flush=True)
    return 0 if receipt['successful'] else 1


if __name__ == '__main__':
    try:
        _exit_code = main()
    except BaseException as _entry_error:
        # Failures before a trustworthy output path still produce a closed
        # adverse stdout projection, never a raw traceback/private path.
        _entry_receipt = _new_receipt()
        _entry_receipt['stage'] = 'ENTRY'
        _failure(_entry_receipt, _entry_error)
        _entry_receipt['finalized'] = True
        validate_public_receipt(_entry_receipt)
        print(json.dumps({'successful': False, 'safe_code': _entry_receipt['safe_code']},
            sort_keys=True, separators=(',', ':'), ensure_ascii=True), flush=True)
        _exit_code = 1
    raise SystemExit(_exit_code)
