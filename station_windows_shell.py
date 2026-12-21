"""Narrow current-user Windows known-folder and direct application shortcut adapter.

Importing this module does not load a DLL or initialize COM. Native entry points
are Windows/main-thread only. The caller owns the verified installed program,
the unique absent temporary .lnk pathname, and a quiescent destination tree.
This is not adversarial junction/race isolation. Local redirected known folders,
including OneDrive Desktop, are not rejected merely for being redirected.
UNC/device link destinations are unsupported here; no remote Resolve or launch
operation is exposed. Publication and rollback belong to the installer.

ABI sources: Microsoft WinSDK ShObjIdl_core.h (IShellLinkW),
ObjIdl.h (IPersistFile), Knownfolders.h; URLs and exact slot map in HANDOFF.json.
"""
from __future__ import annotations

import ctypes
from dataclasses import dataclass
import hashlib
import ntpath
import os
from pathlib import Path
import stat
import sys
import threading
from typing import Sequence
import uuid


# Bounds are UTF-16 code units, excluding NUL. GetPath is documented MAX_PATH;
# one extra unit is left unused so a boundary-sized/truncated read is rejected.
MAX_PATH_UNITS = 258
MAX_LINK_PATH_UNITS = 259
MAX_ARGUMENT_UNITS = 2048
MAX_DESCRIPTION_UNITS = 512
MAX_LINK_BYTES = 65536
_KNOWN_FOLDER_UNITS = 32767
_READ_BUFFER_UNITS = 32768
_REPARSE = 0x400
_S_OK = 0
_S_FALSE = 1
_RPC_E_CHANGED_MODE = 0x80010106

CLSID_SHELL_LINK = "00021401-0000-0000-c000-000000000046"
IID_SHELL_LINK_W = "000214f9-0000-0000-c000-000000000046"
IID_PERSIST_FILE = "0000010b-0000-0000-c000-000000000046"
KNOWN_FOLDER_IDS = (
    ("profile", "5e6c858f-0e22-4760-9afe-ea3317b67173"),
    ("local_app_data", "f1b32785-6fba-4fcf-9d55-7b8e7f157091"),
    ("roaming_app_data", "3eb685db-65f9-4cf6-a03a-e3ef65729f3d"),
    ("desktop", "b4bfcc3a-db2c-424c-b029-7fe99a87c641"),
    ("programs", "a77f5d77-2e2b-44c3-a6a2-aba601054a51"),
)

# Full inherited order, not the alphabetic method listing on the reference page.
SHELL_LINK_SLOTS = {
    "QueryInterface": 0, "AddRef": 1, "Release": 2,
    "GetPath": 3, "GetIDList": 4, "SetIDList": 5,
    "GetDescription": 6, "SetDescription": 7,
    "GetWorkingDirectory": 8, "SetWorkingDirectory": 9,
    "GetArguments": 10, "SetArguments": 11,
    "GetHotkey": 12, "SetHotkey": 13,
    "GetShowCmd": 14, "SetShowCmd": 15,
    "GetIconLocation": 16, "SetIconLocation": 17,
    "SetRelativePath": 18, "Resolve": 19, "SetPath": 20,
}
PERSIST_FILE_SLOTS = {
    "QueryInterface": 0, "AddRef": 1, "Release": 2, "GetClassID": 3,
    "IsDirty": 4, "Load": 5, "Save": 6, "SaveCompleted": 7, "GetCurFile": 8,
}

_ERROR_CODES = frozenset({
    "SHELL_WINDOWS_REQUIRED", "SHELL_MAIN_THREAD_REQUIRED",
    "SHELL_ARGUMENT_INVALID", "SHELL_PATH_INVALID", "SHELL_LOCAL_PATH_REQUIRED",
    "SHELL_TARGET_INVALID", "SHELL_LINK_PATH_INVALID", "SHELL_LINK_EXISTS",
    "SHELL_PROGRAM_INVALID", "SHELL_LINK_FILE_INVALID", "SHELL_LINK_CHANGED",
    "SHELL_COM_APARTMENT", "SHELL_COM_INITIALIZE", "SHELL_COM_CREATE",
    "SHELL_COM_QUERY", "SHELL_COM_METHOD", "SHELL_COM_SAVE",
    "SHELL_COM_LOAD", "SHELL_COM_READ", "SHELL_COM_POINTER",
    "SHELL_COM_CLEANUP", "SHELL_KNOWN_FOLDER", "SHELL_READBACK_MISMATCH",
    "SHELL_NETWORK_DESTINATION_UNSUPPORTED",
    "SHELL_OPERATION_FAILED",
})


class ShellError(RuntimeError):
    """Only a finite code is public; no HRESULT, COM message or private path."""

    def __init__(self, code: str):
        self.code = code if code in _ERROR_CODES else "SHELL_OPERATION_FAILED"
        super().__init__(self.code)


@dataclass(frozen=True)
class KnownFolders:
    profile: Path
    local_app_data: Path
    roaming_app_data: Path
    desktop: Path
    programs: Path


@dataclass(frozen=True)
class ShortcutInfo:
    target: Path
    arguments: str
    working_directory: Path
    icon_path: Path
    icon_index: int
    description: str
    show_command: int


def _text(value: str, limit: int, code: str, *, empty: bool = False) -> str:
    if not isinstance(value, str) or (not empty and not value):
        raise ShellError(code)
    if any(ord(char) < 32 for char in value) or "\x7f" in value:
        raise ShellError(code)
    try:
        units = len(value.encode("utf-16-le", errors="strict")) // 2
    except UnicodeError:
        raise ShellError(code) from None
    if units > limit:
        raise ShellError(code)
    return value


def quote_arguments(arguments: Sequence[str]) -> str:
    """Serialize argv tokens for a direct Windows EXE; never shell-escape.

    Always quote each token, including empty ones. Double backslashes before
    quotes and at the closing quote according to Microsoft C argv rules.
    The target entry point still validates the allowed installed-record flags.
    """
    if isinstance(arguments, (str, bytes)) or not isinstance(arguments, (list, tuple)):
        raise ShellError("SHELL_ARGUMENT_INVALID")
    if not arguments or len(arguments) > 16:
        raise ShellError("SHELL_ARGUMENT_INVALID")
    result = []
    for argument in arguments:
        _text(argument, MAX_ARGUMENT_UNITS, "SHELL_ARGUMENT_INVALID", empty=True)
        output = ['"']
        backslashes = 0
        for char in argument:
            if char == "\\":
                backslashes += 1
            elif char == '"':
                output.append("\\" * (2 * backslashes + 1))
                output.append('"')
                backslashes = 0
            else:
                output.append("\\" * backslashes)
                output.append(char)
                backslashes = 0
        output.append("\\" * (2 * backslashes))
        output.append('"')
        result.append("".join(output))
    return _text(" ".join(result), MAX_ARGUMENT_UNITS, "SHELL_ARGUMENT_INVALID")


def _windows_path(value, limit: int, code: str, *, local: bool) -> Path:
    try:
        text = os.fspath(value)
    except TypeError:
        raise ShellError(code) from None
    _text(text, limit, code)
    text = text.replace("/", "\\")
    if text.startswith(("\\\\?\\", "\\\\.\\", "\\??\\")):
        raise ShellError(code)
    drive, tail = ntpath.splitdrive(text)
    is_local = len(drive) == 2 and drive[0].isascii() and drive[0].isalpha() and drive[1] == ":"
    is_unc = drive.startswith("\\\\") and len(drive.split("\\")) == 4
    if local and not is_local:
        raise ShellError("SHELL_LOCAL_PATH_REQUIRED")
    if not (is_local or is_unc) or not tail.startswith("\\"):
        raise ShellError(code)
    # No dot traversal, ADS, environment placeholders or Win32 alias spellings.
    # The exact OS known-folder value may contain '%' in an account name, but
    # that spelling cannot be used as a link/target without a separate contract.
    if any(char in text for char in '"<>|*?') or ":" in tail:
        raise ShellError(code)
    if local and "%" in text:
        raise ShellError(code)
    components = tail.split("\\")[1:]
    if any(part in (".", "..") or part.endswith((" ", ".")) for part in components if part):
        raise ShellError(code)
    if "\\\\" in tail or ntpath.normpath(text) != text.rstrip("\\"):
        # A drive root is a known-folder value, but never a program/link path.
        if not (tail == "\\" and not local):
            raise ShellError(code)
    return Path(text.rstrip("\\") if tail != "\\" else text)


def _local_path(value, *, link: bool = False) -> Path:
    return _windows_path(
        value, MAX_LINK_PATH_UNITS if link else MAX_PATH_UNITS,
        "SHELL_LINK_PATH_INVALID" if link else "SHELL_PATH_INVALID", local=True,
    )


def _link_path(value) -> Path:
    try:
        spelling = os.fspath(value)
    except TypeError:
        raise ShellError("SHELL_LINK_PATH_INVALID") from None
    if isinstance(spelling, str) and spelling.replace("/", "\\").startswith("\\\\"):
        # Device namespaces are malformed, not an admitted network capability.
        if not spelling.replace("/", "\\").startswith(("\\\\?\\", "\\\\.\\")):
            raise ShellError("SHELL_NETWORK_DESTINATION_UNSUPPORTED")
    path = _local_path(value, link=True)
    if ntpath.splitext(str(path))[1].casefold() != ".lnk":
        raise ShellError("SHELL_LINK_PATH_INVALID")
    return path


def _same_path(first, second) -> bool:
    return ntpath.normcase(str(first)) == ntpath.normcase(str(second))


def _spec(*, target, arguments, working_directory, icon_path, icon_index,
          description, show_command) -> ShortcutInfo:
    target = _local_path(target)
    working = _local_path(working_directory)
    icon = _local_path(icon_path)
    if ntpath.basename(str(target)).casefold() != "stockandsleeve.exe":
        raise ShellError("SHELL_TARGET_INVALID")
    if not _same_path(working, ntpath.dirname(str(target))) or not _same_path(icon, target):
        raise ShellError("SHELL_TARGET_INVALID")
    if type(icon_index) is not int or icon_index != 0:
        raise ShellError("SHELL_ARGUMENT_INVALID")
    if type(show_command) is not int or show_command != 1:
        raise ShellError("SHELL_ARGUMENT_INVALID")
    return ShortcutInfo(
        target, _text(arguments, MAX_ARGUMENT_UNITS, "SHELL_ARGUMENT_INVALID"),
        working, icon, icon_index,
        _text(description, MAX_DESCRIPTION_UNITS, "SHELL_ARGUMENT_INVALID"),
        show_command,
    )


def _same_shortcut(first: ShortcutInfo, second: ShortcutInfo) -> bool:
    return (
        _same_path(first.target, second.target)
        and first.arguments == second.arguments
        and _same_path(first.working_directory, second.working_directory)
        and _same_path(first.icon_path, second.icon_path)
        and first.icon_index == second.icon_index
        and first.description == second.description
        and first.show_command == second.show_command
    )


def _hr(value) -> int:
    return int(value) & 0xFFFFFFFF


def _ok(value, code: str) -> None:
    # In particular IPersistFile::Save S_FALSE must not be promoted to success.
    if _hr(value) != _S_OK:
        raise ShellError(code)


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8),
    ]

    @classmethod
    def from_text(cls, text):
        return cls.from_buffer_copy(uuid.UUID(text).bytes_le)


class _Session:
    """COM lifetime logic is separately fakeable; no fake native acceptance."""

    def __init__(self, api):
        self.api = api
        self.initialized = False
        self.references = []

    def __enter__(self):
        result = _hr(self.api.initialize())
        if result == _RPC_E_CHANGED_MODE:
            raise ShellError("SHELL_COM_APARTMENT")
        if result not in (_S_OK, _S_FALSE):
            raise ShellError("SHELL_COM_INITIALIZE")
        self.initialized = True
        return self

    def link(self):
        result, pointer = self.api.create_link()
        if pointer:
            self.references.append(pointer)
        _ok(result, "SHELL_COM_CREATE")
        if not pointer:
            raise ShellError("SHELL_COM_POINTER")
        return pointer

    def persist(self, link):
        result, pointer = self.api.query_persist(link)
        if pointer:
            self.references.append(pointer)
        _ok(result, "SHELL_COM_QUERY")
        if not pointer:
            raise ShellError("SHELL_COM_POINTER")
        return pointer

    def __exit__(self, exc_type, exc, traceback):
        failed = False
        for pointer in reversed(self.references):
            try:
                self.api.release(pointer)
            except BaseException:
                failed = True
        self.references.clear()
        if self.initialized:
            self.initialized = False
            try:
                self.api.uninitialize()
            except BaseException:
                failed = True
        # Keep the original failure; cleanup failure cannot replace its meaning.
        if failed and exc_type is None:
            raise ShellError("SHELL_COM_CLEANUP") from None
        return False


class _Files:
    """Local bounded observations; caller guarantees a quiescent owned tree."""

    @staticmethod
    def _stamp(info):
        return (
            info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns,
            getattr(info, "st_file_attributes", 0),
        )

    @classmethod
    def _file_views_match(cls, before, opened, finished, after):
        # Windows path stat and descriptor stat have different mode/ctime
        # representations. Keep each full API stamp stable; cross-check only
        # common Windows identity/content fields plus exact birth time.
        try:
            for info in (before, opened, finished, after):
                cls._regular(info, link=True)
            if (cls._stamp(before) != cls._stamp(after)
                    or cls._stamp(opened) != cls._stamp(finished)):
                return False
            if os.name != "nt":
                return all(cls._stamp(before) == cls._stamp(info)
                           for info in (opened, finished, after))
            fields = ("st_dev", "st_ino", "st_nlink", "st_size",
                      "st_mtime_ns", "st_birthtime_ns")
            return all(getattr(before, field) == getattr(info, field)
                       for field in fields for info in (opened, finished, after))
        except (AttributeError, TypeError, ValueError, ShellError):
            return False

    @staticmethod
    def _regular(info, *, link):
        if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & _REPARSE:
            raise ShellError("SHELL_LINK_FILE_INVALID" if link else "SHELL_PROGRAM_INVALID")
        if link and (info.st_nlink != 1 or not 0 < info.st_size <= MAX_LINK_BYTES):
            raise ShellError("SHELL_LINK_FILE_INVALID")

    def require_new(self, path):
        if os.path.lexists(path):
            raise ShellError("SHELL_LINK_EXISTS")
        # Following an OS-selected known-folder parent is intentional. It may be
        # OneDrive/redirection. Do not resolve or blanket reject its ancestors.
        if not stat.S_ISDIR(os.stat(ntpath.dirname(str(path))).st_mode):
            raise ShellError("SHELL_LINK_PATH_INVALID")

    def require_program(self, info):
        self._regular(os.stat(info.target, follow_symlinks=False), link=False)
        if not stat.S_ISDIR(os.stat(info.working_directory, follow_symlinks=False).st_mode):
            raise ShellError("SHELL_PROGRAM_INVALID")
        if getattr(os.stat(info.working_directory, follow_symlinks=False), "st_file_attributes", 0) & _REPARSE:
            raise ShellError("SHELL_PROGRAM_INVALID")

    def snapshot(self, path):
        before = os.stat(path, follow_symlinks=False)
        self._regular(before, link=True)
        with open(path, "rb") as stream:
            opened = os.fstat(stream.fileno())
            self._regular(opened, link=True)
            if not self._file_views_match(before, opened, opened, before):
                raise ShellError("SHELL_LINK_CHANGED")
            raw = stream.read(MAX_LINK_BYTES + 1)
            after = os.fstat(stream.fileno())
        if len(raw) != before.st_size or not self._file_views_match(before, opened, after, before):
            raise ShellError("SHELL_LINK_CHANGED")
        if not self._file_views_match(before, opened, after, os.stat(path, follow_symlinks=False)):
            raise ShellError("SHELL_LINK_CHANGED")
        return self._stamp(before), hashlib.sha256(raw).digest()


def _native_guard():
    if sys.platform != "win32":
        raise ShellError("SHELL_WINDOWS_REQUIRED")
    if threading.current_thread() is not threading.main_thread():
        raise ShellError("SHELL_MAIN_THREAD_REQUIRED")


class _Win32:
    """Fixed WinSDK interfaces only; never a public arbitrary-COM gateway."""

    def __init__(self):
        _native_guard()
        if ctypes.sizeof(ctypes.c_wchar) != 2 or ctypes.sizeof(_GUID) != 16:
            raise ShellError("SHELL_OPERATION_FAILED")
        self.hr = ctypes.c_int32
        self.dword = ctypes.c_uint32
        self.void = ctypes.c_void_p
        self.wide = ctypes.c_wchar_p
        self.out_wide = ctypes.POINTER(ctypes.c_wchar)
        # System32-only DLL lookup; no current-directory/PATH search or plugins.
        self.ole = ctypes.WinDLL("ole32.dll", use_last_error=True, winmode=0x800)
        self.shell = ctypes.WinDLL("shell32.dll", use_last_error=True, winmode=0x800)
        self.ole.CoInitializeEx.argtypes = [self.void, self.dword]
        self.ole.CoInitializeEx.restype = self.hr
        self.ole.CoUninitialize.argtypes = []
        self.ole.CoUninitialize.restype = None
        self.ole.CoCreateInstance.argtypes = [
            ctypes.POINTER(_GUID), self.void, self.dword,
            ctypes.POINTER(_GUID), ctypes.POINTER(self.void),
        ]
        self.ole.CoCreateInstance.restype = self.hr
        self.ole.CoTaskMemFree.argtypes = [self.void]
        self.ole.CoTaskMemFree.restype = None
        self.shell.SHGetKnownFolderPath.argtypes = [
            ctypes.POINTER(_GUID), self.dword, self.void, ctypes.POINTER(self.void),
        ]
        self.shell.SHGetKnownFolderPath.restype = self.hr

    def _call(self, pointer, slot, result_type, argument_types, *arguments):
        _native_guard()
        if not pointer:
            raise ShellError("SHELL_COM_POINTER")
        table = ctypes.cast(pointer, ctypes.POINTER(ctypes.POINTER(self.void))).contents
        address = table[slot]
        if not address:
            raise ShellError("SHELL_COM_POINTER")
        function = ctypes.WINFUNCTYPE(result_type, self.void, *argument_types)(address)
        return function(pointer, *arguments)

    def initialize(self):
        _native_guard()
        return self.ole.CoInitializeEx(None, 0x2)  # COINIT_APARTMENTTHREADED

    def uninitialize(self):
        _native_guard()
        self.ole.CoUninitialize()

    def create_link(self):
        _native_guard()
        output = self.void()
        clsid, iid = _GUID.from_text(CLSID_SHELL_LINK), _GUID.from_text(IID_SHELL_LINK_W)
        result = self.ole.CoCreateInstance(ctypes.byref(clsid), None, 0x1,
                                          ctypes.byref(iid), ctypes.byref(output))
        return result, output.value  # CLSCTX_INPROC_SERVER

    def query_persist(self, pointer):
        output = self.void()
        iid = _GUID.from_text(IID_PERSIST_FILE)
        result = self._call(pointer, 0, self.hr,
                            [ctypes.POINTER(_GUID), ctypes.POINTER(self.void)],
                            ctypes.byref(iid), ctypes.byref(output))
        return result, output.value

    def release(self, pointer):
        return self._call(pointer, 2, ctypes.c_uint32, [])

    def set_text(self, pointer, method, value):
        return self._call(pointer, SHELL_LINK_SLOTS[method], self.hr, [self.wide], value)

    def set_icon(self, pointer, value, index):
        return self._call(pointer, 17, self.hr, [self.wide, ctypes.c_int], value, index)

    def set_show(self, pointer, value):
        return self._call(pointer, 15, self.hr, [ctypes.c_int], value)

    def save(self, pointer, path):
        # Save-a-copy, fRemember FALSE; this one-shot object is then released.
        return self._call(pointer, 6, self.hr, [self.wide, ctypes.c_int32], str(path), 0)

    def load(self, pointer, path):
        # STGM_READ | STGM_SHARE_DENY_WRITE; never Resolve or request a target IDList.
        return self._call(pointer, 5, self.hr, [self.wide, self.dword], str(path), 0x20)

    def get_text(self, pointer, method):
        output = ctypes.create_unicode_buffer(_READ_BUFFER_UNITS)
        slot = SHELL_LINK_SLOTS[method]
        if method == "GetPath":
            result = self._call(pointer, slot, self.hr,
                                [self.out_wide, ctypes.c_int, self.void, self.dword],
                                output, len(output), None, 0x4)  # SLGP_RAWPATH
        else:
            result = self._call(pointer, slot, self.hr,
                                [self.out_wide, ctypes.c_int], output, len(output))
        return result, output.value

    def get_icon(self, pointer):
        output = ctypes.create_unicode_buffer(_READ_BUFFER_UNITS)
        index = ctypes.c_int()
        result = self._call(pointer, 16, self.hr,
                            [self.out_wide, ctypes.c_int, ctypes.POINTER(ctypes.c_int)],
                            output, len(output), ctypes.byref(index))
        return result, output.value, index.value

    def get_show(self, pointer):
        output = ctypes.c_int()
        result = self._call(pointer, 14, self.hr, [ctypes.POINTER(ctypes.c_int)],
                            ctypes.byref(output))
        return result, output.value

    def known_folder(self, value):
        _native_guard()
        folder = _GUID.from_text(value)
        output = self.void()
        try:
            result = self.shell.SHGetKnownFolderPath(
                ctypes.byref(folder), 0, None, ctypes.byref(output),
            )
            # Returned storage is an OS-supplied NUL-terminated PWSTR, not an
            # application-sized buffer. Copy only on success; always free it.
            text = ctypes.wstring_at(output.value) if _hr(result) == _S_OK and output.value else ""
            return result, text
        finally:
            if output.value:
                self.ole.CoTaskMemFree(output)


def _read(api, link) -> ShortcutInfo:
    values = {}
    for field, method in (
        ("target", "GetPath"), ("arguments", "GetArguments"),
        ("working_directory", "GetWorkingDirectory"), ("description", "GetDescription"),
    ):
        result, value = api.get_text(link, method)
        _ok(result, "SHELL_COM_READ")
        values[field] = value
        if field == "target":
            # Fail before reading further properties for a nonlocal/non-app link.
            target = _local_path(value)
            if ntpath.basename(str(target)).casefold() != "stockandsleeve.exe":
                raise ShellError("SHELL_TARGET_INVALID")
    result, icon, index = api.get_icon(link)
    _ok(result, "SHELL_COM_READ")
    result, show = api.get_show(link)
    _ok(result, "SHELL_COM_READ")
    return _spec(**values, icon_path=icon, icon_index=index, show_command=show)


def _inspect_with_adapters(path, api, files):
    before = files.snapshot(path)
    with _Session(api) as session:
        link = session.link()
        persist = session.persist(link)
        _ok(api.load(persist, path), "SHELL_COM_LOAD")
        info = _read(api, link)
    files.require_program(info)
    if files.snapshot(path) != before:
        raise ShellError("SHELL_LINK_CHANGED")
    return info


def _create_with_adapters(path, info, api, files):
    files.require_new(path)
    files.require_program(info)
    with _Session(api) as session:
        link = session.link()
        persist = session.persist(link)
        for method, value in (
            ("SetPath", str(info.target)), ("SetArguments", info.arguments),
            ("SetWorkingDirectory", str(info.working_directory)),
            ("SetDescription", info.description),
        ):
            _ok(api.set_text(link, method, value), "SHELL_COM_METHOD")
        _ok(api.set_icon(link, str(info.icon_path), info.icon_index), "SHELL_COM_METHOD")
        _ok(api.set_show(link, info.show_command), "SHELL_COM_METHOD")
        # IPersistFile Save may overwrite: recheck absence immediately before it.
        # The caller's quiescent ownership, not this check, excludes other writers.
        files.require_new(path)
        _ok(api.save(persist, path), "SHELL_COM_SAVE")
    saved = files.snapshot(path)
    actual = _inspect_with_adapters(path, api, files)
    if files.snapshot(path) != saved:
        raise ShellError("SHELL_LINK_CHANGED")
    if not _same_shortcut(info, actual):
        raise ShellError("SHELL_READBACK_MISMATCH")
    return actual


def _known_folders_with_adapter(api):
    values = {}
    with _Session(api):
        for name, folder_id in KNOWN_FOLDER_IDS:
            result, value = api.known_folder(folder_id)
            _ok(result, "SHELL_KNOWN_FOLDER")
            # Return the OS redirect verbatim after lexical validation. The
            # installer separately selects guarded local data/program locations.
            values[name] = _windows_path(
                value, _KNOWN_FOLDER_UNITS, "SHELL_KNOWN_FOLDER", local=False,
            )
    return KnownFolders(**values)


def _runtime_api():
    _native_guard()
    return _Win32()


def known_folders() -> KnownFolders:
    try:
        return _known_folders_with_adapter(_runtime_api())
    except ShellError:
        raise
    except Exception:
        raise ShellError("SHELL_OPERATION_FAILED") from None


def _local_app_data_with_adapter(api):
    # Startup detection consumes only this existing fixed OS folder. Do not
    # query unrelated Desktop/Programs or weaken the full installer contract.
    with _Session(api):
        result, value = api.known_folder("f1b32785-6fba-4fcf-9d55-7b8e7f157091")
        _ok(result, "SHELL_KNOWN_FOLDER")
        return _windows_path(
            value, _KNOWN_FOLDER_UNITS, "SHELL_KNOWN_FOLDER", local=False,
        )


def known_local_app_data() -> Path:
    """Return only the OS LocalAppData path; never create or infer a fallback."""
    try:
        return _local_app_data_with_adapter(_runtime_api())
    except ShellError:
        raise
    except Exception:
        raise ShellError("SHELL_OPERATION_FAILED") from None



def create_shortcut(path, *, target, arguments: str, working_directory,
                    icon_path, icon_index: int = 0, description: str,
                    show_command: int = 1) -> ShortcutInfo:
    """Save and inspect one NEW temporary direct-app link; never publish/delete."""
    try:
        path = _link_path(path)
        info = _spec(
            target=target, arguments=arguments, working_directory=working_directory,
            icon_path=icon_path, icon_index=icon_index, description=description,
            show_command=show_command,
        )
        return _create_with_adapters(path, info, _runtime_api(), _Files())
    except ShellError:
        raise
    except Exception:
        raise ShellError("SHELL_OPERATION_FAILED") from None


def inspect_shortcut(path) -> ShortcutInfo:
    """Inspect an owned direct-app link without resolving, launching or changing it."""
    try:
        return _inspect_with_adapters(_link_path(path), _runtime_api(), _Files())
    except ShellError:
        raise
    except Exception:
        raise ShellError("SHELL_OPERATION_FAILED") from None


# Selected Tk9 Ttk children keep their text in Tcl, not the native HWND title.
# These two narrow, always-on Windows adapters mirror only four public updater
# captions and the existing nonsecret new-workspace name. They do not expose a
# generic foreign-HWND writer, Tk handler/RPC, authentication text or QA mode.
UPDATE_ACTION_CAPTIONS = (
    'Choose offline update', 'Recover interrupted update',
    'Roll back an unstarted update', 'Not now',
)
MAX_WIDGET_TEXT_UNITS = 512


def _text_api_signatures(api):
    from ctypes import wintypes as w
    signatures = (
        ('GetWindowThreadProcessId', [w.HWND, ctypes.POINTER(w.DWORD)], w.DWORD),
        ('IsWindow', [w.HWND], w.BOOL),
        ('IsWindowVisible', [w.HWND], w.BOOL),
        ('SetWindowTextW', [w.HWND, w.LPCWSTR], w.BOOL),
        ('GetWindowTextW', [w.HWND, w.LPWSTR, ctypes.c_int], ctypes.c_int),
        ('GetFocus', [], w.HWND),
        ('SetFocus', [w.HWND], w.HWND),
        ('GetAncestor', [w.HWND, w.UINT], w.HWND),
        ('GetForegroundWindow', [], w.HWND),
    )
    for name, arguments, result in signatures:
        function = getattr(api, name)
        function.argtypes, function.restype = arguments, result
    return api


class _NativeTextWin32:
    def __init__(self):
        _native_guard()
        from ctypes import wintypes as w
        if (ctypes.sizeof(ctypes.c_void_p) != 8 or ctypes.sizeof(w.BOOL) != 4
                or ctypes.sizeof(w.DWORD) != 4 or ctypes.sizeof(ctypes.c_wchar) != 2):
            raise ShellError('SHELL_OPERATION_FAILED')
        self.w = w
        self.api = _text_api_signatures(ctypes.WinDLL('user32', use_last_error=True))

    def owner(self, hwnd):
        pid = self.w.DWORD()
        tid = int(self.api.GetWindowThreadProcessId(hwnd, ctypes.byref(pid)))
        return int(pid.value), tid

    def valid(self, hwnd):
        return bool(self.api.IsWindow(hwnd))

    def visible(self, hwnd):
        return bool(self.api.IsWindowVisible(hwnd))

    def focus(self):
        return int(self.api.GetFocus() or 0)

    def set_focus(self, hwnd):
        self.api.SetFocus(hwnd)

    def root(self, hwnd):
        return int(self.api.GetAncestor(hwnd, 2) or 0)  # GA_ROOT.

    def foreground(self):
        return int(self.api.GetForegroundWindow() or 0)

    def write(self, hwnd, value):
        return bool(self.api.SetWindowTextW(hwnd, value))

    def read(self, hwnd, limit):
        buffer = ctypes.create_unicode_buffer(limit + 2)
        ctypes.set_last_error(0)
        count = self.api.GetWindowTextW(hwnd, buffer, len(buffer))
        error = ctypes.get_last_error()
        if (count < 0 or count > limit or (count == 0 and error != 0)
                or len(buffer.value.encode('utf-16-le', errors='strict')) // 2 != count):
            raise ShellError('SHELL_READBACK_MISMATCH')
        return buffer.value


def _native_text_api():
    return _NativeTextWin32()


class _WidgetTextMirror:
    """Borrowed own-widget HWND; no handle is closed or published externally.

    A false current flag is not an alternate text API. In particular, Windows
    can refuse even invalidation; that never turns an old OS caption into a
    current-value claim. Actual UI consumers still require their own observed
    value/ownership/readback and resulting record/operation joins.
    """
    def __init__(self, widget, value_source, *, limit, api_factory=None):
        self.widget, self.value_source = widget, value_source
        self.limit, self.api_factory = limit, api_factory or _native_text_api
        self.pid, self.tid = os.getpid(), threading.get_native_id()
        self.hwnd, self.api, self.current = None, None, False
        self.code, self.closed, self.trace = None, False, None
        self.bindings = []
        self.focus_aligning = False

    def _context(self):
        return (not self.closed and os.getpid() == self.pid
            and threading.get_native_id() == self.tid
            and type(self.pid) is int and 0 < self.pid <= 0xffffffff
            and type(self.tid) is int and 0 < self.tid <= 0xffffffff
            and threading.current_thread() is threading.main_thread())

    def _owned(self, api, hwnd):
        return (self._context() and self.widget.winfo_exists()
            and self.widget.winfo_ismapped() and int(self.widget.winfo_id()) == hwnd
            and api.valid(hwnd) and api.visible(hwnd)
            and api.owner(hwnd) == (self.pid, self.tid))

    def _clear(self, api, hwnd):
        # Best effort only, with the same owner gates as positive publication.
        # No force/hide/disable/value rewrite or arbitrary extra native message.
        try:
            return bool(self._owned(api, hwnd) and api.write(hwnd, '')
                and self._owned(api, hwnd) and api.read(hwnd, self.limit) == ''
                and self._owned(api, hwnd))
        except Exception:
            return False

    def refresh(self, *, _publish_current=True):
        self.current = False
        self.code = 'SHELL_OPERATION_FAILED'
        api, hwnd = None, None
        try:
            if (not self._context() or not self.widget.winfo_exists()
                    or not self.widget.winfo_ismapped()):
                return False
            hwnd = int(self.widget.winfo_id())
            if hwnd <= 0 or (self.hwnd is not None and hwnd != self.hwnd):
                return False
            if self.api is None:
                self.api = self.api_factory()  # Lazy: no DLL/native call on import.
            api = self.api
            if not self._owned(api, hwnd):
                return False
            self.hwnd = hwnd
            value = self.value_source()
            try:
                valid = (type(value) is str and len(value) <= self.limit
                    and not any(ord(char) < 32 or ord(char) == 127 for char in value)
                    and len(value.encode('utf-16-le', errors='strict')) // 2 <= self.limit)
            except UnicodeError:
                valid = False
            if not valid:
                self._clear(api, hwnd)
                return False  # Keep the actual editable Tk value unchanged.
            if (not self._owned(api, hwnd) or not api.write(hwnd, value)
                    or not self._owned(api, hwnd) or api.read(hwnd, self.limit) != value
                    or not self._owned(api, hwnd) or self.value_source() != value):
                self._clear(api, hwnd)
                return False
            if _publish_current is True and not self.focus_aligning:
                self.current, self.code = True, None
            return True
        except Exception:
            if api is not None and hwnd is not None:
                self._clear(api, hwnd)
            return False  # Mirror faults cannot replace an installer/update error.

    def _callback(self, *unused):
        return self.refresh()

    def _focus_state(self, api, hwnd, top_hwnd):
        # Tk logical focus may name a widget while native focus is its client.
        # Accept only this exact opted-in widget or its own active client.
        if (not self._owned(api, hwnd) or self.widget.focus_get() is not self.widget):
            return None
        top = self.widget.winfo_toplevel()
        if (top_hwnd <= 0 or top_hwnd == hwnd or int(top.winfo_id()) != top_hwnd
                or not top.winfo_exists() or not top.winfo_ismapped()
                or not api.valid(top_hwnd) or not api.visible(top_hwnd)
                or api.owner(top_hwnd) != (self.pid, self.tid)):
            return None
        root = api.root(hwnd)
        if (root <= 0 or api.root(top_hwnd) != root or not api.valid(root)
                or not api.visible(root) or api.owner(root) != (self.pid, self.tid)
                or api.foreground() != root):
            return None
        focused = api.focus()
        if (focused not in (hwnd, top_hwnd) or not self._owned(api, hwnd)
                or self.widget.focus_get() is not self.widget
                or int(self.widget.winfo_toplevel().winfo_id()) != top_hwnd
                or api.root(hwnd) != root or api.root(top_hwnd) != root
                or api.foreground() != root):
            return None
        return root, focused

    def _focus_callback(self, *unused):
        # Native text must be published before native focus can certify the field.
        # This stays on the same GUI thread inside the observed active owned root.
        if self.focus_aligning:
            return False
        self.focus_aligning = True
        api, hwnd = None, None
        try:
            if not self.refresh(_publish_current=False):
                return False
            self.current = False
            api, hwnd = self.api, self.hwnd
            value = self.value_source()
            top_hwnd = int(self.widget.winfo_toplevel().winfo_id())
            before = self._focus_state(api, hwnd, top_hwnd)
            if before is None:
                raise ShellError('SHELL_OPERATION_FAILED')
            if before[1] != hwnd:
                api.set_focus(hwnd)  # One exact own-widget alignment; no force/attach/retry.
            after = self._focus_state(api, hwnd, top_hwnd)
            if (after != (before[0], hwnd) or api.read(hwnd, self.limit) != value
                    or self.value_source() != value
                    or self._focus_state(api, hwnd, top_hwnd) != after):
                raise ShellError('SHELL_OPERATION_FAILED')
            self.current, self.code = True, None
            return True
        except Exception:
            self.current, self.code = False, 'SHELL_OPERATION_FAILED'
            if api is not None and hwnd is not None:
                self._clear(api, hwnd)
            return False
        finally:
            self.focus_aligning = False

    def attach(self, variable=None, *, align_focus=False):
        try:
            if type(align_focus) is not bool:
                raise ShellError('SHELL_OPERATION_FAILED')
            self.bindings = [('<Map>', self.widget.bind('<Map>', self._callback, add='+'))]
            self.bindings.append(('<Destroy>', self.widget.bind('<Destroy>', self.close, add='+')))
            if variable is not None:
                self.trace = (variable, variable.trace_add('write', self._callback))
            if variable is not None or align_focus:
                # Only the nonsecret Entry and four fixed update-menu buttons
                # align logical/native focus inside their already-active owned
                # root, after exact caption/value publication and readback.
                self.bindings.append(('<FocusIn>', self.widget.bind(
                    '<FocusIn>', self._focus_callback, add='+')))
            self.refresh()
        except Exception:
            # A partial Map subscription must never become a text provider
            # without its required actual-edit/Destroy subscriptions.
            self.close()
            self.current, self.code = False, 'SHELL_OPERATION_FAILED'
        return self

    def close(self, *unused):
        self.current, self.closed = False, True
        if self.trace is not None:
            variable, token = self.trace
            self.trace = None
            try:
                variable.trace_remove('write', token)
            except Exception:
                self.code = 'SHELL_OPERATION_FAILED'
        # This is a Tk-owned HWND. Never CloseHandle/DestroyWindow it here.


def mirror_installer_workspace_name(entry, variable):
    """Mirror only this exact new-workspace Entry/StringVar on Windows.

    Empty and otherwise invalid editable input is never changed by this helper.
    An unsupported value/provider is unavailable, not a normalized/truncated
    substitute. There is no auth/customer/password-field registration API.
    """
    if os.name != 'nt':
        return None
    try:
        import tkinter as tk
        from tkinter import ttk
        if (type(entry) is not ttk.Entry or type(variable) is not tk.StringVar
                or str(entry.cget('textvariable')) != str(variable)):
            return None
        def value():
            if str(entry.cget('textvariable')) != str(variable):
                raise ShellError('SHELL_OPERATION_FAILED')
            return variable.get()
        return _WidgetTextMirror(entry, value, limit=MAX_WIDGET_TEXT_UNITS).attach(variable)
    except Exception:
        return None


def mirror_update_action_buttons(buttons):
    """Mirror four fixed public menu captions and their owned logical focus."""
    if os.name != 'nt':
        return ()
    try:
        from tkinter import ttk
        if (type(buttons) is not tuple or len(buttons) != 4
                or any(type(button) is not ttk.Button or button.cget('text') != caption
                    for button, caption in zip(buttons, UPDATE_ACTION_CAPTIONS))):
            return ()
        result = []
        for button, caption in zip(buttons, UPDATE_ACTION_CAPTIONS):
            def value(widget=button, expected=caption):
                actual = widget.cget('text')
                if actual != expected:
                    raise ShellError('SHELL_OPERATION_FAILED')
                return actual
            result.append(_WidgetTextMirror(button, value, limit=128).attach(align_focus=True))
        return tuple(result)
    except Exception:
        return ()
