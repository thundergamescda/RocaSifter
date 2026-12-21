"""Pure fault/contract tests only; no DLL, COM, WSH or process execution.

The fake adapter proves requested control flow and resource accounting. It is
not a substitute for actual Windows SDK/COM/shortcut/known-folder acceptance.
"""
import ctypes
from dataclasses import replace
from pathlib import Path
import unittest
from unittest import mock

import station_windows_shell as shell


def sample():
    return shell._spec(
        target=r"C:\Users\Fictional\AppData\Local\Programs\StockAndSleeve\StockAndSleeve.exe",
        arguments=shell.quote_arguments([
            "--installed-record", r"C:\Users\Fictional\AppData\Local\StockAndSleeve\pilot-install.json",
        ]),
        working_directory=r"C:\Users\Fictional\AppData\Local\Programs\StockAndSleeve",
        icon_path=r"C:\Users\Fictional\AppData\Local\Programs\StockAndSleeve\StockAndSleeve.exe",
        icon_index=0, description="Stock & Sleeve fictional installation",
        show_command=1,
    )


LINK = Path(r"C:\Users\Fictional\OneDrive\Desktop\.stock-sleeve-owned-123.lnk")


class FakeFiles:
    def __init__(self):
        self.exists = False
        self.events = []
        self.snapshots = []
        self.counter = 0

    def require_new(self, path):
        self.events.append(("new", str(path)))
        if self.exists:
            raise shell.ShellError("SHELL_LINK_EXISTS")

    def require_program(self, info):
        self.events.append(("program", str(info.target)))

    def snapshot(self, path):
        self.events.append(("snapshot", str(path)))
        if not self.exists:
            raise shell.ShellError("SHELL_LINK_FILE_INVALID")
        self.counter += 1
        if self.snapshots:
            return self.snapshots.pop(0)
        return ("stable", b"same-owned-file")


class FakeAPI:
    def __init__(self, files=None, info=None):
        self.files = files or FakeFiles()
        self.info = info or sample()
        self.events = []
        self.initialize_result = 0
        self.create_result = 0
        self.query_result = 0
        self.save_result = 0
        self.load_result = 0
        self.fail_method = None
        self.fail_read = None
        self.cleanup_failures = set()
        self.next_link = 0
        self.last_link = None
        self.folders = {
            name: r"C:\Users\Fictional"
            for name, _ in shell.KNOWN_FOLDER_IDS
        }
        self.folders.update({
            "local_app_data": r"C:\Users\Fictional\AppData\Local",
            "roaming_app_data": r"C:\Users\Fictional\AppData\Roaming",
            "desktop": r"C:\Users\Fictional\OneDrive\Desktop",
            "programs": r"C:\Users\Fictional\AppData\Roaming\Microsoft\Windows\Start Menu\Programs",
        })

    def initialize(self):
        self.events.append(("initialize",))
        return self.initialize_result

    def uninitialize(self):
        self.events.append(("uninitialize",))
        if "uninitialize" in self.cleanup_failures:
            raise RuntimeError("PRIVATE underlying failure is not public")

    def create_link(self):
        self.next_link += 1
        self.last_link = "link" + str(self.next_link)
        self.events.append(("create", self.last_link))
        return self.create_result, self.last_link if self.create_result == 0 else None

    def query_persist(self, pointer):
        self.events.append(("query", pointer))
        return self.query_result, "persist" + pointer[4:] if self.query_result == 0 else None

    def release(self, pointer):
        self.events.append(("release", pointer))
        if pointer in self.cleanup_failures:
            raise RuntimeError("PRIVATE release failure")

    def set_text(self, pointer, method, value):
        self.events.append((method, pointer, value))
        return 0x80004005 if self.fail_method == method else 0

    def set_icon(self, pointer, value, index):
        self.events.append(("SetIconLocation", pointer, value, index))
        return 0x80004005 if self.fail_method == "SetIconLocation" else 0

    def set_show(self, pointer, value):
        self.events.append(("SetShowCmd", pointer, value))
        return 0x80004005 if self.fail_method == "SetShowCmd" else 0

    def save(self, pointer, path):
        self.events.append(("save", pointer, str(path)))
        self.files.exists = True  # A failed save may leave partial owned output.
        return self.save_result

    def load(self, pointer, path):
        self.events.append(("load", pointer, str(path)))
        return self.load_result

    def get_text(self, pointer, method):
        self.events.append((method, pointer))
        fields = {
            "GetPath": "target", "GetArguments": "arguments",
            "GetWorkingDirectory": "working_directory", "GetDescription": "description",
        }
        return (0x80004005 if self.fail_read == method else 0,
                str(getattr(self.info, fields[method])))

    def get_icon(self, pointer):
        self.events.append(("GetIconLocation", pointer))
        return 0, str(self.info.icon_path), self.info.icon_index

    def get_show(self, pointer):
        self.events.append(("GetShowCmd", pointer))
        return 0, self.info.show_command

    def known_folder(self, value):
        name = dict((guid, key) for key, guid in shell.KNOWN_FOLDER_IDS)[value]
        self.events.append(("folder", name))
        return 0, self.folders[name]


class PureArgumentsAndPaths(unittest.TestCase):
    def assert_code(self, code, callback):
        with self.assertRaises(shell.ShellError) as caught:
            callback()
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), code)

    def test_windows_quoting_preserves_empty_spaces_quotes_and_trailing_slash(self):
        cases = [
            ([""], '""'),
            (["--installed-record", r"C:\a b\file.json"],
             '"--installed-record" "C:\\a b\\file.json"'),
            (['a"b'], '"a\\"b"'),
            (["a\\", "two words\\"], '"a\\\\" "two words\\\\"'),
            (["&|^%"], '"&|^%"'),
            (["日本語", "shop sleeve"], '"日本語" "shop sleeve"'),
        ]
        for arguments, expected in cases:
            with self.subTest(arguments=arguments):
                self.assertEqual(shell.quote_arguments(arguments), expected)

    def test_invalid_argv_and_utf16_bound_fail_before_native(self):
        for arguments in ("one string", [], ["a\x00b"], ["x\n"], ["\ud800"], ["x" * 2049]):
            with self.subTest(kind=type(arguments).__name__):
                self.assert_code("SHELL_ARGUMENT_INVALID", lambda: shell.quote_arguments(arguments))
        self.assert_code("SHELL_ARGUMENT_INVALID", lambda: shell.quote_arguments(["😀" * 1025]))

    def test_direct_exe_only_and_closed_icon_working_directory_contract(self):
        values = dict(sample().__dict__)
        for change in (
            {"target": r"C:\Windows\System32\cmd.exe"},
            {"icon_path": r"C:\Windows\System32\shell32.dll"},
            {"working_directory": r"C:\Windows"},
            {"icon_index": True}, {"show_command": 7},
        ):
            with self.subTest(change=tuple(change)):
                with self.assertRaises(shell.ShellError):
                    shell._spec(**dict(values, **change))

    def test_unsafe_local_spellings_and_nonlinks_fail(self):
        for path in (
            r"\\server\share\x.lnk", r"\\?\C:\a.lnk", r"\\.\C:\a.lnk",
            r"C:relative.lnk", r"C:\a\..\b.lnk", r"C:\a.\b.lnk",
            r"C:\a\b.lnk:stream", r"C:\%TEMP%\x.lnk", r"C:\a\\b.lnk",
            r"C:\a\file.exe",
        ):
            with self.subTest(kind=path[:4]):
                with self.assertRaises(shell.ShellError):
                    shell._link_path(path)

    def test_unc_link_is_explicitly_unsupported_not_all_redirection_unsafe(self):
        self.assert_code("SHELL_NETWORK_DESTINATION_UNSUPPORTED",
                         lambda: shell._link_path(r"\\fictional\desktop\owned.lnk"))
        self.assertEqual(shell._link_path(LINK), LINK)

    def test_guid_layout_matches_sdk_little_endian_fields(self):
        guid = shell._GUID.from_text(shell.CLSID_SHELL_LINK)
        self.assertEqual(ctypes.sizeof(guid), 16)
        self.assertEqual((shell._GUID.Data1.offset, shell._GUID.Data2.offset,
                          shell._GUID.Data3.offset, shell._GUID.Data4.offset), (0, 4, 6, 8))
        self.assertEqual(guid.Data1, 0x00021401)
        self.assertEqual(bytes(guid.Data4), bytes.fromhex("c000000000000046"))

    def test_native_slots_include_iunknown_and_ipersist_inheritance(self):
        self.assertEqual(
            [shell.SHELL_LINK_SLOTS[key] for key in (
                "GetPath", "SetDescription", "SetWorkingDirectory", "GetArguments",
                "SetArguments", "GetShowCmd", "SetShowCmd", "GetIconLocation",
                "SetIconLocation", "Resolve", "SetPath",
            )], [3, 7, 9, 10, 11, 14, 15, 16, 17, 19, 20],
        )
        self.assertEqual([shell.PERSIST_FILE_SLOTS[key] for key in (
            "GetClassID", "Load", "Save", "SaveCompleted",
        )], [3, 5, 6, 7])


class AdapterFaultSchedules(unittest.TestCase):
    def assert_code(self, code, callback):
        with self.assertRaises(shell.ShellError) as caught:
            callback()
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_two_realistic_fake_sessions_balance_s_false_and_all_references(self):
        files = FakeFiles()
        api = FakeAPI(files)
        api.initialize_result = 1
        result = shell._create_with_adapters(LINK, sample(), api, files)
        self.assertEqual(result, sample())
        self.assertEqual([row for row in api.events if row[0] == "release"], [
            ("release", "persist1"), ("release", "link1"),
            ("release", "persist2"), ("release", "link2"),
        ])
        self.assertEqual(api.events.count(("uninitialize",)), 2)
        self.assertEqual(len([row for row in files.events if row[0] == "new"]), 2)
        self.assertFalse(any(row[0] == "Resolve" for row in api.events))

    def test_changed_mode_is_not_uninitialized_and_creates_no_object(self):
        api = FakeAPI()
        api.initialize_result = 0x80010106
        self.assert_code("SHELL_COM_APARTMENT",
                         lambda: shell._create_with_adapters(LINK, sample(), api, api.files))
        self.assertEqual(api.events, [("initialize",)])

    def test_other_init_failure_is_not_uninitialized(self):
        api = FakeAPI()
        api.initialize_result = 0x80004005
        self.assert_code("SHELL_COM_INITIALIZE",
                         lambda: shell._create_with_adapters(LINK, sample(), api, api.files))
        self.assertEqual(api.events, [("initialize",)])

    def test_query_failure_releases_only_acquired_shell_link_and_uninitializes(self):
        api = FakeAPI()
        api.query_result = 0x80004002
        self.assert_code("SHELL_COM_QUERY",
                         lambda: shell._create_with_adapters(LINK, sample(), api, api.files))
        self.assertEqual(api.events[-2:], [("release", "link1"), ("uninitialize",)])
        self.assertFalse(any(row[0] == "save" for row in api.events))

    def test_setter_failure_prevents_save_and_releases_every_acquired_reference(self):
        for method in ("SetPath", "SetArguments", "SetWorkingDirectory",
                       "SetDescription", "SetIconLocation", "SetShowCmd"):
            with self.subTest(method=method):
                api = FakeAPI()
                api.fail_method = method
                self.assert_code("SHELL_COM_METHOD",
                                 lambda: shell._create_with_adapters(LINK, sample(), api, api.files))
                self.assertEqual(api.events[-3:], [
                    ("release", "persist1"), ("release", "link1"), ("uninitialize",),
                ])
                self.assertFalse(any(row[0] == "save" for row in api.events))

    def test_save_s_false_is_adverse_and_partial_file_is_preserved_for_caller(self):
        api = FakeAPI()
        api.save_result = 1
        self.assert_code("SHELL_COM_SAVE",
                         lambda: shell._create_with_adapters(LINK, sample(), api, api.files))
        self.assertTrue(api.files.exists)
        self.assertFalse(any(row[0] == "load" for row in api.events))
        self.assertEqual(api.events[-3:], [
            ("release", "persist1"), ("release", "link1"), ("uninitialize",),
        ])

    def test_cleanup_fault_does_not_replace_primary_and_all_cleanup_is_attempted(self):
        api = FakeAPI()
        api.fail_method = "SetPath"
        api.cleanup_failures = {"persist1", "uninitialize"}
        error = self.assert_code(
            "SHELL_COM_METHOD",
            lambda: shell._create_with_adapters(LINK, sample(), api, api.files),
        )
        self.assertNotIn("PRIVATE", str(error))
        self.assertEqual(api.events[-3:], [
            ("release", "persist1"), ("release", "link1"), ("uninitialize",),
        ])

    def test_cleanup_fault_without_primary_prevents_success(self):
        api = FakeAPI()
        api.cleanup_failures = {"persist1"}
        self.assert_code("SHELL_COM_CLEANUP",
                         lambda: shell._create_with_adapters(LINK, sample(), api, api.files))
        self.assertTrue(api.files.exists)
        self.assertFalse(any(row[0] == "load" for row in api.events))

    def test_existing_destination_fails_before_com(self):
        api = FakeAPI()
        api.files.exists = True
        self.assert_code("SHELL_LINK_EXISTS",
                         lambda: shell._create_with_adapters(LINK, sample(), api, api.files))
        self.assertEqual(api.events, [])

    def test_load_failure_and_read_failure_are_adverse_with_cleanup(self):
        for failure in ("load", "GetArguments"):
            with self.subTest(failure=failure):
                api = FakeAPI()
                api.files.exists = True
                if failure == "load":
                    api.load_result = 0x80004005
                    code = "SHELL_COM_LOAD"
                else:
                    api.fail_read = failure
                    code = "SHELL_COM_READ"
                self.assert_code(code, lambda: shell._inspect_with_adapters(LINK, api, api.files))
                self.assertEqual(api.events[-3:], [
                    ("release", "persist1"), ("release", "link1"), ("uninitialize",),
                ])

    def test_readback_argument_change_cannot_pass_even_with_stable_file_snapshot(self):
        api = FakeAPI(info=replace(sample(), arguments='"--installed-record" "different"'))
        self.assert_code("SHELL_READBACK_MISMATCH",
                         lambda: shell._create_with_adapters(LINK, sample(), api, api.files))

    def test_changed_file_during_inspection_is_rejected(self):
        api = FakeAPI()
        api.files.exists = True
        api.files.snapshots = ["before", "different"]
        self.assert_code("SHELL_LINK_CHANGED",
                         lambda: shell._inspect_with_adapters(LINK, api, api.files))

    def test_known_folder_redirection_is_returned_and_apartment_is_balanced(self):
        api = FakeAPI()
        folders = shell._known_folders_with_adapter(api)
        self.assertEqual(str(folders.desktop), r"C:\Users\Fictional\OneDrive\Desktop")
        self.assertEqual(api.events.count(("uninitialize",)), 1)
        self.assertEqual([row[1] for row in api.events if row[0] == "folder"],
                         ["profile", "local_app_data", "roaming_app_data", "desktop", "programs"])
        self.assertFalse(any(row[0] == "create" for row in api.events))

    def test_known_folder_failure_still_uninitializes(self):
        api = FakeAPI()
        api.known_folder = lambda value: (0x80004005, "")
        self.assert_code("SHELL_KNOWN_FOLDER", lambda: shell._known_folders_with_adapter(api))
        self.assertEqual(api.events[-1], ("uninitialize",))


class NativeBoundaryWithoutNativeCalls(unittest.TestCase):
    def test_off_windows_guard_never_constructs_dll_adapter(self):
        with mock.patch.object(shell.sys, "platform", "linux"), \
                mock.patch.object(shell, "_Win32", side_effect=AssertionError("MUST_NOT_LOAD")):
            with self.assertRaises(shell.ShellError) as caught:
                shell.known_folders()
        self.assertEqual(caught.exception.code, "SHELL_WINDOWS_REQUIRED")

    def test_nonmain_thread_guard_never_constructs_dll_adapter(self):
        with mock.patch.object(shell.sys, "platform", "win32"), \
                mock.patch.object(shell.threading, "current_thread", return_value=object()), \
                mock.patch.object(shell, "_Win32", side_effect=AssertionError("MUST_NOT_LOAD")):
            with self.assertRaises(shell.ShellError) as caught:
                shell.known_folders()
        self.assertEqual(caught.exception.code, "SHELL_MAIN_THREAD_REQUIRED")

    def test_unexpected_adapter_failure_has_only_finite_public_code(self):
        with mock.patch.object(shell, "_runtime_api", side_effect=OSError("PRIVATE C:\\secret")):
            with self.assertRaises(shell.ShellError) as caught:
                shell.known_folders()
        self.assertEqual(str(caught.exception), "SHELL_OPERATION_FAILED")
        self.assertIsNone(caught.exception.__cause__)

    def test_known_folder_native_wrapper_frees_output_on_failure_and_success(self):
        # Only ctypes-owned memory and fake functions; no DLL/native function.
        for result in (0, 0x80004005):
            with self.subTest(result=result):
                buffer = ctypes.create_unicode_buffer(r"C:\Users\Fictional\OneDrive\Desktop")
                freed = []
                api = shell._Win32.__new__(shell._Win32)
                api.void = ctypes.c_void_p

                def fake_get(guid, flags, token, output):
                    ctypes.cast(output, ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.addressof(buffer)
                    return result

                api.shell = mock.Mock(SHGetKnownFolderPath=fake_get)
                api.ole = mock.Mock(CoTaskMemFree=lambda pointer: freed.append(pointer.value))
                with mock.patch.object(shell, "_native_guard"):
                    status, text = api.known_folder(shell.KNOWN_FOLDER_IDS[3][1])
                self.assertEqual(status, result)
                self.assertEqual(text, buffer.value if result == 0 else "")
                self.assertEqual(freed, [ctypes.addressof(buffer)])


    def test_local_app_data_resolver_is_fixed_balanced_and_fail_closed(self):
        selected = "f1b32785-6fba-4fcf-9d55-7b8e7f157091"
        poison = "FICTIONAL_PRIVATE C:\\never-export\\profile"
        for public in (False, True):
            with self.subTest(public=public):
                api = FakeAPI()
                api.folders["local_app_data"] = r"C:\Users\Fictional\Redirected\AppData\Local"
                original = api.known_folder
                def only_selected(folder_id):
                    self.assertEqual(folder_id, selected)
                    return original(folder_id)
                api.known_folder = mock.Mock(side_effect=only_selected)
                with mock.patch.object(shell, "_runtime_api", return_value=api):
                    actual = (shell.known_local_app_data() if public else
                              shell._local_app_data_with_adapter(api))
                self.assertEqual(str(actual), api.folders["local_app_data"])
                api.known_folder.assert_called_once_with(selected)
                self.assertEqual(api.events, [
                    ("initialize",), ("folder", "local_app_data"), ("uninitialize",)])
                self.assertFalse(any(row[0] in ("create", "query", "save", "load")
                                     for row in api.events))
        for result, value in ((0x80004005, poison), (1, ""),
                (0, ""), (0, r"C:\Users\Fictional\..\not-canonical")):
            with self.subTest(result=result, empty=value == ""):
                api = FakeAPI()
                api.known_folder = mock.Mock(return_value=(result, value))
                with mock.patch.object(shell, "_runtime_api", return_value=api):
                    with self.assertRaises(shell.ShellError) as caught:
                        shell.known_local_app_data()
                self.assertEqual(caught.exception.code, "SHELL_KNOWN_FOLDER")
                self.assertNotIn(poison, str(caught.exception))
                api.known_folder.assert_called_once_with(selected)
                self.assertEqual(api.events, [("initialize",), ("uninitialize",)])
        api = FakeAPI()
        api.initialize_result = 1  # S_FALSE still owns one balanced COM call.
        with mock.patch.object(shell, "_runtime_api", return_value=api):
            shell.known_local_app_data()
        self.assertEqual(api.events.count(("uninitialize",)), 1)
        api = FakeAPI()
        api.initialize_result = 0x80010106
        with mock.patch.object(shell, "_runtime_api", return_value=api):
            with self.assertRaises(shell.ShellError) as caught:
                shell.known_local_app_data()
        self.assertEqual(caught.exception.code, "SHELL_COM_APARTMENT")
        self.assertEqual(api.events, [("initialize",)])
        api = FakeAPI()
        api.cleanup_failures.add("uninitialize")
        with mock.patch.object(shell, "_runtime_api", return_value=api):
            with self.assertRaises(shell.ShellError) as caught:
                shell.known_local_app_data()
        self.assertEqual(caught.exception.code, "SHELL_COM_CLEANUP")
        self.assertEqual(api.events.count(("uninitialize",)), 1)
        original_error = shell.ShellError("SHELL_KNOWN_FOLDER")
        with mock.patch.object(shell, "_runtime_api", side_effect=original_error):
            with self.assertRaises(shell.ShellError) as caught:
                shell.known_local_app_data()
        self.assertIs(caught.exception, original_error)
        with mock.patch.object(shell, "_runtime_api", side_effect=OSError(poison)):
            with self.assertRaises(shell.ShellError) as caught:
                shell.known_local_app_data()
        self.assertEqual(str(caught.exception), "SHELL_OPERATION_FAILED")
        self.assertIsNone(caught.exception.__cause__)
        with mock.patch.object(shell.sys, "platform", "linux"), \
                mock.patch.object(shell, "_Win32", side_effect=AssertionError("MUST_NOT_LOAD")):
            with self.assertRaises(shell.ShellError) as caught:
                shell.known_local_app_data()
        self.assertEqual(caught.exception.code, "SHELL_WINDOWS_REQUIRED")
        with mock.patch.object(shell.sys, "platform", "win32"), \
                mock.patch.object(shell.threading, "current_thread", return_value=object()), \
                mock.patch.object(shell, "_Win32", side_effect=AssertionError("MUST_NOT_LOAD")):
            with self.assertRaises(shell.ShellError) as caught:
                shell.known_local_app_data()
        self.assertEqual(caught.exception.code, "SHELL_MAIN_THREAD_REQUIRED")



# Inert toolkit/SDK doubles below exercise the product mirror's actual gates.
# They do not prove TkChild native text interoperability on Windows.
class _TextTop:
    def __init__(self):
        self.hwnd, self.exists, self.mapped = 901, True, True

    def winfo_id(self):
        return self.hwnd

    def winfo_exists(self):
        return self.exists

    def winfo_ismapped(self):
        return self.mapped


class _TextWidget:
    def __init__(self, hwnd=101, *, text='', textvariable='PY_VAR_OWNED'):
        self.hwnd, self.text, self.textvariable = hwnd, text, textvariable
        self.exists, self.mapped = True, True
        self.bindings = []
        self.logical_focus, self.top = self, _TextTop()

    def winfo_exists(self):
        return self.exists

    def winfo_ismapped(self):
        return self.mapped

    def winfo_id(self):
        return self.hwnd

    def focus_get(self):
        return self.logical_focus

    def winfo_toplevel(self):
        return self.top

    def bind(self, event, callback, add=None):
        token = 'binding-' + str(len(self.bindings))
        self.bindings.append((event, callback, add, token))
        return token

    def cget(self, key):
        return {'text': self.text, 'textvariable': self.textvariable}[key]


class _TextVariable:
    def __init__(self, value='Native QA 012345abcdef'):
        self.value, self.traces, self.removed = value, {}, []

    def __str__(self):
        return 'PY_VAR_OWNED'

    def get(self):
        return self.value

    def trace_add(self, mode, callback):
        token = 'trace-' + str(len(self.traces))
        self.traces[token] = (mode, callback)
        return token

    def trace_remove(self, mode, token):
        self.removed.append((mode, token))
        del self.traces[token]

    def set(self, value):
        self.value = value
        for mode, callback in tuple(self.traces.values()):
            callback('PY_VAR_OWNED', '', mode)


class _TextAPI:
    def __init__(self, pid=4242, tid=987):
        self.identity = (pid, tid)
        self.values, self.events, self.write_results = {}, [], []
        self.window_valid, self.window_visible = True, True
        self.native_focus, self.root_hwnd, self.foreground_hwnd = 901, 902, 902
        self.CloseHandle = mock.Mock(side_effect=AssertionError('borrowed HWND must not close'))
        self.DestroyWindow = mock.Mock(side_effect=AssertionError('borrowed HWND must not destroy'))

    def valid(self, hwnd):
        self.events.append(('valid', hwnd))
        return self.window_valid

    def visible(self, hwnd):
        self.events.append(('visible', hwnd))
        return self.window_visible

    def owner(self, hwnd):
        self.events.append(('owner', hwnd))
        return self.identity

    def write(self, hwnd, text):
        self.events.append(('write', hwnd, text))
        result = self.write_results.pop(0) if self.write_results else True
        if result:
            self.values[hwnd] = text
        return result

    def read(self, hwnd, limit):
        self.events.append(('read', hwnd, limit))
        return self.values.get(hwnd, '')

    def focus(self):
        self.events.append(('focus', self.native_focus))
        return self.native_focus

    def set_focus(self, hwnd):
        self.events.append(('set-focus', hwnd))
        self.native_focus = hwnd

    def root(self, hwnd):
        self.events.append(('root', hwnd))
        return self.root_hwnd

    def foreground(self):
        self.events.append(('foreground', self.foreground_hwnd))
        return self.foreground_hwnd


class OwnedWidgetTextMirrorTests(unittest.TestCase):
    def context(self):
        # Process/native-thread/main-thread identities are controlled data only.
        stack = __import__('contextlib').ExitStack()
        stack.enter_context(mock.patch.object(shell.os, 'getpid', return_value=4242))
        stack.enter_context(mock.patch.object(shell.threading, 'get_native_id', return_value=987))
        main = object()
        stack.enter_context(mock.patch.object(shell.threading, 'current_thread', return_value=main))
        stack.enter_context(mock.patch.object(shell.threading, 'main_thread', return_value=main))
        return stack

    def mirror(self, widget=None, variable=None, api=None, limit=512):
        widget = widget or _TextWidget()
        variable = variable or _TextVariable()
        api = api or _TextAPI()
        factory = mock.Mock(return_value=api)
        mirror = shell._WidgetTextMirror(widget, variable.get, limit=limit, api_factory=factory)
        return mirror, widget, variable, api, factory

    def test_unmapped_widget_defers_all_native_effects_then_reflects_exact_unicode_and_empty(self):
        with self.context():
            mirror, widget, variable, api, factory = self.mirror()
            widget.mapped = False
            self.assertFalse(mirror.refresh())
            factory.assert_not_called()
            self.assertEqual(api.events, [])
            widget.mapped = True
            for value in ('Native QA 012345abcdef', '', 'Shop & Sleeve 日本語', '😀'*256):
                variable.value = value
                self.assertTrue(mirror.refresh())
                self.assertTrue(mirror.current)
                self.assertIsNone(mirror.code)
                self.assertEqual(api.values[101], value)
                self.assertEqual(variable.value, value)
            factory.assert_called_once_with()
            self.assertEqual([row for row in api.events if row[0] == 'write'],
                             [('write', 101, value) for value in
                              ('Native QA 012345abcdef', '', 'Shop & Sleeve 日本語', '😀'*256)])

    def test_process_native_thread_and_main_thread_drift_refuse_before_any_native_call(self):
        with self.context():
            for target, value in ((shell.os, 4243), (shell.threading, 988),
                                  (shell.threading, object())):
                mirror, widget, variable, api, factory = self.mirror()
                name = ('getpid' if target is shell.os else
                        'get_native_id' if type(value) is int else 'current_thread')
                with self.subTest(name=name), mock.patch.object(target, name, return_value=value):
                    self.assertFalse(mirror.refresh())
                self.assertFalse(mirror.current)
                self.assertEqual(mirror.code, 'SHELL_OPERATION_FAILED')
                factory.assert_not_called()
                self.assertEqual(api.events, [])

    def test_foreign_pid_tid_invisible_invalid_and_zero_hwnd_have_no_write(self):
        with self.context():
            for change in ('pid', 'tid', 'invalid', 'hidden', 'zero', 'destroyed'):
                mirror, widget, variable, api, factory = self.mirror()
                if change == 'pid':
                    api.identity = (9999, 987)
                elif change == 'tid':
                    api.identity = (4242, 999)
                elif change == 'invalid':
                    api.window_valid = False
                elif change == 'hidden':
                    api.window_visible = False
                elif change == 'zero':
                    widget.hwnd = 0
                else:
                    widget.exists = False
                with self.subTest(change=change):
                    self.assertFalse(mirror.refresh())
                    self.assertFalse(mirror.current)
                    self.assertFalse(any(row[0] == 'write' for row in api.events))
                    api.CloseHandle.assert_not_called()
                    api.DestroyWindow.assert_not_called()

    def test_owner_hwnd_and_source_bookends_prevent_stale_current_or_foreign_clear(self):
        with self.context():
            mirror, widget, variable, api, factory = self.mirror()
            api.owner = mock.Mock(side_effect=[(4242, 987), (9999, 987), (9999, 987)])
            self.assertFalse(mirror.refresh())
            self.assertFalse(any(row[0] == 'write' for row in api.events))
            mirror, widget, variable, api, factory = self.mirror()
            original_write = api.write
            def change_owner(hwnd, text):
                result = original_write(hwnd, text)
                api.identity = (9999, 987)
                return result
            api.write = change_owner
            self.assertFalse(mirror.refresh())
            self.assertEqual([row for row in api.events if row[0] == 'write'],
                             [('write', 101, variable.value)])
            self.assertFalse(mirror.current)  # No empty write to the now-foreign HWND.
            mirror, widget, variable, api, factory = self.mirror()
            original_write = api.write
            def change_hwnd(hwnd, text):
                result = original_write(hwnd, text)
                widget.hwnd = 202
                return result
            api.write = change_hwnd
            self.assertFalse(mirror.refresh())
            self.assertEqual([row for row in api.events if row[0] == 'write'],
                             [('write', 101, variable.value)])
            mirror, widget, variable, api, factory = self.mirror()
            original_read = api.read
            def change_source(hwnd, limit):
                result = original_read(hwnd, limit)
                variable.value = 'newer value'
                return result
            api.read = change_source
            self.assertFalse(mirror.refresh())
            self.assertFalse(mirror.current)
            self.assertEqual(variable.value, 'newer value')
            self.assertEqual(api.values[101], '')
            self.assertEqual([row for row in api.events if row[0] == 'write'][-1],
                             ('write', 101, ''))

    def test_invalid_or_oversized_edit_clears_only_owned_caption_without_rewriting_input(self):
        with self.context():
            for value in ('a\0b', 'line\nnext', '\tname', '\x7f', '\ud800',
                          'x'*513, '😀'*257, None, 42, True):
                mirror, widget, variable, api, factory = self.mirror()
                self.assertTrue(mirror.refresh())
                variable.value = value
                with self.subTest(kind=type(value).__name__):
                    self.assertFalse(mirror.refresh())
                    self.assertFalse(mirror.current)
                    self.assertEqual(mirror.code, 'SHELL_OPERATION_FAILED')
                    self.assertEqual(variable.value, value)
                    self.assertEqual(api.values[101], '')
            mirror, widget, variable, api, factory = self.mirror()
            self.assertTrue(mirror.refresh())
            previous = api.values[101]
            api.write_results = [False]
            variable.value = 'bad\0edit'
            self.assertFalse(mirror.refresh())
            self.assertEqual(api.values[101], previous)  # Failed clear remains adverse.
            self.assertFalse(mirror.current)
            self.assertEqual(variable.value, 'bad\0edit')

    def test_write_read_callback_and_factory_faults_remain_finite_and_never_claim_current(self):
        with self.context():
            for fault in ('write', 'readback', 'read', 'source', 'factory', 'clear'):
                mirror, widget, variable, api, factory = self.mirror()
                api.values[101] = 'stale caption'
                if fault == 'write':
                    api.write_results = [False, True]
                elif fault == 'readback':
                    api.read = mock.Mock(side_effect=['wrong caption', ''])
                elif fault == 'read':
                    api.read = mock.Mock(side_effect=OSError('PRIVATE C:\\secret token'))
                elif fault == 'source':
                    mirror.value_source = mock.Mock(side_effect=ValueError('PRIVATE secret'))
                elif fault == 'factory':
                    factory.side_effect = RuntimeError('PRIVATE provider detail')
                else:
                    api.write_results = [False, False]
                with self.subTest(fault=fault):
                    self.assertFalse(mirror._callback('name', '', 'write'))
                    self.assertFalse(mirror.current)
                    self.assertEqual(mirror.code, 'SHELL_OPERATION_FAILED')
                    self.assertNotIn('PRIVATE', mirror.code)
                    api.CloseHandle.assert_not_called()
                    api.DestroyWindow.assert_not_called()
            mirror, widget, variable, api, factory = self.mirror()
            self.assertTrue(mirror.refresh())
            widget.hwnd = 202
            before = list(api.events)
            self.assertFalse(mirror.refresh())
            self.assertEqual(api.events, before)  # Previously borrowed HWND never retargeted.

    def test_attach_tracks_actual_map_destroy_and_variable_tokens_close_never_closes_hwnd(self):
        with self.context():
            mirror, widget, variable, api, factory = self.mirror()
            self.assertIs(mirror.attach(variable), mirror)
            self.assertEqual([row[0] for row in widget.bindings], ['<Map>', '<Destroy>', '<FocusIn>'])
            self.assertTrue(all(row[2] == '+' for row in widget.bindings))
            self.assertNotIn('<Configure>', [row[0] for row in widget.bindings])
            self.assertEqual(mirror.trace[1], 'trace-0')
            variable.set('next exact input')
            self.assertEqual(api.values[101], 'next exact input')
            self.assertTrue(mirror.current)
            destroy = next(row[1] for row in widget.bindings if row[0] == '<Destroy>')
            destroy(object())
            self.assertTrue(mirror.closed)
            self.assertFalse(mirror.current)
            self.assertIsNone(mirror.trace)
            self.assertEqual(variable.removed, [('write', 'trace-0')])
            events = list(api.events)
            variable.set('after close')
            self.assertFalse(mirror._callback())
            mirror.close()
            self.assertEqual(api.events, events)
            self.assertEqual(variable.removed, [('write', 'trace-0')])
            api.CloseHandle.assert_not_called()
            api.DestroyWindow.assert_not_called()
            mirror, widget, variable, api, factory = self.mirror()
            mirror.attach(variable)
            variable.trace_remove = mock.Mock(side_effect=OSError('PRIVATE removal detail'))
            mirror.close()
            self.assertTrue(mirror.closed)
            self.assertFalse(mirror.current)
            self.assertEqual(mirror.code, 'SHELL_OPERATION_FAILED')

            for fault in ('destroy-binding', 'trace-after-registration'):
                mirror, widget, variable, api, factory = self.mirror()
                if fault == 'destroy-binding':
                    original_bind = widget.bind
                    def bind(event, callback, add=None):
                        if event == '<Destroy>':
                            raise RuntimeError('PRIVATE binding failure')
                        return original_bind(event, callback, add=add)
                    widget.bind = mock.Mock(side_effect=bind)
                else:
                    original_trace = variable.trace_add
                    def trace(mode, callback):
                        original_trace(mode, callback)
                        raise RuntimeError('PRIVATE trace registration failure')
                    variable.trace_add = mock.Mock(side_effect=trace)
                with self.subTest(fault=fault):
                    self.assertIs(mirror.attach(variable), mirror)
                    self.assertTrue(mirror.closed)
                    self.assertFalse(mirror.current)
                    self.assertEqual(mirror.code, 'SHELL_OPERATION_FAILED')
                    factory.assert_not_called()
                    saved_map = next(row[1] for row in widget.bindings if row[0] == '<Map>')
                    self.assertFalse(saved_map(object()))
                    variable.set('actual later edit after failed attachment')
                    self.assertFalse(mirror._callback())
                    self.assertFalse(mirror.current)
                    self.assertEqual(api.events, [])
                    factory.assert_not_called()
                    api.CloseHandle.assert_not_called()
                    api.DestroyWindow.assert_not_called()

            # A Map sample taken before native visibility cannot publish. The
            # later ordinary focus callback must use the real guarded refresh.
            mirror, widget, variable, api, factory = self.mirror(
                variable=_TextVariable('My shop'))
            widget.mapped = False
            mirror.attach(variable)
            factory.assert_not_called()
            callbacks = {row[0]: row[1] for row in widget.bindings}
            widget.mapped, api.window_visible = True, False
            self.assertFalse(callbacks['<Map>'](object()))
            self.assertFalse(mirror.current)
            self.assertFalse(any(row[0] == 'write' for row in api.events))
            api.window_visible = True
            self.assertTrue(callbacks['<FocusIn>'](object()))
            self.assertTrue(mirror.current)
            self.assertEqual(api.values[101], 'My shop')
            variable.set('actual edited name')
            self.assertEqual(api.values[101], 'actual edited name')
            mirror.close()
            events = list(api.events)
            self.assertFalse(callbacks['<FocusIn>'](object()))
            self.assertFalse(callbacks['<Map>'](object()))
            variable.set('edit after close')
            self.assertEqual(api.events, events)

            # Failure after registering FocusIn still closes the trace and
            # permanently fences every retained Map/Focus/edit callback.
            mirror, widget, variable, api, factory = self.mirror()
            widget.mapped = False
            original_bind = widget.bind
            def fail_focus(event, callback, add=None):
                result = original_bind(event, callback, add=add)
                if event == '<FocusIn>':
                    raise RuntimeError('PRIVATE focus registration failure')
                return result
            widget.bind = mock.Mock(side_effect=fail_focus)
            self.assertIs(mirror.attach(variable), mirror)
            self.assertTrue(mirror.closed)
            self.assertIsNone(mirror.trace)
            self.assertEqual(variable.removed, [('write', 'trace-0')])
            widget.mapped = True
            for event, callback, _add, _token in widget.bindings:
                self.assertFalse(callback(object()))
            variable.set('actual later edit')
            self.assertEqual(api.events, [])
            factory.assert_not_called()
            api.CloseHandle.assert_not_called()
            api.DestroyWindow.assert_not_called()

            for fault in ('hidden', 'foreign', 'thread', 'clear-failure'):
                with self.subTest(focus_unavailable=fault):
                    mirror, widget, variable, api, factory = self.mirror()
                    mirror.attach(variable)
                    focus = next(row[1] for row in widget.bindings
                                 if row[0] == '<FocusIn>')
                    if fault == 'hidden':
                        api.window_visible = False
                    elif fault == 'foreign':
                        api.identity = (4243, 987)
                    elif fault == 'clear-failure':
                        variable.value = 'PRIVATE invalid\nvalue'
                        api.write_results = [False]
                    before_writes = len([row for row in api.events if row[0] == 'write'])
                    if fault == 'thread':
                        with mock.patch.object(shell.threading, 'get_native_id', return_value=988):
                            self.assertFalse(focus(object()))
                    else:
                        self.assertFalse(focus(object()))
                    self.assertFalse(mirror.current)
                    if fault != 'clear-failure':
                        self.assertEqual(len([row for row in api.events if row[0] == 'write']),
                                         before_writes)
                    else:
                        self.assertEqual(variable.get(), 'PRIVATE invalid\nvalue')
                        self.assertEqual(api.events[-1], ('write', 101, ''))
                    api.CloseHandle.assert_not_called()
                    api.DestroyWindow.assert_not_called()

            # Real Tk keeps logical Entry focus separately from native top-level
            # focus. Publication alone must not be confused with target identity.
            mirror, widget, variable, api, factory = self.mirror(
                variable=_TextVariable('My shop'))
            mirror.attach(variable)
            focus = next(row[1] for row in widget.bindings if row[0] == '<FocusIn>')
            self.assertIs(widget.focus_get(), widget)
            self.assertEqual(api.native_focus, widget.top.hwnd)
            self.assertNotEqual(api.native_focus, widget.hwnd)
            self.assertEqual(api.values[widget.hwnd], 'My shop')
            self.assertTrue(focus(object()))
            self.assertEqual(api.native_focus, widget.hwnd)
            self.assertTrue(mirror.current)
            set_index = api.events.index(('set-focus', widget.hwnd))
            self.assertLess(api.events.index(('read', widget.hwnd, 512)), set_index)
            self.assertEqual(len([row for row in api.events if row[0] == 'set-focus']), 1)
            self.assertEqual(variable.get(), 'My shop')
            events_before = len([row for row in api.events if row[0] == 'set-focus'])
            self.assertTrue(focus(object()))  # Already aligned: no second SetFocus.
            self.assertEqual(len([row for row in api.events if row[0] == 'set-focus']),
                             events_before)

            for fault in ('logical-other', 'top-unmapped', 'top-missing',
                          'native-null', 'native-other', 'inactive', 'root-mismatch',
                          'top-owner', 'root-owner', 'focus-query'):
                with self.subTest(native_focus_refusal=fault):
                    mirror, widget, variable, api, factory = self.mirror(
                        variable=_TextVariable('My shop'))
                    mirror.attach(variable)
                    focus = next(row[1] for row in widget.bindings if row[0] == '<FocusIn>')
                    if fault == 'logical-other':
                        widget.logical_focus = None
                    elif fault == 'top-unmapped':
                        widget.top.mapped = False
                    elif fault == 'top-missing':
                        widget.top.exists = False
                    elif fault == 'native-null':
                        api.native_focus = 0
                    elif fault == 'native-other':
                        api.native_focus = 777
                    elif fault == 'inactive':
                        api.foreground_hwnd = 999
                    elif fault == 'root-mismatch':
                        api.root = lambda hwnd: 903 if hwnd == widget.top.hwnd else 902
                    elif fault in ('top-owner', 'root-owner'):
                        original_owner = api.owner
                        refused = widget.top.hwnd if fault == 'top-owner' else api.root_hwnd
                        api.owner = lambda hwnd, original=original_owner, refused=refused: (
                            (4243, 987) if hwnd == refused else original(hwnd))
                    else:
                        api.focus = mock.Mock(side_effect=OSError('PRIVATE focus query'))
                    self.assertFalse(focus(object()))
                    self.assertFalse(mirror.current)
                    self.assertEqual(mirror.code, 'SHELL_OPERATION_FAILED')
                    self.assertFalse(any(row[0] == 'set-focus' for row in api.events))
                    self.assertEqual(variable.get(), 'My shop')
                    api.CloseHandle.assert_not_called()
                    api.DestroyWindow.assert_not_called()

            for fault in ('set-raises', 'set-no-change', 'post-logical',
                          'post-foreground', 'post-source', 'post-close', 'reentrant'):
                with self.subTest(native_focus_bookend=fault):
                    mirror, widget, variable, api, factory = self.mirror(
                        variable=_TextVariable('My shop'))
                    mirror.attach(variable)
                    focus = next(row[1] for row in widget.bindings if row[0] == '<FocusIn>')
                    original_set = api.set_focus
                    def set_focus(hwnd, fault=fault):
                        self.assertFalse(mirror.current)
                        if fault == 'set-raises':
                            raise OSError('PRIVATE native focus detail')
                        if fault == 'set-no-change':
                            return
                        if fault == 'reentrant':
                            self.assertFalse(focus(object()))
                            self.assertTrue(mirror._callback())
                            self.assertFalse(mirror.current)
                        original_set(hwnd)
                        if fault == 'post-logical':
                            widget.logical_focus = None
                        elif fault == 'post-foreground':
                            api.foreground_hwnd = 999
                        elif fault == 'post-source':
                            variable.value = 'actual intervening edit'
                        elif fault == 'post-close':
                            mirror.close()
                    api.set_focus = mock.Mock(side_effect=set_focus)
                    result = focus(object())
                    self.assertEqual(result, fault == 'reentrant')
                    self.assertEqual(mirror.current, fault == 'reentrant')
                    self.assertFalse(mirror.focus_aligning)
                    api.set_focus.assert_called_once_with(widget.hwnd)
                    if fault != 'reentrant':
                        self.assertEqual(mirror.code, 'SHELL_OPERATION_FAILED')
                        self.assertNotIn('PRIVATE', mirror.code)
                    api.CloseHandle.assert_not_called()
                    api.DestroyWindow.assert_not_called()

            # Caption-only buttons retain their original Map/Destroy lifecycle.
            mirror, widget, variable, api, factory = self.mirror()
            mirror.attach()
            self.assertEqual([row[0] for row in widget.bindings], ['<Map>', '<Destroy>'])


    def test_update_buttons_align_only_qualified_logical_focus_and_fence_faults(self):
        from types import ModuleType
        tk, ttk = ModuleType('tkinter'), ModuleType('tkinter.ttk')
        class Button(_TextWidget):
            pass
        tk.ttk, ttk.Button = ttk, Button
        def setup():
            api = _TextAPI()
            buttons = tuple(Button(201+i, text=caption)
                for i, caption in enumerate(shell.UPDATE_ACTION_CAPTIONS))
            with mock.patch.object(shell, '_native_text_api', return_value=api):
                mirrors = shell.mirror_update_action_buttons(buttons)
            self.assertEqual(len(mirrors), 4)
            self.assertTrue(all(mirror.current for mirror in mirrors))
            for button in buttons:
                self.assertEqual([row[0] for row in button.bindings],
                    ['<Map>', '<Destroy>', '<FocusIn>'])
            return buttons, mirrors, api
        with self.context(), mock.patch.dict(shell.sys.modules,
                {'tkinter': tk, 'tkinter.ttk': ttk}), mock.patch.object(shell.os, 'name', 'nt'):
            buttons, mirrors, api = setup()
            for index, (button, mirror) in enumerate(zip(buttons, mirrors)):
                for other in buttons:
                    other.logical_focus = button
                api.native_focus = button.top.hwnd
                focus = next(row[1] for row in button.bindings if row[0] == '<FocusIn>')
                before = len([row for row in api.events if row[0] == 'set-focus'])
                self.assertTrue(focus(object()))
                self.assertEqual(api.native_focus, button.hwnd)
                self.assertEqual(api.values[button.hwnd], shell.UPDATE_ACTION_CAPTIONS[index])
                self.assertTrue(mirror.current)
                self.assertEqual(len([row for row in api.events if row[0] == 'set-focus']), before+1)
                self.assertTrue(focus(object()))
                self.assertEqual(len([row for row in api.events if row[0] == 'set-focus']), before+1)
            for fault in ('logical', 'hidden', 'pid', 'tid', 'foreground', 'readback',
                          'caption', 'clear', 'sibling', 'no-change', 'value-drift', 'close',
                          'post-foreground', 'reentrant'):
                with self.subTest(update_button_focus=fault):
                    buttons, mirrors, api = setup()
                    button, mirror = buttons[0], mirrors[0]
                    focus = next(row[1] for row in button.bindings if row[0] == '<FocusIn>')
                    api.events.clear()
                    if fault == 'logical':
                        button.logical_focus = buttons[1]
                    elif fault == 'hidden':
                        api.window_visible = False
                    elif fault == 'pid':
                        api.identity = (4243, 987)
                    elif fault == 'tid':
                        api.identity = (4242, 988)
                    elif fault == 'foreground':
                        api.foreground_hwnd = 999
                    elif fault == 'readback':
                        api.read = mock.Mock(return_value='FICTIONAL_PRIVATE_OTHER_CAPTION')
                    elif fault == 'caption':
                        button.text = 'FICTIONAL_PRIVATE_CHANGED_CAPTION'
                    elif fault == 'clear':
                        api.write_results = [False, False]
                    elif fault == 'sibling':
                        api.native_focus = buttons[1].hwnd
                    original_set = api.set_focus
                    def set_focus(hwnd):
                        self.assertFalse(mirror.current)
                        self.assertEqual(api.values[hwnd], shell.UPDATE_ACTION_CAPTIONS[0])
                        if fault == 'no-change':
                            api.events.append(('set-focus', hwnd))
                            return
                        if fault == 'reentrant':
                            self.assertFalse(focus(object()))
                            self.assertTrue(mirror._callback())
                            self.assertFalse(mirror.current)
                        original_set(hwnd)
                        if fault == 'value-drift':
                            button.text = 'FICTIONAL_PRIVATE_CHANGED_DURING_FOCUS'
                        elif fault == 'close':
                            mirror.close()
                        elif fault == 'post-foreground':
                            api.foreground_hwnd = 999
                    api.set_focus = mock.Mock(side_effect=set_focus)
                    result = focus(object())
                    self.assertEqual(result, fault == 'reentrant')
                    self.assertEqual(mirror.current, fault == 'reentrant')
                    self.assertFalse(mirror.focus_aligning)
                    self.assertLessEqual(api.set_focus.call_count, 1)
                    if fault not in ('no-change', 'value-drift', 'close', 'post-foreground', 'reentrant'):
                        api.set_focus.assert_not_called()
                    if not result:
                        self.assertEqual(mirror.code, 'SHELL_OPERATION_FAILED')
                    api.CloseHandle.assert_not_called()
                    api.DestroyWindow.assert_not_called()
            # Registration is complete or permanently fenced, even with a Map
            # callback already installed before the FocusIn subscription fails.
            buttons = tuple(Button(301+i, text=caption)
                for i, caption in enumerate(shell.UPDATE_ACTION_CAPTIONS))
            original_bind = buttons[0].bind
            def fail_focus(event, callback, add=None):
                if event == '<FocusIn>':
                    raise RuntimeError('FICTIONAL_PRIVATE_BIND_FAILURE')
                return original_bind(event, callback, add)
            buttons[0].bind = mock.Mock(side_effect=fail_focus)
            api = _TextAPI()
            with mock.patch.object(shell, '_native_text_api', return_value=api):
                mirrors = shell.mirror_update_action_buttons(buttons)
            self.assertTrue(mirrors[0].closed)
            for event, callback, unused, token in buttons[0].bindings:
                self.assertFalse(callback(object()))
            self.assertFalse(mirrors[0]._focus_callback(object()))
            self.assertFalse(mirrors[0].current)
            self.assertFalse(any(row[0] == 'set-focus' for row in api.events))
            # Other caption-only registrations keep their old lifecycle.
            mirror, widget, variable, api, factory = self.mirror()
            mirror.attach()
            self.assertEqual([row[0] for row in widget.bindings], ['<Map>', '<Destroy>'])
            self.assertTrue(mirror._callback())
            self.assertFalse(any(row[0] == 'set-focus' for row in api.events))
            mirror, widget, variable, api, factory = self.mirror()
            mirror.attach(align_focus=1)
            self.assertTrue(mirror.closed)
            self.assertEqual(widget.bindings, [])
            factory.assert_not_called()

    def test_sdk_text_signatures_are_exact_without_loading_a_native_library(self):
        from ctypes import wintypes as w
        from types import SimpleNamespace
        names = ('GetWindowThreadProcessId', 'IsWindow', 'IsWindowVisible',
                 'SetWindowTextW', 'GetWindowTextW', 'GetFocus', 'SetFocus',
                 'GetAncestor', 'GetForegroundWindow')
        api = SimpleNamespace(**{name: mock.Mock() for name in names})
        with mock.patch.object(ctypes, 'WinDLL', create=True,
                               side_effect=AssertionError('must not load DLL')):
            self.assertIs(shell._text_api_signatures(api), api)
        expected = {
            'GetWindowThreadProcessId': ([w.HWND, ctypes.POINTER(w.DWORD)], w.DWORD),
            'IsWindow': ([w.HWND], w.BOOL),
            'IsWindowVisible': ([w.HWND], w.BOOL),
            'SetWindowTextW': ([w.HWND, w.LPCWSTR], w.BOOL),
            'GetWindowTextW': ([w.HWND, w.LPWSTR, ctypes.c_int], ctypes.c_int),
            'GetFocus': ([], w.HWND),
            'SetFocus': ([w.HWND], w.HWND),
            'GetAncestor': ([w.HWND, w.UINT], w.HWND),
            'GetForegroundWindow': ([], w.HWND),
        }
        for name, (arguments, result) in expected.items():
            with self.subTest(name=name):
                self.assertEqual(getattr(api, name).argtypes, arguments)
                self.assertIs(getattr(api, name).restype, result)
                getattr(api, name).assert_not_called()

    def test_native_text_wrapper_uses_exact_read_count_error_and_owned_query_contract(self):
        from ctypes import wintypes as w
        from types import SimpleNamespace
        api = shell._NativeTextWin32.__new__(shell._NativeTextWin32)
        api.w = w
        def owner(hwnd, output):
            ctypes.cast(output, ctypes.POINTER(w.DWORD))[0] = 4242
            return 987
        user = SimpleNamespace(GetWindowThreadProcessId=mock.Mock(side_effect=owner),
                               IsWindow=mock.Mock(return_value=1),
                               IsWindowVisible=mock.Mock(return_value=1),
                               SetWindowTextW=mock.Mock(return_value=1),
                               GetWindowTextW=mock.Mock(),
                               GetFocus=mock.Mock(return_value=101),
                               SetFocus=mock.Mock(return_value=901),
                               GetAncestor=mock.Mock(return_value=902),
                               GetForegroundWindow=mock.Mock(return_value=902))
        api.api = user
        self.assertEqual(api.owner(101), (4242, 987))
        self.assertTrue(api.valid(101))
        self.assertTrue(api.visible(101))
        self.assertTrue(api.write(101, 'caption'))
        user.SetWindowTextW.assert_called_once_with(101, 'caption')
        self.assertEqual(api.focus(), 101)
        self.assertEqual(api.root(101), 902)
        self.assertEqual(api.foreground(), 902)
        self.assertIsNone(api.set_focus(101))
        user.GetFocus.assert_called_once_with()
        user.GetAncestor.assert_called_once_with(101, 2)
        user.GetForegroundWindow.assert_called_once_with()
        user.SetFocus.assert_called_once_with(101)
        for value, count, last_error, accepted in (
                ('', 0, 0, True), ('caption', 7, 0, True), ('😀', 2, 0, True),
                ('', 0, 5, False), ('', -1, 0, False), ('x'*9, 9, 0, False),
                ('caption', 6, 0, False), ('😀', 1, 0, False)):
            def read(hwnd, output, capacity, value=value, count=count):
                self.assertEqual((hwnd, capacity), (101, 10))
                output.value = value
                return count
            user.GetWindowTextW.side_effect = read
            with self.subTest(count=count, error=last_error), \
                    mock.patch.object(ctypes, 'set_last_error', create=True) as reset, \
                    mock.patch.object(ctypes, 'get_last_error', return_value=last_error, create=True):
                if accepted:
                    self.assertEqual(api.read(101, 8), value)
                else:
                    with self.assertRaises(shell.ShellError) as caught:
                        api.read(101, 8)
                    self.assertEqual(caught.exception.code, 'SHELL_READBACK_MISMATCH')
                reset.assert_called_once_with(0)

    def test_public_adapters_are_platform_type_variable_and_four_caption_restricted(self):
        from types import ModuleType
        tk = ModuleType('tkinter')
        ttk = ModuleType('tkinter.ttk')
        class Entry(_TextWidget):
            pass
        class Button(_TextWidget):
            pass
        tk.StringVar, tk.ttk = _TextVariable, ttk
        ttk.Entry, ttk.Button = Entry, Button
        with mock.patch.object(shell.os, 'name', 'posix'), \
                mock.patch('builtins.__import__', side_effect=AssertionError('no lazy import on nonWindows')):
            self.assertIsNone(shell.mirror_installer_workspace_name(object(), object()))
            self.assertEqual(shell.mirror_update_action_buttons(tuple()), ())
        # These deliberately injected toolkit classes test only exact public
        # dispatch restrictions. They are not real Tk widgets or native proof.
        with self.context(), mock.patch.dict(shell.sys.modules, {'tkinter': tk, 'tkinter.ttk': ttk}), \
                mock.patch.object(shell.os, 'name', 'nt'), \
                mock.patch.object(shell, '_native_text_api') as factory:
            api = _TextAPI()
            factory.return_value = api
            entry, variable = Entry(), _TextVariable()
            mirror = shell.mirror_installer_workspace_name(entry, variable)
            self.assertIsNotNone(mirror)
            self.assertTrue(mirror.current)
            self.assertEqual(api.values[101], variable.value)
            entry.textvariable = 'PY_VAR_FOREIGN'
            self.assertFalse(mirror.refresh())
            self.assertFalse(mirror.current)
            self.assertEqual(api.values[101], '')
            factory.reset_mock()
            class DerivedEntry(Entry):
                pass
            class DerivedVariable(_TextVariable):
                pass
            for wrong_entry, wrong_variable in ((object(), variable), (DerivedEntry(), variable),
                                                  (Entry(), DerivedVariable()),
                                                  (Entry(textvariable='other'), variable)):
                self.assertIsNone(shell.mirror_installer_workspace_name(wrong_entry, wrong_variable))
            factory.assert_not_called()
            buttons = tuple(Button(201+i, text=caption)
                            for i, caption in enumerate(shell.UPDATE_ACTION_CAPTIONS))
            mirrors = shell.mirror_update_action_buttons(buttons)
            self.assertEqual(len(mirrors), 4)
            self.assertTrue(all(item.current for item in mirrors))
            self.assertEqual([api.values[201+i] for i in range(4)],
                             list(shell.UPDATE_ACTION_CAPTIONS))
            buttons[0].text = 'changed caption'
            self.assertFalse(mirrors[0].refresh())
            self.assertEqual(api.values[201], '')
            factory.reset_mock()
            for wrong in (list(buttons), tuple(), buttons[:3], tuple(reversed(buttons)),
                          tuple([_TextWidget(301, text=shell.UPDATE_ACTION_CAPTIONS[0])]+list(buttons[1:]))):
                self.assertEqual(shell.mirror_update_action_buttons(wrong), ())
            factory.assert_not_called()


class SnapshotFileViewTests(unittest.TestCase):
    """Exercise the production reader with inert streams and metadata only."""

    @staticmethod
    def _info(**changes):
        from types import SimpleNamespace
        values = dict(st_dev=9, st_ino=(1 << 100) + 17,
                      st_mode=shell.stat.S_IFREG | 0o600, st_nlink=1,
                      st_size=8, st_mtime_ns=1700000000000000000,
                      st_ctime_ns=1700000000000000001,
                      st_birthtime_ns=1600000000000000000,
                      st_file_attributes=0x20)
        values.update(changes)
        return SimpleNamespace(**values)

    def _observe(self, views, *, raw=b"linkDATA", platform="nt", read_error=None):
        import io
        class InertStream(io.BytesIO):
            def __init__(self):
                super().__init__(raw)
                self.read_limits = []
                self.fileno_calls = 0
                self.close_calls = 0
            def fileno(self):
                self.fileno_calls += 1
                return 123
            def read(self, limit):
                self.read_limits.append(limit)
                if read_error is not None:
                    raise read_error
                return super().read(limit)
            def close(self):
                self.close_calls += 1
                super().close()
        stream = InertStream()
        path = r"C:\FictionalOwned\inert.lnk"
        with mock.patch.object(shell.os, "name", platform), \
                mock.patch.object(shell.os, "stat", side_effect=[views[0], views[3]]) as path_stat, \
                mock.patch.object(shell.os, "fstat", side_effect=[views[1], views[2]]) as fd_stat, \
                mock.patch("builtins.open", return_value=stream) as original_open:
            value, error = None, None
            try:
                value = shell._Files().snapshot(path)
            except BaseException as caught:
                error = caught
            observed = dict(path_calls=list(path_stat.call_args_list),
                            fd_calls=list(fd_stat.call_args_list),
                            open_calls=list(original_open.call_args_list),
                            path=path)
        return value, error, stream, observed

    def test_actual_snapshot_accepts_stable_windows_representation_difference_only(self):
        before = self._info(st_mode=shell.stat.S_IFREG | 0o666)
        opened = self._info(st_mode=shell.stat.S_IFREG | 0o444,
                            st_ctime_ns=1700000000000000099)
        result, error, stream, observed = self._observe((before, opened, opened, before))
        self.assertIsNone(error)
        self.assertEqual(result, (shell._Files._stamp(before),
                                  shell.hashlib.sha256(b"linkDATA").digest()))
        self.assertEqual(observed["path_calls"],
                         [mock.call(observed["path"], follow_symlinks=False)] * 2)
        self.assertEqual(observed["fd_calls"], [mock.call(123), mock.call(123)])
        self.assertEqual(observed["open_calls"], [mock.call(observed["path"], "rb")])
        self.assertEqual(stream.read_limits, [shell.MAX_LINK_BYTES + 1])
        self.assertEqual(stream.fileno_calls, 2)
        self.assertTrue(stream.closed)
        self.assertEqual(stream.close_calls, 1)
        self.assertGreater(before.st_ino, 1 << 64)
        self.assertGreater(before.st_birthtime_ns, 1 << 53)
        # Linux/other platforms retain full cross-API equality.
        result, error, stream, _ = self._observe((before,) * 4, platform="posix")
        self.assertIsNone(error)
        self.assertEqual(result[0], shell._Files._stamp(before))
        result, error, stream, _ = self._observe((before, opened, opened, before),
                                                platform="posix")
        self.assertIsNone(result)
        self.assertIs(type(error), shell.ShellError)
        self.assertEqual(error.code, "SHELL_LINK_CHANGED")
        self.assertEqual(stream.read_limits, [])
        self.assertTrue(stream.closed)

    def test_actual_snapshot_rejects_common_birth_and_same_api_drift(self):
        before = self._info()
        opened = self._info(st_mode=shell.stat.S_IFREG | 0o444,
                            st_ctime_ns=1700000000000000099)
        for field in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_birthtime_ns"):
            for index in (1, 2, 3):
                with self.subTest(field=field, view=index):
                    views = [before, opened, opened, before]
                    source = views[index]
                    changed = self._info(**source.__dict__)
                    setattr(changed, field, getattr(changed, field) + 1)
                    views[index] = changed
                    result, error, stream, _ = self._observe(views)
                    self.assertIsNone(result)
                    self.assertIs(type(error), shell.ShellError)
                    self.assertEqual(error.code, "SHELL_LINK_CHANGED")
                    self.assertTrue(stream.closed)
        for index, field in ((3, "st_ctime_ns"), (2, "st_ctime_ns"),
                             (3, "st_mode"), (2, "st_mode"),
                             (3, "st_file_attributes"), (2, "st_file_attributes")):
            with self.subTest(same_api=index, field=field):
                views = [before, opened, opened, before]
                changed = self._info(**views[index].__dict__)
                setattr(changed, field, getattr(changed, field) + 1)
                views[index] = changed
                result, error, stream, _ = self._observe(views)
                self.assertIsNone(result)
                self.assertIs(type(error), shell.ShellError)
                self.assertEqual(error.code, "SHELL_LINK_CHANGED")
                self.assertTrue(stream.closed)
        for index in range(4):
            with self.subTest(missing_birth=index):
                views = [before, opened, opened, before]
                changed = self._info(**views[index].__dict__)
                del changed.st_birthtime_ns
                views[index] = changed
                result, error, stream, _ = self._observe(views)
                self.assertIsNone(result)
                self.assertIs(type(error), shell.ShellError)
                self.assertEqual(error.code, "SHELL_LINK_CHANGED")
                self.assertTrue(stream.closed)

    def test_actual_snapshot_preserves_file_read_bound_hash_and_close_guards(self):
        before = self._info()
        opened = self._info(st_ctime_ns=1700000000000000099)
        invalid = (
            dict(st_mode=shell.stat.S_IFDIR | 0o700),
            dict(st_nlink=2), dict(st_file_attributes=0x400),
            dict(st_size=0), dict(st_size=shell.MAX_LINK_BYTES + 1),
        )
        for mutation in invalid:
            for index in (0, 1):
                with self.subTest(invalid=mutation, view=index):
                    views = [before, opened, opened, before]
                    views[index] = self._info(**mutation)
                    result, error, stream, observed = self._observe(views)
                    self.assertIsNone(result)
                    self.assertIs(type(error), shell.ShellError)
                    self.assertEqual(error.code, "SHELL_LINK_FILE_INVALID")
                    self.assertEqual(stream.read_limits, [])
                    if index == 0:
                        self.assertEqual(observed["open_calls"], [])
                        self.assertFalse(stream.closed)
                    else:
                        self.assertTrue(stream.closed)
        for raw in (b"short", b"x" * (shell.MAX_LINK_BYTES + 1)):
            result, error, stream, _ = self._observe((before, opened, opened, before), raw=raw)
            self.assertIsNone(result)
            self.assertIs(type(error), shell.ShellError)
            self.assertEqual(error.code, "SHELL_LINK_CHANGED")
            self.assertEqual(stream.read_limits, [shell.MAX_LINK_BYTES + 1])
            self.assertTrue(stream.closed)
        primary = OSError("inert-private-read-error")
        result, error, stream, _ = self._observe((before, opened, opened, before),
                                                read_error=primary)
        self.assertIsNone(result)
        self.assertIs(error, primary)
        self.assertTrue(stream.closed)
        self.assertEqual(stream.close_calls, 1)
        # Same-sized different bytes must give a different digest even when
        # the metadata is stable; callers compare this unchanged snapshot DTO.
        first, error, _, _ = self._observe((before, opened, opened, before), raw=b"linkDATA")
        second, other_error, _, _ = self._observe((before, opened, opened, before), raw=b"LINKdata")
        self.assertIsNone(error)
        self.assertIsNone(other_error)
        self.assertEqual(first[0], second[0])
        self.assertNotEqual(first[1], second[1])


if __name__ == "__main__":
    unittest.main()
