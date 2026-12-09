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


if __name__ == "__main__":
    unittest.main()
