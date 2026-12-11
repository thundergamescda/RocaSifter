"""Pure native-installer smoke-control oracles; all source-only and UNRUN.

No process, GUI, COM, Win32, installer or network action occurs in these cases.
Only inert temporary path fixtures and closed ordinary Python values are used.
Passing these helpers would not establish actual installer/native acceptance.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from tools import windows_native_installer_smoke as smoke


def _dialog_adapter(stack, case='delayed', phase='confirm'):
    """ctypes-owned SDK data/functions only; no DLL, window or input API runs."""
    import ctypes
    from ctypes import wintypes
    from unittest.mock import patch
    class GUI(ctypes.Structure):
        _fields_ = [('cbSize', wintypes.DWORD), ('flags', wintypes.DWORD),
            ('hwndActive', wintypes.HWND), ('hwndFocus', wintypes.HWND),
            ('hwndCapture', wintypes.HWND), ('hwndMenuOwner', wintypes.HWND),
            ('hwndMoveSize', wintypes.HWND), ('hwndCaret', wintypes.HWND), ('rcCaret', wintypes.RECT)]
    class KEY(ctypes.Structure):
        _fields_ = [('wVk', wintypes.WORD), ('wScan', wintypes.WORD),
            ('dwFlags', wintypes.DWORD), ('time', wintypes.DWORD), ('dwExtraInfo', ctypes.c_size_t)]
    class MOUSE(ctypes.Structure):
        _fields_ = [('dx', wintypes.LONG), ('dy', wintypes.LONG),
            ('mouseData', wintypes.DWORD), ('dwFlags', wintypes.DWORD),
            ('time', wintypes.DWORD), ('dwExtraInfo', ctypes.c_size_t)]
    class HARDWARE(ctypes.Structure):
        _fields_ = [('uMsg', wintypes.DWORD), ('wParamL', wintypes.WORD), ('wParamH', wintypes.WORD)]
    class UNION(ctypes.Union):
        _fields_ = [('ki', KEY), ('mi', MOUSE), ('hi', HARDWARE)]
    class INPUT(ctypes.Structure):
        _anonymous_ = ('u',)
        _fields_ = [('type', wintypes.DWORD), ('u', UNION)]
    state = {'clock': 0.0, 'sleeps': [], 'gui_calls': 0, 'foreground_calls': 0,
             'same_calls': 0, 'events': [], 'batches': [], 'navigation_inserted': False,
             'post_top_calls': 0}
    navigation_cases = ('nav_to_ok', 'nav_crlf_message', 'nav_no_transition', 'nav_throw', 'nav_partial_0', 'nav_partial_1', 'nav_partial_2', 'nav_partial_3', 'post_drift', 'nav_final_unowned_focus', 'nav_post_final_unowned_focus', 'nav_wrong_message', 'nav_wrong_buttons', 'nav_post_wrong_message', 'nav_post_buttons', 'nav_post_foreground_loss', 'nav_post_owner_change', 'nav_post_foreign_pair', 'nav_post_zero_pair', 'nav_post_final_foreign_pair', 'nav_post_final_zero_pair')
    def same(*args):
        state['same_calls'] += 1
        return not ((case == 'owner_change' and state['same_calls'] >= 3)
            or case == 'nav_post_owner_change' and state['navigation_inserted'])
    def gui_info(thread, output):
        state['gui_calls'] += 1
        state['gui_threads'].append(thread)
        if case == 'query_failure':
            return False
        focus = 201
        if case == 'delayed' and state['gui_calls'] <= 2:
            focus = 0
        elif case == 'null':
            focus = 0
        elif case == 'unowned':
            focus = 777
        elif case == 'nonbutton':
            focus = 203
        elif case == 'cancel' or (case == 'drift' and state['gui_calls'] >= 2):
            focus = 202
        elif case == 'other_button':
            focus = 204
        elif case == 'owner_change':
            focus = 0
        if case in navigation_cases:
            focus = 201 if state['navigation_inserted'] else 202
            if state['navigation_inserted'] and (case == 'nav_no_transition'
                    or case == 'post_drift' and state['gui_calls'] >= 4):
                focus = 202
        if (case == 'nav_final_unowned_focus' and state['gui_calls'] == 2
                or case == 'nav_post_final_unowned_focus' and state['gui_calls'] == 4):
            focus = 777
        if case == 'late_ready':
            state['clock'] = 3.0
        ctypes.cast(output, ctypes.POINTER(GUI)).contents.hwndFocus = focus
        return True
    def foreground():
        state['foreground_calls'] += 1
        if case == 'foreground_loss' or case == 'nav_post_foreground_loss' and state['navigation_inserted']:
            return 0
        if case == 'immediate_loss' and state['foreground_calls'] >= 4:
            return 0
        return 0 if state['foreground_calls'] == 1 else 100
    def send(count, events, size):
        batch = [(int(item.ki.wVk), int(item.ki.wScan), int(item.ki.dwFlags)) for item in events]
        state['batches'].append(batch)
        navigation = batch == [(0x10, 0, 0), (0x09, 0, 0), (0x09, 0, 2), (0x10, 0, 2)]
        if navigation and case == 'nav_throw':
            raise OSError('FICTIONAL_PRIVATE_UNOBSERVED_INSERTION')
        accepted = int(case.rsplit('_', 1)[1]) if navigation and case.startswith('nav_partial_') else count
        state['events'].extend(batch[:accepted])
        if navigation and accepted == 4:
            state['navigation_inserted'] = True
        return accepted
    def sleep(seconds):
        state['clock'] += seconds
        state['sleeps'].append(seconds)
    raw = b'FICTIONAL COMPILED IMAGE IDENTITY'
    ui = object.__new__(smoke._Win32)
    ui.ps = object()
    ui.cold = SimpleNamespace(_same=Mock(side_effect=same))
    ui.provision = SimpleNamespace(_read=Mock(return_value=raw))
    ui.gui_type, ui.key_type, ui.input_type = GUI, KEY, INPUT
    ui.input_events = 0
    ui.confirmation_navigation_requested = False
    ui.confirmation_navigation_completed = False
    ui.confirmation_navigation_events = 0
    ui.user = SimpleNamespace(GetGUIThreadInfo=Mock(side_effect=gui_info),
        GetForegroundWindow=Mock(side_effect=foreground),
        SetForegroundWindow=Mock(return_value=True),
        IsWindowVisible=Mock(return_value=case != 'invisible'),
        IsChild=Mock(side_effect=lambda parent, child: child in (201, 202, 203, 204)),
        GetDlgCtrlID=Mock(side_effect=lambda hwnd: {201: 1, 202: 2, 204: 7}.get(hwnd, 0)),
        SendInput=Mock(side_effect=send))
    state['top_pid_calls'] = 0
    state['gui_threads'] = []
    def owned_pid(hwnd):
        if hwnd == 100:
            state['top_pid_calls'] += 1
            call = state['top_pid_calls']
            if state['navigation_inserted']:
                state['post_top_calls'] += 1
                post = state['post_top_calls']
                if post == 3 and case in ('nav_post_foreign_pair', 'nav_post_zero_pair'):
                    return (9999, 88) if case == 'nav_post_foreign_pair' else (1234, 0)
                if post == 4 and case in ('nav_post_final_foreign_pair', 'nav_post_final_zero_pair'):
                    return (9999, 88) if case == 'nav_post_final_foreign_pair' else (1234, 0)
            if call == 3 and case in ('wait_foreign_owner', 'wait_zero_thread'):
                return (9999, 88) if case == 'wait_foreign_owner' else (1234, 0)
            if call == 4 and case in ('final_foreign_owner', 'final_zero_thread'):
                return (9999, 88) if case == 'final_foreign_owner' else (1234, 0)
        return (9999, 88) if hwnd == 777 else (1234, 77)
    ui._pid = Mock(side_effect=owned_pid)
    def window_class(hwnd):
        if hwnd == 777:
            raise AssertionError('Never read an unowned focus class')
        return '#32770' if hwnd == 100 else 'Static' if hwnd == 203 else 'Button'
    ui._class = Mock(side_effect=window_class)
    message = smoke.STOP_CONFIRM if phase == 'confirm' else smoke.STOP_COMPLETE
    def text(hwnd, limit=4096):
        if hwnd == 100:
            return 'Other application' if case == 'wrong_dialog' else smoke.STOP_TITLE
        wrong = case in ('wrong_message', 'nav_wrong_message') or (case == 'nav_post_wrong_message' and state['navigation_inserted'])
        if case == 'nav_crlf_message':
            return message.replace('\n', '\r\n')
        return 'FICTIONAL_PRIVATE_WRONG_MESSAGE' if wrong else message
    ui._text = Mock(side_effect=text)
    def children(parent):
        values = [201, 202, 203] if phase == 'confirm' else [201, 203]
        if case == 'nav_wrong_buttons' or case == 'nav_post_buttons' and state['navigation_inserted']:
            values = values + [204]
        return values
    ui._enum = Mock(side_effect=children)
    stack.enter_context(patch.object(smoke.time, 'monotonic', side_effect=lambda: state['clock']))
    stack.enter_context(patch.object(smoke.time, 'sleep', side_effect=sleep))
    return ui, smoke.digest(raw), state



class NativeInstallerSmokeHelperTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='native-installer-pure-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.folders = SimpleNamespace(local_app_data=self.root / 'Local App Data',
            desktop=self.root / 'OneDrive Desktop', programs=self.root / 'Start Menu Programs')
        self.metadata = {'schema': 2, 'kind': 'shared-native', 'version': '0.9.0',
                         'build_id': 'b' * 64}
        self.label = 'Native QA ' + 'a' * 12
        self.manifest_sha = 'c' * 64
        self.txid = 'd' * 32
        self.tag = self.metadata['version'] + '-' + self.txid[:12]
        self.profile = self.folders.local_app_data / 'StockAndSleeve' / 'Profiles' / self.tag
        self.program = self.folders.local_app_data / 'Programs' / 'StockAndSleeve' / self.tag / 'StockAndSleeve' / 'StockAndSleeve.exe'
        self.record_path = self.profile / 'native-install.json'
        self.record = {'schema': 2, 'launcher_kind': 'direct-exe-v2',
            'transaction_id': self.txid, 'tag': self.tag, 'workspace_label': self.label,
            'version': self.metadata['version'], 'build_id': self.metadata['build_id'],
            'program': str(self.program), 'profile': str(self.profile), 'port': 19001,
            'package_metadata_sha256': 'e' * 64, 'program_manifest_sha256': self.manifest_sha,
            'shortcuts': [{'location': location, 'mode': mode,
                'path': str(getattr(self.folders, location) /
                    (('Stop ' if mode == 'stop' else '') + 'Stock & Sleeve - ' + self.label + '.lnk'))}
                for location in ('desktop', 'programs') for mode in ('start', 'stop')]}
        self.record_raw = json.dumps(self.record, sort_keys=True,
            separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')
        self.receipt = {'format': 'stock-and-sleeve.native-install-receipt.v1',
            'schema': 1, 'transaction_id': self.txid, 'successful': True,
            'stage': 'COMPLETE', 'code': None, 'build_id': self.metadata['build_id'],
            'initializer': {'started': True, 'pid': 1234, 'waited': True,
                'returncode': 0, 'timed_out': False, 'terminated': False},
            'rollback': {'attempted': False, 'complete': True, 'retained_owned_entries': 0},
            'profile_path_state': 'normal-directory', 'program_path_state': 'normal-directory',
            'update_supported': False,
            'installation_record_sha256': hashlib.sha256(self.record_raw).hexdigest()}
        self.focus = {'pid': 1234, 'birth': 987654321, 'image_sha256': 'f' * 64,
            'visible': True, 'foreground': True, 'focus_owned': True,
            'title': 'Stock & Sleeve Setup - Choose workspace', 'class_name': 'TkTopLevel', 'button_ids': []}

    def check_focus(self, value, *, dialog=False):
        return smoke.validate_focus(value, 1234, 987654321, 'f' * 64, dialog=dialog)

    def check_record(self, value):
        return smoke.validate_record(value, self.folders, self.metadata, self.label, self.manifest_sha)

    def shortcut(self, *, location='desktop', mode='start'):
        # Independent exact CRT spelling: every token is quoted; record is a
        # filename with no trailing backslash or embedded quote.
        arguments = '"--installed-record" "' + str(self.record_path) + '"'
        if mode == 'stop':
            arguments += ' "--stop"'
        return {'target': str(self.program), 'arguments': arguments,
            'working_directory': str(self.program.parent), 'icon_path': str(self.program), 'icon_index': 0,
            'description': 'Stock & Sleeve workspace - ' + self.label + (' (stop)' if mode == 'stop' else ''),
            'show_command': 1}

    def test_focus_accepts_only_exact_owned_wizard_without_mutation(self):
        before = deepcopy(self.focus)
        self.check_focus(self.focus)
        self.check_focus(self.focus | {'title': 'Stock & Sleeve Setup - Installed'})
        self.assertEqual(self.focus, before)

    def test_focus_rejects_foreign_pid_birth_or_image(self):
        for field, value in (('pid', 4321), ('birth', 987654322), ('image_sha256', '0' * 64)):
            with self.subTest(field=field), self.assertRaises(smoke.NativeInstallerSmokeError):
                self.check_focus(self.focus | {field: value})
        # Bypass the native constructor entirely. Exercise the real adapter's
        # earliest owner gate using mocks that must remain untouched afterward.
        ui = object.__new__(smoke._Win32)
        ui.cold = SimpleNamespace(_same=Mock(return_value=False))
        ui.ps = object()
        ui.provision = SimpleNamespace(_read=Mock())
        ui.user = SimpleNamespace(SendInput=Mock())
        with self.assertRaises(smoke.NativeInstallerSmokeError):
            ui.focus(1, 1234, 987654321, self.program, 'f' * 64)
        ui.cold._same.assert_called_once_with(ui.ps, 1234, 987654321, self.program)
        ui.provision._read.assert_not_called()
        ui.user.SendInput.assert_not_called()

    def test_focus_requires_visible_foreground_and_same_process_focus(self):
        for field in ('visible', 'foreground', 'focus_owned'):
            for value in (False, None, 1):
                with self.subTest(field=field, value=value), self.assertRaises(smoke.NativeInstallerSmokeError):
                    self.check_focus(self.focus | {field: value})

        from contextlib import ExitStack
        # Actual focus()/send() code, not invented acceptance flags. All OS
        # entry points and process/file observations are inert adapter methods.
        with ExitStack() as stack:
            ui, image_sha, state = _dialog_adapter(stack, 'delayed')
            ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='confirm')
            self.assertEqual(ui.user.SendInput.call_count, 1)
            self.assertEqual(state['events'], [(0x0D, 0, 0), (0x0D, 0, 2)])
            self.assertEqual(ui.input_events, 2)
            self.assertEqual(ui.user.SetForegroundWindow.call_count, 1)
            self.assertEqual(state['sleeps'], [.1, .1, .15])
            self.assertEqual(state['gui_calls'], 4)  # Three samples + original full rejoin.
            ui.provision._read.assert_called_once_with(self.program, 512 * 1024 * 1024)
        failures = (
            ('null', 'STOP_DIALOG_FOCUS_NULL'), ('unowned', 'STOP_DIALOG_FOCUS_UNOWNED'),
            ('nonbutton', 'STOP_DIALOG_FOCUS_NONBUTTON'),
            ('cancel', 'EXACT_COMPLETION_SOLE_BUTTON_FOCUS_REQUIRED'),
            ('other_button', 'STOP_DIALOG_FOCUS_OTHER_BUTTON'),
            ('foreground_loss', 'STOP_DIALOG_NOT_FOREGROUND'),
            ('invisible', 'STOP_DIALOG_NOT_VISIBLE'))
        for case, code in failures:
            with self.subTest(adapter_state=case), ExitStack() as stack:
                selected_phase = 'complete' if case == 'cancel' else 'confirm'
                ui, image_sha, state = _dialog_adapter(stack, case, selected_phase)
                with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                    ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase=selected_phase)
                self.assertEqual(caught.exception.code, code)
                if case == 'cancel':
                    self.assertEqual(selected_phase, 'complete')
                    # Focus2 with sole enumerated Button1 is a candidate only.
                    self.assertEqual(state['gui_calls'], 2)  # ONE wait + ONE full join.
                    self.assertIsNone(ui.__dict__.get('_completion_focus_secondary'))
                    self.assertEqual(state['sleeps'], [])
                else:
                    self.assertLessEqual(state['gui_calls'], 21)
                self.assertLessEqual(state['sleeps'].count(.1), 20)
                self.assertLessEqual(ui.user.SetForegroundWindow.call_count, 1)
                self.assertFalse(state['events'])
                ui.user.SendInput.assert_not_called()
                self.assertNotIn('FICTIONAL_PRIVATE', str(caught.exception))
        for case, code in (('owner_change', 'ORIGINAL_WINDOW_PROCESS_REQUIRED'),
                ('query_failure', 'OWNED_FOCUS_QUERY_REQUIRED'),
                ('wrong_dialog', 'EXACT_WINDOW_CONTRACT_REQUIRED'),
                ('late_ready', 'STOP_DIALOG_READY_DEADLINE')):
            with self.subTest(adapter_state=case), ExitStack() as stack:
                ui, image_sha, state = _dialog_adapter(stack, case)
                with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                    ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='confirm')
                self.assertEqual(caught.exception.code, code)
                ui.user.SendInput.assert_not_called()
                self.assertLessEqual(ui.user.SetForegroundWindow.call_count, 1)


        # First original-HWND lookup is ours; the exact second returned pair
        # changes before GUI query. Neither foreign TID nor thread0 is queried.
        for case in ('wait_foreign_owner', 'wait_zero_thread'):
            with self.subTest(query_pair=case), ExitStack() as stack:
                ui, image_sha, state = _dialog_adapter(stack, case)
                with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                    ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='confirm')
                self.assertEqual(caught.exception.code, 'ORIGINAL_WINDOW_PROCESS_REQUIRED')
                self.assertEqual(state['top_pid_calls'], 3)
                self.assertEqual(state['gui_threads'], [])
                ui.user.GetGUIThreadInfo.assert_not_called()
                ui.user.SendInput.assert_not_called()
                self.assertFalse(state['events'])
                self.assertEqual(state['sleeps'], [])
                self.assertLessEqual(ui.user.SetForegroundWindow.call_count, 1)

        # Existing family: actual adapter/send path must report returned
        # partial insertions and a throwing call without inventing zero input.
        navigation = [(0x10, 0, 0), (0x09, 0, 0), (0x09, 0, 2), (0x10, 0, 2)]
        for accepted in range(4):
            with self.subTest(partial_navigation=accepted), ExitStack() as stack:
                ui, image_sha, state = _dialog_adapter(stack, 'nav_partial_' + str(accepted))
                with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                    ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='confirm')
                self.assertEqual(caught.exception.code, 'ORIGINAL_SENDINPUT_COMPLETE_REQUIRED')
                self.assertEqual(state['batches'], [navigation])
                self.assertEqual(state['events'], navigation[:accepted])
                self.assertEqual(ui.input_events, accepted)
                self.assertTrue(ui.confirmation_navigation_requested)
                self.assertFalse(ui.confirmation_navigation_completed)
                self.assertEqual(ui.confirmation_navigation_events, accepted)
                self.assertLessEqual(ui.user.SetForegroundWindow.call_count, 1)
        with ExitStack() as stack:
            ui, image_sha, state = _dialog_adapter(stack, 'nav_throw')
            with self.assertRaises(OSError):
                ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='confirm')
            self.assertEqual(state['batches'], [navigation])
            self.assertTrue(ui.confirmation_navigation_requested)
            self.assertFalse(ui.confirmation_navigation_completed)
            self.assertIsNone(ui.confirmation_navigation_events)
            self.assertEqual(ui.user.SendInput.call_count, 1)
        for case, code in (
                ('nav_no_transition', 'STOP_DIALOG_FOCUS_CANCEL'),
                ('nav_post_wrong_message', 'STOP_DIALOG_MESSAGE_MISMATCH'),
                ('nav_post_buttons', 'STOP_DIALOG_BUTTONS_MISMATCH'),
                ('nav_post_foreground_loss', 'STOP_DIALOG_NOT_FOREGROUND'),
                ('nav_post_owner_change', 'ORIGINAL_WINDOW_PROCESS_REQUIRED'),
                ('nav_post_final_unowned_focus', 'EXACT_FOREGROUND_FOCUS_OWNER_REQUIRED'),
                ('nav_post_foreign_pair', 'ORIGINAL_WINDOW_PROCESS_REQUIRED'),
                ('nav_post_zero_pair', 'ORIGINAL_WINDOW_PROCESS_REQUIRED'),
                ('nav_post_final_foreign_pair', 'ORIGINAL_WINDOW_PROCESS_REQUIRED'),
                ('nav_post_final_zero_pair', 'ORIGINAL_WINDOW_PROCESS_REQUIRED')):
            with self.subTest(post_navigation=case), ExitStack() as stack:
                ui, image_sha, state = _dialog_adapter(stack, case)
                with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                    ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='confirm')
                self.assertEqual(caught.exception.code, code)
                self.assertEqual(state['events'], navigation)
                self.assertEqual(ui.user.SendInput.call_count, 1)
                self.assertTrue(ui.confirmation_navigation_completed)
                self.assertEqual(ui.confirmation_navigation_events, 4)
                self.assertEqual(ui.user.SetForegroundWindow.call_count, 1)
                self.assertLessEqual(state['gui_calls'], 44)
                self.assertLessEqual(state['sleeps'].count(.1), 40)
                if case in ('nav_post_foreign_pair', 'nav_post_zero_pair'):
                    self.assertEqual(state['gui_threads'], [77, 77])
                if case in ('nav_post_final_foreign_pair', 'nav_post_final_zero_pair'):
                    self.assertEqual(state['gui_threads'], [77, 77, 77])
                self.assertNotIn('FICTIONAL_PRIVATE', str(caught.exception))

    def test_focus_rejects_unknown_fields_bad_types_and_wrong_window(self):
        variants = (self.focus | {'extra': True}, self.focus | {'pid': True},
            self.focus | {'birth': True}, self.focus | {'image_sha256': 'F' * 64},
            self.focus | {'title': 'Install Stock & Sleeve'},
            self.focus | {'title': 'Other application'}, self.focus | {'class_name': '#32770'},
            {key: value for key, value in self.focus.items() if key != 'focus_owned'})
        for index, value in enumerate(variants):
            with self.subTest(case=index), self.assertRaises(smoke.NativeInstallerSmokeError):
                self.check_focus(value)

    def test_dialog_requires_exact_stop_title_class_and_phase_button_ids(self):
        confirm = self.focus | {'title': 'Stock & Sleeve', 'class_name': '#32770', 'button_ids': [1, 2],
            'message': 'Save your card edits and close the Stock & Sleeve window before stopping.\n\n'
                       'Stop this installed workspace? Accepted work will finish first.'}
        complete = confirm | {'button_ids': [1],
            'message': 'Stock & Sleeve has stopped. Saved receipts and settings are kept.'}
        smoke.validate_dialog(confirm, 1234, 987654321, 'f' * 64, 'confirm')
        smoke.validate_dialog(complete, 1234, 987654321, 'f' * 64, 'complete')
        smoke.validate_dialog(complete | {'button_ids': [2]}, 1234, 987654321, 'f' * 64, 'complete')
        for phase, value in (('confirm', complete), ('complete', confirm),
                ('confirm', confirm | {'title': 'Install Stock & Sleeve'}),
                ('confirm', confirm | {'class_name': 'TkTopLevel'}),
                ('confirm', confirm | {'message': 'A different request must not receive Enter.'}),
                ('confirm', confirm | {'button_ids': [2, 1]}),
                ('confirm', confirm | {'button_ids': [1, 2, 7]}),
                ('complete', complete | {'button_ids': [True]}), ('unscoped', confirm)):
            with self.subTest(phase=phase, ids=value['button_ids']), self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke.validate_dialog(value, 1234, 987654321, 'f' * 64, phase)

        from contextlib import ExitStack
        for phase in ('confirm', 'complete'):
            with self.subTest(direct_phase=phase), ExitStack() as stack:
                ui, image_sha, state = _dialog_adapter(stack, 'ready', phase)
                ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase=phase)
                self.assertEqual(state['events'], [(0x0D, 0, 0), (0x0D, 0, 2)])
                self.assertEqual(ui.user.SendInput.call_count, 1)
                self.assertEqual(ui.user.SetForegroundWindow.call_count, 1)
                self.assertEqual(state['sleeps'], [.15])
        # A successful readiness sample never bypasses the original full
        # dialog contract, focused-IDOK rejoin, or immediate foreground gate.
        for case, code in (('post_drift', 'FOCUSED_OWNED_IDOK_REQUIRED'),
                ('immediate_loss', 'IMMEDIATE_KEY_OWNER_REQUIRED'),
                ('wrong_message', 'STOP_DIALOG_MESSAGE_MISMATCH')):
            with self.subTest(final_gate=case), ExitStack() as stack:
                ui, image_sha, state = _dialog_adapter(stack, case)
                with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                    ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='confirm')
                self.assertEqual(caught.exception.code, code)
                if case == 'post_drift':
                    self.assertEqual(state['events'], [(0x10, 0, 0), (0x09, 0, 0), (0x09, 0, 2), (0x10, 0, 2)])
                    self.assertTrue(ui.confirmation_navigation_completed)
                    self.assertEqual(ui.user.SendInput.call_count, 1)
                else:
                    self.assertFalse(state['events'])
                    ui.user.SendInput.assert_not_called()
        with ExitStack() as stack:
            ui, image_sha, state = _dialog_adapter(stack, 'ready', 'confirm')
            with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='complete')
            self.assertEqual(caught.exception.code, 'EXACT_COMPLETION_SOLE_BUTTON_FOCUS_REQUIRED')
            ui.user.SendInput.assert_not_called()


        # The authorized wait query succeeds, then the final snapshot lookup
        # returns a foreign owner or zero TID. No final GUI query is allowed.
        for case in ('final_foreign_owner', 'final_zero_thread'):
            with self.subTest(final_query_pair=case), ExitStack() as stack:
                ui, image_sha, state = _dialog_adapter(stack, case)
                with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                    ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='confirm')
                self.assertEqual(caught.exception.code, 'ORIGINAL_WINDOW_PROCESS_REQUIRED')
                self.assertEqual(state['top_pid_calls'], 4)
                self.assertEqual(state['gui_threads'], [77])
                self.assertEqual(ui.user.GetGUIThreadInfo.call_count, 1)
                ui.user.SendInput.assert_not_called()
                self.assertFalse(state['events'])
                self.assertEqual(state['sleeps'], [])
                self.assertLessEqual(ui.user.SetForegroundWindow.call_count, 1)

        navigation = [(0x10, 0, 0), (0x09, 0, 0), (0x09, 0, 2), (0x10, 0, 2)]
        enter = [(0x0D, 0, 0), (0x0D, 0, 2)]
        with ExitStack() as stack:
            ui, image_sha, state = _dialog_adapter(stack, 'nav_to_ok')
            ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='confirm')
            self.assertEqual(state['batches'], [navigation, enter])
            self.assertEqual(state['events'], navigation + enter)
            self.assertEqual(ui.input_events, 6)
            self.assertTrue(ui.confirmation_navigation_requested)
            self.assertTrue(ui.confirmation_navigation_completed)
            self.assertEqual(ui.confirmation_navigation_events, 4)
            self.assertEqual(state['gui_calls'], 4)
            self.assertEqual(ui.user.SetForegroundWindow.call_count, 1)
            self.assertEqual(ui.provision._read.call_count, 2)
            self.assertEqual(ui._enum.call_count, 2)
            self.assertEqual(state['sleeps'], [.15, .15])
        with ExitStack() as stack:
            ui, image_sha, state = _dialog_adapter(stack, 'ready')
            ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='confirm')
            self.assertEqual(state['batches'], [enter])
            self.assertFalse(ui.confirmation_navigation_requested)
            self.assertFalse(ui.confirmation_navigation_completed)
            self.assertEqual(ui.confirmation_navigation_events, 0)
        for case in ('nav_wrong_message', 'nav_wrong_buttons', 'nav_final_unowned_focus'):
            with self.subTest(before_navigation_contract=case), ExitStack() as stack:
                ui, image_sha, state = _dialog_adapter(stack, case)
                with self.assertRaises(smoke.NativeInstallerSmokeError):
                    ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='confirm')
                self.assertFalse(ui.confirmation_navigation_requested)
                ui.user.SendInput.assert_not_called()
        # COMPLETE admits either singleton control identifier only after the
        # same-snapshot focused HWND AND ID join. This is no provider-ID claim.
        import ctypes
        for sole_id, sole_hwnd, adapter_case in ((1, 201, 'ready'), (2, 202, 'cancel')):
            with self.subTest(complete_single_button=sole_id), ExitStack() as stack:
                ui, image_sha, state = _dialog_adapter(stack, adapter_case, 'complete')
                ui._enum.side_effect = lambda parent: [sole_hwnd, 203]
                ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='complete')
                self.assertEqual(state['batches'], [enter])
                self.assertEqual(state['events'], enter)
                self.assertEqual(ui.input_events, 2)
                self.assertEqual(state['gui_calls'], 2)
                self.assertEqual(ui._enum.call_count, 1)
                self.assertEqual(ui.user.GetDlgCtrlID.call_count, 3)
                self.assertEqual(ui.provision._read.call_count, 1)
                self.assertEqual(ui.user.SetForegroundWindow.call_count, 1)
                self.assertEqual(state['sleeps'], [.15])
                self.assertFalse(ui.confirmation_navigation_requested)
                self.assertFalse(ui.confirmation_navigation_completed)
                self.assertEqual(ui.confirmation_navigation_events, 0)
                self.assertIsNone(ui.__dict__.get('_completion_focus_secondary'))

        class PrivateCompletionText(str):
            def __eq__(self, unused):
                raise AssertionError('Never equality-match nonexact completion text')

        # Candidate ID2 cannot accept an error/unknown/other-phase body,
        # malformed set, unrelated HWND with the same ID, or a changing ID.
        for case in ('unknown', 'confirm-body', 'no-runtime', 'public-failure',
                'private-text', 'derived-text', 'empty', 'mixed', 'duplicate',
                'extra', 'arbitrary', 'bool-id', 'same-id-other-hwnd',
                'focused-id-drift', 'foreign-focus', 'full-null-focus', 'full-foreign-focus'):
            with self.subTest(complete_candidate_rejected=case), ExitStack() as stack:
                ui, image_sha, state = _dialog_adapter(stack, 'cancel', 'complete')
                children = ([203] if case == 'empty' else [201, 202, 203] if case == 'mixed'
                    else [202, 202, 203] if case == 'duplicate'
                    else [201, 202, 204, 203] if case == 'extra'
                    else [201, 203] if case == 'same-id-other-hwnd' else [202, 203])
                ui._enum.side_effect = lambda parent: children
                old_text = ui._text.side_effect
                body = (smoke.STOP_CONFIRM if case == 'confirm-body' else
                    'No background station is running for this installed workspace.' if case == 'no-runtime' else
                    smoke.STOP_PUBLIC_FAILURE if case == 'public-failure' else
                    PrivateCompletionText(smoke.STOP_COMPLETE) if case == 'derived-text' else
                    'FICTIONAL_PRIVATE_COMPLETE' if case in ('unknown', 'private-text') else
                    smoke.STOP_COMPLETE)
                ui._text.side_effect = lambda hwnd, limit=4096: body if hwnd == 203 else old_text(hwnd, limit)
                old_id = ui.user.GetDlgCtrlID.side_effect
                id_reads = []
                def selected_id(hwnd):
                    id_reads.append(hwnd)
                    if hwnd == 202:
                        if case == 'same-id-other-hwnd':
                            return 1
                        if case == 'bool-id' and id_reads.count(202) >= 2:
                            return True
                        if case == 'arbitrary' and id_reads.count(202) >= 2:
                            return 7
                        if case == 'focused-id-drift' and id_reads.count(202) >= 3:
                            return 1
                    return old_id(hwnd)
                ui.user.GetDlgCtrlID.side_effect = selected_id
                if case in ('full-null-focus', 'full-foreign-focus'):
                    old_gui = ui.user.GetGUIThreadInfo.side_effect
                    def final_focus(thread, output):
                        result = old_gui(thread, output)
                        if state['gui_calls'] >= 2:
                            ctypes.cast(output, ctypes.POINTER(ui.gui_type)).contents.hwndFocus = (
                                0 if case == 'full-null-focus' else 777)
                        return result
                    ui.user.GetGUIThreadInfo.side_effect = final_focus
                if case == 'foreign-focus':
                    old_owner = ui._pid.side_effect
                    ui._pid.side_effect = lambda hwnd: (9999, 88) if hwnd == 202 else old_owner(hwnd)
                with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                    ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='complete')
                if case in ('empty', 'mixed', 'duplicate', 'extra', 'arbitrary',
                        'bool-id', 'same-id-other-hwnd', 'focused-id-drift'):
                    self.assertEqual(caught.exception.code, 'EXACT_COMPLETION_SOLE_BUTTON_FOCUS_REQUIRED')
                self.assertLessEqual(state['gui_calls'], 22)
                self.assertEqual(state['batches'], [])
                self.assertEqual(state['events'], [])
                self.assertEqual(ui.input_events, 0)
                ui.user.SendInput.assert_not_called()
                self.assertFalse(ui.confirmation_navigation_requested)
                self.assertIsNone(ui.__dict__.get('_completion_focus_secondary'))
                self.assertNotIn('FICTIONAL_PRIVATE', str(caught.exception))
                # A normal full-join rejection has no second failure snapshot.
                self.assertLessEqual(ui._enum.call_count, 1)

        # New optional private role flags default False; nonbool/conflicting
        # roles fail before any GUI observation, with no acceptance flag DTO.
        for flags in ({'allow_complete_ack': 1},
                {'allow_confirm_cancel': True, 'allow_complete_ack': True}):
            with self.subTest(wait_role=flags), ExitStack() as stack:
                ui, image_sha, state = _dialog_adapter(stack, 'ready', 'complete')
                with self.assertRaises(smoke.NativeInstallerSmokeError):
                    ui._wait_dialog_focus(100, 1234, 987654321, self.program, **flags)
                ui.user.GetGUIThreadInfo.assert_not_called()
                ui.user.SendInput.assert_not_called()
        for flags in ({'completion_choice': 1, 'dialog': True},
                {'completion_choice': True, 'dialog': False},
                {'completion_choice': True, 'dialog': True, 'confirmation_choice': True},
                {'completion_choice': True, 'dialog': True, 'adverse_cancel': True}):
            with self.subTest(snapshot_role=flags), ExitStack() as stack:
                ui, image_sha, state = _dialog_adapter(stack, 'ready', 'complete')
                with self.assertRaises(smoke.NativeInstallerSmokeError):
                    ui._focus_snapshot(100, 1234, 987654321, self.program, image_sha, **flags)
                ui.user.GetGUIThreadInfo.assert_not_called()
                ui.user.SendInput.assert_not_called()
        with ExitStack() as stack:
            ui, image_sha, state = _dialog_adapter(stack, 'nav_to_ok')
            ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='confirm')
            # Model another observed owned Cancel state after the first real
            # adapter path. The retained request fact forbids a second batch.
            state['navigation_inserted'] = False
            with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='confirm')
            self.assertEqual(caught.exception.code, 'SINGLE_CONFIRM_NAVIGATION_REQUIRED')
            self.assertEqual(state['batches'], [navigation, enter])
            self.assertEqual(ui.user.SendInput.call_count, 2)
            self.assertEqual(ui.input_events, 6)

        # Failure-only diagnostics classify existing snapshot values. Exact LF
        # remains the only accepted message; even the exact CRLF form is adverse.
        crlf = smoke.STOP_CONFIRM.replace('\n', '\r\n')
        diagnostics = (
            (confirm | {'message': 'FICTIONAL_PRIVATE_DIAGNOSTIC'}, 'confirm',
             'STOP_DIALOG_MESSAGE_MISMATCH'),
            (confirm | {'button_ids': [1]}, 'confirm',
             'STOP_DIALOG_BUTTONS_MISMATCH'),
            (confirm | {'message': 'FICTIONAL_PRIVATE_DIAGNOSTIC', 'button_ids': [1]}, 'confirm',
             'STOP_DIALOG_MESSAGE_AND_BUTTONS_MISMATCH'),
            (confirm | {'message': crlf}, 'confirm',
             'STOP_DIALOG_MESSAGE_CRLF_MISMATCH'),
            (confirm | {'message': crlf, 'button_ids': [1]}, 'confirm',
             'STOP_DIALOG_MESSAGE_AND_BUTTONS_MISMATCH'),
            (confirm, 'complete', 'STOP_DIALOG_MESSAGE_AND_BUTTONS_MISMATCH'))
        for value, phase, code in diagnostics:
            with self.subTest(dialog_diagnostic=code, phase=phase), self.assertRaises(
                    smoke.NativeInstallerSmokeError) as caught:
                smoke.validate_dialog(value, 1234, 987654321, 'f' * 64, phase)
            self.assertEqual(caught.exception.code, code)
            self.assertNotIn('FICTIONAL_PRIVATE', str(caught.exception))
            partial = smoke._new_receipt()
            smoke._failure(partial, caught.exception)
            self.assertEqual(partial['safe_code'], code)
            self.assertNotIn('FICTIONAL_PRIVATE', json.dumps(partial))
        for message in (smoke.STOP_CONFIRM.replace('\n', '\r\n', 1),
                smoke.STOP_CONFIRM.replace('\n', '\r'),
                smoke.STOP_CONFIRM.replace('\n', '\r\r\n'),
                crlf + 'FICTIONAL_PRIVATE_SUFFIX'):
            with self.subTest(nonstandard_newline=True), self.assertRaises(
                    smoke.NativeInstallerSmokeError) as caught:
                smoke.validate_dialog(confirm | {'message': message},
                    1234, 987654321, 'f' * 64, 'confirm')
            self.assertEqual(caught.exception.code, 'STOP_DIALOG_MESSAGE_MISMATCH')
        self.assertTrue(smoke.validate_dialog(confirm, 1234, 987654321, 'f' * 64, 'confirm'))
        self.assertTrue(smoke.validate_dialog(complete, 1234, 987654321, 'f' * 64, 'complete'))
        with ExitStack() as stack:
            ui, image_sha, state = _dialog_adapter(stack, 'nav_crlf_message')
            with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='confirm')
            self.assertEqual(caught.exception.code, 'STOP_DIALOG_MESSAGE_CRLF_MISMATCH')
            self.assertFalse(ui.confirmation_navigation_requested)
            self.assertEqual(state['events'], [])
            ui.user.SendInput.assert_not_called()



        # This is a fixed public failure family, never permission to dismiss it.
        public_failure = smoke.STOP_PUBLIC_FAILURE
        known = confirm | {'message': public_failure, 'button_ids': [1]}
        with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
            smoke.validate_dialog(known, 1234, 987654321, 'f' * 64, 'confirm')
        self.assertEqual(caught.exception.code, 'STOP_DIALOG_KNOWN_PUBLIC_FAILURE')
        partial = smoke._new_receipt()
        smoke._failure(partial, caught.exception)
        self.assertEqual(partial['safe_code'], 'STOP_DIALOG_KNOWN_PUBLIC_FAILURE')
        self.assertNotIn(public_failure, json.dumps(partial))
        class DerivedText(str):
            pass
        for value, phase, code in (
                (known, 'complete', 'STOP_DIALOG_MESSAGE_MISMATCH'),
                (known | {'button_ids': [1, 2]}, 'confirm', 'STOP_DIALOG_MESSAGE_MISMATCH'),
                (known | {'message': ' ' + public_failure}, 'confirm',
                 'STOP_DIALOG_MESSAGE_AND_BUTTONS_MISMATCH'),
                (known | {'message': public_failure + ' '}, 'confirm',
                 'STOP_DIALOG_MESSAGE_AND_BUTTONS_MISMATCH'),
                (known | {'message': public_failure + '\r\n'}, 'confirm',
                 'STOP_DIALOG_MESSAGE_AND_BUTTONS_MISMATCH'),
                (known | {'message': public_failure + 'FICTIONAL_PRIVATE_SUFFIX'}, 'confirm',
                 'STOP_DIALOG_MESSAGE_AND_BUTTONS_MISMATCH'),
                (known | {'message': 'FICTIONAL_PRIVATE_UNKNOWN'}, 'confirm',
                 'STOP_DIALOG_MESSAGE_AND_BUTTONS_MISMATCH'),
                (known | {'message': DerivedText(public_failure)}, 'confirm',
                 'STOP_DIALOG_MESSAGE_AND_BUTTONS_MISMATCH'),
                (known | {'pid': 9999}, 'confirm', 'EXACT_FOREGROUND_FOCUS_OWNER_REQUIRED'),
                (known | {'focus_owned': False}, 'confirm', 'EXACT_FOREGROUND_FOCUS_OWNER_REQUIRED'),
                (known | {'foreground': False}, 'confirm', 'EXACT_FOREGROUND_FOCUS_OWNER_REQUIRED'),
                (known | {'title': 'Other window'}, 'confirm', 'EXACT_WINDOW_CONTRACT_REQUIRED'),
                (known | {'class_name': 'OtherClass'}, 'confirm', 'EXACT_WINDOW_CONTRACT_REQUIRED')):
            with self.subTest(public_failure_boundary=code, phase=phase):
                with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                    smoke.validate_dialog(value, 1234, 987654321, 'f' * 64, phase)
                self.assertEqual(caught.exception.code, code)
                self.assertNotIn('FICTIONAL_PRIVATE', str(caught.exception))
        with ExitStack() as stack:
            ui, image_sha, state = _dialog_adapter(stack, 'ready')
            ui._enum.side_effect = lambda parent: [201, 203]
            ui._text.side_effect = lambda hwnd, limit=4096: (
                smoke.STOP_TITLE if hwnd == 100 else public_failure)
            with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='confirm')
            self.assertEqual(caught.exception.code, 'STOP_DIALOG_KNOWN_PUBLIC_FAILURE')
            self.assertFalse(ui.confirmation_navigation_requested)
            self.assertFalse(ui.confirmation_navigation_completed)
            self.assertEqual(ui.confirmation_navigation_events, 0)
            self.assertEqual(state['events'], [])
            self.assertEqual(state['batches'], [])
            ui.user.SendInput.assert_not_called()

        # Fault-injected historical-policy backstop ONLY: the new natural
        # COMPLETE ID2 candidate no longer reaches the old Cancel deadline.
        # Force the old strict wait policy in these inert processing oracles,
        # retaining genuine 21 wait samples + ONE adverse snapshot arithmetic.
        # This is not a claim that current COMPLETE normally emits Cancel.
        import ctypes
        from unittest.mock import patch
        def inject_cancel_backstop(ui):
            original_wait = ui._wait_dialog_focus
            def injected_wait(hwnd, pid, birth, exe, *, allow_confirm_cancel=False,
                    allow_complete_ack=False):
                self.assertIs(allow_confirm_cancel, False)
                self.assertIs(allow_complete_ack, True)
                return original_wait(hwnd, pid, birth, exe,
                    allow_confirm_cancel=False, allow_complete_ack=False)
            ui._wait_dialog_focus = injected_wait
        families = (
            ('confirm', ('STOP_COMPLETE_VALID_MESSAGE_M001_LF', 'STOP_COMPLETE_VALID_BUTTONS_OK_CANCEL', 'STOP_COMPLETE_VALID_FOCUS_CANCEL')),
            ('complete', ('STOP_COMPLETE_VALID_MESSAGE_M002', 'STOP_COMPLETE_VALID_BUTTONS_OK_ONLY', 'STOP_COMPLETE_VALID_FOCUS_OK')),
            ('public', ('STOP_COMPLETE_VALID_MESSAGE_M004', 'STOP_COMPLETE_VALID_BUTTONS_OK_ONLY', 'STOP_COMPLETE_VALID_FOCUS_OK')),
            ('unknown', ('STOP_COMPLETE_VALID_MESSAGE_UNRECOGNIZED', 'STOP_COMPLETE_VALID_BUTTONS_OK_CANCEL', 'STOP_COMPLETE_VALID_FOCUS_CANCEL')),
            ('message-type', ('STOP_COMPLETE_SNAPSHOT_NOT_RETURNED', 'STOP_COMPLETE_GUARD_STATIC', 'STOP_COMPLETE_STATIC_ONE')),
            ('multiple-static', ('STOP_COMPLETE_SNAPSHOT_NOT_RETURNED', 'STOP_COMPLETE_GUARD_STATIC', 'STOP_COMPLETE_STATIC_MANY')),
            ('zero-static', ('STOP_COMPLETE_SNAPSHOT_NOT_RETURNED', 'STOP_COMPLETE_GUARD_STATIC', 'STOP_COMPLETE_STATIC_ZERO')),
            ('button-type', ('STOP_COMPLETE_SNAPSHOT_NOT_RETURNED', 'STOP_COMPLETE_GUARD_WINDOW_CONTRACT', 'STOP_COMPLETE_STATIC_ONE')),
            ('child-bound', ('STOP_COMPLETE_SNAPSHOT_NOT_RETURNED', 'STOP_COMPLETE_GUARD_ENUM_BOUND', 'STOP_COMPLETE_STATIC_UNREACHED')),
            ('child-owner', ('STOP_COMPLETE_SNAPSHOT_NOT_RETURNED', 'STOP_COMPLETE_GUARD_CHILD_OWNER', 'STOP_COMPLETE_STATIC_UNREACHED')),
            ('owner', ('STOP_COMPLETE_SNAPSHOT_NOT_RETURNED', 'STOP_COMPLETE_GUARD_ORIGINAL_PROCESS', 'STOP_COMPLETE_STATIC_UNREACHED')),
            ('zero-thread', ('STOP_COMPLETE_SNAPSHOT_NOT_RETURNED', 'STOP_COMPLETE_GUARD_ORIGINAL_PROCESS', 'STOP_COMPLETE_STATIC_UNREACHED')),
            ('query-fault', ('STOP_COMPLETE_SNAPSHOT_NOT_RETURNED', 'STOP_COMPLETE_ERROR_OS', 'STOP_COMPLETE_STATIC_UNREACHED')),
            ('query-false', ('STOP_COMPLETE_SNAPSHOT_NOT_RETURNED', 'STOP_COMPLETE_GUARD_FOCUS_QUERY', 'STOP_COMPLETE_STATIC_UNREACHED')),
            ('text-fault', ('STOP_COMPLETE_SNAPSHOT_NOT_RETURNED', 'STOP_COMPLETE_ERROR_OS', 'STOP_COMPLETE_STATIC_UNREACHED')),
            ('foreign-focus', ('STOP_COMPLETE_SNAPSHOT_NOT_RETURNED', 'STOP_COMPLETE_GUARD_FOCUS_OWNER', 'STOP_COMPLETE_STATIC_UNREACHED')),
            ('not-visible', ('STOP_COMPLETE_SNAPSHOT_NOT_RETURNED', 'STOP_COMPLETE_GUARD_FOCUS_OWNER', 'STOP_COMPLETE_STATIC_ONE')),
            ('not-foreground', ('STOP_COMPLETE_SNAPSHOT_NOT_RETURNED', 'STOP_COMPLETE_GUARD_FOCUS_OWNER', 'STOP_COMPLETE_STATIC_ONE')),
            ('wrong-title', ('STOP_COMPLETE_SNAPSHOT_NOT_RETURNED', 'STOP_COMPLETE_GUARD_WINDOW_CONTRACT', 'STOP_COMPLETE_STATIC_ONE')),
            ('final-owner', ('STOP_COMPLETE_SNAPSHOT_NOT_RETURNED', 'STOP_COMPLETE_GUARD_FINAL_OWNER', 'STOP_COMPLETE_STATIC_ONE')),
        )
        seen_buckets = set()
        for kind, expected_labels in families:
            with self.subTest(complete_adverse_followup=kind), ExitStack() as stack:
                ui, image_sha, state = _dialog_adapter(stack, 'cancel', 'complete')
                inject_cancel_backstop(ui)
                old_gui = ui.user.GetGUIThreadInfo.side_effect
                def query(thread, output):
                    result = old_gui(thread, output)
                    if state['gui_calls'] == 22:
                        if kind == 'query-fault':
                            raise OSError('FICTIONAL_PRIVATE_GUI_FAULT')
                        if kind == 'query-false':
                            return False
                        if kind in ('complete', 'public', 'foreign-focus'):
                            ctypes.cast(output, ctypes.POINTER(ui.gui_type)).contents.hwndFocus = (
                                777 if kind == 'foreign-focus' else 201)
                    return result
                ui.user.GetGUIThreadInfo.side_effect = query
                old_pid = ui._pid.side_effect
                def owner(hwnd):
                    if state['gui_calls'] >= 21 and hwnd == 100:
                        if kind == 'owner':
                            return 9999, 88
                        if kind == 'zero-thread':
                            return 1234, 0
                    return old_pid(hwnd)
                ui._pid.side_effect = owner
                def text(hwnd, limit=4096):
                    if hwnd == 100:
                        return ('Other window' if kind == 'wrong-title'
                            and state['gui_calls'] >= 22 else smoke.STOP_TITLE)
                    if hwnd == 203 and kind == 'text-fault':
                        raise OSError('FICTIONAL_PRIVATE_TEXT_READ')
                    return (smoke.STOP_CONFIRM if kind == 'confirm' else
                        smoke.STOP_COMPLETE if kind == 'complete' else
                        smoke.STOP_PUBLIC_FAILURE if kind == 'public' else
                        123 if kind == 'message-type' else 'FICTIONAL_PRIVATE_FOLLOWUP')
                ui._text.side_effect = text
                old_class = ui._class.side_effect
                ui._class.side_effect = lambda hwnd: 'Static' if hwnd == 205 else old_class(hwnd)
                if kind in ('complete', 'public'):
                    children = [201, 203]
                elif kind == 'zero-static':
                    children = [201, 202]
                elif kind == 'multiple-static':
                    children = [201, 202, 203, 205]
                elif kind == 'child-bound':
                    children = [201, 202] + [203] * 127
                elif kind == 'child-owner':
                    children = [201, 202, 777]
                else:
                    children = [201, 202, 203]
                ui._enum.side_effect = lambda parent: children
                old_id = ui.user.GetDlgCtrlID.side_effect
                ui.user.GetDlgCtrlID.side_effect = lambda hwnd: (
                    True if kind == 'button-type' and hwnd == 201 else old_id(hwnd))
                ui.user.IsWindowVisible.side_effect = lambda hwnd: (
                    not (kind == 'not-visible' and state['gui_calls'] >= 22))
                old_foreground = ui.user.GetForegroundWindow.side_effect
                ui.user.GetForegroundWindow.side_effect = lambda: (
                    0 if kind == 'not-foreground' and state['gui_calls'] >= 22 else old_foreground())
                old_same = ui.cold._same.side_effect
                ui.cold._same.side_effect = lambda *args: (
                    False if kind == 'final-owner' and state['gui_calls'] >= 22 else old_same(*args))
                with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                    ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='complete')
                primary = caught.exception
                self.assertEqual(primary.args, ('STOP_DIALOG_FOCUS_CANCEL',))
                private = ui.__dict__['_completion_focus_secondary']
                self.assertIs(private[0], primary)
                self.assertEqual(private[1], expected_labels)
                seen_buckets.add(ui.__dict__.get('_completion_static_bucket'))
                if kind in ('confirm', 'complete', 'public', 'unknown'):
                    self.assertEqual(ui._completion_focus_bucket, expected_labels[2])
                    self.assertEqual(ui.user.GetDlgCtrlID.call_count,
                        23 if kind in ('complete', 'public') else 24)
                self.assertEqual(state['gui_calls'], 21 if kind in ('owner', 'zero-thread') else 22)
                self.assertTrue(all(thread == 77 for thread in state['gui_threads']))
                self.assertLessEqual(len(state['sleeps']), 20)
                self.assertTrue(all(delay == .1 for delay in state['sleeps']))
                self.assertEqual(ui.user.SetForegroundWindow.call_count, 1)
                self.assertEqual(ui.provision._read.call_count, 1)
                self.assertEqual(ui._enum.call_count, 0 if kind in (
                    'owner', 'zero-thread', 'query-fault', 'query-false', 'foreign-focus') else 1)
                self.assertEqual(state['events'], [])
                self.assertEqual(state['batches'], [])
                self.assertFalse(ui.confirmation_navigation_requested)
                self.assertFalse(ui.confirmation_navigation_completed)
                self.assertEqual(ui.confirmation_navigation_events, 0)
                ui.user.SendInput.assert_not_called()
                partial = smoke._new_receipt()
                smoke._failure(partial, primary)
                smoke._close_owned_handles(ui, [], partial)
                self.assertTrue(partial['cleanup']['handles_closed'])
                ui._publish_completion_focus_diagnostic(partial, primary)
                self.assertTrue(partial['cleanup']['handles_closed'])
                self.assertEqual(partial['safe_code'], 'STOP_DIALOG_FOCUS_CANCEL')
                self.assertEqual(partial['primary_class'], 'NativeInstallerSmokeError')
                self.assertFalse(partial['successful'])
                self.assertEqual(partial['secondary_codes'], list(expected_labels))
                self.assertNotIn('FICTIONAL_PRIVATE', json.dumps(partial))
                self.assertNotIn('Followup', json.dumps(partial))
                self.assertNotIn(smoke.STOP_CONFIRM, json.dumps(partial))
                self.assertNotIn(smoke.STOP_PUBLIC_FAILURE, json.dumps(partial))
                self.assertNotIn('_completion_focus_secondary', ui.__dict__)
                # A second publication cannot duplicate an already consumed carrier.
                ui._publish_completion_focus_diagnostic(partial, primary)
                self.assertEqual(partial['secondary_codes'], list(expected_labels))
                for occupied in range(5, 9):
                    full = smoke._new_receipt()
                    prior = ['EXISTING_SECONDARY'] * occupied
                    full['secondary_codes'] = list(prior)
                    ui._completion_focus_secondary = (primary, expected_labels)
                    ui._publish_completion_focus_diagnostic(full, primary)
                    self.assertEqual(full['secondary_codes'],
                        prior + list(expected_labels[:8 - occupied]))
                    self.assertNotIn('_completion_static_bucket', ui.__dict__)
                    self.assertNotIn('_completion_focus_bucket', ui.__dict__)
        self.assertEqual(seen_buckets, {
            'STOP_COMPLETE_STATIC_UNREACHED', 'STOP_COMPLETE_STATIC_ZERO',
            'STOP_COMPLETE_STATIC_ONE', 'STOP_COMPLETE_STATIC_MANY'})


        class Poison:
            def __eq__(self, unused):
                raise AssertionError('Never compare an unowned carrier')

        class PoisonLabel(str):
            def __hash__(self):
                raise AssertionError('Never hash a nonexact label')

        valid_labels = ('STOP_COMPLETE_SNAPSHOT_RETURNED',
            'STOP_COMPLETE_FOLLOWUP_COMPLETE_FAMILY', 'STOP_COMPLETE_STATIC_ONE')
        with ExitStack() as stack:
            ui, image_sha, state = _dialog_adapter(stack, 'ready')
            primary = smoke.NativeInstallerSmokeError('STOP_DIALOG_FOCUS_CANCEL')
            other = smoke.NativeInstallerSmokeError('STOP_DIALOG_FOCUS_CANCEL')
            bad_carriers = (
                (other, valid_labels), (Poison(), valid_labels),
                (primary, 'STOP_COMPLETE_SNAPSHOT_RETURNED'),
                (primary, list(valid_labels)), (primary, valid_labels[:2]),
                (primary, valid_labels + ('STOP_COMPLETE_STATIC_ONE',)),
                (primary, (valid_labels[0], PoisonLabel(valid_labels[1]), valid_labels[2])),
                (primary, (valid_labels[0], 'FICTIONAL_PRIVATE_NOT_ALLOWED', valid_labels[2])),
                (primary, (valid_labels[1], valid_labels[0], valid_labels[2])),
                (primary, (valid_labels[0], valid_labels[1], valid_labels[0])),
                ['wrong-shape'])
            for carrier in bad_carriers:
                ui._completion_focus_secondary = carrier
                ui._completion_static_bucket = 'STOP_COMPLETE_STATIC_MANY'
                partial = smoke._new_receipt()
                smoke._failure(partial, primary)
                ui._publish_completion_focus_diagnostic(partial, primary)
                self.assertEqual(partial['secondary_codes'], [])
                self.assertEqual(partial['safe_code'], 'STOP_DIALOG_FOCUS_CANCEL')
                self.assertNotIn('_completion_focus_secondary', ui.__dict__)
                self.assertNotIn('_completion_static_bucket', ui.__dict__)
            # Existing cleanup diagnostics retain priority and their close fact.
            partial = smoke._new_receipt()
            smoke._failure(partial, primary)
            ui.close_handle = Mock(side_effect=smoke.NativeInstallerSmokeError('OWNED_HANDLE_CLOSE_REQUIRED'))
            smoke._close_owned_handles(ui, [999], partial)
            self.assertFalse(partial['cleanup']['handles_closed'])
            ui._completion_focus_secondary = (primary, valid_labels)
            ui._publish_completion_focus_diagnostic(partial, primary)
            self.assertEqual(partial['secondary_codes'],
                ['OWNED_HANDLE_CLOSE_REQUIRED', *valid_labels])
            self.assertFalse(partial['cleanup']['handles_closed'])
            self.assertEqual(partial['safe_code'], 'STOP_DIALOG_FOCUS_CANCEL')
            # A stale carrier never follows a successful normal COMPLETE pass.
            ui._completion_focus_secondary = (other, valid_labels)
            ui._text.side_effect = lambda hwnd, limit=4096: (
                smoke.STOP_TITLE if hwnd == 100 else smoke.STOP_COMPLETE)
            ui._enum.side_effect = lambda parent: [201, 203]
            ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='complete')
            self.assertIsNone(ui._completion_focus_secondary)
            self.assertEqual(len(state['batches']), 1)

        # Processing-stage oracles inject only an inert error/result at the
        # one already selected snapshot/classifier seam; no OS provider runs.
        def processing_fault(error, detail, *, classifier=False, malformed_return=False):
            with ExitStack() as stack:
                ui, image_sha, state = _dialog_adapter(stack, 'cancel', 'complete')
                inject_cancel_backstop(ui)
                if malformed_return:
                    ui._focus_snapshot = Mock(return_value={'FICTIONAL_PRIVATE': 'poison'})
                elif classifier:
                    stack.enter_context(patch.object(smoke, '_completion_focus_family', side_effect=error))
                else:
                    ui._focus_snapshot = Mock(side_effect=error)
                with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                    ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='complete')
                primary = caught.exception
                self.assertEqual(primary.args, ('STOP_DIALOG_FOCUS_CANCEL',))
                marker = ('STOP_COMPLETE_SNAPSHOT_RETURNED' if classifier or malformed_return
                    else 'STOP_COMPLETE_SNAPSHOT_NOT_RETURNED')
                bucket = 'STOP_COMPLETE_STATIC_ONE' if classifier else 'STOP_COMPLETE_STATIC_UNREACHED'
                wanted = (marker, detail, bucket)
                self.assertIs(ui._completion_focus_secondary[0], primary)
                self.assertEqual(ui._completion_focus_secondary[1], wanted)
                self.assertEqual(state['gui_calls'], 22 if classifier else 21)
                self.assertEqual(ui.provision._read.call_count, 1)
                self.assertEqual(ui.user.SetForegroundWindow.call_count, 1)
                self.assertEqual(state['batches'], [])
                self.assertEqual(state['events'], [])
                ui.user.SendInput.assert_not_called()
                self.assertFalse(ui.confirmation_navigation_requested)
                partial = smoke._new_receipt()
                smoke._failure(partial, primary)
                smoke._close_owned_handles(ui, [], partial)
                ui._publish_completion_focus_diagnostic(partial, primary)
                self.assertEqual(partial['safe_code'], 'STOP_DIALOG_FOCUS_CANCEL')
                self.assertEqual(partial['secondary_codes'], list(wanted))
                self.assertFalse(partial['successful'])
                self.assertNotIn('FICTIONAL_PRIVATE', json.dumps(partial))
                self.assertNotIn('_completion_static_bucket', ui.__dict__)

        guard_cases = (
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
        for guard, expected_detail in guard_cases:
            with self.subTest(mapped_owned_guard=guard):
                error = smoke.NativeInstallerSmokeError(guard)
                error.code = 'FICTIONAL_PRIVATE_IGNORED_CODE_ATTRIBUTE'
                processing_fault(error, expected_detail)
        processing_fault(smoke.NativeInstallerSmokeError('CLOSED_FOCUS_REQUIRED'),
            'STOP_COMPLETE_GUARD_FOCUS_SHAPE', classifier=True)
        processing_fault(RuntimeError('FICTIONAL_PRIVATE_CLASSIFIER'),
            'STOP_COMPLETE_ERROR_RUNTIME', classifier=True)
        processing_fault(None, 'STOP_COMPLETE_GUARD_FOCUS_SHAPE', malformed_return=True)

        class DerivedOS(OSError):
            pass

        hooks = []
        class HostileMeta(type):
            def __hash__(cls):
                hooks.append('hash')
                raise AssertionError('Never hash incoming exception type')
            def __eq__(cls, unused):
                hooks.append('equality')
                raise AssertionError('Never equality-match incoming exception type')

        class HostileError(RuntimeError, metaclass=HostileMeta):
            pass

        class OpaqueError(Exception):
            def __getattribute__(self, name):
                if name in ('code', 'message', '__class__'):
                    hooks.append('attribute')
                    raise AssertionError('Never inspect arbitrary exception attributes')
                return super().__getattribute__(name)
            def __str__(self):
                hooks.append('string')
                raise AssertionError('Never render arbitrary exception')

        for case, error, detail in (
                ('exact-os', OSError('FICTIONAL_PRIVATE_OS'), 'STOP_COMPLETE_ERROR_OS'),
                ('exact-value', ValueError('FICTIONAL_PRIVATE_VALUE'), 'STOP_COMPLETE_ERROR_VALUE'),
                ('exact-permission', PermissionError('FICTIONAL_PRIVATE_PERMISSION'), 'STOP_COMPLETE_ERROR_PERMISSION'),
                ('subclass', DerivedOS('FICTIONAL_PRIVATE_SUBCLASS'), 'STOP_COMPLETE_ERROR_UNEXPECTED'),
                ('hostile-type', HostileError('FICTIONAL_PRIVATE_HOSTILE'), 'STOP_COMPLETE_ERROR_UNEXPECTED'),
                ('opaque', OpaqueError('FICTIONAL_PRIVATE_OPAQUE'), 'STOP_COMPLETE_ERROR_UNEXPECTED')):
            with self.subTest(exception_taxonomy=case):
                processing_fault(error, detail)
        self.assertEqual(hooks, [])

        for args in ((), ('ORIGINAL_WINDOW_PROCESS_REQUIRED', 'extra'), (123,),
                (PoisonLabel('ORIGINAL_WINDOW_PROCESS_REQUIRED'),),
                ('FICTIONAL_PRIVATE_UNLISTED_GUARD',)):
            error = smoke.NativeInstallerSmokeError('unused')
            error.args = args
            error.code = 'FICTIONAL_PRIVATE_CODE_ATTRIBUTE'
            processing_fault(error, 'STOP_COMPLETE_NATIVE_ERROR_OPAQUE')
        with patch.object(smoke, '_exception_class', side_effect=RuntimeError('FICTIONAL_PRIVATE_MAP')):
            self.assertEqual(smoke._completion_focus_error_label(OSError('private')),
                'STOP_COMPLETE_ERROR_UNEXPECTED')
        with patch.object(smoke, '_exception_class', return_value=PoisonLabel('OSError')):
            self.assertEqual(smoke._completion_focus_error_label(OSError('private')),
                'STOP_COMPLETE_ERROR_UNEXPECTED')
        self.assertEqual(hooks, [])


        # Frozen public bodies describe presentation, never readiness/origin.
        expected_public_messages = (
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
        self.assertEqual(smoke.COMPLETION_PUBLIC_MESSAGES, expected_public_messages)
        self.assertEqual(len(expected_public_messages), 59)
        for text, label in expected_public_messages:
            dto = confirm | {'message': text, 'button_ids': [1]}
            before_dto = deepcopy(dto)
            self.assertEqual(smoke._completion_focus_family(dto,
                1234, 987654321, 'f' * 64, 'STOP_COMPLETE_VALID_FOCUS_OK'),
                (label, 'STOP_COMPLETE_VALID_BUTTONS_OK_ONLY', 'STOP_COMPLETE_VALID_FOCUS_OK'))
            self.assertEqual(dto, before_dto)
        self.assertEqual(smoke._completion_focus_family(confirm, 1234, 987654321, 'f' * 64),
            ('STOP_COMPLETE_VALID_MESSAGE_M001_LF', 'STOP_COMPLETE_VALID_BUTTONS_OK_CANCEL',
             'STOP_COMPLETE_VALID_FOCUS_UNAVAILABLE'))
        self.assertEqual(smoke._completion_focus_family(
            confirm | {'message': smoke.STOP_CONFIRM.replace('\n', '\r\n')},
            1234, 987654321, 'f' * 64),
            ('STOP_COMPLETE_VALID_MESSAGE_M001_CRLF', 'STOP_COMPLETE_VALID_BUTTONS_OK_CANCEL',
             'STOP_COMPLETE_VALID_FOCUS_UNAVAILABLE'))
        self.assertNotEqual('STOP_COMPLETE_VALID_MESSAGE_M001_LF', 'STOP_COMPLETE_VALID_MESSAGE_M001_CRLF')
        # Known message and button buckets are independent; no acceptance follows.
        self.assertEqual(smoke._completion_focus_family(
            confirm | {'message': smoke.STOP_COMPLETE}, 1234, 987654321, 'f' * 64),
            ('STOP_COMPLETE_VALID_MESSAGE_M002', 'STOP_COMPLETE_VALID_BUTTONS_OK_CANCEL',
             'STOP_COMPLETE_VALID_FOCUS_UNAVAILABLE'))
        for buttons, bucket in (
                ([1], 'STOP_COMPLETE_VALID_BUTTONS_OK_ONLY'),
                ([1, 2], 'STOP_COMPLETE_VALID_BUTTONS_OK_CANCEL'),
                ([2], 'STOP_COMPLETE_VALID_BUTTONS_CANCEL_ONLY'),
                ([], 'STOP_COMPLETE_VALID_BUTTONS_EMPTY'),
                ([1, 1], 'STOP_COMPLETE_VALID_BUTTONS_OTHER'),
                ([2, 1], 'STOP_COMPLETE_VALID_BUTTONS_OTHER'),
                ([1, 2, 7], 'STOP_COMPLETE_VALID_BUTTONS_OTHER'), ([7], 'STOP_COMPLETE_VALID_BUTTONS_OTHER')):
            self.assertEqual(smoke._completion_focus_family(
                confirm | {'message': 'FICTIONAL_PRIVATE_UNKNOWN', 'button_ids': buttons},
                1234, 987654321, 'f' * 64, 'STOP_COMPLETE_VALID_FOCUS_CANCEL'),
                ('STOP_COMPLETE_VALID_MESSAGE_UNRECOGNIZED', bucket, 'STOP_COMPLETE_VALID_FOCUS_CANCEL'))
        for body in (
                ' ' + smoke.STOP_CONFIRM, smoke.STOP_CONFIRM + ' ',
                smoke.STOP_CONFIRM.replace('\n', '\r'),
                smoke.STOP_CONFIRM.replace('\n', '\r\r\n'),
                smoke.STOP_CONFIRM + 'FICTIONAL_PRIVATE_SUFFIX',
                'The update is installed. Open the workspace shortcut when you are ready. It has not been restarted.',
                'The completed update has been recovered. Open the workspace shortcut when you are ready.',
                'The previous release has been recovered. Your saved workspace was kept. It has not been restarted.',
                'The unstarted update was rolled back. Open the workspace shortcut when you are ready.',
                'No update was installed. Your current workspace was kept.',
                'Save your card edits and close the Stock & Sleeve window before stopping.\n\nStop the local background station?',
                'FICTIONAL_PRIVATE_DYNAMIC_STATUS'):
            self.assertEqual(smoke._completion_focus_family(
                confirm | {'message': body}, 1234, 987654321, 'f' * 64),
                ('STOP_COMPLETE_VALID_MESSAGE_UNRECOGNIZED', 'STOP_COMPLETE_VALID_BUTTONS_OK_CANCEL',
                 'STOP_COMPLETE_VALID_FOCUS_UNAVAILABLE'))
        # Identical legacy/native completion bytes cannot identify their origin.
        self.assertEqual(smoke._completion_focus_family(
            complete, 1234, 987654321, 'f' * 64)[0], 'STOP_COMPLETE_VALID_MESSAGE_M002')
        new_hooks = []
        class NoHooksText(str):
            def __hash__(self):
                new_hooks.append('hash')
                raise AssertionError('Never hash observed or nonexact text')
            def __eq__(self, unused):
                new_hooks.append('equality')
                raise AssertionError('Never compare nonexact text')
        with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
            smoke._completion_focus_family(confirm | {'message': NoHooksText(smoke.STOP_CONFIRM)},
                1234, 987654321, 'f' * 64)
        self.assertEqual(caught.exception.code, 'EXACT_DIALOG_STATIC_REQUIRED')
        for bucket in (None, 'FICTIONAL_PRIVATE_FOCUS', NoHooksText('STOP_COMPLETE_VALID_FOCUS_OK')):
            self.assertEqual(smoke._completion_focus_family(
                complete, 1234, 987654321, 'f' * 64, bucket)[2],
                'STOP_COMPLETE_VALID_FOCUS_UNAVAILABLE')
        for bucket in ('STOP_COMPLETE_VALID_FOCUS_OK', 'STOP_COMPLETE_VALID_FOCUS_CANCEL',
                'STOP_COMPLETE_VALID_FOCUS_UNAVAILABLE'):
            self.assertEqual(smoke._completion_focus_family(
                complete, 1234, 987654321, 'f' * 64, bucket)[2], bucket)
        for buttons in ([True], ['1'], (1,)):
            with self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke._completion_focus_family(confirm | {'button_ids': buttons},
                    1234, 987654321, 'f' * 64)
        self.assertEqual(new_hooks, [])

        # All49 R12 fault labels remain available in their original mode.
        expected_fault_labels = frozenset((
            'STOP_COMPLETE_SNAPSHOT_RETURNED',
            'STOP_COMPLETE_SNAPSHOT_NOT_RETURNED',
            'STOP_COMPLETE_STATIC_UNREACHED',
            'STOP_COMPLETE_STATIC_ZERO',
            'STOP_COMPLETE_STATIC_ONE',
            'STOP_COMPLETE_STATIC_MANY',
            'STOP_COMPLETE_FOLLOWUP_CONFIRM_FAMILY',
            'STOP_COMPLETE_FOLLOWUP_COMPLETE_FAMILY',
            'STOP_COMPLETE_FOLLOWUP_PUBLIC_FAILURE',
            'STOP_COMPLETE_FOLLOWUP_VALID_UNRECOGNIZED_FAMILY',
            'STOP_COMPLETE_NATIVE_ERROR_OPAQUE',
            'STOP_COMPLETE_GUARD_ADVERSE_ROLE',
            'STOP_COMPLETE_GUARD_ORIGINAL_PROCESS',
            'STOP_COMPLETE_GUARD_FOCUS_QUERY',
            'STOP_COMPLETE_GUARD_FOCUS_OWNER',
            'STOP_COMPLETE_GUARD_CALLBACK',
            'STOP_COMPLETE_GUARD_ENUM_BOUND',
            'STOP_COMPLETE_GUARD_CHILD_OWNER',
            'STOP_COMPLETE_GUARD_WINDOW_CLASS',
            'STOP_COMPLETE_GUARD_TEXT_BOUND',
            'STOP_COMPLETE_GUARD_TEXT_READ',
            'STOP_COMPLETE_GUARD_STATIC',
            'STOP_COMPLETE_GUARD_FOCUS_BUTTON',
            'STOP_COMPLETE_GUARD_FOCUS_SHAPE',
            'STOP_COMPLETE_GUARD_EXPECTED_OWNER',
            'STOP_COMPLETE_GUARD_WINDOW_CONTRACT',
            'STOP_COMPLETE_GUARD_FINAL_OWNER',
            'STOP_COMPLETE_ERROR_FROZEN_CLI',
            'STOP_COMPLETE_ERROR_INSTALLER',
            'STOP_COMPLETE_ERROR_COLD',
            'STOP_COMPLETE_ERROR_OS',
            'STOP_COMPLETE_ERROR_TIMEOUT',
            'STOP_COMPLETE_ERROR_PROCESS_LOOKUP',
            'STOP_COMPLETE_ERROR_ACCESS_DENIED',
            'STOP_COMPLETE_ERROR_NO_SUCH_PROCESS',
            'STOP_COMPLETE_ERROR_ATTRIBUTE',
            'STOP_COMPLETE_ERROR_TYPE',
            'STOP_COMPLETE_ERROR_KEY',
            'STOP_COMPLETE_ERROR_VALUE',
            'STOP_COMPLETE_ERROR_RUNTIME',
            'STOP_COMPLETE_ERROR_IMPORT',
            'STOP_COMPLETE_ERROR_FILE_NOT_FOUND',
            'STOP_COMPLETE_ERROR_PERMISSION',
            'STOP_COMPLETE_ERROR_NOT_DIRECTORY',
            'STOP_COMPLETE_ERROR_IS_DIRECTORY',
            'STOP_COMPLETE_ERROR_BAD_ZIP',
            'STOP_COMPLETE_ERROR_LARGE_ZIP',
            'STOP_COMPLETE_ERROR_ARGUMENT',
            'STOP_COMPLETE_ERROR_UNEXPECTED',
        ))
        self.assertEqual(smoke.COMPLETION_FAULT_DIAGNOSTICS, expected_fault_labels)
        self.assertEqual(len(expected_fault_labels), 49)
        expected_exception_labels = (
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
        for trusted, label in expected_exception_labels:
            with patch.object(smoke, '_exception_class', return_value=trusted):
                self.assertEqual(smoke._completion_focus_error_label(OSError('FICTIONAL_PRIVATE')), label)
        fault_labels = ('STOP_COMPLETE_SNAPSHOT_NOT_RETURNED',
            'STOP_COMPLETE_GUARD_ORIGINAL_PROCESS', 'STOP_COMPLETE_STATIC_UNREACHED')
        valid_labels = ('STOP_COMPLETE_VALID_MESSAGE_M002',
            'STOP_COMPLETE_VALID_BUTTONS_OK_ONLY', 'STOP_COMPLETE_VALID_FOCUS_OK')
        with ExitStack() as stack:
            ui, image_sha, state = _dialog_adapter(stack, 'ready')
            primary = smoke.NativeInstallerSmokeError('STOP_DIALOG_FOCUS_CANCEL')
            other = smoke.NativeInstallerSmokeError('STOP_DIALOG_FOCUS_CANCEL')
            for labels in (
                    (valid_labels[0], fault_labels[1], valid_labels[2]),
                    (valid_labels[0], valid_labels[1], fault_labels[2]),
                    (fault_labels[0], valid_labels[1], fault_labels[2]),
                    (fault_labels[0], fault_labels[1], valid_labels[2]),
                    (valid_labels[1], valid_labels[0], valid_labels[2]),
                    (valid_labels[0], PoisonLabel(valid_labels[1]), valid_labels[2])):
                partial = smoke._new_receipt()
                smoke._failure(partial, primary)
                partial['secondary_codes'] = ['EXISTING_SECONDARY']
                ui._completion_focus_secondary = (primary, labels)
                ui._completion_static_bucket = 'STOP_COMPLETE_STATIC_ONE'
                ui._completion_focus_bucket = 'STOP_COMPLETE_VALID_FOCUS_OK'
                ui._publish_completion_focus_diagnostic(partial, primary)
                self.assertEqual(partial['secondary_codes'], ['EXISTING_SECONDARY'])
                self.assertNotIn('_completion_focus_secondary', ui.__dict__)
                self.assertNotIn('_completion_static_bucket', ui.__dict__)
                self.assertNotIn('_completion_focus_bucket', ui.__dict__)
            for mode in (fault_labels, valid_labels):
                for occupied in range(9):
                    partial = smoke._new_receipt()
                    smoke._failure(partial, primary)
                    prior = ['EXISTING_SECONDARY'] * occupied
                    partial['secondary_codes'] = list(prior)
                    ui._completion_focus_secondary = (primary, mode)
                    ui._publish_completion_focus_diagnostic(partial, primary)
                    self.assertEqual(partial['secondary_codes'], prior + list(mode[:8 - occupied]))
                    self.assertEqual(partial['safe_code'], 'STOP_DIALOG_FOCUS_CANCEL')
                    self.assertFalse(partial['successful'])
                ui._completion_focus_secondary = (other, mode)
                partial = smoke._new_receipt()
                ui._publish_completion_focus_diagnostic(partial, primary)
                self.assertEqual(partial['secondary_codes'], [])
            partial = smoke._new_receipt()
            smoke._failure(partial, primary)
            ui.close_handle = Mock(side_effect=smoke.NativeInstallerSmokeError('OWNED_HANDLE_CLOSE_REQUIRED'))
            smoke._close_owned_handles(ui, [999], partial)
            ui._completion_focus_secondary = (primary, valid_labels)
            ui._publish_completion_focus_diagnostic(partial, primary)
            self.assertEqual(partial['secondary_codes'],
                ['OWNED_HANDLE_CLOSE_REQUIRED', *valid_labels])
            self.assertFalse(partial['cleanup']['handles_closed'])
            self.assertEqual(partial['safe_code'], 'STOP_DIALOG_FOCUS_CANCEL')
        # A stale focus category is reset before the one adverse invocation.
        with ExitStack() as stack:
            ui, image_sha, state = _dialog_adapter(stack, 'cancel', 'complete')
            inject_cancel_backstop(ui)
            ui._completion_focus_bucket = 'STOP_COMPLETE_VALID_FOCUS_OK'
            ui._focus_snapshot = Mock(side_effect=smoke.NativeInstallerSmokeError('ORIGINAL_WINDOW_PROCESS_REQUIRED'))
            with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='complete')
            self.assertEqual(caught.exception.code, 'STOP_DIALOG_FOCUS_CANCEL')
            self.assertEqual(ui._completion_focus_bucket, 'STOP_COMPLETE_VALID_FOCUS_UNAVAILABLE')
            self.assertEqual(ui._completion_focus_secondary[1], fault_labels)
            self.assertEqual(state['gui_calls'], 21)
            ui.user.SendInput.assert_not_called()

        # Old direct/confirmation and post-navigation contexts get no follow-up.
        with ExitStack() as stack:
            ui, image_sha, state = _dialog_adapter(stack, 'cancel', 'confirm')
            with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                ui.focus(100, 1234, 987654321, self.program, image_sha, dialog=True)
            self.assertEqual(caught.exception.code, 'STOP_DIALOG_FOCUS_CANCEL')
            self.assertEqual(state['gui_calls'], 21)
            ui._enum.assert_not_called()
            self.assertIsNone(ui.__dict__.get('_completion_focus_secondary'))
        with ExitStack() as stack:
            ui, image_sha, state = _dialog_adapter(stack, 'nav_no_transition', 'confirm')
            with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='confirm')
            self.assertEqual(caught.exception.code, 'STOP_DIALOG_FOCUS_CANCEL')
            self.assertEqual(state['gui_calls'], 23)
            self.assertEqual(ui._enum.call_count, 1)
            self.assertEqual(len(state['batches']), 1)
            self.assertEqual(len(state['events']), 4)
            self.assertIsNone(ui.__dict__.get('_completion_focus_secondary'))
        class DerivedCancel(smoke.NativeInstallerSmokeError):
            pass
        for error in (DerivedCancel('STOP_DIALOG_FOCUS_CANCEL'),
                smoke.NativeInstallerSmokeError('STOP_DIALOG_NOT_VISIBLE'),
                RuntimeError('STOP_DIALOG_FOCUS_CANCEL')):
            with self.subTest(nonexact_cancel_type=type(error)), ExitStack() as stack:
                ui, image_sha, state = _dialog_adapter(stack, 'ready', 'complete')
                ui._wait_dialog_focus = Mock(side_effect=error)
                with self.assertRaises(type(error)) as caught:
                    ui.send(100, 1234, 987654321, self.program, image_sha, ('ENTER',), phase='complete')
                self.assertIs(caught.exception, error)
                self.assertIsNone(ui.__dict__.get('_completion_focus_secondary'))
                ui._enum.assert_not_called()
                ui.user.GetGUIThreadInfo.assert_not_called()
                ui.user.SendInput.assert_not_called()

    def test_action_vocabulary_is_finite_and_keeps_name_text_separate(self):
        self.assertEqual(smoke.action_keys('WIZARD_NAME', self.label), (('ALT', 'W'), ('CTRL', 'A'), ('TEXT', self.label)))
        self.assertEqual(smoke.action_keys('WIZARD_PRECONSENT'), (('ALT', 'I'),))
        self.assertEqual(smoke.action_keys('WIZARD_CONSENT_INSTALL'), (('ALT', 'C'), ('ALT', 'I')))
        self.assertEqual(smoke.action_keys('WIZARD_CLOSE'), (('ALT', 'N'),))
        self.assertEqual(smoke.action_keys('STOP_CONFIRM'), (('ENTER',),))
        self.assertEqual(smoke.action_keys('STOP_COMPLETE'), (('ENTER',),))

    def test_action_rejects_arbitrary_keys_or_non_fictional_name(self):
        for action in ('', 'AltF4', 'SEND_KEYS', 'STOP_CANCEL', None):
            with self.subTest(action=action), self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke.action_keys(action)
        for label in ('', 'My shop', self.label + '%', 'Native QA ' + 'G' * 12,
                      'Native QA ' + 'a' * 13, 'Native QA \n' + 'a' * 12,
                      'Native QA ' + '\ud800' * 12):
            with self.subTest(label_length=len(label)), self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke.action_keys('WIZARD_NAME', label)

        from contextlib import ExitStack
        # SHIFT_TAB is a private, full-confirmation-conditioned insertion;
        # neither the public action vocabulary nor an arbitrary send exposes it.
        with self.assertRaises(smoke.NativeInstallerSmokeError):
            smoke.action_keys('STOP_CONFIRM_SHIFT_TAB')
        with ExitStack() as stack:
            ui, image_sha, state = _dialog_adapter(stack, 'ready')
            with self.assertRaises(smoke.NativeInstallerSmokeError):
                ui.send(100, 1234, 987654321, self.program, image_sha, ('SHIFT_TAB',), phase='confirm')
            ui.user.SendInput.assert_not_called()

    def test_initializer_receipt_binds_exact_record_hash_and_real_success_shape(self):
        before = deepcopy(self.receipt)
        smoke.validate_initializer_success(self.receipt, self.record_raw, self.record)
        self.assertEqual(self.receipt, before)
        with self.assertRaises(smoke.NativeInstallerSmokeError):
            smoke.validate_initializer_success(self.receipt, self.record_raw + b' ', self.record)
        for field, value in (('transaction_id', '0' * 32), ('build_id', '0' * 64),
                             ('installation_record_sha256', '0' * 64)):
            with self.subTest(field=field), self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke.validate_initializer_success(self.receipt | {field: value}, self.record_raw, self.record)

    def test_initializer_receipt_rejects_unwaited_nonzero_timeout_or_weak_types(self):
        for field, value in (('started', False), ('pid', None), ('pid', True), ('waited', False),
                ('returncode', 1), ('returncode', None), ('returncode', False),
                ('timed_out', True), ('terminated', True)):
            candidate = deepcopy(self.receipt)
            candidate['initializer'][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke.validate_initializer_success(candidate, self.record_raw, self.record)
        candidate = deepcopy(self.receipt)
        candidate['initializer']['extra'] = 'not a child fact'
        with self.assertRaises(smoke.NativeInstallerSmokeError):
            smoke.validate_initializer_success(candidate, self.record_raw, self.record)

    def test_initializer_receipt_rejects_failure_rollback_and_schema_drift(self):
        variants = (self.receipt | {'successful': False}, self.receipt | {'stage': 'FAILED'},
            self.receipt | {'schema': True}, self.receipt | {'code': 'INSTALL_INITIALIZER_FAILED'},
            self.receipt | {'extra': True}, self.receipt | {'update_supported': True},
            self.receipt | {'program_path_state': 'unverified'},
            self.receipt | {'profile_path_state': 'absent'},
            self.receipt | {'rollback': {'attempted': True, 'complete': True, 'retained_owned_entries': 0}},
            self.receipt | {'rollback': {'attempted': False, 'complete': False, 'retained_owned_entries': 0}},
            self.receipt | {'rollback': {'attempted': False, 'complete': True, 'retained_owned_entries': False}})
        for index, candidate in enumerate(variants):
            with self.subTest(case=index), self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke.validate_initializer_success(candidate, self.record_raw, self.record)

    def test_record_requires_fresh_owned_paths_and_all_four_exact_link_pairs(self):
        before = deepcopy(self.record)
        self.check_record(self.record)
        self.assertEqual(self.record, before)
        self.assertEqual({(link['location'], link['mode']) for link in self.record['shortcuts']},
                         {('desktop', 'start'), ('desktop', 'stop'), ('programs', 'start'), ('programs', 'stop')})

    def test_record_rejects_wrong_build_label_program_profile_and_ports(self):
        variants = ({'build_id': '0' * 64}, {'program_manifest_sha256': '0' * 64},
            {'workspace_label': 'Native QA ' + '0' * 12}, {'schema': True}, {'launcher_kind': 'vbs-v1'},
            {'program': str(self.root / 'foreign' / 'StockAndSleeve.exe')},
            {'profile': str(self.root / 'foreign-profile')}, {'tag': self.tag + '-other'},
            {'version': '9.9.9'}, {'port': True}, {'port': 8765}, {'port': 8876}, {'port': 65536})
        for change in variants:
            with self.subTest(fields=tuple(change)), self.assertRaises(smoke.NativeInstallerSmokeError):
                self.check_record(self.record | change)

    def test_record_rejects_duplicate_missing_redirected_or_unknown_shortcuts(self):
        candidates = []
        missing = deepcopy(self.record); missing['shortcuts'].pop(); candidates.append(missing)
        duplicate = deepcopy(self.record); duplicate['shortcuts'][3] = deepcopy(duplicate['shortcuts'][0]); candidates.append(duplicate)
        foreign = deepcopy(self.record); foreign['shortcuts'][0]['path'] = str(self.root / 'foreign.lnk'); candidates.append(foreign)
        extra = deepcopy(self.record); extra['shortcuts'][0]['extra'] = 1; candidates.append(extra)
        unknown = deepcopy(self.record); unknown['shortcuts'][0]['location'] = 'startup'; candidates.append(unknown)
        bad_mode = deepcopy(self.record); bad_mode['shortcuts'][0]['mode'] = 'shell-command'; candidates.append(bad_mode)
        for index, candidate in enumerate(candidates):
            with self.subTest(case=index), self.assertRaises(smoke.NativeInstallerSmokeError):
                self.check_record(candidate)

    def test_shortcut_native_readback_requires_exact_start_and_stop_properties(self):
        for location in ('desktop', 'programs'):
            for mode in ('start', 'stop'):
                with self.subTest(location=location, mode=mode):
                    info = self.shortcut(location=location, mode=mode)
                    before = deepcopy(info)
                    smoke.validate_shortcut(info, self.record, self.folders, location, mode)
                    self.assertEqual(info, before)

    def test_shortcut_rejects_shell_hosts_args_icons_and_display_mismatches(self):
        info = self.shortcut()
        variants = ({'target': str(self.root / 'cmd.exe')}, {'target': str(self.root / 'wscript.exe')},
            {'arguments': '--installed-record ' + str(self.record_path)}, {'arguments': info['arguments'] + ' "--stop"'},
            {'working_directory': str(self.root)}, {'icon_path': str(self.root / 'other.ico')},
            {'icon_index': True}, {'icon_index': 1}, {'show_command': True}, {'show_command': 7},
            {'description': 'Unrelated workspace'}, {'extra': 'not a property'})
        for change in variants:
            with self.subTest(fields=tuple(change)), self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke.validate_shortcut(info | change, self.record, self.folders, 'desktop', 'start')

    def test_callback_collects_only_bounded_successful_projection_values(self):
        calls = []
        def project(item):
            calls.append(item)
            return {'owned_id': item}
        result = smoke.collect_callback(project, [1, 2, 3], 3)
        self.assertEqual(result, {'successful': True,
            'values': [{'owned_id': 1}, {'owned_id': 2}, {'owned_id': 3}], 'error': None})
        self.assertEqual(calls, [1, 2, 3])
        self.assertEqual(smoke.collect_callback(project, [], 3),
                         {'successful': True, 'values': [], 'error': None})

    def test_callback_exception_stays_adverse_and_never_exports_exception_text(self):
        calls = []
        def fail(item):
            calls.append(item)
            if item == 2:
                raise RuntimeError('DO-NOT-EXPORT-PRIVATE-CALLBACK-TEXT')
            return {'owned_id': item}
        result = smoke.collect_callback(fail, [1, 2, 3], 3)
        self.assertEqual(result, {'successful': False,
            'values': [{'owned_id': 1}], 'error': 'CALLBACK_EXCEPTION'})
        self.assertEqual(calls, [1, 2])
        self.assertNotIn('DO-NOT-EXPORT', json.dumps(result))

    def test_callback_overflow_preserves_partial_values_and_stops_callback_work(self):
        calls = []
        def project(item):
            calls.append(item)
            return item
        result = smoke.collect_callback(project, iter((1, 2, 3, 4)), 2)
        self.assertEqual(result, {'successful': False, 'values': [1, 2], 'error': 'CALLBACK_BOUND'})
        self.assertEqual(calls, [1, 2])

    def complete_public_fixture(self):
        """Deliberate synthetic validator fixture, never an actual-run receipt.

        Every required observation is filled explicitly so deleting any tested
        fact exercises the selected PASS gate, not an earlier unrelated failure.
        No producer process or native call supplies any of these fictional facts.
        """
        value = smoke._new_receipt()
        value.update(successful=True, safe_code='PASS', stage='COMPLETE', finalized=True)
        value['installer'].update(requested=True, pid=1234, birth=987654321,
            original_waited=True, returncode=0, timed_out=False,
            preconsent_effects_absent=True, workspace_key_contract=True, sendinput_events=72)
        value['installation'].update(record_sha256='1' * 64, success_receipt_sha256='2' * 64,
            ack_sha256='3' * 64, initializer_source_attested_original_wait_zero=True,
            outer_initializer_birth_exit_ledger_available=False, actual_signed_out_profile=True,
            program_manifest_verified=True, program_profile_preserved=True)
        value['links'].update(real_com_observations=8, all_four_direct_exe=True, bookends_equal=True)
        value['runtime'].update(pid=2345, birth=987654322, root_pid=2345, root_birth=987654322,
            opened_original_handles=1, listener_owned=True, private_record_bound=True,
            signed_out_html=True, dedicated_browser=True, visible_windows=1,
            html_sha256='4' * 64, runtime_removed=True,
            original_waits=[{'pid': 2345, 'birth': 987654322, 'original_waited': True, 'returncode': 0}],
            durable_profile_unchanged=True, browser_closed=True)
        value['stop'].update(link_opened=True, returned_handle_available=True, pid=3456, birth=987654323,
            image_argv_bound=True, confirmation_enter_count=1, completion_enter_count=1,
            original_waited=True, returncode=0)
        value['cleanup'].update(handles_closed=True, owned_processes_terminal=True,
            program_profile_links_retained=True, staging_retained=True,
            forced_termination_used=False, global_process_census_claimed=False)
        self.assertTrue(all(item is False for item in value['limits'].values()))
        return value

    def test_partial_or_cancelled_public_receipt_cannot_claim_pass(self):
        partial = smoke._new_receipt()
        smoke.validate_public_receipt(partial)
        with self.assertRaises(smoke.NativeInstallerSmokeError):
            smoke.validate_public_receipt(partial, require_pass=True)
        cancelled = smoke._new_receipt()
        cancelled.update(safe_code='CANCELLED', stage='CANCELLED', finalized=True)
        smoke.validate_public_receipt(cancelled)
        with self.assertRaises(smoke.NativeInstallerSmokeError):
            smoke.validate_public_receipt(cancelled, require_pass=True)
        cancelled.update(successful=True, safe_code='PASS', stage='COMPLETE')
        with self.assertRaises(smoke.NativeInstallerSmokeError):
            smoke.validate_public_receipt(cancelled)

    def test_public_pass_requires_original_waits_stop_dialogs_and_clean_completion(self):
        complete = self.complete_public_fixture()
        smoke.validate_public_receipt(complete, require_pass=True)
        available_shell_handle = deepcopy(complete)
        available_shell_handle['runtime'].update(start_shell_handle_available=True,
            start_shell_wait_completed=True, start_shell_returncode=0)
        smoke.validate_public_receipt(available_shell_handle, require_pass=True)
        mutations = (('installer', 'original_waited', False), ('installer', 'returncode', 1),
            ('installer', 'returncode', False), ('installer', 'timed_out', True),
            ('installer', 'sendinput_events', 71),
            ('runtime', 'opened_original_handles', 2), ('runtime', 'pid', None),
            ('runtime', 'birth', None), ('installation', 'record_sha256', None),
            ('installation', 'success_receipt_sha256', None), ('installation', 'ack_sha256', None),
            ('runtime', 'html_sha256', None),
            ('runtime', 'start_shell_handle_available', True),
            ('runtime', 'start_shell_wait_completed', True), ('runtime', 'start_shell_returncode', 0),
            ('runtime', 'original_waits', []),
            ('runtime', 'original_waits', [{'pid': 2345, 'birth': 987654322,
                                          'original_waited': False, 'returncode': 0}]),
            ('stop', 'confirmation_enter_count', 0), ('stop', 'completion_enter_count', 0),
            ('stop', 'completion_enter_count', 2), ('stop', 'original_waited', False),
            ('stop', 'returncode', 1), ('cleanup', 'handles_closed', False),
            ('cleanup', 'owned_processes_terminal', False), ('cleanup', 'forced_termination_used', True))
        for section, key, replacement in mutations:
            candidate = deepcopy(complete)
            candidate[section][key] = replacement
            with self.subTest(section=section, key=key), self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke.validate_public_receipt(candidate, require_pass=True)

        # v2 PASS is an equation tied to exact observed navigation facts,
        # not an unjoined whitelist containing 72 and 76.
        navigated = self.complete_public_fixture()
        navigated['stop'].update(confirmation_navigation_requested=True,
            confirmation_navigation_completed=True, confirmation_navigation_events=4)
        navigated['installer']['sendinput_events'] = 76
        smoke.validate_public_receipt(navigated, require_pass=True)
        for base, changes, total in (
                (complete, {}, 76), (navigated, {}, 72),
                (complete, {'confirmation_navigation_requested': True}, 72),
                (complete, {'confirmation_navigation_completed': True}, 76),
                (complete, {'confirmation_navigation_events': 4}, 76),
                (navigated, {'confirmation_navigation_completed': False}, 76),
                (navigated, {'confirmation_navigation_events': 3}, 76),
                (navigated, {'confirmation_navigation_events': None}, 76)):
            candidate = deepcopy(base)
            candidate['stop'].update(changes)
            candidate['installer']['sendinput_events'] = total
            with self.subTest(nav_facts=changes, total=total), self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke.validate_public_receipt(candidate, require_pass=True)
        for events in (-1, 5, True, 4.0, '4'):
            candidate = smoke._new_receipt()
            candidate['stop']['confirmation_navigation_events'] = events
            with self.subTest(bad_nav_count=events), self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke.validate_public_receipt(candidate)
        for events in (None, 0, 1, 2, 3, 4):
            candidate = smoke._new_receipt()
            candidate['stop'].update(confirmation_navigation_requested=True,
                confirmation_navigation_completed=events == 4,
                confirmation_navigation_events=events)
            smoke.validate_public_receipt(candidate)
            with self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke.validate_public_receipt(candidate, require_pass=True)
        candidate = smoke._new_receipt()
        candidate['stop'].update(confirmation_navigation_requested=True,
            confirmation_navigation_completed=True, confirmation_navigation_events=4)
        candidate.update(safe_code='STOP_DIALOG_FOCUS_CANCEL', stage='STOP_LINK', finalized=True)
        smoke.validate_public_receipt(candidate)  # Fully inserted, no observed transition/Enter/PASS.
        self.assertEqual(candidate['stop']['confirmation_enter_count'], 0)
        serialized = json.dumps(candidate, sort_keys=True)
        self.assertNotIn('FICTIONAL_PRIVATE', serialized)
        self.assertNotIn('hwnd', serialized)
        self.assertNotIn('focus_id', serialized)
        old = self.complete_public_fixture()
        old['format'] = 'stock-and-sleeve:native-installer-managed-smoke:v1'
        with self.assertRaises(smoke.NativeInstallerSmokeError):
            smoke.validate_public_receipt(old)
        for key in ('confirmation_navigation_requested', 'confirmation_navigation_completed'):
            for bad in (None, 0, 1, 'true'):
                candidate = smoke._new_receipt()
                candidate['stop'][key] = bad
                with self.subTest(nav_boolean=key, bad=bad), self.assertRaises(smoke.NativeInstallerSmokeError):
                    smoke.validate_public_receipt(candidate)
        for key in ('confirmation_navigation_requested', 'confirmation_navigation_completed',
                'confirmation_navigation_events'):
            candidate = smoke._new_receipt()
            del candidate['stop'][key]
            with self.subTest(missing_nav_fact=key), self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke.validate_public_receipt(candidate)
        for requested, completed, events in ((False, False, None), (False, True, 4), (True, True, 3)):
            candidate = smoke._new_receipt()
            candidate['stop'].update(confirmation_navigation_requested=requested,
                confirmation_navigation_completed=completed, confirmation_navigation_events=events)
            with self.subTest(adverse_nav_facts=(requested, completed, events)), self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke.validate_public_receipt(candidate)

    def test_public_receipt_rejects_unknown_top_section_and_wait_row_fields(self):
        with self.assertRaises(smoke.NativeInstallerSmokeError):
            smoke.validate_public_receipt(smoke._new_receipt() | {'unreviewed': True})
        for section in ('installer', 'installation', 'links', 'runtime', 'stop', 'cleanup', 'limits'):
            candidate = smoke._new_receipt()
            candidate[section]['unreviewed'] = True
            with self.subTest(section=section), self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke.validate_public_receipt(candidate)
        candidate = self.complete_public_fixture()
        candidate['runtime']['original_waits'][0]['unreviewed'] = True
        with self.assertRaises(smoke.NativeInstallerSmokeError):
            smoke.validate_public_receipt(candidate, require_pass=True)

    def test_secondary_failure_preserves_primary_and_exports_only_finite_codes(self):
        value = smoke._new_receipt()
        smoke._failure(value, smoke.NativeInstallerSmokeError('PRIMARY_BOUND'))
        primary = (value['safe_code'], value['primary_class'])
        smoke._failure(value, RuntimeError('DO-NOT-EXPORT-PRIVATE-SECONDARY-TEXT'), secondary=True)
        self.assertEqual((value['safe_code'], value['primary_class']), primary)
        self.assertEqual(value['secondary_codes'], ['NATIVE_CONTROL_UNEXPECTED'])
        for unused in range(10):
            smoke._failure(value, smoke.NativeInstallerSmokeError('SECONDARY_BOUND'), secondary=True)
        self.assertEqual(len(value['secondary_codes']), 8)
        self.assertEqual((value['safe_code'], value['primary_class']), ('PRIMARY_BOUND', 'NativeInstallerSmokeError'))
        self.assertIs(value['successful'], False)
        self.assertNotIn('DO-NOT-EXPORT', json.dumps(value))
        smoke.validate_public_receipt(value)

    def test_public_pass_requires_exact_runtime_wait_identity_set(self):
        single = self.complete_public_fixture()
        smoke.validate_public_receipt(single, require_pass=True)
        distinct = deepcopy(single)
        distinct['runtime'].update(root_pid=4567, root_birth=987654324, opened_original_handles=2)
        runtime_wait = deepcopy(single['runtime']['original_waits'][0])
        root_wait = {'pid': 4567, 'birth': 987654324, 'original_waited': True, 'returncode': 0}
        for rows in ([runtime_wait, root_wait], [root_wait, runtime_wait]):
            candidate = deepcopy(distinct)
            candidate['runtime']['original_waits'] = deepcopy(rows)
            smoke.validate_public_receipt(candidate, require_pass=True)
        wrong_pid = deepcopy(single)
        wrong_pid['runtime']['original_waits'][0]['pid'] = 9000
        wrong_birth = deepcopy(single)
        wrong_birth['runtime']['original_waits'][0]['birth'] = 987654399
        duplicate = deepcopy(single)
        duplicate['runtime'].update(original_waits=[deepcopy(runtime_wait), deepcopy(runtime_wait)],
                                    opened_original_handles=2)
        missing_root = deepcopy(distinct)
        missing_root['runtime'].update(original_waits=[deepcopy(runtime_wait)], opened_original_handles=1)
        conflicting_birth = deepcopy(single)
        conflicting_birth['runtime'].update(root_birth=987654399, opened_original_handles=2,
            original_waits=[deepcopy(runtime_wait), {'pid': 2345, 'birth': 987654399,
                                                   'original_waited': True, 'returncode': 0}])
        for name, candidate in (('wrong-pid', wrong_pid), ('wrong-birth', wrong_birth),
                ('duplicate', duplicate), ('omitted-root', missing_root), ('same-pid-conflict', conflicting_birth)):
            with self.subTest(case=name), self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                smoke.validate_public_receipt(candidate, require_pass=True)
            self.assertEqual(caught.exception.code, 'NATIVE_PASS_EXACT_RUNTIME_WAIT_IDENTITIES_REQUIRED')


        # Exercise the real private endgate, not a copy of its set predicate.
        from unittest.mock import patch
        from tools import windows_cold_restart_smoke as cold_source
        code = 'ORIGINAL_OWNED_TERMINALS_AND_RUNTIME_REMOVAL_REQUIRED'
        staged = self.root / 'staged' / 'StockAndSleeve.exe'
        installed = self.root / 'installed' / 'StockAndSleeve.exe'
        chrome = self.root / 'chrome.exe'
        runtime_path = self.root / 'profile' / 'runtime.json'
        installer = (101, 1001.0, staged)
        runtime = (102, 1002.0, installed)
        root = (103, 1003.0, installed)
        stop = (104, 1004.0, installed)
        browsers = [(201, 2001.0, chrome), (202, 2002.0, chrome)]
        queries = []
        gone_queries = []
        states = {}

        class Missing(Exception):
            pass

        class Denied(Exception):
            pass

        def process_for(pid):
            queries.append(pid)
            state = states[pid]
            if state == 'missing':
                raise Missing()
            if state in ('denied', 'original-denied'):
                raise Denied()
            return SimpleNamespace(create_time=lambda: state)

        ps = SimpleNamespace(Process=process_for, NoSuchProcess=Missing, AccessDenied=Denied)

        def gone(provider, pid, birth):
            gone_queries.append((pid, birth))
            return cold_source._gone(provider, pid, birth)

        cold = SimpleNamespace(_gone=gone)
        for runtimes in ([runtime], [runtime, root]):
            expected = [installer, *runtimes, stop]
            observed = [installer, *runtimes, *browsers, stop]
            completed = [stop, installer, *reversed(runtimes)]
            for original_state in ('visible', 'original-denied'):
                with self.subTest(private_originals=len(expected), retained=original_state):
                    states.clear()
                    states.update({item[0]: (item[1] if original_state == 'visible'
                        else original_state) for item in expected})
                    states.update({item[0]: 'missing' for item in browsers})
                    queries.clear()
                    gone_queries.clear()
                    before = (list(observed), list(expected), list(completed))
                    with patch.object(smoke.os.path, 'lexists', return_value=False) as exists:
                        smoke._require_original_owned_terminals(observed, expected, completed,
                            chrome, runtime_path, ps, cold)
                    exists.assert_called_once_with(runtime_path)
                    self.assertEqual(queries, [201, 202])
                    self.assertEqual(gone_queries, [(201, 2001.0), (202, 2002.0)])
                    self.assertEqual((observed, expected, completed), before)

        expected = [installer, runtime, root, stop]
        observed = [installer, runtime, root, *browsers, stop]
        completed = [stop, root, installer, runtime]
        shell_identity = (301, 3001.0, installed)
        invalid = [
            ('missing', observed, expected, completed[:-1]),
            ('wrong-pid', observed, expected, [(105, stop[1], installed), *completed[1:]]),
            ('wrong-birth', observed, expected, [(stop[0], stop[1] + 1, installed), *completed[1:]]),
            ('wrong-image', observed, expected, [(stop[0], stop[1], staged), *completed[1:]]),
            ('extra', observed, expected, [*completed, shell_identity]),
            ('duplicate-completed', observed, expected, [completed[0], *completed[1:3], completed[0]]),
            ('bool-pid', observed, expected, [(True, stop[1], installed), *completed[1:]]),
            ('nan-birth', observed, expected, [(stop[0], float('nan'), installed), *completed[1:]]),
            ('string-image', observed, expected, [(stop[0], stop[1], str(installed)), *completed[1:]]),
            ('relative-image', observed, expected, [(stop[0], stop[1], Path('relative.exe')), *completed[1:]]),
            ('missing-observation', observed[:-1], expected, completed),
            ('duplicate-observation', [*observed, browsers[0]], expected, completed),
            ('duplicate-expected', observed, [installer, runtime, root, root], completed),
            ('unwaited-nonchrome', [*observed, shell_identity], expected, completed),
            ('wrong-chrome-image', [installer, runtime, root, (201, 2001.0, staged),
                browsers[1], stop], expected, completed),
            ('list-identity', observed, expected, [list(stop), *completed[1:]]),
            ('outer-tuple', tuple(observed), expected, completed),
            ('shell-cannot-replace-stop', observed, expected, [shell_identity, *completed[1:]]),
            ('shell-cannot-replace-runtime', observed, expected, [*completed[:-1], shell_identity]),
        ]
        for name, seen, wanted, done in invalid:
            with self.subTest(private_case=name):
                queries.clear()
                gone_queries.clear()
                with patch.object(smoke.os.path, 'lexists', return_value=False) as exists:
                    with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                        smoke._require_original_owned_terminals(seen, wanted, done,
                            chrome, runtime_path, ps, cold)
                    self.assertEqual(caught.exception.code, code)
                    exists.assert_not_called()
                self.assertEqual(queries, [])
                self.assertEqual(gone_queries, [])

        for name, state in (('chrome-live', 2001.0), ('chrome-denied', 'denied'),
                ('chrome-missing', 'missing')):
            with self.subTest(private_case=name):
                states.clear()
                states.update({item[0]: 'original-denied' for item in expected})
                states.update({201: state, 202: 'missing'})
                queries.clear()
                gone_queries.clear()
                with patch.object(smoke.os.path, 'lexists', return_value=False):
                    if state == 'missing':
                        smoke._require_original_owned_terminals(observed, expected, completed,
                            chrome, runtime_path, ps, cold)
                    else:
                        with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                            smoke._require_original_owned_terminals(observed, expected, completed,
                                chrome, runtime_path, ps, cold)
                        self.assertEqual(caught.exception.code, code)
                self.assertEqual(queries, [201, 202] if state == 'missing' else [201])
                self.assertEqual(gone_queries,
                    [(201, 2001.0), (202, 2002.0)] if state == 'missing' else [(201, 2001.0)])
        queries.clear()
        gone_queries.clear()
        with patch.object(smoke.os.path, 'lexists', return_value=True) as exists:
            with self.assertRaises(smoke.NativeInstallerSmokeError) as caught:
                smoke._require_original_owned_terminals(observed, expected, completed,
                    chrome, runtime_path, ps, cold)
            self.assertEqual(caught.exception.code, code)
            exists.assert_called_once_with(runtime_path)
        self.assertEqual(queries, [])
        self.assertEqual(gone_queries, [])
    def test_process_handle_registers_before_recheck_and_cleanup_preserves_primary(self):
        for recheck in (False, OSError('FICTIONAL_OWNER_OBSERVATION_FAILURE')):
            for close_ok in (True, False):
                with self.subTest(observer_raises=isinstance(recheck, OSError), close_ok=close_ok):
                    ui = object.__new__(smoke._Win32)
                    ui.ps = object()
                    ui.cold = SimpleNamespace(_same=Mock(side_effect=[True, recheck]))
                    ui.kernel = SimpleNamespace(OpenProcess=Mock(return_value=77),
                                                CloseHandle=Mock(return_value=close_ok))
                    registered = []
                    receipt = smoke._new_receipt()
                    smoke._failure(receipt, smoke.NativeInstallerSmokeError('PRIMARY_HANDLE_BOUND'))
                    primary = (receipt['safe_code'], receipt['primary_class'])
                    with self.assertRaises((smoke.NativeInstallerSmokeError, OSError)):
                        ui.process_handle(1234, 987654321, self.program, registered)
                    self.assertEqual(registered, [77])
                    ui.kernel.OpenProcess.assert_called_once_with(0x00100000 | 0x1000, False, 1234)
                    ui.kernel.CloseHandle.assert_not_called()
                    smoke._close_owned_handles(ui, registered, receipt)
                    ui.kernel.CloseHandle.assert_called_once_with(77)
                    self.assertEqual((receipt['safe_code'], receipt['primary_class']), primary)
                    self.assertIs(receipt['cleanup']['handles_closed'], close_ok)
                    self.assertEqual(receipt['secondary_codes'],
                        [] if close_ok else ['OWNED_KERNEL_HANDLE_CLOSE_REQUIRED'])
                    smoke.validate_public_receipt(receipt)

    def test_installer_partial_facts_survive_launch_and_observation_faults(self):
        failed_launch = smoke._new_receipt()
        def launch_error(*args, **kwargs):
            self.assertIs(failed_launch['installer']['requested'], True)
            self.assertIsNone(failed_launch['installer']['pid'])
            raise OSError('FICTIONAL_LAUNCH_FAILURE')
        with unittest.mock.patch.object(smoke.subprocess, 'Popen', side_effect=launch_error) as popen:
            with self.assertRaises(OSError):
                smoke._start_installer(self.program, {'ROCA_DATA_HOME': str(self.profile)}, failed_launch)
            popen.assert_called_once()
        self.assertIs(failed_launch['installer']['requested'], True)
        self.assertIsNone(failed_launch['installer']['pid'])
        self.assertIsNone(failed_launch['installer']['birth'])
        self.assertIs(failed_launch['installer']['original_waited'], False)
        for fault in ('process', 'birth', 'owner', 'cmdline'):
            with self.subTest(stage=fault):
                receipt = smoke._new_receipt()
                process = SimpleNamespace(pid=131, wait=Mock(), terminate=Mock(), kill=Mock(), returncode=None)
                def launch(*args, **kwargs):
                    self.assertIs(receipt['installer']['requested'], True)
                    self.assertIsNone(receipt['installer']['pid'])
                    return process
                with unittest.mock.patch.object(smoke.subprocess, 'Popen', side_effect=launch) as popen:
                    original = smoke._start_installer(self.program, {'ROCA_DATA_HOME': str(self.profile)}, receipt)
                    popen.assert_called_once()
                self.assertIs(original, process)
                self.assertEqual(receipt['installer']['pid'], 131)
                owner = SimpleNamespace(create_time=Mock(return_value=123.5),
                    cmdline=Mock(return_value=[str(self.program), '--install']))
                ps = SimpleNamespace(Process=Mock(return_value=owner))
                cold = SimpleNamespace(_same=Mock(return_value=True))
                if fault == 'process':
                    ps.Process.side_effect = OSError('FICTIONAL_PROCESS_OBSERVATION_FAILURE')
                elif fault == 'birth':
                    owner.create_time.side_effect = OSError('FICTIONAL_BIRTH_OBSERVATION_FAILURE')
                elif fault == 'owner':
                    cold._same.return_value = False
                else:
                    owner.cmdline.side_effect = OSError('FICTIONAL_COMMAND_OBSERVATION_FAILURE')
                smoke._failure(receipt, smoke.NativeInstallerSmokeError('PRIMARY_OBSERVATION_BOUND'))
                primary = (receipt['safe_code'], receipt['primary_class'])
                with self.assertRaises((smoke.NativeInstallerSmokeError, OSError)) as caught:
                    smoke._observe_installer(original, self.program, receipt, ps, cold)
                smoke._failure(receipt, caught.exception, secondary=True)
                self.assertEqual((receipt['safe_code'], receipt['primary_class']), primary)
                self.assertIs(receipt['installer']['requested'], True)
                self.assertEqual(receipt['installer']['pid'], 131)
                self.assertEqual(receipt['installer']['birth'], 123.5 if fault in ('owner', 'cmdline') else None)
                self.assertIs(receipt['installer']['original_waited'], False)
                self.assertIsNone(receipt['installer']['returncode'])
                self.assertIs(original, process)
                process.wait.assert_not_called()
                process.terminate.assert_not_called()
                process.kill.assert_not_called()
                smoke.validate_public_receipt(receipt)

    def test_staging_phases_are_exact_last_entered_enums_and_unknown_is_adverse(self):
        value = smoke._new_receipt()
        seen = []
        for phase in sorted(smoke.STAGING_STAGES):
            smoke._phase(lambda name: (seen.append(name), smoke._stage(value, name)), phase)
            self.assertEqual(value['stage'], phase)
            smoke.validate_public_receipt(value)
        self.assertEqual(len(seen), 16)
        before = deepcopy(value)
        for unknown in ('STAGING/private/path', 'STAGING_UNKNOWN', None, 1):
            with self.subTest(unknown=unknown), self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke._stage(value, unknown)
            self.assertEqual(value, before)
        value['stage'] = 'STAGING_UNKNOWN'
        with self.assertRaises(smoke.NativeInstallerSmokeError):
            smoke.validate_public_receipt(value)

    def test_diagnostic_classes_use_exact_identity_not_name_or_subclass(self):
        import ctypes
        import sys
        import zipfile
        from types import ModuleType
        from unittest.mock import patch
        for error, label in ((ValueError('PRIVATE'), 'ValueError'),
                (TypeError('PRIVATE'), 'TypeError'), (KeyError('PRIVATE'), 'KeyError'),
                (zipfile.BadZipFile('PRIVATE'), 'BadZipFile'),
                (ctypes.ArgumentError('PRIVATE'), 'ArgumentError')):
            self.assertEqual(smoke._exception_class(error), label)
        FakeNamed = type('ValueError', (Exception,), {})
        Derived = type('DerivedValueError', (ValueError,), {})
        for error in (FakeNamed('PRIVATE'), Derived('PRIVATE'), Exception('PRIVATE')):
            self.assertEqual(smoke._exception_class(error), 'UnexpectedError')
        module = ModuleType('station_installer')
        module.InstallerError = type('ActualBoundInstallerError', (RuntimeError,), {})
        with patch.dict(sys.modules, {'station_installer': module}):
            self.assertEqual(smoke._exception_class(module.InstallerError('PRIVATE')), 'InstallerError')
            Spoof = type('InstallerError', (RuntimeError,), {})
            Child = type('ChildInstallerError', (module.InstallerError,), {})
            self.assertEqual(smoke._exception_class(Spoof('PRIVATE')), 'UnexpectedError')
            self.assertEqual(smoke._exception_class(Child('PRIVATE')), 'UnexpectedError')
        calls = []
        class SpoofMeta(type):
            def __hash__(cls):
                calls.append('hash')
                return hash(ValueError)
            def __eq__(cls, other):
                calls.append('eq')
                return True
        class RaisingMeta(type):
            def __hash__(cls):
                calls.append('raising-hash')
                raise RuntimeError('PRIVATE HASH')
            def __eq__(cls, other):
                calls.append('raising-eq')
                raise RuntimeError('PRIVATE EQUALITY')
        for metaclass in (SpoofMeta, RaisingMeta):
            Hostile = metaclass('ValueError', (Exception,), {})
            error = Hostile('PRIVATE')
            calls.clear()
            self.assertEqual(smoke._exception_class(error), 'UnexpectedError')
            self.assertEqual(calls, [])
            receipt = smoke._new_receipt()
            smoke._failure(receipt, error)
            self.assertEqual((receipt['safe_code'], receipt['primary_class']),
                             ('NATIVE_CONTROL_UNEXPECTED', 'UnexpectedError'))
            self.assertEqual(calls, [])
            self.assertNotIn('PRIVATE', json.dumps(receipt))

    def test_diagnostic_failure_keeps_primary_without_messages_or_private_attributes(self):
        value = smoke._new_receipt()
        smoke._stage(value, 'STAGING_COMPILED_SOURCE_ROWS')
        error = ValueError('C:\\PRIVATE\\token?merchant=secret')
        error.private_path = 'PRIVATE_USER'
        smoke._failure(value, error)
        primary = deepcopy(value)
        smoke._failure(value, KeyError('PRIVATE_SECONDARY'), secondary=True)
        self.assertEqual(value['primary_class'], 'ValueError')
        self.assertEqual(value['safe_code'], 'NATIVE_CONTROL_UNEXPECTED')
        self.assertEqual(value['stage'], primary['stage'])
        self.assertEqual(value['installer'], primary['installer'])
        self.assertEqual(value['secondary_codes'], ['NATIVE_CONTROL_UNEXPECTED'])
        exported = json.dumps(value)
        for private in ('PRIVATE', 'merchant', 'secret', '"private_path":'):
            self.assertNotIn(private, exported)
        Derived = type('NativeInstallerSmokeError', (smoke.NativeInstallerSmokeError,), {})
        other = smoke._new_receipt()
        smoke._failure(other, Derived('PRIVATE_CODE'))
        self.assertEqual((other['safe_code'], other['primary_class']),
                         ('NATIVE_CONTROL_UNEXPECTED', 'UnexpectedError'))
        smoke.validate_public_receipt(value)

    def staging_metadata(self):
        inputs = {'station_desktop.py': 'a' * 64, 'station_installer.py': 'b' * 64}
        build_id = hashlib.sha256(json.dumps(inputs, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        files = {'StockAndSleeve.exe': 'c' * 64, '_internal/desktop_build.json': 'd' * 64,
                 '_internal/assets/stock-and-sleeve.ico': 'e' * 64}
        manifest = {'bytes': 123, 'sha256': 'f' * 64, 'files': files}
        rows = [{'name': name, 'bytes': 123 if name == 'ProgramSHA256.json' else 7, 'mode': 0}
                for name in sorted(smoke.TOP_FILES | {'StockAndSleeve/' + name for name in files})]
        return {'format': smoke.STAGING_METADATA_FORMAT, 'archive': {'bytes': 1024, 'sha256': '0' * 64},
            'central_directory': rows, 'package': {'schema': 2, 'kind': 'shared-native', 'version': '0.9.0', 'build_id': build_id},
            'native_entry': {'format': 'stock-and-sleeve.native-install-entry.v1',
                'entry_mode': 'prompt-on-verified-distribution', 'build_id': build_id,
                'program_manifest_sha256': manifest['sha256'], 'record_schema': 2, 'launcher_kind': 'direct-exe-v2'},
            'program_sha256': manifest, 'compiled_manifest': {'format_version': 1, 'channel': 'private-pilot',
                'build_id': build_id, 'native_installer_protocol': 'stock-and-sleeve.native-install-entry.v1', 'input_sha256': inputs}}

    def test_staging_metadata_has_closed_canonical_projection_and_expected_joins(self):
        value = self.staging_metadata()
        before = deepcopy(value)
        self.assertIs(smoke.validate_staging_artifact_metadata(value,
            archive_sha256=value['archive']['sha256'], program_hashes=value['program_sha256']['files'],
            build_id=value['package']['build_id'], input_hashes=value['compiled_manifest']['input_sha256']), value)
        raw = smoke.encode_staging_artifact_metadata(value)
        self.assertEqual(json.loads(raw), value)
        self.assertEqual(raw, json.dumps(value, sort_keys=True, separators=(',', ':'),
            ensure_ascii=True, allow_nan=False).encode('ascii'))
        self.assertEqual(value, before)
        self.assertLessEqual(len(raw), 2 * 1024 * 1024)

    def test_staging_metadata_rejects_private_and_extra_fields_without_projection(self):
        original = self.staging_metadata()
        for section in (None, 'archive', 'package', 'native_entry', 'program_sha256', 'compiled_manifest'):
            value = deepcopy(original)
            (value if section is None else value[section])['private_path'] = 'C:\\PRIVATE\\secret'
            with self.subTest(section=section), self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke.encode_staging_artifact_metadata(value)
        value = deepcopy(original)
        value['central_directory'][0]['private_message'] = 'SECRET'
        with self.assertRaises(smoke.NativeInstallerSmokeError):
            smoke.encode_staging_artifact_metadata(value)
        self.assertEqual(original, self.staging_metadata())

    def test_staging_metadata_rejects_unsafe_names_modes_aliases_and_size_drift(self):
        for name in ('/absolute', 'C:/private', '../private', 'a/../private', 'a\\private',
                'a//private', 'a/%USER%', 'a/secret\n', 'NUL.txt'):
            value = self.staging_metadata()
            value['central_directory'][0]['name'] = name
            with self.subTest(name=name), self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke.validate_staging_artifact_metadata(value)
        for field, replacement in (('bytes', 512 * 1024 * 1024 + 1), ('bytes', True), ('mode', 0o120777)):
            value = self.staging_metadata()
            value['central_directory'][0][field] = replacement
            with self.subTest(field=field), self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke.validate_staging_artifact_metadata(value)
        value = self.staging_metadata()
        value['central_directory'].append(deepcopy(value['central_directory'][0]))
        with self.assertRaises(smoke.NativeInstallerSmokeError):
            smoke.validate_staging_artifact_metadata(value)
        value = self.staging_metadata()
        value['program_sha256']['bytes'] += 1
        with self.assertRaises(smoke.NativeInstallerSmokeError):
            smoke.validate_staging_artifact_metadata(value)

    def test_staging_metadata_rejects_hash_build_scope_and_output_bound_drift(self):
        from unittest.mock import patch
        value = self.staging_metadata()
        for expected in ({'archive_sha256': '9' * 64}, {'program_hashes': {}},
                {'build_id': '8' * 64}, {'input_hashes': {'other.py': '7' * 64}}):
            with self.subTest(expected=expected), self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke.validate_staging_artifact_metadata(value, **expected)
        for section, field in (('native_entry', 'program_manifest_sha256'), ('compiled_manifest', 'build_id')):
            changed = deepcopy(value)
            changed[section][field] = '6' * 64
            with self.subTest(section=section), self.assertRaises(smoke.NativeInstallerSmokeError):
                smoke.validate_staging_artifact_metadata(changed)
        changed = deepcopy(value)
        changed['compiled_manifest']['input_sha256']['station_desktop.py'] = '5' * 64
        with self.assertRaises(smoke.NativeInstallerSmokeError):
            smoke.validate_staging_artifact_metadata(changed)
        with patch.object(smoke, 'STAGING_METADATA_LIMIT', 1), self.assertRaises(smoke.NativeInstallerSmokeError):
            smoke.encode_staging_artifact_metadata(value)

    def test_staging_collector_reads_only_metadata_and_joins_current_source(self):
        import zipfile
        project, program = self.root / 'source', self.root / 'program'
        project.mkdir(); program.mkdir()
        input_raw = b'INERT SOURCE ONLY\n'
        (project / 'station_desktop.py').write_bytes(input_raw)
        inputs = {'station_desktop.py': hashlib.sha256(input_raw).hexdigest()}
        build_id = hashlib.sha256(json.dumps(inputs, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        compiled = {'format_version': 1, 'channel': 'private-pilot', 'build_id': build_id,
            'native_installer_protocol': 'stock-and-sleeve.native-install-entry.v1', 'input_sha256': inputs,
            'reviewed_build_environment': {'PRIVATE_IGNORED_FIELD': 'MUST_NOT_EXPORT'}}
        compiled_raw = json.dumps(compiled).encode()
        (program / '_internal').mkdir()
        (program / '_internal/desktop_build.json').write_bytes(compiled_raw)
        files = {'StockAndSleeve.exe': b'INERT NOT EXECUTABLE', '_internal/desktop_build.json': compiled_raw,
                 '_internal/assets/stock-and-sleeve.ico': b'INERT ICON'}
        hashes = {name: hashlib.sha256(raw).hexdigest() for name, raw in files.items()}
        manifest = json.dumps(hashes).encode()
        metadata = {'schema': 2, 'kind': 'shared-native', 'version': '0.9.0', 'build_id': build_id}
        entry = {'format': 'stock-and-sleeve.native-install-entry.v1', 'entry_mode': 'prompt-on-verified-distribution',
            'build_id': build_id, 'program_manifest_sha256': hashlib.sha256(manifest).hexdigest(),
            'record_schema': 2, 'launcher_kind': 'direct-exe-v2'}
        archive = self.root / 'inert.zip'
        with zipfile.ZipFile(archive, 'x') as bundle:
            for name, raw in files.items():
                bundle.writestr('StockAndSleeve/' + name, raw)
            for name, raw in {'ProgramSHA256.json': manifest, 'EvidenceSHA256.json': b'{}',
                    'package.json': json.dumps(metadata).encode(), 'NativeInstall.json': json.dumps(entry).encode(),
                    'READ ME FIRST.txt': b'INERT'}.items():
                bundle.writestr(name, raw)
        archive_sha = hashlib.sha256(archive.read_bytes()).hexdigest()
        read_names = []
        def read(path, bound):
            read_names.append(Path(path).name)
            raw = Path(path).read_bytes()
            self.assertLessEqual(len(raw), bound)
            return raw
        provision = SimpleNamespace(_read=read, _json=json.loads)
        installer = SimpleNamespace(_manifest=json.loads, _package=json.loads,
            _entry=lambda raw, metadata, manifest: json.loads(raw),
            _relative=lambda name, payload=False: smoke._metadata_relative(name))
        value = smoke.collect_staging_artifact_metadata(archive, archive_sha, hashes, build_id,
                                                       project, program, provision, installer)
        self.assertEqual(value['program_sha256']['files'], hashes)
        self.assertEqual(value['compiled_manifest']['input_sha256'], inputs)
        self.assertNotIn('PRIVATE_IGNORED_FIELD', smoke.encode_staging_artifact_metadata(value).decode())
        self.assertEqual(read_names, ['inert.zip', 'desktop_build.json', 'station_desktop.py', 'inert.zip'])
        before = hashlib.sha256(archive.read_bytes()).hexdigest()
        (project / 'station_desktop.py').write_bytes(b'CHANGED')
        with self.assertRaisesRegex(smoke.NativeInstallerSmokeError, 'STAGING_METADATA_CURRENT_SOURCE_JOIN_REQUIRED'):
            smoke.collect_staging_artifact_metadata(archive, archive_sha, hashes, build_id,
                                                   project, program, provision, installer)
        self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), before)
        with self.assertRaisesRegex(smoke.NativeInstallerSmokeError, 'STAGING_METADATA_ARCHIVE_PIN_REQUIRED'):
            smoke.collect_staging_artifact_metadata(archive, '0' * 64, hashes, build_id,
                                                   project, program, provision, installer)
