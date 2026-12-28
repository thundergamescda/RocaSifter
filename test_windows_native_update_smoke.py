"""Pure QA-actor unit source; all cases are UNRUN.

Real helper paths use inert DTOs, explicit UI/file-pin mocks, and owned temporary filesystem fixtures.
No constructor loads Win32, no process/browser/COM is launched, and no product
updater/installer handler is invoked by these tests. Native provider acceptance
remains a separate managed Windows cohort.
"""
from dataclasses import FrozenInstanceError, replace
import copy
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from tools import windows_native_update_smoke as smoke


PID = 9001
THREAD = 31
ROOT = 10
IMAGE = 'a' * 64


def control(hwnd, text='', kind='TButton', parent=ROOT, control_id=0, **changes):
    values = dict(hwnd=hwnd, parent=parent, pid=PID, thread=THREAD, root=ROOT,
                  class_name=kind, text=text, control_id=control_id,
                  visible=True, enabled=True)
    values.update(changes)
    return smoke.Control(**values)


def menu_controls():
    return [control(20 + index, text) for index, text in enumerate(smoke.MENU.values())]


def file_controls():
    return [control(40, 'File name:', 'Static'),
            control(41, '', 'ComboBoxEx32', control_id=1148),
            control(42, '', 'Edit', parent=41, control_id=1001)]


def message_controls(body, yes_no=False):
    values = [control(50, body, 'Static')]
    if yes_no:
        values += [control(51, '&Yes', 'Button', control_id=6),
                   control(52, '&No', 'Button', control_id=7)]
    else:
        values.append(control(51, 'OK', 'Button', control_id=1))
    return values


def request_value(include_cu07=True):
    """Fictional lexical request; no listed path is opened by pure validation."""
    return {
        'format': smoke.REQUEST_FORMAT,
        'sealed_manifest': 'C:/qa-native-fixtures/QA_ONLY_SEALED.json',
        'sealed_manifest_sha256': '1'*64,
        'baseline_archive': 'C:/qa-native-fixtures/normal-default-off.zip',
        'baseline_archive_sha256': '2'*64,
        'baseline_source_root': 'C:/qa-native-fixtures/normal-source',
        'baseline_acceptance': 'C:/qa-native-fixtures/normal-actual.json',
        'baseline_acceptance_sha256': '3'*64,
        'baseline_native_input': 'C:/qa-native-fixtures/normal-native-input.json',
        'baseline_native_input_sha256': '8'*64,
        'provider_receipt': 'C:/qa-native-fixtures/provider.json',
        'provider_receipt_sha256': '4'*64,
        'chrome_executable': 'C:/Program Files/Google/Chrome/Application/chrome.exe',
        'chrome_sha256': '6'*64,
        'standard_program_directories': {
            'PROGRAMFILES': 'C:/Program Files',
            'PROGRAMFILES(X86)': 'C:/Program Files (x86)',
        },
        'run_id': 101,
        'run_attempt': 1,
        'job_key': 'managed_windows_build',
        'source_sha': '5'*40,
        'include_cu07': include_cu07,
    }


class FakeUI:
    """Inert adapter: production KeyboardActor still chooses/guards each action."""
    def __init__(self, controls=(), focuses=(), title='Stock & Sleeve update'):
        self.rows = list(controls)
        self.focuses = list(focuses)
        self.current = self.focuses[0] if self.focuses else ROOT
        self.top = control(ROOT, title, 'TkTopLevel', parent=0)
        self.owner = SimpleNamespace(pid=PID, birth=1234567, image_sha256=IMAGE,
            handle=77, created=1234567, thread=THREAD,
            image_pin={'path': 'inert-owned.exe', 'bytes': 128, 'sha256': IMAGE})
        self.calls = []
        self.closing_calls = []
        self.text_value = ''
        self.owner_error = None
        self.partial = None
        self.deadline = 1e300
        self.u = SimpleNamespace(
            IsWindowVisible=lambda hwnd: any(row.hwnd == hwnd and row.visible
                for row in [self.top] + self.rows),
            IsWindowEnabled=lambda hwnd: any(row.hwnd == hwnd and row.enabled
                for row in [self.top] + self.rows))

    def check_owner(self, owner):
        self.calls.append(('check_owner', owner.pid))
        if self.owner_error is not None:
            raise self.owner_error
        if owner is not self.owner:
            raise smoke.ActorError('CU_OWNER')

    def _target(self, owner, hwnd, top):
        self.check_owner(owner)
        matches = [row for row in [self.top] + self.rows if row.hwnd == hwnd]
        if (top is not self.top or len(matches) != 1
                or matches[0].pid != owner.pid or matches[0].thread != top.thread
                or matches[0].root != top.hwnd):
            raise smoke.ActorError('CU_OWNER')

    def find(self, owner, title, **options):
        self.check_owner(owner)
        self.calls.append(('find', title, options))
        if title != self.top.text:
            raise smoke.ActorError('CU_TEXT')
        return self.top

    def controls(self, owner, top):
        self.check_owner(owner)
        self.calls.append(('controls', top.hwnd))
        return list(self.rows)

    def focus(self, owner, top):
        self.check_owner(owner)
        if self.focuses:
            self.current = self.focuses.pop(0)
        self.calls.append(('focus', self.current))
        return self.current

    def send(self, owner, top, token, budget, *, target=None, text=None, closing=False):
        self.check_owner(owner)
        if closing:
            self.closing_calls.append((token, target))
        if target is not None and target != self.current:
            raise smoke.ActorError('CU_FOCUS')
        expected = (4 if token == 'CTRL_A' else
                    len(text.encode('utf-16-le')) if token == 'UNICODE_PATH' else 2)
        actual = expected if self.partial is None else min(self.partial, expected)
        budget.add(expected, actual)
        self.calls.append(('send', token, target, text))

    def read_text(self, owner, hwnd, top):
        self.check_owner(owner)
        self.calls.append(('read_text', hwnd))
        return self.text_value

    def sent(self):
        return [entry for entry in self.calls if entry[0] == 'send']


class NativeUpdateActorPureTests(unittest.TestCase):
    def assert_code(self, code, operation):
        with self.assertRaises(smoke.ActorError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_exact_error_classification_ignores_hostile_exception_metaclass(self):
        class HostileMeta(type):
            def __hash__(cls):
                raise AssertionError('incoming exception type must not be hashed')
            def __eq__(cls, other):
                raise AssertionError('incoming exception type must not be compared')
        class Foreign(RuntimeError, metaclass=HostileMeta):
            @property
            def code(self):
                raise AssertionError('foreign exception property must not be read')
        self.assertEqual(smoke.failure_code(Foreign('private path/token')), 'CU_UNEXPECTED')
        self.assertEqual(smoke.failure_code(smoke.ActorError('CU_FOCUS')), 'CU_FOCUS')
        self.assertEqual(smoke.ActorError('private arbitrary error').code, 'CU_UNEXPECTED')
        for changed_code in ('private path/token', object()):
            changed = smoke.ActorError('CU_FOCUS')
            changed.code = changed_code
            self.assertEqual(smoke.failure_code(changed), 'CU_UNEXPECTED')
        class Derived(smoke.ActorError):
            pass
        self.assertEqual(smoke.failure_code(Derived('CU_FOCUS')), 'CU_UNEXPECTED')


        # R22 projects only fresh fixed source observations at primary
        # boundaries. Internal errors and every secondary stay CU_OWNER.
        expected_observations = (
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
        )
        self.assertEqual(smoke.OWNER_OBSERVATIONS, frozenset(expected_observations))
        self.assertEqual(len(smoke.ERRORS), 149)
        seen_errors = []
        def observation(label, action):
            with self.assertRaises(smoke.ActorError) as caught:
                action()
            error = caught.exception
            self.assertIs(type(error), smoke.ActorError)
            self.assertEqual(error.code, 'CU_OWNER')
            self.assertEqual(error.args, ('CU_OWNER',))
            self.assertEqual(str(error), 'CU_OWNER')
            self.assertEqual(smoke.failure_code(error), 'CU_OWNER')
            self.assertEqual(smoke.primary_owner_failure_code(error),
                'CU_OWNER_OBSERVATION_' + label)
            return error
        for label in expected_observations:
            with self.subTest(direct_owner_observation=label):
                error = observation(label, lambda: smoke._owner_require(
                    False, 'CU_OWNER', label))
                self.assertTrue(all(error is not prior for prior in seen_errors))
                seen_errors.append(error)
                self.assertIn('CU_OWNER_OBSERVATION_' + label, smoke.ERRORS)
                self.assertLessEqual(len('CU_OWNER_OBSERVATION_' + label), 64)
                self.assertEqual(smoke.preserve_failure(error, [error]), {
                    'primary': 'CU_OWNER_OBSERVATION_' + label,
                    'secondary': ['CU_OWNER']})
        with patch.object(smoke, '_owner_failure',
                side_effect=AssertionError('passing guard must not build an error')):
            self.assertIsNone(smoke._owner_require(True, 'CU_OWNER', object()))
        class ObservationPoison:
            def __hash__(self):
                raise AssertionError('private observation must not hash')
            def __eq__(self, other):
                raise AssertionError('private observation must not compare')
            def __str__(self):
                raise AssertionError('private observation must not render')
            def __repr__(self):
                raise AssertionError('private observation must not repr')
            def __bool__(self):
                raise AssertionError('private observation must not coerce')
        class ObservationText(str):
            __hash__ = ObservationPoison.__hash__
            __eq__ = ObservationPoison.__eq__
            __str__ = ObservationPoison.__str__
        for value in (None, 0, True, 'UNKNOWN_FIXED_LABEL', ObservationPoison(),
                ObservationText('OWNER_PID')):
            with self.subTest(untrusted_observation_type=type(value).__name__):
                error = smoke.ActorError('CU_OWNER')
                error.__dict__['_owner_observation'] = value
                self.assertEqual(smoke.primary_owner_failure_code(error), 'CU_OWNER')
                self.assertEqual(smoke.failure_code(error), 'CU_OWNER')
                fresh = smoke._owner_failure('CU_OWNER', value)
                self.assertEqual(smoke.primary_owner_failure_code(fresh), 'CU_OWNER')
        tagged = smoke._owner_failure('CU_OWNER', 'OWNER_PID')
        self.assertEqual(smoke.primary_owner_failure_code(smoke.ActorError('CU_OWNER')),
            'CU_OWNER')  # No earlier observation is reused.
        self.assertEqual(smoke.primary_owner_failure_code(smoke.ActorError('CU_FOCUS')),
            'CU_FOCUS')
        tagged.code = 'CU_FOCUS'
        self.assertEqual(smoke.primary_owner_failure_code(tagged), 'CU_FOCUS')
        derived = Derived('CU_OWNER')
        derived.__dict__['_owner_observation'] = 'OWNER_PID'
        self.assertEqual(smoke.primary_owner_failure_code(derived), 'CU_UNEXPECTED')
        self.assertEqual(smoke.primary_owner_failure_code(Foreign('private path/token')),
            'CU_UNEXPECTED')
        changed = smoke.ActorError('CU_OWNER')
        changed.code = ObservationPoison()
        changed.__dict__['_owner_observation'] = 'OWNER_PID'
        self.assertEqual(smoke.primary_owner_failure_code(changed), 'CU_UNEXPECTED')

        pin = {'path': 'owned.exe', 'bytes': 128, 'sha256': IMAGE}
        def native_owner():
            ui = object.__new__(smoke.NativeIO)
            ui.handles = [77]
            ui._handle_tokens = {77: object()}
            ui._wait_proofs = {}
            ui.k = SimpleNamespace(GetProcessId=Mock(return_value=PID),
                CloseHandle=Mock(return_value=1), WaitForSingleObject=Mock(return_value=0))
            ui.birth = Mock(return_value=133000000000000000)
            ui.image = Mock(return_value=Path('owned.exe'))
            ui.u = SimpleNamespace(SendInput=Mock())
            owner = smoke.OriginalOwner(77, PID, 133000000000000000,
                dict(pin), thread=THREAD)
            return ui, owner
        for label in ('OWNER_RECORD', 'OWNER_PID', 'OWNER_BIRTH',
                'OWNER_IMAGE', 'OWNER_FILE'):
            ui, owner = native_owner()
            observed_pin = dict(pin)
            if label == 'OWNER_RECORD':
                ui.handles = []
            elif label == 'OWNER_PID':
                ui.k.GetProcessId.return_value = PID + 1
            elif label == 'OWNER_BIRTH':
                ui.birth.return_value += 1
            elif label == 'OWNER_IMAGE':
                ui.image.return_value = Path('different.exe')
            else:
                observed_pin['bytes'] += 1
            with self.subTest(actual_check_owner=label), \
                    patch.object(smoke, 'file_pin', return_value=observed_pin) as file_read:
                observation(label, lambda: ui.check_owner(owner))
                ui.u.SendInput.assert_not_called()
                if label == 'OWNER_RECORD':
                    ui.k.GetProcessId.assert_not_called()
                if label in ('OWNER_RECORD', 'OWNER_PID'):
                    ui.birth.assert_not_called()
                if label in ('OWNER_RECORD', 'OWNER_PID', 'OWNER_BIRTH'):
                    ui.image.assert_not_called()
                if label != 'OWNER_FILE':
                    file_read.assert_not_called()
        ui, owner = native_owner()
        ui.birth.side_effect = smoke._owner_failure('CU_OWNER', 'BIRTH_API')
        with patch.object(smoke, 'file_pin') as file_read:
            observation('BIRTH_API', lambda: ui.check_owner(owner))
            ui.image.assert_not_called()
            file_read.assert_not_called()
        ui, owner = native_owner()
        ui.birth.side_effect = smoke.ActorError('CU_FOCUS')
        with patch.object(smoke, 'file_pin') as file_read:
            self.assert_code('CU_FOCUS', lambda: ui.check_owner(owner))
            ui.image.assert_not_called()
            file_read.assert_not_called()
        ui, owner = native_owner()
        observation('HANDLE_REGISTER', lambda: ui.register(0))
        ui.handles = []
        observation('HANDLE_CLOSE', lambda: ui.close_handle(77))
        ui.k.CloseHandle.assert_not_called()
        observation('SNAPSHOT_RECORD', lambda: smoke.NativeIO._terminal_snapshot(object()))
        ui, owner = native_owner()
        owner.image_pin['path'] = 1
        observation('SNAPSHOT_PIN', lambda: smoke.NativeIO._terminal_snapshot(owner))
        ui, owner = native_owner()
        ui._wait_proofs = []
        observation('WAIT_PROOF_TABLE', lambda: ui.wait(owner, 0))
        ui.k.GetProcessId.assert_not_called()
        ui.k.WaitForSingleObject.assert_not_called()
        ui, owner = native_owner()
        ui._wait_proofs[id(owner)] = (owner, None)
        observation('TERMINAL_PROOF_RECORD', lambda: ui.proved_terminal(owner))
        ui.k.GetProcessId.assert_not_called()
        ui.k.WaitForSingleObject.assert_not_called()

        import ctypes as c
        from ctypes import wintypes as w
        for label, method, api in (('BIRTH_API', 'birth', 'GetProcessTimes'),
                ('IMAGE_API', 'image', 'QueryFullProcessImageNameW'),
                ('EXIT_API', 'exitcode', 'GetExitCodeProcess')):
            with self.subTest(actual_native_observation=label):
                ui, owner = native_owner()
                ui.c, ui.w = c, w
                setattr(ui.k, api, Mock(return_value=0))
                observation(label, lambda: getattr(smoke.NativeIO, method)(ui, 77))
                ui.u.SendInput.assert_not_called()
        ui, owner = native_owner()
        top = control(ROOT, 'Owned', '#32770', parent=0)
        observation('CONTROL_DTO', lambda: smoke.owned_control(
            control(51, pid=PID + 1), owner, top))
        ui.check_owner = Mock()
        ui._ids = Mock(return_value=(PID + 1, THREAD))
        ui.u.IsChild = Mock()
        observation('TARGET_IDENTITY', lambda: ui._target(owner, 51, top))
        ui.u.IsChild.assert_not_called()
        ui.u.SendInput.assert_not_called()

        # The unchanged finalizer consumes internal CU_OWNER and its own phase.
        # Unknown phase stays unprojected even when the error has a valid tag.
        for phase, expected in (('RECORD', 'CU_FINAL_OWNER_RECORD'), (None, 'CU_OWNER')):
            ui, owner = native_owner()
            fake = SimpleNamespace(_owner_phase=None, text_reads=0, effects=[],
                close=Mock(), exitcode=Mock(), u=ui.u)
            def checked(unused_owner):
                fake._owner_phase = phase
                raise smoke._owner_failure('CU_OWNER', 'OWNER_PID')
            fake.check_owner = Mock(side_effect=checked)
            context = object.__new__(smoke.Acceptance)
            context.ui, context.owners = fake, [('UPDATE', owner)]
            context.owned_fault = None
            context.budget = smoke.InputBudget()
            context.receipt = {'cleanup': {}, 'processes': []}
            errors = context.finalize()
            self.assertEqual(len(errors), 1)
            self.assertEqual(smoke.failure_code(errors[0]), expected)
            self.assertEqual(smoke.preserve_failure(None, errors),
                {'primary': None, 'secondary': [expected]})
            self.assertEqual(context.receipt['cleanup']['remaining_original_roots'], 1)
            fake.exitcode.assert_not_called()
            fake.u.SendInput.assert_not_called()


    def test_closed_json_rejects_nested_duplicates_nonfinite_and_invalid_bytes(self):
        self.assertEqual(smoke.closed_json(b'{"v":{"n":2}}', 32), {'v': {'n': 2}})
        for raw in (b'{"v":1,"v":2}', b'{"v":{"n":1,"n":2}}',
                    b'{"v":NaN}', b'{"v":Infinity}', b'{"v":1e309}',
                    b'\xef\xbb\xbf{}', b'\xff', b'[]', b'', b'{broken'):
            with self.subTest(raw=raw):
                self.assert_code('CU_INPUT', lambda: smoke.closed_json(raw, 128))
        self.assert_code('CU_INPUT', lambda: smoke.closed_json(b'{}', 1))
        self.assert_code('CU_INPUT', lambda: smoke.closed_json('{}', 128))

    def test_canonical_output_is_ascii_closed_deterministic_and_nonfinite_refused(self):
        value = {'z': '\u2603', 'a': {'b': True}}
        self.assertEqual(smoke.canonical(value), b'{"a":{"b":true},"z":"\\u2603"}\n')
        self.assertEqual(smoke.closed_json(smoke.canonical(value)), value)
        with self.assertRaises(ValueError):
            smoke.canonical({'value': float('inf')})

    def test_control_dto_is_frozen_and_foreign_owner_thread_root_are_refused(self):
        target = control(20, 'Choose offline update')
        owner = SimpleNamespace(pid=PID)
        top = control(ROOT, 'Stock & Sleeve update', 'TkTopLevel', parent=0)
        smoke.owned_control(target, owner, top)
        with self.assertRaises(FrozenInstanceError):
            target.pid = PID + 1
        for changed in (replace(target, pid=PID + 1), replace(target, thread=THREAD + 1),
                        replace(target, root=ROOT + 1), replace(target, visible=False),
                        replace(target, hwnd=0), SimpleNamespace(**target.__dict__)):
            with self.subTest(changed=changed):
                self.assert_code('CU_OWNER', lambda: smoke.owned_control(changed, owner, top))

    def test_menu_returns_actual_unique_control_for_each_source_action(self):
        rows = menu_controls()
        for action, text in smoke.MENU.items():
            with self.subTest(action=action):
                result = smoke.menu_target(list(reversed(rows)), action)
                self.assertIs(result, next(row for row in rows if row.text == text))
        self.assert_code('CU_INPUT', lambda: smoke.menu_target(rows, 'DIRECT_APPLY'))

    def test_menu_rejects_duplicate_missing_unknown_disabled_and_hidden_controls(self):
        rows = menu_controls()
        negatives = [rows[:3], rows + [rows[0]],
                     [replace(row, hwnd=20) for row in rows],
                     [replace(rows[0], text='Install all')]+rows[1:],
                     [replace(rows[0], class_name='Edit')]+rows[1:],
                     [replace(rows[0], enabled=False)]+rows[1:],
                     [replace(rows[0], visible=False)]+rows[1:]]
        for changed in negatives:
            with self.subTest(changed=changed):
                self.assert_code('CU_PROVIDER', lambda: smoke.menu_target(changed, 'MENU_UPDATE'))

        # Real TkChild HWNDs initially have zero native text. No desired label
        # is conjured by FakeUI: the actual product publisher must reflect it.
        import station_windows_shell as shell
        values, writes = {row.hwnd: '' for row in rows}, []
        def write(hwnd, value):
            values[hwnd] = value
            writes.append((hwnd, value))
            return True
        api = SimpleNamespace(valid=lambda hwnd: hwnd in values,
            visible=lambda hwnd: hwnd in values, owner=lambda hwnd: (PID, THREAD),
            write=write, read=lambda hwnd, limit: values[hwnd])
        zero = [replace(row, class_name='TkChild', text=values[row.hwnd]) for row in rows]
        ui = FakeUI(zero, [rows[0].hwnd])
        ui.native_text_mirror = SimpleNamespace(current=True)
        actor = smoke.KeyboardActor(ui, smoke.InputBudget())
        self.assert_code('CU_PROVIDER', lambda: actor.menu(ui.owner, 'MENU_UPDATE'))
        self.assertEqual(ui.sent(), [])  # A private current flag is no authority.
        with patch.object(shell.os, 'getpid', return_value=PID), \
                patch.object(shell.threading, 'get_native_id', return_value=THREAD):
            for row in rows:
                widget = SimpleNamespace(winfo_exists=lambda: True,
                    winfo_ismapped=lambda: True, winfo_id=lambda hwnd=row.hwnd: hwnd)
                mirror = shell._WidgetTextMirror(widget, lambda caption=row.text: caption,
                    limit=128, api_factory=lambda: api)
                self.assertTrue(mirror.refresh())
            self.assertEqual(writes, [(row.hwnd, row.text) for row in rows])
            ui.rows = [replace(row, class_name='TkChild', text=api.read(row.hwnd, 128)) for row in rows]
            ui.native_text_mirror.current = False
            actor.menu(ui.owner, 'MENU_UPDATE')
            self.assertEqual([event[1] for event in ui.sent()], ['SPACE'])

            # The nonsecret installer field likewise uses actual StringVar
            # publication/readback, including a unique edit rather than a stale
            # old caption. A failed invalidation cannot certify the new value.
            values[101] = ''
            variable = {'value': 'My shop'}
            widget = SimpleNamespace(winfo_exists=lambda: True,
                winfo_ismapped=lambda: True, winfo_id=lambda: 101)
            mirror = shell._WidgetTextMirror(widget, lambda: variable['value'],
                limit=512, api_factory=lambda: api)
            self.assertTrue(mirror.refresh())
            self.assertEqual(api.read(101, 512), 'My shop')
            variable['value'] = 'Update QA 012345abcdef'
            self.assertTrue(mirror._callback('actual-name', '', 'write'))
            self.assertEqual(api.read(101, 512), variable['value'])
            api.write = Mock(return_value=False)
            variable['value'] = 'Update QA fedcba543210'
            self.assertFalse(mirror._callback('actual-name', '', 'write'))
            self.assertFalse(mirror.current)
            self.assert_code('CU_TEXT', lambda: smoke.require(
                api.read(101, 512) == variable['value'], 'CU_TEXT'))

    def test_file_edit_requires_named_label_and_actual_combo_parent(self):
        rows = file_controls()
        self.assertIs(smoke.file_edit_target(rows), rows[2])
        for changed in ([replace(rows[0], text='Password:')]+rows[1:],
                        rows[:2]+[replace(rows[2], parent=999)],
                        rows[:2]+[replace(rows[2], control_id=999)],
                        rows[:2]+[replace(rows[2], enabled=False)],
                        rows+[replace(rows[2], hwnd=43)], rows+[rows[0]]):
            with self.subTest(changed=changed):
                self.assert_code('CU_PROVIDER', lambda: smoke.file_edit_target(changed))

    def test_message_selection_requires_exact_body_yes_no_and_idok(self):
        body = smoke.RECOVER_BODY
        rows = message_controls(body, yes_no=True)
        self.assertIs(smoke.message_target(rows, body, True, True), rows[1])
        self.assertIs(smoke.message_target(rows, body, False, True), rows[2])
        self.assert_code('CU_TEXT_MESSAGE_OTHER', lambda: smoke.message_target(rows, body+' altered', True, True))
        self.assert_code('CU_PROVIDER', lambda: smoke.message_target(rows[:2], body, True, True))
        self.assert_code('CU_PROVIDER', lambda: smoke.message_target(rows+[rows[1]], body, True, True))
        okay = message_controls(smoke.STATUS['FAILED'])
        self.assertEqual(smoke.message_target(okay, smoke.STATUS['FAILED']).control_id, 1)
        self.assert_code('CU_PROVIDER', lambda: smoke.message_target(okay[:1], smoke.STATUS['FAILED']))


        # Stop's direct MessageBox provider is NOT the updater's Yes/No role.
        # Exercise real controls/read_text/focus/send code over inert SDK data;
        # no NativeIO constructor, DLL, process, browser or input API runs.
        import ctypes as c
        from ctypes import wintypes as w
        from contextlib import ExitStack
        confirm_body = ('Save your card edits and close the Stock & Sleeve window before stopping.\n\n'
            'Stop this installed workspace? Accepted work will finish first.')
        complete_body = 'Stock & Sleeve has stopped. Saved receipts and settings are kept.'
        top = control(ROOT, 'Stock & Sleeve', '#32770', parent=0)
        owner = smoke.OriginalOwner(77, PID, 133000000000000000,
                                   {'path': 'owned.exe', 'bytes': 128, 'sha256': IMAGE}, thread=THREAD)
        def stop_rows(body, ids):
            return [control(50, body, 'Static')] + [
                control(51 + index, 'caption is not a semantic selector', 'Button', control_id=value)
                for index, value in enumerate(ids)]
        def adapter(rows, focused, *, extra=(), focus_sequence=()):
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
            table = {row.hwnd: row for row in [top, *rows, *extra]}
            state = {'focus': focused, 'sequence': list(focus_sequence), 'batches': [], 'events': []}
            ui = object.__new__(smoke.NativeIO)
            ui.c, ui.w, ui.GUI, ui.INPUT = c, w, GUI, INPUT
            ui.deadline, ui.text_reads = 60.0, 0
            def check_owner(value):
                if value is not owner:
                    raise smoke.ActorError('CU_OWNER')
            ui.check_owner = Mock(side_effect=check_owner)
            ui._enumerate = Mock(return_value=[row.hwnd for row in rows])
            ui._ids = Mock(side_effect=lambda hwnd: (table[hwnd].pid, table[hwnd].thread))
            ui._class = Mock(side_effect=lambda hwnd: table[hwnd].class_name)
            def read(hwnd, message, bound, buffer, flags, timeout, copied):
                self.assertEqual((message, bound, flags, timeout), (0x000D, 2049, 0x22, 500))
                text = table[hwnd].text
                value = c.create_unicode_buffer(text)
                c.memmove(buffer, value, c.sizeof(value))
                c.cast(copied, c.POINTER(c.c_size_t)).contents.value = len(text.encode('utf-16-le')) // 2
                return 1
            def gui(thread, output):
                self.assertEqual(thread, THREAD)
                if state['sequence']:
                    state['focus'] = state['sequence'].pop(0)
                c.cast(output, c.POINTER(GUI)).contents.focus = state['focus']
                return 1
            def inserted(count, array, size):
                batch = [(int(item.key.vk), int(item.key.scan), int(item.key.flags)) for item in array]
                state['batches'].append(batch)
                state['events'].extend(batch)
                if batch == [(9, 0, 0), (9, 0, 2)]:
                    # One observed ordinary Tab between the two owned controls.
                    state['focus'] = 51 if state['focus'] == 52 else 52
                return count
            ui.u = SimpleNamespace(
                IsWindowVisible=Mock(side_effect=lambda hwnd: table[hwnd].visible),
                IsWindowEnabled=Mock(side_effect=lambda hwnd: table[hwnd].enabled),
                IsChild=Mock(side_effect=lambda parent, hwnd: parent == ROOT and hwnd in table and hwnd != ROOT),
                GetParent=Mock(side_effect=lambda hwnd: table[hwnd].parent),
                GetDlgCtrlID=Mock(side_effect=lambda hwnd: table[hwnd].control_id),
                GetForegroundWindow=Mock(return_value=ROOT), GetGUIThreadInfo=Mock(side_effect=gui),
                GetAsyncKeyState=Mock(return_value=0), SendMessageTimeoutW=Mock(side_effect=read),
                SendInput=Mock(side_effect=inserted))
            return ui, state

        # Both current-provider confirmation starting focuses have an observed
        # path to IDOK1, never Yes6, Cancel2 Space or a blind Enter.
        for initial, tokens in ((51, [32]), (52, [9, 32])):
            with self.subTest(stop_confirm_initial_focus=initial), patch.object(smoke.time, 'monotonic', return_value=0):
                rows = stop_rows(confirm_body, [1, 2])
                ui, state = adapter(rows, initial)
                observed = ui.controls(owner, top)
                budget = smoke.InputBudget()
                smoke.KeyboardActor(ui, budget).stop_dialog(owner, top, observed, confirm_body)
                self.assertEqual([batch[0][0] for batch in state['batches']], tokens)
                self.assertEqual(state['focus'], 51)
                self.assertEqual(budget.total, len(tokens) * 2)
                self.assertEqual(ui.u.GetDlgCtrlID.call_count, 3)
                self.assertEqual(ui.u.SendMessageTimeoutW.call_count, 3)
                self.assertEqual(ui._enumerate.call_count, 1)
                self.assertTrue(ui.check_owner.call_count > 0)
        for sole in (1, 2):
            with self.subTest(stop_complete_sole_control=sole), patch.object(smoke.time, 'monotonic', return_value=0):
                rows = stop_rows(complete_body, [sole])
                ui, state = adapter(rows, 51)
                observed = ui.controls(owner, top)
                budget = smoke.InputBudget()
                smoke.KeyboardActor(ui, budget).stop_dialog(owner, top, observed, complete_body, complete=True)
                self.assertEqual(state['batches'], [[(13, 0, 0), (13, 0, 2)]])
                self.assertEqual(budget.total, 2)
                self.assertEqual(ui.u.GetGUIThreadInfo.call_count, 2)  # Join plus unchanged immediate send.
                self.assertEqual(ui.u.GetDlgCtrlID.call_count, 2)  # Existing child scan only; no focused reread.
                self.assertEqual(ui.u.SendMessageTimeoutW.call_count, 2)
                self.assertEqual(ui._enumerate.call_count, 1)

        # Whole exact sets and one nonempty Static are checked BEFORE focus or
        # input. Generic Yes/No and status selection above remain unchanged.
        for complete, selected_body, ids in (
                (False, confirm_body, []), (False, confirm_body, [1]),
                (False, confirm_body, [2]), (False, confirm_body, [6, 7]),
                (False, confirm_body, [1, 2, 7]), (False, confirm_body, [1, 1]),
                (True, complete_body, []), (True, complete_body, [1, 2]),
                (True, complete_body, [2, 2]), (True, complete_body, [1, 1]),
                (True, complete_body, [7]), (True, complete_body, [1, 2, 7]),
                (True, confirm_body, [2]), (False, complete_body, [1, 2]),
                (True, 'No background station is running for this installed workspace.', [2]),
                (True, 'Stock & Sleeve could not confirm that this workspace stopped. Use Quit app inside its window, and wait before updating or moving files.', [2]),
                (True, 'FICTIONAL_PRIVATE_WRONG_BODY', [2])):
            with self.subTest(stop_contract=(complete, ids)), patch.object(smoke.time, 'monotonic', return_value=0):
                ui, state = adapter(stop_rows(selected_body, ids), 51)
                observed = ui.controls(owner, top)
                expected = complete_body if complete else confirm_body
                with self.assertRaises(smoke.ActorError):
                    smoke.KeyboardActor(ui, smoke.InputBudget()).stop_dialog(
                        owner, top, observed, expected, complete=complete)
                self.assertEqual(state['events'], [])
                ui.u.GetGUIThreadInfo.assert_not_called()
                ui.u.SendInput.assert_not_called()
        good = stop_rows(complete_body, [2])
        for changed in (good + [control(60, 'another private body', 'Static')],
                good + [good[1]], [replace(good[0], text='')] + good[1:],
                [good[0], replace(good[1], control_id=True)],
                [good[0], replace(good[1], enabled=False)],
                [good[0], replace(good[1], visible=False)],
                [good[0], replace(good[1], pid=PID + 1)],
                [good[0], replace(good[1], thread=THREAD + 1)],
                [good[0], replace(good[1], root=ROOT + 1)],
                [good[0], SimpleNamespace(**good[1].__dict__)]):
            with self.subTest(stop_snapshot_shape=True):
                ui = FakeUI([], [51], 'Stock & Sleeve')
                ui.top = top
                with self.assertRaises(smoke.ActorError):
                    smoke.KeyboardActor(ui, smoke.InputBudget()).stop_dialog(
                        owner, top, changed, complete_body, complete=True)
                self.assertEqual(ui.sent(), [])
                self.assertFalse(any(row[0] == 'focus' for row in ui.calls))
        for wrong_top in (replace(top, class_name='TkTopLevel'), replace(top, text='Other'),
                replace(top, thread=0), replace(top, visible=False), replace(top, pid=PID + 1)):
            with self.subTest(stop_top_contract=True), self.assertRaises(smoke.ActorError):
                smoke.stop_message_target(good, owner, wrong_top, complete_body, complete=True)

        # Same-ID another HWND, null/foreign focus, and immediate drift all
        # fail without repairing completion focus or inserting any input.
        for case, initial, sequence, extra in (
                ('same-id-other-hwnd', 52, (), [control(52, 'OK', 'Button', control_id=2)]),
                ('null', 0, (), []),
                ('foreign', 52, (), [control(52, 'OK', 'Button', control_id=2, pid=PID + 1)]),
                ('immediate-drift', 51, (51, 52), [control(52, 'OK', 'Button', control_id=2)])):
            with self.subTest(stop_complete_focus_rejected=case), patch.object(smoke.time, 'monotonic', return_value=0):
                ui, state = adapter(good, initial, extra=extra, focus_sequence=sequence)
                observed = ui.controls(owner, top)
                with self.assertRaises(smoke.ActorError):
                    smoke.KeyboardActor(ui, smoke.InputBudget()).stop_dialog(
                        owner, top, observed, complete_body, complete=True)
                self.assertEqual(state['events'], [])
                ui.u.SendInput.assert_not_called()
        with patch.object(smoke.time, 'monotonic', return_value=0):
            ui, state = adapter(good, 51)
            observed = ui.controls(owner, top)
            ui.check_owner.side_effect = smoke.ActorError('CU_OWNER')
            self.assert_code('CU_OWNER', lambda: smoke.KeyboardActor(ui, smoke.InputBudget()).stop_dialog(
                owner, top, observed, complete_body, complete=True))
            self.assertEqual(state['events'], [])
            ui.u.GetGUIThreadInfo.assert_not_called()
            ui.u.SendInput.assert_not_called()

        class NonexactText(str):
            def __eq__(self, unused):
                raise AssertionError('Do not equality-match nonexact Stop text')
        for changed in ([replace(good[0], text=NonexactText(complete_body)), good[1]],
                [replace(good[0], text='FICTIONAL_PRIVATE_STOP'), good[1]]):
            with self.subTest(stop_text_type=True), self.assertRaises(smoke.ActorError):
                smoke.stop_message_target(changed, owner, top, complete_body, complete=True)
        # No boolean role, expected body or Stop singleton broadens generic
        # updater consent/acknowledgement or consumes a new token/budget.
        for bad in (1, None, 'complete'):
            with self.assertRaises(smoke.ActorError):
                smoke.stop_message_target(good, owner, top, complete_body, complete=bad)
        self.assertIs(smoke.message_target(rows := message_controls(body, True), body, True, True), rows[1])


        # Status acknowledgements share the direct MessageBox provider shape,
        # but retain their own exact public bodies and original exit obligations.
        for status, expected in tuple(smoke.STATUS.items()) + (('BIND_REFUSED', 'Fixed bind refusal'),):
            for sole in (1, 2):
                with self.subTest(status_ack=(status, sole)), patch.object(smoke.time, 'monotonic', return_value=0):
                    rows = stop_rows(expected, [sole])
                    # An empty icon Static is permitted; no extra message is.
                    rows.append(control(60, '', 'Static'))
                    ui, state = adapter(rows, 51)
                    ui.find = Mock(return_value=top)
                    budget = smoke.InputBudget()
                    smoke.KeyboardActor(ui, budget).acknowledge(owner, status,
                        **({'body': expected} if status == 'BIND_REFUSED' else {}))
                    ui.find.assert_called_once_with(owner, 'Stock & Sleeve', ownerless=True)
                    self.assertEqual(state['batches'], [[(13, 0, 0), (13, 0, 2)]])
                    self.assertEqual(budget.total, 2)
                    self.assertEqual(ui._enumerate.call_count, 1)
                    self.assertEqual(ui.u.SendMessageTimeoutW.call_count, 3)
                    self.assertEqual(ui.u.GetDlgCtrlID.call_count, 3)
                    self.assertEqual(ui.u.GetGUIThreadInfo.call_count, 2)

        expected = smoke.STATUS['UNAVAILABLE']
        good_ack = stop_rows(expected, [2])
        bad_ack = [
            ('CU_ACK_BUTTONS', stop_rows(expected, [])),
            ('CU_ACK_BUTTONS', stop_rows(expected, [1, 2])),
            ('CU_ACK_BUTTONS', stop_rows(expected, [7])),
            ('CU_ACK_BUTTONS', stop_rows(expected, [2, 2])),
            ('CU_ACK_BUTTONS', [good_ack[0], replace(good_ack[1], enabled=False)]),
            ('CU_ACK_SNAPSHOT', good_ack + [good_ack[1]]),
            ('CU_ACK_SNAPSHOT', [good_ack[0], replace(good_ack[1], visible=False)]),
            ('CU_ACK_SNAPSHOT', [good_ack[0], replace(good_ack[1], control_id=True)]),
            ('CU_ACK_SNAPSHOT', good_ack + [control(60, '', 'Edit')]),
            ('CU_ACK_SNAPSHOT', [good_ack[0], SimpleNamespace(**good_ack[1].__dict__)]),
            ('CU_ACK_SNAPSHOT', [replace(good_ack[0], text=NonexactText(expected)), good_ack[1]]),
            ('CU_OWNER', [good_ack[0], replace(good_ack[1], pid=PID + 1)]),
            ('CU_OWNER', [good_ack[0], replace(good_ack[1], thread=THREAD + 1)]),
            ('CU_OWNER', [good_ack[0], replace(good_ack[1], root=ROOT + 1)]),
            ('CU_ACK_TEXT_OTHER', [replace(good_ack[0], text='FICTIONAL_PRIVATE_ACK_VALUE'), good_ack[1]]),
            ('CU_ACK_TEXT_EMPTY', [replace(good_ack[0], text=''), good_ack[1]]),
            ('CU_ACK_TEXT_COUNT', good_ack + [control(60, 'FICTIONAL_PRIVATE_SECOND_MESSAGE', 'Static')]),
        ]
        for code, rows in bad_ack:
            with self.subTest(status_snapshot_rejected=code):
                ui = FakeUI(rows, [51], 'Stock & Sleeve')
                ui.top = replace(ui.top, class_name='#32770')
                self.assert_code(code, lambda: smoke.KeyboardActor(ui, smoke.InputBudget()).acknowledge(
                    ui.owner, 'UNAVAILABLE'))
                self.assertEqual(ui.sent(), [])
                self.assertFalse(any(row[0] == 'focus' for row in ui.calls))
        for wrong_top in (replace(top, class_name='TkTopLevel'), replace(top, text='Other'),
                replace(top, thread=0), replace(top, visible=False), replace(top, enabled=False),
                replace(top, pid=PID + 1)):
            with self.subTest(status_top_rejected=True), self.assertRaises(smoke.ActorError):
                smoke.acknowledgement_target(good_ack, owner, wrong_top, expected)

        for case, initial, sequence, extra in (
                ('same-id-other-hwnd', 52, (), [control(52, 'not a selector', 'Button', control_id=2)]),
                ('null', 0, (), []),
                ('foreign', 52, (), [control(52, 'not a selector', 'Button', control_id=2, pid=PID + 1)]),
                ('immediate-drift', 51, (51, 52), [control(52, 'not a selector', 'Button', control_id=2)])):
            with self.subTest(status_focus_rejected=case), patch.object(smoke.time, 'monotonic', return_value=0):
                ui, state = adapter(good_ack, initial, extra=extra, focus_sequence=sequence)
                ui.find = Mock(return_value=top)
                with self.assertRaises(smoke.ActorError):
                    smoke.KeyboardActor(ui, smoke.InputBudget()).acknowledge(owner, 'UNAVAILABLE')
                self.assertEqual(state['events'], [])
                ui.u.SendInput.assert_not_called()
        with patch.object(smoke.time, 'monotonic', return_value=0):
            ui, state = adapter(good_ack, 51)
            ui.find = Mock(return_value=top)
            ui.check_owner.side_effect = smoke.ActorError('CU_OWNER')
            self.assert_code('CU_OWNER', lambda: smoke.KeyboardActor(ui, smoke.InputBudget()).acknowledge(
                owner, 'UNAVAILABLE'))
            ui.u.SendInput.assert_not_called()
            self.assertEqual(state['events'], [])

        # R18 identifies only a failed acknowledgment from the SAME native
        # returned snapshot. A known public body is still never acceptance.
        ack_categories = (
            ('COMMITTED_UNSTARTED', 'CU_ACK_BODY_COMMITTED'),
            ('RECOVERED_COMMITTED', 'CU_ACK_BODY_RECOVERED_COMMITTED'),
            ('RECOVERED_OLD', 'CU_ACK_BODY_RECOVERED_OLD'),
            ('ROLLED_BACK_UNSTARTED', 'CU_ACK_BODY_ROLLED_BACK'),
            ('NO_CHANGE', 'CU_ACK_BODY_NO_CHANGE'),
            ('UNAVAILABLE', 'CU_ACK_BODY_UNAVAILABLE'),
            ('FAILED', 'CU_ACK_BODY_FAILED'),
        )
        for actual_status, code in ack_categories:
            expected_status = 'FAILED' if actual_status != 'FAILED' else 'COMMITTED_UNSTARTED'
            for sole in (1, 2):
                with self.subTest(failed_ack_body=(actual_status, sole)), \
                        patch.object(smoke.time, 'monotonic', return_value=0):
                    rows = stop_rows(smoke.STATUS[actual_status], [sole])
                    rows.append(control(60, '', 'Static'))  # Existing empty icon shape.
                    ui, state = adapter(rows, 51)
                    ui.find = Mock(return_value=top)
                    self.assert_code(code, lambda: smoke.KeyboardActor(
                        ui, smoke.InputBudget()).acknowledge(owner, expected_status))
                    self.assertEqual(ui._enumerate.call_count, 1)
                    self.assertEqual(ui.u.SendMessageTimeoutW.call_count, 3)
                    ui.u.GetGUIThreadInfo.assert_not_called()
                    ui.u.SendInput.assert_not_called()
                    self.assertEqual(state['events'], [])
        failed = smoke.STATUS['FAILED']
        for code, rows in (
                ('CU_ACK_TEXT_EMPTY', stop_rows('', [2])),
                ('CU_ACK_TEXT_COUNT', stop_rows(failed, [2])
                    + [control(60, 'FICTIONAL_PRIVATE_SECOND_BODY', 'Static')]),
                ('CU_ACK_TEXT_OTHER', stop_rows('FICTIONAL_PRIVATE_ACK_BODY', [2])),
                ('CU_ACK_TEXT_OTHER', stop_rows(failed + ' ', [2])),
                ('CU_ACK_TEXT_OTHER', stop_rows(failed, [])),
                ('CU_ACK_TEXT_OTHER', stop_rows(failed, [1, 2])),
                ('CU_ACK_TEXT_OTHER', stop_rows(failed, [7])),
                ('CU_ACK_TEXT_OTHER', [stop_rows(failed, [2])[0],
                    replace(stop_rows(failed, [2])[1], enabled=False)])):
            with self.subTest(failed_ack_category=code), \
                    patch.object(smoke.time, 'monotonic', return_value=0):
                ui, state = adapter(rows, 51)
                ui.find = Mock(return_value=top)
                with self.assertRaises(smoke.ActorError) as caught:
                    smoke.KeyboardActor(ui, smoke.InputBudget()).acknowledge(
                        owner, 'COMMITTED_UNSTARTED')
                self.assertEqual(caught.exception.code, code)
                self.assertEqual(str(caught.exception), code)
                self.assertNotIn('FICTIONAL_PRIVATE', str(caught.exception))
                ui.u.GetGUIThreadInfo.assert_not_called()
                ui.u.SendInput.assert_not_called()
                self.assertEqual(state['events'], [])

        # R19 accepts only the source-derived public failure alternatives in
        # the expected FAILED context. Labels describe copy, never its cause.
        expected_update_reasons = {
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
        # R21 categories match only the fixed source copy, never an actual
        # exception type/code, failed process predicate, or historical cause.
        import station_native_update as native_update
        self.assertEqual(expected_update_reasons, native_update.MESSAGES)
        expected_process_reasons = {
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
        }
        self.assertEqual(expected_process_reasons, {
            'NU_PROCESS_OBSERVATION_' + label: public_body
            for label, public_body in native_update.PROCESS_OBSERVATION_MESSAGES.items()
        })
        self.assertEqual(len(expected_process_reasons), 12)
        # R24 adds only two fixed public stop-reopen body-copy categories.
        # They do not prove an exception/API/predicate, transaction state, or cause.
        expected_stop_image_reasons = {
            'NU_PROCESS_IMAGE_STOP_RUNTIME_REOPEN':
                'The workspace runtime program could not be verified before the stop request.',
            'NU_PROCESS_IMAGE_STOP_BROWSER_ROOT_REOPEN':
                'The workspace browser program could not be verified before the stop request.',
        }
        self.assertEqual(expected_stop_image_reasons, {
            'NU_PROCESS_IMAGE_' + label: public_body
            for label, public_body in native_update.PROCESS_IMAGE_CONTEXT_MESSAGES.items()
        })
        self.assertEqual(len(expected_stop_image_reasons), 2)
        all_update_reasons = {
            **expected_update_reasons, **expected_process_reasons, **expected_stop_image_reasons}
        self.assertEqual(smoke.UPDATE_FAILURE_REASONS, all_update_reasons)
        self.assertEqual(len(set(expected_update_reasons.values())), 29)
        self.assertEqual(len(set(all_update_reasons.values())), 43)
        for reason, public_reason in all_update_reasons.items():
            fixed_body = smoke.STATUS['FAILED'] + ' ' + public_reason
            fixed_code = 'CU_ACK_UPDATE_' + reason
            self.assertIn(fixed_code, smoke.ERRORS)
            self.assertLessEqual(len(fixed_code), 64)
            for sole in (1, 2):
                with self.subTest(public_update_failure=(reason, sole)), \
                        patch.object(smoke.time, 'monotonic', return_value=0):
                    rows = stop_rows(fixed_body, [sole]) + [control(60, '', 'Static')]
                    ui, state = adapter(rows, 51)
                    ui.find = Mock(return_value=top)
                    budget = smoke.InputBudget()
                    smoke.KeyboardActor(ui, budget).acknowledge(owner, 'FAILED')
                    self.assertEqual(state['batches'], [[(13, 0, 0), (13, 0, 2)]])
                    self.assertEqual(budget.total, 2)
                    self.assertEqual(ui._enumerate.call_count, 1)
                    self.assertEqual(ui.u.SendMessageTimeoutW.call_count, 3)
                    self.assertEqual(ui.u.GetGUIThreadInfo.call_count, 2)
                with self.subTest(public_failure_not_success=(reason, sole)), \
                        patch.object(smoke.time, 'monotonic', return_value=0):
                    ui, state = adapter(rows, 51)
                    ui.find = Mock(return_value=top)
                    self.assert_code(fixed_code, lambda: smoke.KeyboardActor(
                        ui, smoke.InputBudget()).acknowledge(owner, 'COMMITTED_UNSTARTED'))
                    self.assertEqual(ui._enumerate.call_count, 1)
                    self.assertEqual(ui.u.SendMessageTimeoutW.call_count, 3)
                    ui.u.GetGUIThreadInfo.assert_not_called()
                    ui.u.SendInput.assert_not_called()
                    self.assertEqual(state['events'], [])
        fixed_body = smoke.STATUS['FAILED'] + ' ' + expected_update_reasons['NU_INTERNAL']
        fixed_rows = stop_rows(fixed_body, [2])
        self.assert_code('CU_ACK_UPDATE_NU_INTERNAL', lambda: smoke.acknowledgement_target(
            fixed_rows, owner, top, smoke.STATUS['FAILED']))
        self.assert_code('CU_ACK_UPDATE_NU_INTERNAL', lambda: smoke.acknowledgement_target(
            fixed_rows, owner, top, smoke.STATUS['COMMITTED_UNSTARTED'], allow_failed_reason=True))
        for context in (None, 0, 1, 'FAILED'):
            self.assert_code('CU_INPUT', lambda: smoke.acknowledgement_target(
                fixed_rows, owner, top, smoke.STATUS['FAILED'], allow_failed_reason=context))
        for code, rows in (
                ('CU_ACK_TEXT_OTHER', stop_rows(smoke.STATUS['FAILED'] + ' FICTIONAL_PRIVATE_REASON', [2])),
                ('CU_ACK_TEXT_OTHER', stop_rows(smoke.STATUS['FAILED'] + '  '
                    + expected_update_reasons['NU_INTERNAL'], [2])),
                ('CU_ACK_TEXT_OTHER', stop_rows(smoke.STATUS['FAILED']
                    + expected_update_reasons['NU_INTERNAL'], [2])),
                ('CU_ACK_TEXT_OTHER', stop_rows(fixed_body + ' ', [2])),
                ('CU_ACK_TEXT_COUNT', fixed_rows + [control(60, 'FICTIONAL_PRIVATE_SECOND', 'Static')]),
                ('CU_ACK_BUTTONS', stop_rows(fixed_body, [])),
                ('CU_ACK_BUTTONS', stop_rows(fixed_body, [1, 2])),
                ('CU_ACK_BUTTONS', stop_rows(fixed_body, [7])),
                ('CU_ACK_BUTTONS', [fixed_rows[0], replace(fixed_rows[1], enabled=False)]),
                ('CU_ACK_SNAPSHOT', fixed_rows + [control(60, '', 'Edit')]),
                ('CU_ACK_SNAPSHOT', fixed_rows + [fixed_rows[1]]),
                ('CU_ACK_SNAPSHOT', [fixed_rows[0], replace(fixed_rows[1], visible=False)]),
                ('CU_OWNER', [fixed_rows[0], replace(fixed_rows[1], pid=PID + 1)]),
                ('CU_OWNER', [fixed_rows[0], replace(fixed_rows[1], thread=THREAD + 1)]),
                ('CU_OWNER', [fixed_rows[0], replace(fixed_rows[1], root=ROOT + 1)])):
            with self.subTest(public_failure_rejected=code):
                ui = FakeUI(rows, [51], 'Stock & Sleeve')
                ui.top = replace(ui.top, class_name='#32770')
                with self.assertRaises(smoke.ActorError) as caught:
                    smoke.KeyboardActor(ui, smoke.InputBudget()).acknowledge(ui.owner, 'FAILED')
                self.assertEqual(caught.exception.code, code)
                self.assertNotIn('FICTIONAL_PRIVATE', str(caught.exception))
                self.assertEqual(ui.sent(), [])
                self.assertFalse(any(row[0] == 'focus' for row in ui.calls))
        with patch.object(smoke.time, 'monotonic', return_value=0):
            ui, state = adapter(fixed_rows, 51, extra=[control(52, '', 'Button', control_id=2)],
                focus_sequence=(51, 52))
            ui.find = Mock(return_value=top)
            self.assert_code('CU_FOCUS', lambda: smoke.KeyboardActor(
                ui, smoke.InputBudget()).acknowledge(owner, 'FAILED'))
            ui.u.SendInput.assert_not_called()
            self.assertEqual(state['events'], [])

        # Fixed process-observation and stop-reopen context copy do not outrank
        # the unchanged failed-dialog shape, owner, exact-text or focus guards.
        for observation_reason, public_observation in {
                **expected_process_reasons, **expected_stop_image_reasons}.items():
            process_body = smoke.STATUS['FAILED'] + ' ' + public_observation
            process_rows = stop_rows(process_body, [2])
            for code, rows in (
                    ('CU_ACK_TEXT_OTHER', stop_rows(process_body + ' ', [2])),
                    ('CU_ACK_TEXT_OTHER', stop_rows(public_observation, [2])),
                    ('CU_ACK_TEXT_OTHER', stop_rows(
                        smoke.STATUS['FAILED'] + ' FICTIONAL_PRIVATE_PROCESS_REASON', [2])),
                    ('CU_ACK_TEXT_COUNT', process_rows
                        + [control(60, 'FICTIONAL_PRIVATE_SECOND_BODY', 'Static')]),
                    ('CU_ACK_BUTTONS', stop_rows(process_body, [])),
                    ('CU_ACK_BUTTONS', stop_rows(process_body, [1, 2])),
                    ('CU_ACK_BUTTONS', [process_rows[0],
                        replace(process_rows[1], enabled=False)]),
                    ('CU_ACK_SNAPSHOT', process_rows + [control(60, '', 'Edit')]),
                    ('CU_ACK_SNAPSHOT', process_rows + [process_rows[1]]),
                    ('CU_ACK_SNAPSHOT', [process_rows[0],
                        replace(process_rows[1], visible=False)]),
                    ('CU_OWNER', [process_rows[0],
                        replace(process_rows[1], pid=PID + 1)]),
                    ('CU_OWNER', [process_rows[0],
                        replace(process_rows[1], thread=THREAD + 1)]),
                    ('CU_OWNER', [process_rows[0],
                        replace(process_rows[1], root=ROOT + 1)])):
                with self.subTest(process_observation_refusal=(observation_reason, code)):
                    ui = FakeUI(rows, [51], 'Stock & Sleeve')
                    ui.top = replace(ui.top, class_name='#32770')
                    with self.assertRaises(smoke.ActorError) as caught:
                        smoke.KeyboardActor(ui, smoke.InputBudget()).acknowledge(
                            ui.owner, 'FAILED')
                    self.assertEqual(caught.exception.code, code)
                    self.assertEqual(str(caught.exception), code)
                    self.assertNotIn('FICTIONAL_PRIVATE', str(caught.exception))
                    self.assertEqual(ui.sent(), [])
                    self.assertFalse(any(row[0] == 'focus' for row in ui.calls))
            with self.subTest(process_observation_focus_drift=observation_reason), \
                    patch.object(smoke.time, 'monotonic', return_value=0):
                ui, state = adapter(process_rows, 51,
                    extra=[control(52, '', 'Button', control_id=2)],
                    focus_sequence=(51, 52))
                ui.find = Mock(return_value=top)
                self.assert_code('CU_FOCUS', lambda: smoke.KeyboardActor(
                    ui, smoke.InputBudget()).acknowledge(owner, 'FAILED'))
                ui.u.SendInput.assert_not_called()
                self.assertEqual(state['events'], [])

        # R17 observes only failed predicates. Exact LF remains the sole
        # positive message, including the existing Yes/No selection contract.
        public_body = 'Workspace: Public QA\n\nCurrent release: A\nNew release: B'
        private_marker = 'FICTIONAL_PRIVATE_TEXT_MUST_NOT_ENTER_SAFE_CODES'
        diagnostic_rows = (
            ('CU_TEXT_MESSAGE_EMPTY', message_controls('', True)),
            ('CU_TEXT_MESSAGE_COUNT', message_controls('first', True)
                + [control(60, 'second', 'Static')]),
            ('CU_TEXT_MESSAGE_CRLF', message_controls(public_body.replace('\n', '\r\n'), True)),
            ('CU_TEXT_MESSAGE_OTHER', message_controls(public_body + ' ', True)),
            ('CU_TEXT_MESSAGE_OTHER', message_controls(public_body.replace('\n', ' '), True)),
            ('CU_TEXT_MESSAGE_OTHER', message_controls(private_marker, True)),
        )
        for code, rows in diagnostic_rows:
            with self.subTest(failed_message_category=code), \
                    patch.object(smoke.time, 'monotonic', return_value=0):
                ui, state = adapter(rows, 51)
                ui.find = Mock(return_value=top)
                with self.assertRaises(smoke.ActorError) as caught:
                    smoke.KeyboardActor(ui, smoke.InputBudget()).consent(
                        owner, 'Install workspace update', public_body)
                self.assertEqual(caught.exception.code, code)
                self.assertEqual(str(caught.exception), code)
                self.assertNotIn(private_marker, str(caught.exception))
                self.assertEqual(state['events'], [])
                ui.u.SendInput.assert_not_called()
        # CRLF never implies that unrelated source-backed snapshot predicates
        # passed. Malformed shape stays OTHER using the same returned DTOs.
        crlf_rows = message_controls(public_body.replace('\n', '\r\n'), True)
        malformed_crlf = (
            crlf_rows + [control(60, 'not a known message control', 'Edit')],
            [crlf_rows[0], replace(crlf_rows[1], enabled=False), crlf_rows[2]],
            crlf_rows[:2],
            [crlf_rows[0], crlf_rows[1], replace(crlf_rows[2], control_id=8)],
            crlf_rows + [control(60, 'duplicate role', 'Button', control_id=6)],
            crlf_rows + [crlf_rows[1]],
        )
        for rows in malformed_crlf:
            with self.subTest(malformed_crlf_shape=True), \
                    patch.object(smoke.time, 'monotonic', return_value=0):
                ui, state = adapter(rows, 51)
                ui.find = Mock(return_value=top)
                self.assert_code('CU_TEXT_MESSAGE_OTHER', lambda:
                    smoke.KeyboardActor(ui, smoke.InputBudget()).consent(
                        owner, 'Install workspace update', public_body))
                ui.u.SendInput.assert_not_called()
                self.assertEqual(state['events'], [])
        for changed in (
                replace(crlf_rows[0], pid=PID + 1),
                replace(crlf_rows[0], thread=THREAD + 1),
                replace(crlf_rows[0], root=ROOT + 1),
                replace(crlf_rows[0], hwnd=0),
                replace(crlf_rows[0], hwnd=ROOT),
                replace(crlf_rows[0], visible=False)):
            self.assertEqual(smoke._message_text_failure(
                [changed, *crlf_rows[1:]], public_body, True, True),
                'CU_TEXT_MESSAGE_OTHER')
        for yes_no in (False, True):
            rows = message_controls(public_body.replace('\n', '\r\n'), yes_no)
            for affirmative in (False, True):
                self.assert_code('CU_TEXT_MESSAGE_CRLF', lambda:
                    smoke.message_target(rows, public_body, affirmative, yes_no))
        class ContextPoison:
            def __bool__(self):
                raise AssertionError('failed text must not coerce an unknown context')
        poison = ContextPoison()
        self.assertEqual(smoke._message_text_failure(
            crlf_rows, public_body, poison, True), 'CU_TEXT_MESSAGE_OTHER')
        self.assertEqual(smoke._message_text_failure(
            crlf_rows, public_body, True, poison), 'CU_TEXT_MESSAGE_OTHER')

        # Discriminate the actual Stop wrong-text tag after a qualified owned
        # message/control snapshot; ownership/shape faults keep their own codes.
        for expected, ids, complete in (
                (confirm_body, [1, 2], False),
                (complete_body, [1], True),
                (complete_body, [2], True)):
            with self.subTest(stop_wrong_text_tag=tuple(ids)), \
                    patch.object(smoke.time, 'monotonic', return_value=0):
                ui, state = adapter(stop_rows(expected + ' altered', ids), 51)
                rows = ui.controls(owner, top)
                self.assert_code('CU_TEXT_STOP', lambda:
                    smoke.KeyboardActor(ui, smoke.InputBudget()).stop_dialog(
                        owner, top, rows, expected, complete=complete))
                ui.u.SendInput.assert_not_called()
                self.assertEqual(state['events'], [])

        exact_rows = message_controls(public_body, True)
        self.assertIs(smoke.message_target(exact_rows, public_body, True, True), exact_rows[1])
        self.assertIs(smoke.message_target(exact_rows, public_body, False, True), exact_rows[2])
        self.assert_code('CU_PROVIDER', lambda:
            smoke.message_target(exact_rows[:2], public_body, True, True))
        for invalid in (None, True, '', 'x' * 2049):
            with self.subTest(invalid_expected_text=type(invalid).__name__):
                self.assert_code('CU_TEXT_EXPECTED', lambda:
                    smoke.message_target([], invalid, True, True))

        class DiagnosticPoison:
            def __str__(self):
                raise AssertionError('diagnostic must not stringify')
            def __eq__(self, unused):
                raise AssertionError('diagnostic must not compare a nonexact string')
        for rows, expected in (
                (object(), public_body),
                ([object()], public_body),
                ([replace(exact_rows[0], text=DiagnosticPoison())], public_body),
                (exact_rows * 44, public_body),
                (exact_rows, DiagnosticPoison())):
            self.assertEqual(smoke._message_text_failure(rows, expected),
                             'CU_TEXT_MESSAGE_OTHER')

        # Actual NativeIO read/caption methods over owned inert SDK state.
        # Each adverse result is immediate, with no additional native read/input.
        native_cases = (
            (0, 0, '', 'CU_TEXT_NATIVE'),
            (1, 2048, '', 'CU_TEXT_NATIVE'),
            (1, 1, '', 'CU_TEXT_UNITS'),
            (1, 0, 'nonempty', 'CU_TEXT_UNITS'),
            (1, 0, '', None),
            (1, 2047, 'v' * 2047, None),
        )
        for returned, copied_units, value, code in native_cases:
            with self.subTest(native_text_category=code, returned=returned,
                              copied_units=copied_units), \
                    patch.object(smoke.time, 'monotonic', return_value=0):
                ui, state = adapter(good_ack, 51)
                def native_result(hwnd, message, bound, buffer, flags, timeout, copied):
                    self.assertEqual((hwnd, message, bound, flags, timeout),
                                     (50, 0x000D, 2049, 0x22, 500))
                    if value:
                        raw = c.create_unicode_buffer(value)
                        c.memmove(buffer, raw, c.sizeof(raw))
                    c.cast(copied, c.POINTER(c.c_size_t)).contents.value = copied_units
                    return returned
                ui.u.SendMessageTimeoutW = Mock(side_effect=native_result)
                if code:
                    self.assert_code(code, lambda: ui.read_text(owner, 50, top))
                else:
                    self.assertEqual(ui.read_text(owner, 50, top), value)
                ui.u.SendMessageTimeoutW.assert_called_once()
                self.assertEqual(ui.text_reads, 1)
                ui.u.SendInput.assert_not_called()
                self.assertEqual(state['events'], [])
        for count in (0, 255, 256, -1):
            with self.subTest(caption_count=count):
                ui, state = adapter(good_ack, 51)
                value = 'c' * max(count, 0)
                def caption(hwnd, buffer, bound):
                    self.assertEqual((hwnd, bound), (ROOT, 257))
                    buffer.value = value
                    return count
                ui.u.GetWindowTextW = Mock(side_effect=caption)
                if 0 <= count < 256:
                    self.assertEqual(ui._caption(ROOT), value)
                else:
                    self.assert_code('CU_TEXT_CAPTION', lambda: ui._caption(ROOT))
                ui.u.GetWindowTextW.assert_called_once()
                ui.u.SendInput.assert_not_called()
                self.assertEqual(state['events'], [])

        ui = FakeUI(file_controls(), [42], 'Choose the offline update package')
        ui.read_text = Mock(return_value=None)
        with patch.object(smoke.time, 'monotonic', return_value=0), \
                patch.object(smoke.time, 'sleep') as pause:
            self.assert_code('CU_TEXT_TYPE', lambda:
                smoke._wait_owned_exact_text(ui, ui.owner, 42, ui.top, 'typed field'))
        ui.read_text.assert_called_once()
        pause.assert_not_called()
        self.assertEqual(ui.sent(), [])

    def test_input_budget_keeps_actual_partial_count_and_requires_full_insertion(self):
        budget = smoke.InputBudget()
        budget.new_entry()
        budget.add(4, 4)
        self.assert_code('CU_INPUT_PARTIAL', lambda: budget.add(6, 3))
        self.assertEqual((budget.total, budget.entry), (7, 7))
        for expected, actual in ((True, 1), (2, True), (0, 0), (2, -1), (2, 3), (4097, 0)):
            with self.subTest(expected=expected, actual=actual):
                self.assert_code('CU_INPUT_PARTIAL', lambda: budget.add(expected, actual))
        ui = FakeUI(menu_controls(), [20])
        ui.partial = 1
        observed = smoke.InputBudget()
        self.assert_code('CU_INPUT_PARTIAL', lambda: smoke.KeyboardActor(ui, observed).menu(ui.owner, 'MENU_UPDATE'))
        self.assertEqual((observed.total, observed.entry), (1, 1))

    def test_input_budget_enforces_per_entry_total_and_preserves_total_on_new_entry(self):
        budget = smoke.InputBudget()
        for unused in range(16):
            budget.new_entry()
            budget.add(4096, 4096)
        self.assertEqual((budget.entries, budget.total, budget.entry), (16, 65536, 4096))
        self.assert_code('CU_BOUND', lambda: budget.add(2, 2))
        other = smoke.InputBudget(total=10, entry=10)
        other.new_entry()
        self.assertEqual((other.total, other.entry, other.entries), (10, 0, 1))

    def test_focus_observes_real_target_after_tabs_before_any_activation(self):
        rows = menu_controls()
        ui = FakeUI(rows, [rows[3].hwnd, rows[0].hwnd])
        actor = smoke.KeyboardActor(ui, smoke.InputBudget())
        actor.focus(ui.owner, ui.top, rows[0], 8)
        self.assertEqual([entry[1] for entry in ui.sent()], ['TAB'])
        self.assertEqual(ui.current, rows[0].hwnd)
        self.assertFalse(any(entry[1] in ('SPACE', 'ENTER') for entry in ui.sent()))


    def test_tab_focus_observation_yields_for_dispatch_and_keeps_original_bounds(self):
        import ctypes as c
        from ctypes import wintypes as w
        class GUI(c.Structure):
            _fields_ = [('size', w.DWORD), ('flags', w.DWORD),
                ('active', w.HWND), ('focus', w.HWND), ('capture', w.HWND),
                ('menu', w.HWND), ('move', w.HWND), ('caret', w.HWND), ('rect', w.RECT)]
        cases = ('immediate', 'delayed', 'last', 'unchanged', 'late', 'late-read',
                 'handle', 'pid', 'created', 'thread', 'image', 'deadline',
                 'top', 'target', 'hidden', 'disabled', 'foreign-focus', 'query-error',
                 'owner-api', 'partial', 'cycle')
        for case in cases:
            with self.subTest(tab_dispatch=case):
                rows = menu_controls()
                ui = FakeUI(rows)
                top, target = ui.top, rows[0]
                ui.current, ui.deadline, ui.c, ui.GUI = ROOT, 110.0, c, GUI
                clock, sleeps, queries, attempts = [100.0], [], [], []
                state = {'hidden': False, 'disabled': False}
                ui._ids = Mock(side_effect=lambda hwnd:
                    (PID + 1, THREAD) if hwnd == 999 else (PID, THREAD))
                ui.u.GetForegroundWindow = Mock(return_value=ROOT)
                ui.u.IsChild = Mock(side_effect=lambda parent, hwnd:
                    parent == ROOT and hwnd in {999, *(row.hwnd for row in rows)})
                ui.u.IsWindowVisible = Mock(side_effect=lambda hwnd:
                    hwnd in {ROOT, *(row.hwnd for row in rows)} and not state['hidden'])
                ui.u.IsWindowEnabled = Mock(side_effect=lambda hwnd:
                    hwnd in {ROOT, *(row.hwnd for row in rows)} and not state['disabled'])
                def gui(thread, output):
                    self.assertEqual(thread, THREAD)
                    queries.append(ui.current)
                    if case == 'query-error' and len(queries) == 2:
                        raise OSError('FICTIONAL_PRIVATE_GUI_FAILURE')
                    if case == 'late-read' and sleeps:
                        clock[0] += 2.0
                    c.cast(output, c.POINTER(GUI)).contents.focus = ui.current
                    return 1
                ui.u.GetGUIThreadInfo = Mock(side_effect=gui)
                ui.focus = lambda owner, window: smoke.NativeIO.focus(ui, owner, window)
                original_send = ui.send
                def send(*args, **kwargs):
                    attempts.append(args[2])
                    result = original_send(*args, **kwargs)
                    if case == 'immediate':
                        ui.current = target.hwnd
                    return result
                ui.send = send
                if case == 'partial':
                    ui.partial = 1
                def yield_dispatch(seconds):
                    self.assertGreater(seconds, 0.0)
                    self.assertLessEqual(seconds, 0.02)
                    sleeps.append(seconds)
                    clock[0] += seconds
                    if case in ('delayed', 'last'):
                        if len(sleeps) == (2 if case == 'delayed' else 49):
                            ui.current = target.hwnd
                    elif case in ('late', 'late-read'):
                        ui.current = target.hwnd
                        if case == 'late':
                            clock[0] += 2.0
                    elif case in ('handle', 'pid', 'created', 'thread'):
                        setattr(ui.owner, case, getattr(ui.owner, case) + 1)
                    elif case == 'image':
                        ui.owner.image_pin['sha256'] = 'f' * 64
                    elif case == 'deadline':
                        ui.deadline += 1.0
                    elif case == 'top':
                        ui.top = replace(ui.top, pid=PID + 1)
                    elif case == 'target':
                        ui.rows[0] = replace(target, pid=PID + 1)
                    elif case in ('hidden', 'disabled'):
                        state[case] = True
                    elif case == 'foreign-focus':
                        ui.current = 999
                    elif case == 'owner-api':
                        ui.owner_error = smoke.ActorError('CU_OWNER')
                    elif case == 'cycle':
                        ui.current = rows[3].hwnd if ui.current == ROOT else ROOT
                actor = smoke.KeyboardActor(ui, smoke.InputBudget())
                with patch.object(smoke.time, 'monotonic', side_effect=lambda: clock[0]), \
                        patch.object(smoke.time, 'sleep', side_effect=yield_dispatch):
                    if case in ('immediate', 'delayed', 'last'):
                        actor.focus(ui.owner, top, target, 8)
                        self.assertEqual(ui.current, target.hwnd)
                        self.assertEqual(len(sleeps), {'immediate': 0, 'delayed': 2, 'last': 49}[case])
                    elif case == 'query-error':
                        with self.assertRaises(OSError):
                            actor.focus(ui.owner, top, target, 8)
                        self.assertEqual(len(queries), 2)
                        self.assertEqual(sleeps, [])
                    else:
                        expected = ('CU_INPUT_PARTIAL' if case == 'partial' else
                            'CU_TIMEOUT' if case == 'deadline' else
                            'CU_OWNER' if case in ('handle', 'pid', 'created', 'thread',
                                'image', 'top', 'target', 'foreign-focus', 'owner-api') else 'CU_FOCUS')
                        self.assert_code(expected, lambda: actor.focus(ui.owner, top, target, 8))
                    self.assertEqual(attempts, ['TAB', 'TAB'] if case == 'cycle' else ['TAB'])
                    if case == 'partial':
                        self.assertEqual(ui.sent(), [])
                        self.assertEqual(actor.budget.total, 1)
                    else:
                        self.assertEqual([row[1] for row in ui.sent()], attempts)
                    self.assertLessEqual(len(queries), 51)
                    self.assertFalse(any(row[1] in ('SPACE', 'ENTER') for row in ui.sent()))
                    if case in ('handle', 'pid', 'created', 'thread', 'image', 'deadline',
                                'top', 'target', 'hidden', 'disabled', 'owner-api', 'late'):
                        self.assertEqual(len(queries), 2)
                    if case == 'partial':
                        self.assertEqual(len(queries), 1)

    def test_focus_refuses_foreign_target_before_reading_or_sending_keys(self):
        for delta in ({'pid': PID+1}, {'thread': THREAD+1}, {'root': ROOT+1}):
            with self.subTest(delta=delta):
                ui = FakeUI(menu_controls(), [20])
                actor = smoke.KeyboardActor(ui, smoke.InputBudget())
                self.assert_code('CU_OWNER', lambda: actor.focus(ui.owner, ui.top, control(20, **delta), 8))
                self.assertEqual(ui.calls, [])
        ui = FakeUI(menu_controls(), [20])
        self.assert_code('CU_INPUT', lambda: smoke.KeyboardActor(ui, smoke.InputBudget()).focus(ui.owner, ui.top, ui.rows[0], 9))
        self.assertEqual(ui.sent(), [])

    def test_owner_drift_blocks_focusing_and_sending_without_global_adoption(self):
        ui = FakeUI(menu_controls(), [99, 20])
        ui.owner_error = smoke.ActorError('CU_OWNER')
        self.assert_code('CU_OWNER', lambda: smoke.KeyboardActor(ui, smoke.InputBudget()).focus(ui.owner, ui.top, ui.rows[0], 8))
        self.assertEqual(ui.sent(), [])
        self.assertFalse(any(entry[0] == 'focus' for entry in ui.calls))

    def test_focus_cycle_and_bounded_exhaustion_never_activate_unknown_control(self):
        for sequence in ([99, 99], list(range(100, 110))):
            with self.subTest(sequence=sequence):
                ui = FakeUI(menu_controls(), sequence)
                self.assert_code('CU_FOCUS', lambda: smoke.KeyboardActor(ui, smoke.InputBudget()).focus(ui.owner, ui.top, ui.rows[0], 8))
                self.assertLessEqual(len(ui.sent()), 8)
                self.assertTrue(all(entry[1] == 'TAB' for entry in ui.sent()))

    def test_menu_keyboard_activates_only_observed_named_target_with_space(self):
        rows = menu_controls()
        target = next(row for row in rows if row.text == smoke.MENU['MENU_RECOVER'])
        ui = FakeUI(rows, [rows[3].hwnd, target.hwnd])
        actor = smoke.KeyboardActor(ui, smoke.InputBudget())
        actor.menu(ui.owner, 'MENU_RECOVER')
        self.assertEqual([entry[1] for entry in ui.sent()], ['TAB', 'SPACE'])
        self.assertEqual(ui.sent()[-1][2], target.hwnd)
        self.assertFalse(any(entry[1] == 'ENTER' for entry in ui.sent()))

    def test_choose_file_uses_exact_path_readback_and_rechecks_pin_before_enter(self):
        rows = file_controls()
        path = Path('fixture') / 'release-b.zip'
        expected = {'sha256': 'b'*64, 'bytes': 100}
        ui = FakeUI(rows, [42], 'Choose the offline update package')
        ui.text_value = str(path)
        with patch.object(smoke, 'file_pin', return_value=expected) as pin:
            actor = smoke.KeyboardActor(ui, smoke.InputBudget())
            actor.choose_file(ui.owner, ui.top.text, path, expected)
        self.assertEqual(pin.call_args_list, [call(path), call(path)])
        self.assertEqual([entry[1] for entry in ui.sent()], ['CTRL_A', 'UNICODE_PATH', 'ENTER'])
        self.assertEqual(ui.sent()[1][3], str(path))
        self.assertTrue(all(entry[2] == 42 for entry in ui.sent()))

    def test_file_pin_drift_before_or_after_typing_never_submits(self):
        expected = {'sha256': 'b'*64, 'bytes': 100}
        changed = dict(expected, sha256='c'*64)
        for pins in ([changed], [expected, changed]):
            with self.subTest(pins=pins):
                ui = FakeUI(file_controls(), [42], 'Choose the update release description')
                path = Path('fixture-descriptor.json')
                ui.text_value = str(path)
                with patch.object(smoke, 'file_pin', side_effect=pins):
                    self.assert_code('CU_CHANGED', lambda: smoke.KeyboardActor(ui, smoke.InputBudget()).choose_file(ui.owner, ui.top.text, path, expected))
                self.assertFalse(any(entry[1] == 'ENTER' for entry in ui.sent()))

    def test_wrong_file_readback_or_unqualified_provider_never_submits(self):
        expected = {'sha256': 'b'*64, 'bytes': 100}
        ui = FakeUI(file_controls(), [42], 'Choose the update release description')
        ui.text_value = 'another-file.json'
        with patch.object(smoke, 'file_pin', return_value=expected), \
                patch.object(smoke.time, 'monotonic', return_value=0.0), \
                patch.object(smoke.time, 'sleep'):
            self.assert_code('CU_TEXT_NOT_READY', lambda: smoke.KeyboardActor(ui, smoke.InputBudget()).choose_file(ui.owner, ui.top.text, Path('expected.json'), expected))
        self.assertFalse(any(entry[1] == 'ENTER' for entry in ui.sent()))
        ui = FakeUI([], [], 'Choose the update release description')
        with patch.object(smoke, 'file_pin', return_value=expected):
            self.assert_code('CU_PROVIDER', lambda: smoke.KeyboardActor(ui, smoke.InputBudget()).choose_file(ui.owner, ui.top.text, Path('expected.json'), expected))
        self.assertEqual(ui.sent(), [])

        owner, entry, top = object(), 101, object()
        for class_name in ('Edit', 'TEntry', 'TkChild'):
            with self.subTest(initial_name_class=class_name):
                ui = Mock()
                ui._class.return_value = class_name
                ui.read_text.return_value = 'My shop'
                smoke._require_installer_workspace_name(ui, owner, entry, top)
                ui._class.assert_called_once_with(entry)
                ui.read_text.assert_called_once_with(owner, entry, top)
                ui.send.assert_not_called()
        ui = Mock()
        ui._class.return_value = 'PRIVATE unsupported class'
        self.assert_code('CU_NAME_CLASS', lambda:
            smoke._require_installer_workspace_name(ui, owner, entry, top))
        ui.read_text.assert_not_called()
        ui.send.assert_not_called()
        for value, code in (('', 'CU_NAME_EMPTY'), ('different', 'CU_NAME_OTHER'),
                            ('PRIVATE input detail', 'CU_NAME_OTHER')):
            with self.subTest(initial_name_code=code):
                ui = Mock()
                ui._class.return_value = 'TkChild'
                ui.read_text.return_value = value
                self.assert_code(code, lambda:
                    smoke._require_installer_workspace_name(ui, owner, entry, top))
                ui._class.assert_called_once_with(entry)
                ui.read_text.assert_called_once_with(owner, entry, top)
                ui.send.assert_not_called()


        # Real bounded observer over inert SDK/clock seams: queued keys may not
        # yet be consumed when the first valid WM_GETTEXT sample is returned.
        def observation_ui():
            value = FakeUI(file_controls(), [42])
            value.text_value = 'Update QA 012345abcdef'
            return value
        expected_name = 'Update QA 012345abcdef'
        ui = observation_ui()
        states = ['My shop', 'Update QA ', expected_name]
        clock = {'now': 0.0, 'consumed': 0}
        ui.read_text = Mock(side_effect=lambda *args: states[clock['consumed']])
        def consume_on_yield(delay):
            self.assertGreater(delay, 0)
            self.assertLessEqual(delay, 0.02)
            clock['now'] += delay
            clock['consumed'] += 1
        with patch.object(smoke.time, 'monotonic', side_effect=lambda: clock['now']), \
                patch.object(smoke.time, 'sleep', side_effect=consume_on_yield) as pause:
            smoke._wait_owned_exact_text(ui, ui.owner, 42, ui.top, expected_name)
        self.assertEqual(ui.read_text.call_count, 3)
        self.assertEqual(pause.call_count, 2)
        self.assertEqual(ui.sent(), [])

        # A stable wrong value cannot pass; the independent iteration cap
        # terminates even if an inert clock does not advance.
        ui = observation_ui()
        ui.read_text = Mock(return_value='PRIVATE unmatched value')
        with patch.object(smoke.time, 'monotonic', return_value=0.0), \
                patch.object(smoke.time, 'sleep') as pause:
            self.assert_code('CU_TEXT_NOT_READY', lambda:
                smoke._wait_owned_exact_text(ui, ui.owner, 42, ui.top, expected_name))
        self.assertEqual(ui.read_text.call_count, 50)
        self.assertEqual(pause.call_count, 49)
        self.assertEqual(ui.sent(), [])

        # Equality after the deadline is not a success, and an expired first
        # sample cannot issue any text API.
        for times, count in (([0.0, 0.0, 0.0, 3.0], 1),
                             ([0.0, 0.0, 0.0, 0.0, 3.0], 1),
                             ([0.0, 0.0, 3.0], 0), ([0.0, 3.0], 0)):
            ui = observation_ui()
            ui.read_text = Mock(return_value=expected_name)
            with self.subTest(observation_deadline=times), \
                    patch.object(smoke.time, 'monotonic', side_effect=times), \
                    patch.object(smoke.time, 'sleep'):
                self.assert_code('CU_TEXT_NOT_READY', lambda:
                    smoke._wait_owned_exact_text(ui, ui.owner, 42, ui.top, expected_name))
            self.assertEqual(ui.read_text.call_count, count)
            self.assertEqual(ui.sent(), [])

        # A native read failure is never retried or reclassified as readiness.
        ui = observation_ui()
        ui.read_text = Mock(side_effect=smoke.ActorError('CU_TEXT'))
        with patch.object(smoke.time, 'monotonic', return_value=0.0), \
                patch.object(smoke.time, 'sleep') as pause:
            self.assert_code('CU_TEXT', lambda:
                smoke._wait_owned_exact_text(ui, ui.owner, 42, ui.top, expected_name))
        ui.read_text.assert_called_once()
        pause.assert_not_called()
        self.assertEqual(ui.sent(), [])

        # Ownership/focus/visibility drift after a matching read prevents
        # success and cannot cause another read, navigation or key insertion.
        for fault, code in (('owner', 'CU_OWNER'), ('focus', 'CU_FOCUS'),
                            ('hidden', 'CU_FOCUS'), ('disabled', 'CU_FOCUS')):
            ui = observation_ui()
            def changed_read(owner, hwnd, top, *, fault=fault, ui=ui):
                if fault == 'owner':
                    ui.owner_error = smoke.ActorError('CU_OWNER')
                elif fault == 'focus':
                    ui.current = ROOT
                elif fault == 'hidden':
                    ui.u.IsWindowVisible = lambda hwnd: False
                else:
                    ui.u.IsWindowEnabled = lambda hwnd: False
                return expected_name
            ui.read_text = Mock(side_effect=changed_read)
            with self.subTest(observation_drift=fault), \
                    patch.object(smoke.time, 'monotonic', return_value=0.0), \
                    patch.object(smoke.time, 'sleep') as pause:
                self.assert_code(code, lambda:
                    smoke._wait_owned_exact_text(ui, ui.owner, 42, ui.top, expected_name))
            ui.read_text.assert_called_once()
            pause.assert_not_called()
            self.assertEqual(ui.sent(), [])


        for field in ('handle', 'pid', 'created', 'thread', 'image_pin'):
            ui = observation_ui()
            def identity_drift(owner, hwnd, top, *, field=field):
                if field == 'image_pin':
                    owner.image_pin = dict(owner.image_pin, sha256='f' * 64)
                else:
                    setattr(owner, field, getattr(owner, field) + 1)
                return expected_name
            ui.read_text = Mock(side_effect=identity_drift)
            with self.subTest(original_identity_drift=field), \
                    patch.object(smoke.time, 'monotonic', return_value=0.0), \
                    patch.object(smoke.time, 'sleep') as pause:
                self.assert_code('CU_OWNER', lambda:
                    smoke._wait_owned_exact_text(ui, ui.owner, 42, ui.top, expected_name))
            ui.read_text.assert_called_once()
            pause.assert_not_called()
            self.assertEqual(ui.sent(), [])

        ui = observation_ui()
        ui.rows = [replace(row, pid=PID + 1) if row.hwnd == 42 else row
                   for row in ui.rows]
        ui.read_text = Mock()
        with patch.object(smoke.time, 'monotonic', return_value=0.0):
            self.assert_code('CU_OWNER', lambda:
                smoke._wait_owned_exact_text(ui, ui.owner, 42, ui.top, expected_name))
        ui.read_text.assert_not_called()
        for value in ('', 'x' * 513, '\U0001f600' * 257, 'PRIVATE\x00value', '\ud800', 17):
            ui = observation_ui()
            ui.read_text = Mock()
            with self.subTest(observation_expected_bound=type(value)):
                self.assert_code('CU_INPUT', lambda:
                    smoke._wait_owned_exact_text(ui, ui.owner, 42, ui.top, value))
            ui.read_text.assert_not_called()
            self.assertEqual(ui.sent(), [])


    def test_absolute_path_utf16_bound_is_checked_before_filesystem_observation(self):
        value = 'C:/' + '\U0001f600'*254 + 'a'
        self.assertEqual(len(value.encode('utf-16-le'))//2, 512)
        inert = Mock()
        inert.is_absolute.return_value = True
        inert.resolve.return_value = value
        with patch.object(smoke, 'Path', return_value=inert) as path:
            self.assertIs(smoke.absolute_path(value), inert)
            path.assert_called_once_with(value)
            inert.resolve.assert_called_once_with(strict=True)
        for bad in (value+'a', 'C:/bad\nname', 'C:/bad\x00name', '', 17):
            with self.subTest(bad=bad), patch.object(smoke, 'Path') as path:
                self.assert_code('CU_INPUT', lambda: smoke.absolute_path(bad))
                path.assert_not_called()

    def test_consent_traverses_to_exact_yes_or_no_without_blind_enter(self):
        for affirmative, target in ((True, 51), (False, 52)):
            with self.subTest(affirmative=affirmative):
                ui = FakeUI(message_controls(smoke.RECOVER_BODY, True), [target], 'Recover interrupted update')
                smoke.KeyboardActor(ui, smoke.InputBudget()).consent(ui.owner, ui.top.text, smoke.RECOVER_BODY, affirmative)
                self.assertEqual(ui.sent(), [('send', 'SPACE', target, None)])
        ui = FakeUI(message_controls(smoke.RECOVER_BODY, True), [51], 'Recover interrupted update')
        self.assert_code('CU_TEXT_MESSAGE_OTHER', lambda: smoke.KeyboardActor(ui, smoke.InputBudget()).consent(ui.owner, ui.top.text, 'altered consent'))
        self.assertEqual(ui.sent(), [])

    def test_status_acknowledgement_requires_exact_body_idok_and_preserves_failure(self):
        ui = FakeUI(message_controls(smoke.STATUS['FAILED']), [51], 'Stock & Sleeve')
        ui.top = replace(ui.top, class_name='#32770')
        smoke.KeyboardActor(ui, smoke.InputBudget()).acknowledge(ui.owner, 'FAILED')
        self.assertEqual(ui.sent(), [('send', 'ENTER', 51, None)])
        self.assertEqual(ui.calls[1], ('find', 'Stock & Sleeve', {'ownerless': True}))
        ui = FakeUI(message_controls(smoke.STATUS['COMMITTED_UNSTARTED']), [51], 'Stock & Sleeve')
        ui.top = replace(ui.top, class_name='#32770')
        self.assert_code('CU_ACK_BODY_COMMITTED', lambda: smoke.KeyboardActor(ui, smoke.InputBudget()).acknowledge(ui.owner, 'FAILED'))
        self.assertEqual(ui.sent(), [])
        self.assert_code('CU_INPUT', lambda: smoke.KeyboardActor(ui, smoke.InputBudget()).acknowledge(ui.owner, 'ARBITRARY_PASS'))

    def test_preview_text_is_exact_actual_user_consent_with_no_automatic_restart(self):
        expected = ('Workspace: Native QA example\n\nCurrent release: 2.6.0-ci-a'
                    '\nNew release: 2.6.1-ci-b\n\n'
                    'Close this workspace’s browser windows before continuing. '
                    'Leave its background service running; the update will stop it after accepted work finishes. '
                    'Install this update for the same workspace? Saved work stays in place. '
                    'The workspace will not restart automatically.')
        self.assertEqual(smoke.preview_body('Native QA example', '2.6.0-ci-a', '2.6.1-ci-b'), expected)
        self.assertEqual(len(smoke.CASES), 8)
        self.assertEqual(smoke.CASES, tuple('CU%02d' % n for n in range(8)))

    def test_native_adapter_refuses_foreign_owner_before_text_or_input_apis(self):
        ui = object.__new__(smoke.NativeIO)
        ui.check_owner = Mock(side_effect=smoke.ActorError('CU_OWNER'))
        ui._ids = Mock()
        ui.u = SimpleNamespace(SendMessageTimeoutW=Mock(), SendInput=Mock())
        owner = smoke.OriginalOwner(77, PID, 133000000000000000, {'path': 'owned.exe'})
        top = control(ROOT, 'Stock & Sleeve update', 'TkTopLevel', parent=0)
        self.assert_code('CU_OWNER', lambda: ui.read_text(owner, 20, top))
        self.assert_code('CU_OWNER', lambda: ui.send(owner, top, 'SPACE', smoke.InputBudget(), target=20))
        ui._ids.assert_not_called()
        ui.u.SendMessageTimeoutW.assert_not_called()
        ui.u.SendInput.assert_not_called()
        ui.check_owner = Mock()
        ui.deadline = 1.0
        ui.u.IsChild = Mock(return_value=False)
        for ids in ((PID+1, THREAD), (PID, THREAD+1), (PID, THREAD)):
            with self.subTest(ids=ids), patch.object(smoke.time, 'monotonic', return_value=0):
                ui._ids = Mock(return_value=ids)
                self.assert_code('CU_OWNER', lambda: ui._target(owner, 20, top))
        ui.u.SendMessageTimeoutW.assert_not_called()
        ui.u.SendInput.assert_not_called()

        # Exercise the actual sender and original-wait methods over inert
        # process/SDK data. A destroyed old window alone is never acceptance.
        import ctypes as c
        from ctypes import wintypes as w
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
        def closing_adapter(callback=None):
            original_pin = {'path': 'owned.exe', 'bytes': 128, 'sha256': IMAGE}
            process = SimpleNamespace(wait=Mock(return_value=0), kill=Mock())
            original = smoke.OriginalOwner(77, PID, 133000000000000000,
                dict(original_pin), process, thread=THREAD)
            original_top = control(ROOT, 'inert owned top', 'TkTopLevel', parent=0)
            state = {'alive': True, 'pin': dict(original_pin), 'partial': None}
            native = object.__new__(smoke.NativeIO)
            native.c, native.w, native.INPUT = c, w, INPUT
            native.handles, native.deadline = [77, 88], 60.0
            native._handle_tokens, native._wait_proofs = {77: object(), 88: object()}, {}
            native.k = SimpleNamespace(
                GetProcessId=Mock(side_effect=lambda handle: original.pid),
                WaitForSingleObject=Mock(return_value=0))
            native.birth = Mock(side_effect=lambda handle: original.created)
            native.image = Mock(side_effect=lambda handle: Path(original.image_pin['path']))
            native.exitcode = Mock(return_value=0)
            native._ids = Mock(side_effect=lambda hwnd:
                (PID, THREAD) if state['alive'] and hwnd in (ROOT, 20) else (0, 0))
            native.focus = Mock(return_value=20)
            def inserted(count, array, size):
                self.assertEqual(size, c.sizeof(INPUT))
                state['alive'] = False
                if callback is not None:
                    callback(native, original, state)
                return count if state['partial'] is None else state['partial']
            native.u = SimpleNamespace(IsChild=Mock(side_effect=lambda parent, hwnd:
                state['alive'] and parent == ROOT and hwnd == 20),
                IsWindowEnabled=Mock(return_value=True), GetAsyncKeyState=Mock(return_value=0),
                SendInput=Mock(side_effect=inserted))
            return native, original, original_top, state

        native, original, original_top, state = closing_adapter()
        budget = smoke.InputBudget()
        with patch.object(smoke.time, 'monotonic', return_value=0), \
                patch.object(smoke, 'file_pin', side_effect=lambda path: dict(state['pin'])):
            self.assert_code('CU_OWNER', lambda: native.send(
                original, original_top, 'SPACE', budget, target=20))
        self.assertEqual(budget.total, 2)  # Preserve inserted count before adverse post-query.
        self.assertEqual(native._ids.call_count, 2)  # Default old post-target remains mandatory.
        native.k.WaitForSingleObject.assert_not_called()
        self.assertFalse(original.waited)

        for action, target, count in (('SPACE', 20, 2), ('ENTER', 20, 2),
                                     ('ALT_N', None, 4), ('ALT_S', None, 4), ('ALT_F4', None, 4)):
            with self.subTest(qualified_closing=action):
                native, original, original_top, state = closing_adapter()
                budget = smoke.InputBudget()
                with patch.object(smoke.time, 'monotonic', return_value=0), \
                        patch.object(smoke, 'file_pin', side_effect=lambda path: dict(state['pin'])):
                    self.assertEqual(native.send(original, original_top, action,
                        budget, target=target, closing=True), count)
                    self.assertFalse(state['alive'])
                    self.assertEqual(native._ids.call_count, 1)  # Never read a destroyed/reused HWND.
                    self.assertFalse(original.waited)
                    self.assertIsNone(original.returncode)
                    native.k.WaitForSingleObject.assert_not_called()
                    native.wait(original, 0, 17)
                self.assertEqual((original.waited, original.returncode), (True, 0))
                native.k.WaitForSingleObject.assert_called_once_with(77, 17000)
                original.process.wait.assert_called_once_with(timeout=1)
                original.process.kill.assert_not_called()

        def changed_image(native, original, state):
            original.image_pin = dict(original.image_pin, sha256='b'*64)
            state['pin'] = dict(original.image_pin)  # A fully valid replacement must not be adopted.
        changes = {
            'handle': lambda native, original, state: setattr(original, 'handle', 88),
            'PID': lambda native, original, state: setattr(original, 'pid', PID+1),
            'birth': lambda native, original, state: setattr(original, 'created', original.created+1),
            'thread': lambda native, original, state: setattr(original, 'thread', THREAD+1),
            'pin': changed_image,
        }
        for name, changed in changes.items():
            with self.subTest(frozen_original_identity=name):
                native, original, original_top, state = closing_adapter(changed)
                budget = smoke.InputBudget()
                with patch.object(smoke.time, 'monotonic', return_value=0), \
                        patch.object(smoke, 'file_pin', side_effect=lambda path: dict(state['pin'])):
                    self.assert_code('CU_OWNER', lambda: native.send(
                        original, original_top, 'ENTER', budget, target=20, closing=True))
                self.assertEqual(budget.total, 2)
                native.k.WaitForSingleObject.assert_not_called()
                self.assertFalse(original.waited)
        def changed_file(native, original, state):
            state['pin'] = dict(state['pin'], sha256='b'*64)
        native, original, original_top, state = closing_adapter(changed_file)
        with patch.object(smoke.time, 'monotonic', return_value=0), \
                patch.object(smoke, 'file_pin', side_effect=lambda path: dict(state['pin'])):
            self.assert_code('CU_OWNER', lambda: native.send(original, original_top,
                'ENTER', smoke.InputBudget(), target=20, closing=True))
        native.k.WaitForSingleObject.assert_not_called()
        for flag in (None, 1, 'closing'):
            with self.subTest(closing_flag=flag):
                native, original, original_top, state = closing_adapter()
                self.assert_code('CU_INPUT', lambda: native.send(original,
                    original_top, 'ENTER', smoke.InputBudget(), target=20, closing=flag))
                native.k.GetProcessId.assert_not_called()
                native.u.SendInput.assert_not_called()
        for action, target, text in (('TAB', None, None), ('UNICODE_LABEL', 20, 'name'),
                                    ('SPACE', None, None), ('ALT_S', 20, None), ('ALT_F4', 20, None)):
            with self.subTest(unqualified_closing=(action, target)):
                native, original, original_top, state = closing_adapter()
                self.assert_code('CU_INPUT', lambda: native.send(original, original_top,
                    action, smoke.InputBudget(), target=target, text=text, closing=True))
                native.u.SendInput.assert_not_called()
        for inserted_count in (0, 1):
            with self.subTest(short_closing_insertion=inserted_count):
                native, original, original_top, state = closing_adapter()
                state['partial'] = inserted_count
                budget = smoke.InputBudget()
                with patch.object(smoke.time, 'monotonic', return_value=0), \
                        patch.object(smoke, 'file_pin', side_effect=lambda path: dict(state['pin'])):
                    self.assert_code('CU_INPUT_PARTIAL', lambda: native.send(original,
                        original_top, 'ENTER', budget, target=20, closing=True))
                self.assertEqual(budget.total, inserted_count)
                native.u.SendInput.assert_called_once()
                self.assertEqual(native._ids.call_count, 1)
                native.k.WaitForSingleObject.assert_not_called()
                self.assertFalse(original.waited)

        for expired_by in ('clock', 'deadline_change'):
            with self.subTest(original_deadline=expired_by):
                callback = (lambda native, original, state: setattr(native, 'deadline', 120.0)
                            if expired_by == 'deadline_change' else None)
                native, original, original_top, state = closing_adapter(callback)
                ticks = [0.0, 60.0] if expired_by == 'clock' else [0.0]
                with patch.object(smoke.time, 'monotonic', side_effect=ticks), \
                        patch.object(smoke, 'file_pin', side_effect=lambda path: dict(state['pin'])):
                    self.assert_code('CU_TIMEOUT', lambda: native.send(original, original_top,
                        'ENTER', smoke.InputBudget(), target=20, closing=True))
                native.k.WaitForSingleObject.assert_not_called()
        native, original, original_top, state = closing_adapter()
        with patch.object(smoke.time, 'monotonic', return_value=0), \
                patch.object(smoke, 'file_pin', side_effect=lambda path: dict(state['pin'])):
            native.send(original, original_top, 'ENTER', smoke.InputBudget(), target=20, closing=True)
            native.k.WaitForSingleObject.return_value = 258
            self.assert_code('CU_TIMEOUT', lambda: native.wait(original, 0, 17))
        self.assertFalse(original.waited)
        self.assertIsNone(original.returncode)
        original.process.wait.assert_not_called()

        # High-level selectors opt in only at their qualified dismissal batch;
        # all old sent-event records/assertions retain their exact shape.
        for action in smoke.MENU:
            rows = menu_controls()
            selected = next(row for row in rows if row.text == smoke.MENU[action])
            fake = FakeUI(rows, [selected.hwnd])
            smoke.KeyboardActor(fake, smoke.InputBudget()).menu(fake.owner, action)
            self.assertEqual(fake.closing_calls,
                [('SPACE', selected.hwnd)] if action == 'MENU_CANCEL' else [])
        fake = FakeUI(file_controls(), [42], 'Choose the offline update package')
        fake.text_value = str(Path('inert-package.zip'))
        with patch.object(smoke, 'file_pin', return_value={'sha256': 'b'*64}), \
                patch.object(smoke.time, 'monotonic', return_value=0):
            smoke.KeyboardActor(fake, smoke.InputBudget()).choose_file(
                fake.owner, fake.top.text, Path('inert-package.zip'), {'sha256': 'b'*64})
        self.assertEqual(fake.closing_calls, [('ENTER', 42)])
        fake = FakeUI(message_controls(smoke.RECOVER_BODY, True), [51], 'Recover interrupted update')
        smoke.KeyboardActor(fake, smoke.InputBudget()).consent(fake.owner,
            fake.top.text, smoke.RECOVER_BODY)
        self.assertEqual(fake.closing_calls, [('SPACE', 51)])
        fake = FakeUI(message_controls(smoke.STATUS['FAILED']), [51], 'Stock & Sleeve')
        # This connected dismissal test must use the actual native status
        # provider, while an unqualified Tk fake must still insert no input.
        self.assert_code('CU_ACK_SNAPSHOT', lambda:
            smoke.KeyboardActor(fake, smoke.InputBudget()).acknowledge(fake.owner, 'FAILED'))
        self.assertEqual(fake.sent(), [])
        self.assertEqual(fake.closing_calls, [])
        fake.top = replace(fake.top, class_name='#32770')
        smoke.KeyboardActor(fake, smoke.InputBudget()).acknowledge(fake.owner, 'FAILED')
        self.assertEqual(fake.closing_calls, [('ENTER', 51)])
        for complete in (False, True):
            rows = [control(50, 'inert public body', 'Static'),
                    control(51, '', 'Button', control_id=1)]
            if not complete:
                rows.append(control(52, '', 'Button', control_id=2))
            fake = FakeUI(rows, [51], 'Stock & Sleeve')
            fake.top = control(ROOT, fake.top.text, '#32770', parent=0)
            smoke.KeyboardActor(fake, smoke.InputBudget()).stop_dialog(
                fake.owner, fake.top, rows, 'inert public body', complete=complete)
            self.assertEqual(fake.closing_calls, [('ENTER' if complete else 'SPACE', 51)])

        # The real installer caller still owes its exact original wait. A
        # dismissal insertion is not counted as a completed install.
        class InertPath:
            def __truediv__(self, part):
                return self
            def iterdir(self):
                return [SimpleNamespace(name='created')]
        runner = object.__new__(smoke.Acceptance)
        runner.workspaces, runner.request_raw = [], b'inert closed request'
        runner.staged = {'A': ({}, b'{}', b'{}', Path('owned.exe'))}
        runner.folders = SimpleNamespace(desktop=InertPath(), programs=InertPath(),
                                         local_app_data=InertPath())
        runner.namespace = Mock(return_value=((), ()))
        owner = smoke.OriginalOwner(77, PID, 133000000000000000,
            {'path': 'owned.exe', 'bytes': 128, 'sha256': IMAGE}, thread=THREAD)
        runner.launch = Mock(return_value=owner)
        runner.budget = smoke.InputBudget()
        runner.ui = SimpleNamespace(find=Mock(return_value=control(ROOT)),
            send=Mock(), focus=Mock(return_value=20),
            wait=Mock(side_effect=smoke.ActorError('CU_WAIT')))
        runner.receipt = {'counts': {'installs': 0, 'initializer_source_attestations': 0,
                                     'links_created': 0}}
        runner.resource_bound = Mock()
        origin = SimpleNamespace(installation=SimpleNamespace(profile=Path('inert-profile')))
        with patch.object(smoke.time, 'monotonic', side_effect=[0.0, 2.0]), \
                patch.object(smoke.os.path, 'lexists', return_value=False), \
                patch.object(smoke, '_require_installer_workspace_name'), \
                patch.object(smoke, '_wait_owned_exact_text'), \
                patch.object(smoke, '_observed_origin', return_value=origin):
            self.assert_code('CU_WAIT', lambda: runner.install('default', 'A'))
        runner.ui.send.assert_called_with(owner, control(ROOT), 'ALT_N',
                                          runner.budget, closing=True)
        runner.ui.wait.assert_called_once_with(owner, 0)
        self.assertEqual(runner.workspaces, [])
        self.assertEqual(runner.receipt['counts']['installs'], 0)
        runner.resource_bound.assert_not_called()


        # The chooser's existing Start mnemonic also destroys its original
        # top. Its next same-original failure/runtime path remains mandatory.
        runner = object.__new__(smoke.Acceptance)
        selected = Path('owned-runtime.exe')
        chooser = control(ROOT, 'Stock & Sleeve workspace', 'TkTopLevel', parent=0)
        current_control = {'current_release': {'build_id': 'build-A', 'version': '1'}}
        workspace = SimpleNamespace(installation=SimpleNamespace(
            profile=Path('inert-profile'), build_id='build-A'),
            origin=SimpleNamespace(shortcuts=[{
                'path': 'inert-start.lnk', 'location': 'desktop', 'mode': 'start'}]))
        root = smoke.OriginalOwner(77, PID, 133000000000000000,
            {'path': 'owned-runtime.exe', 'bytes': 128, 'sha256': IMAGE}, thread=THREAD)
        runner.verify_selected_release = Mock()
        runner.track = Mock(return_value=root)
        runner.budget = smoke.InputBudget()
        runner.receipt = {'counts': {'runtime_roots': 0}}
        runner.ui = SimpleNamespace(shell_start=Mock(return_value=root),
            find=Mock(return_value=chooser), check_owner=Mock(), focus=Mock(),
            send=Mock())
        runner._bind_failure = Mock(side_effect=smoke.ActorError('CU_CONTROL'))
        with patch.object(smoke, '_control', return_value=(current_control, b'{}')), \
                patch.object(smoke, '_selected', return_value=selected), \
                patch.object(smoke, '_four_links'), \
                patch.object(smoke.os.path, 'lexists', return_value=False):
            self.assert_code('CU_CONTROL', lambda: runner.start(workspace, fail_bind=True))
        runner.ui.send.assert_called_once_with(root, chooser, 'ALT_S',
                                               runner.budget, closing=True)
        runner._bind_failure.assert_called_once_with(workspace, root, '1')

        # Browser dismissal must still wait every retained original root;
        # failure cannot set closed_browser or release unproved handles.
        runner = object.__new__(smoke.Acceptance)
        browser_root = smoke.OriginalOwner(88, PID, 133000000000000000,
            {'path': 'chrome.exe', 'bytes': 128, 'sha256': IMAGE}, thread=THREAD)
        browser_top = control(ROOT, 'inert owned Chrome', 'Chrome_WidgetWin_1', parent=0)
        group = {'closed_browser': False, 'browser_roots': [browser_root]}
        workspace = SimpleNamespace(active_runtime=group)
        runner.chrome_window = Mock(return_value=(browser_root, browser_top))
        runner.budget = smoke.InputBudget()
        runner.ui = SimpleNamespace(u=SimpleNamespace(SetForegroundWindow=Mock(return_value=True)),
            send=Mock(), wait=Mock(side_effect=smoke.ActorError('CU_WAIT')), close_handle=Mock())
        with patch.object(smoke.time, 'monotonic', return_value=0):
            self.assert_code('CU_WAIT', lambda: runner.close_browser(workspace))
        runner.ui.send.assert_called_once_with(browser_root, browser_top, 'ALT_F4',
                                               runner.budget, closing=True)
        runner.ui.wait.assert_called_once_with(browser_root, 0, seconds=120)
        runner.ui.close_handle.assert_not_called()
        self.assertFalse(group['closed_browser'])

    def test_callback_exception_and_overflow_are_sticky_without_native_constructor(self):
        ui = object.__new__(smoke.NativeIO)
        ui.ENUM = lambda callback: callback
        ui.u = SimpleNamespace()
        class BadHandle:
            def __int__(self):
                raise ValueError('private callback error must not escape or be logged')
        def exception_schedule(callback, unused):
            self.assertFalse(callback(BadHandle(), 0))
            return False
        ui.u.EnumWindows = Mock(side_effect=exception_schedule)
        self.assert_code('CU_PROVIDER', lambda: ui._enumerate())
        def overflow_schedule(callback, unused):
            for number in range(1, 513):
                self.assertTrue(callback(number, 0))
            self.assertFalse(callback(513, 0))
            return False
        ui.u.EnumWindows = Mock(side_effect=overflow_schedule)
        self.assert_code('CU_BOUND', lambda: ui._enumerate())
        def children_schedule(parent, callback, unused):
            self.assertEqual(parent, ROOT)
            self.assertTrue(callback(20, 0))
            return None  # EnumChildWindows has no success-return contract.
        ui.u.EnumChildWindows = Mock(side_effect=children_schedule)
        self.assertEqual(ui._enumerate(ROOT), [20])

    def test_original_handle_waits_and_partial_launch_facts_survive_adverse_identity(self):
        ui = object.__new__(smoke.NativeIO)
        ui.handles, ui.effects = [77], []
        ui._handle_tokens, ui._wait_proofs = {77: object()}, {}
        ui.k = SimpleNamespace(GetProcessId=Mock(return_value=PID),
                               WaitForSingleObject=Mock(return_value=0))
        ui.birth = Mock(return_value=133000000000000000)
        executable = Path('owned') / 'StockAndSleeve.exe'
        expected_pin = {'path': str(executable), 'bytes': 128, 'sha256': IMAGE}
        ui.image = Mock(return_value=executable)
        ui.exitcode = Mock(return_value=0)
        original = SimpleNamespace(wait=Mock(return_value=0))
        owner = smoke.OriginalOwner(77, PID, 133000000000000000, expected_pin, original)
        with patch.object(smoke, 'file_pin', return_value=expected_pin):
            ui.wait(owner, 0, 17)
        self.assertTrue(owner.waited)
        self.assertEqual(owner.returncode, 0)
        ui.k.WaitForSingleObject.assert_called_once_with(77, 17000)
        original.wait.assert_called_once_with(timeout=1)
        owner.waited, owner.returncode = False, None
        original.wait.reset_mock()
        ui.k.WaitForSingleObject.return_value = 258
        with patch.object(smoke, 'file_pin', return_value=expected_pin):
            self.assert_code('CU_TIMEOUT', lambda: ui.wait(owner, 0, 17))
        self.assertFalse(owner.waited)
        self.assertIsNone(owner.returncode)
        original.wait.assert_not_called()
        ui.k.WaitForSingleObject.return_value = 0
        ui.exitcode.return_value = 1
        original.wait.return_value = 1
        with patch.object(smoke, 'file_pin', return_value=expected_pin):
            self.assert_code('CU_WAIT', lambda: ui.wait(owner, 0, 17))
        self.assertEqual((owner.waited, owner.returncode), (True, 1))
        ui.handles, ui.effects = [], []
        ui.k.OpenProcess = Mock(return_value=88)
        ui.check_owner = Mock(side_effect=smoke.ActorError('CU_OWNER'))
        process = SimpleNamespace(pid=PID, wait=Mock(), kill=Mock())
        def original_launch(argv, **options):
            self.assertTrue(ui.effects[-1]['requested'])
            self.assertFalse(ui.effects[-1]['returned'])
            self.assertEqual(argv, [str(executable), '--install'])
            return process
        with patch.object(smoke, 'file_pin', return_value=expected_pin), \
                patch.object(smoke.subprocess, 'Popen', side_effect=original_launch):
            self.assert_code('CU_OWNER', lambda: ui.launch(executable, ('--install',), {'QA': 'inert'}, smoke.InputBudget()))
        self.assertEqual(ui.handles, [88])
        self.assertEqual(ui.effects[-1], {'requested': True, 'returned': True, 'pid': PID,
                         'handle_registered': True, 'identity_verified': False})
        process.wait.assert_not_called()
        process.kill.assert_not_called()


        # Same ownership predicates and direct CU_OWNER result, with bounded
        # finalization-only observation codes. No native constructor is used.
        def diag_setup():
            diag_pin = {'path': 'owned-qa.exe', 'bytes': 1, 'sha256': IMAGE,
                'device': 1, 'inode': 2, 'mtime_ns': 3}
            diag_ui = object.__new__(smoke.NativeIO)
            diag_ui.handles = {77}
            diag_ui.k = SimpleNamespace(GetProcessId=Mock(return_value=PID))
            diag_ui.birth = Mock(return_value=71)
            diag_ui.image = Mock(return_value=Path('owned-qa.exe'))
            diag_ui.exitcode = Mock(return_value=0)
            diag_ui.close = Mock()
            diag_ui.effects = []
            diag_ui.text_reads = 0
            diag_owner = smoke.OriginalOwner(77, PID, 71, diag_pin)
            diag_context = object.__new__(smoke.Acceptance)
            diag_context.ui = diag_ui
            diag_context.owners = [('INSTALLER', diag_owner)]
            diag_context.owned_fault = None
            diag_context.receipt = smoke.receipt_template(IMAGE, False)
            diag_context.budget = SimpleNamespace(entries=1, total=4)
            return diag_context, diag_ui, diag_owner, diag_pin

        for diag_stage in ('RECORD', 'PID', 'BIRTH', 'IMAGE', 'FILE'):
            with self.subTest(final_owner_phase=diag_stage):
                diag_context, diag_ui, diag_owner, diag_pin = diag_setup()
                with patch.object(smoke, 'file_pin', return_value=diag_pin) as diag_file:
                    if diag_stage == 'RECORD':
                        diag_ui.handles.clear()
                    elif diag_stage == 'PID':
                        diag_ui.k.GetProcessId.return_value = PID + 1
                    elif diag_stage == 'BIRTH':
                        diag_ui.birth.side_effect = smoke.ActorError('CU_OWNER')
                    elif diag_stage == 'IMAGE':
                        diag_ui.image.side_effect = smoke.ActorError('CU_OWNER')
                    else:
                        diag_file.return_value = dict(diag_pin, mtime_ns=4)
                    self.assert_code('CU_OWNER', lambda: diag_ui.check_owner(diag_owner))
                    self.assertEqual(diag_ui._owner_phase, diag_stage)
                    diag_errors = diag_context.finalize()
                self.assertEqual([smoke.failure_code(error) for error in diag_errors],
                    ['CU_FINAL_OWNER_' + diag_stage])
                self.assertEqual(diag_context.receipt['cleanup']['remaining_original_roots'], 1)
                diag_ui.exitcode.assert_not_called()
                diag_ui.close.assert_called_once()
                if diag_stage in ('RECORD', 'PID'):
                    diag_ui.birth.assert_not_called()
                if diag_stage in ('RECORD', 'PID', 'BIRTH'):
                    diag_ui.image.assert_not_called()

        diag_context, diag_ui, diag_owner, diag_pin = diag_setup()
        diag_ui.exitcode.side_effect = smoke.ActorError('CU_OWNER')
        with patch.object(smoke, 'file_pin', return_value=diag_pin):
            diag_errors = diag_context.finalize()
        self.assertEqual([smoke.failure_code(error) for error in diag_errors], ['CU_FINAL_OWNER_EXIT'])
        self.assertEqual(diag_context.receipt['cleanup']['remaining_original_roots'], 1)

        diag_context, diag_ui, diag_owner, diag_pin = diag_setup()
        diag_primary = smoke.ActorError('CU_CHANGED')
        with patch.object(smoke, 'file_pin', side_effect=diag_primary):
            diag_errors = diag_context.finalize()
        self.assertIs(diag_errors[0], diag_primary)
        self.assertEqual(smoke.failure_code(diag_errors[0]), 'CU_CHANGED')

        diag_context, diag_ui, diag_owner, diag_pin = diag_setup()
        diag_ui.close.side_effect = smoke.ActorError('CU_OWNER')
        with patch.object(smoke, 'file_pin', return_value=diag_pin):
            diag_errors = diag_context.finalize()
        self.assertEqual([smoke.failure_code(error) for error in diag_errors], ['CU_OWNER'])

        diag_context, diag_ui, diag_owner, diag_pin = diag_setup()
        diag_context.owners.append(('UPDATE', smoke.OriginalOwner(78, PID + 1, 72, diag_pin)))
        diag_calls = []
        def diag_probe(unused_owner):
            diag_calls.append(unused_owner)
            if len(diag_calls) == 1:
                diag_ui._owner_phase = 'BIRTH'
            raise smoke.ActorError('CU_OWNER')
        diag_ui.check_owner = diag_probe
        diag_errors = diag_context.finalize()
        self.assertEqual([smoke.failure_code(error) for error in diag_errors],
            ['CU_FINAL_OWNER_BIRTH', 'CU_OWNER'])
        self.assertEqual(diag_context.receipt['cleanup']['remaining_original_roots'], 2)

        class DiagForeignPhase(str):
            def __hash__(self):
                raise AssertionError('incoming phase hash must not run')
            def __eq__(self, unused):
                raise AssertionError('incoming phase equality must not run')
        diag_context, diag_ui, diag_owner, diag_pin = diag_setup()
        def diag_foreign_phase(unused_owner):
            diag_ui._owner_phase = DiagForeignPhase('BIRTH')
            raise smoke.ActorError('CU_OWNER')
        diag_ui.check_owner = diag_foreign_phase
        diag_errors = diag_context.finalize()
        self.assertEqual([smoke.failure_code(error) for error in diag_errors], ['CU_OWNER'])

        # Only a verified original wait can suppress a later image-file query.
        def terminal_setup(expected=0, *, do_wait=True):
            terminal_pin = {'path': 'owned-qa.exe', 'bytes': 1, 'sha256': IMAGE,
                'device': 1, 'inode': 2, 'mtime_ns': 3}
            terminal_ui = object.__new__(smoke.NativeIO)
            terminal_ui.handles, terminal_ui.effects = [77], []
            terminal_ui._handle_tokens, terminal_ui._wait_proofs = {77: object()}, {}
            terminal_ui.k = SimpleNamespace(GetProcessId=Mock(return_value=PID),
                WaitForSingleObject=Mock(return_value=0), CloseHandle=Mock(return_value=True))
            terminal_ui.birth = Mock(return_value=71)
            terminal_ui.image = Mock(return_value=Path('owned-qa.exe'))
            terminal_ui.exitcode = Mock(return_value=expected)
            terminal_ui.text_reads = 0
            terminal_process = SimpleNamespace(wait=Mock(return_value=expected), kill=Mock())
            terminal_owner = smoke.OriginalOwner(77, PID, 71, dict(terminal_pin),
                terminal_process, thread=THREAD)
            terminal_context = object.__new__(smoke.Acceptance)
            terminal_context.ui = terminal_ui
            terminal_context.owners = [('INSTALLER', terminal_owner)]
            terminal_context.owned_fault = None
            terminal_context.receipt = smoke.receipt_template(IMAGE, False)
            terminal_context.budget = SimpleNamespace(entries=1, total=4)
            if do_wait:
                with patch.object(smoke, 'file_pin', return_value=dict(terminal_pin)):
                    terminal_ui.wait(terminal_owner, expected, 17)
            return terminal_context, terminal_ui, terminal_owner, terminal_pin, terminal_process

        def final_codes(context):
            return [smoke.failure_code(error) for error in context.finalize()]

        for expected in (0, 1, 2):
            with self.subTest(verified_terminal_exit=expected):
                context, terminal_ui, terminal_owner, terminal_pin, terminal_process = terminal_setup(expected)
                terminal_ui.image.reset_mock()
                terminal_ui.image.side_effect = AssertionError('terminal proof must not query image')
                with patch.object(smoke, 'file_pin',
                        side_effect=AssertionError('terminal proof must not query current file')):
                    self.assertEqual(final_codes(context), [])
                self.assertEqual(terminal_ui.k.WaitForSingleObject.call_args_list,
                    [call(77, 17000), call(77, 0)])
                terminal_process.wait.assert_called_once_with(timeout=1)
                terminal_process.kill.assert_not_called()
                terminal_ui.image.assert_not_called()
                self.assertEqual(context.receipt['cleanup']['remaining_original_roots'], 0)
                self.assertTrue(context.receipt['cleanup']['actor_handles_closed'])
                self.assertEqual(terminal_ui.handles, [])
                self.assertNotIn(77, terminal_ui._handle_tokens)

        context, terminal_ui, terminal_owner, terminal_pin, unused_process = terminal_setup(do_wait=False)
        terminal_owner.waited, terminal_owner.returncode = True, 0
        terminal_ui.image.side_effect = smoke.ActorError('CU_OWNER')
        self.assertEqual(final_codes(context), ['CU_FINAL_OWNER_IMAGE'])
        terminal_ui.image.assert_called_once_with(77)
        terminal_ui.k.WaitForSingleObject.assert_not_called()

        for wait_fault in ('wrong_expected', 'popen_mismatch', 'popen_raises', 'timeout_after_proof'):
            with self.subTest(wait_proof_not_published=wait_fault):
                context, terminal_ui, terminal_owner, terminal_pin, terminal_process = terminal_setup(
                    do_wait=wait_fault == 'timeout_after_proof')
                if wait_fault == 'wrong_expected':
                    terminal_ui.exitcode.return_value = 1
                    terminal_process.wait.return_value = 1
                elif wait_fault == 'popen_mismatch':
                    terminal_process.wait.return_value = 1
                elif wait_fault == 'popen_raises':
                    terminal_process.wait.side_effect = RuntimeError('inert wait failure')
                else:
                    terminal_ui.k.WaitForSingleObject.return_value = 258
                with patch.object(smoke, 'file_pin', return_value=dict(terminal_pin)):
                    if wait_fault == 'popen_raises':
                        with self.assertRaises(RuntimeError):
                            terminal_ui.wait(terminal_owner, 0, 17)
                    else:
                        self.assert_code('CU_TIMEOUT' if wait_fault == 'timeout_after_proof' else 'CU_WAIT',
                            lambda: terminal_ui.wait(terminal_owner, 0, 17))
                if wait_fault == 'wrong_expected':
                    self.assertEqual((terminal_owner.waited, terminal_owner.returncode), (True, 1))
                terminal_ui.image.reset_mock()
                terminal_ui.k.WaitForSingleObject.reset_mock()
                self.assertEqual(final_codes(context), ['CU_FINAL_OWNER_RECORD'])
                terminal_ui.image.assert_not_called()
                terminal_ui.k.WaitForSingleObject.assert_not_called()

        for drift in ('handle', 'pid', 'created', 'thread', 'pin', 'process', 'token'):
            with self.subTest(mutation_during_original_wait=drift):
                context, terminal_ui, terminal_owner, terminal_pin, terminal_process = terminal_setup(do_wait=False)
                def during_wait(timeout, drift=drift):
                    self.assertEqual(timeout, 1)
                    if drift == 'pin':
                        terminal_owner.image_pin['mtime_ns'] += 1
                    elif drift == 'process':
                        terminal_owner.process = SimpleNamespace(wait=Mock(return_value=0))
                    elif drift == 'token':
                        terminal_ui._handle_tokens[77] = object()
                    else:
                        setattr(terminal_owner, drift, getattr(terminal_owner, drift) + 1)
                    return 0
                terminal_process.wait.side_effect = during_wait
                with patch.object(smoke, 'file_pin', return_value=dict(terminal_pin)):
                    self.assert_code('CU_OWNER', lambda: terminal_ui.wait(terminal_owner, 0, 17))
                terminal_ui.exitcode.assert_called_once_with(77)
                terminal_ui.image.reset_mock()
                self.assertEqual(final_codes(context), ['CU_FINAL_OWNER_RECORD'])
                terminal_ui.image.assert_not_called()

        for drift in ('owner', 'process', 'thread', 'pin', 'flag', 'returncode',
                      'close_reuse', 'failed_close'):
            with self.subTest(invalid_present_terminal_proof=drift):
                context, terminal_ui, terminal_owner, terminal_pin, terminal_process = terminal_setup()
                if drift == 'owner':
                    replacement = smoke.OriginalOwner(77, PID, 71, dict(terminal_pin),
                        terminal_process, thread=THREAD, waited=True, returncode=0)
                    terminal_ui._wait_proofs[id(replacement)] = terminal_ui._wait_proofs[id(terminal_owner)]
                    context.owners = [('INSTALLER', replacement)]
                elif drift == 'process':
                    terminal_owner.process = SimpleNamespace(wait=Mock(return_value=0))
                elif drift == 'thread':
                    terminal_owner.thread += 1
                elif drift == 'pin':
                    terminal_owner.image_pin['mtime_ns'] += 1
                elif drift == 'flag':
                    terminal_owner.waited = False
                elif drift == 'returncode':
                    terminal_owner.returncode = 1
                elif drift == 'close_reuse':
                    terminal_ui.close_handle(77)
                    self.assertEqual(terminal_ui.register(77), 77)
                else:
                    terminal_ui.k.CloseHandle.return_value = False
                    self.assert_code('CU_OWNER', lambda: terminal_ui.close_handle(77))
                    terminal_ui.k.CloseHandle.return_value = True
                terminal_ui.image.reset_mock()
                terminal_ui.k.WaitForSingleObject.reset_mock()
                self.assertEqual(final_codes(context), ['CU_FINAL_OWNER_RECORD'])
                terminal_ui.image.assert_not_called()
                terminal_ui.k.WaitForSingleObject.assert_not_called()

        for fault in ('pid', 'birth', 'timeout', 'failed', 'exit', 'late_drift'):
            with self.subTest(retained_terminal_query_adverse=fault):
                context, terminal_ui, terminal_owner, terminal_pin, unused_process = terminal_setup()
                if fault == 'pid':
                    terminal_ui.k.GetProcessId.return_value = PID + 1
                elif fault == 'birth':
                    terminal_ui.birth.return_value = 72
                elif fault == 'timeout':
                    terminal_ui.k.WaitForSingleObject.return_value = 258
                elif fault == 'failed':
                    terminal_ui.k.WaitForSingleObject.return_value = 0xffffffff
                elif fault == 'exit':
                    terminal_ui.exitcode.return_value = 1
                else:
                    def late_drift(handle, timeout):
                        self.assertEqual((handle, timeout), (77, 0))
                        terminal_owner.thread += 1
                        return 0
                    terminal_ui.k.WaitForSingleObject.side_effect = late_drift
                terminal_ui.image.reset_mock()
                terminal_ui.exitcode.reset_mock()
                expected_phase = 'PID' if fault == 'pid' else 'BIRTH' if fault == 'birth' else 'EXIT'
                self.assertEqual(final_codes(context), ['CU_FINAL_OWNER_' + expected_phase])
                self.assertEqual(context.receipt['cleanup']['remaining_original_roots'], 1)
                terminal_ui.image.assert_not_called()
                if fault in ('pid', 'birth', 'timeout', 'failed'):
                    terminal_ui.exitcode.assert_not_called()

        for invalidation in ('newer_adverse_attempt', 'registry_replaced'):
            with self.subTest(inflight_wait_registry=invalidation):
                context, terminal_ui, terminal_owner, terminal_pin, terminal_process = terminal_setup(do_wait=False)
                def nested_attempt(timeout, invalidation=invalidation):
                    self.assertEqual(timeout, 1)
                    if invalidation == 'newer_adverse_attempt':
                        with patch.object(terminal_ui, 'check_owner', side_effect=smoke.ActorError('CU_OWNER')):
                            self.assert_code('CU_OWNER', lambda: terminal_ui.wait(terminal_owner, 0, 17))
                    else:
                        terminal_ui._wait_proofs = dict(terminal_ui._wait_proofs)
                    return 0
                terminal_process.wait.side_effect = nested_attempt
                with patch.object(smoke, 'file_pin', return_value=dict(terminal_pin)):
                    self.assert_code('CU_OWNER', lambda: terminal_ui.wait(terminal_owner, 0, 17))
                terminal_ui.image.reset_mock()
                self.assertEqual(final_codes(context), ['CU_FINAL_OWNER_RECORD'])
                terminal_ui.image.assert_not_called()

        for invalidation in ('slot_tombstoned', 'registry_replaced'):
            with self.subTest(inflight_terminal_registry=invalidation):
                context, terminal_ui, terminal_owner, unused_pin, terminal_process = terminal_setup()
                def invalidate_on_zero_wait(handle, timeout, invalidation=invalidation):
                    self.assertEqual((handle, timeout), (77, 0))
                    if invalidation == 'slot_tombstoned':
                        terminal_ui._wait_proofs[id(terminal_owner)] = (terminal_owner, None)
                    else:
                        terminal_ui._wait_proofs = dict(terminal_ui._wait_proofs)
                    return 0
                terminal_ui.k.WaitForSingleObject.side_effect = invalidate_on_zero_wait
                terminal_ui.image.reset_mock()
                self.assertEqual(final_codes(context), ['CU_FINAL_OWNER_EXIT'])
                self.assertEqual(context.receipt['cleanup']['remaining_original_roots'], 1)
                terminal_ui.image.assert_not_called()
                terminal_process.wait.assert_called_once_with(timeout=1)


    def test_request_is_closed_typed_and_lexical_without_reading_files(self):
        request = request_value()
        with patch.object(smoke, 'Path', PureWindowsPath), \
                patch.object(smoke, 'file_pin', side_effect=AssertionError('validation must not read')), \
                patch.object(smoke, 'read_file', side_effect=AssertionError('validation must not read')):
            self.assertIs(smoke.validate_request(request), request)
            self.assertEqual(set(request), set(smoke.REQUEST_KEYS))
            variants = []
            for field in smoke.REQUEST_KEYS:
                missing = dict(request)
                del missing[field]
                variants.append(missing)
            variants.append(dict(request, owner_secret='never accepted'))
            for field, value in (('format', 'another-format'), ('run_id', True),
                                 ('job_key', 'another_job'), ('job_key', 202),
                                 ('run_attempt', True), ('run_attempt', 2), ('run_id', '101'),
                                 ('source_sha', 'a'*39), ('source_sha', 'A'*40),
                                 ('sealed_manifest_sha256', 'z'*64),
                                 ('provider_receipt_sha256', '1'*63),
                                 ('baseline_native_input_sha256', '8'*63),
                                 ('baseline_native_input', 'relative-native-input.json'),
                                 ('chrome_sha256', 'G'*64),
                                 ('standard_program_directories', []),
                                 ('standard_program_directories', {}),
                                 ('standard_program_directories', {'PROGRAMFILES':'C:/Program Files'}),
                                 ('standard_program_directories', {'PROGRAMFILES':'C:/Program Files','PROGRAMFILES(X86)':'../relative'}),
                                 ('standard_program_directories', {'PROGRAMFILES':'C:/Program Files','PROGRAMFILES(X86)':'C:/Program Files (x86)','UNKNOWN':'C:/extra'}),
                                 ('standard_program_directories', ('C:/Program Files',)),
                                 ('include_cu07', 1), ('include_cu07', 'false'),
                                 ('sealed_manifest', '../relative.json'),
                                 ('baseline_source_root', ''),
                                 ('baseline_archive', 'C:/qa/bad\nname.zip'),
                                 ('provider_receipt', 'C:/'+'\U0001f600'*255)):
                variants.append(dict(request, **{field: value}))
            for changed in variants:
                with self.subTest(changed=changed):
                    self.assert_code('CU_INPUT', lambda: smoke.validate_request(changed))

    def test_scenario_order_places_optional_bind_fault_before_admission_and_keeps_primary(self):
        self.assertEqual(smoke.scenario_order(False),
                         ('CU00','CU01','CU02','CU03','CU04','CU05','CU06'))
        self.assertEqual(smoke.scenario_order(True),
                         ('CU00','CU01','CU02','CU03','CU07','CU04','CU05','CU06'))
        for flag in (0, 1, 'true', None):
            with self.subTest(flag=flag):
                self.assert_code('CU_INPUT', lambda: smoke.scenario_order(flag))
        primary = smoke.ActorError('CU_WAIT')
        result = smoke.preserve_failure(primary,
                                       [smoke.ActorError('CU_OWNER'), RuntimeError('private path')])
        self.assertEqual(result, {'primary': 'CU_WAIT',
                                  'secondary': ['CU_OWNER', 'CU_UNEXPECTED']})
        self.assertEqual(primary.code, 'CU_WAIT')
        self.assertEqual(smoke.preserve_failure(None, []), {'primary': None, 'secondary': []})
        self.assert_code('CU_BOUND', lambda: smoke.preserve_failure(primary, [primary]*9))
        self.assert_code('CU_BOUND', lambda: smoke.preserve_failure(primary, 'not a list'))
        ui = object.__new__(smoke.NativeIO)
        ui.handles = [77]
        ui.k = SimpleNamespace(CloseHandle=Mock(return_value=False))
        cleanup = self.assert_code('CU_OWNER', ui.close)
        self.assertEqual(ui.handles, [77])
        ui.k.CloseHandle.assert_called_once_with(77)
        self.assertEqual(smoke.preserve_failure(primary, [cleanup]),
                         {'primary': 'CU_WAIT', 'secondary': ['CU_OWNER']})

    def test_public_receipt_requires_closed_complete_case_and_original_wait_evidence(self):
        partial = smoke.receipt_template('7'*64, False)
        self.assertIs(smoke.validate_public_receipt(partial), partial)
        self.assertFalse(partial['successful'])
        self.assertEqual(partial['cases'][7]['status'], 'NOT_SELECTED')
        self.assert_code('CU_RECEIPT', lambda: smoke.validate_public_receipt(partial, require_pass=True))
        # Deliberate, entirely fictional complete DATA fixture: not evidence of
        # real GUI/native execution. Every required closed field is explicit.
        complete = copy.deepcopy(partial)
        complete.update(successful=True, safe_code='PASS', stage='FINAL')
        for row in complete['cases']:
            if row['id'] != 'CU07':
                row.update(status='PASS', elapsed_ms=1, safe_code=None)
                row['checks'] = dict.fromkeys(smoke.CHECKS[row['id']], True)
        complete['counts'].update(installs=4, initializer_source_attestations=4,
                                  links_created=16, update_entries=14,
                                  runtime_roots=5, external_stop_entries=2)
        complete['input'].update(entries=25, events=3200, control_text_reads=400)
        complete['cleanup'].update(actor_handles_closed=True, remaining_original_roots=0)
        exit_codes = {'INSTALLER': [0]*4,
                      'UPDATE': [2]+[1]*5+[0]*3+[1]+[0]*2+[1,0],
                      'RUNTIME': [0]*5, 'STOP': [0]*2}
        self.assertEqual(len(exit_codes['UPDATE']), 14)
        for role, codes in exit_codes.items():
            for index, code in enumerate(codes):
                complete['processes'].append({
                    'role': role,
                    'identity_sha256': smoke.digest(('fictional:'+role+':'+str(index)).encode('ascii')),
                    'image_sha256': IMAGE,
                    'original_waited': True,
                    'returncode': code,
                })
        self.assertIs(smoke.validate_public_receipt(complete, require_pass=True), complete)
        optional = copy.deepcopy(complete)
        optional['cases'][7].update(status='PASS', safe_code=None, elapsed_ms=1,
                                    checks=dict.fromkeys(smoke.CHECKS['CU07'], True))
        optional['counts'].update(update_entries=15, runtime_roots=6)
        optional['input']['entries'] = 27
        for role, index in (('UPDATE', 14), ('RUNTIME', 5)):
            optional['processes'].append({
                'role': role,
                'identity_sha256': smoke.digest(('fictional:'+role+':'+str(index)).encode('ascii')),
                'image_sha256': IMAGE, 'original_waited': True, 'returncode': 1})
        self.assertIs(smoke.validate_public_receipt(optional, require_pass=True), optional)
        mutations = [
            lambda v: v.update(secret_path='not in public schema'),
            lambda v: v['counts'].update(unknown=1),
            lambda v: v['cleanup'].update(unknown=True),
            lambda v: v['limits'].update(production_publisher_or_release_accepted=True),
            lambda v: v['limits'].update(fixture_trust_QA_only=1),
            lambda v: v['cases'][0].update(unknown=True),
            lambda v: v['cases'][0].update(id='CU99'),
            lambda v: v['cases'][0]['checks'].update(default_off_install=False),
            lambda v: v['cases'][0].update(status='NOT_STARTED'),
            lambda v: v['cases'][0].update(status='NOT_SELECTED'),
            lambda v: v['cases'].reverse(),
            lambda v: v['cases'][0].update(elapsed_ms=True),
            lambda v: v.update(processes=[]),
            lambda v: v['processes'].pop(),
            lambda v: v['processes'][0].update(original_waited=False),
            lambda v: v['processes'][0].update(returncode=None),
            lambda v: v['processes'][0].update(returncode=True),
            lambda v: v['processes'][0].update(returncode=2),
            lambda v: v['processes'][-1].update(returncode=1),
            lambda v: next(row for row in v['processes'] if row['role'] == 'RUNTIME').update(returncode=1),
            lambda v: next(row for row in v['processes'] if row['role'] == 'UPDATE').update(returncode=0),
            lambda v: v['processes'].append(dict(v['processes'][0])),
            lambda v: v['cleanup'].update(actor_handles_closed=False),
            lambda v: v['cleanup'].update(remaining_original_roots=1),
            lambda v: v['cleanup'].update(unresolved_launches=1),
            lambda v: v['cleanup'].update(secondary_codes=['CU_OWNER']),
            lambda v: v['counts'].update(installs=3),
            lambda v: v['counts'].update(links_created=12),
            lambda v: v['counts'].update(outer_initializer_exit_ledger_available=True),
            lambda v: v['input'].update(events=65537),
            lambda v: v['input'].update(entries=33),
        ]
        for mutate in mutations:
            changed = copy.deepcopy(complete)
            mutate(changed)
            with self.subTest(mutate=mutate):
                self.assert_code('CU_RECEIPT', lambda: smoke.validate_public_receipt(changed, require_pass=True))


    def test_default_off_requires_original_empty_transaction_store(self):
        import tempfile
        import station_installer as installer

        with tempfile.TemporaryDirectory() as temporary:
            profile = Path(temporary) / 'profile'
            profile.mkdir()
            (profile / 'persistent.txt').write_bytes(b'preserve')
            (profile / 'active-release.json').write_bytes(b'{}')
            store = profile / 'native-update-transactions'
            store.mkdir()
            workspace = SimpleNamespace(installation=SimpleNamespace(
                profile=profile, program=Path(temporary) / 'program.exe'))
            owner = object()

            def runner():
                value = object.__new__(smoke.Acceptance)
                value.ui = SimpleNamespace(wait=Mock(return_value=2))
                value.keyboard = SimpleNamespace(acknowledge=Mock())
                value.update_entry = Mock(return_value=owner)
                value.protect = Mock()
                value.resource_bound = Mock()
                return value

            fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size',
                'st_mtime_ns', 'st_ctime_ns', 'st_birthtime_ns',
                'st_file_attributes', 'st_reparse_tag')

            def changed_view(info, **changes):
                values = {name: getattr(info, name, None if name == 'st_birthtime_ns' else 0)
                    for name in fields}
                values.update(changes)
                return SimpleNamespace(**values)

            with patch.object(smoke, '_helpers', return_value=(installer,)), \
                    patch.object(smoke, '_four_links', return_value=('original-links',)) as links:
                before = smoke._empty_transaction_store(workspace)
                value = runner()
                value.unavailable(workspace)
                self.assertEqual(smoke._empty_transaction_store(workspace), before)
                value.update_entry.assert_called_once_with(workspace)
                value.keyboard.acknowledge.assert_called_once_with(owner, 'UNAVAILABLE')
                value.ui.wait.assert_called_once_with(owner, 2)
                value.protect.assert_called_once_with(workspace)
                links.assert_has_calls([call(workspace, workspace.installation.program),
                    call(workspace, workspace.installation.program, exact=('original-links',))])
                self.assertTrue(store.is_dir())

                # A correct status dismissal is not an accepted CU00 until the
                # original updater wait and all unchanged state proofs return.
                for code in ('CU_WAIT', 'CU_OWNER'):
                    value = runner()
                    value.ui.wait.side_effect = smoke.ActorError(code)
                    self.assert_code(code, lambda: value.unavailable(workspace))
                    value.keyboard.acknowledge.assert_called_once_with(owner, 'UNAVAILABLE')
                    value.ui.wait.assert_called_once_with(owner, 2)
                    value.protect.assert_not_called()
                    value.resource_bound.assert_not_called()

                for kind in ('file', 'transaction'):
                    with self.subTest(nonempty=kind):
                        child = store / ('a' * 32)
                        if kind == 'file':
                            child.write_bytes(b'unexpected')
                        else:
                            child.mkdir()
                            (child / 'intent.json').write_bytes(b'{}')
                        value = runner()
                        self.assert_code('CU_CHANGED', lambda: value.unavailable(workspace))
                        value.update_entry.assert_not_called()
                        value.ui.wait.assert_not_called()
                        if kind == 'file':
                            child.unlink()
                        else:
                            (child / 'intent.json').unlink()
                            child.rmdir()

                for kind in ('missing', 'file'):
                    with self.subTest(invalid_store=kind):
                        store.rmdir()
                        if kind == 'file':
                            store.write_bytes(b'not a directory')
                        value = runner()
                        self.assert_code('CU_CHANGED', lambda: value.unavailable(workspace))
                        value.update_entry.assert_not_called()
                        if kind == 'file':
                            store.unlink()
                        store.mkdir()

                value = runner()
                late = store / ('b' * 32)
                def create_transaction(*unused):
                    late.mkdir()
                    (late / 'intent.json').write_bytes(b'{}')
                value.keyboard.acknowledge.side_effect = create_transaction
                self.assert_code('CU_CHANGED', lambda: value.unavailable(workspace))
                value.update_entry.assert_called_once_with(workspace)
                value.ui.wait.assert_called_once_with(owner, 2)
                value.protect.assert_not_called()
                (late / 'intent.json').unlink()
                late.rmdir()

                with patch.object(smoke.os, 'scandir', side_effect=OSError('private filesystem detail')):
                    self.assert_code('CU_CHANGED', lambda: smoke._empty_transaction_store(workspace))

                real_normal = installer._normal
                for field in fields[:8]:
                    with self.subTest(bookend_drift=field):
                        calls = []
                        def normal(path, *, directory=None):
                            info = real_normal(path, directory=directory)
                            if path == store and directory is True:
                                calls.append(info)
                                if len(calls) == 2:
                                    old = getattr(info, field, None)
                                    new = ((old ^ 0o100) if field == 'st_mode'
                                        else 1 if old is None else old + 1)
                                    return changed_view(info, **{field: new})
                            return info
                        value = runner()
                        with patch.object(installer, '_normal', side_effect=normal):
                            self.assert_code('CU_CHANGED', lambda: value.unavailable(workspace))
                        value.update_entry.assert_not_called()
                        self.assertEqual(len(calls), 2)

                invalid_views = [{'st_ino': 0},
                    {'st_reparse_tag': 0x9000001a, 'st_file_attributes': 0x400}]
                if smoke.os.name == 'nt':
                    invalid_views.append({'st_birthtime_ns': None})
                for changes in invalid_views:
                    with self.subTest(unavailable_identity=changes):
                        def invalid(path, *, directory=None):
                            info = real_normal(path, directory=directory)
                            return changed_view(info, **changes) if path == store and directory is True else info
                        value = runner()
                        with patch.object(installer, '_normal', side_effect=invalid):
                            self.assert_code('CU_CHANGED', lambda: value.unavailable(workspace))
                        value.update_entry.assert_not_called()

                calls = []
                def replaced(path, *, directory=None):
                    info = real_normal(path, directory=directory)
                    if path == store and directory is True:
                        calls.append(info)
                        if len(calls) > 2:
                            return changed_view(info, st_ino=info.st_ino + 1)
                    return info
                value = runner()
                with patch.object(installer, '_normal', side_effect=replaced):
                    self.assert_code('CU_CHANGED', lambda: value.unavailable(workspace))
                self.assertEqual(len(calls), 4)
                value.update_entry.assert_called_once_with(workspace)
                value.ui.wait.assert_called_once_with(owner, 2)
                value.protect.assert_not_called()

        # R20 diagnoses only the failed exact persistent snapshot comparison.
        # All filesystem fixtures below remain inside this additional owned root.
        with tempfile.TemporaryDirectory() as temporary, \
                patch.object(smoke, '_helpers', return_value=(installer,)):
            owned = Path(temporary)

            def profile_fixture(name):
                root = owned / name
                root.mkdir()
                first, second = root / 'first.bin', root / 'second.bin'
                first.write_bytes(b'preserve')
                second.write_bytes(b'steady')
                return root, first, second, smoke._snapshot(root)

            root, first, second, expected = profile_fixture('snapshot-positive')
            transient_names = [
                'active-release.json', 'station_data/runtime.json',
                'station_data/native-browser-owner.json', 'station_data/station.log',
                'station_data/station.log.1', 'station_data/station.log.2', 'station_data/station.log.3',
                'station_data/native-browser-quiescence-' + 'a' * 48 + '.json',
                'station_data/native-browser-reuse-' + 'b' * 48 + '-1.json',
                'station_data/native-browser-reuse-' + 'b' * 48 + '-12.json',
                'station_data/native-browser-' + 'c' * 48 + '.uncertain.json',
            ]
            transaction = 'native-update-transactions/' + 'd' * 32 + '/'
            transient_names += [transaction + name + '.json'
                for name in ('intent', 'prepared', 'terminal')]
            transient_names += [transaction + 'links/' + str(index) + '.' + kind + '.lnk'
                for index in range(4) for kind in ('old', 'new')]
            for name in transient_names:
                path = root.joinpath(*name.split('/'))
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'fixed transient fixture')
            self.assertEqual(set(smoke._snapshot(root)), {'first.bin', 'second.bin'})
            self.assertIsNone(smoke._check_snapshot(root, expected))
            not_excluded = root / 'station_data' / 'persistent.bin'
            not_excluded.write_bytes(b'not a whole-directory exemption')
            self.assert_code('CU_PROFILE_SET', lambda: smoke._check_snapshot(root, expected))
            not_excluded.unlink()
            self.assertIsNone(smoke._check_snapshot(root, expected))

            empty = owned / 'snapshot-empty'
            empty.mkdir()
            self.assert_code('CU_PROFILE_EMPTY', lambda: smoke._snapshot(empty))

            root, first, second, expected = profile_fixture('snapshot-members')
            extra = root / 'extra.bin'
            extra.write_bytes(b'extra')
            self.assert_code('CU_PROFILE_SET', lambda: smoke._check_snapshot(root, expected))
            extra.unlink()
            retained_member = owned / 'retained-member-first.bin'
            first.rename(retained_member)
            self.assert_code('CU_PROFILE_SET', lambda: smoke._check_snapshot(root, expected))
            retained_member.rename(first)
            smoke.os.utime(first, ns=(first.stat().st_atime_ns, expected['first.bin']['mtime_ns']))
            self.assertIsNone(smoke._check_snapshot(root, expected))

            root, first, second, expected = profile_fixture('snapshot-bytes')
            first.write_bytes(b'different byte count')
            self.assert_code('CU_PROFILE_BYTES', lambda: smoke._check_snapshot(root, expected))

            root, first, second, expected = profile_fixture('snapshot-sha')
            first.write_bytes(b'changed!')
            self.assertEqual(first.stat().st_size, expected['first.bin']['bytes'])
            self.assert_code('CU_PROFILE_SHA', lambda: smoke._check_snapshot(root, expected))

            root, first, second, expected = profile_fixture('snapshot-mtime')
            info = first.stat()
            smoke.os.utime(first, ns=(info.st_atime_ns, expected['first.bin']['mtime_ns'] + 2000000000))
            self.assertNotEqual(first.stat().st_mtime_ns, expected['first.bin']['mtime_ns'])
            self.assert_code('CU_PROFILE_MTIME', lambda: smoke._check_snapshot(root, expected))

            root, first, second, expected = profile_fixture('snapshot-identity')
            retained_original = owned / 'retained-identity-first.bin'
            first.rename(retained_original)
            first.write_bytes(b'preserve')
            smoke.os.utime(first, ns=(first.stat().st_atime_ns, expected['first.bin']['mtime_ns']))
            replacement = smoke._snapshot(root)
            self.assertNotEqual(replacement['first.bin']['inode'], expected['first.bin']['inode'])
            for field in ('path', 'bytes', 'sha256', 'device', 'mtime_ns'):
                self.assertEqual(replacement['first.bin'][field], expected['first.bin'][field])
            self.assertTrue(retained_original.is_file())  # Prevent old-inode reuse.
            self.assert_code('CU_PROFILE_IDENTITY', lambda: smoke._check_snapshot(root, expected))

            base = copy.deepcopy(expected)
            synthetic_changes = (
                ('bytes', base['first.bin']['bytes'] + 1, 'CU_PROFILE_BYTES'),
                ('sha256', ('0' if base['first.bin']['sha256'][0] != '0' else '1')
                    + base['first.bin']['sha256'][1:], 'CU_PROFILE_SHA'),
                ('path', base['first.bin']['path'] + '.different', 'CU_PROFILE_PATH'),
                ('device', base['first.bin']['device'] + 1, 'CU_PROFILE_IDENTITY'),
                ('inode', base['first.bin']['inode'] + 1, 'CU_PROFILE_IDENTITY'),
                ('mtime_ns', base['first.bin']['mtime_ns'] + 1, 'CU_PROFILE_MTIME'),
            )
            for field, value, code in synthetic_changes:
                changed = copy.deepcopy(base)
                changed['first.bin'][field] = value
                with self.subTest(profile_component=field):
                    self.assertEqual(smoke._profile_snapshot_failure(changed, base), code)
                    self.assertEqual(smoke._profile_snapshot_failure(base, changed), code)
                    self.assertIn(code, smoke.ERRORS)

            # The global priority applies across members; later components can
            # also differ. These codes are never evidence that they agree.
            priority_cases = []
            changed = copy.deepcopy(base)
            changed['extra.bin'] = dict(base['first.bin'])
            changed['first.bin']['bytes'] += 1
            priority_cases.append(('CU_PROFILE_SET', changed))
            changed = copy.deepcopy(base)
            changed['second.bin']['bytes'] += 1
            changed['first.bin']['sha256'] = 'different'
            priority_cases.append(('CU_PROFILE_BYTES', changed))
            changed = copy.deepcopy(base)
            changed['second.bin']['sha256'] = 'different'
            changed['first.bin']['path'] += '.different'
            priority_cases.append(('CU_PROFILE_SHA', changed))
            changed = copy.deepcopy(base)
            changed['second.bin']['path'] += '.different'
            changed['first.bin']['device'] += 1
            priority_cases.append(('CU_PROFILE_PATH', changed))
            changed = copy.deepcopy(base)
            changed['second.bin']['inode'] += 1
            changed['first.bin']['mtime_ns'] += 1
            priority_cases.append(('CU_PROFILE_IDENTITY', changed))
            for code, changed in priority_cases:
                self.assertEqual(smoke._profile_snapshot_failure(changed, base), code)
            self.assertEqual(smoke._profile_snapshot_failure(base, copy.deepcopy(base)), 'CU_PROFILE')

            class HostileValue:
                def __eq__(self, unused):
                    raise AssertionError('diagnostic equality hook')
                def __bool__(self):
                    raise AssertionError('diagnostic bool hook')
                def __iter__(self):
                    raise AssertionError('diagnostic iteration hook')
                def __str__(self):
                    raise AssertionError('FICTIONAL_PRIVATE_PROFILE_VALUE')
                __repr__ = __str__

            class HostileString(str):
                __hash__ = str.__hash__
                def __eq__(self, unused):
                    raise AssertionError('diagnostic string hook')
                def __str__(self):
                    raise AssertionError('FICTIONAL_PRIVATE_PROFILE_STRING')
                __repr__ = __str__

            class HostileInt(int):
                def __eq__(self, unused):
                    raise AssertionError('diagnostic integer hook')
                def __str__(self):
                    raise AssertionError('FICTIONAL_PRIVATE_PROFILE_INTEGER')
                __repr__ = __str__

            class HostileMapping(dict):
                def __len__(self):
                    raise AssertionError('diagnostic mapping length hook')
                def __iter__(self):
                    raise AssertionError('diagnostic mapping iteration hook')
                def items(self):
                    raise AssertionError('diagnostic mapping items hook')
                def __eq__(self, unused):
                    raise AssertionError('diagnostic mapping equality hook')

            malformed = [None, [], {}, HostileMapping(base),
                {1: dict(base['first.bin'])}, {HostileString('first.bin'): dict(base['first.bin'])},
                {'first.bin': HostileValue()}, {'first.bin': HostileMapping(base['first.bin'])}]
            for field in ('path', 'sha256'):
                for invalid in (None, 1, HostileValue(), HostileString('private')):
                    bad = copy.deepcopy(base)
                    bad['first.bin'][field] = invalid
                    malformed.append(bad)
            for field in ('bytes', 'device', 'inode', 'mtime_ns'):
                for invalid in (True, None, '1', 1.0, HostileInt(1)):
                    bad = copy.deepcopy(base)
                    bad['first.bin'][field] = invalid
                    malformed.append(bad)
            bad = copy.deepcopy(base)
            del bad['first.bin']['bytes']
            malformed.append(bad)
            bad = copy.deepcopy(base)
            bad['first.bin']['extra'] = HostileValue()
            malformed.append(bad)
            bad = copy.deepcopy(base)
            bad['first.bin'] = {1: base['first.bin']['path'], **{
                name: value for name, value in base['first.bin'].items() if name != 'path'}}
            malformed.append(bad)
            malformed.append({'entry-' + str(index): dict(base['first.bin']) for index in range(20001)})
            # Hostile/no-hook guarantees belong to the classifier, not to the
            # retained equality-first _check_snapshot predicate on invalid DTOs.
            for index, bad in enumerate(malformed):
                with self.subTest(malformed_profile=index):
                    for actual, expected_value in ((bad, base), (base, bad)):
                        code = smoke._profile_snapshot_failure(actual, expected_value)
                        self.assertEqual(code, 'CU_PROFILE')
                        self.assertNotIn('FICTIONAL_PRIVATE', code)

            # Equality success does not invoke diagnostics; mismatch passes
            # the SAME one returned object without a second filesystem read.
            with patch.object(smoke, '_snapshot', return_value=base) as snapshot_call, \
                    patch.object(smoke, '_profile_snapshot_failure',
                        side_effect=AssertionError('equal snapshot must not classify')) as classifier_call:
                self.assertIsNone(smoke._check_snapshot(root, copy.deepcopy(base)))
                snapshot_call.assert_called_once_with(root)
                classifier_call.assert_not_called()
            changed = copy.deepcopy(base)
            changed['first.bin']['mtime_ns'] += 1
            with patch.object(smoke, '_snapshot',
                    side_effect=[changed, AssertionError('second snapshot forbidden')]) as snapshot_call, \
                    patch.object(smoke, '_profile_snapshot_failure',
                        wraps=smoke._profile_snapshot_failure) as classifier_call:
                self.assert_code('CU_PROFILE_MTIME', lambda: smoke._check_snapshot(root, base))
                snapshot_call.assert_called_once_with(root)
                classifier_call.assert_called_once_with(changed, base)
                self.assertIs(classifier_call.call_args.args[0], changed)
                self.assertIs(classifier_call.call_args.args[1], base)
            with patch.object(smoke, '_snapshot', side_effect=smoke.ActorError('CU_CHANGED')) as snapshot_call, \
                    patch.object(smoke, '_profile_snapshot_failure') as classifier_call:
                self.assert_code('CU_CHANGED', lambda: smoke._check_snapshot(root, base))
                snapshot_call.assert_called_once_with(root)
                classifier_call.assert_not_called()

if __name__ == '__main__':
    unittest.main()
