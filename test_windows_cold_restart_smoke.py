"""Private validators and real managed-Windows provider-script parser acceptance."""
import json
from pathlib import Path
import unittest

from tools import windows_cold_restart_smoke as cold


BUILD = 'a' * 64


def runtime_record():
    return {'instance': 'b' * 48, 'shutdownToken': 'c' * 64, 'port': 8877,
            'version': '2.6.0', 'pid': 1234, 'build': 'package:' + BUILD}


def auth_context():
    return {'version': 1, 'installationId': '11111111-1111-4111-8111-111111111111',
        'generation': 0, 'intentId': '22222222-2222-4222-8222-222222222222',
        'phase': 'SIGNED_OUT', 'sessionId': None, 'settled': True}


def setup():
    return {'protocolVersion': 1, 'sessionId': None,
        'profile': {'profileMode': 'hosted', 'storeBound': False},
        'account': {'state': 'sign_in_required'},
        'checkoutEnabled': False, 'commerceReady': False, 'reasonCodes': ['SIGN_IN_REQUIRED']}


class ColdRestartControlValidationTests(unittest.TestCase):
    def test_private_runtime_requires_exact_build_port_types_and_closed_schema(self):
        inputs = dict(cold.REQUIRED_APP_SOURCE)
        compiled_id = cold._digest(inputs)
        manifest = {'format_version': 1, 'channel': 'private-pilot',
                    'build_id': compiled_id, 'input_sha256': inputs}
        cold.validate_compiled_source_binding(manifest, compiled_id)
        old_inputs = {k: v for k, v in inputs.items() if k != 'station_browser.py'}
        old_id = cold._digest(old_inputs)
        with self.assertRaises(cold.ColdRestartSmokeError):
            cold.validate_compiled_source_binding(dict(manifest, build_id=old_id,
                input_sha256=old_inputs), old_id)
        # Schema-only data fixture: this does not claim an OS signature check.
        metadata = {'format': cold.PROVIDER_FORMAT, 'successful': True, 'safe_code': 'PASS',
            'metadata_only': True, 'chrome_image_executed': False,
            'trust_policy': 'WINDOWS_AUTHENTICODE_DEFAULTS', 'fresh_revocation_asserted': False,
            'bytes': 12345, 'sha256': 'd' * 64, 'signature_status': 'Valid',
            'signature_type': 'Authenticode', 'publisher': 'Google LLC',
            'certificate_sha256': 'e' * 64, 'timestamp_present': True,
            'company_name': 'Google LLC', 'product_name': 'Google Chrome',
            'original_filename': 'chrome.exe', 'file_version': '158.0.8127.88',
            'product_version': '158.0.8127.88', 'machine': 34404,
            'optional_magic': 523, 'subsystem': 2, 'image_bookends_equal': True}
        self.assertEqual(cold.validate_provider_metadata(metadata, 12345, 'd' * 64), metadata)
        for mutation in ({'signature_status': 'NotSigned'}, {'signature_type': 'Catalog'},
                {'publisher': 'Another publisher'}, {'bytes': True},
                {'sha256': 'f' * 64}, {'machine': True},
                {'chrome_image_executed': True}, {'fresh_revocation_asserted': True},
                {'certificate_sha256': 'not-a-hash'}, {'file_version': '158.0'},
                {'timestamp_present': 1}, {'extra': 'must-not-be-exported'}):
            with self.subTest(provider_keys=sorted(mutation)):
                with self.assertRaises(cold.ColdRestartSmokeError):
                    cold.validate_provider_metadata(dict(metadata, **mutation), 12345, 'd' * 64)
        raw = json.dumps(runtime_record()).encode()
        self.assertEqual(cold.validate_runtime_record(raw, BUILD, 8877), runtime_record())
        for mutation in ({'port': 8878}, {'port': True}, {'pid': True},
                         {'build': 'source:' + BUILD}, {'shutdownToken': 'too-short'},
                         {'extra': 'must-not-be-exported'}):
            value = dict(runtime_record(), **mutation)
            with self.subTest(keys=sorted(mutation)):
                with self.assertRaises(cold.ColdRestartSmokeError):
                    cold.validate_runtime_record(json.dumps(value).encode(), BUILD, 8877)

    def test_actual_setup_projection_must_stay_signed_out_unbound_and_not_commerce_ready(self):
        cold.validate_signed_out_readiness(auth_context(), setup(), auth_context())
        for context, ready in (
                (dict(auth_context(), generation=1), setup()),
                (dict(auth_context(), generation=False), setup()),
                (auth_context(), dict(setup(), commerceReady=True)),
                (auth_context(), dict(setup(), checkoutEnabled=True)),
                (auth_context(), dict(setup(), profile={'profileMode': 'hosted', 'storeBound': True})),
                (auth_context(), dict(setup(), account={'state': 'signed_in'}))):
            with self.subTest(commerce=ready.get('commerceReady')):
                with self.assertRaises(cold.ColdRestartSmokeError):
                    cold.validate_signed_out_readiness(context, ready, auth_context())

    def test_browser_ownership_arguments_bind_both_app_and_dedicated_data_without_weakenings(self):
        directory = Path('fictional-owned-browser-data')
        url = 'http://127.0.0.1:8877'
        # This existing .py file is only a canonical-path identity fixture.
        # No browser, executable image or process is fabricated or started.
        image = Path(__file__).resolve(strict=True)
        arguments = [str(image), '--user-data-dir=' + str(directory),
                     *cold.CHROME_FLAGS, '--app=' + url, '--window-size=1150,820']
        self.assertTrue(cold.dedicated_browser_arguments_match(arguments, url, directory, image))
        for changed in (
                arguments + ['--app=http://127.0.0.1:8878'],
                arguments + ['--user-data-dir=another-profile'],
                arguments + ['--app=' + url],
                arguments + ['--user-data-dir=' + str(directory)],
                arguments + ['--headless'],
                arguments + ['--headless=new'],
                arguments + ['--no-sandbox'],
                arguments + ['--no-sandbox=1'],
                arguments + ['--disable-web-security'],
                arguments + ['--disable-web-security=1'],
                arguments + ['--remote-debugging-port=9222'],
                arguments + ['--remote-debugging-pipe=1'],
                arguments + ['--disable-background-networking=1'],
                [x for x in arguments if x != '--disable-sync'],
                [x.replace('--app=' + url, '--app=http://127.0.0.1:8878') for x in arguments],
                [x.replace('--user-data-dir=' + str(directory), '--user-data-dir=another-profile')
                    for x in arguments],
                [arguments[0], *reversed(arguments[1:])]):
            with self.subTest(argument_count=len(changed)):
                self.assertFalse(cold.dedicated_browser_arguments_match(changed, url, directory, image))
        self.assertFalse(cold.dedicated_browser_arguments_match(arguments, url, directory,
                                                                image.parent))

        # Pure process-disappearance schedules; no Process/Win32 call escapes
        # the mocks below. Absence is the original PID/birth, not a new owner.
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        class Missing(Exception):
            pass
        class Denied(Exception):
            pass
        class Zombie(Missing):
            pass
        ps = SimpleNamespace(NoSuchProcess=Missing, AccessDenied=Denied,
                             ZombieProcess=Zombie, Process=Mock())
        birth = 10.0
        main = SimpleNamespace(pid=101, children=Mock())
        original = Missing('FICTIONAL_PRIVATE')
        for observation in ('gone', 'live', 'denied', 'reused'):
            with self.subTest(root_observation=observation):
                main.children = Mock(side_effect=original)
                replacement = SimpleNamespace(create_time=Mock(return_value=(
                    birth + 1 if observation == 'reused' else birth)), exe=Mock())
                ps.Process = Mock(side_effect=(Missing() if observation == 'gone'
                    else Denied() if observation == 'denied' else None),
                    return_value=replacement)
                state = cold._new_lifecycle_state()
                with patch.object(cold, '_same', return_value=True):
                    if observation in ('gone', 'reused'):
                        self.assertEqual(cold._browser_members(ps, main, birth, image, state), {})
                    else:
                        with self.assertRaises(Missing) as caught:
                            cold._browser_members(ps, main, birth, image, state)
                        self.assertIs(caught.exception, original)
                main.children.assert_called_once_with(recursive=True)
                ps.Process.assert_called_once_with(main.pid)
                replacement.exe.assert_not_called()
                self.assertEqual(state['last_entered_phase'], 'BROWSER_CLOSE_MEMBER_GONE_RECHECK')
        main.children = Mock(side_effect=Denied('FICTIONAL_PRIVATE'))
        ps.Process = Mock(side_effect=AssertionError('No absence inference for AccessDenied'))
        with patch.object(cold, '_same', return_value=True):
            with self.assertRaises(Denied):
                cold._browser_members(ps, main, birth, image)
        ps.Process.assert_not_called()
        observed = {main.pid: birth, 202: 20.0}
        for child in ('live', 'denied', 'gone'):
            with self.subTest(retained_child=child):
                main.children = Mock(side_effect=Missing())
                def process(pid):
                    if pid == 202 and child == 'live':
                        return SimpleNamespace(create_time=lambda: 20.0)
                    if pid == 202 and child == 'denied':
                        raise Denied()
                    raise Missing()
                ps.Process = Mock(side_effect=process)
                user = SimpleNamespace(PostMessageW=Mock())
                state = cold._new_lifecycle_state()
                with patch.object(cold.ctypes, 'windll',
                        SimpleNamespace(user32=user), create=True), \
                        patch.object(cold, '_same', return_value=True), \
                        patch.object(cold, '_windows', return_value=[]) as windows, \
                        patch.object(cold.time, 'monotonic', side_effect=[0, 0, 21]), \
                        patch.object(cold.time, 'sleep') as sleep:
                    if child == 'gone':
                        self.assertEqual(cold._close_browser(ps, main, birth, image, observed,
                                                           state=state), (0, 2))
                        self.assertEqual(state['last_entered_phase'], 'BROWSER_CLOSE_COMPLETE')
                        sleep.assert_not_called()
                    else:
                        with self.assertRaises(cold.ColdRestartSmokeError) as caught:
                            cold._close_browser(ps, main, birth, image, observed, state=state)
                        self.assertEqual(caught.exception.code, 'OBSERVED_OWNED_BROWSER_DID_NOT_EXIT')
                        self.assertEqual(state['last_entered_phase'], 'BROWSER_CLOSE_EXIT_IDENTITIES')
                        sleep.assert_called_once_with(.1)
                self.assertEqual(windows.call_args.args[1], observed)
                self.assertEqual(observed, {101: 10.0, 202: 20.0})
                user.PostMessageW.assert_not_called()


        # The real shutdown helper must use its retained original Popen wait,
        # not disappearance of a still-observable terminated process object.
        # All process/HTTP/file/socket/entry providers below are inert.
        from contextlib import ExitStack
        from unittest.mock import MagicMock
        actual_runtime_owner = cold._runtime_owner
        def shutdown_schedule(case):
            state = {'wait_returned': False, 'post_wait_queries': []}
            record = runtime_record()
            child_case = case.startswith('child_')
            if child_case:
                record['pid'] = 2222
            if case == 'runtime_unowned':
                record['pid'] = 7777
            birth = 10.0
            connection = SimpleNamespace(status='LISTEN',
                laddr=SimpleNamespace(ip='127.0.0.1', port=record['port']))
            child_process = SimpleNamespace(pid=2222, create_time=Mock(return_value=20.0),
                exe=Mock(return_value=str(image)),
                net_connections=Mock(return_value=[connection]))
            app = SimpleNamespace(pid=1234, create_time=Mock(return_value=birth),
                exe=Mock(return_value=str(image)),
                children=Mock(return_value=[child_process] if child_case else []),
                net_connections=Mock(return_value=[] if case == 'runtime_listener_missing' else [connection]))
            def observe(pid):
                if state['wait_returned']:
                    state['post_wait_queries'].append(pid)
                    if case in ('original_denied', 'child_denied'):
                        raise Denied('FICTIONAL_PRIVATE')
                    if case == 'child_missing':
                        raise Missing('FICTIONAL_PRIVATE')
                if pid == app.pid:
                    return app
                if child_case and pid == child_process.pid:
                    return child_process
                raise Missing('FICTIONAL_PRIVATE')
            owner_ps = SimpleNamespace(NoSuchProcess=Missing, AccessDenied=Denied,
                CONN_LISTEN='LISTEN', Process=Mock(side_effect=observe))
            def original_wait(timeout):
                self.assertEqual(timeout, 30)
                if case == 'wait_timeout':
                    raise cold.subprocess.TimeoutExpired('FICTIONAL_EXE', timeout)
                state['wait_returned'] = True
                return 1 if case == 'wait_nonzero' else 0
            requested_pid = {'pid_mismatch': 1235, 'pid_zero': 0, 'pid_bool': True}.get(case, 1234)
            original_popen = SimpleNamespace(pid=requested_pid, wait=Mock(side_effect=original_wait))
            latest = dict(record)
            if case == 'record_mismatch':
                latest['instance'] = 'd' * 48
            http = Mock(return_value=(202, 'application/json', json.dumps(
                {'status': 'other' if case == 'http_wrong_body' else 'stopping'}).encode('ascii')))
            runtime_owner = (Mock(return_value=birth + 1) if case == 'birth_mismatch'
                else Mock(wraps=actual_runtime_owner))
            listener = MagicMock()
            listener.__enter__.return_value = listener
            listener.connect_ex.return_value = 0 if case == 'listener_open' else 111
            failure = {
                'pid_mismatch': 'ORIGINAL_APP_PROCESS_REQUIRED',
                'pid_zero': 'ORIGINAL_APP_PROCESS_REQUIRED',
                'pid_bool': 'ORIGINAL_APP_PROCESS_REQUIRED',
                'birth_mismatch': 'ORIGINAL_RUNTIME_BIRTH_REQUIRED',
                'record_mismatch': 'EXACT_CURRENT_RUNTIME_BEFORE_SHUTDOWN_REQUIRED',
                'runtime_unowned': 'RUNTIME_PID_MUST_BELONG_TO_ORIGINAL_APP',
                'runtime_listener_missing': 'OWNED_RUNTIME_LOOPBACK_LISTENER_REQUIRED',
                'http_wrong_body': 'GENUINE_TOKENIZED_GRACEFUL_SHUTDOWN_REQUIRED',
                'wait_nonzero': 'ORIGINAL_APP_GRACEFUL_EXIT_ZERO_REQUIRED',
                'child_live': 'OWN_RUNTIME_PROCESS_MUST_EXIT',
                'child_denied': 'OWN_RUNTIME_PROCESS_MUST_EXIT',
                'record_still_present': 'OWN_RUNTIME_RECORD_REMOVAL_REQUIRED',
                'listener_open': 'OWN_LISTENER_MUST_CLOSE'}.get(case)
            with ExitStack() as stack:
                stack.enter_context(patch.object(cold.provision, '_read',
                    return_value=json.dumps(latest).encode('ascii')))
                stack.enter_context(patch.object(cold, '_runtime_owner', runtime_owner))
                stack.enter_context(patch.object(cold, '_http', http))
                removed = stack.enter_context(patch.object(cold.os.path, 'lexists',
                    return_value=case == 'record_still_present'))
                socket_factory = stack.enter_context(patch.object(cold.socket, 'socket',
                    return_value=listener))
                if case == 'wait_timeout':
                    with self.assertRaises(cold.subprocess.TimeoutExpired):
                        cold._shutdown(owner_ps, original_popen, app, image, record, Path('inert-runtime.json'))
                elif failure:
                    with self.assertRaises(cold.ColdRestartSmokeError) as caught:
                        cold._shutdown(owner_ps, original_popen, app, image, record, Path('inert-runtime.json'))
                    self.assertEqual(caught.exception.code, failure)
                else:
                    cold._shutdown(owner_ps, original_popen, app, image, record, Path('inert-runtime.json'))
                pre_http = case in ('pid_mismatch', 'pid_zero', 'pid_bool', 'birth_mismatch',
                    'record_mismatch', 'runtime_unowned', 'runtime_listener_missing')
                if pre_http:
                    http.assert_not_called()
                    original_popen.wait.assert_not_called()
                else:
                    http.assert_called_once_with(record['port'], 'POST', '/api/shutdown',
                        {'token': record['shutdownToken']}, limit=4096)
                    if case == 'http_wrong_body':
                        original_popen.wait.assert_not_called()
                    else:
                        original_popen.wait.assert_called_once_with(timeout=30)
                if case in ('held_original', 'original_denied'):
                    self.assertEqual(state['post_wait_queries'], [])
                    listener.settimeout.assert_called_once_with(1)
                    listener.connect_ex.assert_called_once_with(('127.0.0.1', record['port']))
                elif child_case:
                    self.assertEqual(state['post_wait_queries'], [child_process.pid])
                else:
                    self.assertEqual(state['post_wait_queries'], [])
                if failure or case == 'wait_timeout':
                    if case != 'listener_open':
                        socket_factory.assert_not_called()
                if case in ('wait_nonzero', 'wait_timeout', 'child_live', 'child_denied'):
                    removed.assert_not_called()
                if case in ('pid_mismatch', 'pid_zero', 'pid_bool', 'record_mismatch'):
                    runtime_owner.assert_not_called()
        for case in ('held_original', 'original_denied', 'pid_mismatch', 'pid_zero', 'pid_bool',
                'birth_mismatch', 'record_mismatch', 'runtime_unowned', 'runtime_listener_missing',
                'http_wrong_body', 'wait_nonzero', 'wait_timeout', 'child_live', 'child_denied',
                'child_missing', 'record_still_present', 'listener_open'):
            with self.subTest(original_shutdown=case):
                shutdown_schedule(case)

        # Exercise the real managed catch/projection on an owned first-guard
        # injected failure. No provider/input path is reached, no real cwd or
        # environment is changed, and no output file can be opened.
        original_require = cold.require
        for code, expected in (('ORIGINAL_RUNTIME_BIRTH_REQUIRED', 'ORIGINAL_RUNTIME_BIRTH_REQUIRED'),
                ('FICTIONAL_PRIVATE_UNKNOWN', 'MANAGED_COLD_CONTROL_FAILED')):
            calls = []
            def refuse_entry(condition, safe_code):
                calls.append(safe_code)
                if len(calls) == 1:
                    raise cold.ColdRestartSmokeError(code)
                return original_require(condition, safe_code)
            with self.subTest(managed_projection=code), ExitStack() as stack:
                stack.enter_context(patch.object(cold, 'require', side_effect=refuse_entry))
                stack.enter_context(patch.object(cold.Path, 'cwd', return_value=image.parent))
                stack.enter_context(patch.object(cold.os, 'environ', {'FICTIONAL_ONLY': 'inert'}))
                changed = stack.enter_context(patch.object(cold.os, 'chdir'))
                output = stack.enter_context(patch('builtins.print'))
                private_write = stack.enter_context(patch.object(cold, '_write_private_json'))
                self.assertEqual(cold.managed_main(), 1)
                self.assertEqual(json.loads(output.call_args.args[0]),
                    {'successful': False, 'safe_code': expected})
                private_write.assert_not_called()
                changed.assert_called_once_with(image.parent)
            self.assertIsNone(cold.control_diagnostic('ENTRY',
                cold.ColdRestartSmokeError(code))['helper_safe_code'])


        # Exercise the actual bounded browser-wait helper. All process/window
        # methods below are inert adapters; the clock advances only on yield.
        from types import SimpleNamespace
        from unittest.mock import patch
        poison = 'FICTIONAL_PRIVATE C:\\never-export\\profile ?token=secret'
        class InertBrowser:
            pid = 321
            def __init__(self, events):
                self.events = events
            def create_time(self):
                self.events.append('birth')
                return 4.0

        def browser_wait_schedule(schedule, failed_at=None, late_window=False, initial_count=0):
            now, events = [0.0], []
            browser = InertBrowser(events)
            probe = cold._new_browser_wait_probe()
            probe['iterations_entered_capped'] = initial_count
            fault = OSError(poison)
            def lookup(*args, observation=None):
                self.assertEqual(args, ('PS', 'APP', 'EXE', 'CHROME', 'URL', 'DATA'))
                self.assertIs(observation, probe)
                events.append('lookup')
                if failed_at == 'FIND_BROWSER':
                    raise fault
                value = schedule[min(events.count('lookup') - 1, len(schedule) - 1)]
                if value == 'incomplete':
                    observation['candidate_read_failed'] = True
                    return None
                return browser if value == 'browser' else None
            def members(*args):
                self.assertEqual(args, ('PS', browser, 4.0, 'CHROME'))
                events.append('members')
                if failed_at == 'MEMBERS':
                    raise fault
                return {321: 4.0}
            def windows(*args):
                self.assertEqual(args, ('PS', {321: 4.0}, 'CHROME'))
                events.append('windows')
                if failed_at == 'WINDOWS':
                    raise fault
                if late_window:
                    now[0] = 31.0
                return [(12345, 321)] if schedule[-1] == 'window' else []
            def sleep(interval):
                self.assertEqual(interval, .1)
                events.append('sleep')
                now[0] += 15.0
            result = error = None
            with patch.object(cold.time, 'monotonic', side_effect=lambda: now[0]), \
                    patch.object(cold.time, 'sleep', side_effect=sleep), \
                    patch.object(cold, '_browser', side_effect=lookup), \
                    patch.object(cold, '_browser_members', side_effect=members), \
                    patch.object(cold, '_windows', side_effect=windows):
                try:
                    result = cold._wait_browser_window(
                        'PS', 'APP', 'EXE', 'CHROME', 'URL', 'DATA', probe)
                except BaseException as caught:
                    error = caught
            cold.validate_browser_wait_probe(probe)
            self.assertNotIn(poison, json.dumps(probe))
            return result, error, probe, events, browser, fault

        # A delayed positive requires the original yield, then exact returned
        # member/window identities; none of the diagnostic flags grants success.
        result, error, probe, events, browser, _ = browser_wait_schedule(
            ['none', 'browser', 'window'])
        self.assertIsNone(error)
        self.assertEqual(result, (browser, 4.0, {321: 4.0}, [(12345, 321)]))
        self.assertEqual(events, ['lookup', 'sleep', 'lookup', 'birth', 'members', 'windows'])
        self.assertEqual(probe['iterations_entered_capped'], 2)
        self.assertEqual(probe['last_entered_check'], 'FOUND')
        self.assertEqual(probe['browser_lookup_return'], 'PROCESS')
        self.assertFalse(probe['deadline_loop_ended'])

        for schedule, expected, unreadable in (
                (['none'], 'LOOKUP_RETURNED_NONE', False),
                (['incomplete'], 'LOOKUP_INCOMPLETE', True),
                (['browser'], 'WINDOWS_RETURNED_EMPTY', False),
                (['browser', 'none'], 'LOOKUP_RETURNED_NONE', False),
                (['incomplete', 'none'], 'LOOKUP_RETURNED_NONE', False)):
            with self.subTest(browser_wait=schedule):
                result, error, probe, events, _, _ = browser_wait_schedule(schedule)
                self.assertIsNone(result)
                self.assertIs(type(error), cold.ColdRestartSmokeError)
                self.assertEqual(error.code, 'OWNED_DEDICATED_CHROME_WINDOW_REQUIRED')
                self.assertEqual(probe['iterations_entered_capped'], 2)
                self.assertEqual(probe['last_entered_check'], expected)
                self.assertEqual(probe['candidate_read_failed'], unreadable)
                self.assertTrue(probe['deadline_loop_ended'])
                self.assertEqual(events.count('sleep'), 2)
                if expected != 'WINDOWS_RETURNED_EMPTY':
                    self.assertEqual(probe['browser_lookup_return'], 'NONE')
                    self.assertIsNone(probe['observed_members'])
                    self.assertIsNone(probe['observed_visible_windows'])
                else:
                    self.assertEqual(probe['observed_members'], 1)
                    self.assertEqual(probe['observed_visible_windows'], 0)

        for phase, expected_events in (
                ('FIND_BROWSER', ['lookup']),
                ('MEMBERS', ['lookup', 'birth', 'members']),
                ('WINDOWS', ['lookup', 'birth', 'members', 'windows'])):
            with self.subTest(incomplete_query=phase):
                result, error, probe, events, _, fault = browser_wait_schedule(
                    ['browser'], failed_at=phase)
                self.assertIsNone(result)
                self.assertIs(error, fault)
                self.assertEqual(events, expected_events)
                self.assertEqual(probe['last_entered_check'], phase)
                self.assertFalse(probe['deadline_loop_ended'])
                self.assertIsNone(probe['observed_visible_windows'])

        # Preserve the old cooperative semantics: a window query entered in
        # budget may return later. This does not assert a hard 30-second bound.
        result, error, probe, _, _, _ = browser_wait_schedule(
            ['browser', 'window'], late_window=True, initial_count=1000000)
        self.assertIsNone(error)
        self.assertIsNotNone(result)
        self.assertEqual(probe['iterations_entered_capped'], 1000000)
        self.assertFalse(probe['deadline_loop_ended'])

        # Real _browser still skips only the original typed query exceptions.
        # Its optional metadata marks that lookup incomplete without extra reads.
        class Gone(Exception):
            pass
        class Denied(Exception):
            pass
        class Unreadable:
            def __init__(self, error):
                self.error, self.calls = error, []
            def exe(self):
                self.calls.append('exe')
                raise self.error
            def cmdline(self):
                raise AssertionError('no command read after failed image read')
            def create_time(self):
                raise AssertionError('no birth read after failed image read')
        for error_type in (Gone, Denied):
            adapter = Unreadable(error_type(poison))
            probe = cold._new_browser_wait_probe()
            with patch.object(cold, '_family', return_value=[adapter]):
                self.assertIsNone(cold._browser(
                    SimpleNamespace(NoSuchProcess=Gone, AccessDenied=Denied),
                    object(), image, image, url, directory, observation=probe))
            self.assertEqual(adapter.calls, ['exe'])
            self.assertTrue(probe['candidate_read_failed'])
            self.assertNotIn(poison, json.dumps(probe))
            # The old no-observer call remains compatible and makes the same read.
            adapter.calls.clear()
            with patch.object(cold, '_family', return_value=[adapter]):
                self.assertIsNone(cold._browser(
                    SimpleNamespace(NoSuchProcess=Gone, AccessDenied=Denied),
                    object(), image, image, url, directory))
            self.assertEqual(adapter.calls, ['exe'])

        # Closed type/size/fixed-value validation never serializes unknown state.
        for key, invalid in (
                ('format', poison), ('context', poison),
                ('iterations_entered_capped', True), ('iterations_entered_capped', -1),
                ('iterations_entered_capped', 1000001),
                ('last_entered_check', poison), ('browser_lookup_return', True),
                ('browser_lookup_return', poison), ('candidate_read_failed', 1),
                ('observed_members', True), ('observed_members', 129),
                ('observed_visible_windows', True), ('observed_visible_windows', 33),
                ('deadline_loop_ended', 1)):
            value = cold._new_browser_wait_probe()
            value[key] = invalid
            with self.subTest(browser_probe_key=key, invalid_type=type(invalid).__name__), \
                    self.assertRaisesRegex(cold.ColdRestartSmokeError, '^SAFE_RECEIPT_BOUND$'):
                cold.validate_browser_wait_probe(value)
        for value in (
                dict(cold._new_browser_wait_probe(), extra=poison),
                dict(cold._new_browser_wait_probe(), last_entered_check='FOUND'),
                dict(cold._new_browser_wait_probe(), observed_members=1),
                dict(cold._new_browser_wait_probe(), last_entered_check='WINDOWS_RETURNED_EMPTY')):
            with self.assertRaisesRegex(cold.ColdRestartSmokeError, '^SAFE_RECEIPT_BOUND$'):
                cold.validate_browser_wait_probe(value)
        first, second = cold._new_browser_wait_probe(), cold._new_browser_wait_probe()
        first.update(candidate_read_failed=True, iterations_entered_capped=12)
        self.assertFalse(second['candidate_read_failed'])
        self.assertEqual(second['iterations_entered_capped'], 0)
        with patch.object(cold.os, 'environ', {'FICTIONAL_ONLY': 'inert'}), \
                patch.object(cold, '_known_folder_failure_probe',
                    side_effect=lambda: cold._new_known_folder_probe()), \
                patch.object(cold, '_owned_log_failure_probe',
                    side_effect=lambda unused: cold._new_log_probe()):
            good = cold._readiness_failure_projection(
                cold._new_readiness_probe(), None, {'FICTIONAL_ONLY': 'inert'},
                browser_probe=second)
            self.assertEqual(good['format'], 'stock-and-sleeve:normal-failure-probe:v3')
            self.assertEqual(good['browser_wait'], second)
            self.assertLessEqual(len(json.dumps(good, allow_nan=False).encode('utf-8')), 6144)
            invalid = dict(second, private=poison)
            adverse = cold._readiness_failure_projection(
                cold._new_readiness_probe(), None, {'FICTIONAL_ONLY': 'inert'},
                browser_probe=invalid)
            self.assertIsNone(adverse['browser_wait'])
            self.assertTrue(adverse['collection_failed'])
            self.assertNotIn(poison, json.dumps(adverse))

    def test_control_diagnostic_projects_only_fixed_enums_without_exception_text_or_paths(self):
        poison = 'FICTIONAL_PRIVATE C:\\never-export\\profile ?token=fixture-private-value'
        known = cold.provision.FrozenCLISmokeError('NORMAL_OWNED_PATH_REQUIRED')
        known.args = (poison,)
        known.path = poison
        unknown_code = cold.provision.FrozenCLISmokeError(poison)
        disguised = type('PermissionError', (PermissionError,), {})(poison)
        helper_subclass = type('FrozenCLISmokeError', (cold.provision.FrozenCLISmokeError,), {})(
            'NORMAL_OWNED_PATH_REQUIRED')
        errors = (known, unknown_code, OSError(poison), disguised, helper_subclass, Exception(poison))
        for error in errors:
            for stage in ('CHROME_IMAGE_STAT', poison):
                with self.subTest(known_stage=stage == 'CHROME_IMAGE_STAT'):
                    value = cold.control_diagnostic(stage, error)
                    cold.validate_control_diagnostic(value, False)
                    self.assertEqual(set(value), set(cold.CONTROL_DIAGNOSTIC_FIELDS))
                    self.assertNotIn(poison, json.dumps(value, sort_keys=True))
                    if stage == poison:
                        self.assertIsNone(value['last_entered_stage'])
                    else:
                        self.assertEqual(value['last_entered_stage'], 'CHROME_IMAGE_STAT')
        value = cold.control_diagnostic('CHROME_IMAGE_STAT', known)
        self.assertEqual(value, {'last_entered_stage': 'CHROME_IMAGE_STAT',
            'exception_class': 'FrozenCLISmokeError', 'helper_safe_code': 'NORMAL_OWNED_PATH_REQUIRED',
            'restore_failed': False, 'restore_exception_class': None})
        self.assertIsNone(cold.control_diagnostic('CHROME_IMAGE_STAT', unknown_code)['helper_safe_code'])
        self.assertIsNone(cold.control_diagnostic('CHROME_IMAGE_STAT', disguised)['exception_class'])
        self.assertIsNone(cold.control_diagnostic('CHROME_IMAGE_STAT', helper_subclass)['helper_safe_code'])
        self.assertIsNone(cold.control_diagnostic('CHROME_IMAGE_STAT', helper_subclass)['exception_class'])
        unknown_restore = cold.control_diagnostic('CHROME_IMAGE_STAT', known, disguised)
        self.assertTrue(unknown_restore['restore_failed'])
        self.assertIsNone(unknown_restore['restore_exception_class'])
        self.assertEqual(cold.control_diagnostic('CHROME_IMAGE_READ', OSError(poison))['exception_class'],
                         'OSError')
        restored = cold.control_diagnostic('CHROME_IMAGE_STAT', known, PermissionError(poison))
        self.assertTrue(restored['restore_failed'])
        self.assertEqual(restored['restore_exception_class'], 'PermissionError')
        self.assertNotIn(poison, json.dumps(restored))
        for mutation in ({'last_entered_stage': poison}, {'exception_class': poison},
                {'helper_safe_code': poison}, {'restore_exception_class': poison},
                {'args': poison}, {'restore_failed': 1}):
            with self.subTest(diagnostic_keys=sorted(mutation)):
                with self.assertRaises(cold.ColdRestartSmokeError):
                    cold.validate_control_diagnostic(dict(value, **mutation), False)
        cold.validate_control_diagnostic(cold.control_diagnostic('FINAL_RECEIPT'), True)
        with self.assertRaises(cold.ColdRestartSmokeError):
            cold.validate_control_diagnostic(value, True)


    def test_stock_os_role_allows_stable_multilink_without_relaxing_private_guards(self):
        import stat
        from types import SimpleNamespace
        from unittest.mock import patch

        def info(**changes):
            values = dict(st_mode=stat.S_IFREG | 0o555, st_nlink=2, st_size=512,
                st_file_attributes=0, st_dev=1, st_ino=2, st_mtime_ns=100,
                st_ctime_ns=200, st_birthtime_ns=300)
            return SimpleNamespace(**dict(values, **changes))

        before, after = info(), info()
        # Windows descriptor mode/ctime differ legitimately across APIs, but
        # each API's own bookends and all common identity fields must stay exact.
        opened = info(st_mode=stat.S_IFREG | 0o444, st_ctime_ns=900)
        finished = info(st_mode=stat.S_IFREG | 0o444, st_ctime_ns=900)
        cold.validate_stock_os_file_info(before)
        cold.validate_stock_os_read_bookends(before, opened, finished, after, 512)
        cold.validate_stock_os_read_bookends(info(st_nlink=1), info(st_nlink=1),
                                            info(st_nlink=1), info(st_nlink=1), 512)
        # Only synthetic stat data is supplied: no OS image/file/process success.
        with patch.object(Path, 'lstat', return_value=before):
            with self.assertRaises(cold.provision.FrozenCLISmokeError) as rejected:
                cold.provision._normal(Path('fictional-private-work-file.txt'))
            self.assertEqual(rejected.exception.code, 'NORMAL_OWNED_PATH_REQUIRED')
        for changed in (info(st_mode=stat.S_IFDIR | 0o555),
                info(st_mode=stat.S_IFLNK | 0o777), info(st_file_attributes=0x400),
                info(st_nlink=0), info(st_nlink=True), info(st_size=63)):
            with self.subTest(mode=changed.st_mode):
                with self.assertRaises(cold.ColdRestartSmokeError):
                    cold.validate_stock_os_file_info(changed)
        for first, second, third, last, count in (
                (before, opened, finished, info(st_mtime_ns=101), 512),
                (before, opened, info(st_ctime_ns=901), after, 512),
                (before, opened, finished, info(st_nlink=3), 512),
                (before, info(st_ino=9), finished, after, 512),
                (before, opened, finished, info(st_birthtime_ns=301), 512),
                (before, opened, finished, info(st_mode=stat.S_IFREG | 0o444), 512),
                (before, opened, finished, after, 511)):
            with self.subTest(read_count=count):
                with self.assertRaises(cold.ColdRestartSmokeError):
                    cold.validate_stock_os_read_bookends(first, second, third, last, count)

        raw = bytearray(512)
        raw[:2] = b'MZ'
        raw[0x3c:0x40] = (128).to_bytes(4, 'little')
        raw[128:132] = b'PE\x00\x00'
        raw[132:134] = (0x8664).to_bytes(2, 'little')
        raw[148:150] = (240).to_bytes(2, 'little')
        raw[150:152] = (2).to_bytes(2, 'little')
        raw[152:154] = (0x20b).to_bytes(2, 'little')
        raw[220:222] = (3).to_bytes(2, 'little')
        self.assertTrue(cold.validate_stock_os_exe_structure(bytes(raw)))
        # Neither Chrome's GUI-subsystem predicate nor unobserved architecture
        # metadata is reused to manufacture stock-OS acceptance.
        for offset, value in ((0, b'ZZ'), (0x3c, (999999).to_bytes(4, 'little')),
                (128, b'BAD!'), (148, (1000).to_bytes(2, 'little')),
                (150, (0x2002).to_bytes(2, 'little')), (152, b'\x00\x00')):
            changed = bytearray(raw)
            changed[offset:offset + len(value)] = value
            with self.subTest(header_offset=offset):
                with self.assertRaises(cold.ColdRestartSmokeError):
                    cold.validate_stock_os_exe_structure(bytes(changed))
        pin = {'bytes': 512, 'sha256': 'd' * 64, 'path_stamp': (1, 2, 3), 'link_count': 2}
        cold.validate_stock_os_child_bookends(pin, dict(pin))
        for changed in (dict(pin, sha256='e' * 64), dict(pin, bytes=513),
                dict(pin, path_stamp=(1, 2, 4)), dict(pin, link_count=3)):
            with self.assertRaises(cold.ColdRestartSmokeError):
                cold.validate_stock_os_child_bookends(pin, changed)
        projected = cold.stock_os_provider_projection(pin)
        cold.validate_stock_os_provider(projected, False)
        with self.assertRaises(cold.ColdRestartSmokeError):
            cold.validate_stock_os_provider(projected, True)
        complete = dict(projected, original_child_bookends_verified=True)
        cold.validate_stock_os_provider(complete, True)
        for changed in (dict(complete, link_count=0), dict(complete, link_count=True),
                dict(complete, signature_or_acl_checked=True),
                dict(complete, role='fictional-unapproved-path'),
                dict(complete, private_path='FICTIONAL_PRIVATE_DO_NOT_EXPORT')):
            with self.assertRaises(cold.ColdRestartSmokeError):
                cold.validate_stock_os_provider(changed, True)


    def test_exact_provider_script_parses_in_real_stock_powershell_without_execution(self):
        import base64
        import os
        import tempfile
        from test_package_preview import WindowsInstallerTests

        self.assertEqual(os.name, 'nt', 'MANAGED_WINDOWS_PARSER_CASE_REQUIRED')
        fixed_failure = {'format': cold.PROVIDER_FORMAT, 'successful': False,
            'metadata_only': True, 'chrome_image_executed': False,
            'trust_policy': 'WINDOWS_AUTHENTICODE_DEFAULTS',
            'fresh_revocation_asserted': False}
        for code in cold.PROVIDER_FAILURE_CODES:
            self.assertEqual(cold._provider_failure_code(dict(fixed_failure, safe_code=code)), code)
        poison = 'FICTIONAL_PRIVATE C:\\\\never-export\\\\provider ?token=secret'
        for changed in ({'safe_code': poison}, {'safe_code': True}, {'successful': True},
                {'private_path': poison}, {'metadata_only': 1}, {'chrome_image_executed': True}):
            self.assertIsNone(cold._provider_failure_code(
                dict(dict(fixed_failure, safe_code='OS_PROVIDER_METADATA_FAILED'), **changed)))
        self.assertIsNone(cold._provider_failure_code(None))
        encoded = base64.b64encode(cold.PROVIDER_POWERSHELL.encode('utf-8')).decode('ascii')
        # The genuine stock parser reads the exact production text. Neither
        # source is invoked: no signature/provider/profile result is fabricated.
        body = r"""if ($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1) { throw 'GENUINE_WINDOWS_POWERSHELL_51_REQUIRED' }
$TaskSource = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('""" + encoded + r"""'))
$TaskTokens = $null
$TaskParseErrors = $null
$TaskAst = [System.Management.Automation.Language.Parser]::ParseInput($TaskSource,
    [ref]$TaskTokens, [ref]$TaskParseErrors)
if (@($TaskParseErrors).Count -ne 0) { throw 'EXACT_PROVIDER_SCRIPT_MUST_PARSE' }
if ($null -ne $TaskAst.ParamBlock) { throw 'PROVIDER_ENVIRONMENT_NOT_PARAMETER_CONTRACT_REQUIRED' }
$TaskBadSource = 'if ($true' + [char]10 + ' -or $false) {}'
$TaskBadTokens = $null
$TaskBadErrors = $null
$null = [System.Management.Automation.Language.Parser]::ParseInput($TaskBadSource,
    [ref]$TaskBadTokens, [ref]$TaskBadErrors)
if (@($TaskBadErrors).Count -eq 0) { throw 'REAL_PARSER_MUST_REJECT_MALFORMED_EXPRESSION' }
[ordered]@{
    format = 'stock-and-sleeve:provider-script-parser-regression:v1'
    production_error_count = @($TaskParseErrors).Count
    parameter_block_present = ($null -ne $TaskAst.ParamBlock)
    malformed_negative_rejected = (@($TaskBadErrors).Count -gt 0)
    provider_body_executed = $false
} | ConvertTo-Json -Compress
"""
        with tempfile.TemporaryDirectory(prefix='ss-provider-parser-') as temporary:
            self.root = Path(temporary)
            result = WindowsInstallerTests.powershell(self, body)
        self.assertEqual(json.loads(result.stdout), {
            'format': 'stock-and-sleeve:provider-script-parser-regression:v1',
            'production_error_count': 0, 'parameter_block_present': False,
            'malformed_negative_rejected': True, 'provider_body_executed': False})


    def test_readiness_probe_observes_original_predicates_and_never_promotes_pass(self):
        from types import SimpleNamespace
        from unittest.mock import Mock, patch

        poison = 'FICTIONAL_PRIVATE C:\\never-export\\profile ?token=secret'
        candidate = runtime_record()
        public = {key: candidate[key] for key in ('instance', 'version', 'build')}
        public['stopping'] = False

        def observe(value=None, status=200, present=True, terminal=None,
                    raw_runtime=None, http_error=None, owner_error=None, raw_http=None):
            probe = cold._new_readiness_probe()
            # Spoofed diagnostics must be replaced by the actual next attempt.
            probe.update(http_schema_valid=True, http_instance_match=True,
                         http_stopping_false=True)
            process = SimpleNamespace(poll=Mock(return_value=terminal))
            raw_runtime = json.dumps(candidate).encode() if raw_runtime is None else raw_runtime
            raw_http = json.dumps(public if value is None else value).encode() if raw_http is None else raw_http
            http = Mock(return_value=(status, '', raw_http), side_effect=http_error)
            owner = Mock(return_value=23.0, side_effect=owner_error)
            with patch.object(cold.time, 'monotonic', side_effect=[0, 0, 46]), \
                    patch.object(cold.time, 'sleep') as sleep, \
                    patch.object(cold.os.path, 'lexists', return_value=present), \
                    patch.object(cold.provision, '_read', return_value=raw_runtime) as read, \
                    patch.object(cold, '_runtime_owner', owner), \
                    patch.object(cold, '_http', http):
                try:
                    answer = cold._wait_for_runtime(None, process, None, None,
                        Path('fictional-owned-runtime.json'), BUILD, 8877, probe)
                    error = None
                except BaseException as caught:
                    answer, error = None, caught
            cold.validate_readiness_probe(probe)
            return probe, answer, error, read, owner, http, sleep

        probe, answer, error, read, owner, http, sleep = observe()
        self.assertIsNone(error)
        self.assertEqual(answer, (candidate, 23.0))
        self.assertEqual(probe['last_entered_check'], 'PASS')
        self.assertEqual(probe['attempt_count'], 1)
        self.assertTrue(all(probe[key] is True for key in (
            'app_alive', 'runtime_file_present', 'runtime_read_valid', 'runtime_owner_valid',
            'http_attempted', 'http_json_valid', 'http_schema_valid', 'http_instance_match',
            'http_version_match', 'http_build_match', 'http_stopping_false')))
        self.assertFalse(probe['http_malformed'])
        self.assertFalse(probe['app_terminal_observed'])
        http.assert_called_once_with(8877, 'GET', '/api/runtime', limit=4096)
        sleep.assert_not_called()
        for mutation, key in (({'extra': poison}, 'http_schema_valid'),
                ({'instance': 'd' * 48}, 'http_instance_match'),
                ({'version': '0.0.0'}, 'http_version_match'),
                ({'build': 'source:' + BUILD}, 'http_build_match'),
                ({'stopping': True}, 'http_stopping_false')):
            with self.subTest(predicate=key):
                value, answer, error, unused, unused2, unused3, sleep = observe(dict(public, **mutation))
                self.assertIsNone(answer)
                self.assertEqual(error.code, 'GENUINE_RUNTIME_READY_DEADLINE')
                self.assertIs(value[key], False)
                self.assertNotIn(poison, json.dumps(value))
                sleep.assert_called_once_with(.1)
        value, answer, error, unused, unused2, unused3, unused4 = observe(status=404)
        self.assertEqual(value['http_status'], 404)
        self.assertIsNone(answer)
        self.assertEqual(error.code, 'GENUINE_RUNTIME_READY_DEADLINE')
        value, answer, error, unused, unused2, unused3, unused4 = observe(value=[])
        self.assertFalse(value['http_schema_valid'])
        self.assertIsNone(answer)
        value, answer, error, read, owner, http, unused = observe(present=False)
        self.assertFalse(value['runtime_file_present'])
        self.assertIsNone(value['runtime_read_valid'])
        self.assertIsNone(value['runtime_owner_valid'])
        self.assertFalse(value['http_attempted'])
        read.assert_not_called()
        owner.assert_not_called()
        http.assert_not_called()
        self.assertEqual(error.code, 'GENUINE_RUNTIME_READY_DEADLINE')
        value, answer, error, read, owner, http, unused = observe(terminal=0)
        self.assertFalse(value['app_alive'])
        self.assertTrue(value['app_terminal_observed'])
        self.assertEqual(error.code, 'NORMAL_APP_EXITED_BEFORE_READINESS')
        read.assert_not_called()
        owner.assert_not_called()
        http.assert_not_called()
        value, answer, error, unused, owner, http, unused2 = observe(raw_runtime=b'{}')
        self.assertFalse(value['runtime_read_valid'])
        self.assertEqual(error.code, 'RUNTIME_CLOSED_SCHEMA_REQUIRED')
        owner.assert_not_called()
        http.assert_not_called()
        original = cold.ColdRestartSmokeError('OWNED_RUNTIME_LOOPBACK_LISTENER_REQUIRED')
        value, answer, error, unused, unused2, http, unused3 = observe(owner_error=original)
        self.assertIs(error, original)
        self.assertTrue(value['runtime_read_valid'])
        self.assertFalse(value['runtime_owner_valid'])
        http.assert_not_called()
        value, answer, error, unused, unused2, unused3, unused4 = observe(raw_http=b'{')
        self.assertTrue(value['http_malformed'])
        self.assertFalse(value['http_json_valid'])
        self.assertIsNone(answer)
        self.assertIsNotNone(error)
        value, answer, error, unused, unused2, unused3, unused4 = observe(http_error=OSError(poison))
        self.assertEqual(value['exception_class'], 'OSError')
        self.assertEqual(error.code, 'GENUINE_RUNTIME_READY_DEADLINE')
        self.assertNotIn(poison, json.dumps(value))
        class HostileMeta(type):
            def __hash__(cls):
                raise AssertionError('type hash must not run')
            def __eq__(cls, other):
                raise AssertionError('type equality must not run')
        class Unknown(Exception, metaclass=HostileMeta):
            pass
        self.assertIsNone(cold._probe_exception(Unknown(poison)))
        for mutation in ({'format': True}, {'attempt_count': True}, {'http_status': True},
                {'http_status': 600}, {'app_alive': 1},
                {'last_entered_check': poison}, {'exception_class': poison},
                {'private_path': poison}):
            with self.subTest(closed_keys=sorted(mutation)):
                with self.assertRaises(cold.ColdRestartSmokeError):
                    cold.validate_readiness_probe(dict(probe, **mutation))

    def test_failure_probes_keep_known_folder_and_owned_log_details_private(self):
        import io
        import stat
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        import station_windows_shell as shell

        poison = 'FICTIONAL_PRIVATE C:\\never-export\\profile ?token=secret'
        class API:
            def __init__(self, failed=None, invalid=None, cleanup=False):
                self.failed, self.invalid, self.cleanup = failed, invalid, cleanup
                self.events = []
            def initialize(self):
                self.events.append('initialize')
                return 0
            def uninitialize(self):
                self.events.append('uninitialize')
                if self.cleanup:
                    raise OSError(poison)
            def known_folder(self, folder_id):
                label = next(label for label, value in shell.KNOWN_FOLDER_IDS if value == folder_id)
                self.events.append(label)
                if label == self.failed:
                    return 0x80004005, poison
                return 0, ('not-an-absolute-path' if label == self.invalid else 'C:\\Fictional\\' + label)
        for failed, invalid in ((None, None), ('desktop', None), (None, 'local_app_data')):
            api = API(failed, invalid)
            with patch.object(shell, '_runtime_api', return_value=api):
                value = cold._known_folder_failure_probe(shell)
            cold.validate_known_folder_probe(value)
            self.assertEqual(value['context'], 'CONTROL_PROCESS_ONLY_NOT_APP_CAUSAL_PROOF')
            self.assertNotIn(poison, json.dumps(value))
            self.assertNotIn('C:\\Fictional', json.dumps(value))
            self.assertEqual(api.events[0], 'initialize')
            self.assertEqual(api.events[-1], 'uninitialize')
            if failed is None and invalid is None:
                self.assertTrue(value['successful'])
                self.assertEqual([row['label'] for row in value['calls']], list(cold.KNOWN_FOLDER_LABELS))
                self.assertTrue(all(row['called'] and row['successful'] for row in value['calls']))
            else:
                self.assertFalse(value['successful'])
                self.assertEqual(value['first_failed_label'], failed or invalid)
                self.assertEqual(value['exception_class'], 'ShellError')
                self.assertEqual(value['safe_code'], 'SHELL_KNOWN_FOLDER')
                index = cold.KNOWN_FOLDER_LABELS.index(failed or invalid)
                self.assertTrue(value['calls'][index]['called'])
                self.assertFalse(value['calls'][index]['successful'])
                self.assertFalse(any(row['called'] for row in value['calls'][index + 1:]))
        api = API(cleanup=True)
        with patch.object(shell, '_runtime_api', return_value=api):
            cleanup = cold._known_folder_failure_probe(shell)
        self.assertFalse(cleanup['successful'])
        self.assertIsNone(cleanup['first_failed_label'])
        self.assertEqual(cleanup['safe_code'], 'SHELL_COM_CLEANUP')
        with patch.object(shell, '_runtime_api', side_effect=OSError(poison)):
            unavailable = cold._known_folder_failure_probe(shell)
        self.assertFalse(any(row['called'] for row in unavailable['calls']))
        self.assertEqual(unavailable['exception_class'], 'OSError')
        for mutation in ({'format': True}, {'context': poison}, {'first_failed_label': poison},
                {'exception_class': poison}, {'safe_code': poison},
                {'private_path': poison}, {'successful': 1}):
            with self.assertRaises(cold.ColdRestartSmokeError):
                cold.validate_known_folder_probe(dict(unavailable, **mutation))

        def info(count, **changes):
            fields = dict(st_dev=1, st_ino=2, st_mode=stat.S_IFREG | 0o600,
                st_nlink=1, st_size=count, st_mtime_ns=100, st_ctime_ns=200,
                st_birthtime_ns=300, st_file_attributes=0)
            return SimpleNamespace(**dict(fields, **changes))
        class Stream(io.BytesIO):
            def fileno(self):
                return 123
        profile = Path('fictional-owned-profile')
        def log_probe(raw, before=None, after=None, present=True, opened=None):
            before = info(len(raw)) if before is None else before
            after = before if after is None else after
            opened = info(len(raw), st_ctime_ns=900) if opened is None else opened
            stream = Stream(raw)
            original_read = stream.read
            stream.read = Mock(side_effect=original_read)
            with patch.object(cold.os, 'name', 'nt'), \
                    patch.object(cold.os.path, 'lexists', return_value=present), \
                    patch.object(cold.provision, '_ancestors'), \
                    patch.object(Path, 'lstat', side_effect=[before, after]), \
                    patch.object(cold.os, 'fstat', side_effect=[opened, opened]), \
                    patch('builtins.open', return_value=stream) as opened_file:
                value = cold._owned_log_failure_probe(profile)
            cold.validate_log_probe(value)
            if opened_file.called:
                stream.read.assert_called_once_with(8192)
            return value, opened_file
        raw = ('x' * 9000 + '\nRoca desktop launcher could not complete\n'
               'RuntimeError: ' + cold.LOG_BUILD_ERROR + '\n' + poison).encode()
        value, unused = log_probe(raw)
        self.assertTrue(value['read_valid'])
        self.assertEqual(value['bytes'], len(raw))
        self.assertTrue(value['launcher_failure_marker'])
        self.assertEqual(value['exception_class'], 'RuntimeError')
        self.assertEqual(value['fixed_error'], 'BUILD_RECORD_INVALID')
        self.assertNotIn(poison, json.dumps(value))
        for raw, expected_read in ((('UnknownPrivateError: ' + poison).encode(), True),
                (('RuntimeErrorish: ' + poison).encode(), True), (b'\xffprivate', False)):
            value, unused = log_probe(raw)
            self.assertEqual(value['read_valid'], expected_read)
            self.assertIsNone(value['exception_class'])
            self.assertIsNone(value['fixed_error'])
            self.assertFalse(value['launcher_failure_marker'])
        for changed in (info(3, st_mode=stat.S_IFLNK | 0o777),
                info(3, st_file_attributes=0x400), info(3, st_nlink=2)):
            value, opened_file = log_probe(b'abc', before=changed)
            self.assertFalse(value['read_valid'])
            opened_file.assert_not_called()
        value, unused = log_probe(b'abc', after=info(3, st_ctime_ns=201))
        self.assertFalse(value['read_valid'])
        value, opened_file = log_probe(b'abc', present=False)
        self.assertFalse(value['log_present'])
        opened_file.assert_not_called()
        for mutation in ({'format': True}, {'read_valid': 1}, {'regular': 1},
                {'bytes': True}, {'bytes': 2 ** 53 + 1},
                {'fixed_error': poison}, {'exception_class': poison}, {'raw_tail': poison}):
            with self.assertRaises(cold.ColdRestartSmokeError):
                cold.validate_log_probe(dict(value, **mutation))
        baseline_environment = dict(cold.os.environ)
        child_environment = {'FICTIONAL_PRIVATE_ENVIRONMENT': poison}
        def known_in_child_environment():
            self.assertEqual(dict(cold.os.environ), child_environment)
            return unavailable
        with patch.object(cold, '_known_folder_failure_probe', side_effect=known_in_child_environment), \
                patch.object(cold, '_owned_log_failure_probe', return_value=value):
            failure = cold._readiness_failure_projection(cold._new_readiness_probe(),
                                                        profile, child_environment)
        self.assertFalse(failure['collection_failed'])
        self.assertEqual(dict(cold.os.environ), baseline_environment)
        self.assertEqual(failure['known_folder_environment'],
                         'EXACT_APP_CHILD_ENV_APPLIED_AND_RESTORED')
        self.assertFalse(failure['environment_restore_failed'])
        self.assertNotIn('successful', failure)
        self.assertNotIn(poison, json.dumps(failure))
        with patch.object(cold, '_known_folder_failure_probe', side_effect=OSError(poison)), \
                patch.object(cold, '_owned_log_failure_probe', return_value=value):
            failure = cold._readiness_failure_projection(cold._new_readiness_probe(),
                                                        profile, child_environment)
        self.assertTrue(failure['collection_failed'])
        self.assertIsNotNone(failure['readiness'])
        self.assertIsNone(failure['known_folders'])
        self.assertEqual(dict(cold.os.environ), baseline_environment)
        self.assertNotIn(poison, json.dumps(failure))
        class RestoreFailure(dict):
            updates = 0
            def update(self, values):
                self.updates += 1
                if self.updates == 2:
                    raise OSError(poison)
                return super().update(values)
        environment = RestoreFailure(baseline_environment)
        with patch.object(cold.os, 'environ', environment), \
                patch.object(cold, '_known_folder_failure_probe', return_value=unavailable), \
                patch.object(cold, '_owned_log_failure_probe') as log:
            failure = cold._readiness_failure_projection(cold._new_readiness_probe(),
                                                        profile, child_environment)
        self.assertTrue(failure['collection_failed'])
        self.assertTrue(failure['environment_restore_failed'])
        self.assertIsNone(failure['known_folder_environment'])
        self.assertIsNone(failure['known_folders'])
        self.assertIsNone(failure['owned_log'])
        log.assert_not_called()
        self.assertIsNotNone(failure['readiness'])
        self.assertNotIn(poison, json.dumps(failure))



        # Lifecycle metadata is distinct from the successfully completed
        # readiness window; incoming names/hash/equality never choose a label.
        class Missing(Exception):
            pass
        class Denied(Exception):
            pass
        class Zombie(Missing):
            pass
        ps = SimpleNamespace(NoSuchProcess=Missing, AccessDenied=Denied, ZombieProcess=Zombie)
        state = cold._new_lifecycle_state()
        cold._lifecycle_phase(state, 'BROWSER_CLOSE_MEMBER_CHILDREN')
        for error, label in ((Missing(poison), 'NoSuchProcess'), (Denied(poison), 'AccessDenied'),
                (Zombie(poison), 'ZombieProcess'), (RuntimeError(poison), 'RuntimeError')):
            result = cold._lifecycle_projection(state, error, ps)
            cold.validate_lifecycle_probe(result)
            self.assertEqual(result['last_entered_phase'], 'BROWSER_CLOSE_MEMBER_CHILDREN')
            self.assertEqual(result['exception_class'], label)
            self.assertNotIn(poison, json.dumps(result))
        class HostileMeta(type):
            def __hash__(cls):
                raise AssertionError('Incoming type hash must not run')
            def __eq__(cls, other):
                raise AssertionError('Incoming type equality must not run')
        class Unknown(Exception, metaclass=HostileMeta):
            pass
        disguised = type('NoSuchProcess', (Missing,), {})(poison)
        for error in (disguised, Unknown(poison)):
            self.assertIsNone(cold._lifecycle_projection(state, error, ps)['exception_class'])
        bad_state = {'last_entered_phase': poison}
        self.assertIsNone(cold._lifecycle_projection(bad_state, Missing(), ps)['last_entered_phase'])
        cold._lifecycle_phase(state, 'BROWSER_CLOSE_COMPLETE')
        fresh = cold._new_lifecycle_state()
        self.assertEqual(fresh, {'last_entered_phase': 'NOT_ENTERED'})
        self.assertIsNot(state, fresh)
        cold._lifecycle_phase(state, poison)
        self.assertIsNone(state['last_entered_phase'])
        result = cold._lifecycle_projection(fresh, Missing(), ps)
        for mutation in ({'format': True}, {'last_entered_phase': poison},
                {'exception_class': poison}, {'raw_error': poison}):
            with self.assertRaises(cold.ColdRestartSmokeError):
                cold.validate_lifecycle_probe(dict(result, **mutation))
        ready = cold._new_readiness_probe()
        ready.update(last_entered_check='PASS', app_alive=True, http_status=200)
        expected_ready = dict(ready)
        cold._lifecycle_phase(state, 'PROFILE_POSTCHECK')
        with patch.object(cold, '_known_folder_failure_probe', return_value=unavailable), \
                patch.object(cold, '_owned_log_failure_probe', return_value=value):
            failure = cold._readiness_failure_projection(ready, profile, child_environment,
                lifecycle=state, error=Denied(poison), ps=ps)
        self.assertEqual(failure['format'], 'stock-and-sleeve:normal-failure-probe:v3')
        self.assertEqual(failure['readiness'], expected_ready)
        self.assertEqual(ready, expected_ready)
        self.assertIsNone(failure['readiness']['exception_class'])
        self.assertEqual(failure['lifecycle']['last_entered_phase'], 'PROFILE_POSTCHECK')
        self.assertEqual(failure['lifecycle']['exception_class'], 'AccessDenied')
        self.assertNotIn('successful', failure)
        self.assertNotIn('safe_code', failure)
        self.assertNotIn(poison, json.dumps(failure))
        with patch.object(cold, '_known_folder_failure_probe', return_value=unavailable), \
                patch.object(cold, '_owned_log_failure_probe', return_value=value), \
                patch.object(cold, '_lifecycle_projection', side_effect=OSError(poison)):
            failure = cold._readiness_failure_projection(ready, profile, child_environment,
                lifecycle=state, error=Denied(poison), ps=ps)
        self.assertTrue(failure['collection_failed'])
        self.assertIsNone(failure['lifecycle'])
        self.assertEqual(failure['readiness'], expected_ready)
        self.assertNotIn(poison, json.dumps(failure))


if __name__ == '__main__':
    unittest.main()
