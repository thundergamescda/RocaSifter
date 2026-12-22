"""Pure/mocked native entry tests. No app, installer, process, COM or socket runs."""
import io
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

import station_desktop as entry
import station_native_update as real_native_update


BASE = Path(os.path.abspath(os.path.join(os.sep, 'stock-sleeve-entry-fixture')))
DISTRIBUTION = BASE / 'distribution'
SELECTED = BASE / 'selected-distribution'
RECORD = BASE / 'native-install.json'
PROFILE = BASE / 'profile'
LEGACY = BASE / 'legacy-profile'


def installed():
    profile = PROFILE
    return SimpleNamespace(profile=profile, port=23456, build_id='a' * 64,
        record_path=RECORD, program=DISTRIBUTION / 'StockAndSleeve' / 'StockAndSleeve.exe',
        environment={'ROCA_DATA_HOME': str(profile), 'ROCA_STATION_PORT': '23456'})


def runtime():
    return {'instance': 'b' * 48, 'shutdownToken': 'c' * 64, 'port': 23456,
            'version': 'fictional-version', 'pid': 4567, 'build': 'package:' + 'a' * 64}


def fake_installer():
    return SimpleNamespace(
        validate_distribution=mock.Mock(return_value=object()),
        validate_installed_record=mock.Mock(return_value=installed()),
        run_install_wizard=mock.Mock(return_value=2),
        safe_message=mock.Mock(return_value='Fixed safe installer error.'),
    )


class NativeEntryDispatch(unittest.TestCase):
    def setUp(self):
        self.api = fake_installer()
        self.stack = []
        for patcher in (
            mock.patch.dict(sys.modules, {'station_installer': self.api}),
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(entry, 'message', return_value=True),
            mock.patch.object(entry.sys, 'executable',
                              str(DISTRIBUTION / 'StockAndSleeve' / 'StockAndSleeve.exe')),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_explicit_install_validates_before_wizard_and_cancel_never_starts_core(self):
        order = []
        self.api.validate_distribution.side_effect = lambda *a, **k: order.append('validate')
        self.api.run_install_wizard.side_effect = lambda *a, **k: order.append('wizard') or 2
        core = SimpleNamespace(launch_desktop_station=mock.Mock())
        with mock.patch.dict(sys.modules, {'roca_to_square': core}), \
                mock.patch.object(entry.sys, 'argv', ['StockAndSleeve.exe', '--install']):
            self.assertEqual(entry.main(), 2)
        self.assertEqual(order, ['validate', 'wizard'])
        core.launch_desktop_station.assert_not_called()
        self.api.validate_distribution.assert_called_once_with(
            DISTRIBUTION, running_executable=Path(entry.sys.executable))

    def test_explicit_package_root_and_invalid_new_mixtures(self):
        self.assertEqual(entry._native_entry(['--install', str(SELECTED)])[0], 2)
        self.api.validate_distribution.assert_called_once_with(
            SELECTED, running_executable=Path(entry.sys.executable))
        for arguments in (
            ['--install', '--self-check'], ['--self-check', '--install'],
            ['--install', '/one', '/two'], ['--installed-record'],
            ['--installed-record', str(RECORD), '--self-check'],
            ['--installed-record', str(RECORD), '--stop', 'extra'],
            ['--stop', '--installed-record', str(RECORD)],
        ):
            with self.subTest(arguments=arguments):
                self.api.validate_distribution.reset_mock()
                self.api.validate_installed_record.reset_mock()
                self.assertEqual(entry._native_entry(arguments), (2, None))
                self.api.validate_distribution.assert_not_called()
                self.api.validate_installed_record.assert_not_called()

    def test_install_verification_error_has_safe_copy_and_no_wizard_or_core(self):
        self.api.validate_distribution.side_effect = RuntimeError('PRIVATE path/token')
        self.assertEqual(entry._native_entry(['--install']), (1, None))
        self.api.run_install_wizard.assert_not_called()
        entry.message.assert_called_once_with('Fixed safe installer error.', error=True)

    def test_implicit_prompt_requires_frozen_verified_distribution_marker(self):
        def exists(path):
            return Path(path).name == 'NativeInstall.json'
        with mock.patch.object(entry.sys, 'frozen', True, create=True), \
                mock.patch.object(entry.os.path, 'lexists', side_effect=exists):
            self.assertEqual(entry._native_entry([]), (2, None))
        self.api.validate_distribution.assert_called_once()
        self.api.run_install_wizard.assert_called_once()

    def test_invalid_marker_is_rejected_before_prompt_instead_of_normal_start(self):
        self.api.validate_distribution.side_effect = RuntimeError('BAD_SIX_KEY_MARKER')
        with mock.patch.object(entry.sys, 'frozen', True, create=True), \
                mock.patch.object(entry.os.path, 'lexists',
                                  side_effect=lambda path: Path(path).name == 'NativeInstall.json'):
            self.assertEqual(entry._native_entry([]), (1, None))
        self.api.run_install_wizard.assert_not_called()

    def test_explicit_profile_cli_or_installed_record_does_not_implicit_prompt(self):
        schedules = [(['--self-check'], {}), ([], {'ROCA_DATA_HOME': str(LEGACY)})]
        for arguments, environment in schedules:
            with self.subTest(arguments=arguments), \
                    mock.patch.dict(os.environ, environment, clear=True), \
                    mock.patch.object(entry.sys, 'frozen', True, create=True), \
                    mock.patch.object(entry.os.path, 'lexists', return_value=True):
                self.assertEqual(entry._native_entry(arguments), (None, None))
        self.api.validate_distribution.assert_not_called()
        with mock.patch.object(entry.sys, 'frozen', True, create=True), \
                mock.patch.object(entry.os.path, 'lexists', return_value=True):
            self.assertEqual(entry._native_entry([]), (None, None))
        self.api.run_install_wizard.assert_not_called()

    def test_installed_route_sets_only_exact_validated_profile_environment(self):
        with mock.patch.dict(os.environ, {'UNCHANGED': 'value'}, clear=True):
            code, record = entry._native_entry(['--installed-record', str(RECORD)])
            self.assertIsNone(code)
            self.assertIs(record, self.api.validate_installed_record.return_value)
            self.assertEqual(dict(os.environ), {
                'UNCHANGED': 'value', 'ROCA_DATA_HOME': str(PROFILE),
                'ROCA_STATION_PORT': '23456',
            })
        self.api.validate_installed_record.assert_called_once_with(
            RECORD, Path(entry.sys.executable))
        self.api.run_install_wizard.assert_not_called()

    def test_bad_validated_environment_cannot_seed_auth_or_partially_change_profile(self):
        self.api.validate_installed_record.return_value.environment['READY'] = 'fake'
        self.assertEqual(entry._native_entry(['--installed-record', str(RECORD)]), (1, None))
        self.assertEqual(dict(os.environ), {})

    def test_installed_stop_completes_before_any_core_or_profile_resolver(self):
        core = SimpleNamespace(launch_desktop_station=mock.Mock())
        paths = SimpleNamespace(resolve_paths=mock.Mock(side_effect=AssertionError('NO_CORE_PROFILE')))
        with mock.patch.dict(sys.modules, {'roca_to_square': core, 'station_paths': paths}), \
                mock.patch.object(entry, '_stop_installed', return_value=0) as stop, \
                mock.patch.object(entry.sys, 'argv',
                                  ['StockAndSleeve.exe', '--installed-record', str(RECORD), '--stop']):
            self.assertEqual(entry.main(), 0)
        stop.assert_called_once_with(self.api.validate_installed_record.return_value)
        paths.resolve_paths.assert_not_called()
        core.launch_desktop_station.assert_not_called()

    def test_legacy_explicit_profile_stop_is_preserved_and_unbound_stop_refused(self):
        self.assertEqual(entry._native_entry(['--stop']), (2, None))
        with mock.patch.dict(os.environ, {'ROCA_DATA_HOME': str(LEGACY)}, clear=True):
            self.assertEqual(entry._native_entry(['--stop']), (None, None))
        self.api.validate_installed_record.assert_not_called()
        self.api.run_install_wizard.assert_not_called()

    def test_initializer_remains_first_sole_argument_and_ignores_native_dispatch(self):
        provision = SimpleNamespace(initialize_new_pilot=mock.Mock())
        with mock.patch.dict(sys.modules, {'station_pilot_provision': provision}), \
                mock.patch.object(entry, '_native_entry', side_effect=AssertionError('NOT_REACHED')), \
                mock.patch.object(entry.sys, 'argv',
                                  ['StockAndSleeve.exe', '--initialize-new-pilot-profile']):
            self.assertEqual(entry.main(), 0)
        provision.initialize_new_pilot.assert_called_once_with()
        with mock.patch.object(entry.sys, 'argv',
                               ['StockAndSleeve.exe', '--initialize-new-pilot-profile', '--install']):
            self.assertEqual(entry.main(), 2)
        provision.initialize_new_pilot.assert_called_once_with()


class InstalledStopProtocol(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(entry, 'message', return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_stop_uses_exact_owned_loopback_authentication_and_waits_for_record_removal(self):
        record = runtime()
        status = {key: record[key] for key in ('instance', 'version', 'build')} | {'stopping': False}
        with mock.patch.object(entry, '_read_installed_runtime',
                               side_effect=[record, dict(record), dict(record), None]), \
                mock.patch.object(entry, '_installed_runtime_request',
                                  side_effect=[status, {'status': 'stopping'}]) as request, \
                mock.patch.object(entry.time, 'sleep') as sleep:
            self.assertEqual(entry._stop_installed(installed()), 0)
        self.assertEqual(request.call_args_list, [
            mock.call(record, '/api/runtime', None, 200),
            mock.call(record, '/api/shutdown', {'token': record['shutdownToken']}, 202),
        ])
        sleep.assert_called_once_with(.25)

    def test_foreign_status_changed_record_or_cancel_never_sends_shutdown(self):
        record = runtime()
        status = {key: record[key] for key in ('instance', 'version', 'build')} | {'stopping': False}
        for wrong in ('instance', 'build', 'version'):
            with self.subTest(wrong=wrong), \
                    mock.patch.object(entry, '_read_installed_runtime', return_value=record), \
                    mock.patch.object(entry, '_installed_runtime_request',
                                      return_value=status | {wrong: 'other'}) as request:
                with self.assertRaises(entry.NativeEntryError):
                    entry._stop_installed(installed())
                self.assertEqual(request.call_count, 1)
        with mock.patch.object(entry, '_read_installed_runtime', side_effect=[record, None]), \
                mock.patch.object(entry, '_installed_runtime_request', return_value=status) as request:
            with self.assertRaises(entry.NativeEntryError):
                entry._stop_installed(installed())
            self.assertEqual(request.call_count, 1)
        with mock.patch.object(entry, '_read_installed_runtime', return_value=record), \
                mock.patch.object(entry, '_installed_runtime_request', return_value=status) as request, \
                mock.patch.object(entry, 'message', return_value=False):
            self.assertEqual(entry._stop_installed(installed()), 2)
            self.assertEqual(request.call_count, 1)

    def test_stop_timeout_is_adverse_and_never_kills_or_retargets(self):
        record = runtime()
        status = {key: record[key] for key in ('instance', 'version', 'build')} | {'stopping': True}
        with mock.patch.object(entry, '_read_installed_runtime', return_value=record), \
                mock.patch.object(entry, '_installed_runtime_request', return_value=status) as request, \
                mock.patch.object(entry.time, 'monotonic', side_effect=[0, 21]):
            with self.assertRaises(entry.NativeEntryError) as caught:
                entry._stop_installed(installed())
        self.assertEqual(caught.exception.code, 'NATIVE_STOP_TIMEOUT')
        self.assertEqual(request.call_count, 1)

    def test_http_transport_is_no_proxy_no_redirect_bounded_and_exact(self):
        import urllib.request
        record = runtime()
        raw = b'{"status":"stopping"}'
        response = mock.MagicMock(status=202, headers={'Content-Length': str(len(raw))})
        response.__enter__.return_value = response
        response.read.return_value = raw
        opener = mock.Mock()
        opener.open.return_value = response
        with mock.patch.object(urllib.request, 'build_opener', return_value=opener) as builder:
            self.assertEqual(entry._installed_runtime_request(
                record, '/api/shutdown', {'token': record['shutdownToken']}, 202),
                {'status': 'stopping'})
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, 'http://127.0.0.1:23456/api/shutdown')
        self.assertEqual(request.get_method(), 'POST')
        self.assertEqual(json.loads(request.data), {'token': record['shutdownToken']})
        self.assertEqual(opener.open.call_args.kwargs, {'timeout': 3})
        response.read.assert_called_once_with(4097)
        response.__exit__.assert_called_once()
        self.assertEqual(builder.call_args.args[0].proxies, {})
        self.assertIsNone(builder.call_args.args[1].redirect_request(None, None, 302, '', {}, 'https://foreign.invalid'))

    def test_http_non202_oversize_duplicate_json_and_content_length_mismatch_are_adverse(self):
        import urllib.request
        for status, body, length in (
            (200, b'{}', '2'), (202, b'x' * 4097, None),
            (202, b'{"status":"one","status":"two"}', None),
            (202, b'{"status":"stopping"}', '1'),
        ):
            with self.subTest(status=status, length=length):
                headers = {} if length is None else {'Content-Length': length}
                response = mock.MagicMock(status=status, headers=headers)
                response.__enter__.return_value = response
                response.read.return_value = body
                opener = mock.Mock()
                opener.open.return_value = response
                with mock.patch.object(urllib.request, 'build_opener', return_value=opener):
                    with self.assertRaises(entry.NativeEntryError) as caught:
                        entry._installed_runtime_request(runtime(), '/api/shutdown',
                            {'token': runtime()['shutdownToken']}, 202)
                self.assertEqual(str(caught.exception), 'NATIVE_STOP_RESPONSE')

    def test_runtime_record_is_closed_bounded_and_bound_to_validated_profile_port_build(self):
        good = runtime()
        for change in ({}, {'port': 9}, {'build': 'package:' + 'd' * 64},
                       {'pid': True}, {'instance': 'wrong'}, {'extra': 'not-allowed'}):
            value = good | change
            raw = json.dumps(value).encode()
            stamp = SimpleNamespace(st_dev=1, st_ino=2, st_mode=0o100600, st_nlink=1,
                st_size=len(raw), st_mtime_ns=4, st_ctime_ns=5, st_file_attributes=0, st_birthtime_ns=5)
            path = mock.MagicMock()
            path.lstat.return_value = stamp
            stream = path.open.return_value.__enter__.return_value
            stream.read.return_value = raw
            stream.fileno.return_value = 42
            profile = mock.MagicMock()
            profile.__truediv__.return_value.__truediv__.return_value = path
            install = SimpleNamespace(profile=profile, port=23456, build_id='a' * 64)
            with mock.patch.object(entry.os, 'fstat', return_value=stamp):
                if not change:
                    self.assertEqual(entry._read_installed_runtime(install), good)
                else:
                    with self.assertRaises(entry.NativeEntryError):
                        entry._read_installed_runtime(install)



        # Drive the real reader over inert JSON/streams and separate path/fd
        # metadata views; do not replace the predicate under test.
        import stat
        raw = json.dumps(good).encode()

        def info(**changes):
            values = dict(st_dev=11, st_ino=22, st_mode=0o100666, st_nlink=1,
                st_size=len(raw), st_mtime_ns=4000, st_ctime_ns=5000,
                st_file_attributes=0x20, st_birthtime_ns=5000)
            values.update(changes)
            return SimpleNamespace(**values)

        def clone(value, **changes):
            return SimpleNamespace(**(vars(value) | changes))

        def views(path_mode=0o100666, fd_mode=0o100777):
            before = info(st_mode=path_mode)
            opened = info(st_mode=fd_mode, st_ctime_ns=9000, st_file_attributes=0)
            return [before, opened, clone(opened), clone(before)]

        def check(items, *, platform='nt', body=None, expected=True,
                before_read=False, read_error=False, close_error=False,
                missing=False, after_error=False):
            reads = []
            closes = []

            class Stream(io.BytesIO):
                def fileno(self):
                    return 42

                def read(self, limit=-1):
                    reads.append(limit)
                    if read_error:
                        raise OSError('FICTIONAL_PRIVATE_READ')
                    return super().read(limit)

                def close(self):
                    closes.append(True)
                    super().close()
                    if close_error:
                        raise OSError('FICTIONAL_PRIVATE_CLOSE')

            stream = Stream(raw if body is None else body)
            path = mock.MagicMock()
            path.open.return_value = stream
            path.lstat.side_effect = ([FileNotFoundError()] if missing else
                [items[0], FileNotFoundError() if after_error else items[3]])
            profile = mock.MagicMock()
            profile.__truediv__.return_value.__truediv__.return_value = path
            install = SimpleNamespace(profile=profile, port=23456, build_id='a' * 64)
            try:
                with mock.patch.object(entry.os, 'name', platform), mock.patch.object(
                        entry.os, 'fstat', side_effect=[items[1], items[2]]):
                    if missing:
                        self.assertIsNone(entry._read_installed_runtime(install))
                    elif expected:
                        self.assertEqual(entry._read_installed_runtime(install), good)
                    else:
                        with self.assertRaises(entry.NativeEntryError) as caught:
                            entry._read_installed_runtime(install)
                        self.assertEqual(str(caught.exception), 'NATIVE_RUNTIME_INVALID')
                if before_read or missing:
                    self.assertEqual(reads, [])
                else:
                    self.assertEqual(reads, [4097])
                if path.open.called:
                    path.open.assert_called_once_with('rb')
                    self.assertTrue(stream.closed)
                    self.assertEqual(closes, [True])
                if missing:
                    path.open.assert_not_called()
            finally:
                if not stream.closed:
                    io.BytesIO.close(stream)

        for label, path_mode, fd_mode in (
                ('windows-py-style', 0o100666, 0o100777),
                ('windows-exe-style', 0o100777, 0o100666)):
            with self.subTest(reader_views=label):
                check(views(path_mode, fd_mode))
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size',
                  'st_mtime_ns', 'st_ctime_ns', 'st_file_attributes')
        for index in (2, 3):
            for field in fields:
                with self.subTest(same_api_view=index, field=field):
                    items = views()
                    items[index] = clone(items[index],
                        **{field: getattr(items[index], field) + 1})
                    check(items, expected=False)
        for field in ('st_dev', 'st_ino', 'st_nlink', 'st_size', 'st_mtime_ns'):
            with self.subTest(early_fd_common=field):
                items = views()
                changed = getattr(items[1], field) + 1
                items[1] = clone(items[1], **{field: changed})
                items[2] = clone(items[2], **{field: changed})
                check(items, expected=False, before_read=True)
        for index in range(4):
            for kind in ('birth-drift', 'birth-missing', 'birth-none'):
                with self.subTest(birth_view=index, failure=kind):
                    items = views()
                    if kind == 'birth-missing':
                        delattr(items[index], 'st_birthtime_ns')
                    else:
                        items[index].st_birthtime_ns = (None if kind == 'birth-none' else 5001)
                    check(items, expected=False, before_read=index in (0, 1))
            for change in ({'st_mode': stat.S_IFDIR | 0o755},
                    {'st_nlink': 2}, {'st_file_attributes': 0x400},
                    {'st_size': 0}, {'st_size': 4097}):
                with self.subTest(unsafe_view=index, change=change):
                    items = views()
                    items[index] = clone(items[index], **change)
                    check(items, expected=False, before_read=index in (0, 1))
        posix = [info(st_file_attributes=0) for unused in range(4)]
        for item in posix:
            delattr(item, 'st_birthtime_ns')
        check(posix, platform='posix')
        for field in fields:
            with self.subTest(nonwindows_full_cross=field):
                items = [clone(item) for item in posix]
                changed = getattr(items[1], field) + 1
                items[1] = clone(items[1], **{field: changed})
                items[2] = clone(items[2], **{field: changed})
                check(items, platform='posix', expected=False, before_read=True)
        exact_bound = raw + b' ' * (4096 - len(raw))
        check([clone(item, st_size=4096) for item in views()], body=exact_bound)
        for body in (raw[:-1], raw + b' ', b'x' * 4098, b'\xff' * len(raw)):
            with self.subTest(reader_body_length=len(body)):
                check(views(), body=body, expected=False)
        check(views(), expected=False, read_error=True)
        check(views(), expected=False, close_error=True)
        check(views(), expected=False, after_error=True)
        check(views(), missing=True)
class NativeUpdateEntryIntegration(unittest.TestCase):
    """Orchestration boundaries only; no Tk, file, process or COM executes."""
    def setUp(self):
        self.installation = installed()
        self.startup = SimpleNamespace(kind='managed', installation=self.installation)
        self.capability = mock.Mock()
        self.preview = SimpleNamespace(workspace_label='Fictional workspace', current_version='1.0', candidate_version='2.0',
            current_build_id='a' * 64, candidate_build_id='d' * 64)
        self.api = SimpleNamespace(
            classify_startup=mock.Mock(return_value=self.startup),
            selected_installation=mock.Mock(return_value=self.installation),
            acquire_startup=mock.Mock(return_value=self.capability),
            begin_admission=mock.Mock(return_value=self.installation),
            verify_admission_capability=mock.Mock(return_value=self.installation),
            publisher_enabled=mock.Mock(return_value=False),
            preview_offline_update=mock.Mock(return_value=self.preview),
            safe_message=real_native_update.safe_message,
            perform_update=mock.Mock(return_value=SimpleNamespace(
                status='COMMITTED_UNSTARTED', committed=True)),
            recover_update=mock.Mock(return_value=SimpleNamespace(
                status='RECOVERED_OLD', committed=False)),
            rollback_unstarted=mock.Mock(return_value=SimpleNamespace(
                status='ROLLED_BACK_UNSTARTED', committed=False)),
        )
        for patcher in (
                mock.patch.dict(sys.modules, {'station_native_update': self.api}),
                mock.patch.dict(os.environ, {'ROCA_DATA_HOME': str(PROFILE)}, clear=True),
                mock.patch.object(entry.sys, 'argv', ['StockAndSleeve.exe']),
                mock.patch.object(entry.sys, 'executable', str(self.installation.program)),
                mock.patch.object(entry, 'message', return_value=True)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def ui(self, selected, *, consent=True):
        buttons = {}
        root = mock.Mock()
        def button(parent, *, text, command, **kwargs):
            result = mock.Mock()
            result.invoke.side_effect = command
            buttons[text] = result
            return result
        ttk = SimpleNamespace(Frame=mock.Mock(), Label=mock.Mock(), Button=button)
        dialogs = SimpleNamespace(askopenfilename=mock.Mock(side_effect=[
            str(BASE / 'update.zip'), str(BASE / 'release.json')]))
        confirmation = SimpleNamespace(askyesno=mock.Mock(return_value=consent))
        root.mainloop.side_effect = lambda: buttons[selected].invoke()
        tk = SimpleNamespace(Tk=mock.Mock(return_value=root), TclError=RuntimeError,
                             ttk=ttk, filedialog=dialogs, messagebox=confirmation)
        return tk, dialogs, confirmation

    def test_default_off_start_has_no_modal_and_begins_before_returning_original_capability(self):
        order = []
        self.api.classify_startup.side_effect = lambda **kwargs: order.append('classify') or self.startup
        self.api.acquire_startup.side_effect = lambda startup: order.append('acquire') or self.capability
        self.api.begin_admission.side_effect = lambda capability: order.append('sticky') or self.installation
        with mock.patch.object(entry, '_native_workspace_choice') as choice:
            self.assertEqual(entry._prepare_native_startup(self.installation), (None, self.capability))
        self.assertEqual(order, ['classify', 'acquire', 'sticky'])
        choice.assert_not_called()
        self.api.preview_offline_update.assert_not_called()
        self.capability.close.assert_not_called()
        self.assertEqual(os.environ['ROCA_STATION_PORT'], '23456')
        self.assertEqual(os.environ['ROCA_DATA_HOME'], str(PROFILE))

    def test_positive_legacy_classification_alone_keeps_existing_legacy_flow(self):
        self.api.classify_startup.return_value = SimpleNamespace(kind='legacy')
        self.assertEqual(entry._prepare_native_startup(None), (None, None))
        self.api.acquire_startup.assert_not_called()
        self.api.begin_admission.assert_not_called()
        self.api.publisher_enabled.assert_not_called()

    def test_failed_sticky_admission_closes_original_capability_without_environment_seed(self):
        self.api.begin_admission.side_effect = RuntimeError('NU_CONTROL_INVALID')
        original = dict(os.environ)
        with self.assertRaisesRegex(RuntimeError, 'NU_CONTROL_INVALID'):
            entry._prepare_native_startup(self.installation)
        self.capability.close.assert_called_once_with()
        self.assertEqual(dict(os.environ), original)

    def test_enabled_cancel_and_update_choice_precede_any_start_gate(self):
        self.api.publisher_enabled.return_value = True
        for selected, expected in (('cancel', 2), ('update', 0)):
            with self.subTest(selected=selected), \
                    mock.patch.object(entry, '_native_workspace_choice', return_value=selected), \
                    mock.patch.object(entry, '_native_update_ui', return_value=0) as update:
                self.assertEqual(entry._prepare_native_startup(self.installation), (expected, None))
                if selected == 'update':
                    update.assert_called_once_with(self.startup)
                else:
                    update.assert_not_called()
        self.api.acquire_startup.assert_not_called()
        self.api.begin_admission.assert_not_called()

    def test_classification_refusal_precedes_logging_profile_and_core_worker(self):
        self.api.classify_startup.side_effect = RuntimeError('NU_ORIGIN_INVALID')
        with mock.patch.object(entry, '_native_entry', return_value=(None, None)), \
                mock.patch.object(entry, '_main_admitted') as worker, \
                mock.patch.object(entry, 'RotatingFileHandler') as log:
            self.assertEqual(entry.main(), 1)
        worker.assert_not_called()
        log.assert_not_called()
        self.api.acquire_startup.assert_not_called()

    def test_main_passes_same_owned_object_and_closes_it_on_return_or_worker_fault(self):
        for error in (None, RuntimeError('fault')):
            with self.subTest(error=error), \
                    mock.patch.object(entry, '_native_entry', return_value=(None, self.installation)), \
                    mock.patch.object(entry, '_prepare_native_startup',
                                      return_value=(None, self.capability)), \
                    mock.patch.object(entry, '_main_admitted', return_value=0,
                                      side_effect=error) as worker:
                self.capability.close.reset_mock()
                if error:
                    self.assertEqual(entry.main(), 1)
                    self.assertNotIn('fault', entry.message.call_args.args[0])
                    self.assertTrue(entry.message.call_args.kwargs['error'])
                else:
                    self.assertEqual(entry.main(), 0)
                worker.assert_called_once_with(self.capability)
                self.capability.close.assert_called_once_with()

    def test_logging_worker_verifies_descriptor_before_mkdir_and_passes_it_unchanged_to_core(self):
        os.environ['ROCA_STATION_PORT'] = '23456'
        order = []
        self.api.verify_admission_capability.side_effect = (
            lambda *a, **k: order.append('verify') or self.installation)
        data = mock.MagicMock()
        log_path = data.__truediv__.return_value.__truediv__.return_value
        log_path.parent.mkdir.side_effect = lambda **kwargs: order.append('mkdir')
        paths = SimpleNamespace(resolve_paths=mock.Mock(return_value=SimpleNamespace(data=data)))
        core = SimpleNamespace(launch_desktop_station=mock.Mock(
            side_effect=lambda **kwargs: order.append('core')))
        with mock.patch.dict(sys.modules, {'station_paths': paths, 'roca_to_square': core}), \
                mock.patch.object(entry.logging, 'getLogger', return_value=mock.Mock(handlers=[])), \
                mock.patch.object(entry, 'RotatingFileHandler', return_value=mock.Mock()):
            self.assertEqual(entry._main_admitted(self.capability), 0)
        self.assertEqual(order, ['verify', 'mkdir', 'core'])
        core.launch_desktop_station.assert_called_once_with(
            reuse_existing=True, _native_admission=self.capability)
        self.api.acquire_startup.assert_not_called()

    def test_absent_or_forged_admission_cannot_use_private_logging_worker_as_skip(self):
        with mock.patch.object(entry, 'RotatingFileHandler') as log:
            with self.assertRaises(entry.NativeEntryError):
                entry._main_admitted(None)
            self.api.verify_admission_capability.side_effect = RuntimeError('NU_CAPABILITY_INVALID')
            with self.assertRaisesRegex(RuntimeError, 'NU_CAPABILITY_INVALID'):
                entry._main_admitted({'skip': True})
        log.assert_not_called()
        self.api.acquire_startup.assert_not_called()

    def test_disabled_explicit_update_has_fixed_copy_and_no_selection_or_gate(self):
        with mock.patch.object(entry, '_native_update_ui') as update:
            self.assertEqual(entry._native_update_for_installation(self.installation), 2)
        entry.message.assert_called_once_with('Updates aren’t available for this installation yet.')
        update.assert_not_called()
        self.api.classify_startup.assert_not_called()
        self.api.acquire_startup.assert_not_called()
        self.api.perform_update.assert_not_called()

    def test_real_ui_selection_and_declined_consent_never_enters_transaction(self):
        self.api.publisher_enabled.return_value = True
        tk, dialogs, confirmation = self.ui('Choose offline update', consent=False)
        with mock.patch.dict(sys.modules, {'tkinter': tk}):
            self.assertEqual(entry._native_update_ui(self.startup), 2)
        self.api.preview_offline_update.assert_called_once_with(
            self.startup, BASE / 'update.zip', BASE / 'release.json')
        self.assertEqual(dialogs.askopenfilename.call_count, 2)
        text = confirmation.askyesno.call_args.args[1]
        self.assertIn('Workspace: Fictional workspace', text)
        self.assertIn('Current release: 1.0', text)
        self.assertIn('New release: 2.0', text)
        self.assertIn('Close this workspace’s browser windows before continuing.', text)
        self.assertIn('background service running', text)
        self.assertNotIn('a' * 64, text)
        self.assertNotIn('d' * 64, text)
        self.api.perform_update.assert_not_called()
        self.api.acquire_startup.assert_not_called()

    def test_real_ui_confirmed_preview_object_is_the_only_transaction_input(self):
        self.api.publisher_enabled.return_value = True
        tk, _, _ = self.ui('Choose offline update', consent=True)
        with mock.patch.dict(sys.modules, {'tkinter': tk}):
            self.assertEqual(entry._native_update_ui(self.startup), 0)
        self.api.perform_update.assert_called_once_with(self.preview, consent=True)
        self.api.acquire_startup.assert_not_called()
        self.assertIn('has not been restarted', entry.message.call_args.args[0])

    def test_recover_and_unstarted_rollback_have_separate_user_consent(self):
        self.api.publisher_enabled.return_value = True
        for label, method in (
                ('Recover interrupted update', self.api.recover_update),
                ('Roll back an unstarted update', self.api.rollback_unstarted)):
            for consent in (False, True):
                with self.subTest(label=label, consent=consent):
                    method.reset_mock()
                    tk, dialogs, _ = self.ui(label, consent=consent)
                    with mock.patch.dict(sys.modules, {'tkinter': tk}):
                        self.assertEqual(entry._native_update_ui(self.startup), 0 if consent else 2)
                    if consent:
                        method.assert_called_once_with(self.startup, consent=True)
                    else:
                        method.assert_not_called()
                    dialogs.askopenfilename.assert_not_called()
        self.api.acquire_startup.assert_not_called()
        self.api.perform_update.assert_not_called()

    def test_unknown_or_contradictory_outcome_never_displays_success(self):
        for result in (
                SimpleNamespace(status='COMMITTED_UNSTARTED', committed=False),
                SimpleNamespace(status='NO_CHANGE', committed=True),
                SimpleNamespace(status='RECOVERY_REQUIRED', committed=False)):
            with self.subTest(result=result), self.assertRaises(entry.NativeEntryError):
                entry._native_update_outcome(result)
        entry.message.assert_not_called()

    def test_update_menu_mirrors_only_four_actual_buttons_and_sets_ordinary_initial_focus(self):
        self.api.publisher_enabled.return_value = True
        tk, dialogs, confirmation = self.ui('Not now')
        mirror = mock.Mock(return_value=())
        with mock.patch.dict(sys.modules, {'tkinter': tk,
                'station_windows_shell': SimpleNamespace(mirror_update_action_buttons=mirror)}):
            self.assertEqual(entry._native_update_ui(self.startup), 2)
        mirror.assert_called_once()
        buttons = mirror.call_args.args[0]
        self.assertIs(type(buttons), tuple)
        self.assertEqual(len(buttons), 4)
        self.assertEqual(len({id(button) for button in buttons}), 4)
        buttons[0].focus_set.assert_called_once_with()
        for button in buttons[1:]:
            button.focus_set.assert_not_called()
        dialogs.askopenfilename.assert_not_called()
        confirmation.askyesno.assert_not_called()
        self.api.perform_update.assert_not_called()
        self.api.acquire_startup.assert_not_called()
        self.api.recover_update.assert_not_called()
        tk.Tk.return_value.destroy.assert_called_once_with()

    def test_unavailable_native_mirror_never_masks_original_update_failure_or_grants_success(self):
        self.api.publisher_enabled.return_value = True
        class Unavailable:
            @property
            def current(self):
                raise AssertionError('a private native mirror flag is not operation authority')
        tk, dialogs, confirmation = self.ui('Choose offline update', consent=True)
        mirror = mock.Mock(return_value=(Unavailable(),) * 4)
        original = RuntimeError('PRIVATE original update error/path/token')
        self.api.perform_update.side_effect = original
        with mock.patch.dict(sys.modules, {'tkinter': tk,
                'station_windows_shell': SimpleNamespace(mirror_update_action_buttons=mirror)}):
            self.assertEqual(entry._native_update_ui(self.startup), 1)
        self.api.perform_update.assert_called_once_with(self.preview, consent=True)
        self.assertNotIn('PRIVATE', entry.message.call_args.args[0])
        self.assertTrue(entry.message.call_args.kwargs['error'])
        self.api.acquire_startup.assert_not_called()
        tk.Tk.return_value.destroy.assert_called_once_with()
        generic = ('Stock & Sleeve could not finish this update. Your saved workspace was kept. '
                   'Do not replace or remove its files. Use this update window to recover an interrupted update. ')
        self.assertEqual(entry.message.call_args.args[0],
            generic + real_native_update.MESSAGES['NU_INTERNAL'])
        # The real existing safe-message provider supplies only fixed public
        # reasons. No exception message/path/token is rendered by the entry UI.
        for code in real_native_update.MESSAGES:
            with self.subTest(public_update_reason=code):
                error = real_native_update.NativeUpdateError(code)
                self.api.perform_update.reset_mock()
                self.api.perform_update.side_effect = error
                entry.message.reset_mock()
                tk, dialogs, confirmation = self.ui('Choose offline update', consent=True)
                with mock.patch.dict(sys.modules, {'tkinter': tk,
                        'station_windows_shell': SimpleNamespace(mirror_update_action_buttons=mirror)}):
                    self.assertEqual(entry._native_update_ui(self.startup), 1)
                self.assertEqual(entry.message.call_args.args[0],
                    generic + real_native_update.MESSAGES[code])
                self.assertTrue(entry.message.call_args.kwargs['error'])
                self.api.perform_update.assert_called_once_with(self.preview, consent=True)
                self.api.acquire_startup.assert_not_called()
                tk.Tk.return_value.destroy.assert_called_once_with()
        class PrivateError(RuntimeError):
            def __str__(self):
                raise AssertionError('Never stringify a private update failure')
        self.api.perform_update.side_effect = PrivateError('PRIVATE path token details')
        entry.message.reset_mock()
        tk, dialogs, confirmation = self.ui('Choose offline update', consent=True)
        with mock.patch.dict(sys.modules, {'tkinter': tk,
                'station_windows_shell': SimpleNamespace(mirror_update_action_buttons=mirror)}):
            self.assertEqual(entry._native_update_ui(self.startup), 1)
        self.assertEqual(entry.message.call_args.args[0],
            generic + real_native_update.MESSAGES['NU_INTERNAL'])
        self.assertNotIn('PRIVATE', entry.message.call_args.args[0])
        self.assertTrue(entry.message.call_args.kwargs['error'])
        tk.Tk.return_value.destroy.assert_called_once_with()


class NativeCLIReadOnlyBoundaries(unittest.TestCase):
    """Inert diagnostics/marker fixtures; no Core, provisioner or native call."""
    def setUp(self):
        import tempfile
        temporary = tempfile.TemporaryDirectory(prefix='fictional-native-cli-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.profile = self.root / 'local' / 'StockAndSleeve' / 'Profiles' / 'old-tag'
        self.profile.mkdir(parents=True)
        self.program = (self.root / 'local' / 'Programs' / 'StockAndSleeve' /
                        'old-tag' / 'StockAndSleeve' / 'StockAndSleeve.exe')
        self.program.parent.mkdir(parents=True)
        self.installation = SimpleNamespace(profile=self.profile, program=self.program,
            record_path=self.profile / 'native-install.json', port=23456)
        self.startup = SimpleNamespace(kind='managed', installation=self.installation,
            origin=SimpleNamespace(installation=self.installation))
        self.events = []
        self.capability = mock.Mock()
        self.capability.close.side_effect = lambda: self.events.append('close')
        self.api = SimpleNamespace(
            classify_startup=mock.Mock(side_effect=lambda **kwargs:
                self.events.append('classify') or self.startup),
            acquire_startup=mock.Mock(side_effect=lambda startup:
                self.events.append('acquire') or self.capability),
            selected_installation=mock.Mock(return_value=self.installation),
            begin_admission=mock.Mock(side_effect=AssertionError('NO_STICKY_ADMISSION')),
            publisher_enabled=mock.Mock(side_effect=AssertionError('NO_CHOOSER')),
        )
        self.diagnostics = SimpleNamespace(readiness=mock.Mock(
            side_effect=lambda: self.events.append('readiness') or {'ready': True}))
        self.provision = SimpleNamespace(initialize_new_pilot=mock.Mock())
        for patcher in (
                mock.patch.dict(sys.modules, {'station_native_update': self.api,
                    'station_diagnostics': self.diagnostics,
                    'station_pilot_provision': self.provision}),
                mock.patch.dict(os.environ, {'ROCA_DATA_HOME': str(self.profile)}, clear=True),
                mock.patch.object(entry, '_native_entry', return_value=(None, None)),
                mock.patch.object(entry, 'message', return_value=True),
                mock.patch.object(entry.sys, 'executable', str(self.program))):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_managed_selfcheck_serializes_readonly_without_core_mkdir_chooser_or_sticky_admission(self):
        with mock.patch.object(entry.sys, 'argv', ['StockAndSleeve.exe', '--self-check']), \
                mock.patch.object(entry.sys, 'stdout', io.StringIO()), \
                mock.patch.object(entry, '_prepare_native_startup') as normal_start, \
                mock.patch.object(entry, '_main_admitted') as core_worker, \
                mock.patch.object(entry, 'RotatingFileHandler') as log, \
                mock.patch.object(Path, 'mkdir') as mkdir:
            self.assertEqual(entry.main(), 0)
        self.assertEqual(self.events, ['classify', 'acquire', 'classify', 'readiness', 'close'])
        self.api.begin_admission.assert_not_called()
        self.api.publisher_enabled.assert_not_called()
        normal_start.assert_not_called()
        core_worker.assert_not_called()
        log.assert_not_called()
        mkdir.assert_not_called()

    def test_managed_reports_cannot_overwrite_or_create_profile_program_origin_or_control_files(self):
        marker = self.profile / 'native-install.json'
        marker.write_bytes(b'immutable-original-marker')
        journal = self.profile / 'pending-journal.json'
        journal.write_bytes(b'keep-exact-pending-journal')
        sibling = self.profile.parent / 'fresh-unmarked-tag'
        sibling.mkdir()
        receipts = self.profile.parent.parent / 'InstallReceipts'
        receipts.mkdir()
        targets = (journal, self.profile / 'active-release.json',
                   self.profile / 'new-report.json', self.program.parent / 'report.json',
                   marker, receipts / 'report.json', sibling / 'report.json')
        before = {path: path.read_bytes() if path.exists() else None for path in targets}
        for target in targets:
            with self.subTest(target=target.name), \
                    mock.patch.object(entry.sys, 'argv',
                        ['StockAndSleeve.exe', '--self-check', '--report', str(target)]), \
                    mock.patch.object(Path, 'mkdir') as mkdir:
                self.assertEqual(entry.main(), 1)
                mkdir.assert_not_called()
        for path, raw in before.items():
            if raw is None:
                self.assertFalse(path.exists())
            else:
                self.assertEqual(path.read_bytes(), raw)
        self.diagnostics.readiness.assert_not_called()
        self.api.begin_admission.assert_not_called()
        self.assertEqual(self.capability.close.call_count, len(targets))

    def test_outside_diagnostic_is_exclusively_created_and_existing_file_is_never_overwritten(self):
        directory = self.root / 'diagnostics'
        directory.mkdir()
        report = directory / 'safe-report.json'
        arguments = ['StockAndSleeve.exe', '--self-check', '--report', str(report)]
        with mock.patch.object(entry.sys, 'argv', arguments), \
                mock.patch.object(Path, 'write_text', side_effect=AssertionError('NO_TRUNCATING_WRITE')):
            self.assertEqual(entry.main(), 0)
        self.assertEqual(json.loads(report.read_text(encoding='utf-8')), {'ready': True})
        report.write_bytes(b'preexisting-report-kept-byte-exact')
        self.events.clear()
        self.diagnostics.readiness.reset_mock()
        with mock.patch.object(entry.sys, 'argv', arguments):
            self.assertEqual(entry.main(), 1)
        self.assertEqual(report.read_bytes(), b'preexisting-report-kept-byte-exact')
        self.diagnostics.readiness.assert_not_called()
        self.assertEqual(self.events, ['classify', 'acquire', 'classify', 'close'])
        self.api.begin_admission.assert_not_called()

    def test_legacy_diagnostic_also_refuses_a_different_managed_ancestor(self):
        other = self.root / 'other-managed'
        other.mkdir()
        (other / 'native-update-capability.json').write_bytes(b'malformed-is-still-managed')
        target = other / 'new-report.json'
        self.api.classify_startup.side_effect = lambda **kwargs: SimpleNamespace(kind='legacy')
        with mock.patch.object(entry.sys, 'argv',
                ['StockAndSleeve.exe', '--self-check', '--report', str(target)]):
            self.assertEqual(entry.main(), 1)
        self.assertFalse(target.exists())
        self.api.acquire_startup.assert_not_called()
        self.diagnostics.readiness.assert_not_called()

    def test_initializer_refuses_same_or_absent_nested_managed_profile_before_any_effect(self):
        (self.profile / 'active-release.json').write_bytes(b'malformed-managed-control')
        for requested in (self.profile, self.profile / 'nested' / 'brand-new'):
            with self.subTest(requested=requested.name), \
                    mock.patch.dict(os.environ, {'ROCA_DATA_HOME': str(requested)}, clear=True), \
                    mock.patch.object(entry.sys, 'argv',
                        ['StockAndSleeve.exe', '--initialize-new-pilot-profile']), \
                    mock.patch.object(Path, 'mkdir') as mkdir:
                self.assertEqual(entry.main(), 1)
                mkdir.assert_not_called()
        self.provision.initialize_new_pilot.assert_not_called()
        self.api.acquire_startup.assert_not_called()
        self.assertFalse((self.profile / 'nested').exists())

    def test_fresh_initializer_sibling_keeps_original_sole_argument_positive(self):
        (self.profile / 'native-install.json').write_bytes(b'old-sibling-marker')
        requested = self.profile.parent / 'legitimate-fresh-tag'
        with mock.patch.dict(os.environ, {'ROCA_DATA_HOME': str(requested)}, clear=True), \
                mock.patch.object(entry.sys, 'argv',
                    ['StockAndSleeve.exe', '--initialize-new-pilot-profile']):
            self.assertEqual(entry.main(), 0)
        self.provision.initialize_new_pilot.assert_called_once_with()
        self.assertFalse(requested.exists())  # Only mocked genuine provisioner was called.
        self.api.classify_startup.assert_not_called()
        self.api.acquire_startup.assert_not_called()

    def test_admitted_worker_guard_failure_has_fixed_guidance_exit_one_and_original_descriptor_close(self):
        class NativeFailure(RuntimeError):
            pass
        error = NativeFailure('NU_ADMISSION PRIVATE/path/token')
        self.api.NativeUpdateError = NativeFailure
        self.api.safe_message = mock.Mock(return_value='Workspace startup could not be confirmed. Use its installed shortcut.')
        self.api.verify_admission_capability = mock.Mock(side_effect=error)
        core = SimpleNamespace(launch_desktop_station=mock.Mock())
        with mock.patch.object(entry.sys, 'argv', ['StockAndSleeve.exe']), \
                mock.patch.object(entry, '_prepare_native_startup',
                                  return_value=(None, self.capability)), \
                mock.patch.object(entry, 'RotatingFileHandler') as log, \
                mock.patch.object(Path, 'mkdir') as mkdir, \
                mock.patch.dict(sys.modules, {'roca_to_square': core}):
            self.assertEqual(entry.main(), 1)
        self.api.safe_message.assert_called_once_with(error)
        entry.message.assert_called_once_with(
            'Workspace startup could not be confirmed. Use its installed shortcut.', error=True)
        self.assertNotIn('NU_', entry.message.call_args.args[0])
        self.assertNotIn('PRIVATE', entry.message.call_args.args[0])
        self.assertNotIn('token', entry.message.call_args.args[0])
        self.capability.close.assert_called_once_with()
        self.api.begin_admission.assert_not_called()
        log.assert_not_called()
        mkdir.assert_not_called()
        core.launch_desktop_station.assert_not_called()
        # A cleanup exception must not turn a successful worker into either
        # a success-shaped return or a windowless traceback.
        entry.message.reset_mock()
        self.capability.close.reset_mock()
        self.capability.close.side_effect = RuntimeError('PRIVATE cleanup detail')
        with mock.patch.object(entry.sys, 'argv', ['StockAndSleeve.exe']), \
                mock.patch.object(entry, '_prepare_native_startup',
                                  return_value=(None, self.capability)), \
                mock.patch.object(entry, '_main_admitted', return_value=0):
            self.assertEqual(entry.main(), 1)
        self.capability.close.assert_called_once_with()
        self.assertNotIn('PRIVATE', entry.message.call_args.args[0])
        self.assertNotIn('cleanup', entry.message.call_args.args[0])
        self.assertTrue(entry.message.call_args.kwargs['error'])

    def test_managed_selfcheck_close_failure_keeps_primary_adverse_and_uses_fixed_guidance(self):
        for primary_adverse in (False, True):
            with self.subTest(primary_adverse=primary_adverse):
                self.events.clear()
                self.capability.close.reset_mock()
                entry.message.reset_mock()
                def close():
                    self.events.append('close')
                    raise RuntimeError('PRIVATE cleanup path/token')
                def readiness():
                    self.events.append('readiness')
                    if primary_adverse:
                        raise RuntimeError('Readiness is not available.')
                    return {'ready': True}
                self.capability.close.side_effect = close
                self.diagnostics.readiness.side_effect = readiness
                with mock.patch.object(entry.sys, 'argv', ['StockAndSleeve.exe', '--self-check']), \
                        mock.patch.object(entry.sys, 'stdout', io.StringIO()), \
                        mock.patch.object(entry, '_prepare_native_startup') as normal_start, \
                        mock.patch.object(entry, '_main_admitted') as core_worker, \
                        mock.patch.object(entry, 'RotatingFileHandler') as log, \
                        mock.patch.object(Path, 'mkdir') as mkdir:
                    self.assertEqual(entry.main(), 1)
                self.assertEqual(self.events, ['classify', 'acquire', 'classify', 'readiness', 'close'])
                self.capability.close.assert_called_once_with()
                self.api.begin_admission.assert_not_called()
                self.api.publisher_enabled.assert_not_called()
                normal_start.assert_not_called()
                core_worker.assert_not_called()
                log.assert_not_called()
                mkdir.assert_not_called()
                self.assertEqual(entry.message.call_args,
                    mock.call('Stock & Sleeve could not open this workspace safely. Keep its saved files '
                              'unchanged and use its installed shortcut or recovery window.', error=True))
                rendered = ' '.join(call.args[0] for call in entry.message.call_args_list)
                self.assertNotIn('PRIVATE', rendered)
                self.assertNotIn('cleanup', rendered)
                self.assertNotIn('token', rendered)
                self.assertEqual(entry.message.call_count, 2 if primary_adverse else 1)
                if primary_adverse:
                    self.assertEqual(entry.message.call_args_list[0],
                        mock.call('Stock & Sleeve could not verify this pilot.\n\nReadiness is not available.',
                                  error=True))
if __name__ == '__main__':
    unittest.main()
