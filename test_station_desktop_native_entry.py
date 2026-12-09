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
                st_size=len(raw), st_mtime_ns=4, st_ctime_ns=5, st_file_attributes=0)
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


if __name__ == '__main__':
    unittest.main()
