"""Pure installer contract/fault tests. No real installer/GUI/COM/process is run."""
import copy
import hashlib
import json
from pathlib import PureWindowsPath
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import station_installer as installer


def encoded(value):
    return json.dumps(value, ensure_ascii=True, separators=(',', ':')).encode('ascii')


def package():
    return {'schema': 1, 'kind': 'shared-pilot', 'version': '2.6.0', 'build_id': 'a' * 64}


def manifest():
    return {'StockAndSleeve.exe': '1' * 64, '_internal/desktop_build.json': '2' * 64,
            '_internal/assets/stock-and-sleeve.ico': '3' * 64}


def marker(meta, raw):
    return {'format': installer.ENTRY_FORMAT, 'entry_mode': 'prompt-on-verified-distribution',
        'build_id': meta['build_id'], 'program_manifest_sha256': hashlib.sha256(raw).hexdigest(),
        'record_schema': 2, 'launcher_kind': 'direct-exe-v2'}


def record():
    transaction = '0123456789abcdef0123456789abcdef'
    tag = '2.6.0-' + transaction[:12]
    return {'schema': 2, 'launcher_kind': 'direct-exe-v2', 'transaction_id': transaction,
        'tag': tag, 'workspace_label': 'Fictional & Shop', 'version': '2.6.0',
        'build_id': 'a' * 64, 'program': 'C:\\Users\\Fictional\\AppData\\Local\\Programs\\StockAndSleeve\\' + tag + '\\StockAndSleeve\\StockAndSleeve.exe',
        'profile': 'C:\\Users\\Fictional\\AppData\\Local\\StockAndSleeve\\Profiles\\' + tag,
        'port': 24567, 'package_metadata_sha256': 'b' * 64, 'program_manifest_sha256': 'c' * 64,
        'shortcuts': [{'location': location, 'mode': mode,
            'path': 'C:\\Fictional\\' + location + '\\' + mode + '.lnk'}
            for location in ('desktop', 'programs') for mode in ('start', 'stop')]}


class FakePath:
    def __init__(self, name, *, exists=True, parents=()):
        self.name, self.present, self.parents = name, exists, parents
        self.unlinked = self.removed = False
        self.parent = self

    def exists(self):
        return self.present

    def __str__(self):
        return self.name

    def __truediv__(self, name):
        return FakePath(self.name + '/' + str(name))

    def unlink(self):
        self.unlinked, self.present = True, False

    def rmdir(self):
        self.removed, self.present = True, False


class InstallerPureContractTests(unittest.TestCase):
    def test_native_marker_requires_exact_package_and_manifest_without_boolean_schema(self):
        meta, raw = package(), encoded(manifest())
        good = marker(meta, raw)
        self.assertEqual(installer._entry(encoded(good), meta, raw), good)
        for key, value in (('build_id', 'f' * 64), ('program_manifest_sha256', 'f' * 64),
                           ('record_schema', True), ('record_schema', 1), ('launcher_kind', 'vbs-v1')):
            wrong = dict(good, **{key: value})
            with self.subTest(key=key, value=value), self.assertRaises(installer.InstallerError):
                installer._entry(encoded(wrong), meta, raw)
        with self.assertRaises(installer.InstallerError):
            installer._entry(encoded(dict(good, ignored='extra')), meta, raw)

    def test_duplicate_and_nonfinite_metadata_never_select_a_distribution(self):
        for raw in (b'{"schema":1,"schema":2}', b'{"value":NaN}', b'\xef\xbb\xbf{}', b'[]'):
            with self.subTest(raw=raw), self.assertRaises(installer.InstallerError):
                installer._object(raw)

    def test_only_two_explicit_package_profiles_are_supported(self):
        for schema, kind in ((1, 'shared-pilot'), (2, 'shared-native')):
            value = dict(package(), schema=schema, kind=kind)
            self.assertEqual(installer._package(encoded(value)), value)
        for value in (dict(package(), schema=True), dict(package(), schema=3),
                      dict(package(), kind='future-kind'), dict(package(), kind=[]),
                      dict(package(), store='not-an-installer-default')):
            with self.subTest(value=value), self.assertRaises(installer.InstallerError):
                installer._package(encoded(value))

    def test_manifest_retains_exact_case_and_rejects_aliases_customer_data_and_devices(self):
        self.assertEqual(installer._manifest(encoded(manifest())), manifest())
        for name in ('stockandsleeve.EXE', '../escape.exe', 'C:/escape.exe',
                     '_internal/cloud.session', '_internal/customers.csv', '_internal/CON.txt',
                     '_internal/data.json', '_internal/file:stream', '_internal/odd. /file',
                     '_internal/extra.pem'):
            bad = dict(manifest(), **{name: '4' * 64})
            with self.subTest(name=name), self.assertRaises(installer.InstallerError):
                installer._manifest(encoded(bad))

    def test_completion_contract_is_exact_ascii_bound_to_requested_profile(self):
        profile = PureWindowsPath('C:/Fictional/Profiles/Unicode Å shop')
        raw = installer._completion_bytes(profile, 'a' * 64)
        value = json.loads(raw)
        self.assertTrue(raw.endswith(b'\n')); self.assertTrue(raw.isascii())
        self.assertEqual(value['requested_profile_sha256'], hashlib.sha256(str(profile).encode('utf-8')).hexdigest())
        self.assertEqual(value['auth_state'], 'READY')
        self.assertIs(value['session_present'], False)
        self.assertIs(value['store_bound'], False)
        self.assertNotEqual(raw, installer._completion_bytes(PureWindowsPath('C:/Fictional/Profiles/other'), 'a' * 64))
        self.assertNotEqual(raw, installer._completion_bytes(profile, 'b' * 64))

    def test_record_v2_is_closed_and_legacy_vbs_records_are_not_reinterpreted(self):
        good = record()
        self.assertEqual(installer._record_shape(copy.deepcopy(good)), good)
        for bad in (dict(good, schema=1), dict(good, launcher_kind='vbs-v1'),
                    dict(good, start='Start Pilot.vbs'), dict(good, port=True),
                    dict(good, port=8765), dict(good, tag='another-install'),
                    dict(good, auth_state='READY')):
            with self.subTest(bad=bad), self.assertRaises(installer.InstallerError):
                installer._record_shape(bad)

    def test_record_has_four_distinct_locations_modes_and_no_duplicate_link(self):
        good = record()
        duplicate_pair = copy.deepcopy(good)
        duplicate_pair['shortcuts'][1]['mode'] = 'start'
        duplicate_path = copy.deepcopy(good)
        duplicate_path['shortcuts'][1]['path'] = duplicate_path['shortcuts'][0]['path']
        short = dict(good, shortcuts=good['shortcuts'][:3])
        for bad in (duplicate_pair, duplicate_path, short):
            with self.subTest(bad=bad), self.assertRaises(installer.InstallerError):
                installer._record_shape(bad)

    def test_launch_environment_has_only_profile_and_port_without_auth_fabrication(self):
        valid = installer.ValidatedInstall(PureWindowsPath('C:/Fictional/native-install.json'),
            PureWindowsPath('C:/Fictional/StockAndSleeve.exe'), PureWindowsPath('C:/Fictional/Profile'),
            24567, 'a' * 64, '2.6.0-0123456789ab', 'Fictional')
        self.assertEqual(valid.environment, {'ROCA_DATA_HOME': 'C:\\Fictional\\Profile', 'ROCA_STATION_PORT': '24567'})

    def test_child_facts_need_original_typed_wait_zero_and_no_timeout(self):
        good = {'started': True, 'pid': 1234, 'waited': True, 'returncode': 0,
                'timed_out': False, 'terminated': False}
        self.assertTrue(installer._child_fact_valid(good, completed=True))
        for key, value in (('returncode', False), ('returncode', 1), ('waited', False),
                           ('pid', True), ('pid', None), ('timed_out', True), ('started', 1)):
            bad = dict(good, **{key: value})
            with self.subTest(key=key, value=value):
                self.assertFalse(installer._child_fact_valid(bad, completed=True))
        self.assertFalse(installer._child_fact_valid(dict(good, invented='extra'), completed=True))

    def test_rollback_unlinks_only_owned_unchanged_files_and_keeps_unknowns(self):
        owned, changed, unknown = FakePath('owned'), FakePath('changed'), FakePath('unknown')
        ledger = installer._OwnedFiles()
        ledger.files = [[owned, (7, 8), 'a' * 64], [changed, (7, 9), 'b' * 64], [unknown, (7, 8), None]]
        with patch.object(installer, '_normal', return_value=SimpleNamespace(st_dev=7, st_ino=8)), \
                patch.object(installer, '_hash_file', return_value=('a' * 64, 12)):
            retained = ledger.rollback()
        self.assertTrue(owned.unlinked)
        self.assertFalse(changed.unlinked); self.assertFalse(unknown.unlinked)
        self.assertEqual(retained, 2)

    def test_rollback_does_not_remove_a_preserved_profile_or_its_parent(self):
        parent = FakePath('Profiles')
        profile = FakePath('new-profile', parents=(parent,))
        disposable = FakePath('new-program')
        ledger = installer._OwnedFiles()
        ledger.dirs = [(parent, (7, 8)), (disposable, (7, 8))]
        with patch.object(installer, '_normal', return_value=SimpleNamespace(st_dev=7, st_ino=8)):
            self.assertEqual(ledger.rollback(protected=(profile,)), 0)
        self.assertFalse(parent.removed); self.assertTrue(disposable.removed)

    def test_publish_never_renames_over_an_existing_destination(self):
        target = FakePath('existing', exists=True)
        with patch.object(installer.os, 'name', 'nt'), patch.object(installer.os, 'rename') as rename:
            with self.assertRaises(installer.InstallerError):
                installer._OwnedFiles().publish(FakePath('staged'), target)
        rename.assert_not_called(); self.assertFalse(target.unlinked)

    def test_child_environment_drops_tokens_python_and_parent_profile(self):
        folders = SimpleNamespace(profile=PureWindowsPath('C:/Users/Fictional'),
            local_app_data=PureWindowsPath('C:/Users/Fictional/AppData/Local'),
            roaming_app_data=PureWindowsPath('C:/Users/Fictional/AppData/Roaming'),
            desktop=PureWindowsPath('C:/Users/Fictional/OneDrive/Desktop'),
            programs=PureWindowsPath('C:/Users/Fictional/AppData/Roaming/Microsoft/Windows/Start Menu/Programs'))
        with patch.dict(installer.os.environ, {'SystemRoot': 'C:\\Windows',
                'SQUARE_ACCESS_TOKEN': 'fictional-not-forwarded', 'PYTHONPATH': 'untrusted',
                'ROCA_DATA_HOME': 'old-parent-profile'}, clear=True), \
                patch.object(installer, '_absolute', side_effect=PureWindowsPath), \
                patch.object(installer, '_ancestors'), patch.object(installer, '_normal'):
            env = installer._child_environment(folders, PureWindowsPath('C:/New/Profile'), PureWindowsPath('C:/Owned/Temp'))
        self.assertEqual(env['ROCA_DATA_HOME'], 'C:\\New\\Profile')
        self.assertNotIn('SQUARE_ACCESS_TOKEN', env); self.assertNotIn('PYTHONPATH', env)
        self.assertNotIn('ROCA_STATION_PORT', env)
        self.assertEqual(env['PATH'], 'C:\\Windows\\System32;C:\\Windows')

    def test_initializer_uses_only_installed_exe_and_exact_ack_after_original_wait(self):
        profile = FakePath('C:\\New\\Profile', exists=False)
        transaction = installer.InstallTransaction.__new__(installer.InstallTransaction)
        transaction.profile = profile
        transaction.program = PureWindowsPath('C:/Owned/StockAndSleeve/StockAndSleeve.exe')
        transaction.program_root = transaction.program.parent
        transaction.folders = object()
        transaction.bundle = SimpleNamespace(build_id='a' * 64)
        transaction.child = {'started': False, 'pid': None, 'waited': False,
                             'returncode': None, 'timed_out': False, 'terminated': False}
        transaction.child_may_live = False
        events = []
        def original_wait(*, timeout):
            events.append('original-wait')
            return 0
        process = SimpleNamespace(pid=2222, returncode=0, wait=Mock(side_effect=original_wait), terminate=Mock())
        ack = installer._completion_bytes(profile, transaction.bundle.build_id)
        def original_start(*args, **kwargs):
            events.append('installed-exe-start')
            return process
        def read_ack(*args):
            events.append('closed-ack-read')
            return ack
        with patch.object(installer, '_child_environment', return_value={'ROCA_DATA_HOME': 'C:\\New\\Profile'}), \
                patch.object(installer.subprocess, 'CREATE_NO_WINDOW', 0x08000000, create=True), \
                patch.object(installer.subprocess, 'Popen', side_effect=original_start) as popen, \
                patch.object(installer, '_read', side_effect=read_ack), patch.object(installer, '_normal'):
            transaction._initialize(PureWindowsPath('C:/Owned/Temp'))
        args, options = popen.call_args
        self.assertEqual(args[0], [str(transaction.program), '--initialize-new-pilot-profile'])
        self.assertIs(options['shell'], False); self.assertIs(options['close_fds'], True)
        self.assertEqual(options['env'], {'ROCA_DATA_HOME': 'C:\\New\\Profile'})
        process.wait.assert_called_once_with(timeout=120); process.terminate.assert_not_called()
        self.assertEqual(events, ['installed-exe-start', 'original-wait', 'closed-ack-read'])
        self.assertTrue(installer._child_fact_valid(transaction.child, completed=True))

    def test_initializer_nonzero_boolean_ack_and_timeout_never_complete(self):
        for branch, waits, expected in (
                ('nonzero', [1], 'INSTALL_INITIALIZER_FAILED'),
                ('boolean', [False], 'INSTALL_INITIALIZER_FAILED'),
                ('bad_ack', [0], 'INSTALL_INITIALIZER_ACK_INVALID'),
                ('timeout', [installer.subprocess.TimeoutExpired('owned-exe', 120), -15], 'INSTALL_INITIALIZER_TIMEOUT')):
            with self.subTest(branch=branch):
                tx = installer.InstallTransaction.__new__(installer.InstallTransaction)
                tx.profile = FakePath('C:\\New\\Profile', exists=False)
                tx.program = PureWindowsPath('C:/Owned/StockAndSleeve/StockAndSleeve.exe')
                tx.program_root, tx.folders = tx.program.parent, object()
                tx.bundle = SimpleNamespace(build_id='a' * 64)
                tx.child = {'started': False, 'pid': None, 'waited': False,
                    'returncode': None, 'timed_out': False, 'terminated': False}
                tx.child_may_live = False
                process = SimpleNamespace(pid=2222, returncode=waits[-1], wait=Mock(side_effect=waits), terminate=Mock())
                with patch.object(installer, '_child_environment', return_value={}), \
                        patch.object(installer.subprocess, 'CREATE_NO_WINDOW', 0x08000000, create=True), \
                        patch.object(installer.subprocess, 'Popen', return_value=process), \
                        patch.object(installer, '_read', return_value=b'{}') as read, \
                        patch.object(installer, '_normal'):
                    with self.assertRaises(installer.InstallerError) as caught:
                        tx._initialize(PureWindowsPath('C:/Owned/Temp'))
                self.assertEqual(caught.exception.code, expected)
                if branch != 'bad_ack':
                    read.assert_not_called()
                # The bad-ACK case retains the real positive original wait;
                # that fact alone must not turn its whole installation PASS.
                self.assertEqual(installer._child_fact_valid(tx.child, completed=True), branch == 'bad_ack')
                if branch == 'timeout':
                    process.terminate.assert_called_once_with()
                    self.assertEqual(process.wait.call_args_list[1].kwargs, {'timeout': 15})

    def test_success_receipt_is_bound_to_exact_record_and_original_initializer(self):
        original = record()
        raw = installer._encoded(original)
        receipt = {'format': 'stock-and-sleeve.native-install-receipt.v1', 'schema': 1,
            'transaction_id': original['transaction_id'], 'successful': True, 'stage': 'COMPLETE',
            'code': None, 'build_id': original['build_id'], 'installation_record_sha256': hashlib.sha256(raw).hexdigest(),
            'initializer': {'started': True, 'pid': 2222, 'waited': True, 'returncode': 0,
                            'timed_out': False, 'terminated': False},
            'rollback': {'attempted': False, 'complete': True, 'retained_owned_entries': 0},
            'profile_path_state': 'normal-directory', 'program_path_state': 'normal-directory', 'update_supported': False}
        self.assertEqual(installer._successful_receipt(encoded(receipt), raw, original), receipt)
        for key, value in (('installation_record_sha256', 'f' * 64), ('successful', False),
                           ('stage', 'COPYING'), ('schema', True), ('update_supported', True)):
            with self.subTest(key=key), self.assertRaises(installer.InstallerError):
                installer._successful_receipt(encoded(dict(receipt, **{key: value})), raw, original)
        wrong = copy.deepcopy(receipt)
        wrong['initializer']['waited'] = False
        with self.assertRaises(installer.InstallerError):
            installer._successful_receipt(encoded(wrong), raw, original)

    def test_new_install_requires_real_consent_and_refuses_update_modes(self):
        for consent in (False, 1, 'yes', None):
            with self.subTest(consent=consent), self.assertRaises(installer.InstallerError) as caught:
                installer.InstallTransaction(None, None, workspace_label='Fictional', consent=consent)
            self.assertEqual(caught.exception.code, 'INSTALL_CONSENT_REQUIRED')
        with self.assertRaises(installer.InstallerError) as caught:
            installer.InstallTransaction(None, None, workspace_label='Fictional', consent=True, mode='update')
        self.assertEqual(caught.exception.code, 'INSTALL_MODE_UNSUPPORTED')

    def test_percent_label_and_known_folders_fail_before_any_installation_effect(self):
        fields = ('profile', 'local_app_data', 'roaming_app_data', 'desktop', 'programs')
        base = {'profile': PureWindowsPath('C:/Users/Fictional'),
            'local_app_data': PureWindowsPath('C:/Users/Fictional/AppData/Local'),
            'roaming_app_data': PureWindowsPath('C:/Users/Fictional/AppData/Roaming'),
            'desktop': PureWindowsPath('C:/Users/Fictional/OneDrive/Desktop'),
            'programs': PureWindowsPath('C:/Users/Fictional/Start Menu/Programs')}
        bundle = installer.VerifiedDistribution(PureWindowsPath('C:/Distribution'),
            PureWindowsPath('C:/Distribution/StockAndSleeve'),
            PureWindowsPath('C:/Distribution/StockAndSleeve/StockAndSleeve.exe'),
            '2.6.0', 'a' * 64, manifest(), b'{}', b'{}', b'{}')
        for field in (None,) + fields:
            values = dict(base)
            label, expected = '100% Cards', 'INSTALL_LABEL_INVALID'
            if field is not None:
                values[field] = values[field] / '100% Folder'
                label, expected = 'Cards', 'INSTALL_PATH_INVALID'
            shell = SimpleNamespace(known_folders=Mock(return_value=SimpleNamespace(**values)),
                                    create_shortcut=Mock(), inspect_shortcut=Mock())
            with self.subTest(field=field), \
                    patch.object(installer, 'validate_distribution', return_value=bundle), \
                    patch.object(installer.InstallTransaction, 'prepare') as prepare, \
                    patch.object(installer.InstallTransaction, 'publish') as publish, \
                    patch.object(installer._OwnedFiles, 'copy') as copy_file, \
                    patch.object(installer.InstallTransaction, '_initialize') as initialize:
                with self.assertRaises(installer.InstallerError) as caught:
                    installer.install_new(bundle.root, running_executable=bundle.executable,
                        workspace_label=label, consent=True, shell=shell)
                self.assertEqual(caught.exception.code, expected)
                prepare.assert_not_called(); publish.assert_not_called()
                copy_file.assert_not_called(); initialize.assert_not_called()
                shell.create_shortcut.assert_not_called(); shell.inspect_shortcut.assert_not_called()
        self.assertEqual(installer._workspace_label('100 Cards'), '100 Cards')
        self.assertEqual(set(installer._folder_paths(SimpleNamespace(**base))), set(fields))

    def test_safe_error_copy_does_not_expose_arbitrary_exception_details(self):
        private = RuntimeError('fictional C:\\Users\\private\\customer-data password=not-forwarded')
        self.assertEqual(installer.safe_message(private), installer.MESSAGES['INSTALL_UNEXPECTED'])
        self.assertNotIn('customer-data', installer.safe_message(private))
        self.assertEqual(installer.safe_message(installer.InstallerError('INSTALL_NOT_COMMITTED')),
                         installer.MESSAGES['INSTALL_NOT_COMMITTED'])


if __name__ == '__main__':
    unittest.main()
