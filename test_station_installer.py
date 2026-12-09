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


class InstallerFileViewContractTests(unittest.TestCase):
    @staticmethod
    def view(**changes):
        import stat
        fields = dict(st_dev=17, st_ino=29, st_mode=stat.S_IFREG | 0o600,
            st_nlink=1, st_size=31, st_mtime_ns=1000, st_ctime_ns=2000,
            st_birthtime_ns=3000, st_file_attributes=0, st_reparse_tag=0)
        fields.update(changes)
        return SimpleNamespace(**fields)

    @staticmethod
    def changed(info, **changes):
        fields = {name: getattr(info, name) for name in (
            'st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size',
            'st_mtime_ns', 'st_ctime_ns', 'st_birthtime_ns',
            'st_file_attributes', 'st_reparse_tag') if hasattr(info, name)}
        fields.update(changes)
        return SimpleNamespace(**fields)

    def test_actual_inert_files_read_hash_and_owned_copy_preserve_bytes(self):
        from pathlib import Path
        import tempfile
        # The .exe is inert fixture text. No process or executable loader is used.
        with tempfile.TemporaryDirectory(prefix='ss-file-views-') as temporary:
            root = Path(temporary)
            for suffix in ('txt', 'exe'):
                with self.subTest(suffix=suffix):
                    raw = b'Fictional inert installer fixture: ' + suffix.encode('ascii') + b'\n'
                    source, target = root / ('source.' + suffix), root / ('copy.' + suffix)
                    source.write_bytes(raw)
                    expected = hashlib.sha256(raw).hexdigest()
                    self.assertEqual(installer._read(source, 4096), raw)
                    self.assertEqual(installer._hash_file(source), (expected, len(raw)))
                    owned = installer._OwnedFiles()
                    owned.copy(source, target, expected)
                    self.assertEqual(source.read_bytes(), raw)
                    self.assertEqual(target.read_bytes(), raw)
                    self.assertEqual(installer._hash_file(target), (expected, len(raw)))
                    self.assertEqual(len(owned.files), 1)
                    self.assertEqual(owned.files[0][0], target)
                    self.assertEqual(owned.files[0][2], expected)
                    self.assertEqual(source.stat().st_nlink, 1)
                    self.assertEqual(target.stat().st_nlink, 1)

    def test_file_view_contract_distinguishes_windows_representation_and_identity_drift(self):
        import stat
        path = self.view(st_mode=stat.S_IFREG | 0o666, st_ctime_ns=7000)
        descriptor = self.view(st_mode=stat.S_IFREG | 0o600, st_ctime_ns=9000)
        # Patch only this pure predicate: no Path, tempfile or OS operation runs
        # while the synthetic platform name is installed.
        with patch.object(installer.os, 'name', 'nt'):
            self.assertTrue(installer._file_views_match(path, descriptor, descriptor, path))
            self.assertTrue(installer._file_views_match(path, descriptor,
                self.changed(descriptor), self.changed(path)))
            changes = {'st_dev': 18, 'st_ino': 30,
                'st_mode': stat.S_IFREG | 0o640, 'st_nlink': 2, 'st_size': 32,
                'st_mtime_ns': 1001, 'st_ctime_ns': 9001}
            for field, value in changes.items():
                with self.subTest(api='descriptor', field=field):
                    self.assertFalse(installer._file_views_match(path, descriptor,
                        self.changed(descriptor, **{field: value}), path))
                with self.subTest(api='path', field=field):
                    self.assertFalse(installer._file_views_match(path, descriptor,
                        descriptor, self.changed(path, **{field: value})))
            for field, value in {'st_dev': 18, 'st_ino': 30, 'st_nlink': 2,
                    'st_size': 32, 'st_mtime_ns': 1001, 'st_birthtime_ns': 3001}.items():
                with self.subTest(common_identity=field):
                    changed_descriptor = self.changed(descriptor, **{field: value})
                    self.assertFalse(installer._file_views_match(path, changed_descriptor,
                        self.changed(changed_descriptor), path))
            for index in range(4):
                for field in ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size',
                        'st_mtime_ns', 'st_ctime_ns', 'st_birthtime_ns'):
                    with self.subTest(missing_view=index, field=field):
                        views = [self.changed(path), self.changed(descriptor),
                            self.changed(descriptor), self.changed(path)]
                        delattr(views[index], field)
                        self.assertFalse(installer._file_views_match(*views))
                with self.subTest(nonregular_view=index):
                    views = [self.changed(path), self.changed(descriptor),
                        self.changed(descriptor), self.changed(path)]
                    views[index].st_mode = stat.S_IFDIR | 0o700
                    self.assertFalse(installer._file_views_match(*views))
                with self.subTest(birth_drift_view=index):
                    views = [self.changed(path), self.changed(descriptor),
                        self.changed(descriptor), self.changed(path)]
                    views[index].st_birthtime_ns += 1
                    self.assertFalse(installer._file_views_match(*views))
            self.assertFalse(installer._file_views_match(*(self.view(st_nlink=2) for _ in range(4))))
        with patch.object(installer.os, 'name', 'posix'):
            self.assertTrue(installer._file_views_match(path, self.changed(path),
                self.changed(path), self.changed(path)))
            self.assertFalse(installer._file_views_match(path, descriptor, descriptor, path))
            for field, value in (('st_mode', stat.S_IFREG | 0o600), ('st_ctime_ns', 9000)):
                with self.subTest(nonwindows_cross_field=field):
                    other = self.changed(path, **{field: value})
                    self.assertFalse(installer._file_views_match(path, other, self.changed(other), path))

    def test_read_hash_and_copy_refuse_changed_or_unsafe_source_views(self):
        from pathlib import Path
        import tempfile

        class ObservedSource:
            def __init__(self, path, unsafe=None):
                self.path, self.unsafe = path, unsafe
                self.opened_fd, self.opens = None, 0

            @property
            def parents(self):
                return self.path.parents

            def lstat(self):
                info = self.path.lstat()
                if self.unsafe == 'hardlink_metadata':
                    return InstallerFileViewContractTests.changed(info, st_nlink=2)
                if self.unsafe == 'reparse_metadata':
                    return InstallerFileViewContractTests.changed(info,
                        st_reparse_tag=0xA0000003, st_file_attributes=0x400)
                return info

            def is_symlink(self):
                return self.path.is_symlink()

            def is_junction(self):
                return getattr(self.path, 'is_junction', lambda: False)()

            def open(self, *args, **kwargs):
                stream = self.path.open(*args, **kwargs)
                self.opened_fd, self.opens = stream.fileno(), self.opens + 1
                return stream

        with tempfile.TemporaryDirectory(prefix='ss-file-view-fault-') as temporary:
            root = Path(temporary)
            source_path = root / 'inert.exe'
            raw = b'Fictional inert bytes; this file is never executed.\n'
            source_path.write_bytes(raw)
            expected = hashlib.sha256(raw).hexdigest()
            real_fstat, real_normal = installer.os.fstat, installer._normal
            for operation in ('read', 'hash', 'copy'):
                for fault in ('descriptor_finished_ctime', 'path_finished_ctime', 'opened_identity'):
                    with self.subTest(operation=operation, fault=fault):
                        observed = ObservedSource(source_path)
                        counters = {'descriptor': 0, 'path': 0}

                        def changed_fstat(fd):
                            info = real_fstat(fd)
                            if fd == observed.opened_fd:
                                counters['descriptor'] += 1
                                if fault == 'descriptor_finished_ctime' and counters['descriptor'] == 2:
                                    return self.changed(info, st_ctime_ns=info.st_ctime_ns + 1)
                                if fault == 'opened_identity' and counters['descriptor'] == 1:
                                    return self.changed(info, st_ino=info.st_ino + 1)
                            return info

                        def changed_normal(path, *, directory=None):
                            info = real_normal(path, directory=directory)
                            if path is observed and directory is False:
                                counters['path'] += 1
                                if fault == 'path_finished_ctime' and counters['path'] == 2:
                                    return self.changed(info, st_ctime_ns=info.st_ctime_ns + 1)
                            return info

                        target = root / (operation + '-' + fault + '.txt')
                        owned = installer._OwnedFiles()
                        with patch.object(installer.os, 'fstat', side_effect=changed_fstat), \
                                patch.object(installer, '_normal', side_effect=changed_normal):
                            with self.assertRaises(installer.InstallerError) as caught:
                                if operation == 'read':
                                    installer._read(observed, 4096)
                                elif operation == 'hash':
                                    installer._hash_file(observed)
                                else:
                                    owned.copy(observed, target, expected)
                        self.assertEqual(caught.exception.code,
                            'INSTALL_COPY_FAILED' if operation == 'copy' else 'INSTALL_PATH_INVALID')
                        self.assertEqual(source_path.read_bytes(), raw)
                        self.assertEqual(observed.opens, 1)
                        if operation == 'copy':
                            self.assertTrue(target.exists())
                            self.assertEqual(len(owned.files), 1)
                            self.assertIsNone(owned.files[0][2])
            for operation in ('read', 'hash', 'copy'):
                for unsafe in ('hardlink_metadata', 'reparse_metadata'):
                    with self.subTest(operation=operation, unsafe=unsafe):
                        observed = ObservedSource(source_path, unsafe)
                        target = root / (operation + '-' + unsafe + '.txt')
                        with self.assertRaises(installer.InstallerError) as caught:
                            if operation == 'read':
                                installer._read(observed, 4096)
                            elif operation == 'hash':
                                installer._hash_file(observed)
                            else:
                                installer._OwnedFiles().copy(observed, target, expected)
                        self.assertEqual(caught.exception.code, 'INSTALL_PATH_INVALID')
                        self.assertEqual(observed.opens, 0)
                        self.assertFalse(target.exists())
                        self.assertEqual(source_path.read_bytes(), raw)
            target = root / 'wrong-hash-copy.txt'
            owned = installer._OwnedFiles()
            with self.assertRaises(installer.InstallerError) as caught:
                owned.copy(source_path, target, '0' * 64)
            self.assertEqual(caught.exception.code, 'INSTALL_COPY_FAILED')
            self.assertEqual(source_path.read_bytes(), raw)
            self.assertEqual(target.read_bytes(), raw)
            self.assertIsNone(owned.files[0][2])


class NativeUpdateOriginContractTests(unittest.TestCase):
    """Read-only origin and fresh publication order, with no native process."""
    @staticmethod
    def _receipt(value, raw):
        return encoded({'format': 'stock-and-sleeve.native-install-receipt.v1', 'schema': 1,
            'transaction_id': value['transaction_id'], 'successful': True, 'stage': 'COMPLETE',
            'code': None, 'build_id': value['build_id'],
            'installation_record_sha256': hashlib.sha256(raw).hexdigest(),
            'initializer': {'started': True, 'pid': 2222, 'waited': True, 'returncode': 0,
                            'timed_out': False, 'terminated': False},
            'rollback': {'attempted': False, 'complete': True, 'retained_owned_entries': 0},
            'profile_path_state': 'normal-directory', 'program_path_state': 'normal-directory',
            'update_supported': False})

    def _origin_fixture(self):
        import contextlib
        import sys
        class WinPath(PureWindowsPath):
            def exists(self):
                return False
        value = record()
        package_raw, manifest_raw = encoded(package()), encoded(manifest())
        value.update(package_metadata_sha256=hashlib.sha256(package_raw).hexdigest(),
                     program_manifest_sha256=hashlib.sha256(manifest_raw).hexdigest())
        raw = encoded(value)
        profile = WinPath(value['profile'])
        program = WinPath(value['program'])
        record_path = profile / installer.RECORD_NAME
        local = WinPath('C:/Users/Fictional/AppData/Local')
        receipt_path = local / 'StockAndSleeve' / 'InstallReceipts' / (value['transaction_id'] + '.json')
        data = {str(record_path): raw, str(receipt_path): self._receipt(value, raw),
                str(program.parent.parent / 'package.json'): package_raw,
                str(program.parent.parent / 'ProgramSHA256.json'): manifest_raw}
        reads = []
        def read(path, limit):
            reads.append(str(path))
            result = data[str(path)]
            if len(result) > limit:
                raise AssertionError('Fixture exceeded production bound')
            return result
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(installer, 'os', SimpleNamespace(name='nt')))
        stack.enter_context(patch.object(installer, 'sys', SimpleNamespace(
            frozen=True, executable='C:/Fictional/new-release/StockAndSleeve.exe')))
        stack.enter_context(patch.object(installer, '_absolute', side_effect=lambda p: WinPath(str(p))))
        stack.enter_context(patch.object(installer, '_read', side_effect=read))
        stack.enter_context(patch.object(installer, '_ancestors'))
        stack.enter_context(patch.object(installer, '_normal'))
        verify = stack.enter_context(patch.object(installer, '_verify_program'))
        writes = stack.enter_context(patch.object(installer, '_OwnedFiles'))
        shell = SimpleNamespace(known_folders=lambda: SimpleNamespace(local_app_data=local,
            desktop=WinPath('C:/Fictional/desktop'), programs=WinPath('C:/Fictional/programs')))
        stack.enter_context(patch.dict(sys.modules, {'station_windows_shell': shell}))
        return SimpleNamespace(value=value, raw=raw, profile=profile, program=program,
            record_path=record_path, receipt_path=receipt_path, data=data, reads=reads,
            verify=verify, writes=writes, path_type=WinPath)

    def test_immutable_origin_uses_original_receipt_and_program_without_current_image_substitution(self):
        fixture = self._origin_fixture()
        before = dict(fixture.data)
        origin = installer.validate_native_origin(fixture.record_path)
        self.assertIs(type(origin), installer.ValidatedOrigin)
        self.assertEqual(origin.record_raw, fixture.raw)
        self.assertEqual(origin.installation.program, fixture.program)
        self.assertEqual(origin.installation.profile, fixture.profile)
        self.assertEqual(origin.record_sha256, hashlib.sha256(fixture.raw).hexdigest())
        self.assertEqual(len(origin.shortcuts), 4)
        with self.assertRaises(TypeError):
            origin.record['profile'] = 'different'
        with self.assertRaises(TypeError):
            origin.shortcuts[0]['path'] = 'different'
        fixture.verify.assert_called_once_with(fixture.program.parent, manifest(), 'a' * 64)
        fixture.writes.assert_not_called()
        self.assertEqual(fixture.data, before)
        bad_receipt = json.loads(fixture.data[str(fixture.receipt_path)])
        bad_receipt['update_supported'] = True
        fixture.data[str(fixture.receipt_path)] = encoded(bad_receipt)
        fixture.verify.reset_mock()
        with self.assertRaises(installer.InstallerError):
            installer.validate_native_origin(fixture.record_path)
        fixture.verify.assert_not_called()
        fixture.writes.assert_not_called()

    def test_selected_record_requires_both_actual_images_and_retains_original_workspace(self):
        import sys
        fixture = self._origin_fixture()
        selected_program = fixture.path_type('C:/Users/Fictional/AppData/Local/Programs/'
            'StockAndSleeve/u-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/StockAndSleeve/StockAndSleeve.exe')
        selected = installer.ValidatedInstall(fixture.record_path, selected_program,
            fixture.profile, fixture.value['port'], 'd' * 64, fixture.value['tag'],
            fixture.value['workspace_label'])
        class UpdateError(RuntimeError):
            pass
        module = SimpleNamespace(NativeUpdateError=UpdateError,
            classify_startup=Mock(return_value=object()),
            selected_installation=Mock(return_value=selected))
        with patch.dict(sys.modules, {'station_native_update': module}):
            with patch.object(installer, 'sys', SimpleNamespace(frozen=True, executable=str(selected_program))):
                self.assertIs(installer.validate_installed_record(
                    fixture.record_path, selected_program), selected)
            for requested, actual in ((fixture.program, selected_program),
                                      (selected_program, fixture.program),
                                      (fixture.program, fixture.program)):
                with self.subTest(requested=str(requested), actual=str(actual)), \
                        patch.object(installer, 'sys', SimpleNamespace(frozen=True, executable=str(actual))), \
                        self.assertRaises(installer.InstallerError) as caught:
                    installer.validate_installed_record(fixture.record_path, requested)
                self.assertEqual(caught.exception.code, 'INSTALL_RECORD_INVALID')
            module.classify_startup.side_effect = UpdateError('owned-fixture')
            with patch.object(installer, 'sys', SimpleNamespace(frozen=True, executable=str(selected_program))), \
                    self.assertRaises(installer.InstallerError) as caught:
                installer.validate_installed_record(fixture.record_path, selected_program)
            self.assertEqual(caught.exception.code, 'INSTALL_RECORD_INVALID')
        self.assertEqual(selected.profile, fixture.profile)
        self.assertEqual(selected.port, fixture.value['port'])
        self.assertEqual(selected.record_path, fixture.record_path)
        fixture.writes.assert_not_called()

    def test_fresh_gate_provisioning_precedes_original_success_commit_and_fault_keeps_it_unpublished(self):
        import sys
        fixture = self._origin_fixture()
        events, staged = [], {}
        fixture.data.pop(str(fixture.receipt_path))  # Fresh success is not yet published.
        class Ledger:
            def write(self, path, raw):
                self_path = str(path)
                if self_path in staged:
                    raise FileExistsError(self_path)
                staged[self_path] = raw
                events.append('receipt-staged')
            def publish(self, source, destination):
                if str(destination) in staged:
                    raise FileExistsError(str(destination))
                staged[str(destination)] = staged.pop(str(source))
                events.append('receipt-published')
        def transaction():
            result = object.__new__(installer.InstallTransaction)
            result.txid = fixture.value['transaction_id']
            result.stage = 'COMPLETE'
            result.bundle = SimpleNamespace(build_id=fixture.value['build_id'])
            result.profile = fixture.profile
            result.version_root = fixture.program.parent.parent
            result.receipt_path = fixture.receipt_path
            result.record_raw = fixture.raw
            result.commit_published = False
            result.child = {'started': True, 'pid': 2222, 'waited': True,
                            'returncode': 0, 'timed_out': False, 'terminated': False}
            return result
        rollback = {'attempted': False, 'complete': True, 'retained_owned_entries': 0}
        tx = transaction()
        def provision(original, record_raw, receipt_raw):
            self.assertIs(original, tx)
            self.assertEqual(record_raw, fixture.raw)
            self.assertEqual(installer._successful_receipt(
                receipt_raw, fixture.raw, fixture.value)['update_supported'], False)
            self.assertFalse(tx.commit_published)
            self.assertNotIn(str(tx.receipt_path), staged)
            events.append('gate-provisioned')
        module = SimpleNamespace(_provision_fresh=Mock(side_effect=provision))
        with patch.dict(sys.modules, {'station_native_update': module}), \
                patch.object(installer, '_OwnedFiles', return_value=Ledger()), \
                patch.object(installer, '_presence', return_value='normal-directory'), \
                patch.object(installer, '_read', side_effect=lambda p, limit: staged[str(p)]):
            tx._receipt(True, None, rollback)
        self.assertEqual(events, ['receipt-staged', 'gate-provisioned', 'receipt-published'])
        self.assertTrue(tx.commit_published)
        self.assertEqual(fixture.data[str(fixture.record_path)], fixture.raw)
        events.clear()
        staged.clear()
        tx = transaction()
        module._provision_fresh = Mock(side_effect=RuntimeError('owned-fault'))
        with patch.dict(sys.modules, {'station_native_update': module}), \
                patch.object(installer, '_OwnedFiles', return_value=Ledger()), \
                patch.object(installer, '_presence', return_value='normal-directory'), \
                self.assertRaises(RuntimeError):
            tx._receipt(True, None, rollback)
        self.assertEqual(events, ['receipt-staged'])
        self.assertFalse(tx.commit_published)
        self.assertNotIn(str(tx.receipt_path), staged)
        self.assertEqual(fixture.data[str(fixture.record_path)], fixture.raw)


class InstallerNameTextInteroperability(unittest.TestCase):
    def wizard_fixture(self, text):
        import sys
        name = Mock()
        name.get.return_value = text
        status = Mock()
        consent = Mock()
        consent.get.return_value = False
        root = Mock()
        tk = SimpleNamespace(Tk=Mock(return_value=root),
            StringVar=Mock(side_effect=[name, status]),
            BooleanVar=Mock(return_value=consent), TclError=RuntimeError)
        ttk = SimpleNamespace(**{key: Mock() for key in
            ('Frame', 'Label', 'Entry', 'Checkbutton', 'Progressbar', 'Button')})
        tk.ttk = ttk
        return sys, tk, name, consent, ttk.Entry.return_value

    def test_wizard_registers_only_actual_workspace_entry_and_original_stringvar(self):
        sys, tk, name, consent, entry_widget = self.wizard_fixture('My shop')
        mirror = Mock(return_value=None)
        with patch.dict(sys.modules, {'tkinter': tk,
                'station_windows_shell': SimpleNamespace(mirror_installer_workspace_name=mirror)}), \
                patch.object(installer.threading, 'Thread') as worker, \
                patch.object(installer, 'validate_distribution') as verify:
            result = installer.run_install_wizard(PureWindowsPath('C:/fictional/download'),
                running_executable=PureWindowsPath('C:/fictional/download/StockAndSleeve/StockAndSleeve.exe'))
        self.assertEqual(result, 2)
        mirror.assert_called_once_with(entry_widget, name)
        tk.BooleanVar.assert_called_once_with(value=False)
        name.set.assert_not_called()
        consent.set.assert_not_called()
        verify.assert_not_called()  # The real worker target was not executed.
        worker.return_value.start.assert_called_once_with()

    def test_unavailable_name_mirror_preserves_invalid_editable_value_and_original_consent(self):
        for text in ('', 'x' * 513, 'invalid%workspace', 'contains\x00NUL'):
            with self.subTest(text=text):
                sys, tk, name, consent, entry_widget = self.wizard_fixture(text)
                mirror = Mock(return_value=SimpleNamespace(current=False, code='SHELL_OPERATION_FAILED'))
                with patch.dict(sys.modules, {'tkinter': tk,
                        'station_windows_shell': SimpleNamespace(mirror_installer_workspace_name=mirror)}), \
                        patch.object(installer.threading, 'Thread'), \
                        patch.object(installer, 'InstallTransaction') as transaction:
                    self.assertEqual(installer.run_install_wizard(PureWindowsPath('C:/fictional/download'),
                        running_executable=PureWindowsPath('C:/fictional/download/StockAndSleeve/StockAndSleeve.exe')), 2)
                mirror.assert_called_once_with(entry_widget, name)
                name.set.assert_not_called()
                consent.set.assert_not_called()
                transaction.assert_not_called()


if __name__ == '__main__':
    unittest.main()
