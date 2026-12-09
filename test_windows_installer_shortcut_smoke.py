"""Pure installer-proof guard cases. No installer, WSH, COM or OS dispatch.

Source-only candidate: import and tests require their later managed test scope.
These synthetic records do not establish actual installation or shortcut use.
"""
import copy
import json
import unittest
from pathlib import PureWindowsPath

from tools import windows_installer_shortcut_smoke as installed


class InstallerShortcutGuardTests(unittest.TestCase):
    def fixture(self):
        folders = {
            'localAppData': r'C:\Users\Fictional\AppData\Local',
            'desktop': r'C:\Users\Fictional\Desktop',
            'programs': r'C:\Users\Fictional\AppData\Roaming\Microsoft\Windows\Start Menu\Programs',
            'windows': r'C:\Windows',
        }
        tag = '2.6.0-' + 'a' * 12
        destination = PureWindowsPath(folders['localAppData']) / 'Programs' / 'StockAndSleevePilot' / tag
        program = destination / 'StockAndSleeve' / 'StockAndSleeve.exe'
        record = {
            'schema': 1, 'kind': 'shared-pilot', 'tag': tag,
            'version': '2.6.0', 'build_id': 'b' * 64,
            'program': str(program),
            'profile': str(PureWindowsPath(folders['localAppData']) / 'StockAndSleeve' / 'Pilots' / tag),
            'port': 8877,
            'start': str(destination / 'Start Pilot.vbs'),
            'stop': str(destination / 'Stop Pilot.vbs'),
            'shortcuts': [str(PureWindowsPath(folders[folder]) / name)
                          for folder in ('desktop', 'programs') for name in installed.SLOT_NAMES],
        }
        rows = []
        for index, path in enumerate(record['shortcuts']):
            rows.append({
                'path': path,
                'target': str(PureWindowsPath(folders['windows']) / 'System32' / 'wscript.exe'),
                'arguments': '"' + record['start' if index % 2 == 0 else 'stop'] + '"',
                'workingDirectory': str(destination),
                'icon': str(program.parent / '_internal' / 'assets' / 'stock-and-sleeve.ico') + ',0',
                'description': 'Stock & Sleeve isolated shared pilot - ' + tag,
                'appUserModelIdSupported': False, 'appUserModelId': None,
            })
        return folders, record, rows

    def test_package_rejects_traversal_aliases_devices_and_namespace_substitution(self):
        names = sorted(installed.EXTRA_FILES) + ['StockAndSleeve/StockAndSleeve.exe']
        installed.validate_member_names(names)
        for bad in ('../elsewhere.exe', 'StockAndSleeve/../elsewhere.exe',
                    '/StockAndSleeve/StockAndSleeve.exe', r'StockAndSleeve\alias.exe',
                    'StockAndSleeve/CON.txt', 'StockAndSleeve/file:stream',
                    'StockAndSleeve/alias. ', 'OtherProgram/program.exe'):
            with self.subTest(bad_name=bad):
                with self.assertRaises(installed.InstallerShortcutError):
                    installed.validate_member_names(names + [bad])
        with self.assertRaises(installed.InstallerShortcutError):
            installed.validate_member_names(names + ['stockandsleeve/stockandsleeve.EXE'])
        with self.assertRaises(installed.InstallerShortcutError):
            installed.validate_member_names([name for name in names if name != 'package.json'])

    def test_install_record_requires_exact_actual_folder_binding_and_typed_new_namespace(self):
        folders, record, _ = self.fixture()
        self.assertIs(installed.validate_install_record(record, folders, 'b' * 64), record)
        changes = (
            {'schema': True}, {'port': True}, {'port': 8765}, {'port': 8876},
            {'build_id': 'c' * 64}, {'tag': '2.6.0-' + 'A' * 12},
            {'profile': r'C:\Temporary\redirected-profile'},
            {'program': r'C:\Temporary\substituted.exe'},
            {'start': record['stop']}, {'private_extra': 'not-an-allowed-field'},
        )
        for change in changes:
            with self.subTest(changed_fields=tuple(change)):
                with self.assertRaises(installed.InstallerShortcutError):
                    installed.validate_install_record(dict(record, **change), folders, 'b' * 64)
        with self.assertRaises(installed.InstallerShortcutError):
            installed.validate_install_record(record, folders, 'b' * 64, expected_tag='2.6.0-' + 'c' * 12)
        wrong_folders = dict(folders, desktop=r'C:\Temporary\fake-desktop')
        with self.assertRaises(installed.InstallerShortcutError):
            installed.validate_install_record(record, wrong_folders, 'b' * 64)

    def test_four_links_require_original_targets_arguments_icons_and_exact_owned_slots(self):
        folders, record, rows = self.fixture()
        self.assertTrue(installed.validate_link_rows(rows, record, folders))
        supported = copy.deepcopy(rows)
        for row in supported:
            row['appUserModelIdSupported'] = True
            row['appUserModelId'] = ''
        self.assertTrue(installed.validate_link_rows(supported, record, folders))
        for field, value in (
                ('path', r'C:\Temporary\wrong.lnk'),
                ('target', r'C:\Windows\System32\cmd.exe'),
                ('arguments', '"' + record['stop'] + '"'),
                ('workingDirectory', r'C:\Temporary'),
                ('icon', record['program'] + ',0'),
                ('description', 'Different product'),
                ('appUserModelIdSupported', 1),
                ('appUserModelId', 'unreviewed.application.identity')):
            bad = copy.deepcopy(rows)
            bad[0][field] = value
            with self.subTest(changed_field=field):
                with self.assertRaises(installed.InstallerShortcutError):
                    installed.validate_link_rows(bad, record, folders)
        for bad in (rows[:3], rows + [rows[0]], [rows[0]] * 4):
            with self.assertRaises(installed.InstallerShortcutError):
                installed.validate_link_rows(bad, record, folders)

    def test_launcher_retains_private_profile_and_stop_intent_without_quote_injection(self):
        _, record, _ = self.fixture()
        expected_lines = [
            'Set s=CreateObject("WScript.Shell")',
            's.Environment("Process")("ROCA_DATA_HOME")="' + record['profile'] + '"',
            's.Environment("Process")("ROCA_STATION_PORT")="8877"',
            's.Run Chr(34) & "' + record['program'] + '" & Chr(34) & "", 0, False',
        ]
        expected = b'\xff\xfe' + ('\r\n'.join(expected_lines) + '\r\n').encode('utf-16-le')
        self.assertEqual(installed.launcher_bytes(record['program'], record['profile'], 8877), expected)
        stopped = installed.launcher_bytes(record['program'], record['profile'], 8877, True).decode('utf-16')
        self.assertIn('& " --stop", 0, False', stopped)
        self.assertIn('ROCA_DATA_HOME', stopped)
        for program, profile, port in (
                (record['program'] + '" & attacker', record['profile'], 8877),
                (record['program'], record['profile'] + '\nInjected', 8877),
                (record['program'], record['profile'], True),
                (record['program'], record['profile'], 65536)):
            with self.assertRaises(installed.InstallerShortcutError):
                installed.launcher_bytes(program, profile, port)

    def test_diagnostic_projects_fixed_classes_without_private_error_text(self):
        poison = r'FICTIONAL_PRIVATE C:\never-export\profile ?token=secret'
        result = installed.diagnostic('INSTALLER', ValueError(poison))
        self.assertEqual(result, {'last_entered_stage': 'INSTALLER',
                                 'exception_class': 'ValueError',
                                 'raw_exception_or_private_value_exported': False})
        spoof = type('ValueError', (Exception,), {})(poison)
        self.assertEqual(installed.diagnostic('INSTALLER', spoof)['exception_class'], 'OtherException')
        self.assertNotIn(poison, json.dumps(result))
        self.assertNotIn('never-export', json.dumps(installed.diagnostic('INSTALLER', spoof)))
        with self.assertRaises(installed.InstallerShortcutError):
            installed.diagnostic('INSTALLER ' + poison, ValueError(poison))


if __name__ == '__main__':
    unittest.main()
