"""Pure fictional native-package tests. Never run an executable or install."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from tools import build_desktop
from tools import package_preview as package


class NativePackageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / 'source'
        self.source.mkdir()
        for name in sorted(package.NATIVE_SOURCE_FILES):
            (self.source / name).write_text('# fictional source, never executed\n', encoding='utf-8')
        self.program = self.root / 'program'
        (self.program / '_internal/assets').mkdir(parents=True)
        (self.program / 'StockAndSleeve.exe').write_bytes(b'fictional executable: never run')
        (self.program / '_internal/assets/stock-and-sleeve.ico').write_bytes(b'fictional icon')
        self.output = self.root / 'native.zip'
        self.rewrite_metadata()

    def rewrite_metadata(self, *, capability=True):
        inputs = package.build_input_hashes(self.source)
        build_id = hashlib.sha256(json.dumps(inputs, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        self.metadata = {'format_version': 1, 'channel': 'private-pilot',
                         'build_id': build_id, 'input_sha256': inputs}
        if capability:
            self.metadata['native_installer_protocol'] = package.NATIVE_PROTOCOL
        (self.program / '_internal/desktop_build.json').write_text(json.dumps(self.metadata), encoding='utf-8')

    def build(self, **kwargs):
        return package.package_preview(self.program, self.output, source_root=self.source,
                                       installer_kind='native', **kwargs)

    def altered(self, changes):
        target = self.root / ('altered-' + str(len(list(self.root.glob('altered-*.zip')))) + '.zip')
        with zipfile.ZipFile(self.output) as original, zipfile.ZipFile(target, 'x') as altered:
            for name in original.namelist():
                altered.writestr(name, changes.pop(name, original.read(name)))
            for name, content in changes.items():
                altered.writestr(name, content)
        return target

    def test_native_archive_contains_direct_entry_marker_and_no_script_launcher(self):
        result = self.build()
        self.assertEqual(package.verify_archive(self.output)['program_files'], 3)
        self.assertEqual(result['build_id'], self.metadata['build_id'])
        with zipfile.ZipFile(self.output) as archive:
            self.assertFalse(any(name.lower().endswith(('.cmd', '.ps1', '.vbs', '.bat'))
                                 for name in archive.namelist()))
            metadata = json.loads(archive.read('package.json'))
            self.assertEqual((metadata['schema'], metadata['kind']), (2, 'shared-native'))
            marker = json.loads(archive.read('NativeInstall.json'))
            self.assertEqual(marker, package.native_install_marker(
                result['build_id'], archive.read('ProgramSHA256.json')))
            instructions = archive.read('READ ME FIRST.txt').decode('utf-8')
            self.assertIn('double-click StockAndSleeve.exe', instructions)
            self.assertIn('Not now', instructions)
            self.assertIn('does not update, move, merge or delete', instructions)
            self.assertIn('do not disable', instructions)
            self.assertIn('under development', instructions)

    def test_legacy_function_default_preserves_explicit_previous_package(self):
        package.package_preview(self.program, self.output, source_root=self.source)
        with zipfile.ZipFile(self.output) as archive:
            self.assertIn('Install Shared Pilot.ps1', archive.namelist())
            self.assertIn('Install Shared Pilot.cmd', archive.namelist())
            self.assertNotIn('NativeInstall.json', archive.namelist())
        self.assertEqual(package.verify_archive(self.output)['program_files'], 3)

    def test_native_package_requires_compiled_capability(self):
        self.rewrite_metadata(capability=False)
        with self.assertRaisesRegex(package.PackageError, 'Rebuild the native installer'):
            self.build()
        self.assertFalse(self.output.exists())

    def test_native_package_requires_all_three_native_source_inputs(self):
        (self.source / 'station_windows_shell.py').unlink()
        self.rewrite_metadata()
        with self.assertRaisesRegex(package.PackageError, 'complete reviewed sources'):
            self.build()
        self.assertFalse(self.output.exists())

    def test_marker_changes_and_additional_fields_are_rejected(self):
        self.build()
        with zipfile.ZipFile(self.output) as archive:
            original = json.loads(archive.read('NativeInstall.json'))
        for key, value in (('build_id', '0' * 64),
                           ('program_manifest_sha256', '0' * 64),
                           ('record_schema', 1), ('record_schema', 2.0), ('launcher_kind', 'script'),
                           ('extra', 'unreviewed')):
            with self.subTest(key=key):
                marker = dict(original)
                marker[key] = value
                target = self.altered({'NativeInstall.json': json.dumps(marker)})
                with self.assertRaises(package.PackageError):
                    package.verify_archive(target)

    def test_native_archive_rejects_even_an_inert_added_script(self):
        self.build()
        target = self.altered({'Install Shared Pilot.ps1': '# inert fixture, never execute'})
        with self.assertRaisesRegex(package.PackageError, 'Unexpected or missing'):
            package.verify_archive(target)

    def test_flavor_schema_and_types_cannot_alias_legacy_or_native(self):
        self.build()
        with zipfile.ZipFile(self.output) as archive:
            original = json.loads(archive.read('package.json'))
        for schema, kind in ((True, 'shared-native'), (1, 'shared-native'),
                             (2, 'shared-pilot'), (3, 'shared-native')):
            with self.subTest(schema=schema, kind=kind):
                value = dict(original, schema=schema, kind=kind)
                target = self.altered({'package.json': json.dumps(value)})
                with self.assertRaises(package.PackageError):
                    package.verify_archive(target)

    def test_compiler_explicitly_collects_both_native_modules_and_stays_windowed(self):
        command = build_desktop.build_command()
        self.assertIn('--windowed', command)
        self.assertNotIn('--console', command)
        modules = [command[index + 1] for index, value in enumerate(command)
                   if value == '--hidden-import']
        self.assertEqual(modules.count('station_installer'), 1)
        self.assertEqual(modules.count('station_windows_shell'), 1)

    def test_cli_defaults_to_native_without_invoking_packaging_or_a_process(self):
        args = ['package_preview', '--program-directory', 'fictional', '--output', 'fictional.zip']
        with patch.object(sys, 'argv', args), patch.object(package, 'package_preview', return_value={}) as invoke, \
                patch('builtins.print'):
            package.main()
        self.assertEqual(invoke.call_count, 1)
        self.assertEqual(invoke.call_args.kwargs['installer_kind'], 'native')


if __name__ == '__main__':
    unittest.main()
