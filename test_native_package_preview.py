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


class NativeUpdatePackageContractTests(unittest.TestCase):
    """Inert ZIP/descriptor data only; no executable or publisher signing key."""
    setUp = NativePackageTests.setUp
    rewrite_metadata = NativePackageTests.rewrite_metadata
    build = NativePackageTests.build
    altered = NativePackageTests.altered

    def _gate_aware_source(self):
        for name in ('station_native_update.py', 'roca_to_square.py'):
            (self.source / name).write_text('# fictional gated source, never executed\n', encoding='utf-8')
        # Structural PE fixture only. It has no code sections and is never run.
        image = bytearray(128)
        image[:2] = b'MZ'
        image[60:64] = (64).to_bytes(4, 'little')
        image[64:68] = b'PE\x00\x00'
        image[68:70] = (0x8664).to_bytes(2, 'little')
        image[88:90] = (0x20b).to_bytes(2, 'little')
        (self.program / 'StockAndSleeve.exe').write_bytes(image)
        self.rewrite_metadata()

    def _unsigned(self, archive):
        import time
        now = int(time.time())
        return package.native_update_descriptor_payload(archive,
            release_id='0123456789abcdef0123456789abcdef', sequence=1,
            channel='private-pilot', not_before=now - 60, expires_at=now + 3600)

    def test_unsigned_descriptor_binds_finished_archive_and_does_not_change_it(self):
        self._gate_aware_source()
        self.build()
        before = self.output.read_bytes()
        raw = self._unsigned(self.output)
        value = json.loads(raw)
        self.assertEqual(value['format'], 'stock-and-sleeve:native-update-release:v1')
        self.assertEqual(value['product'], 'StockAndSleeve')
        self.assertEqual(value['platform'], 'windows-amd64')
        self.assertEqual(value['migration'], 'none')
        self.assertEqual(value['archive_sha256'], hashlib.sha256(before).hexdigest())
        self.assertEqual(value['archive_bytes'], len(before))
        self.assertEqual(value['build_id'], self.metadata['build_id'])
        with zipfile.ZipFile(self.output) as archive:
            self.assertEqual(value['package_sha256'],
                             hashlib.sha256(archive.read('package.json')).hexdigest())
            self.assertEqual(value['program_manifest_sha256'],
                             hashlib.sha256(archive.read('ProgramSHA256.json')).hexdigest())
        self.assertNotIn('signature_b64', value)
        self.assertNotIn('key_id', value)
        self.assertEqual(self.output.read_bytes(), before)
        self.assertFalse((self.root / 'active-release.json').exists())

    def test_default_disabled_verification_cannot_install_or_accept_an_unsigned_descriptor(self):
        import station_native_update as native_update
        self.assertFalse(native_update.publisher_enabled())
        self._gate_aware_source()
        self.build()
        descriptor = self.root / 'unsigned-descriptor.json'
        descriptor.write_bytes(self._unsigned(self.output))
        archive_before, descriptor_before = self.output.read_bytes(), descriptor.read_bytes()
        with patch.object(native_update, 'perform_update') as install, \
                patch.object(native_update, 'recover_update') as recover, \
                self.assertRaises(package.PackageError):
            package.verify_native_update_bundle(self.output, descriptor)
        install.assert_not_called()
        recover.assert_not_called()
        self.assertEqual(self.output.read_bytes(), archive_before)
        self.assertEqual(descriptor.read_bytes(), descriptor_before)
        self.assertFalse((self.root / 'active-release.json').exists())

    def test_unsigned_emission_refuses_changed_program_bytes_and_probe_only_build(self):
        self._gate_aware_source()
        self.build()
        before = self.output.read_bytes()
        changed = self.altered({'StockAndSleeve/StockAndSleeve.exe':
                                b'changed inert bytes, never executed'})
        with self.assertRaises(package.PackageError):
            self._unsigned(changed)
        self.assertEqual(self.output.read_bytes(), before)
        (self.source / 'station_native_update.py').unlink()
        self.rewrite_metadata()
        self.output = self.root / 'probe-only.zip'
        self.build()  # A valid old native package remains a valid fresh-install package.
        old_before = self.output.read_bytes()
        with self.assertRaises(package.PackageError):
            self._unsigned(self.output)
        self.assertEqual(self.output.read_bytes(), old_before)
        self.assertFalse((self.root / 'active-release.json').exists())


if __name__ == '__main__':
    unittest.main()
