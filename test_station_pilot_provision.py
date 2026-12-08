"""New pilot provisioning contracts. These are not frozen/GUI acceptance."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

import roca_to_square as core
import station_desktop
import station_pilot_provision as provisioning
from station_cloud import CloudClient, CompactJSONSession
from station_paths import StationPaths
from station_service import StationService
import test_package_preview as fixtures


def prepare_profile_fixture(case, parent):
    parent.mkdir(parents=True, exist_ok=True)
    case.resources = parent / 'resources'
    case.resources.mkdir()
    case.home = parent / 'new-profile'
    case.build_id = 'a' * 64
    (case.resources / 'desktop_build.json').write_text(json.dumps({
        'format_version': 1, 'channel': 'private-pilot', 'build_id': case.build_id}), encoding='utf-8')
    (case.resources / 'roca_edition.json').write_text('{"edition":"standard"}', encoding='utf-8')
    case.paths = StationPaths(case.resources, case.home, True)
    for item in (
        patch.object(sys, 'frozen', True, create=True),
        patch.dict(os.environ, {'ROCA_DATA_HOME': str(case.home)}),
        patch.object(provisioning, 'resolve_paths', return_value=case.paths),
        patch.object(core, 'SETTINGS_FILE', str(case.home / 'roca_settings.json')),
        patch.object(core, 'DATA_DIR', str(case.home)),
        patch.object(core, 'APP_DIR', str(case.resources)),
    ):
        item.start()
        case.addCleanup(item.stop)


def saved_bytes(root):
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob('*') if p.is_file()}


class NewPilotProfileTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='ss-new-pilot-')
        self.addCleanup(self.temporary.cleanup)
        prepare_profile_fixture(self, Path(self.temporary.name))

    def test_genuine_protocol_is_ready_before_consumers_and_restart_keeps_owner(self):
        original_install = CloudClient.install_auth_protocol
        with patch.object(CloudClient, 'install_auth_protocol', side_effect=original_install) as install, \
             patch.object(CompactJSONSession, 'request', side_effect=AssertionError('Provider forbidden')) as network, \
             patch.object(core, 'HTTPServer') as server, patch.object(core, 'open_station_browser') as browser:
            report = provisioning.initialize_new_pilot()
            install.assert_called_once()
            self.assertIs(install.call_args.kwargs['quiescent'], True)
            expected = (json.dumps(report, sort_keys=True, separators=(',', ':'),
                                   ensure_ascii=True, allow_nan=False) + '\n').encode('ascii')
            self.assertEqual((self.home / provisioning.REPORT_NAME).read_bytes(), expected)
            self.assertLessEqual(len(expected), 4096)
            self.assertEqual(report['build_id'], self.build_id)
            self.assertEqual(report['requested_profile_sha256'],
                             hashlib.sha256(str(self.home).encode('utf-8')).hexdigest())
            self.assertEqual(set(report), {'format','version','build_id','requested_profile_sha256',
                'protocol_epoch','auth_state','auth_phase','auth_generation','profile_mode',
                'store_bound','session_present'})
            restarted = StationService(core)  # Genuine default path, no provisioning flag.
            try:
                context, marker = restarted.cloud.auth_context(), restarted.profile.auth_protocol()
                self.assertEqual(marker['state'], 'READY')
                self.assertEqual(context['installationId'], marker['installation_id'])
                self.assertEqual(context['phase'], 'SIGNED_OUT')
                self.assertEqual(context['generation'], 0)
                self.assertIsNone(context['sessionId'])
                self.assertIs(context['settled'], True)
                self.assertFalse(restarted.profile.safe_snapshot()['storeBound'])
                self.assertEqual(restarted.profile.safe_snapshot()['profileMode'], 'hosted')
                self.assertEqual(install.call_count, 1, 'Normal restart must not reinstall protocol')
                self.assertIsNone(restarted.watcher)
                self.assertIsNone(restarted.pricing.worker)
                encrypted = (self.home / 'station_data' / 'cloud.session').read_bytes()
                self.assertNotIn(b'"protocol_epoch"', encrypted)
                self.assertTrue(encrypted.startswith(b'DP1' if os.name == 'nt' else b'FN1'))
            finally:
                restarted.cloud.transport.close()
            network.assert_not_called(); server.assert_not_called(); browser.assert_not_called()

    def test_preexisting_empty_profile_is_refused_without_service_or_writes(self):
        self.home.mkdir()
        with patch('station_service.StationService') as service:
            with self.assertRaisesRegex(provisioning.PilotProvisioningError, 'NEW_PROFILE_REQUIRED'):
                provisioning.initialize_new_pilot()
            service.assert_not_called()
        self.assertEqual(list(self.home.iterdir()), [])

    def test_preexisting_file_is_refused_without_altering_its_bytes(self):
        original = b'owned existing non-directory'
        self.home.write_bytes(original)
        with patch('station_service.StationService') as service:
            with self.assertRaisesRegex(provisioning.PilotProvisioningError, 'NEW_PROFILE_REQUIRED'):
                provisioning.initialize_new_pilot()
            service.assert_not_called()
        self.assertEqual(self.home.read_bytes(), original)

    def test_preexisting_legacy_and_unknown_cloud_bytes_are_unchanged(self):
        self.home.mkdir()
        (self.home / 'roca_settings.json').write_bytes(b'{"squareToken":"owned-fictional-legacy"}')
        root = self.home / 'station_data'; root.mkdir()
        (root / 'cloud.session').write_bytes(b'owned-unknown-session')
        (root / 'credit-journal.bin').write_bytes(b'owned-credit-bytes')
        before = saved_bytes(self.home)
        with patch('station_service.StationService') as service:
            with self.assertRaisesRegex(provisioning.PilotProvisioningError, 'NEW_PROFILE_REQUIRED'):
                provisioning.initialize_new_pilot()
            service.assert_not_called()
        self.assertEqual(saved_bytes(self.home), before)

    def test_initialization_failure_preserves_partial_profile_and_refuses_retry(self):
        with patch.object(CloudClient, 'install_auth_protocol',
                          side_effect=RuntimeError('OWNED_INSTALL_FAILURE')) as install:
            with self.assertRaisesRegex(RuntimeError, 'OWNED_INSTALL_FAILURE'):
                provisioning.initialize_new_pilot()
            self.assertEqual(install.call_count, 1)
            self.assertTrue(self.home.is_dir())
            self.assertFalse((self.home / provisioning.REPORT_NAME).exists())
            before = saved_bytes(self.home)
            with self.assertRaisesRegex(provisioning.PilotProvisioningError, 'NEW_PROFILE_REQUIRED'):
                provisioning.initialize_new_pilot()
            self.assertEqual(install.call_count, 1)
            self.assertEqual(saved_bytes(self.home), before)

    def test_completion_write_failure_keeps_ready_profile_without_success(self):
        original_open = os.open
        def owned_failure(path, *args, **kwargs):
            if Path(path).name == provisioning.REPORT_NAME:
                raise OSError('OWNED_REPORT_FAILURE')
            return original_open(path, *args, **kwargs)
        with patch.object(os, 'open', side_effect=owned_failure):
            with self.assertRaisesRegex(OSError, 'OWNED_REPORT_FAILURE'):
                provisioning.initialize_new_pilot()
        self.assertTrue(self.home.is_dir())
        self.assertFalse((self.home / provisioning.REPORT_NAME).exists())
        restarted = StationService(core)
        try:
            self.assertEqual(restarted.profile.auth_protocol()['state'], 'READY')
            self.assertEqual(restarted.cloud.auth_context()['phase'], 'SIGNED_OUT')
        finally:
            restarted.cloud.transport.close()
        with self.assertRaisesRegex(provisioning.PilotProvisioningError, 'NEW_PROFILE_REQUIRED'):
            provisioning.initialize_new_pilot()

    def test_nonpackaged_or_missing_explicit_profile_cannot_create_data(self):
        with patch.object(sys, 'frozen', False):
            with self.assertRaisesRegex(provisioning.PilotProvisioningError, 'PACKAGED_PILOT_REQUIRED'):
                provisioning.initialize_new_pilot()
        with patch.dict(os.environ, {'ROCA_DATA_HOME': ''}):
            with self.assertRaisesRegex(provisioning.PilotProvisioningError, 'EXPLICIT_NEW_PROFILE_REQUIRED'):
                provisioning.initialize_new_pilot()
        self.assertFalse(self.home.exists())

    def test_bad_build_metadata_is_rejected_before_creation(self):
        (self.resources / 'desktop_build.json').write_text('{"channel":"unsupported"}', encoding='utf-8')
        with self.assertRaisesRegex(RuntimeError, 'build record'):
            provisioning.initialize_new_pilot()
        self.assertFalse(self.home.exists())

    def test_profile_inside_program_is_rejected_before_initialization(self):
        with patch.object(sys, 'executable', str(self.home.parent / 'StockAndSleeve.exe')):
            with self.assertRaisesRegex(provisioning.PilotProvisioningError, 'PROFILE_OUTSIDE_PROGRAM_REQUIRED'):
                provisioning.initialize_new_pilot()
        self.assertFalse(self.home.exists())

    def test_cli_initializer_is_noninteractive_and_rejects_mixed_actions(self):
        with patch.object(sys, 'argv', ['StockAndSleeve.exe','--initialize-new-pilot-profile']), \
             patch.object(provisioning, 'initialize_new_pilot', side_effect=RuntimeError('OWNED_FAILURE')) as initialize, \
             patch.object(station_desktop, 'message') as dialog:
            self.assertEqual(station_desktop.main(), 1)
            initialize.assert_called_once(); dialog.assert_not_called()
        with patch.object(sys, 'argv', ['StockAndSleeve.exe','--initialize-new-pilot-profile','--stop']), \
             patch.object(provisioning, 'initialize_new_pilot') as initialize, \
             patch.object(station_desktop, 'message') as dialog:
            self.assertEqual(station_desktop.main(), 2)
            initialize.assert_not_called(); dialog.assert_not_called()


@unittest.skipUnless(os.name == 'nt' and shutil.which('powershell.exe'), 'Windows installer protocol')
class PilotInstallerProvisioningTests(unittest.TestCase):
    setUp = fixtures.PackageTests.setUp
    metadata = fixtures.PackageTests.metadata
    build = fixtures.PackageTests.build
    extracted = fixtures.PackageTests.extracted

    def install_call(self, extracted):
        literal = fixtures.WindowsInstallerTests.literal
        return ('Install-SharedPilot -PackageRoot ' + literal(extracted)
                + ' -ProgramBase ' + literal(self.root / 'installed')
                + ' -ProfileBase ' + literal(self.root / 'profiles')
                + ' -ShortcutFolders @(' + literal(self.root / 'desktop') + ')')

    def failure_summary(self):
        literal = fixtures.WindowsInstallerTests.literal
        return (r'''
@{rejected=$rejected;calls=$script:FixtureBootstrapCalls;
partial=(Test-Path -LiteralPath $script:FixtureAttemptedProfile);
launchers=@(Get-ChildItem -LiteralPath ''' + literal(self.root / 'installed') + r''' -Recurse -Filter '*.vbs' -ErrorAction SilentlyContinue).Count;
links=@(Get-ChildItem -LiteralPath ''' + literal(self.root / 'desktop') + r''' -Filter '*.lnk' -ErrorAction SilentlyContinue).Count;
receipts=@(Get-ChildItem -LiteralPath ''' + literal(self.root / 'profiles') + r''' -Recurse -Filter 'pilot-install.json' -ErrorAction SilentlyContinue).Count} | ConvertTo-Json
''')

    def assert_no_publication(self, result):
        self.assertTrue(result['rejected']); self.assertEqual(result['calls'], 1)
        self.assertTrue(result['partial']); self.assertEqual(result['launchers'], 0)
        self.assertEqual(result['links'], 0); self.assertEqual(result['receipts'], 0)

    def test_bootstrap_failure_cannot_publish_launchers_or_install_receipt(self):
        body = r'''$script:FixtureBootstrapCalls=0
function Invoke-PilotProfileProvisioning([string]$Program,[string]$Profile) {
 $script:FixtureBootstrapCalls+=1
 $script:FixtureAttemptedProfile=$Profile
 [IO.Directory]::CreateDirectory($Profile) | Out-Null
 [IO.File]::WriteAllText((Join-Path $Profile 'owned-partial.txt'),'owned')
 throw 'OWNED_BOOTSTRAP_FAILURE'
}
$rejected=$false
try { $null=''' + self.install_call(self.extracted()) + r''' }
catch { $rejected=$_.Exception.Message -eq 'OWNED_BOOTSTRAP_FAILURE' }
''' + self.failure_summary()
        result = json.loads(fixtures.WindowsInstallerTests.powershell(self, body).stdout)
        self.assert_no_publication(result)

    def test_wrong_profile_completion_cannot_publish_launchers_or_receipt(self):
        body = fixtures.WindowsInstallerTests.provisioning_fixture_stub() + r'''
$script:OriginalFixtureProvision=(Get-Command -Name Invoke-PilotProfileProvisioning -CommandType Function).ScriptBlock
function Invoke-PilotProfileProvisioning([string]$Program,[string]$Profile) {
 & $script:OriginalFixtureProvision -Program $Program -Profile $Profile
 $path=Join-Path $Profile 'pilot-provision.json'
 $raw=[IO.File]::ReadAllText($path)
 $actual=($raw | ConvertFrom-Json).requested_profile_sha256
 $wrong=('0'*64)
 if($actual -ceq $wrong){$wrong=('1'*64)}
 [IO.File]::WriteAllText($path,$raw.Replace($actual,$wrong),(New-Object Text.UTF8Encoding($false)))
}
$rejected=$false
try { $null=''' + self.install_call(self.extracted()) + r''' }
catch { $rejected=$_.Exception.Message -eq 'New-profile completion does not match this pilot and profile.' }
''' + self.failure_summary()
        result = json.loads(fixtures.WindowsInstallerTests.powershell(self, body).stdout)
        self.assert_no_publication(result)

    def test_genuine_ready_report_matches_actual_installer_validator(self):
        prepare_profile_fixture(self, self.root / 'genuine')
        report = provisioning.initialize_new_pilot()
        literal = fixtures.WindowsInstallerTests.literal
        body = ('Assert-PilotProfileProvisioning -Profile ' + literal(self.home)
                + ' -BuildId ' + literal(report['build_id']) + ' | ConvertTo-Json')
        result = fixtures.WindowsInstallerTests.powershell(self, body)
        self.assertIs(json.loads(result.stdout), True)


if __name__ == '__main__':
    unittest.main()
