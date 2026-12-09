"""Browser-path/argv contract tests; no Chrome or app process is started."""
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import station_browser as browser


class DedicatedBrowserProfileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='fictional-browser-profile-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.data = self.root / 'store-profile'
        self.program = self.root / 'program'
        self.resources = self.program / '_internal'
        self.local = self.root / 'Local App Data'
        for path in (self.data, self.resources, self.local):
            path.mkdir(parents=True)
        self.options = {'environ': {'LOCALAPPDATA': str(self.local)}, 'system': 'Windows'}

    def plan(self, data=None, **changes):
        options = dict(self.options, **changes)
        return browser.browser_profile_plan(data or self.data, self.resources, self.program, **options)

    def prepare(self, data=None, **changes):
        options = dict(self.options, **changes)
        return browser.prepare_browser_data(data or self.data, self.resources, self.program, **options)

    def test_fresh_profile_gets_external_owned_namespace_and_reuses_only_its_marker(self):
        plan = self.plan()
        self.assertFalse(plan.owner_directory.exists())
        path = self.prepare()
        self.assertEqual(path, plan.data_directory)
        self.assertFalse(path.exists())  # Chrome, not this helper, creates its contents.
        marker = plan.owner_directory / 'owner.json'
        before = marker.read_bytes()
        self.assertEqual(self.prepare(), path)
        self.assertEqual(marker.read_bytes(), before)
        self.assertNotIn(self.data, path.parents)
        self.assertNotIn(self.program, path.parents)
        self.assertFalse((self.local / 'Google').exists())
        # Inert file suffixes exercise Windows path/fd metadata, not a browser
        # or executable fixture. These files are never started.
        for suffix in ('.txt', '.exe'):
            control = self.root / ('inert-owner-reader' + suffix)
            control.write_bytes(b'owned-inert-reader-fixture')
            self.assertEqual(browser._read_owner(control), b'owned-inert-reader-fixture')

    def test_distinct_app_profiles_have_distinct_browser_data_without_protocol_changes(self):
        protocol = self.data / 'station_data'
        protocol.mkdir()
        policy = protocol / 'profile-policy.json'
        policy.write_bytes(b'fictional-existing-policy-not-read-by-browser-helper')
        second = self.root / 'another-store-profile'
        second.mkdir()
        first_path, second_path = self.prepare(), self.prepare(second)
        self.assertNotEqual(first_path, second_path)
        self.assertEqual(policy.read_bytes(), b'fictional-existing-policy-not-read-by-browser-helper')
        self.assertEqual(list(protocol.iterdir()), [policy])

    def test_storage_inside_program_or_data_is_refused_before_any_namespace_creation(self):
        for anchor in (self.program, self.resources, self.data):
            with self.subTest(anchor_name=anchor.name):
                with self.assertRaises(browser.BrowserProfileError):
                    self.prepare(environ={'LOCALAPPDATA': str(anchor)})
                self.assertFalse((anchor / 'StockAndSleeve').exists())

    def test_existing_unknown_or_foreign_owner_is_not_adopted_or_rewritten(self):
        plan = self.plan()
        plan.owner_directory.mkdir(parents=True)
        with self.assertRaises(browser.BrowserProfileError):
            self.prepare()
        marker = plan.owner_directory / 'owner.json'
        marker.write_bytes(b'foreign-owner-fixture')
        before = marker.read_bytes()
        with self.assertRaises(browser.BrowserProfileError):
            self.prepare()
        self.assertEqual(marker.read_bytes(), before)
        self.assertFalse(plan.data_directory.exists())

    def test_lexical_parent_and_leaf_reparse_metadata_are_refused(self):
        for info in (SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_file_attributes=0x400),
                     SimpleNamespace(st_mode=stat.S_IFLNK | 0o700, st_file_attributes=0)):
            with self.subTest(mode=info.st_mode):
                with patch.object(Path, 'lstat', return_value=info):
                    with self.assertRaises(browser.BrowserProfileError):
                        browser._normal_directory(self.data)
        for raw in ('relative-profile', ' ' + str(self.data), str(self.data / '..' / 'other')):
            with self.subTest(raw=raw):
                with self.assertRaises(browser.BrowserProfileError):
                    browser._lexical(raw)

    def test_lexical_profile_must_resolve_to_the_current_application_data_home(self):
        other = self.root / 'different-profile'
        other.mkdir()
        with self.assertRaises(browser.BrowserProfileError):
            self.prepare(lexical_data_home=str(other))
        self.assertFalse((self.local / 'StockAndSleeve').exists())

    def test_command_has_one_explicit_profile_and_ordinary_security_preserving_flags(self):
        directory = self.prepare()
        executable = self.root / 'Installed Chrome' / 'chrome.exe'
        command = browser.browser_command(executable, 'http://127.0.0.1:8877', directory)
        self.assertEqual(command, [str(executable), '--user-data-dir=' + str(directory),
            '--no-first-run', '--no-default-browser-check', '--disable-sync',
            '--disable-background-mode', '--app=http://127.0.0.1:8877', '--window-size=1150,820'])
        self.assertEqual(sum(value.startswith('--user-data-dir=') for value in command), 1)
        for forbidden in ('--no-sandbox', '--disable-web-security', '--headless',
                          '--disable-background-networking', '--remote-debugging-port'):
            self.assertFalse(any(value.startswith(forbidden) for value in command))

    def test_only_exact_root_loopback_app_urls_can_become_browser_arguments(self):
        directory = self.plan().data_directory
        for url in ('https://127.0.0.1:8877', 'http://localhost:8877',
                    'http://user@127.0.0.1:8877', 'http://127.0.0.1:8877/other',
                    'http://127.0.0.1:8877?token=fictional', 'http://127.0.0.1:8877/#fragment',
                    '\nhttp://127.0.0.1:8877', 'http://127.0.0.1:08877', ''):
            with self.subTest(url_kind=url.split(':', 1)[0]):
                with self.assertRaises(browser.BrowserProfileError):
                    browser.browser_command('fictional-chrome', url, directory)


    def test_first_existing_chrome_launch_failure_never_executes_a_later_image(self):
        first, second = self.root / 'first-inert-candidate.txt', self.root / 'second-inert-candidate.txt'
        first.write_bytes(b'first-inert-source-fixture')
        second.write_bytes(b'second-inert-source-fixture')
        url = 'http://127.0.0.1:8877'
        # Both paths really exist; Popen is replaced before either could run.
        # This tests candidate-control flow, not an executable/browser success.
        with (patch.object(browser, '_chrome_candidates', return_value=[str(first), str(second)]),
              patch.object(browser.platform, 'system', return_value='Windows'),
              patch.dict(os.environ, {'LOCALAPPDATA': str(self.local)}),
              patch.object(browser.subprocess, 'Popen', side_effect=OSError('owned first-launch fault')) as started):
            result = browser.open_station_browser(url, data_home=self.data,
                resources_directory=self.resources, program_directory=self.program,
                lexical_data_home=str(self.data))
        self.assertFalse(result)
        started.assert_called_once_with(browser.browser_command(first, url, self.plan().data_directory))
        self.assertEqual(first.read_bytes(), b'first-inert-source-fixture')
        self.assertEqual(second.read_bytes(), b'second-inert-source-fixture')


    def test_managed_browser_uses_creation_time_owner_factory_without_any_popen(self):
        from unittest.mock import Mock
        first, second = self.root / 'first-contained.txt', self.root / 'second-contained.txt'
        first.write_bytes(b'first-inert')
        second.write_bytes(b'second-inert')
        directory = self.plan().data_directory
        owner = SimpleNamespace(launch=Mock(return_value=object()))
        with patch.object(browser, '_chrome_candidates', return_value=[str(first), str(second)]), \
                patch.object(browser, 'prepare_browser_data', return_value=directory), \
                patch.object(browser.subprocess, 'Popen',
                             side_effect=AssertionError('NO_UNCONTAINED_POPEN')) as started:
            self.assertTrue(browser.open_station_browser('http://127.0.0.1:8877',
                data_home=self.data, resources_directory=self.resources,
                program_directory=self.program, _native_launch_observer=owner))
        owner.launch.assert_called_once_with(
            browser.browser_command(first, 'http://127.0.0.1:8877', directory))
        started.assert_not_called()

    def test_managed_creation_fault_never_falls_back_retries_or_reports_no_effect(self):
        from unittest.mock import Mock
        first, second = self.root / 'first-native-fault.txt', self.root / 'second-native-fault.txt'
        first.write_bytes(b'first-inert')
        second.write_bytes(b'second-inert')
        directory = self.plan().data_directory
        for fault in (RuntimeError('NU_BROWSER_PARTIAL'), OSError('native creation fault')):
            owner = SimpleNamespace(launch=Mock(side_effect=fault))
            with self.subTest(fault=type(fault).__name__), \
                    patch.object(browser, '_chrome_candidates', return_value=[str(first), str(second)]), \
                    patch.object(browser, 'prepare_browser_data', return_value=directory), \
                    patch.object(browser.subprocess, 'Popen') as started:
                with self.assertRaises(type(fault)):
                    browser.open_station_browser('http://127.0.0.1:8877',
                        data_home=self.data, resources_directory=self.resources,
                        program_directory=self.program, _native_launch_observer=owner)
            owner.launch.assert_called_once_with(
                browser.browser_command(first, 'http://127.0.0.1:8877', directory))
            started.assert_not_called()

    def test_invalid_url_is_rejected_before_managed_factory_profile_or_popen(self):
        from unittest.mock import Mock
        owner = SimpleNamespace(launch=Mock())
        with patch.object(browser, 'prepare_browser_data') as prepare, \
                patch.object(browser.subprocess, 'Popen') as started:
            with self.assertRaises(browser.BrowserProfileError):
                browser.open_station_browser('https://unrelated.invalid/workspace',
                    data_home=self.data, resources_directory=self.resources,
                    program_directory=self.program, _native_launch_observer=owner)
        owner.launch.assert_not_called()
        prepare.assert_not_called()
        started.assert_not_called()

if __name__ == '__main__':
    unittest.main()
