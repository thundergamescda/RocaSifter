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


if __name__ == '__main__':
    unittest.main()
