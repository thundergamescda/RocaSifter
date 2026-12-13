"""SOURCE ONLY future pure/fault oracles for the QA fixture preparer.

These tests are authored, not executed. Tiny synthetic snapshots exercise the
same file guards without running a builder, compiler, GUI, process or signer.
The exact production selection remains pinned in the helper; mocks below are
test-local and never source, environment, CLI or runtime policy bypasses.
"""
import base64
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import tempfile
import stat
import struct
from types import SimpleNamespace
import unittest
from unittest import mock
import zipfile

from tools import prepare_native_update_fixtures as qa


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'),
        ensure_ascii=True, allow_nan=False) + '\n').encode('ascii')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def blob(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


class FixtureTree:
    """Small positive source snapshot; no target code is imported from it."""
    def __init__(self, root):
        self.root = root
        self.source = root / 'production'
        self.source.mkdir()
        self.original = {
            'roca_to_square.py': b'# before\nAPP_VERSION = "2.6.0"\n# retained\n',
            'station.js': (b"unchanged;version.version!=='2.6.0';"
                b"throw Error('Stop it before opening Stock & Sleeve 2.6.0.');tail;\n"),
            'station_native_update.py': ('# before\n' + qa.EMPTY_POLICY
                + '\n# unchanged module suffix\n').encode(),
            'station_runtime.py': b'# inert service fixture\n',
            'tools/build_desktop.py': b'# inert normal builder pin\n',
            'tools/package_preview.py': b'# inert normal packager pin\n',
            'assets/opaque.bin': bytes(range(128)),
            '.github/workflows/windows31410-build.yml': b'# historical exact workflow\n',
            'tools/windows31410_build_lane.py': b'# historical controller\n',
            'tools/windows_cold_restart_smoke.py': b'# historical cold pin\n',
            'tools/windows_native_installer_smoke.py': b'# historical native pin\n',
        }
        for name, raw in self.original.items():
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        leaves = [{'path': name, 'mode': '100644', 'type': 'blob',
            'sha': blob(raw), 'size': len(raw)} for name, raw in sorted(self.original.items())]
        self.selection = root / 'selection.json'
        self.selection.write_bytes(encoded({'leaves': leaves}))
        self.handoff = root / 'source-handoff.json'
        self.handoff.write_bytes(encoded({'source_only': True}))
        self.request = root / qa.PREPARE_NAME
        self.value = {'format': 'stock-sleeve:qa-only-native-update-prepare:v1',
            'source_root': str(self.source), 'source_selection': str(self.selection),
            'source_selection_sha256': digest(self.selection.read_bytes()),
            'source_handoff': str(self.handoff),
            'source_handoff_sha256': digest(self.handoff.read_bytes()),
            'nonce': 'a1' * 16}
        self.save_request()
        self.services = (SimpleNamespace(build_input_hashes=self.inputs), object(), object())

    def save_request(self):
        self.request.write_bytes(encoded(self.value))
        self.request_sha = digest(self.request.read_bytes())

    def inputs(self, root):
        # Independent small normal-build-input analogue; no target source import.
        return {name: digest((root / name).read_bytes()) for name in sorted(self.original)
            if name in ('roca_to_square.py', 'station.js', 'station_native_update.py',
                'station_runtime.py', 'assets/opaque.bin')}

    def patches(self):
        stack = ExitStack()
        stack.enter_context(mock.patch.object(qa, 'APPROVED_SELECTION_SHA256',
            digest(self.selection.read_bytes())))
        stack.enter_context(mock.patch.object(qa, 'APPROVED_HANDOFF_SHA256',
            digest(self.handoff.read_bytes())))
        stack.enter_context(mock.patch.object(qa, 'SOURCE_LEAVES', len(self.original)))
        stack.enter_context(mock.patch.object(qa, '_services', return_value=self.services))
        return stack

    def prepare(self):
        return qa.prepare_variants(self.request, expected_request_sha256=self.request_sha)

    @property
    def workspace(self):
        return self.root / qa.WORKSPACE

    def assert_original(self, case):
        case.assertEqual({name: (self.source / name).read_bytes()
            for name in self.original}, self.original)



def actual_fixture(workspace):
    """Synthetic byte structure only, explicitly NOT a genuine compiled build."""
    root = workspace / 'variants/A/source'
    root.mkdir(parents=True)
    raws = {'a.py': b'# copied source A\n', 'tools/build_desktop.py': b'# builder\n',
        'tools/package_preview.py': b'# packager\n'}
    for name, raw in raws.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    source_map = {name: qa._entry(raw, '100644') for name, raw in raws.items()}
    inputs = {'a.py': digest(raws['a.py'])}
    build_id = qa._build_identity(inputs)
    entry = {'source': 'variants/A/source', 'version': qa.VERSIONS['A'],
        'source_map': source_map, 'source_snapshot_sha256': digest(encoded(source_map)),
        'build_input_sha256': inputs, 'build_id': build_id,
        'program': 'actual/A/dist/StockAndSleeve',
        'archive': 'actual/A/QA_ONLY_A_NATIVE.zip',
        'actual_receipt': 'actual/A/QA_ONLY_ACTUAL_BUILD.json'}
    prepared = {'variants': {'A': entry}, 'prepare_request_sha256': '7' * 64,
        'nonce': 'a1' * 16}
    program = workspace / entry['program']
    (program / '_internal').mkdir(parents=True)
    image = bytearray(128)
    image[:2], image[60:64], image[64:70] = b'MZ', (64).to_bytes(4, 'little'), b'PE\0\0\x64\x86'
    (program / 'StockAndSleeve.exe').write_bytes(image)
    metadata = {'format_version': 1, 'channel': qa.CHANNEL, 'build_id': build_id,
        'input_sha256': inputs}
    (program / '_internal/desktop_build.json').write_bytes(encoded(metadata))
    files = {name: digest((program / name).read_bytes())
        for name in ('StockAndSleeve.exe', '_internal/desktop_build.json')}
    manifest_raw = encoded(files)
    package_raw = encoded({'schema': 2, 'kind': 'shared-native', 'version': qa.VERSIONS['A'],
        'build_id': build_id})
    archive = workspace / entry['archive']
    def write_archive(package_bytes=package_raw):
        with zipfile.ZipFile(archive, 'w') as bundle:
            bundle.writestr('ProgramSHA256.json', manifest_raw)
            bundle.writestr('package.json', package_bytes)
            for name in files:
                bundle.writestr('StockAndSleeve/' + name, (program / name).read_bytes())
    write_archive()
    runtime = SimpleNamespace(build_input_hashes=lambda _: dict(inputs))
    def unsigned(archive_path, **kwargs):
        with zipfile.ZipFile(archive_path) as bundle:
            pkg = json.loads(bundle.read('package.json'))
            return encoded({'archive_sha256': digest(archive_path.read_bytes()),
                'archive_bytes': archive_path.stat().st_size, 'build_id': pkg['build_id'],
                'version': pkg['version'], 'program_manifest_sha256':
                    digest(bundle.read('ProgramSHA256.json'))})
    native = SimpleNamespace(descriptor_payload_for_archive=unsigned)
    package = SimpleNamespace(program_files=lambda _: {name: program / name for name in files},
        validate_build=lambda *_: (build_id, dict(inputs)), validate_native_build=mock.Mock())
    receipt = {key: None for key in qa.ACTUAL_KEYS}
    receipt.update(format='stock-sleeve:qa-only-actual-native-build:v1', variant='A',
        prepare_request_sha256=prepared['prepare_request_sha256'], prepared_sha256='8' * 64,
        source_snapshot_sha256=entry['source_snapshot_sha256'], version=qa.VERSIONS['A'],
        build_id=build_id, build_input_sha256=inputs,
        program_manifest_sha256=digest(manifest_raw), archive_sha256=digest(archive.read_bytes()),
        executable_sha256=files['StockAndSleeve.exe'],
        builder_source_sha256=source_map['tools/build_desktop.py']['sha256'],
        packager_source_sha256=source_map['tools/package_preview.py']['sha256'],
        source_bookends_equal=True)
    for prefix in ('build', 'package'):
        receipt.update({prefix + '_original_returncode': 0,
            prefix + '_original_wait_completed': True, prefix + '_timed_out': False,
            prefix + '_termination_attempted': False})
    receipt_path = workspace / entry['actual_receipt']
    receipt_path.write_bytes(encoded(receipt))
    return SimpleNamespace(prepared=prepared, entry=entry, program=program, archive=archive,
        package_raw=package_raw, write_archive=write_archive, receipt=receipt,
        receipt_path=receipt_path, runtime=runtime, native=native, package=package,
        call=lambda: qa._actual(workspace, prepared, 'A', digest(receipt_path.read_bytes()),
            '8' * 64, runtime, native, package))


def seal_fixture(workspace):
    workspace.mkdir()
    request = workspace / qa.SEAL_NAME
    request.write_bytes(encoded({'format': 'stock-sleeve:qa-only-native-update-seal:v1',
        'prepared_sha256': 'a' * 64, 'actual_a_receipt_sha256': 'b' * 64,
        'actual_b_receipt_sha256': 'c' * 64, 'not_before': 9000, 'expires_at': 11000}))
    prepared = {'source_map': {}, 'prepare_request_sha256': 'd' * 64, 'nonce': 'a1' * 16}
    actual = {}
    for variant, hashed in (('A', '1'), ('B', '2')):
        actual[variant] = {'variant': variant, 'version': qa.VERSIONS[variant],
            'build_id': hashed * 64, 'executable_sha256': hashed * 64,
            'archive_sha256': hashed * 64, 'payload': {'archive_sha256': hashed * 64}}
    def patches():
        stack = ExitStack()
        stack.enter_context(mock.patch.object(qa.time, 'time', return_value=10000))
        stack.enter_context(mock.patch.object(qa, '_prepared', return_value=(prepared, b'{}')))
        stack.enter_context(mock.patch.object(qa, '_services', return_value=(None, None, None)))
        stack.enter_context(mock.patch.object(qa, '_actual',
            side_effect=lambda _w, _p, variant, *_: actual[variant]))
        stack.enter_context(mock.patch.object(qa, '_descriptors',
            return_value={name: encoded({'fixture': name}) for name in qa.DESCRIPTOR_NAMES}))
        return stack
    return request, patches


class PrepareNativeUpdateFixturesTests(unittest.TestCase):
    def test_three_complete_overlays_retain_every_other_byte_and_reverse(self):
        with tempfile.TemporaryDirectory() as directory:
            tree = FixtureTree(Path(directory))
            for variant, version in qa.VERSIONS.items():
                for name in qa.OVERLAY_PATHS:
                    original = tree.original[name]
                    after, proof = qa._overlay(name, original, version)
                    self.assertEqual(base64.b64decode(proof['before_base64']), original)
                    self.assertEqual(base64.b64decode(proof['after_base64']), after)
                    inverse = after
                    for op in reversed(proof['operations']):
                        start = op['offset']
                        new, old = op['after'].encode(), op['before'].encode()
                        self.assertEqual(inverse[start:start + len(new)], new)
                        inverse = inverse[:start] + old + inverse[start + len(new):]
                    self.assertEqual(inverse, original)
                    start = proof['operations'][0]['offset']
                    self.assertEqual(after[:start], original[:start])
                js, _ = qa._overlay('station.js', tree.original['station.js'], version)
                self.assertIn(("version.version!=='" + version + "'").encode(), js)
                self.assertIn(('Stop it before opening Stock & Sleeve ' + version + '.').encode(), js)
                self.assertNotIn(b"version.version!=='2.6.0'", js)

    def test_missing_or_duplicate_overlay_refuses_before_any_workspace_effect(self):
        for mode in ('missing', 'duplicate'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                tree = FixtureTree(Path(directory))
                # Keep manifest exact to new poisoned source, to isolate the span guard.
                name = 'station_native_update.py'
                changed = (b'# no policy\n' if mode == 'missing' else tree.original[name] * 2)
                (tree.source / name).write_bytes(changed)
                tree.original[name] = changed
                selection = json.loads(tree.selection.read_bytes())
                row = next(item for item in selection['leaves'] if item['path'] == name)
                row.update(sha=blob(changed), size=len(changed))
                tree.selection.write_bytes(encoded(selection))
                tree.value['source_selection_sha256'] = digest(tree.selection.read_bytes())
                tree.save_request()
                with tree.patches(), self.assertRaisesRegex(qa.FixtureError, '^QA_OVERLAY$'):
                    tree.prepare()
                self.assertFalse(tree.workspace.exists())

    def test_exact_prepare_preserves_production_and_nonoverlay_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            tree = FixtureTree(Path(directory))
            with tree.patches(), mock.patch.object(qa, '_sign_payload') as signer:
                result = tree.prepare()
            signer.assert_not_called()
            tree.assert_original(self)
            manifest = json.loads(result.manifest.read_bytes())
            self.assertEqual(set(manifest['variants']), {'A', 'B'})
            self.assertNotEqual(manifest['variants']['A']['build_id'],
                manifest['variants']['B']['build_id'])
            for variant, record in manifest['variants'].items():
                self.assertEqual(len(record['source_map']), len(tree.original))
                for name, raw in tree.original.items():
                    actual = (tree.workspace / record['source'] / name).read_bytes()
                    if name not in qa.OVERLAY_PATHS:
                        self.assertEqual(actual, raw)
                module = (tree.workspace / record['source'] / 'station_native_update.py').read_bytes()
                self.assertIn(b"bytes.fromhex('" + qa.PUBLIC_HEX.encode() + b"')", module)
                self.assertNotIn(qa.QA_ONLY_KNOWN_PUBLIC_RFC8032_SEED, module)
                self.assertNotIn(qa.QA_ONLY_KNOWN_PUBLIC_RFC8032_SEED.hex().encode(), module)
            self.assertIn(b"'enabled': False", tree.original['station_native_update.py'])
            self.assertFalse((tree.workspace / 'actual').exists())

    def test_active280_control_mismatch_is_not_normalized_or_copied(self):
        for name in ('tools/windows31410_build_lane.py', 'tools/windows_cold_restart_smoke.py',
                     'tools/windows_native_installer_smoke.py'):
            with self.subTest(path=name), tempfile.TemporaryDirectory() as directory:
                tree = FixtureTree(Path(directory))
                original_manifest = tree.selection.read_bytes()
                (tree.source / name).write_bytes(b'# different active280 control\n')
                with tree.patches(), self.assertRaisesRegex(qa.FixtureError, '^QA_SOURCE$'):
                    tree.prepare()
                self.assertFalse(tree.workspace.exists())
                self.assertEqual(tree.selection.read_bytes(), original_manifest)
                self.assertEqual((tree.source / name).read_bytes(), b'# different active280 control\n')

    def test_selection_or_handoff_pin_poison_has_zero_output(self):
        for field in ('source_selection_sha256', 'source_handoff_sha256'):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
                tree = FixtureTree(Path(directory))
                tree.value[field] = '0' * 64
                tree.save_request()
                with tree.patches(), self.assertRaises(qa.FixtureError):
                    tree.prepare()
                self.assertFalse(tree.workspace.exists())
                tree.assert_original(self)

    def test_request_is_closed_and_has_no_output_key_or_signing_key(self):
        for extra in ('output', 'seed', 'private_key', 'archive', 'descriptor', 'release_id'):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as directory:
                tree = FixtureTree(Path(directory))
                tree.value[extra] = 'not accepted'
                tree.save_request()
                with tree.patches(), self.assertRaisesRegex(qa.FixtureError, '^QA_JSON$'):
                    tree.prepare()
                self.assertFalse(tree.workspace.exists())

    def test_existing_workspace_refused_without_overwrite_or_signer(self):
        with tempfile.TemporaryDirectory() as directory:
            tree = FixtureTree(Path(directory))
            tree.workspace.mkdir()
            sentinel = tree.workspace / 'partial-source.bin'
            sentinel.write_bytes(b'preserve earlier partial output')
            with tree.patches(), mock.patch.object(qa, '_sign_payload') as signer:
                with self.assertRaisesRegex(qa.FixtureError, '^QA_EXISTS$'):
                    tree.prepare()
            self.assertEqual(sentinel.read_bytes(), b'preserve earlier partial output')
            signer.assert_not_called()
            tree.assert_original(self)

    def test_fault_after_first_copy_preserves_partial_and_prevents_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            tree = FixtureTree(Path(directory))
            original_write = qa._write
            writes = []
            def write(path, raw, root):
                if writes:
                    raise OSError('private fault text must not escape')
                original_write(path, raw, root)
                writes.append(path)
            with tree.patches(), mock.patch.object(qa, '_write', side_effect=write):
                with self.assertRaisesRegex(qa.FixtureError, '^QA_PREPARE_FAILED$'):
                    tree.prepare()
            self.assertEqual(len(writes), 1)
            first = writes[0].read_bytes()
            self.assertFalse((tree.workspace / qa.PREPARED_NAME).exists())
            with tree.patches(), self.assertRaisesRegex(qa.FixtureError, '^QA_EXISTS$'):
                tree.prepare()
            self.assertEqual(writes[0].read_bytes(), first)
            tree.assert_original(self)

    def test_source_change_during_copy_is_adverse_and_never_publishes_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            tree = FixtureTree(Path(directory))
            original_write = qa._write
            changed = False
            def write(path, raw, root):
                nonlocal changed
                original_write(path, raw, root)
                if not changed:
                    changed = True
                    (tree.source / 'assets/opaque.bin').write_bytes(b'concurrent change')
            with tree.patches(), mock.patch.object(qa, '_write', side_effect=write):
                with self.assertRaises(qa.FixtureError):
                    tree.prepare()
            self.assertTrue(tree.workspace.exists())
            self.assertFalse((tree.workspace / qa.PREPARED_NAME).exists())
            self.assertEqual((tree.source / 'assets/opaque.bin').read_bytes(), b'concurrent change')

    def test_production_source_policy_must_be_empty_before_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            tree = FixtureTree(Path(directory))
            path = tree.source / 'station_native_update.py'
            path.write_bytes(path.read_bytes().replace(b"'enabled': False", b"'enabled': True"))
            with tree.patches(), self.assertRaisesRegex(qa.FixtureError, '^QA_SOURCE$'):
                tree.prepare()
            self.assertFalse(tree.workspace.exists())

    def test_prepared_manifest_poison_cannot_change_paths_or_proofs(self):
        for poison in ('path', 'map', 'inverse'):
            with self.subTest(poison=poison), tempfile.TemporaryDirectory() as directory:
                tree = FixtureTree(Path(directory))
                with tree.patches():
                    result = tree.prepare()
                    value = json.loads(result.manifest.read_bytes())
                    entry = value['variants']['A']
                    if poison == 'path':
                        entry['source'] = '../outside'
                    elif poison == 'map':
                        entry['source_map']['assets/opaque.bin']['sha256'] = '0' * 64
                    else:
                        entry['overlays']['station.js']['before_base64'] = base64.b64encode(b'fake').decode()
                    result.manifest.write_bytes(encoded(value))
                    with self.assertRaises(qa.FixtureError):
                        qa._prepared(tree.workspace, digest(result.manifest.read_bytes()))
                tree.assert_original(self)

    def test_new_root_source_is_not_ignored_as_generated_build_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            tree = FixtureTree(Path(directory))
            (tree.source / 'unselected_product.py').write_bytes(b'poison\n')
            with tree.patches(), self.assertRaisesRegex(qa.FixtureError, '^QA_SOURCE_EXTRA$'):
                tree.prepare()
            self.assertFalse(tree.workspace.exists())

    def test_real_source_map_changes_build_identity_not_package_version_text(self):
        original = {'roca_to_square.py': '1' * 64, 'station.js': '2' * 64}
        changed = dict(original, **{'station.js': '3' * 64})
        compact = json.dumps(original, sort_keys=True, separators=(',', ':')).encode()
        self.assertEqual(qa._build_identity(original), digest(compact))
        self.assertNotEqual(qa._build_identity(original), digest(encoded(original)))
        self.assertNotEqual(qa._build_identity(original), qa._build_identity(changed))
        self.assertEqual(qa._build_identity(original), qa._build_identity(dict(reversed(list(original.items())))))
        for bad in ({}, {'a.py': True}, {'../bad.py': '1' * 64}):
            with self.subTest(bad=bad), self.assertRaises(qa.FixtureError):
                qa._build_identity(bad)

    def test_duplicate_nan_and_closed_shape_json_poison_are_rejected(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'[]', b'\xef\xbb\xbf{}', b'\xff'):
            with self.subTest(raw=raw), self.assertRaises(qa.FixtureError):
                qa._json(raw)
        with self.assertRaises(qa.FixtureError):
            qa._json(b'{"a":1,"extra":2}', {'a'})
        self.assertEqual(qa._json(encoded({'ascii': '\u03bb'})), {'ascii': '\u03bb'})

    def test_relative_escape_and_hardlink_reads_are_refused(self):
        for name in ('../outside', '/absolute', 'a\\b', 'a:b', 'a/../b', 'a//b', 'name.'):
            with self.subTest(name=name), self.assertRaises(qa.FixtureError):
                qa._relative(name)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input'
            path.write_bytes(b'inert')
            original = path.lstat()
            fake = SimpleNamespace(st_mode=original.st_mode, st_file_attributes=0,
                st_nlink=2, st_size=5)
            with mock.patch.object(Path, 'lstat', return_value=fake):
                # _read's regular-file check refuses the leaf before opening it;
                # ancestors are independently exercised by real-path tests.
                with mock.patch.object(qa, '_ancestors', side_effect=lambda value: value):
                    with self.assertRaisesRegex(qa.FixtureError, '^QA_FILE$'):
                        qa._read(path)
            self.assertEqual(path.read_bytes(), b'inert')

    def test_source_and_workspace_bounds_are_adverse_not_truncated(self):
        with tempfile.TemporaryDirectory() as directory:
            tree = FixtureTree(Path(directory))
            with tree.patches(), mock.patch.object(qa, 'MAX_SOURCE', 1):
                with self.assertRaises(qa.FixtureError):
                    tree.prepare()
            self.assertFalse(tree.workspace.exists())
            path = Path(directory) / 'one'
            path.write_bytes(b'12345')
            with self.assertRaises(qa.FixtureError):
                qa._read(path, 4)
            with mock.patch.object(qa, 'MAX_WORKSPACE', 1):
                with self.assertRaisesRegex(qa.FixtureError, '^QA_BOUND$'):
                    qa._workspace_bound(Path(directory))

    def test_original_build_receipt_requires_both_exact_waits_without_timeout(self):
        value = {key: None for key in qa.ACTUAL_KEYS}
        value.update(format='stock-sleeve:qa-only-actual-native-build:v1',
            source_bookends_equal=True)
        for prefix in ('build', 'package'):
            value.update({prefix + '_original_returncode': 0,
                prefix + '_original_wait_completed': True, prefix + '_timed_out': False,
                prefix + '_termination_attempted': False})
        self.assertIs(qa._receipt(value), value)
        mutations = {'build_original_returncode': True, 'package_original_returncode': 1,
            'build_original_wait_completed': False, 'package_timed_out': True,
            'build_termination_attempted': True, 'source_bookends_equal': False}
        for field, bad in mutations.items():
            with self.subTest(field=field), self.assertRaisesRegex(qa.FixtureError, '^QA_(ORIGINAL_WAIT|RECEIPT)$'):
                qa._receipt(dict(value, **{field: bad}))
        with self.assertRaises(qa.FixtureError):
            qa._receipt(dict(value, unobserved_fact=True))

    def test_program_requires_actual_amd64_pe_and_bounded_regular_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / '_internal').mkdir()
            (root / '_internal/desktop_build.json').write_bytes(b'{}')
            exe = root / 'StockAndSleeve.exe'
            image = bytearray(128)
            image[:2], image[60:64], image[64:70] = b'MZ', (64).to_bytes(4, 'little'), b'PE\0\0\x64\x86'
            exe.write_bytes(image)
            result = qa._program(root)
            self.assertEqual(result['StockAndSleeve.exe'], digest(image))
            exe.write_bytes(b'fake metadata-only binary')
            with self.assertRaisesRegex(qa.FixtureError, '^QA_PE$'):
                qa._program(root)
            exe.write_bytes(image)
            with mock.patch.object(qa, 'MAX_PROGRAM', 64), self.assertRaises(qa.FixtureError):
                qa._program(root)

    def test_exact_domain_canonical_payload_is_the_only_signature_input(self):
        raw = encoded({'version': '2.6.1-ci-b', 'unicode': '\u03bb'})
        observed = []
        private = SimpleNamespace(sign=lambda message: observed.append(('sign', message)) or b'S' * 64)
        public = SimpleNamespace(verify=lambda signature, message:
            observed.append(('verify', signature, message)))
        target = 'cryptography.hazmat.primitives.asymmetric.ed25519.'
        with mock.patch(target + 'Ed25519PrivateKey') as private_type, \
                mock.patch(target + 'Ed25519PublicKey') as public_type:
            private_type.from_private_bytes.return_value = private
            public_type.from_public_bytes.return_value = public
            signature = qa._sign_payload(raw)
            private_type.from_private_bytes.assert_called_once_with(qa.QA_ONLY_KNOWN_PUBLIC_RFC8032_SEED)
            public_type.from_public_bytes.assert_called_once_with(qa.QA_ONLY_KNOWN_PUBLIC_RFC8032_KEY)
        self.assertEqual(signature, b'S' * 64)
        self.assertEqual(observed, [('sign', b'StockAndSleeve/native-update/v1\0' + raw),
            ('verify', b'S' * 64, b'StockAndSleeve/native-update/v1\0' + raw)])
        self.assertTrue(raw.endswith(b'\n'))
        self.assertNotIn('\u03bb'.encode(), raw)
        self.assertEqual(len(qa.QA_ONLY_KNOWN_PUBLIC_RFC8032_SEED), 32)
        self.assertEqual(len(qa.QA_ONLY_KNOWN_PUBLIC_RFC8032_KEY), 32)

    def test_three_workspace_release_ids_and_five_negative_differences(self):
        payload = {'format': 'stock-and-sleeve:native-update-release:v1',
            'channel': 'private-pilot', 'archive_sha256': 'f' * 64,
            'version': '2.6.1-ci-b', 'build_id': 'b' * 64, 'release_id': '0' * 32,
            'not_before': 9000, 'expires_at': 11000}
        signed = []
        def sign(raw):
            signed.append(raw)
            return digest(qa.DOMAIN + raw).encode()
        with mock.patch.object(qa, '_sign_payload', side_effect=sign):
            output = qa._descriptors(payload, 'a1' * 16, 9000, 11000, 10000)
        self.assertEqual(tuple(output), qa.DESCRIPTOR_NAMES)
        self.assertEqual(len(output), 8)
        envs = [json.loads(raw) for raw in output.values()]
        self.assertTrue(all(set(value) == {'format', 'algorithm', 'key_id',
            'payload_b64', 'signature_b64'} for value in envs))
        values = [json.loads(base64.b64decode(item['payload_b64'])) for item in envs]
        self.assertEqual(len({item['release_id'] for item in values[:3]}), 3)
        self.assertEqual({item['archive_sha256'] for item in values[:3]}, {'f' * 64})
        self.assertNotEqual(qa._release_id('a1' * 16, 'main'), qa._release_id('b2' * 16, 'main'))
        self.assertEqual(values[3], values[0])
        self.assertNotEqual(envs[3]['signature_b64'], envs[0]['signature_b64'])
        self.assertEqual(envs[4]['signature_b64'], envs[0]['signature_b64'])
        self.assertEqual(envs[4]['key_id'], 'qa-unknown-key')
        self.assertEqual({key for key in values[5] if values[5][key] != values[0][key]},
            {'not_before', 'expires_at'})
        self.assertLess(values[5]['expires_at'], 10000)
        self.assertEqual({key for key in values[6] if values[6][key] != values[0][key]}, {'channel'})
        self.assertEqual({key for key in values[7] if values[7][key] != values[0][key]}, {'archive_sha256'})
        self.assertEqual(len(signed), 6)  # 3 positive + expired/channel/hash; 2 corrupt envelopes reuse.
        for raw in signed:
            self.assertEqual(raw, encoded(json.loads(raw)))

    def test_product_descriptor_wire_names_join_real_verifier_before_crypto(self):
        # The actual product verifier must reach signature verification, proving
        # exact closed envelope keys, not a lookalike schema invented here.
        import station_native_update as native
        envelope = {'format': native.ENVELOPE_FORMAT, 'algorithm': 'Ed25519',
            'key_id': qa.KEY_ID, 'payload_b64': base64.b64encode(b'{}\n').decode(),
            'signature_b64': base64.b64encode(b'S' * 64).decode()}
        policy = {'enabled': True, 'channel': qa.CHANNEL,
            'keys': {qa.KEY_ID: qa.QA_ONLY_KNOWN_PUBLIC_RFC8032_KEY},
            'revoked': (), 'allow_unstarted_rollback': True}
        original_policy = native.TRUST_POLICY
        observed = RuntimeError('signature boundary reached')
        with mock.patch.object(native, 'TRUST_POLICY', policy), \
                mock.patch.object(native, '_verify_signature', side_effect=observed) as verify:
            with self.assertRaises(RuntimeError) as result:
                native._verify_descriptor(encoded(envelope))
            self.assertIs(result.exception, observed)
            verify.assert_called_once_with(qa.QA_ONLY_KNOWN_PUBLIC_RFC8032_KEY,
                b'S' * 64, b'StockAndSleeve/native-update/v1\0{}\n')
        self.assertIs(native.TRUST_POLICY, original_policy)
        self.assertFalse(native.publisher_enabled())

    def test_expiry_boolean_or_oversized_interval_refuses_before_signature_or_output(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory) / qa.WORKSPACE
            workspace.mkdir()
            request = workspace / qa.SEAL_NAME
            value = {'format': 'stock-sleeve:qa-only-native-update-seal:v1',
                'prepared_sha256': 'a' * 64, 'actual_a_receipt_sha256': 'b' * 64,
                'actual_b_receipt_sha256': 'c' * 64, 'not_before': 9000, 'expires_at': 11000}
            for before, after in ((True, 11000), (9000, True), (9000, 9000),
                                  (11000, 12000), (1, 8 * 86400)):
                with self.subTest(before=before, after=after):
                    request.write_bytes(encoded(dict(value, not_before=before, expires_at=after)))
                    with mock.patch.object(qa.time, 'time', return_value=10000), \
                            mock.patch.object(qa, '_prepared') as prepared, \
                            mock.patch.object(qa, '_sign_payload') as sign:
                        with self.assertRaisesRegex(qa.FixtureError, '^QA_TIME$'):
                            qa.seal_actual_builds(request,
                                expected_request_sha256=digest(request.read_bytes()))
                    prepared.assert_not_called()
                    sign.assert_not_called()
                    self.assertFalse((workspace / 'descriptors').exists())

    def test_actual_build_receipt_cannot_substitute_package_version_for_source_map(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            root = workspace / 'variants/A/source'
            root.mkdir(parents=True)
            entry = {'source': 'variants/A/source', 'build_input_sha256': {'a.py': 'a' * 64},
                'build_id': qa._build_identity({'a.py': 'a' * 64})}
            prepared = {'variants': {'A': entry}}
            runtime = SimpleNamespace(build_input_hashes=lambda _: {'a.py': 'b' * 64})
            native = mock.Mock()
            package = mock.Mock()
            with self.assertRaisesRegex(qa.FixtureError, '^QA_BUILD$'):
                qa._actual(workspace, prepared, 'A', 'c' * 64, 'd' * 64, runtime, native, package)
            package.validate_build.assert_not_called()
            native.descriptor_payload_for_archive.assert_not_called()

    def test_existing_descriptor_directory_refuses_before_any_actual_receipt_read(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory) / qa.WORKSPACE
            workspace.mkdir()
            request = workspace / qa.SEAL_NAME
            value = {'format': 'stock-sleeve:qa-only-native-update-seal:v1',
                'prepared_sha256': 'a' * 64, 'actual_a_receipt_sha256': 'b' * 64,
                'actual_b_receipt_sha256': 'c' * 64, 'not_before': 9000, 'expires_at': 11000}
            request.write_bytes(encoded(value))
            (workspace / 'descriptors').mkdir()
            sentinel = workspace / 'descriptors/partial'
            sentinel.write_bytes(b'keep')
            with mock.patch.object(qa.time, 'time', return_value=10000), \
                    mock.patch.object(qa, '_prepared') as prepared:
                with self.assertRaisesRegex(qa.FixtureError, '^QA_EXISTS$'):
                    qa.seal_actual_builds(request, expected_request_sha256=digest(request.read_bytes()))
            prepared.assert_not_called()
            self.assertEqual(sentinel.read_bytes(), b'keep')

    def test_exclusive_write_never_replaces_an_existing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'immutable'
            path.write_bytes(b'original')
            with self.assertRaisesRegex(qa.FixtureError, '^QA_EXISTS$'):
                qa._write(path, b'replacement', root)
            self.assertEqual(path.read_bytes(), b'original')
            self.assertEqual(list(root.iterdir()), [path])

    def test_default_production_sources_and_fixture_seed_are_never_added_to_variants(self):
        with tempfile.TemporaryDirectory() as directory:
            tree = FixtureTree(Path(directory))
            with tree.patches():
                result = tree.prepare()
            for root in (result.variant_a_source, result.variant_b_source):
                self.assertFalse((root / 'tools/prepare_native_update_fixtures.py').exists())
                self.assertFalse((root / 'test_prepare_native_update_fixtures.py').exists())
                self.assertNotIn(qa.QA_ONLY_KNOWN_PUBLIC_RFC8032_SEED.hex().encode(),
                    (root / 'station_native_update.py').read_bytes())
            tree.assert_original(self)
            with tree.patches():
                manifest = json.loads(result.manifest.read_bytes())
                self.assertEqual(qa._snapshot(tree.source,
                    qa._selection(tree.selection, tree.value['source_selection_sha256'])),
                    manifest['source_map'])
        # Published RFC8032 section7.1 TEST1; exact DATA, no signer invocation.
        self.assertEqual(len(qa.QA_ONLY_KNOWN_PUBLIC_RFC8032_SEED), 32)
        self.assertEqual(qa.QA_ONLY_KNOWN_PUBLIC_RFC8032_SEED.hex(),
            '9d61b19deffd5a60ba844af492ec2cc4' '4449c5697b326919703bac031cae7f60')
        self.assertEqual(len(qa.QA_ONLY_KNOWN_PUBLIC_RFC8032_KEY), 32)
        self.assertEqual(qa.QA_ONLY_KNOWN_PUBLIC_RFC8032_KEY.hex(),
            'd75a980182b10ab7d54bfed3c964073a' '0ee172f3daa62325af021a68f707511a')

    def test_seal_requires_distinct_actual_exe_build_and_archive_hashes(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory) / qa.WORKSPACE
            workspace.mkdir()
            request = workspace / qa.SEAL_NAME
            value = {'format': 'stock-sleeve:qa-only-native-update-seal:v1',
                'prepared_sha256': 'a' * 64, 'actual_a_receipt_sha256': 'b' * 64,
                'actual_b_receipt_sha256': 'c' * 64, 'not_before': 9000, 'expires_at': 11000}
            request.write_bytes(encoded(value))
            base = {'build_id': '1' * 64, 'executable_sha256': '2' * 64, 'archive_sha256': '3' * 64}
            for same_field in base:
                a, b = dict(base), {key: '4' * 64 for key in base}
                b[same_field] = a[same_field]
                with self.subTest(same_field=same_field), \
                        mock.patch.object(qa.time, 'time', return_value=10000), \
                        mock.patch.object(qa, '_prepared', return_value=({'source_map': {}}, b'{}')), \
                        mock.patch.object(qa, '_services', return_value=(None, None, None)), \
                        mock.patch.object(qa, '_actual', side_effect=[a, b]), \
                        mock.patch.object(qa, '_sign_payload') as sign:
                    with self.assertRaisesRegex(qa.FixtureError, '^QA_BUILD_DISTINCT$'):
                        qa.seal_actual_builds(request, expected_request_sha256=digest(request.read_bytes()))
                sign.assert_not_called()
                self.assertFalse((workspace / 'descriptors').exists())


    def test_actual_byte_joins_accept_structure_and_reject_receipt_archive_or_program_poison(self):
        for fault in ('none', 'receipt', 'package-version', 'program', 'build-metadata'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                fixture = actual_fixture(Path(directory))
                if fault == 'none':
                    result = fixture.call()
                    self.assertEqual(result['build_id'], fixture.entry['build_id'])
                    self.assertEqual(result['archive_sha256'], digest(fixture.archive.read_bytes()))
                    fixture.package.validate_native_build.assert_called_once()
                    continue
                if fault == 'receipt':
                    fixture.receipt['archive_sha256'] = '0' * 64
                    fixture.receipt_path.write_bytes(encoded(fixture.receipt))
                elif fault == 'package-version':
                    package = json.loads(fixture.package_raw)
                    package['version'] = qa.VERSIONS['B']
                    fixture.write_archive(encoded(package))
                elif fault == 'program':
                    path = fixture.program / 'StockAndSleeve.exe'
                    path.write_bytes(path.read_bytes() + b'program poison')
                else:
                    path = fixture.program / '_internal/desktop_build.json'
                    metadata = json.loads(path.read_bytes())
                    metadata['build_id'] = '0' * 64
                    path.write_bytes(encoded(metadata))
                with self.assertRaises(qa.FixtureError):
                    fixture.call()

    def test_seal_publishes_exact_eight_and_final_manifest_after_complete_byte_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory) / qa.WORKSPACE
            request, patches = seal_fixture(workspace)
            writes = []
            original_write = qa._write
            def record(path, raw, root):
                writes.append(path.name)
                original_write(path, raw, root)
            with patches(), mock.patch.object(qa, '_write', side_effect=record):
                result = qa.seal_actual_builds(request,
                    expected_request_sha256=digest(request.read_bytes()))
            self.assertEqual(writes, list(qa.DESCRIPTOR_NAMES) + [qa.SEALED_NAME])
            self.assertEqual(len(result.descriptor_paths), 8)
            self.assertEqual(result.manifest_sha256, digest(result.manifest.read_bytes()))
            manifest = json.loads(result.manifest.read_bytes())
            self.assertTrue(manifest['qa_only'])
            self.assertFalse(manifest['production_trust_enabled'])
            self.assertEqual(len(set(manifest['workspace_release_ids'].values())), 3)
            self.assertEqual(len(manifest['descriptors']), 8)

    def test_descriptor_publication_fault_preserves_partial_without_final_or_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory) / qa.WORKSPACE
            request, patches = seal_fixture(workspace)
            original_write = qa._write
            written = []
            def fault(path, raw, root):
                if written:
                    raise OSError('unexported publication fault')
                original_write(path, raw, root)
                written.append(path)
            with patches(), mock.patch.object(qa, '_write', side_effect=fault):
                with self.assertRaisesRegex(qa.FixtureError, '^QA_SEAL_FAILED$'):
                    qa.seal_actual_builds(request,
                        expected_request_sha256=digest(request.read_bytes()))
            self.assertEqual(len(written), 1)
            sentinel = written[0].read_bytes()
            self.assertFalse((workspace / qa.SEALED_NAME).exists())
            with patches(), self.assertRaisesRegex(qa.FixtureError, '^QA_EXISTS$'):
                qa.seal_actual_builds(request, expected_request_sha256=digest(request.read_bytes()))
            self.assertEqual(written[0].read_bytes(), sentinel)



    def test_archive_expansion_bounds_precede_any_product_descriptor_read(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = actual_fixture(Path(directory))
            original = qa._archive_bounds
            calls = []
            def bounded(path):
                calls.append(path)
                with mock.patch.object(qa, 'MAX_PROGRAM_FILES', 0):
                    # Existing entries exceed zero+32 only if large, so use the
                    # independent metadata expansion bound on real small members.
                    with mock.patch.object(qa, 'MAX_JSON', 1):
                        return original(path)
            fixture.native.descriptor_payload_for_archive = mock.Mock()
            with mock.patch.object(qa, '_archive_bounds', side_effect=bounded):
                with self.assertRaises(qa.FixtureError):
                    fixture.call()
            self.assertEqual(calls, [fixture.archive])
            fixture.native.descriptor_payload_for_archive.assert_not_called()



    def test_windows_read_views_keep_full_bookends_and_join_stable_py_exe_birth(self):
        # Model CPython3.14 Windows path/fd representation differences while
        # reading the exact original real inert file. No native API or target.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw = b'inert file bytes\n'
            for suffix, path_mode in (('.py', 0o644), ('.exe', 0o755)):
                path = root / ('representative' + suffix)
                path.write_bytes(raw)
                base = {'st_dev': 7, 'st_ino': 2**100 + 3, 'st_nlink': 1,
                    'st_size': len(raw), 'st_mtime_ns': 123456789,
                    'st_birthtime_ns': 2**63 + 9, 'st_file_attributes': 32,
                    'st_reparse_tag': 0}
                path_info = dict(base, st_mode=stat.S_IFREG | path_mode,
                    st_ctime_ns=base['st_birthtime_ns'])
                fd_info = dict(base, st_mode=stat.S_IFREG | 0o666,
                    st_ctime_ns=987654321)
                cases = [('stable', None, None)]
                for field in ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_birthtime_ns'):
                    cases.append(('cross-' + field, 'fd-both', field))
                for view in ('path-after', 'fd-finished'):
                    for field in ('st_ctime_ns', 'st_mode', 'st_file_attributes'):
                        cases.append((view + '-' + field, view, field))
                cases += [('hardlink', 'fd-both', 'st_nlink'),
                    ('reparse', 'fd-both', 'st_file_attributes')]
                for label, target, field in cases:
                    before, after = dict(path_info), dict(path_info)
                    opened, finished = dict(fd_info), dict(fd_info)
                    changed = ([opened, finished] if target == 'fd-both'
                        else [after] if target == 'path-after'
                        else [finished] if target == 'fd-finished' else [])
                    for item in changed:
                        item[field] = (item[field] | qa.REPARSE if label == 'reparse'
                            else item[field] + 1)
                    views = [SimpleNamespace(**item) for item in (before, opened, finished, after)]
                    stream = path.open('rb')
                    with self.subTest(suffix=suffix, case=label), \
                            mock.patch.object(qa.os, 'name', 'nt'), \
                            mock.patch.object(qa, '_ancestors', side_effect=lambda value: value), \
                            mock.patch.object(Path, 'lstat', side_effect=[views[0], views[3]]), \
                            mock.patch.object(Path, 'open', return_value=stream), \
                            mock.patch.object(qa.os, 'fstat', side_effect=[views[1], views[2]]):
                        if label == 'stable':
                            self.assertEqual(qa._read(path), raw)
                            self.assertEqual(qa._sha(raw), digest(raw))
                        else:
                            with self.assertRaises(qa.FixtureError):
                                qa._read(path)
                    if not stream.closed:
                        stream.close()



    def test_central_preflight_bounds_actual_count_and_bytes_before_each_constructor(self):
        def raw_central(actual, declared):
            local = b'PK\x03\x04' + b'\0' * 26
            records = []
            for index in range(actual):
                record = bytearray(46)
                record[:4] = b'PK\x01\x02'
                struct.pack_into('<H', record, 28, 1)  # one filename byte
                struct.pack_into('<L', record, 42, 0)  # first local record
                records.append(bytes(record) + bytes((97 + index,)))
            central = b''.join(records)
            end = struct.pack('<4s4H2LH', b'PK\x05\x06', 0, 0,
                declared, declared, len(central), len(local), 0)
            return local + central + end
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'central.zip'
            for label, raw, files, central_bytes in (
                    ('declared-count', raw_central(2, 2), -31, qa.MAX_CENTRAL),
                    ('actual-count', raw_central(2, 1), -31, qa.MAX_CENTRAL),
                    ('central-bytes', raw_central(1, 1), qa.MAX_PROGRAM_FILES, 46)):
                path.write_bytes(raw)
                with self.subTest(case=label), \
                        mock.patch.object(qa, 'MAX_PROGRAM_FILES', files), \
                        mock.patch.object(qa, 'MAX_CENTRAL', central_bytes), \
                        mock.patch.object(qa.zipfile, 'ZipFile',
                            side_effect=AssertionError('constructor must not start')) as constructor:
                    with self.assertRaisesRegex(qa.FixtureError, '^QA_ARCHIVE$'):
                        qa._archive_bounds(path)
                constructor.assert_not_called()
            # The second member-reading constructor must preflight afresh after
            # the existing producer returns, not rely on the first expansion pass.
            fixture = actual_fixture(Path(directory) / 'actual')
            payload = fixture.native.descriptor_payload_for_archive(fixture.archive)
            def replace_between_reads(*args, **kwargs):
                fixture.archive.write_bytes(raw_central(1, 2))
                return payload
            fixture.native.descriptor_payload_for_archive = replace_between_reads
            original_zip = zipfile.ZipFile
            with mock.patch.object(qa.zipfile, 'ZipFile', side_effect=original_zip) as constructor, \
                    mock.patch.object(original_zip, 'read',
                        side_effect=AssertionError('member read must not start')) as member_read:
                with self.assertRaisesRegex(qa.FixtureError, '^QA_ARCHIVE$'):
                    fixture.call()
            self.assertEqual(constructor.call_count, 1)  # first bounded infolist only
            member_read.assert_not_called()



    def test_projected_seal_capacity_prevents_final_marker_and_admits_exact_boundary(self):
        # Establish exact bytes from the closed positive fixture, then place
        # byte/count limits immediately below and exactly at those nine writes.
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory) / qa.WORKSPACE
            request, patches = seal_fixture(workspace)
            with patches():
                result = qa.seal_actual_builds(request,
                    expected_request_sha256=digest(request.read_bytes()))
            files = [path for path in workspace.rglob('*') if path.is_file()]
            exact_bytes, exact_files = sum(path.stat().st_size for path in files), len(files)
            self.assertEqual(exact_files, 10)  # one input + eight descriptors + SEALED
            self.assertTrue(result.manifest.exists())
        for label, byte_limit, file_limit, admitted in (
                ('near-bytes', exact_bytes - 1, exact_files, False),
                ('near-count', exact_bytes, exact_files - 1, False),
                ('exact-positive', exact_bytes, exact_files, True)):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                workspace = Path(directory) / qa.WORKSPACE
                request, patches = seal_fixture(workspace)
                original_request = request.read_bytes()
                original_write = qa._write
                with patches(), mock.patch.object(qa, 'MAX_WORKSPACE', byte_limit), \
                        mock.patch.object(qa, 'MAX_WORKSPACE_FILES', file_limit), \
                        mock.patch.object(qa, '_write', wraps=original_write) as write:
                    if admitted:
                        result = qa.seal_actual_builds(request,
                            expected_request_sha256=digest(original_request))
                        self.assertTrue(result.manifest.exists())
                        self.assertEqual(write.call_count, 9)
                    else:
                        with self.assertRaisesRegex(qa.FixtureError, '^QA_BOUND$'):
                            qa.seal_actual_builds(request,
                                expected_request_sha256=digest(original_request))
                        write.assert_not_called()
                        self.assertFalse((workspace / 'descriptors').exists())
                        self.assertFalse((workspace / qa.SEALED_NAME).exists())
                self.assertEqual(request.read_bytes(), original_request)


if __name__ == '__main__':
    unittest.main()
