"""Pure control-validator tests; no EXE, native DPAPI or app is simulated."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from tools import windows_frozen_cli_smoke as smoke


BUILD = 'a' * 64
INSTALLATION = '11111111-1111-4111-8111-111111111111'
PROFILE = '22222222-2222-4222-8222-222222222222'
INTENT = '33333333-3333-4333-8333-333333333333'


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False, allow_nan=False).encode('utf-8')


def policy_record():
    return {'format_version': 1, 'profile_id': PROFILE, 'mode': 'hosted',
        'created_at': '2026-12-08T00:00:00+00:00', 'evidence': ['empty_or_drafts'],
        'binding': None, 'auth_intent_protocol': {'epoch': 1,
            'installation_id': INSTALLATION, 'state': 'READY', 'preimage_sha256': 'ABSENT'}}


def sealed(record):
    return encode(dict(record, sha256=hashlib.sha256(encode(record)).hexdigest()))


def envelope_record():
    return {'protocol_epoch': 1, 'installation_id': INSTALLATION,
        'generation': 0, 'session': None, 'intent': {'id': INTENT, 'kind': 'logout',
            'phase': 'SIGNED_OUT', 'parent_generation': 0, 'parent_context_sha256': '0' * 64,
            'parent_session_id': None, 'challenge_id': None, 'cleanup': None}}


class FrozenCLIControlValidationTests(unittest.TestCase):
    def test_completion_requires_exact_build_profile_types_and_canonical_bytes(self):
        requested = 'C:\\fictional-owned\\new-profile'
        expected = {'format': 'stock-and-sleeve:new-pilot-profile-ready:v1', 'version': 1,
            'build_id': BUILD, 'requested_profile_sha256':
                hashlib.sha256(requested.encode('utf-8')).hexdigest(),
            'protocol_epoch': 1, 'auth_state': 'READY', 'auth_phase': 'SIGNED_OUT',
            'auth_generation': 0, 'profile_mode': 'hosted',
            'store_bound': False, 'session_present': False}
        raw = encode(expected) + b'\n'
        self.assertEqual(smoke.validate_report(raw, BUILD, requested), expected)
        for bad_raw, build, profile in (
                (raw, 'b' * 64, requested), (raw, BUILD, requested + '-other'),
                (encode(dict(expected, auth_generation=False)) + b'\n', BUILD, requested),
                (raw + b'{}', BUILD, requested),
                (raw.replace(b'"auth_generation":0', b'"auth_generation":0,"auth_generation":0'),
                 BUILD, requested),
                (raw.rstrip(b'\n'), BUILD, requested)):
            with self.subTest(build=build, profile_match=profile == requested):
                with self.assertRaises(smoke.FrozenCLISmokeError):
                    smoke.validate_report(bad_raw, build, profile)

    def test_durable_projection_joins_real_policy_marker_and_initial_envelope_schema(self):
        profile = Path('fictional-owned-profile')
        vault_path, policy_path = smoke._durable_paths(profile)
        self.assertEqual(vault_path, profile / 'station_data' / 'cloud.session')
        self.assertEqual(policy_path, profile / 'station_data' / 'profile-policy.json')
        projection = smoke.validate_durable(sealed(policy_record()), encode(envelope_record()))
        self.assertEqual(projection, {'protocol_state': 'READY', 'protocol_epoch': 1,
            'auth_phase': 'SIGNED_OUT', 'auth_generation': 0,
            'session_present': False, 'store_bound': False})
        # The returned evidence never contains profile/installation/intent IDs.
        self.assertNotIn(INSTALLATION, json.dumps(projection))
        self.assertNotIn(PROFILE, json.dumps(projection))
        self.assertNotIn(INTENT, json.dumps(projection))

    def test_resealed_wrong_policy_and_durable_auth_values_are_rejected(self):
        for mutate in (
                lambda p: p.update(binding={'tenant_id': PROFILE, 'service_origin': 'fictional'}),
                lambda p: p['auth_intent_protocol'].update(state='INSTALLING'),
                lambda p: p['auth_intent_protocol'].update(epoch=True),
                lambda p: p['auth_intent_protocol'].update(preimage_sha256='0' * 64)):
            policy = policy_record()
            mutate(policy)
            with self.subTest(policy=policy['auth_intent_protocol']['state']):
                with self.assertRaises(smoke.FrozenCLISmokeError):
                    smoke.validate_durable(sealed(policy), encode(envelope_record()))
        for mutate in (
                lambda e: e.update(installation_id=PROFILE),
                lambda e: e.update(generation=True),
                lambda e: e.update(generation=1),
                lambda e: e.update(session={'fictional': 'must-not-be-signed-in'}),
                lambda e: e['intent'].update(phase='SIGNED_IN'),
                lambda e: e['intent'].update(parent_generation=True),
                lambda e: e['intent'].update(challenge_id='0' * 32)):
            envelope = envelope_record()
            mutate(envelope)
            with self.subTest(generation=envelope['generation']):
                with self.assertRaises(smoke.FrozenCLISmokeError):
                    smoke.validate_durable(sealed(policy_record()), encode(envelope))

    def test_profile_bookends_detect_same_size_changes_and_new_empty_directories(self):
        with tempfile.TemporaryDirectory(prefix='fictional-frozen-smoke-validator-') as folder:
            root = Path(folder)
            item = root / 'owned-fixture.txt'
            item.write_bytes(b'ABCD')
            (root / 'owned-inert-fixture.exe').write_bytes(b'INERT')
            before = smoke._tree(root, 16, 32, 4)
            self.assertEqual(smoke._tree(root, 16, 32, 4), before)
            item.write_bytes(b'WXYZ')
            changed = smoke._tree(root, 16, 32, 4)
            self.assertNotEqual(changed, before)
            (root / 'unexpected-empty-directory').mkdir()
            self.assertNotEqual(smoke._tree(root, 16, 32, 4), changed)
            with self.assertRaises(smoke.FrozenCLISmokeError):
                smoke._tree(root, 3, 32, 4)


if __name__ == '__main__':
    unittest.main()
