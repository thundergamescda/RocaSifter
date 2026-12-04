"""GI02 SOURCE-ONLY proposals: real service/SQLite outcomes, fictional local data."""
import copy
from contextlib import nullcontext
import json
import hashlib
import multiprocessing
from pathlib import Path
import queue
import threading
import requests
import tempfile
import unittest
import uuid
from unittest.mock import patch

import roca_to_square as core
from station_manual_recovery import ManualRecoveryError, prepare_request
from station_profile import ProfilePolicyError, SERVICE_ORIGIN
from station_service import StationService
from station_store import Store, StationError
import test_station as fixture_station
from test_station_cloud import SharedFixtureTransport, fixture_tenant_id, auth_login, auth_logout, admit
from station_cloud import CloudError
import sys


def ready_station_setup(case):
    """Same owned test_station fixture inputs, installed before consumers exist."""
    case.temp=tempfile.TemporaryDirectory();case.addCleanup(case.temp.cleanup)
    case.root=Path(case.temp.name)
    case.settings=patch.object(core,'SETTINGS_FILE',str(case.root/'settings.json'))
    case.settings.start();case.addCleanup(case.settings.stop)
    case.outputs=patch.object(core,'OUTPUT_DIR',str(case.root/'outputs'))
    case.outputs.start();case.addCleanup(case.outputs.stop)
    case.service=StationService(core,auth_protocol_quiescent=True)
    case.addCleanup(case.service.stop_event.set)


def ready_http_setup(case):
    """Actual production handler; every successful request carries real owner context."""
    case.temp=tempfile.TemporaryDirectory();case.addCleanup(case.temp.cleanup)
    case.path=Path(case.temp.name)
    case.patcher=patch.object(core,'SETTINGS_FILE',str(case.path/'settings.json'))
    case.patcher.start();case.addCleanup(case.patcher.stop)
    outputs=patch.object(core,'OUTPUT_DIR',str(case.path/'outputs'))
    outputs.start();case.addCleanup(outputs.stop)
    case.server=core.HTTPServer(('127.0.0.1',0),core.RocaStationHandler)
    case.addCleanup(case.server.server_close)
    case.server.station=StationService(core,auth_protocol_quiescent=True)
    case.addCleanup(case.server.station.stop_event.set)
    case.thread=threading.Thread(target=case.server.serve_forever,daemon=True);case.thread.start()
    def close_server():
        case.server.shutdown();case.thread.join(10)
        case.assertFalse(case.thread.is_alive(),'Owned manual HTTP server did not stop')
    case.addCleanup(close_server)
    case.base=f'http://127.0.0.1:{case.server.server_port}'
    case.client=requests.Session();case.client.trust_env=False;case.addCleanup(case.client.close)
    case.manual_context=case.server.station.cloud.auth_context()
    case.client.headers['X-SS-Auth-Context']=json.dumps(case.manual_context,separators=(',',':'))


def process_operation(home, data, operation, ready, go, result):
    """Distinct-process journal-aware writer; no provider or pricing activity."""
    with patch.object(core, 'SETTINGS_FILE', str(Path(home) / 'settings.json')), \
         patch.object(core, 'OUTPUT_DIR', str(Path(home) / 'outputs')):
        service = StationService(core, auth_protocol_quiescent=True)
        with patch.object(service.pricing, 'enqueue_receipt', return_value=None):
            ready.set()
            if not go.wait(10):
                result.put({'error': 'START_TIMEOUT'})
                return
            try:
                if operation == 'execute':
                    receipt = service.execute_manual_item(data)
                    result.put({'state': 'saved', 'receiptId': receipt['id']})
                else:
                    result.put(service.reconcile_manual_item(data))
            except ManualRecoveryError as error:
                result.put({'error': error.code, 'outcome': error.outcome})


def process_first_binding(home, data, operation, ready, go, result):
    """Race only real profile/SQLite operations in distinct fictional processes."""
    with patch.object(core, 'SETTINGS_FILE', str(Path(home) / 'settings.json')), \
         patch.object(core, 'OUTPUT_DIR', str(Path(home) / 'outputs')):
        service = StationService(core, auth_protocol_quiescent=True)
        ready.set()
        if not go.wait(10):
            result.put({'operation': operation, 'error': 'START_TIMEOUT'})
            return
        try:
            if operation == 'register':
                value = service.register_manual_item(data)
                result.put({'operation': operation, 'state': value['state']})
            else:
                service.profile.bind_verified_store(fixture_tenant_id('fictional-store'), SERVICE_ORIGIN)
                result.put({'operation': operation, 'state': 'bound'})
        except ProfilePolicyError as error:
            result.put({'operation': operation, 'error': error.code})


class ManualRecoveryServiceTests(unittest.TestCase):
    setUpBase = ready_station_setup
    tearDown = unittest.TestCase.tearDown
    def manual_data(self, receipt=None, **item):
        data = fixture_station.StationTests.manual_data(self, receipt)
        data['item'].update(item)
        return data
    receipt = fixture_station.StationTests.receipt

    def setUp(self):
        self.setUpBase()
        self.pricing = patch.object(self.service.pricing, 'enqueue_receipt', return_value=None)
        self.pricing.start()
        self.addCleanup(self.pricing.stop)

    def register(self, data):
        value = self.service.register_manual_item(data)
        self.assertTrue(value['registered'])
        return value

    def counts(self):
        with self.service.store.db() as db:
            return tuple(db.execute('SELECT count(*) FROM ' + table).fetchone()[0]
                         for table in ('receipts', 'receipt_summaries', 'events'))

    def test_register_ack_never_saves_and_public_execute_cannot_auto_register(self):
        data = self.manual_data()
        with self.assertRaises(ManualRecoveryError) as caught:
            self.service.execute_manual_item(data)
        self.assertEqual(caught.exception.code, 'MANUAL_NOT_REGISTERED')
        self.assertEqual(self.counts(), (0, 0, 0))
        self.assertEqual(self.service.manual_item_status(data['requestId'])['state'], 'unknown')
        ack = self.register(data)
        self.assertEqual(ack['state'], 'pending')
        self.assertEqual(self.counts(), (0, 0, 0))
        restarted = StationService(core, auth_protocol_quiescent=True)
        self.assertEqual(restarted.manual_item_pending()['operations'][0]['requestId'], data['requestId'])
        self.assertEqual(restarted.manual_item_status(data['requestId'])['input']['item'], data['item'])

    def test_lost_saved_response_restart_exact_retry_and_reconcile_create_one_batch(self):
        data = self.manual_data()
        self.register(data)
        saved = self.service.execute_manual_item(data)  # discard the browser acknowledgement
        original = self.counts()
        restarted = StationService(core, auth_protocol_quiescent=True)
        with patch.object(restarted.pricing, 'enqueue_receipt', return_value=None):
            again = restarted.execute_manual_item(data)
        outcome = restarted.reconcile_manual_item(data)
        self.assertEqual(again['id'], saved['id'])
        self.assertEqual(outcome['state'], 'saved')
        self.assertEqual(outcome['saved']['receipt_id'], saved['id'])
        self.assertEqual(self.counts(), original)
        self.assertEqual(len(again['cards']), 1)
        self.assertNotIn('input', restarted.manual_item_status(data['requestId']))

    def test_existing_target_is_immutable_even_after_another_batch_is_selected(self):
        first = self.service.add_manual_item(self.manual_data())
        data = self.manual_data(first)
        self.register(data)
        saved = self.service.execute_manual_item(data)
        other = self.service.add_manual_item(self.manual_data(card_name='Other untouched batch'))
        before = copy.deepcopy(other)
        recovered = self.service.reconcile_manual_item(data)
        self.assertEqual(recovered['saved']['receipt_id'], first['id'])
        self.assertEqual(self.service.store.receipt(other['id']), before)
        self.assertEqual(len(self.service.execute_manual_item(data)['cards']), 2)
        self.assertEqual(saved['id'], first['id'])

    def test_retire_before_execute_and_late_register_are_monotonic(self):
        data = self.manual_data()
        self.register(data)
        retired = self.service.reconcile_manual_item(data)
        self.assertEqual(retired['state'], 'retired')
        self.assertTrue(retired['provenNotSaved'])
        self.assertEqual(self.register(data)['state'], 'retired')
        with self.assertRaises(ManualRecoveryError) as caught:
            self.service.execute_manual_item(data)
        self.assertEqual(caught.exception.code, 'MANUAL_REQUEST_RETIRED')
        self.assertEqual(self.counts(), (0, 0, 0))
        self.assertEqual(self.service.manual_item_status(data['requestId'])['input']['item'], data['item'])
        self.service.acknowledge_manual_item(data)
        self.assertNotIn('input', self.service.manual_item_status(data['requestId']))
        self.assertEqual(self.service.manual_item_status(data['requestId'])['state'], 'retired')
        self.assertEqual(self.service.manual_item_pending()['operations'], [])

    def test_reconcile_absent_key_tombstones_late_register_and_execute(self):
        data = self.manual_data()
        self.assertEqual(self.service.reconcile_manual_item(data)['state'], 'retired')
        self.assertEqual(self.register(data)['state'], 'retired')
        with self.assertRaises(ManualRecoveryError):
            self.service.execute_manual_item(data)
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_changed_body_target_and_revision_reuse_never_saves(self):
        original = self.manual_data()
        self.register(original)
        for change in ({'item': dict(original['item'], final_price='90.00')},
                       {'receiptId': 'R-another'}, {'revision': 9}, {'game': 'One Piece'}):
            changed = dict(original, **change)
            with self.subTest(change=tuple(change)), self.assertRaises(ManualRecoveryError):
                self.service.execute_manual_item(changed)
        self.assertEqual(self.counts(), (0, 0, 0))
        self.assertEqual(self.service.manual_item_status(original['requestId'])['state'], 'pending')

    def test_invalid_input_stale_and_deleted_target_can_retire_without_frozen_draft(self):
        invalid = self.manual_data(qty='0')
        self.register(invalid)
        with self.assertRaises(StationError):
            self.service.execute_manual_item(invalid)
        self.assertEqual(self.service.reconcile_manual_item(invalid)['state'], 'retired')
        corrected = copy.deepcopy(invalid)
        corrected['requestId'], corrected['item']['qty'] = str(uuid.uuid4()), '1'
        self.register(corrected)
        receipt = self.service.execute_manual_item(corrected)
        for deleted in (False, True):
            target = self.manual_data(receipt)
            if deleted:
                self.service.delete_receipt(receipt['id'], receipt['revision'])
            else:
                target['revision'] -= 1
            self.register(target)
            with self.assertRaises(StationError):
                self.service.execute_manual_item(target)
            self.assertTrue(self.service.reconcile_manual_item(target)['provenNotSaved'])

    def test_atomic_writer_fault_rolls_back_receipt_summary_event_and_leaves_registered_pending(self):
        data = self.manual_data()
        self.register(data)
        actual = self.service.store.save_receipt_on_connection
        def fail_after_sql(db, receipt, event=None):
            actual(db, receipt, event)
            raise RuntimeError('Fictional writer fault after the actual receipt/summary/event statements.')
        with patch.object(self.service.store, 'save_receipt_on_connection', side_effect=fail_after_sql):
            with self.assertRaises(RuntimeError):
                self.service.execute_manual_item(data)
        self.assertEqual(self.counts(), (0, 0, 0))
        self.assertEqual(self.service.manual_item_status(data['requestId'])['state'], 'pending')
        self.assertTrue(self.service.reconcile_manual_item(data)['provenNotSaved'])

    def test_pricing_or_lost_presentation_after_commit_cannot_unsave_or_duplicate(self):
        data = self.manual_data()
        self.register(data)
        with patch.object(self.service.pricing, 'enqueue_receipt', side_effect=RuntimeError('Fictional research queue failure.')):
            saved = self.service.execute_manual_item(data)
        before = self.counts()
        self.assertEqual(self.service.manual_item_status(data['requestId'])['state'], 'saved')
        self.assertEqual(self.service.manual_item_status(data['requestId'])['pricingState'], 'retry_required')
        self.assertEqual(self.service.reconcile_manual_item(data)['saved']['receipt_id'], saved['id'])
        self.assertEqual(self.service.execute_manual_item(data)['id'], saved['id'])
        self.assertEqual(self.counts(), before)

    def test_legacy_existing_hash_and_row_id_are_observed_without_rewrite(self):
        data = self.manual_data()
        saved = self.service.add_manual_item(data)
        body = self.service.store.receipt(saved['id'])
        with self.service.store.db() as db:
            db.execute('DELETE FROM manual_item_requests WHERE request_id=?', (data['requestId'],))
        counts = self.counts()
        restarted = StationService(core, auth_protocol_quiescent=True)
        self.assertEqual(restarted.register_manual_item(data)['state'], 'saved')
        self.assertEqual(restarted.execute_manual_item(data), body)
        self.assertEqual(self.service.store.receipt(saved['id']), body)
        self.assertEqual(self.counts(), counts)

    def test_deleted_saved_receipt_remains_saved_and_never_becomes_replacement(self):
        data = self.manual_data()
        self.register(data)
        saved = self.service.execute_manual_item(data)
        deleted = self.service.delete_receipt(saved['id'], saved['revision'])
        before = self.counts()
        with self.assertRaises(ManualRecoveryError) as caught:
            self.service.execute_manual_item(data)
        self.assertEqual(caught.exception.outcome['state'], 'saved')
        self.assertEqual(self.service.reconcile_manual_item(data)['state'], 'saved')
        self.assertEqual(self.service.store.receipt(saved['id']), deleted)
        self.assertEqual(self.counts(), before)

    def test_sports_slab_and_leading_zero_certificate_survive_lost_ack_restart(self):
        data = self.manual_data(card_name='Fictional Player', card_num='007', qty='1',
            grader='PSA', grade='10', cert_number='000001234', sport='Basketball', league='NBA', year='2025')
        data['game'] = 'Sports'
        self.register(data)
        saved = self.service.execute_manual_item(data)
        restarted = StationService(core, auth_protocol_quiescent=True)
        again = restarted.execute_manual_item(data)
        self.assertEqual(again['id'], saved['id'])
        self.assertEqual(again['cards'][0]['cert_number'], '000001234')
        self.assertEqual(again['cards'][0]['card_num'], '007')
        self.assertEqual(again['cards'][0]['manual_payload_hash'], saved['cards'][0]['manual_payload_hash'])

    def test_actual_same_store_signout_and_reauthentication_preserve_durable_ownership(self):
        self.service.cloud.transport = SharedFixtureTransport()
        credentials = {'storeSlug': 'fictional-store', 'email': 'manager@example.invalid', 'password': 'fixture-staff-password'}
        auth_login(self.service.cloud,credentials)
        data = self.manual_data()
        self.register(data)
        original_session = self.service.cloud.status()['sessionId']
        auth_logout(self.service.cloud,)
        self.assertEqual(self.service.manual_item_status(data['requestId'])['state'], 'pending')
        auth_login(self.service.cloud,credentials)
        self.assertNotEqual(self.service.cloud.status()['sessionId'], original_session)
        self.assertEqual(self.service.execute_manual_item(data)['cards'][0]['row_id'],
                         self.service.manual_recovery.row_id(data['requestId']))

    def test_new_store_binding_holds_old_unbound_draft_without_disclosing_body_or_mutating(self):
        data = self.manual_data()
        self.register(data)
        # Legitimate first binding is now gated. Exercise the separate defensive
        # mismatch predicate with another REAL sealed profile, never a fabricated
        # anchor or production permission override.
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        home = Path(temporary.name)
        with patch.object(core, 'SETTINGS_FILE', str(home / 'settings.json')), \
             patch.object(core, 'OUTPUT_DIR', str(home / 'outputs')):
            other = StationService(core, auth_protocol_quiescent=True)
        other.profile.bind_verified_store(fixture_tenant_id('fictional-store'), SERVICE_ORIGIN)
        original_profile = self.service.profile
        self.addCleanup(setattr, self.service, 'profile', original_profile)
        self.service.profile = other.profile
        held = self.service.manual_item_status(data['requestId'])
        self.assertEqual(held['state'], 'held')
        self.assertNotIn('input', held)
        with self.assertRaises(ManualRecoveryError):
            self.service.execute_manual_item(data)
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_unknown_json_and_credentials_are_not_retained(self):
        data = self.manual_data()
        data.update(password='fictional-do-not-retain', headers={'Authorization': 'fictional-do-not-retain'})
        data['item'].update(secret='fictional-do-not-retain', reviewed=True, include=False)
        self.register(data)
        status = self.service.manual_item_status(data['requestId'])
        encoded = json.dumps(status)
        self.assertNotIn('fictional-do-not-retain', encoded)
        self.assertNotIn('reviewed', status['input']['item'])
        self.assertNotIn('include', status['input']['item'])
        with self.service.store.db() as db:
            self.assertNotIn('fictional-do-not-retain', db.execute(
                'SELECT body FROM manual_item_requests WHERE request_id=?', (data['requestId'],)).fetchone()[0])

    def race(self, operations):
        data = self.manual_data()
        self.register(data)
        context = multiprocessing.get_context('spawn')
        go, result = context.Event(), context.Queue()
        ready = [context.Event() for _ in operations]
        processes = [context.Process(target=process_operation,
            args=(str(self.root), data, operation, event, go, result))
            for operation, event in zip(operations, ready)]
        try:
            for process in processes:
                process.start()
            for event in ready:
                self.assertTrue(event.wait(20))
            go.set()
            outcomes = [result.get(timeout=20) for _ in operations]
            for process in processes:
                process.join(20)
                self.assertFalse(process.is_alive())
                self.assertEqual(process.exitcode, 0)
            return data, outcomes
        finally:
            go.set()
            for process in processes:
                if process.is_alive():
                    process.terminate()
                    process.join(10)
            result.close()
            result.join_thread()

    def test_distinct_process_commit_retire_race_has_one_monotonic_outcome(self):
        data, outcomes = self.race(('execute', 'reconcile'))
        status = self.service.manual_item_status(data['requestId'])
        self.assertIn(status['state'], ('saved', 'retired'))
        if status['state'] == 'saved':
            self.assertEqual(self.counts(), (1, 1, 1))
            self.assertTrue(all(row.get('state') == 'saved' for row in outcomes))
        else:
            self.assertEqual(self.counts(), (0, 0, 0))
            self.assertTrue(any(row.get('error') == 'MANUAL_REQUEST_RETIRED' for row in outcomes))
            with self.assertRaises(ManualRecoveryError):
                self.service.execute_manual_item(data)

    def test_distinct_process_exact_duplicate_commits_one_receipt_and_audit(self):
        _, outcomes = self.race(('execute', 'execute'))
        self.assertTrue(all(row.get('state') == 'saved' for row in outcomes))
        self.assertEqual(len({row['receiptId'] for row in outcomes}), 1)
        self.assertEqual(self.counts(), (1, 1, 1))


    def test_exact_legacy_source_without_card_marker_remains_saved_review(self):
        data = self.manual_data()
        saved = self.service.add_manual_item(data)
        altered = copy.deepcopy(saved)
        altered['cards'][0]['row_id'] = uuid.uuid4().hex
        altered['cards'][0].pop('manual_payload_hash')
        self.service.store.save_receipt(altered)
        with self.service.store.db() as db:
            db.execute('DELETE FROM manual_item_requests WHERE request_id=?', (data['requestId'],))
        outcome = self.service.reconcile_manual_item(data)
        self.assertEqual(outcome['state'], 'saved')
        self.assertFalse(outcome['saved']['legacyPayloadHashKnown'])
        with self.assertRaises(ManualRecoveryError) as caught:
            self.service.execute_manual_item(data)
        self.assertEqual(caught.exception.outcome['state'], 'saved')
        self.assertEqual(self.service.store.receipt(saved['id']), altered)

    def test_actual_legacy_offline_profile_reopens_new_journal_without_new_authority(self):
        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder)
            (home / 'settings.json').write_text(json.dumps({'squareLocationId': 'fictional-location'}), encoding='utf-8')
            with patch.object(core, 'SETTINGS_FILE', str(home / 'settings.json')), \
                 patch.object(core, 'OUTPUT_DIR', str(home / 'outputs')):
                legacy = StationService(core, auth_protocol_quiescent=True)
                self.assertEqual(legacy.profile.mode, 'legacy_compatibility')
                data = self.manual_data()
                self.assertEqual(legacy.register_manual_item(data)['state'], 'pending')
                reopened = StationService(core, auth_protocol_quiescent=True)
                self.assertEqual(reopened.profile.mode, 'legacy_compatibility')
                with patch.object(reopened.pricing, 'enqueue_receipt', return_value=None):
                    saved = reopened.execute_manual_item(data)
                self.assertEqual(reopened.manual_item_status(data['requestId'])['saved']['receipt_id'], saved['id'])

    def test_other_local_profile_cannot_see_input_and_return_to_original_recovers(self):
        data = self.manual_data()
        self.register(data)
        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder)
            with patch.object(core, 'SETTINGS_FILE', str(home / 'settings.json')), \
                 patch.object(core, 'OUTPUT_DIR', str(home / 'outputs')):
                other = StationService(core, auth_protocol_quiescent=True)
                status = other.manual_item_status(data['requestId'])
                self.assertEqual(status['state'], 'unknown')
                self.assertNotIn('input', status)
                with self.assertRaises(ManualRecoveryError):
                    other.execute_manual_item(data)
                self.assertEqual(other.store.summaries(), [])
        returned = StationService(core, auth_protocol_quiescent=True)
        self.assertEqual(returned.manual_item_status(data['requestId'])['input']['item'], data['item'])
        with patch.object(returned.pricing, 'enqueue_receipt', return_value=None):
            self.assertEqual(len(returned.execute_manual_item(data)['cards']), 1)


    def test_unknown_profile_schema_stays_rejected_and_pending_ack_cannot_clear_input(self):
        data = self.manual_data()
        self.register(data)
        with self.assertRaises(ManualRecoveryError):
            self.service.acknowledge_manual_item(data)
        self.assertIn('input', self.service.manual_item_status(data['requestId']))
        with self.service.store.db() as db:
            db.execute('CREATE TABLE unexpected_manual_authority (value TEXT)')
        with self.assertRaises(ProfilePolicyError):
            StationService(core, auth_protocol_quiescent=True)

    def test_independent_sqlite_writer_blocks_execute_until_its_transaction_releases(self):
        data = self.manual_data()
        self.register(data)
        context = multiprocessing.get_context('spawn')
        ready, go, result = context.Event(), context.Event(), context.Queue()
        process = context.Process(target=process_operation,
            args=(str(self.root), data, 'execute', ready, go, result))
        try:
            process.start()
            self.assertTrue(ready.wait(20))
            independent = Store(self.service.store.root)
            with independent.db() as db:
                db.execute('BEGIN IMMEDIATE')
                go.set()
                with self.assertRaises(queue.Empty):
                    result.get(timeout=.25)
                self.assertTrue(process.is_alive())
            outcome = result.get(timeout=20)
            process.join(20)
            self.assertEqual(process.exitcode, 0)
            self.assertEqual(outcome['state'], 'saved')
            self.assertEqual(self.counts(), (1, 1, 1))
        finally:
            go.set()
            if process.is_alive():
                process.terminate()
                process.join(10)
            result.close()
            result.join_thread()


    def seed_large_unrelated_history(self):
        base = self.service.import_csv(fixture_station.CSV, 'historical.csv', 'labels')['receipt']
        with self.service.store.db() as db:
            for number in range(10001):
                value = copy.deepcopy(base)
                value['id'] = 'HIST-%05d' % number
                self.service.store.save_receipt_on_connection(db, value)

    def test_large_unrelated_history_does_not_block_registration_or_retirement(self):
        self.seed_large_unrelated_history()
        before = self.counts()
        self.assertGreater(before[0], 10000)
        data = self.manual_data()
        self.assertEqual(self.register(data)['state'], 'pending')
        self.assertTrue(self.service.reconcile_manual_item(data)['provenNotSaved'])
        self.assertEqual(self.counts(), before)

    def test_correlated_legacy_after_large_history_keeps_deleted_saved_source(self):
        self.seed_large_unrelated_history()
        data = self.manual_data()
        saved = self.service.add_manual_item(data)
        deleted = self.service.delete_receipt(saved['id'], saved['revision'])
        with self.service.store.db() as db:
            db.execute('DELETE FROM manual_item_requests WHERE request_id=?', (data['requestId'],))
        before = self.counts()
        recovered = self.service.reconcile_manual_item(data)
        self.assertEqual(recovered['state'], 'saved')
        self.assertEqual(recovered['saved']['receipt_id'], saved['id'])
        self.assertEqual(self.service.store.receipt(saved['id']), deleted)
        self.assertEqual(self.counts(), before)

    def test_candidate_bounds_ambiguity_and_text_false_positives_remain_closed(self):
        data = self.manual_data()
        saved = self.service.add_manual_item(data)
        duplicate = copy.deepcopy(saved)
        duplicate['id'] += '-DUP'
        self.service.store.save_receipt(duplicate)
        with self.service.store.db() as db:
            db.execute('DELETE FROM manual_item_requests WHERE request_id=?', (data['requestId'],))
        for bounds in ({'MAX_LEGACY_ROWS': 1}, {'MAX_LEGACY_BYTES': 1}, {}):
            with self.subTest(bounds=bounds), (patch.multiple('station_manual_recovery', **bounds) if bounds else nullcontext()):
                with self.assertRaises(ManualRecoveryError):
                    self.service.reconcile_manual_item(data)
            self.assertEqual(self.service.manual_item_status(data['requestId'])['state'], 'unknown')
        fresh = self.manual_data()
        noise = copy.deepcopy(saved)
        noise['id'] += '-NOISE'
        noise['source_hash'] = 'unrelated-scanner-source'
        noise['notes'] = 'An unrelated textual mention: ' + self.service.manual_recovery.row_id(fresh['requestId'])
        self.service.store.save_receipt(noise)
        self.assertEqual(self.register(fresh)['state'], 'pending')
        self.assertTrue(self.service.reconcile_manual_item(fresh)['provenNotSaved'])

    def test_first_store_binding_requires_local_resolution_and_terminal_ack(self):
        credentials = {'storeSlug': 'fictional-store', 'email': 'manager@example.invalid', 'password': 'fixture-staff-password'}
        for state in ('pending', 'retired', 'saved'):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as folder:
                home = Path(folder)
                with patch.object(core, 'SETTINGS_FILE', str(home / 'settings.json')), \
                     patch.object(core, 'OUTPUT_DIR', str(home / 'outputs')):
                    service = StationService(core, auth_protocol_quiescent=True)
                    remote = SharedFixtureTransport()
                    service.cloud.transport = remote
                    data = self.manual_data()
                    service.register_manual_item(data)
                    if state == 'retired':
                        service.reconcile_manual_item(data)
                    elif state == 'saved':
                        with patch.object(service.pricing, 'enqueue_receipt', return_value=None):
                            service.execute_manual_item(data)
                    before = service.manual_item_status(data['requestId'])
                    policy = service.profile._root / 'profile-policy.json'
                    policy_bytes = policy.read_bytes()
                    with self.assertRaises(CloudError) as caught:
                        auth_login(service.cloud,credentials)
                    self.assertEqual(caught.exception.code, 'MANUAL_RECOVERY_BEFORE_STORE_BINDING')
                    self.assertEqual(policy.read_bytes(), policy_bytes)
                    self.assertIsNone(service.profile.binding())
                    self.assertIsNone(service.cloud._saved())
                    self.assertEqual(remote.sessions,{})  # available provider revoked only the rejected issued token
                    self.assertEqual(service.manual_item_status(data['requestId']), before)
                    if state != 'saved':
                        self.assertIn('input', before)
                    if state == 'pending':
                        self.assertTrue(service.reconcile_manual_item(data)['provenNotSaved'])
                    service.acknowledge_manual_item(data)
                    self.assertTrue(auth_login(service.cloud,credentials)['signedIn'])
                    self.assertEqual(service.profile.binding()['tenant_id'], fixture_tenant_id('fictional-store'))

    def test_distinct_process_registration_and_first_binding_linearize_without_orphaning(self):
        data = self.manual_data()
        context = multiprocessing.get_context('spawn')
        go, result = context.Event(), context.Queue()
        operations = ('register', 'bind')
        ready = [context.Event(), context.Event()]
        processes = [context.Process(target=process_first_binding,
            args=(str(self.root), data, operation, event, go, result))
            for operation, event in zip(operations, ready)]
        try:
            for process in processes:
                process.start()
            for event in ready:
                self.assertTrue(event.wait(20))
            go.set()
            outcomes = {row['operation']: row for row in (result.get(timeout=20), result.get(timeout=20))}
            for process in processes:
                process.join(20)
                self.assertEqual(process.exitcode, 0)
                self.assertFalse(process.is_alive())
            self.assertEqual(outcomes['register']['state'], 'pending')
            status = self.service.manual_item_status(data['requestId'])
            self.assertEqual(status['state'], 'pending')
            self.assertEqual(status['input']['item'], data['item'])
            if outcomes['bind'].get('state') == 'bound':
                self.assertEqual(self.service.profile.binding()['tenant_id'], fixture_tenant_id('fictional-store'))
            else:
                self.assertEqual(outcomes['bind']['error'], 'MANUAL_RECOVERY_BEFORE_STORE_BINDING')
                self.assertIsNone(self.service.profile.binding())
                self.service.reconcile_manual_item(data)
                self.service.acknowledge_manual_item(data)
                self.service.profile.bind_verified_store(fixture_tenant_id('fictional-store'), SERVICE_ORIGIN)
                self.assertEqual(self.service.profile.binding()['tenant_id'], fixture_tenant_id('fictional-store'))
        finally:
            go.set()
            for process in processes:
                if process.is_alive():
                    process.terminate()
                    process.join(10)
            result.close()
            result.join_thread()

    def test_default_discovery_contains_only_declared_recovery_classes(self):
        suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
        def ids(items):
            values = []
            for item in items:
                values.extend(ids(item)) if isinstance(item, unittest.TestSuite) else values.append(item.id())
            return values
        loaded = ids(suite)
        self.assertEqual(len(loaded), 40)
        self.assertEqual(len(set(loaded)), 40)
        self.assertEqual({value.split('.')[-2] for value in loaded},
                         {'ManualRecoveryServiceTests', 'ManualRecoveryHTTPTests'})


    def test_retained_replay_keeps_unsafe_int_target_and_roundtrip_integrity(self):
        data = self.manual_data(card_num=9007199254740993)
        data.update(receiptId='R-original-opaque-target', revision=9007199254740993)
        registration = self.register(data)
        status = self.service.manual_item_status(data['requestId'])
        raw = status['requestBodyJson']
        replay = json.loads(raw)
        request, body, body_hash = prepare_request(replay, 'ignored current default')
        self.assertEqual(body, raw)
        self.assertEqual(body_hash, registration['bodyHash'])
        self.assertEqual(hashlib.sha256(raw.encode('ascii')).hexdigest(), status['bodyHash'])
        self.assertEqual(request, status['input'])
        self.assertIs(type(replay['item']['card_num']), int)
        self.assertEqual(replay['item']['card_num'], 9007199254740993)
        self.assertEqual(status['inputDisplay']['item']['card_num'], '9007199254740993')
        self.assertEqual(status['inputDisplay']['receiptId'], 'R-original-opaque-target')
        self.assertEqual(status['inputDisplay']['revision'], '9007199254740993')
        self.assertTrue(raw.endswith('"revision":9007199254740993}'))
        rounded = copy.deepcopy(replay)
        rounded['item']['card_num'] = 9007199254740992
        with self.assertRaises(ManualRecoveryError):
            self.service.execute_manual_item(rounded)
        self.assertTrue(self.service.reconcile_manual_item(replay)['provenNotSaved'])
        self.assertEqual(self.service.manual_item_status(data['requestId'])['requestBodyJson'], raw)
        # A matching raw hash alone cannot authorize a changed key/unknown body
        # or a noncanonical retained snapshot. Never expose its new raw field.
        corruptions = [dict(replay, requestId=str(uuid.uuid4())),
                       dict(replay, secret='fictional-never-disclose')]
        encoded = [json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
                   for value in corruptions] + [json.dumps(replay, indent=1)]
        for invalid in encoded:
            with self.subTest(corruption=encoded.index(invalid)):
                with self.service.store.db() as db:
                    db.execute('UPDATE manual_item_requests SET body=?,body_hash=? WHERE request_id=?',
                        (invalid, hashlib.sha256(invalid.encode('ascii')).hexdigest(), data['requestId']))
                with self.assertRaises(ManualRecoveryError) as caught:
                    self.service.manual_item_status(data['requestId'])
                self.assertEqual(caught.exception.code, 'MANUAL_RECOVERY_REQUIRED')
        with self.service.store.db() as db:
            db.execute('UPDATE manual_item_requests SET body=?,body_hash=? WHERE request_id=?',
                       (raw, body_hash, data['requestId']))
        self.assertEqual(self.service.manual_item_status(data['requestId'])['requestBodyJson'], raw)
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_retained_float_replay_keeps_type_zero_sign_and_exponent_forms(self):
        for value, literal in ((1.0, '1.0'), (-0.0, '-0.0'), (1e20, '1e+20'), (1e-7, '1e-07')):
            with self.subTest(literal=literal):
                data = self.manual_data(final_price=value)
                registration = self.register(data)
                status = self.service.manual_item_status(data['requestId'])
                raw = status['requestBodyJson']
                self.assertIn('"final_price":' + literal, raw)
                replay = json.loads(raw)
                self.assertIs(type(replay['item']['final_price']), float)
                self.assertEqual(repr(replay['item']['final_price']), literal)
                self.assertEqual(status['inputDisplay']['item']['final_price'], literal)
                prepared, body, body_hash = prepare_request(replay, 'ignored current default')
                self.assertEqual(prepared, status['input'])
                self.assertEqual(body, raw)
                self.assertEqual(body_hash, registration['bodyHash'])
                if literal in ('1.0', '-0.0'):
                    rounded = copy.deepcopy(replay)
                    rounded['item']['final_price'] = int(value)
                    with self.assertRaises(ManualRecoveryError):
                        self.service.execute_manual_item(rounded)
                self.assertTrue(self.service.reconcile_manual_item(replay)['provenNotSaved'])
                self.assertEqual(self.service.manual_item_status(data['requestId'])['requestBodyJson'], raw)
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_retained_display_preserves_strings_leadingzeros_and_scalar_format(self):
        data = self.manual_data(card_name='Fictional "opaque" \\ item', card_num='007',
            cert_number='000001234', serial_number='0000/A', qty='0002', final_price='1.0', rarity=True)
        data['item']['unknownSecret'] = 'fictional-never-retain'
        self.register(data)
        status = self.service.manual_item_status(data['requestId'])
        replay = json.loads(status['requestBodyJson'])
        display = status['inputDisplay']
        self.assertEqual(set(display), {'game', 'item', 'mode', 'receiptId', 'requestId', 'revision'})
        self.assertEqual(set(display['item']), set(status['input']['item']))
        self.assertTrue(all(type(value) is str for value in display['item'].values()))
        for key in ('card_name', 'card_num', 'cert_number', 'serial_number', 'qty', 'final_price'):
            self.assertEqual(display['item'][key], data['item'][key])
            self.assertIs(type(replay['item'][key]), str)
        self.assertEqual(display['item']['rarity'], 'true')
        self.assertIs(replay['item']['rarity'], True)
        self.assertIsNone(display['receiptId'])
        self.assertIsNone(display['revision'])
        self.assertNotIn('fictional-never-retain', json.dumps(status))
        prepared, body, body_hash = prepare_request(replay, 'ignored current default')
        self.assertEqual(prepared, status['input'])
        self.assertEqual(body, status['requestBodyJson'])
        self.assertEqual(body_hash, status['bodyHash'])

    def test_retained_raw_display_privacy_for_saved_ack_held_unknown_and_lists(self):
        fields = ('input', 'requestBodyJson', 'inputDisplay')
        data = self.manual_data(card_num=9007199254740993)
        registered = self.register(data)
        for outcome in (registered, self.service.manual_item_pending()['operations'][0]):
            for field in fields:
                self.assertNotIn(field, outcome)
        pending = self.service.manual_item_status(data['requestId'])
        self.assertTrue(all(field in pending for field in fields))
        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder)
            with patch.object(core, 'SETTINGS_FILE', str(home / 'settings.json')), \
                 patch.object(core, 'OUTPUT_DIR', str(home / 'outputs')):
                other = StationService(core, auth_protocol_quiescent=True)
            with patch.object(self.service, 'profile', other.profile):
                held = self.service.manual_item_status(data['requestId'])
                self.assertEqual(held['state'], 'held')
                for field in fields:
                    self.assertNotIn(field, held)
        retired = self.service.reconcile_manual_item(json.loads(pending['requestBodyJson']))
        for field in fields:
            self.assertNotIn(field, retired)
        self.assertTrue(all(field in self.service.manual_item_status(data['requestId']) for field in fields))
        acknowledged = self.service.acknowledge_manual_item(data)
        for outcome in (acknowledged, self.service.manual_item_status(data['requestId']),
                        self.service.manual_item_status(str(uuid.uuid4()))):
            for field in fields:
                self.assertNotIn(field, outcome)
        saved_data = self.manual_data()
        saved = self.service.add_manual_item(saved_data)
        for outcome in (self.service.manual_item_status(saved_data['requestId']),
                        self.service.acknowledge_manual_item(saved_data)):
            for field in fields:
                self.assertNotIn(field, outcome)
        self.assertEqual(self.service.store.receipt(saved['id'])['id'], saved['id'])


    def test_DAIM01_auth_tombstone_changes_request_owner_without_changing_journal_owner(self):
        data=self.manual_data(card_name='Private retained original')
        before=self.service.cloud.auth_context()
        registered=self.service.owned_manual_register(data,before)
        self.assertEqual(registered['authContext'],before)
        retained=self.service.manual_item_status(data['requestId'])
        auth_logout(self.service.cloud)
        current=self.service.cloud.auth_context()
        self.assertNotEqual(current,before);self.assertEqual(self.counts(),(0,0,0))
        with self.assertRaises(CloudError) as caught:self.service.owned_manual_status(data['requestId'],before)
        self.assertEqual(caught.exception.code,'AUTH_CONTEXT_CHANGED')
        self.assertEqual(self.service.manual_item_status(data['requestId']),retained)
        recovered=self.service.owned_manual_status(data['requestId'],current)
        self.assertEqual(recovered['authContext'],current);self.assertEqual(recovered['input']['item'],data['item'])
        saved=self.service.owned_manual_execute(data,current)
        self.assertEqual(saved['authContext'],current)
        again=self.service.owned_manual_execute(data,current)
        self.assertEqual(again['receipt']['id'],saved['receipt']['id'])
        self.assertEqual(self.counts(),(1,1,1))

    def test_DAIM02_pending_read_proof_stays_request_bound_after_auth_owner_changes(self):
        data=self.manual_data(card_name='Private earlier snapshot')
        context=self.service.cloud.auth_context()
        self.service.owned_manual_register(data,context)
        snapshot=self.service.owned_manual_pending(context)
        self.assertEqual(snapshot['authContext'],context)
        self.assertEqual(snapshot['operations'][0]['requestId'],data['requestId'])
        self.assertNotIn('input',snapshot['operations'][0])
        detail=self.service.owned_manual_status(data['requestId'],context)
        self.assertEqual(detail['authContext'],context);self.assertEqual(detail['input']['item'],data['item'])
        auth_logout(self.service.cloud)
        current=self.service.cloud.auth_context()
        # The actual old response remains truthful; it is not retrospectively relabeled.
        self.assertEqual(snapshot['authContext'],context);self.assertNotEqual(snapshot['authContext'],current)
        self.assertEqual(detail['authContext'],context);self.assertEqual(detail['input']['item'],data['item'])
        with self.assertRaises(CloudError):self.service.owned_manual_pending(context)
        with self.assertRaises(CloudError):self.service.owned_manual_status(data['requestId'],context)
        self.assertEqual(self.service.owned_manual_pending(current)['authContext'],current)
        self.assertEqual(self.service.owned_manual_status(data['requestId'],current)['input']['item'],data['item'])

    def test_DAIM03_saved_outcome_and_old_reply_survive_auth_during_postcommit_pricing_error(self):
        data=self.manual_data(card_name='Saved before pricing')
        context=self.service.cloud.auth_context()
        self.service.owned_manual_register(data,context)
        enqueue_entered=threading.Event();release_enqueue=threading.Event();auth_done=threading.Event()
        values=[];errors=[];auth_values=[]
        def enqueue(receipt):
            enqueue_entered.set()
            if not release_enqueue.wait(10):raise AssertionError('ENQUEUE_RELEASE_TIMEOUT')
            raise RuntimeError('Owned pricing dispatch failure after local commit')
        def execute():
            try:values.append(self.service.owned_manual_execute(data,context))
            except BaseException as error:errors.append(('execute',type(error).__name__))
        def change_owner():
            try:auth_values.append(auth_logout(self.service.cloud,expected_context=context))
            except BaseException as error:errors.append(('auth',type(error).__name__))
            finally:auth_done.set()
        first=threading.Thread(target=execute,daemon=True);second=threading.Thread(target=change_owner,daemon=True)
        def close():
            release_enqueue.set()
            if first.ident is not None:first.join(10)
            if second.ident is not None:second.join(10)
            self.assertFalse(first.is_alive() or second.is_alive())
        self.addCleanup(close)
        with patch.object(self.service.pricing,'enqueue_receipt',side_effect=enqueue):
            first.start();self.assertTrue(enqueue_entered.wait(5))
            self.assertEqual(self.service.manual_item_status(data['requestId'])['state'],'saved')
            self.assertEqual(self.counts(),(1,1,1))
            second.start()
            self.assertTrue(auth_done.wait(5),'Pricing must not retain the owner guard')
            self.assertFalse(release_enqueue.is_set())
            current=self.service.cloud.auth_context()
            self.assertNotEqual(current,context);self.assertEqual(current['phase'],'SIGNED_OUT')
            release_enqueue.set();first.join(10);second.join(10)
        self.assertFalse(first.is_alive() or second.is_alive());self.assertEqual(errors,[])
        self.assertEqual(len(auth_values),1);self.assertEqual(len(values),1)
        self.assertEqual(values[0]['authContext'],context)
        self.assertEqual(self.service.cloud.auth_context(),current)
        self.assertEqual(self.service.manual_item_status(data['requestId'])['state'],'saved')
        repeated=self.service.owned_manual_execute(data,current)
        self.assertEqual(repeated['receipt']['id'],values[0]['receipt']['id'])
        self.assertEqual(self.counts(),(1,1,1))

    def test_DAIM04_quiescent_upgrade_reconstructs_consumers_and_preserves_real_manual_anchor(self):
        with tempfile.TemporaryDirectory() as folder:
            home=Path(folder)
            with patch.object(core,'SETTINGS_FILE',str(home/'settings.json')), \
                 patch.object(core,'OUTPUT_DIR',str(home/'outputs')):
                old=StationService(core)
                self.addCleanup(old.stop_event.set)
                data=self.manual_data(card_name='Owned pre-protocol journal')
                old.register_manual_item(data)
                before=old.manual_item_status(data['requestId'])
                with old.profile.manual_recovery_guard() as anchor:original_anchor=anchor
                with old.store.db() as db:
                    rows=[dict(row) for row in db.execute('SELECT * FROM manual_item_requests ORDER BY request_id')]
                old.stop_event.set()  # fixture maintenance boundary; no HTTP consumer was started.
                upgraded=StationService(core,auth_protocol_quiescent=True)
                self.addCleanup(upgraded.stop_event.set)
                self.assertEqual(upgraded.profile.auth_protocol()['state'],'READY')
                self.assertEqual(upgraded.cloud.profile.safe_snapshot(),upgraded.profile.safe_snapshot())
                with upgraded.profile.manual_recovery_guard() as anchor:self.assertEqual(anchor,original_anchor)
                with upgraded.store.db() as db:
                    self.assertEqual([dict(row) for row in db.execute('SELECT * FROM manual_item_requests ORDER BY request_id')],rows)
                self.assertEqual(upgraded.manual_item_status(data['requestId']),before)
                current=upgraded.cloud.auth_context()
                proof=upgraded.owned_manual_status(data['requestId'],current)
                self.assertEqual(proof['authContext'],current);self.assertEqual(proof['input']['item'],data['item'])
                # Setup exercises the reconstructed READY consumer, not an old cached policy.
                self.assertIsInstance(upgraded.setup.snapshot(''),dict)


class ManualRecoveryHTTPTests(unittest.TestCase):
    setUpBase = ready_http_setup
    tearDown = unittest.TestCase.tearDown
    post = fixture_station.AdminHTTPTests.post

    def setUp(self):
        self.setUpBase()
        self.pricing = patch.object(self.server.station.pricing, 'enqueue_receipt', return_value=None)
        self.pricing.start()
        self.addCleanup(self.pricing.stop)

    def test_public_register_execute_lookup_reconcile_ack_and_late_execute(self):
        data = {'requestId': str(uuid.uuid4()), 'game': 'Pokemon', 'mode': 'labels',
                'item': {'card_name': 'Fictional card', 'condition': 'Near Mint', 'printing': 'Normal',
                         'final_price': '3.13', 'qty': '1'}}
        blocked = self.post('/api/manual-items', data)
        self.assertEqual(blocked.status_code, 409)
        self.assertEqual(blocked.json()['code'], 'MANUAL_NOT_REGISTERED')
        ack = self.post('/api/manual-items/register', data)
        self.assertEqual(ack.status_code, 200)
        self.assertEqual(ack.json()['state'], 'pending')
        self.assertEqual(self.server.station.store.summaries(), [])
        status = self.client.get(self.base + '/api/manual-items/requests/' + data['requestId'])
        self.assertEqual(status.json()['bodyHash'], ack.json()['bodyHash'])
        retired = self.post('/api/manual-items/reconcile', data)
        self.assertTrue(retired.json()['provenNotSaved'])
        self.assertEqual(self.post('/api/manual-items', data).status_code, 409)
        acknowledged = self.post('/api/manual-items/acknowledge', {'requestId': data['requestId']})
        self.assertTrue(acknowledged.json()['acknowledged'])
        self.assertEqual(self.client.get(self.base + '/api/manual-items/pending').json()['operations'], [])
        self.assertEqual(self.client.get(self.base + '/api/manual-items/requests/' + data['requestId'] + '?other=1').status_code, 400)

    def test_registered_public_save_keeps_successful_receipt_response_shape(self):
        data = {'requestId': str(uuid.uuid4()), 'game': 'Magic', 'mode': 'labels',
                'item': {'card_name': 'Fictional card', 'condition': 'Near Mint', 'printing': 'Normal',
                         'final_price': '3.13', 'qty': '1'}}
        self.assertEqual(self.post('/api/manual-items/register', data).status_code, 200)
        saved = self.post('/api/manual-items', data)
        self.assertEqual(saved.status_code, 200)
        self.assertEqual(set(saved.json()), {'receipt','authContext'});self.assertEqual(saved.json()['authContext'],self.manual_context)
        self.assertEqual(len(saved.json()['receipt']['cards']), 1)


    def test_unregistered_public_save_message_keeps_legacy_outcome_unknown(self):
        data = {'requestId': str(uuid.uuid4()), 'game': 'Magic', 'mode': 'labels',
                'item': {'card_name': 'Fictional old card', 'condition': 'Near Mint', 'printing': 'Normal',
                         'final_price': '3.13', 'qty': '1'}}
        saved = self.server.station.add_manual_item(data)  # trusted pre-upgrade fixture seam
        with self.server.station.store.db() as db:
            db.execute('DELETE FROM manual_item_requests WHERE request_id=?', (data['requestId'],))
        denied = self.post('/api/manual-items', data)
        self.assertEqual(denied.status_code, 409)
        self.assertEqual(denied.json()['code'], 'MANUAL_NOT_REGISTERED')
        self.assertEqual(denied.json()['manualOutcome']['state'], 'unknown')
        self.assertFalse(denied.json()['manualOutcome']['provenNotSaved'])
        self.assertIn('No new save was attempted', denied.json()['errors'][0])
        self.assertEqual(self.server.station.store.receipt(saved['id']), saved)

    def test_public_status_raw_replay_preserves_unsafe_int_and_float_save_once(self):
        data = {'requestId': str(uuid.uuid4()), 'game': 'Magic', 'mode': 'labels',
                'item': {'card_name': 'Fictional exact replay', 'card_num': 9007199254740993,
                         'condition': 'Near Mint', 'printing': 'Normal',
                         'final_price': 1.0, 'qty': '1'}}
        self.assertEqual(self.post('/api/manual-items/register', data).status_code, 200)
        status = self.client.get(self.base + '/api/manual-items/requests/' + data['requestId']).json()
        raw = status['requestBodyJson']
        self.assertEqual(status['inputDisplay']['item']['card_num'], '9007199254740993')
        self.assertEqual(status['inputDisplay']['item']['final_price'], '1.0')
        self.assertEqual(hashlib.sha256(raw.encode('ascii')).hexdigest(), status['bodyHash'])
        rounded = json.loads(raw)
        rounded['item']['final_price'] = 1
        self.assertEqual(self.post('/api/manual-items', rounded).status_code, 409)
        with patch.object(core, 'upload_to_square') as provider:
            first = self.client.post(self.base + '/api/manual-items', data=raw,
                                     headers={'Content-Type': 'application/json'})
            self.assertEqual(first.status_code, 200, first.text)
            again = self.client.post(self.base + '/api/manual-items', data=raw,
                                     headers={'Content-Type': 'application/json'})
            self.assertEqual(again.status_code, 200, again.text)
            self.assertEqual(first.json()['receipt']['id'], again.json()['receipt']['id'])
            self.assertEqual(first.json()['receipt']['cards'][0]['card_num'], '9007199254740993')
            provider.assert_not_called()
        with self.server.station.store.db() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM receipts').fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT count(*) FROM events WHERE kind='manual_item'").fetchone()[0], 1)
        saved = self.client.get(self.base + '/api/manual-items/requests/' + data['requestId']).json()
        for field in ('input', 'requestBodyJson', 'inputDisplay'):
            self.assertNotIn(field, saved)
