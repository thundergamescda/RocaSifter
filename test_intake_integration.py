"""Isolated receipt/CLI tests for real multi-game scanner and manual intake paths."""
import csv
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
import uuid
from unittest.mock import patch

import roca_to_square as core
from station_service import StationService
from station_store import StationError
from intake_manifest import source_lines
from intake_physical_identity import physical_key_v2
from scanner_adapters import normalize_manual_card


def fixture(headers, *rows):
    output = io.StringIO(newline='');writer = csv.writer(output)
    writer.writerow(headers);writer.writerows(rows)
    return output.getvalue()


class IntakeIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        # Supported fictional legacy evidence; no token or installed edition is used.
        (self.root / 'settings.json').write_text(
            json.dumps({'squareLocationId': 'fixture-location'}), encoding='utf-8')
        (self.root / 'roca_edition.json').write_text(
            json.dumps({'edition': 'standard'}), encoding='utf-8')
        self.patches = [patch.object(core, 'SETTINGS_FILE', str(self.root / 'settings.json')),
                        patch.object(core, 'OUTPUT_DIR', str(self.root / 'outputs')),
                        patch.object(core.requests, 'get', side_effect=AssertionError('Live network forbidden')),
                        patch.object(core.requests, 'post', side_effect=AssertionError('Live network forbidden'))]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)
        self.service = StationService(core)
        self.assertEqual(self.service.profile.mode, 'legacy_compatibility')
        self.assertEqual(self.service.edition, 'standard')
        self.service.store.put('preferences', self.service.preferences() | {'pricingEnabled': False})

    def test_mixed_game_file_survives_receipt_save_and_duplicate_retry(self):
        games = ['Pokémon', 'Magic: The Gathering', 'Riftbound', 'One Piece', 'Union Arena', 'Gundam', 'Sports', 'Flesh and Blood']
        text = fixture(['Card Name', 'Game', 'Set', 'Card Number', 'Price', 'Quantity'],
                       *[['Same', game, 'Same Set', '001', '3.13', 1] for game in games])
        receipt = self.service.import_csv(text, 'multi-scanner.csv', 'labels')['receipt']
        self.assertTrue(receipt['mixed_games']);self.assertEqual(receipt['pricing_game'], '')
        self.assertEqual(len({c['sku'] for c in receipt['cards']}), len(games))
        self.assertEqual(receipt['cards'][0]['final_price'], 3.13)
        source_ids = [c['source_ids'] for c in receipt['cards']]
        receipt = self.service.save_receipt(receipt['id'], receipt)
        self.assertEqual([c['source_ids'] for c in receipt['cards']], source_ids)
        replay = self.service.import_csv(text, 'renamed.csv', 'labels')
        self.assertTrue(replay['duplicate']);self.assertEqual(replay['receipt']['id'], receipt['id'])

    def test_market_only_rows_cannot_be_reviewed_labeled_received_or_traded_as_zero(self):
        text = 'Name,Game,Market Price,Quantity\nA,Gundam,9.99,1\n'
        receipt = self.service.import_csv(text, 'unpriced.csv', 'trade')['receipt']
        card = receipt['cards'][0]
        self.assertTrue(card['price_missing']);self.assertEqual(card['market_price_cents'], 999)
        card['reviewed'] = True
        receipt = self.service.save_receipt(receipt['id'], receipt)
        self.assertFalse(receipt['cards'][0]['reviewed'])
        self.assertTrue(receipt['cards'][0]['price_missing'])
        with self.assertRaisesRegex(StationError, 'selling price'):
            self.service.review_cards(receipt['id'], {'revision': receipt['revision'],
                'rowIds': [receipt['cards'][0]['row_id']]})
        # Even a persisted legacy/bad review flag cannot bypass action boundaries.
        receipt['cards'][0]['reviewed'] = True;receipt['inventory_intent'] = 'new'
        self.service.store.save_receipt(receipt)
        actions = ((lambda:self.service.labels(receipt['id']), 'selling price'),
                   (lambda:self.service.receive(receipt['id']), 'selling price'),
                   (lambda:self.service.accept_buy(receipt['id'], 'credit'), 'Review all included cards'))
        for action, message in actions:
            with self.assertRaisesRegex(StationError, message):action()
        core.requests.get.assert_not_called()
        core.requests.post.assert_not_called()

    def test_explicit_positive_price_or_deliberate_zero_confirmation_unlocks_review(self):
        text = 'Name,Game,Market Price,Quantity\nA,Gundam,9.99,1\n'
        first = self.service.import_csv(text, 'unpriced.csv', 'labels')['receipt']
        first['cards'][0].update(final_price=8.13, reviewed=True)
        first = self.service.save_receipt(first['id'], first)
        self.assertFalse(first['cards'][0]['price_missing'])
        self.assertFalse(first['cards'][0]['reviewed'])
        first = self.service.review_cards(first['id'], {'revision': first['revision'],
            'rowIds': [first['cards'][0]['row_id']]})
        self.assertTrue(first['cards'][0]['reviewed'])
        self.assertEqual(self.service.approved_cards(first)[0]['final_price'], 8.13)
        second = self.service.import_csv(text, 'second.csv', 'labels', new_delivery=True)['receipt']
        second['cards'][0].update(price_confirmed=True, final_price=0, reviewed=True)
        second = self.service.save_receipt(second['id'], second)
        self.assertFalse(second['cards'][0]['price_missing'])
        self.assertFalse(second['cards'][0]['reviewed'])
        second = self.service.review_cards(second['id'], {'revision': second['revision'],
            'rowIds': [second['cards'][0]['row_id']]})
        self.assertTrue(second['cards'][0]['reviewed'])
        self.assertEqual(self.service.approved_cards(second)[0]['final_price'], 0)

    def test_stock_snapshot_is_explicit_and_never_automatically_received(self):
        text = 'Product Name,Product Line,Total Quantity,TCG Marketplace Price\nA,Magic,20,1\n'
        with self.assertRaisesRegex(StationError, 'snapshot'):
            self.service.import_csv(text, 'inventory.csv', 'labels')
        self.assertEqual(self.service.store.summaries(), [])
        receipt = self.service.import_csv(text, 'inventory.csv', 'labels',
            intake_options={'confirm_snapshot': True})['receipt']
        self.assertEqual(receipt['cards'][0]['qty'], 20)
        self.assertTrue(receipt['intake_summary']['requires_quantity_confirmation'])
        self.assertEqual(receipt['inventory_status'], 'not_received')

    def test_manual_required_games_and_slab_metadata_survive_save_and_lock(self):
        for game in ('pokemon', 'magic', 'riftbound', 'onepiece', 'unionarena', 'gundam', 'sports'):
            data = {'requestId': str(uuid.uuid4()), 'mode': 'labels', 'game': game,
                    'item': {'card_name': 'Fictional Player', 'final_price': '85.13', 'qty': 1,
                             'condition': 'Graded', 'printing': 'Gold Refractor', 'grader': 'PSA', 'grade': '10',
                             'cert_number': '0000123456', 'serial_number': '03/10', 'year': '2024', 'manufacturer': 'Fixture'}}
            receipt = self.service.add_manual_item(data)
            card = receipt['cards'][0]
            self.assertEqual(card['condition'], 'PSA 10')
            self.assertEqual(card['game'], game)
            self.assertEqual(card['cert_number'], '0000123456')
            old_sku = card['sku'];card['cert_number'] = '0000123457'
            card['price_approval'] = {'retail': {'test': True}}
            self.service.store.save_receipt(receipt)
            receipt['cards'][0]['cert_number'] = '0000123458'
            receipt = self.service.save_receipt(receipt['id'], receipt)
            self.assertNotEqual(receipt['cards'][0]['sku'], old_sku)
            self.assertNotIn('price_approval', receipt['cards'][0])
            self.assertEqual(receipt['cards'][0]['serial_number'], '03/10')
            receipt['inventory_status'] = 'received';self.service.store.save_receipt(receipt)
            receipt['cards'][0]['cert_number'] = '0000123459'
            with self.assertRaisesRegex(StationError, 'locked'):
                self.service.save_receipt(receipt['id'], receipt)

    def test_marketplace_ids_never_become_square_overrides_after_save(self):
        text = 'SKU,Name,Product ID,Language,Printing,Condition,Quantity,Price\n000001234567,A,00042,English,Foil,NM,2,1.13\n'
        receipt = self.service.import_csv(text, 'app.csv', 'labels')['receipt']
        expected = receipt['cards'][0]['source_ids']
        self.assertEqual(expected['tcgplayer_sku'], '000001234567')
        self.assertEqual(receipt['cards'][0]['sku_override'], '')
        receipt = self.service.save_receipt(receipt['id'], receipt)
        self.assertEqual(receipt['cards'][0]['source_ids'], expected)
        self.assertEqual(receipt['cards'][0]['sku_override'], '')

    def test_sport_and_league_survive_csv_manual_save_and_original_manifest(self):
        text=fixture(['Name','Game','Set','Number','Sport','League','Price','Quantity'],
                     ['Player A','Sports','Set A','001',' Baseball ',' NCAA ','1.13',1])
        imported=self.service.import_csv(text,'sports.csv','labels')['receipt']
        manual=self.service.add_manual_item({'requestId':str(uuid.uuid4()),'mode':'labels','game':'sports',
            'item':{'card_name':'Player B','card_set':'Set B','card_num':'002','condition':'Near Mint',
                    'printing':'Normal','language':'English','sport':'Hockey','league':'NHL','final_price':'4.25','qty':1}})
        for receipt,sport,league in ((imported,'Baseball','NCAA'),(manual,'Hockey','NHL')):
            with self.subTest(sport=sport):
                saved=self.service.save_receipt(receipt['id'],receipt)
                self.assertEqual((saved['cards'][0]['sport'],saved['cards'][0]['league']),(sport,league))
                identity=source_lines(saved['source_manifest'])[0]['identity']
                self.assertEqual((identity['sport'],identity['league']),(sport,league))
                stored=self.service.store.receipt(saved['id'])
                self.assertEqual((stored['cards'][0]['sport'],stored['cards'][0]['league']),(sport,league))

    def test_sport_league_edits_change_physical_review_and_lock_after_receiving(self):
        receipt=self.service.import_csv('Name,Game,Price,Sport,League\nPlayer A,Sports,1,Baseball,NCAA\n','physical-sports.csv','labels')['receipt']
        receipt=self.service.review_cards(receipt['id'],{'revision':receipt['revision'],
            'rowIds':[receipt['cards'][0]['row_id']]})
        self.assertTrue(receipt['cards'][0]['reviewed'])
        old_key=physical_key_v2(receipt['cards'][0]);old_sku=receipt['cards'][0]['sku']
        receipt['cards'][0].update(sport='Hockey',league='NHL')
        saved=self.service.save_receipt(receipt['id'],receipt)
        self.assertEqual((saved['cards'][0]['sport'],saved['cards'][0]['league']),('Hockey','NHL'))
        self.assertNotEqual(physical_key_v2(saved['cards'][0]),old_key)
        self.assertEqual(saved['cards'][0]['sku'],old_sku)
        self.assertFalse(saved['cards'][0]['reviewed'])
        self.assertIs(saved['cards'][0]['physical_review_required'],True)
        original=source_lines(saved['source_manifest'])[0]['identity']
        self.assertEqual((original['sport'],original['league']),('Baseball','NCAA'))
        saved['inventory_status']='received';self.service.store.save_receipt(saved)
        saved['cards'][0]['league']='NCAA'
        with self.assertRaisesRegex(StationError,'locked'):self.service.save_receipt(saved['id'],saved)

    def test_app_identifier_conflict_is_atomic_before_receipt_creation(self):
        text='Name,Game,Price,Quantity,SKU,TCGplayer ID\nA,Magic,1,1,000111,000111\nB,Magic,2,1,000222,000333\n'
        before=self.service.store.summaries()
        with self.assertRaisesRegex(StationError,'TCGplayer'):
            self.service.import_csv(text,'conflicting-identifiers.csv','labels',intake_options={'adapter':'tcgplayer_app'})
        self.assertEqual(self.service.store.summaries(),before)

    def test_legacy_locked_rows_allow_storage_edits_but_not_new_physical_facts(self):
        for status,purchase in (('received',None),('not_received',{'offer':'cash','amount':1.0,'items':[]})):
            with self.subTest(status=status,purchased=bool(purchase)):
                receipt=self.service.import_csv('Name,Game,Price\nLegacy '+status+',Magic,1\n','legacy.csv','labels')['receipt']
                for key in ('sport','league'):receipt['cards'][0].pop(key,None)
                receipt.update(inventory_status=status,purchase=purchase)
                self.service.store.save_receipt(receipt)
                receipt['cards'][0]['storage_location']='Shelf B'
                saved=self.service.save_receipt(receipt['id'],receipt)
                self.assertEqual(saved['cards'][0]['storage_location'],'Shelf B')
                self.assertEqual((saved['cards'][0]['sport'],saved['cards'][0]['league']),('',''))
                for field in ('sport','league'):
                    changed=self.service.store.receipt(saved['id'])
                    changed['cards'][0][field]='New physical detail'
                    with self.assertRaisesRegex(StationError,'locked'):
                        self.service.save_receipt(changed['id'],changed)

    def test_legacy_manual_request_retries_reuse_the_saved_item(self):
        from station_manual_recovery import ManualRecoveryError

        data={'requestId':str(uuid.uuid4()),'mode':'labels','game':'magic',
              'item':{'card_name':'Legacy Manual','final_price':'4.25','qty':1}}
        # A genuine historical Store save has no R4 request-journal entry.
        # Its validated pre-save hash predates the optional sport/league keys.
        legacy=normalize_manual_card(dict(data['item'],game='magic',game_label='Magic: The Gathering'),
                                     game='Magic: The Gathering')
        legacy.update(row_id=uuid.uuid5(uuid.NAMESPACE_URL,'roca-manual:'+data['requestId']).hex,
                      entry_source='manual',include=True,reviewed=False,
                      price_missing=False,price_confirmed=True)
        legacy=self.service.validate_card(legacy)
        for key in ('sport','league'):legacy.pop(key,None)
        old_hash=hashlib.sha256(json.dumps(legacy,sort_keys=True).encode()).hexdigest()
        legacy['manual_payload_hash']=old_hash
        preferences=self.service.preferences()
        receipt={'id':'R-LEGACY-'+uuid.uuid4().hex[:12].upper(),
                 'source_hash':'manual:'+data['requestId'],'source_name':'Manual entry',
                 'title':'Legacy Manual','created':'2020-01-01T00:00:00Z','mode':'labels',
                 'cards':[legacy],'inventory_status':'not_received','inventory_intent':None,
                 'purchase':None,'requires_purchase':False,'customer_reference':'',
                 'notes':'','channel':'tcgplayer','storage_strategy':'bin','storage_location':'',
                 'prepared':False,'intake_source':'manual-item','pickup_pending':False,
                 'cash_percent':preferences['cashPercent'],'credit_percent':preferences['creditPercent'],
                 'pricing_game':'magic','mixed_games':False,'files':{},'error':''}
        self.service.store.save_receipt(receipt)

        def saved_state():
            with self.service.store.db() as db:
                receipts=[dict(row) for row in db.execute('SELECT * FROM receipts ORDER BY id')]
                journal=[dict(row) for row in db.execute('SELECT * FROM manual_item_requests ORDER BY request_id')]
            return receipts,journal

        original_receipts,empty_journal=saved_state()
        self.assertEqual(len(original_receipts),1)
        self.assertEqual(empty_journal,[])
        original_receipt=self.service.store.receipt(receipt['id'])
        before=self.service.store.summaries()
        self.assertEqual(len(before),1)
        replay=self.service.add_manual_item(data)
        self.assertEqual(replay['id'],receipt['id'])
        self.assertEqual(len(replay['cards']),1)
        self.assertEqual(replay,original_receipt)
        self.assertEqual(self.service.store.summaries(),before)
        correlated_receipts,journal=saved_state()
        self.assertEqual(correlated_receipts,original_receipts)
        self.assertEqual(len(journal),1)
        self.assertEqual(journal[0]['request_id'],data['requestId'])
        self.assertEqual(journal[0]['state'],'saved')
        self.assertIsNone(journal[0]['body'])
        self.assertEqual(journal[0]['receipt_id'],receipt['id'])
        self.assertEqual(journal[0]['row_id'],legacy['row_id'])
        self.assertEqual(journal[0]['payload_hash'],old_hash)
        self.assertEqual(journal[0]['receipt_revision'],original_receipt['revision'])
        self.assertEqual(journal[0]['receipt_hash'],
                         hashlib.sha256(original_receipts[0]['body'].encode()).hexdigest())
        saved_outcome=self.service.manual_recovery.status(data['requestId'])
        self.assertEqual(saved_outcome['state'],'saved')
        self.assertIs(saved_outcome['identityMatches'],True)
        self.assertIs(saved_outcome['saved']['legacyPayloadHashKnown'],True)
        self.assertEqual(saved_outcome['saved']['receipt_id'],receipt['id'])
        correlated_state=(correlated_receipts,journal)
        for field in ('sport','league'):
            changed=dict(data,item=dict(data['item'],**{field:'New physical detail'}))
            with self.assertRaises(ManualRecoveryError) as caught:
                self.service.add_manual_item(changed)
            self.assertIsInstance(caught.exception,StationError)
            self.assertEqual(caught.exception.code,'MANUAL_ALREADY_SAVED_REVIEW',field)
            self.assertEqual(caught.exception.status,409,field)
            self.assertEqual(caught.exception.outcome,saved_outcome,field)
            self.assertEqual(saved_state(),correlated_state,field)
            self.assertEqual(self.service.store.receipt(receipt['id']),original_receipt,field)
            self.assertEqual(self.service.store.summaries(),before,field)
            self.assertEqual(self.service.manual_recovery.status(data['requestId']),saved_outcome,field)

    def test_card_game_edits_keep_batch_scope_consistent_and_cannot_erase_identity(self):
        text = 'Name,Game,Price,Quantity\nA,Gundam,1,1\nB,Gundam,2,1\n'
        receipt = self.service.import_csv(text, 'games.csv', 'labels')['receipt']
        receipt['cards'][0]['game'] = 'riftbound';receipt['cards'][0]['game_label'] = 'Riftbound'
        receipt = self.service.save_receipt(receipt['id'], receipt)
        self.assertTrue(receipt['mixed_games']);self.assertEqual(receipt['pricing_game'], '')
        receipt['cards'][0]['game'] = ''
        with self.assertRaisesRegex(StationError, 'explicit game'):
            self.service.save_receipt(receipt['id'], receipt)
    def test_legacy_sku_and_explicit_square_override_are_preserved(self):
        legacy = {'card_name': 'Card', 'card_num': '001', 'card_set': 'Set', 'condition': 'NM',
                  'printing': 'Normal', 'language': 'English'}
        expected = core.generate_sku('Card', '001', 'NM', 'Normal', 0, 'English', 'Set')
        self.assertEqual(core.generate_card_sku(legacy), expected)
        text = 'Name,Game,Price,Quantity,Square SKU\nCard,Gundam,1,1,000001234567\n'
        receipt = self.service.import_csv(text, 'mapped.csv', 'labels')['receipt']
        receipt = self.service.save_receipt(receipt['id'], receipt)
        self.assertEqual(receipt['cards'][0]['sku'], '000001234567')

    def test_cli_strictness_and_legacy_quarter_price_behavior(self):
        path = self.root / 'scan.csv'
        path.write_text('Card Name,Price,Bin,Qty\nA,1.13,1,1\n')
        self.assertEqual(core.parse_roca_csv(str(path))[0]['final_price'], 1.25)
        for text in ('Card Name,Price,Bin,Qty\nA,-12.00,1,1\n',
                     'Card Name,Market Price,Bin,Qty\nA,12.00,1,1\n'):
            path.write_text(text)
            with self.assertRaises(ValueError):core.parse_roca_csv(str(path))

    def test_malformed_import_is_atomic_and_source_errors_are_actionable(self):
        text = 'Name,Price,Quantity\nGood,1,1\nBad,-1,1\n'
        with self.assertRaisesRegex(StationError, 'row 3'):
            self.service.import_csv(text, 'bad.csv', 'labels')
        self.assertEqual(self.service.store.summaries(), [])


if __name__ == '__main__':unittest.main(verbosity=2)
