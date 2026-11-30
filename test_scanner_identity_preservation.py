"""Independent scanner/research identity preservation oracles.

Authored from the agreed field/promotion contract and existing public tests,
without reading the production correction. This source has not been imported,
parsed, compiled, or executed. Runtime admission remains a separate decision.
"""
import copy
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import unittest
from urllib.parse import parse_qs, urlsplit

from scanner_adapters import (
    IntakeValidationError, identity_key, normalize_manual_card, parse_csv,
    parse_csv_strict,
)
from intake_physical_identity import physical_facts_v2, physical_key_v2
from pricing_review import (
    Identity, REQUIRED_SOURCES, lookup_links, rejected_reason, review,
)


CSV_FIELDS = (
    'Card Name', 'Card #', 'Set Code', 'Condition', 'Printing', 'Language',
    'Quantity', 'Price', 'Game',
)
CSV_CARD = {
    'Card Name': 'Alpha', 'Card #': '001', 'Set Code': 'SET1',
    'Condition': 'Near Mint', 'Printing': 'Normal', 'Language': 'English',
    'Quantity': '1', 'Price': '2.50', 'Game': 'Pokemon',
}
CARD = {
    'card_name': 'Alpha', 'card_num': '001', 'card_set': 'SET1',
    'condition': 'Near Mint', 'printing': 'Normal', 'language': 'English',
    'qty': 1, 'final_price': 2.5, 'game': 'pokemon',
}
NOW = datetime(2026, 11, 14, 12, 0, tzinfo=timezone.utc)


def source(*rows, extra_headers=()):
    headers = CSV_FIELDS + tuple(extra_headers)
    stream = io.StringIO(newline='')
    writer = csv.writer(stream)
    writer.writerow(headers)
    for changes in rows:
        values = CSV_CARD | changes
        writer.writerow([values.get(header, '') for header in headers])
    return stream.getvalue()


def evidence(card):
    rows = []
    for source_name in REQUIRED_SOURCES:
        for number in range(3 if source_name in ('tcg_sales', 'ebay_sold') else 1):
            url = (
                'https://www.tcgplayer.com/product/fictional'
                if source_name.startswith('tcg') else
                'https://www.pricecharting.com/game/fictional'
                if source_name == 'pricecharting' else
                'https://www.ebay.com/itm/fictional'
            )
            rows.append({
                'source': source_name, 'record_id': f'{source_name}-{number}',
                'identity': copy.deepcopy(card), 'currency': 'USD',
                'price_basis': 'item', 'amount': 10 + number / 10,
                'observed_at': NOW.isoformat(),
                'sold_at': (NOW - timedelta(days=2)).isoformat(),
                'url': url, 'attribution': 'exact', 'is_lot': False,
                'quantity': 1, 'graded': False, 'signed': False,
                'altered': False, 'proxy': False,
                'sale_price_verified': True, 'active': True,
                'guide_verified': True,
            })
    return rows


class ScannerIdentityPreservationTests(unittest.TestCase):
    def test_001_csv_and_manual_keep_metadata_and_game_namespaces(self):
        games = (
            ('Pokemon', 'pokemon'), ('Magic', 'magic'),
            ('Riftbound', 'riftbound'), ('One Piece', 'onepiece'),
            ('Union Arena', 'unionarena'), ('Gundam', 'gundam'),
            ('Sports', 'sports'), ('Flesh and Blood', 'other:flesh-and-blood'),
        )
        for game_name, expected_game in games:
            with self.subTest(game=game_name):
                csv_card = parse_csv_strict(source(
                    {'Game': game_name, 'Sport': '  Baseball  ',
                     'League': '  North  League  '},
                    extra_headers=('Sport', 'League'),
                )).cards[0]
                manual = normalize_manual_card(CARD | {
                    'game': game_name, 'sport': '  Baseball  ',
                    'league': '  North  League  ',
                })
                for card in (csv_card, manual):
                    self.assertEqual(card['game'], expected_game)
                    self.assertEqual(card['sport'], 'Baseball')
                    self.assertEqual(card['league'], 'North  League')
                    self.assertEqual((card['qty'], card['price_cents']), (1, 250))
                    self.assertFalse(card['reviewed'])
                    self.assertTrue(card['include'])

    def test_002_custom_sport_and_league_mapping_is_authoritative(self):
        preview = parse_csv_strict(source(
            {'Sport': 'Wrong Sport', 'League': 'Wrong League',
             'Discipline': '  Baseball  ', 'Competition': '  NCAA  '},
            extra_headers=('Sport', 'League', 'Discipline', 'Competition'),
        ), adapter='mapped', column_mapping={
            'sport': 'Discipline', 'league': 'Competition',
        })
        card = preview.cards[0]
        self.assertEqual((card['sport'], card['league']), ('Baseball', 'NCAA'))
        self.assertFalse(any(issue.code == 'alias_conflict' for issue in preview.issues))

    def test_003_csv_limits_and_controls_reject_the_whole_batch(self):
        maximum = 'X' * 100
        accepted = parse_csv_strict(source(
            {'Sport': maximum, 'League': maximum},
            extra_headers=('Sport', 'League'),
        )).cards[0]
        self.assertEqual((accepted['sport'], accepted['league']), (maximum, maximum))
        for header in ('Sport', 'League'):
            for invalid in ('X' * 101, 'North\x01League'):
                with self.subTest(header=header, invalid=repr(invalid)):
                    text = source(
                        {'Sport': 'Baseball', 'League': 'NCAA'},
                        {'Sport': 'Baseball', 'League': 'NCAA', header: invalid},
                        extra_headers=('Sport', 'League'),
                    )
                    preview = parse_csv(text)
                    self.assertFalse(preview.can_import)
                    self.assertEqual(len(preview.cards), 1)
                    self.assertTrue(any(
                        issue.severity == 'error' and issue.row == 3
                        for issue in preview.issues
                    ))
                    with self.assertRaises(IntakeValidationError):
                        parse_csv_strict(text)

    def test_004_manual_limits_and_controls_use_the_same_boundary(self):
        maximum = 'X' * 100
        accepted = normalize_manual_card(CARD | {'sport': maximum, 'league': maximum})
        self.assertEqual((accepted['sport'], accepted['league']), (maximum, maximum))
        for field in ('sport', 'league'):
            for invalid in ('X' * 101, 'North\x01League'):
                with self.subTest(field=field, invalid=repr(invalid)):
                    with self.assertRaises(IntakeValidationError):
                        normalize_manual_card(CARD | {field: invalid})

    def test_005_full_physical_facts_separate_unchanged_legacy_fingerprints(self):
        first = normalize_manual_card(CARD | {'sport': 'Baseball', 'league': 'NCAA'})
        for change in (
            {'sport': 'Basketball'}, {'league': 'Professional'},
            {'sport': 'baseball'},
        ):
            with self.subTest(change=change):
                other = normalize_manual_card(CARD | {
                    'sport': 'Baseball', 'league': 'NCAA', **change,
                })
                self.assertEqual(first['intake_identity'], other['intake_identity'])
                self.assertEqual(identity_key(first), identity_key(other))
                self.assertNotEqual(physical_key_v2(first), physical_key_v2(other))
                facts = physical_facts_v2(other)
                self.assertEqual(facts['sport'], other['sport'])
                self.assertEqual(facts['league'], other['league'])

    def test_006_app_identifier_conflicts_include_leading_zeros_and_are_atomic(self):
        for app_sku, explicit_id in (
            ('000111', '000222'), ('000111', '111'), ('ID-A', 'id-a'),
        ):
            with self.subTest(app_sku=app_sku, explicit_id=explicit_id):
                text = source(
                    {'SKU': '000100', 'TCGplayer ID': '000100'},
                    {'SKU': app_sku, 'TCGplayer ID': explicit_id},
                    extra_headers=('SKU', 'TCGplayer ID'),
                )
                preview = parse_csv(text, adapter='tcgplayer_app')
                self.assertFalse(preview.can_import)
                self.assertEqual(len(preview.cards), 1)
                self.assertEqual(preview.cards[0]['source_ids']['tcgplayer_sku'], '000100')
                self.assertTrue(any(
                    issue.severity == 'error' and issue.row == 3
                    for issue in preview.issues
                ))
                with self.assertRaises(IntakeValidationError):
                    parse_csv_strict(text, adapter='tcgplayer_app')

    def test_007_app_sku_only_agreement_and_explicit_id_only_remain_valid(self):
        for app_sku, explicit_id, expected in (
            ('000111', '', '000111'),
            ('  000111  ', '  000111  ', '000111'),
            ('', '000222', '000222'),
        ):
            with self.subTest(app_sku=app_sku, explicit_id=explicit_id):
                card = parse_csv_strict(source(
                    {'SKU': app_sku, 'TCGplayer ID': explicit_id},
                    extra_headers=('SKU', 'TCGplayer ID'),
                ), adapter='tcgplayer_app').cards[0]
                self.assertEqual(card['source_ids'], {'tcgplayer_sku': expected})
                self.assertEqual(card['sku_override'], '')

    def test_008_canonical_and_inventory_identifier_namespaces_stay_independent(self):
        text = source(
            {'SKU': '000111', 'TCGplayer ID': '000222',
             'Square SKU': '001234567890'},
            extra_headers=('SKU', 'TCGplayer ID', 'Square SKU'),
        )
        for adapter in ('canonical', 'tcgplayer_inventory'):
            with self.subTest(adapter=adapter):
                card = parse_csv_strict(text, adapter=adapter).cards[0]
                self.assertEqual(card['source_ids'], {
                    'source_sku': '000111', 'tcgplayer_sku': '000222',
                    'square_sku': '001234567890',
                })
                self.assertEqual(card['sku_override'], '001234567890')

    def test_009_empty_new_fields_keep_the_explicit_old_cache_hash(self):
        old_facts = {
            'game': 'pokemon', 'name': 'alpha', 'card_set': 'set',
            'number': '001', 'finish': 'normal', 'condition': 'near mint',
            'language': 'english', 'grader': '', 'grade': '',
            'grade_qualifier': '', 'cert_number': '', 'serial_number': '',
            'year': '', 'manufacturer': '', 'team': '', 'player': '',
            'custom_game_label': '', 'ambiguous_grading': '',
        }
        self.assertEqual(len(old_facts), 18)
        expected = hashlib.sha256(json.dumps(
            old_facts, sort_keys=True, ensure_ascii=False,
        ).encode()).hexdigest()
        positional = ('pokemon', 'alpha', 'set', '001', 'normal', 'near mint', 'english')
        legacy = Identity(*positional)
        explicit_empty = Identity(*positional, sport='', league='')
        self.assertEqual(legacy.cache_key, expected)
        self.assertEqual(explicit_empty.cache_key, expected)
        self.assertEqual(legacy, explicit_empty)

    def test_010_sport_and_league_separate_research_and_specialized_status(self):
        original = Identity.from_card(CARD)
        self.assertFalse(original.has_specialized_variant)
        self.assertEqual(
            original.cache_key,
            Identity.from_card(CARD | {'sport': '', 'league': ''}).cache_key,
        )
        for field, first, second in (
            ('sport', 'Baseball', 'Basketball'),
            ('league', 'NCAA', 'Professional'),
        ):
            with self.subTest(field=field):
                left = Identity.from_card(CARD | {field: first})
                right = Identity.from_card(CARD | {field: second})
                self.assertNotEqual(original, left)
                self.assertNotEqual(left, right)
                self.assertNotEqual(original.cache_key, left.cache_key)
                self.assertNotEqual(left.cache_key, right.cache_key)
                self.assertTrue(left.has_specialized_variant)

    def test_011_generic_evidence_cannot_supply_a_sport_or_league_price(self):
        generic = evidence(CARD)
        generic_sale = next(row for row in generic if row['source'] == 'ebay_sold')
        self.assertEqual(review(CARD, generic, NOW)['status'], 'proposal_ready')
        for field, value, different in (
            ('sport', 'Baseball', 'Basketball'),
            ('league', 'NCAA', 'Professional'),
        ):
            with self.subTest(field=field):
                target = CARD | {field: value}
                before = copy.deepcopy(target)
                identity = Identity.from_card(target)
                different_sale = next(
                    row for row in evidence(CARD | {field: different})
                    if row['source'] == 'ebay_sold'
                )
                exact_sale = next(
                    row for row in evidence(target) if row['source'] == 'ebay_sold'
                )
                self.assertIsNotNone(rejected_reason(identity, generic_sale, NOW))
                self.assertIsNotNone(rejected_reason(identity, different_sale, NOW))
                self.assertIsNone(rejected_reason(identity, exact_sale, NOW))
                result = review(target, generic, NOW)
                self.assertEqual(result['status'], 'needs_review')
                self.assertIsNone(result['suggested_price'])
                self.assertEqual(target, before)
                self.assertEqual(target['final_price'], 2.5)

    def test_012_manual_lookup_queries_keep_sport_and_league_text(self):
        card = CARD | {'game': 'sports', 'sport': 'Baseball', 'league': 'NCAA & College'}
        links = lookup_links(card)
        for key in ('tcgplayer', 'ebay_sold', 'ebay_listings', 'pricecharting'):
            with self.subTest(source=key):
                query = parse_qs(urlsplit(links[key]).query)
                text = query.get('_nkw', query.get('q'))[0]
                self.assertIn('Baseball', text)
                self.assertIn('NCAA & College', text)
        sold_query = parse_qs(urlsplit(links['ebay_sold']).query)
        self.assertEqual(sold_query['LH_Sold'], ['1'])
        self.assertEqual(sold_query['LH_Complete'], ['1'])


if __name__ == '__main__':
    unittest.main()
