"""Independent public-parser oracles for the scanner alias-value contract.

Authored from SCANNER_ALIAS_VALUE_FIX_BRIEF_20261110_r1.txt and the retained
pre-fix public parser source, without reading the production correction.
These tests do not establish physical fingerprint, SKU migration or approval
correctness. This source has not been imported, parsed, compiled or executed.
"""
import csv
import io
import unittest

from scanner_adapters import IntakeValidationError, parse_csv, parse_csv_strict


BASE_FIELDS = (
    ('Card Name', 'Alpha'),
    ('Card #', '001'),
    ('Set Code', 'SET1'),
    ('Condition', 'Near Mint'),
    ('Printing', 'Normal'),
    ('Language', 'English'),
    ('Qty', '1'),
    ('Price', '2.50'),
    ('Game', 'Pokemon'),
)


def _csv_text(headers, rows):
    stream = io.StringIO(newline='')
    writer = csv.writer(stream)
    writer.writerow(headers)
    writer.writerows(rows)
    return stream.getvalue()


def _source(extra=(), *, overrides=None):
    selected = overrides or {}
    fields = list(BASE_FIELDS) + list(extra)
    return _csv_text(
        [header for header, _ in fields],
        [[selected.get(header, value) for header, value in fields]],
    )


def _slab_source(extra=(), *, overrides=None, grader='PSA'):
    selected = {'Condition': 'Graded'}
    selected.update(overrides or {})
    return _source(
        [('Grader', grader), ('Grade', '10')] + list(extra),
        overrides=selected,
    )


class ScannerAliasIdentityTests(unittest.TestCase):
    def assert_accepted_card(self, source, **options):
        preview = parse_csv(source, adapter='canonical', **options)
        self.assertTrue(preview.can_import, preview.issues)
        self.assertEqual(len(preview.cards), 1)
        self.assertFalse(any(issue.code == 'alias_conflict' for issue in preview.issues))
        return preview.cards[0]

    def assert_alias_conflict(self, source, **options):
        preview = parse_csv(source, adapter='canonical', **options)
        self.assertFalse(preview.can_import)
        self.assertEqual(preview.cards, [])
        self.assertTrue(any(issue.code == 'alias_conflict' for issue in preview.issues))

    def test_001_certificate_aliases_reject_physical_distinctions(self):
        pairs = (
            ('case', 'AB-001', 'ab-001'),
            ('internal_spaces', 'AB  001', 'AB 001'),
            ('compatibility', '\uff21\uff22-001', 'AB-001'),
            ('leading_zeros', '000123', '123'),
        )
        for distinction, first, second in pairs:
            with self.subTest(distinction=distinction):
                self.assert_alias_conflict(_slab_source([
                    ('Certification Number', first),
                    ('Certification', second),
                ]))

    def test_002_serial_aliases_reject_physical_distinctions(self):
        pairs = (
            ('case', 'AB-001/099', 'ab-001/099'),
            ('internal_spaces', 'AB  001/099', 'AB 001/099'),
            ('compatibility', '\uff21\uff22-001/099', 'AB-001/099'),
            ('leading_zeros', '001/099', '1/099'),
        )
        for distinction, first, second in pairs:
            with self.subTest(distinction=distinction):
                self.assert_alias_conflict(_source([
                    ('Serial Number', first),
                    ('Serial #', second),
                ], overrides={'Game': 'Sports'}))

    def test_003_identical_physical_aliases_preserve_trimmed_source(self):
        for field, headers, builder in (
            ('cert_number', ('Certification Number', 'Certification'), _slab_source),
            ('serial_number', ('Serial Number', 'Serial #'), _source),
        ):
            with self.subTest(field=field):
                card = self.assert_accepted_card(builder([
                    (headers[0], '  Ab  001  '),
                    (headers[1], 'Ab  001'),
                ]))
                self.assertEqual(card[field], 'Ab  001')

    def test_004_nfc_physical_aliases_keep_first_source_spelling(self):
        decomposed = 'Cafe\u0301-001'
        composed = 'Caf\u00e9-001'
        for field, headers, builder in (
            ('cert_number', ('Certification Number', 'Certification'), _slab_source),
            ('serial_number', ('Serial Number', 'Serial #'), _source),
        ):
            for first, second in ((decomposed, composed), (composed, decomposed)):
                with self.subTest(field=field, first=first):
                    card = self.assert_accepted_card(builder([
                        (headers[0], '  ' + first + '  '),
                        (headers[1], second),
                    ]))
                    self.assertEqual(card[field], first)

    def test_005_empty_physical_alias_does_not_override_nonempty_value(self):
        for field, headers, builder in (
            ('cert_number', ('Certification Number', 'Certification'), _slab_source),
            ('serial_number', ('Serial Number', 'Serial #'), _source),
        ):
            with self.subTest(field=field):
                card = self.assert_accepted_card(builder([
                    (headers[0], '   '),
                    (headers[1], '  000Ab  C  '),
                ]))
                self.assertEqual(card[field], '000Ab  C')

    def test_006_other_free_text_aliases_preserve_physical_distinctions(self):
        cases = (
            ('Card Name', 'Name', 'Alpha', 'alpha', False),
            ('Set Code', 'Set Name', 'SET  A', 'SET A', False),
            ('Card #', 'Collector Number', '\uff21-001', 'A-001', False),
            ('Manufacturer', 'Brand', 'BrandCo', 'brandco', False),
            ('Bin', 'Bin Number', 'Bin  01', 'Bin 01', False),
            ('Storage Location', 'Storage', 'Shelf \uff21', 'Shelf A', False),
            ('Grader', 'Grading Company', 'PSA', 'psa', True),
            ('Grade Qualifier', 'Grade Label', 'Black Label', 'black label', True),
        )
        base_headers = {header for header, _ in BASE_FIELDS}
        for primary, alias, first, second, slab in cases:
            with self.subTest(field=primary):
                extra = [(alias, second)]
                if primary not in base_headers and not (slab and primary == 'Grader'):
                    extra.insert(0, (primary, first))
                if slab:
                    extra.append(('Certification Number', 'C-001'))
                    source = _slab_source(
                        extra,
                        overrides={primary: first},
                        grader='BGS' if primary == 'Grade Qualifier' else 'PSA',
                    )
                else:
                    source = _source(extra, overrides={primary: first})
                self.assert_alias_conflict(source)

    def test_007_opaque_aliases_reject_all_text_normalization(self):
        domains = (
            ('tcgplayer_sku', 'TCGplayer ID', 'TCG Player ID'),
            ('source_sequence', 'Import Sequence ID', 'Sequence ID'),
            ('source_image', 'Image Filename', 'Image File'),
        )
        pairs = (
            ('case', 'ID-A', 'id-a'),
            ('internal_spaces', 'ID  A', 'ID A'),
            ('compatibility', '\uff29\uff24-A', 'ID-A'),
            ('nfc', 'Cafe\u0301-001', 'Caf\u00e9-001'),
            ('leading_zeros', '000123', '123'),
            ('path_spelling', 'Dir\\File.JPG', 'Dir/File.JPG'),
        )
        for field, primary, alias in domains:
            for distinction, first, second in pairs:
                with self.subTest(field=field, distinction=distinction):
                    self.assert_alias_conflict(_source([
                        (primary, first),
                        (alias, second),
                    ]))

    def test_008_opaque_aliases_accept_exact_trimmed_agreement(self):
        for field, primary, alias in (
            ('tcgplayer_sku', 'TCGplayer ID', 'TCG Player ID'),
            ('source_sequence', 'Import Sequence ID', 'Sequence ID'),
            ('source_image', 'Image Filename', 'Image File'),
        ):
            with self.subTest(field=field):
                original = '000Cafe\u0301  A'
                card = self.assert_accepted_card(_source([
                    (primary, '  ' + original + '  '),
                    (alias, original),
                ]))
                self.assertEqual(card['source_ids'][field], original)

    def test_009_all_six_opaque_ids_are_preserved_separately(self):
        card = self.assert_accepted_card(_source([
            ('SKU', '  00Ab  \uff21  '),
            ('Square SKU', '  001234567890  '),
            ('TCGplayer ID', '  00Tcg  x  '),
            ('Product ID', '  00Cafe\u0301  '),
            ('Import Sequence ID', '  0007  '),
            ('Image Filename', '  Dir/\uff26ile  A.JPG  '),
        ]))
        self.assertEqual(card['source_ids'], {
            'source_sku': '00Ab  \uff21',
            'square_sku': '001234567890',
            'tcgplayer_sku': '00Tcg  x',
            'source_product_id': '00Cafe\u0301',
            'source_sequence': '0007',
            'source_image': 'Dir/\uff26ile  A.JPG',
        })
        self.assertEqual(card['sku_override'], '001234567890')
        self.assertEqual(card['card_num'], '001')

    def test_010_source_sku_alone_never_becomes_square_sku(self):
        card = self.assert_accepted_card(_source([('SKU', '000000000123')]))
        self.assertEqual(card['source_ids'], {'source_sku': '000000000123'})
        self.assertEqual(card['sku_override'], '')

    def test_011_explicit_square_sku_requires_twelve_ascii_digits(self):
        for invalid in (
            '12345678901',
            '1234567890123',
            '\uff11\uff12\uff13\uff14\uff15\uff16\uff17\uff18\uff19\uff10\uff11\uff12',
            '123456 789012',
        ):
            with self.subTest(value=invalid):
                preview = parse_csv(
                    _source([('Square SKU', invalid)]), adapter='canonical',
                )
                self.assertFalse(preview.can_import)
                self.assertEqual(preview.cards, [])
                self.assertTrue(any(issue.code == 'square_sku' for issue in preview.issues))

    def test_012_documented_printing_aliases_use_existing_meanings(self):
        for first, second, expected in (
            ('non-foil', 'Normal', 'Normal'),
            ('holo', 'Holofoil', 'Holofoil'),
            ('reverse holo', 'Reverse Holofoil', 'Reverse Holofoil'),
        ):
            with self.subTest(first=first, second=second):
                card = self.assert_accepted_card(_source(
                    [('Finish', second)], overrides={'Printing': first},
                ))
                self.assertEqual(card['printing'], expected)
        for first, second in (('Normal', 'Foil'), ('Holofoil', 'Reverse Holofoil')):
            with self.subTest(first=first, second=second):
                self.assert_alias_conflict(_source(
                    [('Finish', second)], overrides={'Printing': first},
                ))

    def test_013_unknown_printing_aliases_are_nfc_exact(self):
        for first, second in (
            ('Etched Gold', 'etched gold'),
            ('Etched  Gold', 'Etched Gold'),
            ('Etched \uff21', 'Etched A'),
        ):
            with self.subTest(first=first, second=second):
                self.assert_alias_conflict(_source(
                    [('Finish', second)], overrides={'Printing': first},
                ))
        first = 'Cafe\u0301 Sparkle'
        card = self.assert_accepted_card(_source(
            [('Finish', 'Caf\u00e9 Sparkle')], overrides={'Printing': first},
        ))
        self.assertEqual(card['printing'], first)

    def test_014_documented_game_aliases_use_existing_meanings(self):
        for first, second, expected_game, expected_label in (
            ('MTG', 'Magic: The Gathering', 'magic', 'Magic: The Gathering'),
            ('Pok\u00e9mon TCG', 'Pokemon', 'pokemon', 'Pok\u00e9mon'),
            ('One Piece', 'One Piece Card Game', 'onepiece', 'One Piece'),
        ):
            with self.subTest(first=first, second=second):
                card = self.assert_accepted_card(_source(
                    [('Product Line', second)], overrides={'Game': first},
                ))
                self.assertEqual(card['game'], expected_game)
                self.assertEqual(card['game_label'], expected_label)
        for first, second in (('Pokemon', 'Magic'), ('One Piece', 'Sports')):
            with self.subTest(first=first, second=second):
                self.assert_alias_conflict(_source(
                    [('Product Line', second)], overrides={'Game': first},
                ))

    def test_015_custom_game_labels_cannot_agree_by_slug_alone(self):
        for first, second in (
            ('A&B', 'A B'),
            ('Custom League', 'custom league'),
            ('Custom  League', 'Custom League'),
            ('\uff23ustom League', 'Custom League'),
        ):
            with self.subTest(first=first, second=second):
                self.assert_alias_conflict(_source(
                    [('Product Line', second)], overrides={'Game': first},
                ))

    def test_016_custom_game_agreement_keeps_first_readable_label(self):
        for first, second in (
            ('A&B', 'A&B'),
            ('Custom  League', 'Custom  League'),
            ('Cafe\u0301 League', 'Caf\u00e9 League'),
        ):
            with self.subTest(first=first, second=second):
                card = self.assert_accepted_card(_source(
                    [('Product Line', second)], overrides={'Game': '  ' + first + '  '},
                ))
                self.assertTrue(card['game'].startswith('other:'))
                self.assertEqual(card['game_label'], first)

    def test_017_explicit_mapping_ignores_other_alias_columns(self):
        physical = self.assert_accepted_card(_slab_source([
            ('Certification Number', 'AB-001'),
            ('Certification', 'ab-001'),
        ]), column_mapping={'cert_number': 'Certification'})
        self.assertEqual(physical['cert_number'], 'ab-001')

        opaque = self.assert_accepted_card(_source([
            ('TCGplayer ID', 'Caf\u00e9-001'),
            ('TCG Player ID', 'Cafe\u0301-001'),
        ]), column_mapping={'tcgplayer_sku': 'TCG Player ID'})
        self.assertEqual(opaque['source_ids']['tcgplayer_sku'], 'Cafe\u0301-001')

        game = self.assert_accepted_card(_source(
            [('Product Line', 'A B')], overrides={'Game': 'A&B'},
        ), column_mapping={'game': 'Product Line'})
        self.assertEqual(game['game_label'], 'A B')

    def test_018_mixed_rows_preview_and_strict_atomic_refusal(self):
        fields = list(BASE_FIELDS) + [
            ('Grader', 'PSA'), ('Grade', '10'),
            ('Certification Number', 'C-001'), ('Certification', 'C-001'),
        ]
        headers = [header for header, _ in fields]
        valid = ['Graded' if header == 'Condition' else value for header, value in fields]
        conflicting = list(valid)
        conflicting[headers.index('Certification Number')] = 'AB-002'
        conflicting[headers.index('Certification')] = 'ab-002'
        source = _csv_text(headers, [valid, conflicting])

        preview = parse_csv(source, adapter='canonical')
        self.assertFalse(preview.can_import)
        self.assertEqual(len(preview.cards), 1)
        self.assertEqual(preview.cards[0]['cert_number'], 'C-001')
        self.assertTrue(any(
            issue.code == 'alias_conflict' and issue.row == 3
            for issue in preview.issues
        ))
        with self.assertRaises(IntakeValidationError) as caught:
            parse_csv_strict(source, adapter='canonical')
        self.assertTrue(any(
            issue.code == 'alias_conflict' and issue.row == 3
            for issue in caught.exception.issues
        ))

    def test_019_header_compatibility_case_and_spacing_normalization_remains(self):
        headers = [header for header, _ in BASE_FIELDS]
        headers[0] = '  \uff23\uff41\uff52\uff44\u3000\uff2e\uff41\uff4d\uff45  '
        values = [value for _, value in BASE_FIELDS]
        values[0] = '  Alpha  \uff21  '
        card = self.assert_accepted_card(_csv_text(headers, [values]))
        self.assertEqual(card['card_name'], 'Alpha  \uff21')

    def test_020_duplicate_normalized_headers_still_refuse_import(self):
        preview = parse_csv(_source([
            ('\uff23\uff41\uff52\uff44\u3000\uff2e\uff41\uff4d\uff45', 'Beta'),
        ]), adapter='canonical')
        self.assertFalse(preview.can_import)
        self.assertEqual(preview.cards, [])
        self.assertTrue(any(issue.code == 'duplicate_header' for issue in preview.issues))

    def test_021_explicit_price_and_quantity_columns_remain_authoritative(self):
        card = self.assert_accepted_card(_source([
            ('Listing Price', '7.00'),
            ('Quantity', '3'),
        ]), price_column='Listing Price', quantity_column='Quantity')
        self.assertEqual(card['qty'], 3)
        self.assertEqual(card['price_cents'], 700)
        self.assertEqual(card['raw_price'], '7.00')
        self.assertEqual(card['price_source_column'], 'Listing Price')
