"""Source-only regression proposals for known finish aliases in condition cells.

No scanner hardware, file pickup, provider or stock operation is exercised.
"""
import csv
import io
import unittest

from scanner_adapters import IntakeValidationError, normalize_manual_card, parse_csv, parse_csv_strict


def source(*rows, printing=False):
    headers = ['Name', 'Set', 'Number', 'Condition', 'Language', 'Game', 'Quantity', 'Price', 'TCGplayer ID']
    if printing:
        headers.append('Printing')
    stream = io.StringIO(newline='')
    writer = csv.writer(stream)
    writer.writerow(headers)
    for row in rows:
        values = dict(name='Card A', card_set='Set A', number='001', condition='Near Mint',
                      language='English', game='Pokemon', quantity=2, price='1.23', tcgplayer_id='00042') | row
        writer.writerow([values[key] for key in ('name', 'card_set', 'number', 'condition',
                         'language', 'game', 'quantity', 'price', 'tcgplayer_id')] +
                        ([values.get('printing', '')] if printing else []))
    return stream.getvalue()


class CombinedFinishRegressionTests(unittest.TestCase):
    def test_known_normal_holo_and_reverse_aliases_match_separate_printing_identity(self):
        # Literal public-parser oracles, not values taken from the implementation map.
        cases = (
            ('NM Non-Foil', 'Near Mint', 'Normal'),
            ('Lightly Played Nonfoil', 'Lightly Played', 'Normal'),
            ('MP Non Foil', 'Moderately Played', 'Normal'),
            ('HP Normal', 'Heavily Played', 'Normal'),
            ('NM Holo', 'Near Mint', 'Holofoil'),
            ('LP Holo Foil', 'Lightly Played', 'Holofoil'),
            ('Near Mint Reverse Foil', 'Near Mint', 'Reverse Holofoil'),
            ('NM Reverse Holo', 'Near Mint', 'Reverse Holofoil'),
            ('NM Reverse Holofoil', 'Near Mint', 'Reverse Holofoil'),
            ('NM Holofoil', 'Near Mint', 'Holofoil'),
            ('NM Foil', 'Near Mint', 'Foil'),
        )
        for combined, condition, finish in cases:
            with self.subTest(combined=combined):
                card = parse_csv_strict(source({'condition': combined})).cards[0]
                separate = parse_csv_strict(source({'condition': condition, 'printing': finish}, printing=True)).cards[0]
                self.assertEqual((card['condition'], card['printing']), (condition, finish))
                self.assertEqual(card['intake_identity'], separate['intake_identity'])
                self.assertFalse(any(issue.code == 'assumed_identity' and issue.column == 'printing'
                                     for issue in parse_csv(source({'condition': combined})).issues))
                self.assertEqual((card['qty'], card['price_cents']), (2, 123))
                self.assertFalse(card['reviewed'])

    def test_finish_normalization_preserves_required_and_additional_game_namespaces(self):
        games = (
            ('Pokemon', 'pokemon'), ('Magic: The Gathering', 'magic'), ('Riftbound', 'riftbound'),
            ('One Piece Card Game', 'onepiece'), ('Union Arena', 'unionarena'), ('Gundam Card Game', 'gundam'),
            ('Sports Cards', 'sports'), ('Flesh and Blood', 'other:flesh-and-blood'), ('Yu-Gi-Oh!', 'other:yu-gi-oh'),
        )
        preview = parse_csv_strict(source(*[{'condition': 'Near Mint Reverse Foil', 'game': name} for name, _ in games]))
        self.assertEqual([card['game'] for card in preview.cards], [expected for _, expected in games])
        self.assertEqual(len({card['intake_identity'] for card in preview.cards}), len(games))
        for card in preview.cards:
            self.assertEqual((card['condition'], card['printing']), ('Near Mint', 'Reverse Holofoil'))
            self.assertEqual(card['source_ids'], {'tcgplayer_sku': '00042'})
            self.assertEqual(card['sku_override'], '')
            self.assertEqual(card['qty'], 2)

    def test_later_conflicting_finish_is_an_atomic_import_error(self):
        for condition in ('Near Mint Reverse Foil', 'NM Holo', 'LP Holo Foil'):
            with self.subTest(condition=condition):
                text = source({'condition': 'Near Mint', 'printing': 'Normal'},
                              {'condition': condition, 'printing': 'Normal'}, printing=True)
                preview = parse_csv(text)
                self.assertFalse(preview.can_import)
                self.assertEqual(len(preview.cards), 1)
                self.assertTrue(any(issue.row == 3 and issue.code == 'finish_conflict'
                                    and issue.severity == 'error' for issue in preview.issues))
                with self.assertRaises(IntakeValidationError):
                    parse_csv_strict(text)

    def test_matching_explicit_finish_alias_is_not_a_conflict_or_a_sku_override(self):
        for condition, printing, expected in (
            ('NM Holo', 'Holo Foil', 'Holofoil'),
            ('Near Mint Reverse Foil', 'Reverse Holo', 'Reverse Holofoil'),
            ('NM Non Foil', 'Nonfoil', 'Normal'),
        ):
            with self.subTest(condition=condition, printing=printing):
                card = parse_csv_strict(source({'condition': condition, 'printing': printing}, printing=True)).cards[0]
                self.assertEqual((card['condition'], card['printing']), ('Near Mint', expected))
                self.assertEqual(card['source_ids']['tcgplayer_sku'], '00042')
                self.assertEqual(card['sku_override'], '')

    def test_unknown_treatments_are_not_inferred_from_the_last_foil_word(self):
        for condition in ('Near Mint Surge Foil', 'Near Mint Borderless Foil', 'Custom Holo'):
            with self.subTest(condition=condition):
                card = parse_csv_strict(source({'condition': condition, 'printing': 'Uncatalogued Treatment'}, printing=True)).cards[0]
                self.assertEqual((card['condition'], card['printing']), (condition, 'Uncatalogued Treatment'))
                self.assertFalse(card['reviewed'])

    def test_manual_raw_finish_and_explicit_slab_certificate_remain_separate(self):
        card = normalize_manual_card({'card_name': 'Card A', 'condition': 'Near Mint Reverse Foil',
                                      'final_price': '1.23', 'qty': 2}, game='Gundam')
        self.assertEqual((card['condition'], card['printing'], card['item_type']),
                         ('Near Mint', 'Reverse Holofoil', 'card'))
        slab = normalize_manual_card({'card_name': 'Card A', 'condition': 'Graded', 'printing': 'Holo',
                                      'grader': 'PSA', 'grade': '10', 'cert_number': '00001234',
                                      'final_price': '100.00', 'qty': 1}, game='Pokemon')
        self.assertEqual((slab['condition'], slab['printing'], slab['item_type'], slab['cert_number']),
                         ('PSA 10', 'Holofoil', 'slab', '00001234'))
        with self.assertRaises(IntakeValidationError):
            normalize_manual_card({'card_name': 'Card A', 'condition': 'PSA 10 Holo',
                                   'grader': 'PSA', 'grade': '10', 'cert_number': '00001234',
                                   'final_price': '100.00'}, game='Pokemon')


if __name__ == '__main__':
    unittest.main(verbosity=2)
