"""Public POS planner contracts using fictional native resource shapes; UNRUN.

These are protocol examples, not proof of any merchant/device/provider route.
No posted money, authority or successful database result is fabricated here.
"""
from copy import deepcopy
from datetime import datetime, timezone
import unittest

from hosted.pos_credit import PostSaleCredit, plan_pos_order, financial_fingerprint
from hosted.reconciliation import Reconciler
from test_hosted_reconciliation import FakeSquare
from test_hosted_settlement import catalog_discount


def pos_policy(**changes):
    value = {
        'version': 1, 'enabled': True, 'environment': 'sandbox',
        'merchant_id': 'fixture-pos-merchant', 'location_id': 'location-1',
        'discount_id': 'discount-credit', 'discount_catalog_version': 123,
        'discount_tax_basis': 'DO_NOT_MODIFY_TAX_BASIS', 'currency': 'USD',
        'policy_reference': 'FICTIONAL POS POLICY ONLY',
        'effective_at': datetime(2026, 1, 1, tzinfo=timezone.utc),
        'approval_reference': 'FICTIONAL OWNER APPROVAL ONLY',
    }
    return value | changes


def native_sale(ident='pos-sale-1', *, customer='customer-1', cents=1500,
                total=3000, tender='CARD', payment_ids=('pos-payment-1',)):
    """Three source units permit two distinct legitimate one-unit returns."""
    money = lambda amount: {'amount': amount, 'currency': 'USD'}
    portions = [total // len(payment_ids)] * len(payment_ids)
    portions[-1] += total - sum(portions)
    value = {
        'id': ident, 'version': 3, 'location_id': 'location-1',
        'state': 'COMPLETED', 'closed_at': '2026-11-30T12:00:00Z',
        'total_money': money(total), 'total_discount_money': money(cents),
        'discounts': [{'uid': 'credit-uid', 'catalog_object_id': 'discount-credit',
                       'catalog_version': 123, 'type': 'VARIABLE_AMOUNT',
                       'amount_money': money(2000), 'applied_money': money(cents)}],
        'line_items': [{'uid': 'sold-item', 'quantity': '3',
                        'base_price_money': money((total + cents) // 3),
                        'gross_sales_money': money(total + cents),
                        'total_discount_money': money(cents), 'total_money': money(total),
                        'applied_discounts': [{'discount_uid': 'credit-uid',
                                               'applied_money': money(cents)}]}],
        'tenders': [{'id': 'tender-' + str(index), 'payment_id': payment_id,
                     'type': tender, 'amount_money': money(portion)}
                    for index, (payment_id, portion) in enumerate(zip(payment_ids, portions))],
    }
    if customer is not None:
        value['customer_id'] = customer
    if tender == 'CASH':
        for row in value['tenders']:
            row.pop('payment_id')
    return value


def native_payments(value, *, status='COMPLETED'):
    rows = []
    for tender in value['tenders']:
        if tender['type'] != 'CARD':
            continue
        row = {'id': tender['payment_id'], 'order_id': value['id'],
               'location_id': value['location_id'], 'status': status,
               'source_type': 'CARD', 'amount_money': deepcopy(tender['amount_money']),
               'total_money': deepcopy(tender['amount_money']),
               'refunded_money': {'amount': 0, 'currency': 'USD'}}
        if value.get('customer_id') is not None:
            row['customer_id'] = value['customer_id']
        rows.append(row)
    return rows


def native_return(source='pos-sale-1', ident='pos-return-1', *, uid='local-return-uid',
                  cents=500, payment='pos-payment-1', refund='pos-refund-1'):
    money = lambda amount: {'amount': amount, 'currency': 'USD'}
    returned = {
        'id': ident, 'location_id': 'location-1', 'version': 1, 'state': 'COMPLETED',
        'returns': [{'uid': uid, 'source_order_id': source,
                     'return_line_items': [{'uid': 'returned-item', 'source_line_item_uid': 'sold-item',
                                            'quantity': str(max(1, cents // 500)), 'item_type': 'ITEM'}],
                     'return_discounts': [{'uid': 'returned-discount',
                                           'source_discount_uid': 'credit-uid',
                                           'catalog_object_id': 'discount-credit',
                                           'applied_money': money(cents)}]}],
        'refunds': [{'id': refund, 'tender_id': payment, 'amount_money': money(cents * 2)}],
    }
    proof = [{'id': payment + '_' + refund, 'payment_id': payment, 'order_id': ident,
              'status': 'COMPLETED', 'location_id': 'location-1', 'amount_money': money(cents * 2)}]
    return returned, proof


class PostSalePlannerContractTests(unittest.TestCase):
    def plan(self, value=None, *, payments=None, policy=None, catalog=None):
        value = native_sale() if value is None else value
        return plan_pos_order(pos_policy() if policy is None else policy, value,
                              payments=native_payments(value) if payments is None else payments,
                              catalog_discount=catalog_discount() if catalog is None else catalog)

    def test_R3POS01_disabled_policy_never_readies_money(self):
        self.assertNotEqual(self.plan(policy=pos_policy(enabled=False)).action, 'ready')

    def test_R3POS03_completed_linked_card_uses_actual_applied_cents(self):
        decision = self.plan()
        self.assertEqual((decision.action, decision.amount_cents), ('ready', 1500))
        self.assertIsInstance(decision.financial, dict)

    def test_R3POS03_cash_requires_cash_tender_not_fabricated_card_payment(self):
        value = native_sale(tender='CASH')
        self.assertEqual(native_payments(value), [])
        self.assertEqual(self.plan(value, payments=()).action, 'ready')

    def test_R3POS03_split_tender_is_one_order_amount(self):
        value = native_sale(payment_ids=('split-a', 'split-b'))
        self.assertEqual((self.plan(value).action, self.plan(value).amount_cents), ('ready', 1500))

    def test_R3POS03_zero_total_is_explicit_review_without_payment_id(self):
        value = native_sale(total=0, tender='CASH')
        value['tenders'] = []
        decision = self.plan(value, payments=())
        self.assertEqual((decision.action, decision.code), ('review', 'unsupported_zero_total'))

    def test_R3POS04_each_nonfinal_payment_produces_no_ready_effect(self):
        for status in ('FAILED', 'APPROVED', 'PENDING', 'CANCELED'):
            value = native_sale()
            with self.subTest(status=status):
                self.assertNotEqual(self.plan(value, payments=native_payments(value, status=status)).action, 'ready')

    def test_R3POS04_missing_partial_duplicate_or_contradictory_payment_is_not_final(self):
        value = native_sale(payment_ids=('split-a', 'split-b'))
        complete = native_payments(value)
        partial = deepcopy(complete);partial[0]['amount_money']['amount'] -= 1
        wrong = deepcopy(complete);wrong[0]['order_id'] = 'another-original-order'
        duplicate = complete + [deepcopy(complete[0])]
        for payments in ([], complete[:1], partial, wrong, duplicate):
            with self.subTest(shape=len(payments)):
                self.assertNotEqual(self.plan(value, payments=payments).action, 'ready')

    def test_R3POS04_completed_payment_with_refunded_money_needs_original_history(self):
        value = native_sale()
        payments = native_payments(value)
        payments[0]['refunded_money']['amount'] = 1000
        self.assertIn(self.plan(value, payments=payments).action, ('pending', 'review'))

    def test_R3POS04_open_canceled_or_unproven_closed_time_never_debits(self):
        for patch in ({'state': 'OPEN'}, {'state': 'CANCELED'}, {'closed_at': None},
                      {'closed_at': 'not-a-time'}, {'closed_at': '2025-12-31T23:59:59Z'}):
            with self.subTest(patch=patch):
                self.assertNotEqual(self.plan(native_sale() | patch).action, 'ready')

    def test_R3POS06_new_versions_metadata_and_equivalent_allocation_order_share_financial_identity(self):
        value = native_sale()
        value['line_items'] = [
            value['line_items'][0] | {'uid': 'a', 'quantity': '1',
                'gross_sales_money': {'amount': 1500, 'currency': 'USD'},
                'total_discount_money': {'amount': 500, 'currency': 'USD'},
                'total_money': {'amount': 1000, 'currency': 'USD'}, 'applied_discounts': [
                {'discount_uid': 'credit-uid', 'applied_money': {'amount': 500, 'currency': 'USD'}}]},
            value['line_items'][0] | {'uid': 'b', 'quantity': '2',
                'gross_sales_money': {'amount': 3000, 'currency': 'USD'},
                'total_discount_money': {'amount': 1000, 'currency': 'USD'},
                'total_money': {'amount': 2000, 'currency': 'USD'}, 'applied_discounts': [
                {'discount_uid': 'credit-uid', 'applied_money': {'amount': 1000, 'currency': 'USD'}}]},
        ]
        one = self.plan(value)
        later = deepcopy(value);later.update(version=999, metadata={'private': 'DO-NOT-PERSIST-RAW'})
        later['line_items'].reverse()
        two = self.plan(later)
        self.assertEqual((one.action, two.action), ('ready', 'ready'))
        self.assertEqual(financial_fingerprint(one.financial), financial_fingerprint(two.financial))

    def test_R3POS07_distinct_original_sale_ids_are_distinct_effects(self):
        first = self.plan(native_sale('pos-sale-a'))
        second = self.plan(native_sale('pos-sale-b'))
        self.assertNotEqual(financial_fingerprint(first.financial), financial_fingerprint(second.financial))

    def test_R3POS07_real_amount_customer_uid_and_allocation_change_financial_identity(self):
        baseline = self.plan()
        for kind in ('amount', 'customer', 'uid', 'line'):
            value = native_sale()
            if kind == 'amount':
                value = native_sale(cents=1200)
            elif kind == 'customer':
                value = native_sale(customer='another-exact-customer')
            elif kind == 'uid':
                value['discounts'][0]['uid'] = 'different-uid'
                value['line_items'][0]['applied_discounts'][0]['discount_uid'] = 'different-uid'
            else:
                value['line_items'][0]['uid'] = 'different-source-line'
            with self.subTest(kind=kind):
                result = self.plan(value)
                self.assertEqual(result.action, 'ready')
                self.assertNotEqual(financial_fingerprint(baseline.financial),
                                    financial_fingerprint(result.financial))

    def test_R3POS13_order_payment_customer_disagreement_never_readies(self):
        value = native_sale()
        payments = native_payments(value);payments[0]['customer_id'] = 'other-customer'
        self.assertEqual(self.plan(value, payments=payments).action, 'review')

    def test_R3POS15_exact_catalog_identity_version_type_tax_and_currency_are_required(self):
        for patch in ({'id': 'other'}, {'version': 124}, {'version': True},
                      {'type': 'ITEM'}, {'is_deleted': True}, {'is_deleted': 0}):
            with self.subTest(patch=patch):
                self.assertNotEqual(self.plan(catalog=catalog_discount() | patch).action, 'ready')
        proof = catalog_discount();proof['discount_data']['modify_tax_basis'] = 'MODIFY_TAX_BASIS'
        self.assertNotEqual(self.plan(catalog=proof).action, 'ready')
        for cents in (True, -1, 1.2, '1500'):
            value = native_sale();value['discounts'][0]['applied_money']['amount'] = cents
            with self.subTest(cents=cents):
                self.assertNotEqual(self.plan(value).action, 'ready')

    def test_R3POS15_missing_catalog_is_pending_and_name_match_is_not_identity(self):
        decision = plan_pos_order(pos_policy(), native_sale(), payments=native_payments(native_sale()))
        self.assertEqual(decision.action, 'pending')
        value = native_sale();value['discounts'][0].update(catalog_object_id='untracked', name='Store Credit')
        self.assertNotEqual(self.plan(value).action, 'ready')

    def test_R3POS15_line_rollup_is_checked_once_not_added_twice(self):
        self.assertEqual(self.plan().amount_cents, 1500)
        for patch in ('missing', 'excess', 'foreign', 'duplicate'):
            value = native_sale()
            links = value['line_items'][0]['applied_discounts']
            if patch == 'missing':
                value['line_items'] = []
            elif patch == 'excess':
                links[0]['applied_money']['amount'] = 1501
            elif patch == 'foreign':
                links[0]['discount_uid'] = 'unlinked'
            else:
                links.append(deepcopy(links[0]))
            with self.subTest(patch=patch):
                self.assertNotEqual(self.plan(value).action, 'ready')


    def test_R3POS01_default_service_and_master_OFF_do_not_open_database(self):
        class ForbiddenDatabase:
            def transaction(self):
                raise AssertionError('Disabled paths must not open a database transaction.')
        database = ForbiddenDatabase()
        self.assertEqual(PostSaleCredit(database).reconcile_order(None, native_sale())['state'], 'disabled')
        square = FakeSquare()
        result = Reconciler(database, square, enabled=False, pos_enabled=True).run_once()
        self.assertEqual(result['status'], 'disabled')
        self.assertEqual(square.calls, [])

    def test_R3POS01_POS_flag_is_explicit_boolean_not_truthy_input(self):
        for value in (1, '1', None, []):
            with self.subTest(value=value), self.assertRaises(ValueError):
                Reconciler(None, FakeSquare(), enabled=True, pos_enabled=value)

    def test_R3POS12_unknown_and_trade_unreviewed_origins_cannot_be_blessed_by_approval_flags(self):
        from hosted.credit_lots import eligible
        from test_hosted_credit_lots import lot, binding
        for origin in ('unknown', 'opening_unknown', 'trade_unreviewed', 'accepted_trade_unreviewed'):
            value = lot() | {'origin_code': origin, 'policy_origin_code': origin}
            with self.subTest(origin=origin):
                self.assertFalse(eligible(value, binding()))

if __name__ == '__main__':
    unittest.main()
