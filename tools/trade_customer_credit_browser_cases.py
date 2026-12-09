"""Four full-production-UI product journeys; no browser launcher or grant.

Call run_trade_customer_credit_suite with a separately reviewed managed browser.
Owned SQLite stations and a fictional remote transport are the entire authority.
All new journeys are UNRUN until their own composition/scope/runtime acceptance.
"""
import copy
from urllib.parse import urlsplit

from playwright.sync_api import expect

from tools.trade_customer_credit_fixture import OwnedTradeCreditStations, digest, require


EXPECTED_IDS = ('TCUI01', 'TCUI02', 'TCUI03', 'TCUI04')
STAGE_IDS = ('INIT', 'FIXTURE_STARTUP', 'NATIVE_STARTUP', 'RECEIPT_CREATE',
             'MANAGER_RELOAD', 'HISTORY_OPEN', 'HISTORY_ROW_SELECT', 'PICKER_CONFIRM',
             'TRADE_DIALOG', 'TAG_INPUT', 'TAG_CREATE', 'CLAIM_FACTS',
             'CUSTOMER_SELECT', 'DRAFT_SAVE', 'OFFER_VISIBLE', 'CONTROLS_READY')


class NativeJourney:
    def __init__(self, browser, fixture):
        self.last_stage_entered, self.last_stage_completed = 'NATIVE_STARTUP', None
        self.fixture = fixture
        self.errors, self.external, self.responses = [], [], []
        self.context = browser.new_context(viewport={'width': 1440, 'height': 1100})
        self.pages = []
        self.origins = {row['origin'] for row in fixture.stations}
        self.context.route('**/*', self._route)
        try:
            for row in fixture.stations:
                page = self.context.new_page()
                page.set_default_timeout(10000)
                page.on('pageerror', lambda error: self.errors.append(str(error)))
                page.on('response', self._response)
                self.pages.append(page)
                page.goto(row['origin'] + '/', wait_until='domcontentloaded')
                expect(page.locator('#version')).to_have_text('2.6.0')
            self.last_stage_completed = 'NATIVE_STARTUP'
        except BaseException:
            self.context.close()
            raise

    def _route(self, route):
        uri = urlsplit(route.request.url)
        if uri.scheme + '://' + uri.netloc in self.origins:
            route.continue_()
        else:
            self.external.append({'scheme': uri.scheme, 'host': uri.hostname})
            route.abort()

    def _response(self, response):
        uri = urlsplit(response.url)
        self.responses.append({'method': response.request.method, 'path': uri.path,
                               'status': response.status})

    def cloud(self, index=0):
        page = self.pages[index]
        page.get_by_role('button', name='Shared credit', exact=True).click()
        expect(page.locator('#cloudWorkspace')).to_be_visible()
        expect(page.locator('#cloudStoreName')).to_have_text('fictional-store')
        expect(page.locator('#cloudRefresh')).to_be_enabled()
        return page

    def select_customer(self, index=0):
        page = self.cloud(index)
        page.locator('[data-cloud-customer="' + self.fixture.customer_id + '"]').click()
        expect(page.locator('#cloudAccount h2')).to_have_text(self.fixture.customer_name)
        return page

    def reopen_trade(self, receipt):
        page = self.pages[0]
        page.goto(self.fixture.stations[0]['origin'] + '/', wait_until='domcontentloaded')
        page.locator('#openHistory').click()
        page.locator('#historyList [data-open="' + receipt['id'] + '"]').click()
        expect(page.locator('#receiptPicker')).to_have_value(receipt['id'])
        page.locator('#openSharedTrade').click()
        expect(page.locator('#sharedTradeDialog')).to_be_visible()
        expect(page.locator('#refreshSharedTrade')).to_be_enabled()
        return page

    def _enter_stage(self, stage):
        require(type(stage) is str and stage in STAGE_IDS, 'FIXED_NATIVE_STAGE_REQUIRED')
        self.last_stage_entered = stage

    def _complete_stage(self, stage):
        require(type(stage) is str and stage in STAGE_IDS
                and self.last_stage_entered == stage, 'MATCHING_NATIVE_STAGE_REQUIRED')
        self.last_stage_completed = stage

    def prepare_trade(self, title):
        self._enter_stage('RECEIPT_CREATE')
        receipt = self.fixture.create_trade_receipt(title)
        self._complete_stage('RECEIPT_CREATE')
        page = self.pages[0]
        self._enter_stage('MANAGER_RELOAD')
        page.goto(self.fixture.stations[0]['origin'] + '/', wait_until='domcontentloaded')
        self._complete_stage('MANAGER_RELOAD')
        self._enter_stage('HISTORY_OPEN')
        page.locator('#openHistory').click()
        self._complete_stage('HISTORY_OPEN')
        self._enter_stage('HISTORY_ROW_SELECT')
        page.locator('#historyList [data-open="' + receipt['id'] + '"]').click()
        self._complete_stage('HISTORY_ROW_SELECT')
        self._enter_stage('PICKER_CONFIRM')
        expect(page.locator('#receiptPicker')).to_have_value(receipt['id'])
        self._complete_stage('PICKER_CONFIRM')
        self._enter_stage('TRADE_DIALOG')
        page.locator('#openSharedTrade').click()
        expect(page.locator('#sharedTradeDialog')).to_be_visible()
        self._complete_stage('TRADE_DIALOG')
        self._enter_stage('TAG_INPUT')
        page.locator('#intakePhysicalReference').fill('TAG-' + receipt['id'])
        page.locator('#intakePhysicalVerified').check()
        self._complete_stage('TAG_INPUT')
        self._enter_stage('TAG_CREATE')
        page.locator('#createIntakeClaim').click()
        self._complete_stage('TAG_CREATE')
        self._enter_stage('CLAIM_FACTS')
        expect(page.locator('#intakeClaimFacts')).to_contain_text('Central tag')
        self._complete_stage('CLAIM_FACTS')
        self._enter_stage('CUSTOMER_SELECT')
        page.locator('[data-shared-customer="' + self.fixture.customer_id + '"]').click()
        expect(page.locator('#sharedTradeSelectedName')).to_have_text('Fictional Shared Customer')
        self._complete_stage('CUSTOMER_SELECT')
        self._enter_stage('DRAFT_SAVE')
        page.locator('#saveSharedTradeDraft').click()
        self._complete_stage('DRAFT_SAVE')
        self._enter_stage('OFFER_VISIBLE')
        expect(page.locator('#sharedTradeOffer')).to_be_visible()
        self._complete_stage('OFFER_VISIBLE')
        self._enter_stage('CONTROLS_READY')
        expect(page.locator('#refreshSharedTrade')).to_be_enabled()
        for kind in ('cash', 'credit'):
            expect(page.locator('[name=sharedTradeOfferType][value=' + kind + ']')).not_to_be_checked()
        expect(page.locator('#acceptSharedTrade')).to_be_disabled()
        self._complete_stage('CONTROLS_READY')
        return receipt, page

    def choose_and_consent(self, page, kind):
        page.locator('[name=sharedTradeOfferType][value=' + kind + ']').check()
        expect(page.locator('#acceptSharedTrade')).to_be_disabled()
        page.locator('#sharedTradeAgreed').check()
        expect(page.locator('#acceptSharedTrade')).to_be_disabled()
        page.locator('#sharedTradeReceived').check()
        expect(page.locator('#acceptSharedTrade')).to_be_disabled()
        page.locator('#sharedTradeClaimReviewed').check()
        expect(page.locator('#acceptSharedTrade')).to_be_enabled()

    def save_adjustment(self, kind, amount, reference, reason):
        page = self.pages[0]
        page.locator('#cloudOpenEntry').click()
        page.locator('#cloudEntryKind').select_option(kind)
        page.locator('#cloudEntryAmount').fill(amount)
        page.locator('#cloudEntryReference').fill(reference)
        page.locator('#cloudEntryReason').fill(reason)
        page.locator('#cloudEntryForm button[type=submit]').click()

    def close(self):
        self.context.close()
        require(not self.errors, 'NO_UNCAUGHT_NATIVE_JAVASCRIPT_ERRORS')
        require(not self.external, 'NO_EXTERNAL_BROWSER_REQUESTS')


def trade_credit_lost_reply_and_history(ctx):
    fixture, remote = ctx.fixture, ctx.fixture.remote
    receipt, page = ctx.prepare_trade('Fictional credit lost reply')
    ctx.choose_and_consent(page, 'credit')
    # Changing a real radio choice resets every acknowledgement.
    page.locator('[name=sharedTradeOfferType][value=cash]').check()
    for name in ('sharedTradeAgreed', 'sharedTradeReceived', 'sharedTradeClaimReviewed'):
        expect(page.locator('#' + name)).not_to_be_checked()
    expect(page.locator('#acceptSharedTrade')).to_be_disabled()
    ctx.choose_and_consent(page, 'credit')
    remote.drop_after.add('accept')
    page.locator('#acceptSharedTrade').click()
    expect(page.locator('#sharedTradeMessage')).to_contain_text('unavailable')
    expect(page.locator('#refreshSharedTrade')).to_be_enabled()
    stored = fixture.manager.store.receipt(receipt['id'])
    require(stored.get('purchase') is None and remote.issuances == remote.history_appends == 1,
            'REAL_REMOTE_COMMIT_BEFORE_LOST_COMPLETED_REPLY')
    pending_before = copy.deepcopy(fixture.manager.cloud._pending())
    require(len(pending_before) == 1 and pending_before[0]['kind'] == 'trade_accept',
            'ONE_DURABLE_ORIGINAL_TRADE_ACCEPT_INTENT')
    trade = next(iter(remote.trades.values()))
    original_result = copy.deepcopy(trade['acceptance_result'])
    original_receipt = copy.deepcopy(trade['accepted_receipt'])
    original_key = pending_before[0]['request_key']
    before_recovery = remote.financial_snapshot()
    fixture.restart_manager_client()
    require(fixture.manager.cloud._pending() == pending_before, 'RESTART_RETAINS_EXACT_TRADE_INTENT')
    page = ctx.reopen_trade(receipt)
    expect(page.locator('#sharedTradeMessage')).to_contain_text('Shared credit confirmed once')
    stored = fixture.manager.store.receipt(receipt['id'])
    purchase = stored['purchase']
    require(purchase['scope'] == 'hosted' and purchase['type'] == 'credit'
            and purchase['receipt_hash'] == original_result['receipt_hash']
            and purchase['credit_entry_id'] == original_result['credit_entry_id']
            and purchase['hosted_trade_id'] == trade['id']
            and 'tracked_credit' not in stored, 'ORIGINAL_CREDIT_RECEIPT_WITHOUT_LOCAL_WALLET')
    require(not fixture.manager.cloud.pending()['pending'], 'RECOVERY_CLEARS_ONLY_ORIGINAL_INTENT')
    page.locator('#refreshSharedTrade').click()
    expect(page.locator('#refreshSharedTrade')).to_be_enabled()
    require(remote.financial_snapshot() == before_recovery, 'REOPEN_AND_CHECK_HAVE_ZERO_FINANCIAL_EFFECT')
    require(trade['accepted_receipt'] == original_receipt
            and trade['acceptance_result'] == original_result, 'IMMUTABLE_ORIGINAL_ACCEPTANCE')
    claim = next(iter(remote.claims.values()))
    require(claim['state'] == 'consumed' and claim['bound_trade_id'] == trade['id'],
            'ONE_PHYSICAL_CLAIM_CONSUMED_BY_ORIGINAL_TRADE')
    require(original_result['accepted_amount_cents'] == 813
            and original_result['checkout_eligible'] is False
            and original_result['inventory_received'] is False
            and original_result['cash_payment_executed'] is False, 'CREDIT_IS_NOT_STOCK_OR_CASH_OR_TENDER')
    page.locator('#closeSharedTrade').click()
    account = ctx.select_customer()
    expect(account.locator('#cloudAccount .credit-balance-header>strong')).to_have_text('$8.13')
    rows = account.locator('#cloudAccount tbody tr')
    expect(rows).to_have_count(1)
    expect(rows.first).to_contain_text('Trade credit')
    expect(rows.first).to_contain_text('+$8.13')
    expect(rows.first).to_contain_text(trade['id'])
    expect(rows.first).to_contain_text('Accepted hosted trade receipt')
    require(remote.entries[fixture.customer_id][0]['id'] == original_result['credit_entry_id'],
            'SAME_ACCEPTANCE_ENTRY_IN_CUSTOMER_HISTORY')
    cashier = ctx.select_customer(1)
    expect(cashier.locator('#cloudAccount .credit-balance-header>strong')).to_have_text('$8.13')
    expect(cashier.locator('#cloudAccount tbody')).to_contain_text(trade['id'])
    expect(cashier.locator('#cloudOpenEntry')).to_have_count(0)
    require(remote.financial_snapshot() == before_recovery, 'BOTH_NATIVE_ACCOUNT_READS_ARE_READ_ONLY')
    return {'trade_id': trade['id'], 'request_key': original_key,
            'credit_entry_id': original_result['credit_entry_id'], 'receipt_hash': original_result['receipt_hash'],
            'credit_issuances': remote.issuances, 'history_entries': len(remote.entries[fixture.customer_id]),
            'accepted_amount_cents': 813}


def cash_agreement_has_zero_credit_payment_or_stock(ctx):
    fixture, remote = ctx.fixture, ctx.fixture.remote
    receipt, page = ctx.prepare_trade('Fictional cash agreement')
    ctx.choose_and_consent(page, 'cash')
    expect(page.locator('#sharedTradeEffect')).to_contain_text('does not send money')
    before_customer = copy.deepcopy(remote.customers[fixture.customer_id])
    page.locator('#acceptSharedTrade').click()
    expect(page.locator('#sharedTradeMessage')).to_contain_text('Cash agreement recorded')
    expect(page.locator('#sharedTradeOffer')).to_contain_text('Payment execution is not recorded')
    stored = fixture.manager.store.receipt(receipt['id'])
    trade = next(iter(remote.trades.values()))
    result = trade['acceptance_result']
    require(stored['purchase']['scope'] == 'hosted' and stored['purchase']['type'] == 'cash'
            and stored['purchase']['amount'] == 5.69
            and stored['purchase']['receipt_hash'] == result['receipt_hash']
            and stored['purchase']['credit_entry_id'] is None
            and 'tracked_credit' not in stored, 'SAVED_CASH_AGREEMENT_IS_NOT_LOCAL_CREDIT')
    require(result['accepted_amount_cents'] == 569 and result['credit_entry_id'] is None
            and result['cash_payment_executed'] is False and result['inventory_received'] is False
            and result['checkout_eligible'] is False, 'CASH_RECEIPT_EXPLICIT_ZERO_PAYMENT_AND_STOCK')
    require(remote.cash_agreements == 1 and remote.issuances == remote.history_appends == 0
            and remote.entries[fixture.customer_id] == []
            and remote.customers[fixture.customer_id] == before_customer, 'CASH_HAS_ZERO_LEDGER_EFFECT')
    committed = remote.financial_snapshot()
    page.locator('#closeSharedTrade').click()
    page = ctx.reopen_trade(receipt)
    expect(page.locator('#sharedTradeHeading')).to_have_text('Cash agreement recorded.')
    page.locator('#refreshSharedTrade').click()
    expect(page.locator('#refreshSharedTrade')).to_be_enabled()
    require(remote.financial_snapshot() == committed, 'CASH_REOPEN_CHECK_NEVER_RECORDS_A_SECOND_AGREEMENT')
    page.locator('#closeSharedTrade').click()
    account = ctx.select_customer()
    expect(account.locator('#cloudAccount .credit-balance-header>strong')).to_have_text('$0.00')
    expect(account.locator('#cloudAccount tbody')).to_contain_text('No shared credit entries yet.')
    return {'trade_id': trade['id'], 'receipt_hash': result['receipt_hash'],
            'cash_agreements': 1, 'accepted_amount_cents': 569, 'credit_issuances': 0,
            'cash_payment_executed': False, 'inventory_received': False}


def keyed_correction_restart_two_origins(ctx):
    fixture, remote = ctx.fixture, ctx.fixture.remote
    page = ctx.cloud()
    customers_before = set(remote.customers)
    page.locator('#cloudNewCustomer').click()
    page.locator('#cloudCustomerName').fill('Fictional Correction Customer')
    page.locator('#cloudCustomerPermission').check()
    page.locator('#cloudCustomerForm button[type=submit]').click()
    expect(page.locator('#cloudAccount h2')).to_have_text('Fictional Correction Customer')
    created = set(remote.customers) - customers_before
    require(len(created) == 1, 'NATIVE_CUSTOMER_FORM_CREATES_ONE_ACCOUNT')
    fixture.customer_id, fixture.customer_name = created.pop(), 'Fictional Correction Customer'
    customer_requests = [body for (_, _), (body, result) in remote.requests.items()
                         if result.get('customer_id') == fixture.customer_id]
    require(len(customer_requests) == 1 and customer_requests[0]['permission_confirmed'] is True
            and customer_requests[0]['display_name'] == fixture.customer_name,
            'NATIVE_CUSTOMER_FORM_PRESERVES_EXPLICIT_RECORDING_PERMISSION')
    ctx.save_adjustment('opening', '50.00', 'FIXTURE OPENING', 'Fictional manager opening')
    expect(page.locator('#cloudAccount .credit-balance-header>strong')).to_have_text('$50.00')
    ctx.save_adjustment('adjust_remove', '20.00', 'FIXTURE CORRECTION', 'Fictional manager correction')
    expect(page.locator('#cloudAccount .credit-balance-header>strong')).to_have_text('$30.00')
    remote.drop_adjust_reply = True
    ctx.save_adjustment('adjust_add', '5.00', 'FIXTURE LOST REPLY', 'Fictional keyed recovery')
    expect(page.locator('#cloudPending')).to_be_visible()
    expect(page.locator('[data-cloud-check]')).to_have_count(1)
    pending = copy.deepcopy(fixture.manager.cloud._pending())
    require(len(pending) == 1 and pending[0]['kind'] == 'adjust', 'ONE_DURABLE_ADJUSTMENT_INTENT')
    saved = pending[0]
    key = saved['request_key']
    require(remote.lost_replies == [{'operation': 'adjust', 'key': key,
                                   'body_sha256': digest(saved['body'])}], 'ONLY_COMPLETED_KEYED_REPLY_LOST')
    require(remote.customers[fixture.customer_id]['balance_cents'] == 3500
            and len(remote.entries[fixture.customer_id]) == 3, 'ONE_CORRECTION_COMMITTED_BEFORE_RESTART')
    committed = remote.financial_snapshot()
    fixture.restart_manager_client()
    require(fixture.manager.cloud._pending() == pending, 'RESTART_PRESERVES_KEY_BODY_CUSTOMER_AND_VERSION')
    page.reload(wait_until='domcontentloaded')
    ctx.cloud()
    expect(page.locator('[data-cloud-check="' + key + '"]')).to_have_count(1)
    page.locator('[data-cloud-check="' + key + '"]').click()
    expect(page.locator('#cloudPending')).to_be_hidden()
    require(not fixture.manager.cloud.pending()['pending'], 'EXACT_COMPLETED_CORRECTION_RECOVERED')
    page = ctx.select_customer()
    expect(page.locator('#cloudAccount .credit-balance-header>strong')).to_have_text('$35.00')
    expect(page.locator('#cloudAccount tbody tr')).to_have_count(3)
    expect(page.locator('#cloudAccount tbody')).to_contain_text('FIXTURE LOST REPLY')
    cashier = ctx.select_customer(1)
    expect(cashier.locator('#cloudAccount .credit-balance-header>strong')).to_have_text('$35.00')
    expect(cashier.locator('#cloudAccount tbody tr')).to_have_count(3)
    expect(cashier.locator('#cloudOpenEntry')).to_have_count(0)
    require(remote.financial_snapshot() == committed, 'CHECK_AND_BOTH_ORIGIN_READS_DO_NOT_REISSUE_CORRECTION')
    remote.offline = True
    try:
        page.locator('#cloudRefresh').click()
        expect(page.locator('#cloudMessage')).to_contain_text('unavailable')
        expect(page.locator('#cloudAccount')).not_to_contain_text('$35.00')
        expect(page.locator('#cloudNewCustomer')).to_be_disabled()
    finally:
        remote.offline = False
    page.locator('#cloudRefresh').click()
    expect(page.locator('#cloudRefresh')).to_be_enabled()
    require(remote.financial_snapshot() == committed, 'OUTAGE_AND_RECONNECT_HAVE_ZERO_FINANCIAL_EFFECT')
    return {'request_key': key, 'saved_body_sha256': digest(saved['body']),
            'balance_cents': 3500, 'history_entries': 3, 'origin_count': 2}


def readonly_redemption_return_history(ctx):
    fixture, remote = ctx.fixture, ctx.fixture.remote
    remote.seed_readonly_history(fixture.customer_id)
    expected = remote.financial_snapshot()
    for index in (0, 1):
        page = ctx.select_customer(index)
        expect(page.locator('#cloudAccount .credit-balance-header>strong')).to_have_text('$28.00')
        expect(page.locator('#cloudAccount .cloud-balance-facts')).to_contain_text('Total balance $35.00')
        expect(page.locator('#cloudAccount .cloud-balance-facts')).to_contain_text('Held for checkout $7.00')
        rows = page.locator('#cloudAccount tbody tr')
        expect(rows).to_have_count(3)
        expect(rows.nth(0)).to_contain_text('Credit restored')
        expect(rows.nth(0)).to_contain_text('+$5.00')
        expect(rows.nth(0)).to_contain_text('$35.00')
        expect(rows.nth(0)).to_contain_text('FICTIONAL-RETURN-001')
        expect(rows.nth(0)).to_contain_text('Read-only linked partial return')
        expect(rows.nth(1)).to_contain_text('Square credit used')
        expect(rows.nth(1)).to_contain_text('-$20.00')
        expect(rows.nth(1)).to_contain_text('$30.00')
        expect(rows.nth(1)).to_contain_text('FICTIONAL-SALE-001')
        expect(rows.nth(1)).to_contain_text('Read-only original discount')
        expect(page.locator('.cloud-checkout-gate')).to_contain_text('not a funded Square gift-card balance')
        expect(page.locator('.cloud-checkout-gate')).to_contain_text('Square checkout is disabled')
        expect(page.locator('.credit-history-note')).to_contain_text('100 most recent entries')
        page.locator('#cloudRefresh').click()
        expect(page.locator('#cloudRefresh')).to_be_enabled()
        page.reload(wait_until='domcontentloaded')
        page = ctx.select_customer(index)
        expect(page.locator('#cloudAccount .credit-balance-header>strong')).to_have_text('$28.00')
        expect(page.locator('#cloudAccount tbody tr')).to_have_count(3)
    require(remote.financial_snapshot() == expected, 'NATIVE_HISTORY_READ_REFRESH_RELOAD_ZERO_MUTATIONS')
    require(remote.issuances == remote.cash_agreements == remote.history_appends == 0,
            'SEEDED_HISTORY_IS_RENDERING_ONLY_NOT_A_PROVIDER_SETTLEMENT')
    return {'balance_cents': 3500, 'reserved_cents': 700, 'available_cents': 2800,
            'history_entries': 3, 'fixture_seeded_history_only': True, 'financial_mutations': 0}


CASES = (('TCUI01', trade_credit_lost_reply_and_history),
         ('TCUI02', cash_agreement_has_zero_credit_payment_or_stock),
         ('TCUI03', keyed_correction_restart_two_origins),
         ('TCUI04', readonly_redemption_return_history))


class NativeJourneyFailure(RuntimeError):
    def __init__(self, report):
        super().__init__('TRADE_CUSTOMER_CREDIT_NATIVE_JOURNEY_FAILED')
        self.report = copy.deepcopy(report)


def run_trade_customer_credit_suite(browser):
    """No launch/retry. Preserve a failing case; the managed caller owns exports.

    Not selected by any existing UI16/native6 loader. That independent future
    integration must bind these exact IDs, modules and mutable fixture rights.
    """
    require(tuple(ident for ident, _ in CASES) == EXPECTED_IDS, 'EXACT_FOUR_PRODUCT_JOURNEYS')
    report = {'expected_ids': list(EXPECTED_IDS), 'results': [],
              'live_square': False, 'real_postgres': False, 'checkout_or_funding_acceptance': False}
    for ident, callback in CASES:
        fixture, ctx = OwnedTradeCreditStations(), None
        row = {'id': ident, 'status': 'FAIL', 'scope': 'OWNED_FICTIONAL_TRANSPORT_FULL_NATIVE_UI'}
        primary = None
        try:
            fixture.__enter__()
            ctx = NativeJourney(browser, fixture)
            row['evidence'] = callback(ctx)
            row['status'] = 'PASS'
        except BaseException as error:
            primary = error
            row['error_type'] = type(error).__name__
        finally:
            try:
                if ctx is not None:
                    ctx.close()
            except BaseException as error:
                primary = primary or error
                row['status'] = 'FAIL'
                row['browser_cleanup_error_type'] = type(error).__name__
            finally:
                try:
                    fixture.close()
                except BaseException as error:
                    primary = primary or error
                    row['status'] = 'FAIL'
                    row['fixture_cleanup_error_type'] = type(error).__name__
                row['cleanup_complete'] = fixture.cleanup_complete
                if ctx is not None:
                    row.update(native_response_ledger=copy.deepcopy(ctx.responses),
                               browser_errors=copy.deepcopy(ctx.errors), external_attempts=copy.deepcopy(ctx.external))
                report['results'].append(row)
        if primary is not None:
            # The caller can export the exact partial report from the exception;
            # no failing case is retried or converted to passing cleanup.
            raise NativeJourneyFailure(report) from primary
    return report
