"""Owned fictional transport and real desktop stations for four native journeys.

SOURCE CANDIDATE ONLY. No launcher, browser install, admission or live provider.
The caller must supply a separately admitted managed browser and runtime.
"""
import copy
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

import requests

from test_shared_trade import TradeFixtureTransport, fixture_sign_in, fixture_station


def require(condition, code):
    if not condition:
        raise AssertionError(code)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                    allow_nan=False).encode('utf-8')).hexdigest()


class CustomerHistoryTradeTransport(TradeFixtureTransport):
    """Keep the existing trade fixture's committed entry in its account history.

    This fills a fixture bookkeeping omission. It is not a second ledger, a lot
    allocator, a POS observer or evidence of real PostgreSQL/Square settlement.
    The existing fixture alone validates/mutates the accepted trade and balance.
    """
    def __init__(self):
        super().__init__()
        self.history_appends = 0
        self.drop_adjust_reply = False
        self.lost_replies = []

    def _record_committed_trade_entries(self):
        with self.lock:
            for (store, ident), trade in self.trades.items():
                if trade['state'] != 'accepted_credit':
                    continue
                result, original = trade['acceptance_result'], trade['accepted_receipt']
                entry_id = result['credit_entry_id']
                require(trade['selected_offer'] == 'credit' and entry_id
                        and entry_id == original['credit_entry_id'] == trade['ledger_entry_id'],
                        'COMMITTED_TRADE_ENTRY_IDENTITY')
                customer = self.customers[trade['customer_id']]
                require(customer['store'] == store, 'COMMITTED_TRADE_CUSTOMER_STORE')
                expected = {'id': entry_id, 'at': original['accepted_at'], 'kind': 'trade_credit',
                            'amount_cents': trade['accepted_amount_cents'],
                            'balance_after_cents': result['balance_after_cents'],
                            'reference': ident, 'reason': 'Accepted hosted trade receipt'}
                rows = self.entries[trade['customer_id']]
                existing = [row for row in rows if row['id'] == entry_id
                            or row['kind'] == 'trade_credit' and row['reference'] == ident]
                require(not existing or existing == [expected], 'ONE_EXACT_TRADE_HISTORY_ENTRY')
                if not existing:
                    rows.insert(0, expected)
                    self.history_appends += 1

    def request(self, method, url, *, headers, json=None, **options):
        path = urlsplit(url).path
        try:
            result = super().request(method, url, headers=headers, json=json, **options)
        finally:
            # The original fixture saves acceptance/result/request before its
            # intentional lost-completed-reply Timeout. Never infer a commit
            # from a timeout: inspect only an actually finalized original row.
            self._record_committed_trade_entries()
        with self.lock:
            if (self.drop_adjust_reply and method == 'POST' and path.endswith('/adjust')
                    and 200 <= result.status_code < 300):
                self.drop_adjust_reply = False
                self.lost_replies.append({'operation': 'adjust', 'key': json['request_key'],
                                          'body_sha256': digest(json)})
                raise requests.Timeout('Fictional completed adjustment reply lost')
        return result

    def financial_snapshot(self):
        with self.lock:
            return copy.deepcopy({'customers': self.customers, 'entries': self.entries,
                                  'trades': self.trades, 'claims': self.claims,
                                  'requests': sorted((store, key, body, result)
                                                     for (store, key), (body, result)
                                                     in self.requests.items()),
                                  'issuances': self.issuances, 'cash_agreements': self.cash_agreements,
                                  'history_appends': self.history_appends})

    def seed_readonly_history(self, customer_id):
        """Explicit rendering-only arrange; no provider operation is simulated."""
        with self.lock:
            customer = self.customers[customer_id]
            require(not self.entries[customer_id] and customer['balance_cents'] == 0,
                    'READONLY_HISTORY_REQUIRES_EMPTY_OWNED_ACCOUNT')
            self.entries[customer_id] = [
                {'id': 'fixture-return-entry', 'at': '2026-12-01T12:02:00+00:00',
                 'kind': 'discount_return', 'amount_cents': 500, 'balance_after_cents': 3500,
                 'reference': 'FICTIONAL-RETURN-001', 'reason': 'Read-only linked partial return'},
                {'id': 'fixture-redeem-entry', 'at': '2026-12-01T12:01:00+00:00',
                 'kind': 'discount_redeem', 'amount_cents': -2000, 'balance_after_cents': 3000,
                 'reference': 'FICTIONAL-SALE-001', 'reason': 'Read-only original discount'},
                {'id': 'fixture-opening-entry', 'at': '2026-12-01T12:00:00+00:00',
                 'kind': 'opening', 'amount_cents': 5000, 'balance_after_cents': 5000,
                 'reference': 'FICTIONAL-OPENING-001', 'reason': 'Read-only opening history'},
            ]
            customer.update(balance_cents=3500, reserved_cents=700, available_cents=2800, version=3)


class OwnedTradeCreditStations:
    """Real hosted-default SQLite/profile/vault/services at two loopback origins.

    Invited manager/cashier sessions are arranged through the current genuine
    durable admission helper. These are product journeys, not native sign-in
    acceptance. Never install over an existing consumer or merchant profile.
    """
    def __init__(self):
        self.stack = ExitStack()
        self.stations = []
        self.cleanup_complete = False

    def __enter__(self):
        import roca_to_square as core
        from station_server import make_handler
        self.core = core
        try:
            self.temporary = tempfile.TemporaryDirectory()
            self.folder = Path(self.stack.enter_context(self.temporary))
            self.remote = CustomerHistoryTradeTransport()
            self.stack.enter_context(patch.object(core, 'OUTPUT_DIR', str(self.folder / 'outputs')))
            root = Path(__file__).resolve().parents[1]
            self.stack.enter_context(patch.object(core, 'APP_DIR', str(root)))
            self.stack.enter_context(patch.object(core, 'HTML_APP_FILE', str(root / 'roca_square_label_app.html')))
            self.stack.enter_context(patch.object(core.requests.sessions.Session, 'request',
                side_effect=AssertionError('UNEXPECTED_BACKEND_PROVIDER_HTTP')))
            self.stack.enter_context(patch.object(core, 'upload_to_square',
                side_effect=AssertionError('SQUARE_UPLOAD_FORBIDDEN')))
            for name, role in (('manager', 'manager'), ('cashier', 'cashier')):
                owned = self.folder / name
                owned.mkdir()
                seed = unittest.TestCase()
                seed.root = owned
                self.stack.callback(seed.doCleanups)
                with patch.object(core, 'SETTINGS_FILE', str(owned / 'settings.json')):
                    service = fixture_station(seed, transport=self.remote)
                self.stack.callback(service.stop_event.set)
                service.store.put('preferences', service.preferences() | {'pricingEnabled': False})
                fixture_sign_in(service.cloud, {'storeSlug': 'fictional-store',
                    'email': role + '@example.invalid', 'password': 'fixture-staff-password'})
                server = core.HTTPServer(('127.0.0.1', 0), make_handler(core))
                server.station = service
                # Wait for actual non-daemon request threads in server_close.
                server.daemon_threads = False
                server.block_on_close = True
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                station = {'service': service, 'server': server, 'thread': thread,
                           'origin': 'http://127.0.0.1:' + str(server.server_port)}
                self.stations.append(station)
                thread.start()
            self.customer_name = 'Fictional Shared Customer'
            self.customer_id = self.manager.cloud.create_customer({
                'request_key': 'fixture-native4-customer', 'display_name': self.customer_name,
                'permission_confirmed': True})['customer_id']
            return self
        except BaseException:
            self.close()
            raise

    @property
    def manager(self):
        return self.stations[0]['service']

    @property
    def cashier(self):
        return self.stations[1]['service']

    def create_trade_receipt(self, title):
        receipt = self.manager.import_csv(
            'Name,Game,Set,Number,Condition,Printing,Language,Price,Quantity\n'
            + title + ',Riftbound,Fixture,001,Near Mint,Normal,English,8.13,2\n',
            'fictional-native4-trade.csv', 'trade', new_delivery=True)['receipt']
        receipt['title'] = title
        receipt['cards'][0]['reviewed'] = True
        self.manager.store.save_receipt(receipt)
        return receipt

    def restart_manager_client(self):
        from station_cloud import CloudClient
        previous = self.manager.cloud
        replacement = CloudClient(self.manager.store.root, profile=self.manager.profile,
                                  transport=self.remote)
        require(replacement.auth_context() == previous.auth_context(), 'RESTART_RETAINS_REAL_AUTH_OWNER')
        self.manager.cloud = replacement
        # Existing SharedTrade captures the client; keep consumers coherent.
        self.manager.shared_trades.cloud = replacement
        return replacement

    def close(self):
        if self.cleanup_complete:
            return
        failure = None
        for row in reversed(self.stations):
            try:
                row['service'].stop_event.set()
                if row['thread'].is_alive():
                    row['server'].shutdown()
                row['server'].server_close()
                if row['thread'].ident is not None:
                    row['thread'].join(10)
                require(not row['thread'].is_alive(), 'OWNED_STATION_SERVER_REAPED')
            except BaseException as error:
                failure = failure or error
        if failure is not None:
            # Preserve the profile if server teardown fails. Do not recursively
            # remove files while an owned station can still use them.
            self.temporary._finalizer.detach()
            self.preserved_stack = self.stack.pop_all()
            raise failure
        self.stack.close()
        self.cleanup_complete = True

    def __exit__(self, *_):
        self.close()
