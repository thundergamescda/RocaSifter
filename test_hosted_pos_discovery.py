"""Owned fictional discovery transport contracts. No provider or SQL execution here.

These tests establish bounded adapter/local-oracle behavior, never exact-version
Square support, provider completeness, posted money or native browser acceptance.
"""
from copy import deepcopy
from datetime import datetime, timezone, timedelta
import json
from types import SimpleNamespace
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit, unquote

from hosted.pos_discovery import Discovery, DiscoveryError, _reference, compare_reference
from hosted.pos_discovery_square import (DiscoverySquare, DiscoveryReadError, canonical,
                                         fingerprint, API_VERSION)
from hosted.square import VerifiedSquareAccess


class _Response:
    def __init__(self, value=None, *, raw=None, status=200, headers=None):
        self.raw = canonical(value) if raw is None else raw
        self.status_code = status
        self.headers = {'Content-Length': str(len(self.raw))} if headers is None else headers
        self.closed = False

    def iter_content(self, chunk_size=8192):
        for index in range(0, len(self.raw), chunk_size):
            yield self.raw[index:index + chunk_size]

    def raise_for_status(self):
        if self.status_code != 200:
            raise ValueError('Fictional provider refusal')

    def json(self):
        return json.loads(self.raw)

    def close(self):
        self.closed = True


class _Transport:
    """Only provider resources are fictional; never SQL/Auth/financial outcomes."""
    def __init__(self, *, app_id='fictional-discovery-app', merchant='fictional-merchant',
                 token='fictional-access-token'):
        self.app_id, self.merchant, self.token = app_id, merchant, token
        self.pages, self.refund_pages = [], []
        self.resources = {}
        self.calls, self.options = [], []
        self.responses = []
        self.on_search = self.on_resource = None
        self.trust_env = False

    def _call(self, method, url, kwargs):
        parsed = urlsplit(url)
        if parsed.scheme != 'https' or parsed.netloc != 'connect.squareup.com':
            raise AssertionError('Unexpected fictional provider destination')
        headers = kwargs.get('headers', {})
        if (headers.get('Authorization') != 'Bearer ' + self.token
                or headers.get('Square-Version') != API_VERSION):
            raise AssertionError('Fictional provider authority mismatch')
        payload = (json.loads(kwargs['data']) if 'data' in kwargs else
                   deepcopy(kwargs.get('params', {})))
        path = parsed.path
        # No raw headers/tokens are kept in observable call logs.
        self.calls.append((method, path, payload))
        self.options.append({name: kwargs.get(name) for name in
                             ('timeout', 'allow_redirects', 'stream', 'verify')})
        if path == '/oauth2/token/status' and method == 'POST':
            response = _Response({'client_id': self.app_id, 'merchant_id': self.merchant,
                'scopes': ['MERCHANT_PROFILE_READ', 'CUSTOMERS_READ', 'ITEMS_READ',
                           'INVENTORY_READ', 'ORDERS_READ', 'PAYMENTS_READ'],
                'expires_at': (datetime.now(timezone.utc) + timedelta(days=29)).isoformat()})
        elif path == '/v2/locations' and method == 'GET':
            response = _Response({'locations': [
                {'id': 'location-1', 'status': 'ACTIVE', 'currency': 'USD', 'name': 'Fictional location'}]})
        elif path in ('/v2/orders/search', '/v2/refunds'):
            if self.on_search is not None:
                self.on_search(method, path, deepcopy(payload))
            queue = self.pages if path == '/v2/orders/search' else self.refund_pages
            value = queue.pop(0) if queue else {}
            response = value if isinstance(value, _Response) else _Response(value)
        else:
            if self.on_resource is not None:
                self.on_resource(method, path)
            pieces = path.split('/')
            key = (pieces[2], unquote(pieces[3])) if len(pieces) == 4 else None
            if pieces[1:4] == ['v2', 'catalog', 'object'] and len(pieces) == 5:
                key = ('catalog', unquote(pieces[4]))
            if method != 'GET' or key not in self.resources:
                raise AssertionError('Unexpected fictional resource read')
            label = {'orders': 'order', 'payments': 'payment', 'refunds': 'refund', 'catalog': 'object'}[key[0]]
            response = _Response({label: deepcopy(self.resources[key])})
        self.responses.append(response)
        return response

    def get(self, url, **kwargs):
        return self._call('GET', url, kwargs)

    def post(self, url, **kwargs):
        return self._call('POST', url, kwargs)


def _plan(facet='order_created'):
    return {'facet': facet, 'location_id': 'location-1',
            'start_at': '2026-01-01T00:00:00Z', 'end_at': '2026-11-30T23:59:59Z',
            'creation_floor': '2026-01-01T00:00:00Z'}


class DiscoveryTransportContractTests(unittest.TestCase):
    def setUp(self):
        denied = patch('requests.sessions.Session.request',
                       side_effect=AssertionError('Provider HTTP is forbidden in these tests'))
        denied.start()
        self.addCleanup(denied.stop)
        self.transport = _Transport()
        self.square = SimpleNamespace(API_VERSION=API_VERSION, environment='production',
            base='https://connect.squareup.com', transport=self.transport)
        self.reader = DiscoverySquare(self.square)
        self.access = VerifiedSquareAccess(self.transport.token, {'square_version': API_VERSION}, 'fictional')
        self.deadline = time.monotonic() + 30

    def test_D23U01_default_off_opens_neither_database_nor_transport(self):
        class Denied:
            def __getattr__(self, unused):
                raise AssertionError('Disabled discovery touched a dependency')
        service = Discovery(Denied(), Denied())
        self.assertEqual(service.run_once(tenant_id='invalid', run_id='invalid'),
                         {'state': 'disabled', 'processed': False})
        self.assertEqual(self.transport.calls, [])

    def test_D23U02_fixed_inclusive_queries_preserve_original_bounds_on_cursor(self):
        for facet in ('order_created', 'order_updated', 'refund_created', 'refund_updated'):
            with self.subTest(facet=facet):
                plan = _plan(facet)
                before = deepcopy(plan)
                method, path, first = self.reader.query(plan)
                later_method, later_path, later = self.reader.query(plan, 'fictional-cursor')
                self.assertEqual(plan, before)
                self.assertEqual((method, path), (later_method, later_path))
                self.assertEqual(later, first | {'cursor': 'fictional-cursor'})
                self.assertEqual(first['limit'], 100)
                if facet.startswith('order'):
                    field = 'created_at' if facet.endswith('created') else 'updated_at'
                    self.assertEqual(first['location_ids'], ['location-1'])
                    self.assertEqual(first['query']['filter']['date_time_filter'][field],
                                     {'start_at': plan['start_at'], 'end_at': plan['end_at']})
                    self.assertEqual(first['query']['sort']['sort_field'], field.upper())
                    self.assertTrue(first['return_entries'])
                else:
                    self.assertEqual(first['location_id'], 'location-1')
                    self.assertEqual(first['begin_time'], plan['creation_floor'])
                    self.assertEqual(first['end_time'], plan['end_at'])
                    if facet.endswith('updated'):
                        self.assertEqual(first['updated_at_begin_time'], plan['start_at'])
                        self.assertEqual(first['updated_at_end_time'], plan['end_at'])

    def test_D23U03_actual_streamed_page_keeps_opaque_case_and_missing_version(self):
        self.transport.pages = [{'order_entries': [
            {'order_id': 'Opaque-A', 'location_id': 'location-1'},
            {'order_id': 'opaque-a', 'location_id': 'location-1'}], 'cursor': 'fictional-next'}]
        page = self.reader.page(self.access, _plan(), deadline=self.deadline)
        self.assertEqual([row['resource_id'] for row in page.items], ['Opaque-A', 'opaque-a'])
        self.assertTrue(all('version' not in row for row in page.items))
        self.assertEqual(page.next_cursor, 'fictional-next')
        options = self.transport.options[-1]
        self.assertTrue(options['verify'])
        self.assertTrue(options['stream'])
        self.assertFalse(options['allow_redirects'])
        self.assertGreater(options['timeout'], 0)
        self.assertLessEqual(options['timeout'], 20)
        self.assertTrue(self.transport.responses[-1].closed)

    def test_D23U04_malformed_oversized_wrong_scope_and_deadline_fail_closed(self):
        values = [
            _Response(raw=b'{"order_entries":[],"order_entries":[]}'),
            _Response(raw=b' ' * (1048576 + 1)),
            {'order_entries': [{'order_id': 'other', 'location_id': 'another-location'}]},
            {'order_entries': [{'order_id': 'same', 'version': 1},
                               {'order_id': 'same', 'version': 2}]},
            {'order_entries': [], 'cursor': 'same-cursor'},
            {'errors': [{'code': 'FICTIONAL_ERROR'}]},
        ]
        for value in values:
            with self.subTest(kind=type(value).__name__):
                self.transport.pages = [value]
                with self.assertRaises(DiscoveryReadError):
                    self.reader.page(self.access, _plan(), 'same-cursor', deadline=self.deadline)
                self.assertTrue(self.transport.responses[-1].closed)
        self.transport.pages = [{'order_entries': []}]
        with patch('hosted.pos_discovery_square.time.monotonic', side_effect=[10.0, 11.0, 31.0]):
            with self.assertRaises(DiscoveryReadError):
                self.reader.page(self.access, _plan(), deadline=30.0)
        self.assertTrue(self.transport.responses[-1].closed)

    def test_D23U05_rejected_cursor_requests_restart_whole_fixed_interval_only(self):
        self.transport.pages = [_Response({}, status=400)]
        with self.assertRaises(DiscoveryReadError) as caught:
            self.reader.page(self.access, _plan(), 'old-cursor', deadline=self.deadline)
        self.assertTrue(caught.exception.restart)
        self.assertEqual(caught.exception.code, 'discovery_cursor_request_rejected')
        # HTTP400 is evidence of rejection, not proof of a particular expiry cause.
        self.transport.pages = [{'order_entries': []}]
        self.reader.page(self.access, _plan(), deadline=self.deadline)
        first, replay = self.transport.calls[-2][2], self.transport.calls[-1][2]
        self.assertEqual(first, replay | {'cursor': 'old-cursor'})

    def test_D23U06_finite_owned_ID_oracle_rejects_substitution_without_global_coverage(self):
        scope = fingerprint(_plan())
        frozen = _reference({'provenance': 'fictional independently frozen resource list',
            'query_hash': scope, 'resources': [{'kind': 'order', 'id': 'A'},
                                              {'kind': 'order', 'id': 'B'}]}, 'order', scope)
        exact = compare_reference(frozen, [('order', 'A'), ('order', 'B')], scope)
        self.assertTrue(exact['known_reference_found'])
        self.assertFalse(exact['provider_coverage_verified'])
        substituted = compare_reference(frozen, [('order', 'A'), ('order', 'C')], scope)
        self.assertFalse(substituted['known_reference_found'])
        self.assertEqual(substituted['missing_count'], 1)
        self.assertFalse(substituted['provider_coverage_verified'])
        with self.assertRaises(DiscoveryError):
            _reference({'provenance': 'fictional independently frozen resource list',
                'query_hash': scope, 'resources': [{'kind': 'order', 'id': 'A'},
                                                  {'kind': 'order', 'id': 'A'}]}, 'order', scope)
        with self.assertRaises(DiscoveryError):
            compare_reference(frozen, [('order', 'A')], '0' * 64)


if __name__ == '__main__':
    unittest.main()
