"""Bounded tenant-OAuth resource discovery. No provider writes or generic URLs.

Exact pinned-version provider acceptance remains a release prerequisite. This
module is not invoked at import and grants no permission to enable discovery.
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import re
import time

from .receiving_square import ReceivingSquare
from .security import ServiceError, provider_id

API_VERSION = '2026-09-16'
SCOPES = ('MERCHANT_PROFILE_READ', 'ORDERS_READ', 'PAYMENTS_READ', 'ITEMS_READ')
FACETS = frozenset(('order_created', 'order_updated', 'refund_created', 'refund_updated'))
MAX_PAGE_BYTES = 1048576
MAX_CURSOR = 4096


class DiscoveryReadError(ServiceError):
    def __init__(self, code='discovery_read_incomplete', *, restart=False):
        super().__init__('Discovery read is incomplete. No page checkpoint was advanced.', 502)
        self.code, self.restart = code, restart


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False, allow_nan=False).encode('utf-8')


def fingerprint(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def timestamp(value):
    if (type(value) is not str or not re.fullmatch(
            r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}'
            r'(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})', value)):
        raise ServiceError('Use an exact timezone-qualified timestamp.')
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if parsed.utcoffset() is None:
            raise ValueError()
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ServiceError('Use a valid timezone-qualified timestamp.') from None


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def _resource(value):
    try:
        result = provider_id(value, 'Resource ID')
    except ServiceError:
        raise DiscoveryReadError() from None
    if result.startswith('#') or result in ('.', '..'):
        raise DiscoveryReadError()
    return result


@dataclass(frozen=True, repr=False)
class Page:
    kind: str
    items: tuple
    next_cursor: str | None = field(repr=False)
    response_bytes: int
    response_sha256: str
    request_sha256: str


class DiscoverySquare:
    """Fixed endpoints; streaming byte/deadline caps; current server OAuth only."""
    def __init__(self, square):
        self.square = square
        self.authority_reader = ReceivingSquare(square)

    def access(self, tenant):
        if self.square.API_VERSION != API_VERSION:
            raise DiscoveryReadError('discovery_version_changed')
        return self.square.verified_access(tenant, SCOPES)

    def assert_current(self, db, tenant, access):
        if access.proof.get('square_version') != API_VERSION:
            raise DiscoveryReadError('discovery_version_changed')
        self.authority_reader.assert_current(db, tenant, access)

    def _read(self, access, method, path, payload, *, deadline, cursor_request=False):
        if (method, path) not in (('GET', '/v2/locations'), ('POST', '/v2/orders/search'),
                                  ('GET', '/v2/refunds')):
            raise DiscoveryReadError()
        if self.square.base != 'https://connect.squareup.com' or self.square.environment != 'production':
            raise DiscoveryReadError('discovery_production_proof_required')
        request_hash = fingerprint({'method': method, 'path': path, 'payload': payload})
        response = None
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ValueError()
            headers = {'Authorization': 'Bearer ' + access.token, 'Square-Version': API_VERSION,
                       'Content-Type': 'application/json', 'Accept-Encoding': 'identity'}
            options = dict(headers=headers, timeout=min(20, remaining),
                           allow_redirects=False, stream=True, verify=True)
            if method == 'POST':
                response = self.square.transport.post(self.square.base + path,
                                                     data=canonical(payload), **options)
            else:
                response = self.square.transport.get(self.square.base + path,
                                                    params=payload, **options)
            if response.status_code != 200:
                if cursor_request and response.status_code == 400:
                    raise DiscoveryReadError('discovery_cursor_request_rejected', restart=True)
                raise ValueError()
            if response.headers.get('Content-Encoding', 'identity').lower() != 'identity':
                raise ValueError()
            length = response.headers.get('Content-Length')
            if length is not None and (not re.fullmatch(r'[0-9]{1,8}', str(length))
                                       or int(length) > MAX_PAGE_BYTES):
                raise ValueError()
            chunks, size = [], 0
            for chunk in response.iter_content(chunk_size=8192):
                if type(chunk) is not bytes or time.monotonic() >= deadline:
                    raise ValueError()
                size += len(chunk)
                if size > MAX_PAGE_BYTES:
                    raise ValueError()
                chunks.append(chunk)
            raw = b''.join(chunks)
            if not raw or (length is not None and len(raw) != int(length)):
                raise ValueError()
            value = json.loads(raw.decode('utf-8'), object_pairs_hook=_object,
                               parse_constant=lambda unused: (_ for _ in ()).throw(ValueError()))
            if type(value) is not dict or value.get('errors'):
                raise ValueError()
            stack = [(value, 0)]
            while stack:
                item, depth = stack.pop()
                if depth > 32:
                    raise ValueError()
                if type(item) is dict:
                    stack.extend((child, depth + 1) for child in item.values())
                elif type(item) is list:
                    stack.extend((child, depth + 1) for child in item)
            if time.monotonic() >= deadline:
                raise ValueError()
            return value, size, hashlib.sha256(raw).hexdigest(), request_hash
        except DiscoveryReadError:
            raise
        except Exception:
            raise DiscoveryReadError() from None
        finally:
            if response is not None:
                response.close()

    def location(self, access, location_id, *, deadline):
        value, _, _, _ = self._read(access, 'GET', '/v2/locations', {}, deadline=deadline)
        rows = value.get('locations', [])
        if type(rows) is not list or len(rows) > 1000:
            raise DiscoveryReadError()
        matches = [row for row in rows if type(row) is dict and row.get('id') == location_id]
        if len(matches) != 1 or matches[0].get('status') != 'ACTIVE' or matches[0].get('currency') != 'USD':
            raise DiscoveryReadError('discovery_location_unverified')
        return location_id

    @staticmethod
    def query(plan, cursor=None):
        facet = plan['facet']
        if facet not in FACETS:
            raise DiscoveryReadError()
        if facet.startswith('order_'):
            field = 'created_at' if facet == 'order_created' else 'updated_at'
            payload = {'location_ids': [plan['location_id']], 'return_entries': True, 'limit': 100,
                       'query': {'filter': {'date_time_filter': {
                           field: {'start_at': plan['start_at'], 'end_at': plan['end_at']}}},
                                 'sort': {'sort_field': field.upper(), 'sort_order': 'ASC'}}}
            method, path = 'POST', '/v2/orders/search'
        else:
            payload = {'location_id': plan['location_id'], 'limit': 100, 'sort_order': 'ASC'}
            if facet == 'refund_created':
                payload.update(begin_time=plan['start_at'], end_time=plan['end_at'], sort_field='CREATED_AT')
            else:
                payload.update(begin_time=plan['creation_floor'], end_time=plan['end_at'],
                               updated_at_begin_time=plan['start_at'], updated_at_end_time=plan['end_at'],
                               sort_field='UPDATED_AT')
            method, path = 'GET', '/v2/refunds'
        if cursor is not None:
            if (type(cursor) is not str or not 1 <= len(cursor) <= MAX_CURSOR
                    or any(ord(char) < 32 or ord(char) == 127 for char in cursor)):
                raise DiscoveryReadError()
            payload['cursor'] = cursor
        return method, path, payload

    def page(self, access, plan, cursor=None, *, deadline):
        method, path, payload = self.query(plan, cursor)
        value, size, digest, request_hash = self._read(
            access, method, path, payload, deadline=deadline, cursor_request=cursor is not None)
        kind = 'order' if plan['facet'].startswith('order_') else 'refund'
        field = 'order_entries' if kind == 'order' else 'refunds'
        rows = value.get(field, [])
        if type(rows) is not list or len(rows) > 100 or (kind == 'order' and value.get('orders')):
            raise DiscoveryReadError()
        items, seen = [], {}
        for row in rows:
            if type(row) is not dict:
                raise DiscoveryReadError()
            ident = _resource(row.get('order_id') if kind == 'order' else row.get('id'))
            location = row.get('location_id')
            if location is not None and location != plan['location_id']:
                raise DiscoveryReadError('discovery_location_mismatch')
            hint = {'resource_id': ident, 'location_id': location}
            if 'version' in row:
                if type(row['version']) is not int or not 1 <= row['version'] < 2**63:
                    raise DiscoveryReadError()
                hint['version'] = row['version']
            if ident in seen and seen[ident] != hint:
                raise DiscoveryReadError('discovery_conflicting_page_hint')
            seen[ident] = hint
            items.append(hint)
        following = value.get('cursor')
        if following == '' or following is None:
            following = None
        elif (type(following) is not str or not 1 <= len(following) <= MAX_CURSOR
              or any(ord(char) < 32 or ord(char) == 127 for char in following)
              or following == cursor):
            raise DiscoveryReadError('discovery_cursor_cycle')
        return Page(kind, tuple(items), following, size, digest, request_hash)
