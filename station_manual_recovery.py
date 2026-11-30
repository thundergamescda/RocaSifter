"""Durable manual-entry outcomes in the existing private local SQLite store.

No provider calls, credentials, browser storage, prices or financial mutations.
The caller supplies actual stable profile ownership through its existing lock.
"""
import hashlib
import json
import math
import uuid

from station_store import StationError, now

MAX_INPUT = 16384
MAX_PENDING = 256
MAX_LEGACY_ROWS = 10000
MAX_LEGACY_BYTES = 128 * 1024 * 1024
ITEM_FIELDS = frozenset(('card_name', 'card_num', 'card_set', 'condition', 'printing', 'language',
    'rarity', 'bin', 'storage_location', 'grader', 'grade', 'grade_qualifier', 'cert_number',
    'serial_number', 'year', 'sport', 'league', 'manufacturer', 'team', 'player',
    'qty', 'final_price', 'price', 'game', 'game_label'))
ERRORS = {
    'MANUAL_NOT_REGISTERED': 'Register this exact item request before dispatching a save. No new save was attempted; check the original request outcome.',
    'MANUAL_REQUEST_CHANGED': 'This item request already has different saved details. Keep the original request and review its outcome.',
    'MANUAL_REQUEST_RETIRED': 'This original item request was retired without saving. Keep its details for an explicit new draft.',
    'MANUAL_PROFILE_CHANGED': 'Open the original store profile to recover this item. No saved input was disclosed or changed.',
    'MANUAL_ALREADY_SAVED_REVIEW': 'This item was already saved. Review its original batch; do not create a replacement.',
    'MANUAL_RECOVERY_REQUIRED': 'This item outcome needs local recovery review. No new batch was created.',
    'MANUAL_PENDING_LIMIT': 'Resolve pending manual item requests before adding another item.',
}


class ManualRecoveryError(StationError):
    def __init__(self, code, outcome=None):
        if code not in ERRORS:
            code = 'MANUAL_RECOVERY_REQUIRED'
        super().__init__(ERRORS[code])
        self.code, self.outcome = code, outcome
        self.status = 409


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)


def digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def request_id(value):
    try:
        return str(uuid.UUID(str(value)))
    except (ValueError, AttributeError, TypeError):
        raise StationError('Reopen Add item and try again.') from None


def prepare_request(data, default_game):
    """Persist only existing manual item inputs; ignored review/credential keys never enter SQLite."""
    if type(data) is not dict or type(data.get('item')) is not dict:
        raise StationError('Enter the item details.')
    key = request_id(data.get('requestId', ''))
    item = {}
    for name in ITEM_FIELDS:
        if name not in data['item']:
            continue
        value = data['item'][name]
        if (type(value) not in (str, int, float, bool) or
                type(value) is str and len(value) > 2048 or
                type(value) is float and not math.isfinite(value) or
                type(value) is int and not -(2**63) <= value < 2**63):
            raise StationError('Manual item fields must be bounded text or finite scalar values.')
        item[name] = value
    target = data.get('receiptId') or None
    revision = data.get('revision')
    game, mode = data.get('game', default_game), data.get('mode', 'labels')
    if (target is not None and (type(target) is not str or not 1 <= len(target) <= 100)
            or revision is not None and (type(revision) is not int or not 0 <= revision < 2**63)
            or type(game) is not str or len(game) > 100 or type(mode) is not str or len(mode) > 30):
        raise StationError('Keep the original manual item target, game and workflow.')
    body = canonical({'requestId': key, 'receiptId': target, 'revision': revision,
                      'game': game, 'mode': mode, 'item': item})
    if len(body.encode('utf-8')) > MAX_INPUT:
        raise StationError('Manual item details exceed the local recovery limit.')
    return json.loads(body), body, digest(body)


class ManualRecovery:
    def __init__(self, service):
        self.service, self.store = service, service.store

    @staticmethod
    def row_id(key):
        return uuid.uuid5(uuid.NAMESPACE_URL, 'roca-manual:' + key).hex

    def _row(self, db, key):
        return db.execute('SELECT * FROM manual_item_requests WHERE request_id=?', (key,)).fetchone()

    def _legacy(self, db, key):
        """Bounded fail-closed legacy discovery, including edited/soft-deleted batches.

        Old hashes and row identities are only observed. No historical payload is
        rewritten or repriced. Bounds apply to candidate rows, never unrelated
        shop history. The historical Store writer used json.dumps on UUID.hex:
        these 32 ASCII hex characters are emitted literally, regardless of JSON
        whitespace/key order. Exact source OR this occurrence is a conservative
        superset; parsed source/card matching below is still mandatory. External
        rewrites that erase/escape every historical marker are not attested.
        """
        row_id, found, total, count = self.row_id(key), None, 0, 0
        candidates = db.execute("""SELECT id,source_hash,body FROM receipts
            WHERE source_hash=? OR instr(body,?)>0 ORDER BY id""", ('manual:' + key, row_id))
        for row in candidates:
            count += 1
            total += len(row['body'].encode('utf-8'))
            if count > MAX_LEGACY_ROWS or total > MAX_LEGACY_BYTES:
                raise ManualRecoveryError('MANUAL_RECOVERY_REQUIRED')
            try:
                value = json.loads(row['body'])
                cards = value['cards']
                if type(cards) is not list or len(cards) > 100000:
                    raise ValueError()
                matches = [card for card in cards if type(card) is dict and card.get('row_id') == row_id]
                source_match = row['source_hash'] == 'manual:' + key
                if not matches and not source_match:
                    continue
                if len(matches) > 1 or found is not None:
                    raise ValueError()
                payload_hash = matches[0].get('manual_payload_hash') if matches else ''
                if (type(payload_hash) is not str or len(payload_hash) != 64
                        or any(c not in '0123456789abcdef' for c in payload_hash)):
                    # Exact source/row proves a historical save, even when an
                    # edit erased its comparable payload. Empty means UNKNOWN,
                    # never a fabricated hash or authority for another save.
                    payload_hash = ''
                if type(value.get('revision')) is not int or value['revision'] < 0:
                    raise ValueError()
                found = {'receipt_id': row['id'], 'row_id': row_id, 'payload_hash': payload_hash,
                         'receipt_revision': value['revision'], 'receipt_hash': digest(row['body'])}
            except (ValueError, TypeError, KeyError, RecursionError):
                raise ManualRecoveryError('MANUAL_RECOVERY_REQUIRED') from None
        return found

    def _insert(self, db, request, body, body_hash, anchor):
        key = request['requestId']
        legacy = self._legacy(db, key)
        if legacy is None and db.execute(
                "SELECT count(*) FROM manual_item_requests WHERE state='pending'").fetchone()[0] >= MAX_PENDING:
            raise ManualRecoveryError('MANUAL_PENDING_LIMIT')
        at = now()
        db.execute("""INSERT INTO manual_item_requests
            (request_id,body_hash,anchor_hash,body,state,receipt_id,row_id,payload_hash,
             receipt_revision,receipt_hash,acknowledged,created,updated)
            VALUES (?,?,?,?,?,?,?,?,?,?,0,?,?)""",
            (key, body_hash, anchor, None if legacy else body, 'saved' if legacy else 'pending',
             legacy['receipt_id'] if legacy else None, self.row_id(key),
             legacy['payload_hash'] if legacy else None, legacy['receipt_revision'] if legacy else None,
             legacy['receipt_hash'] if legacy else None, at, at))
        return self._row(db, key)

    def _match(self, row, anchor, body_hash=None):
        if row['anchor_hash'] != anchor:
            raise ManualRecoveryError('MANUAL_PROFILE_CHANGED', {'requestId': row['request_id'], 'state': 'held'})
        if body_hash is not None and row['body_hash'] != body_hash:
            code = 'MANUAL_ALREADY_SAVED_REVIEW' if row['state'] == 'saved' else 'MANUAL_REQUEST_CHANGED'
            raise ManualRecoveryError(code, self._public(row, anchor))

    def _retained_input(self, row):
        """Return a bounded exact replay and display strings, never JS-rounded numbers.

        The journal stores canonical JSON, not the pre-parser wire lexemes.
        Revalidate its full shape/key/hash before exposing either new field.
        """
        try:
            body = row['body']
            if type(body) is not str or not body.isascii() or len(body) > MAX_INPUT:
                raise ValueError()
            original = json.loads(body)
            request, replay, body_hash = prepare_request(original, '')
            if (replay != body or body_hash != row['body_hash']
                    or request['requestId'] != row['request_id']):
                raise ValueError()
            display = {'game': request['game'],
                'item': {key: value if type(value) is str else canonical(value)
                         for key, value in request['item'].items()},
                'mode': request['mode'], 'receiptId': request['receiptId'],
                'requestId': request['requestId'],
                'revision': str(request['revision']) if request['revision'] is not None else None}
            # Stringifying scalars adds only their quote pairs to a valid16KiB
            # request. This derived response bound does not lower request caps.
            if len(canonical(display).encode('ascii')) > MAX_INPUT + 1024:
                raise ValueError()
        except (StationError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
            raise ManualRecoveryError('MANUAL_RECOVERY_REQUIRED') from None
        return request, replay, display

    def _public(self, row, anchor, *, include_input=False):
        if row['anchor_hash'] != anchor:
            return {'requestId': row['request_id'], 'state': 'held', 'identityMatches': False}
        result = {'requestId': row['request_id'], 'bodyHash': row['body_hash'],
                  'state': row['state'], 'acknowledged': bool(row['acknowledged']), 'identityMatches': True,
                  'pricingState': row['pricing_state']}
        if (include_input and row['state'] in ('pending', 'retired')
                and row['acknowledged'] == 0 and row['body'] is not None):
            request, replay, display = self._retained_input(row)
            result.update(input=request, requestBodyJson=replay, inputDisplay=display)
        if row['state'] == 'saved':
            result['saved'] = {name: row[name] for name in (
                'receipt_id', 'row_id', 'payload_hash', 'receipt_revision', 'receipt_hash')}
            result['saved']['legacyPayloadHashKnown'] = bool(row['payload_hash'])
        elif row['state'] == 'retired':
            result['provenNotSaved'] = True
        return result

    def register(self, data, default_game):
        request, body, body_hash = prepare_request(data, default_game)
        with self.service.profile.manual_recovery_guard() as anchor:
            with self.store.db() as db:
                db.execute('BEGIN IMMEDIATE')
                row = self._row(db, request['requestId'])
                if row is None:
                    row = self._insert(db, request, body, body_hash, anchor)
                self._match(row, anchor, body_hash)
                outcome = self._public(row, anchor)
        return request, body_hash, outcome

    def require_registered(self, data, default_game):
        # Unlike trusted direct-service compatibility, PUBLIC save cannot insert.
        request, body, body_hash = prepare_request(data, default_game)
        with self.service.profile.manual_recovery_guard() as anchor:
            with self.store.db() as db:
                row = self._row(db, request['requestId'])
                if row is None:
                    raise ManualRecoveryError('MANUAL_NOT_REGISTERED',
                        {'requestId': request['requestId'], 'state': 'unknown', 'provenNotSaved': False})
                self._match(row, anchor, body_hash)
        return request, body_hash, self._public(row, anchor)

    def commit(self, request, body_hash, payload_hash, build):
        """Serialize the actual receipt, summary, audit and request outcome on one connection."""
        with self.service.profile.manual_recovery_guard() as anchor:
            with self.store.db() as db:
                db.execute('BEGIN IMMEDIATE')
                row = self._row(db, request['requestId'])
                if row is None:
                    raise ManualRecoveryError('MANUAL_RECOVERY_REQUIRED')
                self._match(row, anchor, body_hash)
                if row['state'] == 'retired':
                    raise ManualRecoveryError('MANUAL_REQUEST_RETIRED', self._public(row, anchor))
                if row['state'] == 'saved':
                    saved = self._public(row, anchor)
                    current = db.execute('SELECT body,deleted_at FROM receipts WHERE id=?', (row['receipt_id'],)).fetchone()
                    receipt = json.loads(current['body']) if current else None
                    if (not current or current['deleted_at'] is not None or row['payload_hash'] != payload_hash
                            or not any(card.get('row_id') == row['row_id'] and
                                       card.get('manual_payload_hash') == payload_hash for card in receipt.get('cards', []))):
                        raise ManualRecoveryError('MANUAL_ALREADY_SAVED_REVIEW', saved)
                    return receipt, False
                receipt, existing = build(db)
                if not existing:
                    self.store.save_receipt_on_connection(db, receipt,
                        ('manual_item', f'Manual item added: {receipt["cards"][-1]["qty"]} x {receipt["cards"][-1]["card_name"]}. No stock changed.'))
                persisted = db.execute('SELECT body FROM receipts WHERE id=?', (receipt['id'],)).fetchone()
                if persisted is None or persisted['body'] != json.dumps(receipt):
                    raise ManualRecoveryError('MANUAL_RECOVERY_REQUIRED')
                changed = db.execute("""UPDATE manual_item_requests SET state='saved',body=NULL,receipt_id=?,
                    payload_hash=?,receipt_revision=?,receipt_hash=?,pricing_state=?,updated=? WHERE request_id=? AND state='pending'""",
                    (receipt['id'], payload_hash, receipt['revision'], digest(persisted['body']),
                     'not_requested' if existing else 'pending', now(), request['requestId']))
                if changed.rowcount != 1:
                    raise ManualRecoveryError('MANUAL_RECOVERY_REQUIRED')
        return receipt, not existing

    def note_pricing(self, key, state):
        if state not in ('enqueued', 'retry_required'):
            raise ManualRecoveryError('MANUAL_RECOVERY_REQUIRED')
        with self.service.profile.manual_recovery_guard() as anchor:
            with self.store.db() as db:
                db.execute('BEGIN IMMEDIATE')
                row = self._row(db, key)
                if row is None or row['state'] != 'saved':
                    raise ManualRecoveryError('MANUAL_RECOVERY_REQUIRED')
                self._match(row, anchor)
                db.execute('UPDATE manual_item_requests SET pricing_state=?,updated=? WHERE request_id=?',
                           (state, now(), key))

    def status(self, key):
        key = request_id(key)
        with self.service.profile.manual_recovery_guard() as anchor:
            with self.store.db() as db:
                row = self._row(db, key)
                return self._public(row, anchor, include_input=True) if row else {'requestId': key, 'state': 'unknown', 'provenNotSaved': False}

    def pending(self):
        with self.service.profile.manual_recovery_guard() as anchor:
            with self.store.db() as db:
                rows = db.execute('SELECT * FROM manual_item_requests WHERE acknowledged=0 ORDER BY created,request_id LIMIT 101').fetchall()
                return {'operations': [self._public(row, anchor) for row in rows[:100]], 'more': len(rows) > 100}

    def reconcile(self, data, default_game):
        request, body, body_hash = prepare_request(data, default_game)
        with self.service.profile.manual_recovery_guard() as anchor:
            with self.store.db() as db:
                db.execute('BEGIN IMMEDIATE')
                row = self._row(db, request['requestId'])
                if row is None:
                    row = self._insert(db, request, body, body_hash, anchor)
                self._match(row, anchor, body_hash)
                if row['state'] == 'pending':
                    legacy = self._legacy(db, request['requestId'])
                    if legacy:
                        db.execute("""UPDATE manual_item_requests SET state='saved',body=NULL,receipt_id=?,
                            payload_hash=?,receipt_revision=?,receipt_hash=?,updated=? WHERE request_id=?""",
                            (legacy['receipt_id'], legacy['payload_hash'], legacy['receipt_revision'],
                             legacy['receipt_hash'], now(), request['requestId']))
                    else:
                        db.execute("UPDATE manual_item_requests SET state='retired',updated=? WHERE request_id=?",
                                   (now(), request['requestId']))
                    row = self._row(db, request['requestId'])
                result = self._public(row, anchor)
        # Return only after SQLite committed the saved correlation or tombstone.
        return result

    def acknowledge(self, key):
        key = request_id(key)
        with self.service.profile.manual_recovery_guard() as anchor:
            with self.store.db() as db:
                db.execute('BEGIN IMMEDIATE')
                row = self._row(db, key)
                if row is None:
                    raise ManualRecoveryError('MANUAL_RECOVERY_REQUIRED')
                self._match(row, anchor)
                if row['state'] == 'pending':
                    raise ManualRecoveryError('MANUAL_RECOVERY_REQUIRED')
                db.execute('UPDATE manual_item_requests SET acknowledged=1,body=NULL,updated=? WHERE request_id=?', (now(), key))
                result = self._public(self._row(db, key), anchor)
        return result

