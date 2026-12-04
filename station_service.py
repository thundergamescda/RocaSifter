"""Receipt workflows, folder intake and restart-safe Square request journal."""
import copy
import csv
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import hashlib
import io
import json
import math
import os
import sqlite3
from pathlib import Path
import threading
import time
import tempfile
import uuid
from station_store import Store, Vault, AdminAuth, StationError, now
from station_manual_recovery import ManualRecovery
from station_profile import initialize_profile, ProfilePolicyError
from square_variations import price_cents, resolution_key, card_identity
from station_pricing import Research, DEFAULTS as PRICING_DEFAULTS, identity as price_identity
from pricing_review import Identity
from store_pricing import apply_label_rule, extreme, retail_label_price
from scanner_adapters import (ALIASES, GAME_LABELS, IntakeValidationError, identity_key,
                              normalize_game, normalize_manual_card, parse_csv, parse_csv_strict,
                              spreadsheet_safe)
from intake_physical_identity import (PHYSICAL_IDENTITY_VERSION, PhysicalIdentityError,
                                     physical_key_v2)
import station_edition
from station_shared_trade import SharedTrade, require_editable as require_trade_editable
from station_intake_claim import (IntakeClaims, capture_original, append_original_manual, centrally_bound,
                                 require_ordinary_receipt, require_editable as require_intake_editable)
from station_hosted_receive import HostedReceive,require_editable as require_receiving_editable

MODES = ('bulk', 'trade', 'labels', 'online')
CARD_FIELDS = ('card_name', 'card_num', 'card_set', 'condition', 'printing', 'language',
               'qty', 'final_price', 'include', 'reviewed', 'storage_location', 'sku_override',
               'game', 'game_label', 'grader', 'grade', 'grade_qualifier', 'cert_number',
               'serial_number', 'year', 'sport', 'league', 'manufacturer', 'team', 'player', 'price_confirmed')
LEGACY_SQUARE_FIELDS = frozenset(('squareToken', 'squareEnvironment', 'squareLocationId'))
IMMUTABLE_PROFILE_FIELDS = frozenset(('profile', 'profileVersion', 'profileMode', 'profile_mode',
    'localCreditEnabled', 'legacySquareEntryEnabled', 'storeBound', 'requiredReceivingRoute', 'edition'))


def require_shared_editable(receipt):
    require_trade_editable(receipt)
    require_intake_editable(receipt)
    require_receiving_editable(receipt)


def _physical_key(card):
    try:
        return physical_key_v2(card)
    except PhysicalIdentityError:
        pass
    raise StationError('Card identity requires a fresh review.')


def _physical_binding_matches(version, key, current_key):
    return (type(version) is int and version == PHYSICAL_IDENTITY_VERSION
            and type(key) is str and len(key) == 64
            and all(character in '0123456789abcdef' for character in key)
            and key == current_key)


def money(value):
    try:
        result = Decimal(str(value)).quantize(Decimal('.01'), rounding=ROUND_HALF_UP)
        if not result.is_finite() or result < 0 or result > 1_000_000:
            raise ValueError()
        return float(result)
    except (ValueError, InvalidOperation):
        raise StationError('Enter a valid, nonnegative price.') from None


class StoredResponse:
    def __init__(self, data):
        self.data = data
        self.status_code = 200
    def json(self):
        return self.data
    def raise_for_status(self):
        pass


class StationService:
    def __init__(self, core, *, auth_protocol_quiescent=False):
        self.core = core
        self.profile = initialize_profile(Path(core.SETTINGS_FILE).parent, Path(core.SETTINGS_FILE))
        if auth_protocol_quiescent is True:
            # Trusted startup only, before any consumer caches this policy.
            from station_cloud import CloudClient
            self.profile = CloudClient.install_auth_protocol(self.profile._root, profile=self.profile, quiescent=True)
        self.store = Store(Path(core.SETTINGS_FILE).parent / 'station_data')
        self.vault = Vault(self.store.root)
        from station_cloud import CloudClient
        self.cloud = CloudClient(self.store.root, profile=self.profile)
        self.auth = AdminAuth(self.store)
        self.lock = threading.RLock()
        self.manual_recovery = ManualRecovery(self)
        self.shared_trades = SharedTrade(self)
        self.intake_claims = IntakeClaims(self)
        self.hosted_receiving = HostedReceive(self)
        from station_trade_recovery import OriginalTradeRecovery
        from station_recovery_review import OriginalTradeReview
        self.original_trade_recovery = OriginalTradeRecovery(self)
        self.recovery_review = OriginalTradeReview(self)
        from station_receiving_restore import OriginalReceivingRestoration
        if self.profile.mode == 'hosted':
            from station_receiving_registry import initialize as initialize_receiving_registry
            initialize_receiving_registry(self.store)
            from station_receiving_label_publication import initialize as initialize_label_publications
            initialize_label_publications(self.store)
            from station_receiving_action_registry import initialize as initialize_action_intents
            initialize_action_intents(self.store)
        self.receiving_restoration = OriginalReceivingRestoration(self)
        from station_intake_receiving_review import IntakeReceivingReview
        self.intake_receiving_review = IntakeReceivingReview(self)
        from station_intake_receiving_projection import IntakeStockProjection
        self.intake_stock_projection = IntakeStockProjection(self)
        from station_intake_stock_actions import IntakeStockActions
        self.intake_stock_actions = IntakeStockActions(self)
        from station_receiving_labels import OriginalStockLabels
        self.receiving_labels = OriginalStockLabels(self)
        from station_receiving_actions import OriginalReceivingActions
        self.receiving_actions = OriginalReceivingActions(self)
        from station_receiving_reference_retirement import OriginalReceivingReferenceRetirement
        self.receiving_reference_retirement = OriginalReceivingReferenceRetirement(self)
        from station_setup import Setup
        self.setup = Setup(self, self.profile)
        self.stop_event = threading.Event()
        edition_root = Path(core.SETTINGS_FILE).parent
        if not (edition_root / 'roca_edition.json').exists():
            edition_root = Path(core.APP_DIR)
        self.edition=station_edition.read(edition_root)
        self.credit=None
        from catalog_cleanup import Cleanup
        self.cleanup=Cleanup(self.store)
        if self.edition=='credit-tracker' and self.profile.mode=='legacy_compatibility':
            from credit_tracker import Tracker
            self.credit=Tracker(self)
        self.pricing = Research(self.store, self.stop_event, self.preferences)
        self.watch_status = {'state': 'off', 'message': 'Folder pickup is off.'}
        self.watch_observed = {}
        self.watcher = None
        if self.store.get('preferences') is None:
            old = core.load_settings()
            self.store.put('preferences', {
                'labelLayout': 'side', 'printerDpi': old.get('printerDpi', 203),
                'minPrice': old.get('minPrice', .70), 'cashPercent': 35, 'creditPercent': 50,
                'squareEnvironment': old.get('squareEnvironment', 'production'),
                'squareLocationId': old.get('squareLocationId', ''),
                'watchFolder': '', 'watchMode': 'labels'})
        if self.profile.mode=='legacy_compatibility':
            self.migrate_legacy_token()
        self.watch_status = self.pickup_status()
        # A restart during a commit keeps the same receipt and journal for safe retry.
        for receipt in self.store.summaries():
            if receipt.get('inventory_status') == 'committing':
                full = self.store.receipt(receipt['id'])
                full['inventory_status'] = 'needs_attention'
                full['error'] = 'The station restarted during receiving. Retry this receipt using the saved operation.'
                self.store.save_receipt(full, ('interrupted', 'Receiving interrupted; saved operation retained.'))

    def migrate_legacy_token(self):
        self.profile.require_legacy('legacy credential migration')
        path = Path(self.core.SETTINGS_FILE)
        if not path.exists():
            return
        try:
            old = json.loads(path.read_text(encoding='utf-8'))
        except (ValueError, OSError):
            return
        token = old.get('squareToken', '').strip()
        if token:
            if not self.vault.exists():
                self.vault.set(token)
            # Verify the existing vault is readable before removing the legacy copy.
            if not self.vault.read():
                raise StationError('Save the Square credential in Admin before migration.')
            old.pop('squareToken', None)
            from station_store import private_write
            private_write(path, json.dumps(old, indent=2).encode())

    def preferences(self):
        return dict(PRICING_DEFAULTS, **self.store.get('preferences', {}))

    def public_settings(self):
        profile = self.profile.safe_snapshot()
        pref = self.preferences()
        result = dict({key: pref[key] for key in ('labelLayout', 'printerDpi', 'minPrice', 'cashPercent', 'creditPercent', *PRICING_DEFAULTS)},
                      profile=profile, edition=self.edition,
                      creditTracking=profile['localCreditEnabled'] and self.credit is not None)
        if profile['legacySquareEntryEnabled']:
            result.update(squareConfigured=self.vault.exists() and bool(pref.get('squareLocationId')),
                          squareEnvironment=pref['squareEnvironment'])
        return result

    def admin_settings(self):
        profile = self.profile.safe_snapshot()
        result = {key: value for key, value in self.preferences().items()
                  if key not in LEGACY_SQUARE_FIELDS and
                  (profile['legacySquareEntryEnabled'] or
                   (not key.lower().startswith('square') and key != 'tokenSaved'))}
        result.update(profile=profile, edition=self.edition,
                      creditTracking=profile['localCreditEnabled'] and self.credit is not None)
        if profile['legacySquareEntryEnabled']:
            result.update({key: value for key, value in self.preferences().items() if key in LEGACY_SQUARE_FIELDS})
            result['tokenSaved'] = self.vault.exists()
        return result

    def save_preferences(self, changes):
        if not isinstance(changes, dict):
            raise StationError('Choose valid device and workflow settings.')
        if IMMUTABLE_PROFILE_FIELDS & changes.keys():
            raise ProfilePolicyError('Profile policy and edition cannot be changed through device settings.',
                                     'PROFILE_POLICY_IMMUTABLE')
        profile = self.profile.safe_snapshot()
        if LEGACY_SQUARE_FIELDS & changes.keys():
            self.profile.require_legacy('local Square connection settings')
        pref = self.preferences()
        pref.update({key: changes[key] for key in pref if key in changes})
        if pref['labelLayout'] not in ('side', 'standard', 'fold') or int(pref['printerDpi']) not in (203, 300):
            raise StationError('Choose a supported label layout and printer resolution.')
        if (profile['legacySquareEntryEnabled'] and pref['squareEnvironment'] not in ('production', 'sandbox')) or pref['watchMode'] not in MODES:
            raise StationError('Choose a valid environment and intake workflow.')
        for key in ('cashPercent', 'creditPercent'):
            pref[key] = money(pref[key])
            if pref[key] > 100:
                raise StationError('Offer percentages must be between 0 and 100.')
        pref['minPrice'] = money(pref['minPrice'])
        for key in ('pricingEnabled', 'pricingCompleteOnly', 'pricingAutoCorrect'):
            if not isinstance(pref[key], bool):
                raise StationError('Pricing options must be true or false.')
        selected_game,selected_label=normalize_game(pref['pricingGame'])
        if not selected_game or len(selected_label)>100:raise StationError('Choose the game for intake and research.')
        pref['pricingGame']=selected_game
        for key in ('intakeValuePercent', 'retailValuePercent'):
            pref[key] = money(pref[key])
            if not 1 <= pref[key] <= 150:
                raise StationError('Pricing multipliers must be between 1 and 150%.')
        if pref['intakeValuePercent'] > pref['retailValuePercent']:
            raise StationError('Intake value must not exceed the retail pricing multiplier.')
        pref['pricingAlertPercent']=money(pref['pricingAlertPercent'])
        pref['pricingAlertDollars']=money(pref['pricingAlertDollars'])
        if not 1<=pref['pricingAlertPercent']<=100 or not .01<=pref['pricingAlertDollars']<=10000:
            raise StationError('Choose a discrepancy percentage from 1–100 and a positive dollar threshold.')
        folder = str(pref['watchFolder']).strip()
        if folder and Path(folder).resolve() == Path(self.core.OUTPUT_DIR).resolve():
            raise StationError('Choose your CSV export folder, not this app’s generated output folder.')
        if folder and not Path(folder).is_dir():
            raise StationError('The export folder does not exist on this computer.')
        pref['watchFolder'] = folder
        if profile['legacySquareEntryEnabled']:
            pref['squareLocationId'] = str(pref['squareLocationId']).strip()
            token = str(changes.get('squareToken', '')).strip()
            connection_changed = token or any(pref[k] != self.preferences().get(k) for k in ('squareEnvironment', 'squareLocationId'))
            if connection_changed and (token or self.vault.exists()):
                locations = self.core.square_locations(token or self.vault.read(), pref['squareEnvironment'])
                pref['squareLocationId'] = self.core.resolve_square_location(locations, pref['squareLocationId'], pref['squareEnvironment'])
            if token:
                self.vault.set(token)
        previous_folder = self.preferences().get('watchFolder', '')
        if folder and (not previous_folder or Path(folder).resolve() != Path(previous_folder).resolve()):
            # Existing downloads are not new deliveries. Record them before enabling pickup.
            self.store.put('export_checkpoint', self.export_baseline(folder))
            self.watch_observed.clear()
        self.store.put('preferences', pref)
        self.watch_status = self.pickup_status()
        return self.admin_settings()

    def downloads_folder(self):
        folder = None
        if os.name == 'nt':
            import ctypes
            # FOLDERID_Downloads respects Windows folder redirection.
            folder_id = (ctypes.c_ubyte * 16).from_buffer_copy(uuid.UUID('374DE290-123F-4565-9164-39C4925E467B').bytes_le)
            value = ctypes.c_wchar_p()
            get_folder = ctypes.windll.shell32.SHGetKnownFolderPath
            get_folder.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p)]
            get_folder.restype = ctypes.c_long
            if get_folder(ctypes.byref(folder_id), 0, None, ctypes.byref(value)) == 0:
                try:
                    folder = Path(value.value)
                finally:
                    free = ctypes.windll.ole32.CoTaskMemFree
                    free.argtypes = [ctypes.c_void_p]
                    free.restype = None
                    free(ctypes.cast(value, ctypes.c_void_p))
        folder = folder or Path.home() / 'Downloads'
        if not folder.is_dir():
            raise StationError('Downloads was not found. Enter the folder where you save CSV exports instead.')
        return str(folder)

    def pickup_status(self):
        folder = self.preferences().get('watchFolder', '')
        return {'state': 'starting' if folder else 'off', 'folder': folder,
                'message': 'Checking for new CSV exports.' if folder else 'Choose an export folder to enable automatic pickup.'}

    def preview_import(self, content, intake_options=None):
        """Read-only normalized preview and source columns; no receipt is created."""
        if not isinstance(content, str):
            raise StationError('Choose a UTF-8 CSV or TSV export.')
        if intake_options is not None and not isinstance(intake_options, dict):
            raise StationError('CSV mapping options must be an object.')
        options = dict(intake_options or {})
        if any(key not in ('adapter', 'default_game', 'column_mapping', 'quantity_column', 'price_column', 'confirm_snapshot') for key in options):
            raise StationError('Choose supported CSV mapping options.')
        confirm_snapshot = options.pop('confirm_snapshot', False)
        if not isinstance(confirm_snapshot, bool):
            raise StationError('Snapshot confirmation must be true or false.')
        try:preview = parse_csv(content, **options)
        except (TypeError, ValueError):
            raise StationError('Check the CSV format and column mapping choices.') from None
        errors = sum(issue.severity == 'error' for issue in preview.issues)
        warnings = sum(issue.severity == 'warning' for issue in preview.issues)
        source_hash = hashlib.sha256(content.lstrip('\ufeff').replace('\r\n', '\n').encode()).hexdigest()
        existing_id = self.store.find_source(source_hash)
        existing = self.store.receipt(existing_id) if existing_id else None
        return {'preview': {'adapter': preview.adapter, 'columns': preview.columns,
            'sample_rows': preview.sample_rows, 'row_count': len(preview.cards),
            'rows': [{key: card.get(key) for key in ('card_name', 'game', 'game_label', 'card_set', 'card_num',
                     'condition', 'printing', 'language', 'qty', 'final_price', 'market_price_cents', 'source_row')}
                     for card in preview.cards[:15]],
            'issues': [issue.__dict__ for issue in preview.issues[:50]],
            'issue_count': len(preview.issues), 'error_count': errors, 'warning_count': warnings,
            'can_import': preview.can_import, 'quantity_column': preview.quantity_column,
            'quantity_semantics': preview.quantity_semantics,
            'requires_quantity_confirmation': preview.requires_quantity_confirmation,
            'unpriced_count': sum(card.get('price_cents') is None for card in preview.cards),
            'default_batch_game': self.preferences().get('pricingGame', 'pokemon')},
            'mapping_fields': [{'key': key, 'label': names[0]} for key, names in ALIASES.items()],
            'games': GAME_LABELS,
            'existing': {'id': existing['id'], 'title': existing['title'], 'deleted': bool(existing.get('deleted_at'))} if existing else None}

    def parse(self, content, intake_options=None, *, with_preview=False):
        if intake_options is not None and not isinstance(intake_options, dict):
            raise StationError('CSV mapping options must be an object.')
        options = dict(intake_options or {})
        if any(key not in ('adapter', 'default_game', 'column_mapping', 'quantity_column', 'price_column', 'confirm_snapshot') for key in options):
            raise StationError('Choose supported CSV mapping options.')
        confirm_snapshot = options.pop('confirm_snapshot', False)
        if not isinstance(confirm_snapshot, bool):
            raise StationError('Snapshot confirmation must be true or false.')
        try:
            preview = parse_csv_strict(content, **options)
        except (IntakeValidationError, TypeError) as error:
            raise StationError(str(error)) from None
        if preview.requires_quantity_confirmation and not confirm_snapshot:
            raise StationError('This quantity column is a stock snapshot. Select a delivery quantity column, or explicitly confirm the snapshot intake before adding stock.')
        cards = []
        for index, original in enumerate(preview.cards, 1):
            card = dict(original)
            # Existing UI totals need a numeric placeholder, but this durable flag
            # prevents review, labels, trade acceptance or inventory at that value.
            missing_price = card['price_cents'] is None
            card.update(row_id=uuid.uuid4().hex, include=True, reviewed=False,
                        price_missing=missing_price, price_confirmed=not missing_price,
                        final_price=card['final_price'] if not missing_price else 0.0,
                        raw_price=card['price_cents'] / 100 if not missing_price else None,
                        seq=index, intake_warnings=[issue.message for issue in preview.issues
                            if issue.row == card['source_row'] and issue.severity == 'warning'])
            card['sku'] = card['sku_override'] or self.core.generate_card_sku(card)
            cards.append(card)
        summary = preview.as_dict();summary.pop('cards', None);summary.pop('sample_rows', None)
        summary['quantity_snapshot_confirmed'] = bool(preview.requires_quantity_confirmation and confirm_snapshot)
        return (cards, summary) if with_preview else cards

    def import_csv(self, content, filename, mode='bulk', new_delivery=False, intake_source='manual', intake_options=None):
        if mode not in MODES:
            raise StationError('Choose a workflow.')
        digest = hashlib.sha256(content.lstrip('\ufeff').replace('\r\n', '\n').encode()).hexdigest()
        with self.lock:
            existing = self.store.find_source(digest)
            if existing and not new_delivery:
                return {'receipt': self.store.receipt(existing), 'duplicate': True}
            cards, intake_summary = self.parse(content, intake_options, with_preview=True)
            games = {card['game'] for card in cards if card.get('game')}
            batch_game = next(iter(games)) if len(games) == 1 else '' if games else self.preferences()['pricingGame']
            receipt = {'id': 'R-' + time.strftime('%Y%m%d') + '-' + uuid.uuid4().hex[:6].upper(),
                'source_hash': digest, 'source_name': Path(filename).name[:200],
                'title': Path(filename).stem[:100] or 'New receipt', 'created': now(), 'mode': mode,
                'cards': cards, 'inventory_status': 'not_received', 'inventory_intent': None,
                'pricing_game': batch_game, 'mixed_games': len(games) > 1,
                'intake_summary': intake_summary,
                'purchase': None, 'requires_purchase': mode == 'trade', 'customer_reference': '', 'notes': '', 'channel': 'tcgplayer',
                'storage_strategy': 'bin', 'storage_location': '', 'prepared': False,
                'intake_source': intake_source, 'pickup_pending': intake_source == 'folder',
                'cash_percent': self.preferences()['cashPercent'],
                'credit_percent': self.preferences()['creditPercent'], 'files': {}, 'error': ''}
            capture_original(receipt,'csv',digest)
            self.prepare_pricing(receipt)
            self.store.save_receipt(receipt, ('imported', f'{len(cards)} card rows imported into {mode}.'))
            self.pricing.enqueue_receipt(receipt)
            return {'receipt': receipt, 'duplicate': False}

    def research_receipt(self, receipt_id, revision):
        with self.lock:
            receipt = self.active_receipt(receipt_id)
            require_ordinary_receipt(receipt)
            if not self.preferences().get('pricingEnabled', True):
                raise StationError('Price research is paused. Enable it in Admin to continue.')
            if revision != receipt['revision']:
                raise StationError('This batch changed. Reload it before researching.')
            self.pricing.enqueue_receipt(receipt, force=True)
            return receipt

    def acknowledge_pickup(self, receipt_id):
        with self.lock:
            receipt = self.active_receipt(receipt_id)
            require_ordinary_receipt(receipt)
            if receipt.get('pickup_pending'):
                receipt['pickup_pending'] = False
                self.store.save_receipt(receipt)
            return receipt

    def add_manual_item(self, data, *, registered_only=False, _defer_pricing=False):
        # Trusted direct-service compatibility only. The public handler ALWAYS
        # calls execute_manual_item, which cannot auto-register or save early.
        # Registration commits before validation or any potentially saving work.
        # Generic failures retain a pending operation, never a false rejection.
        pref = self.preferences()
        with self.lock:
            prepare = self.manual_recovery.require_registered if registered_only else self.manual_recovery.register
            data, body_hash, _ = prepare(data, pref['pricingGame'])
            request_id = data['requestId']
            supplied = data['item']
            selected_game, selected_label = normalize_game(data.get('game', pref['pricingGame']))
            if not selected_game or len(selected_label) > 100:
                raise StationError('Choose the game for this item.')
            try:
                card = normalize_manual_card(dict(supplied, game=selected_game, game_label=selected_label), game=selected_label)
            except IntakeValidationError as error:
                raise StationError(str(error)) from None
            card.update(row_id=uuid.uuid5(uuid.NAMESPACE_URL, 'roca-manual:' + request_id).hex,
                        entry_source='manual', include=True, reviewed=False,
                        price_missing=False, price_confirmed=True)
            card = self.validate_card(card)
            # Preserve retry hashes from before these optional fields were retained.
            payload = {key: value for key, value in dict(card, game=selected_game).items()
                       if key not in ('sport', 'league') or value}
            payload_hash = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
            card['manual_payload_hash'] = payload_hash

            def build(db):
                # This is the SAME BEGIN IMMEDIATE connection that will write
                # receipt + derived summary + audit + completed request outcome.
                receipt_id = data.get('receiptId')
                if receipt_id:
                    row = db.execute('SELECT body,deleted_at FROM receipts WHERE id=?', (receipt_id,)).fetchone()
                    if row is None:
                        raise StationError('Receipt not found.')
                    if row['deleted_at'] is not None:
                        raise StationError('This receipt was deleted. Restore it before using it.')
                    receipt = json.loads(row['body'])
                    existing = next((c for c in receipt['cards'] if c['row_id'] == card['row_id']), None)
                else:
                    row = db.execute('SELECT body,deleted_at FROM receipts WHERE source_hash=? ORDER BY updated DESC LIMIT 1',
                                     ('manual:' + request_id,)).fetchone()
                    if row and row['deleted_at'] is not None:
                        raise StationError('This receipt was deleted. Restore it before using it.')
                    receipt = json.loads(row['body']) if row else None
                    existing = receipt['cards'][0] if receipt else None
                if existing:
                    if existing.get('manual_payload_hash') != payload_hash:
                        raise StationError('This item was already saved with different details. Reopen the batch to edit it.')
                    return receipt, True
                if receipt:
                    require_shared_editable(receipt)
                    if receipt.get('purchase') or receipt['inventory_status'] in ('received', 'committing', 'needs_attention'):
                        raise StationError('This batch is locked after purchase or receiving. Start a new batch for another item.')
                    if data.get('revision') != receipt['revision']:
                        raise StationError('This batch changed in another window. Reopen it before adding an item.')
                    if (receipt.get('pricing_game') and selected_game != receipt['pricing_game']
                            and any(not row.get('game') for row in receipt['cards'])):
                        raise StationError('Review the game on each existing card before mixing games in this legacy batch.')
                    receipt['cards'].append(card)
                    append_original_manual(receipt, card)
                    for key in ('pdf', 'zpl', 'listing', 'ticket'):
                        receipt['files'].pop(key, None)
                    receipt['prepared'] = False
                else:
                    mode = data.get('mode', 'labels')
                    if mode not in MODES:
                        raise StationError('Choose a workflow.')
                    ident = None
                    for _ in range(16):
                        candidate = 'R-' + time.strftime('%Y%m%d') + '-' + uuid.uuid4().hex[:6].upper()
                        if db.execute('SELECT 1 FROM receipts WHERE id=?', (candidate,)).fetchone() is None:
                            ident = candidate
                            break
                    if ident is None:
                        raise StationError('A new batch ID could not be reserved. Retry this same registered item.')
                    receipt = {'id': ident,
                        'source_hash': 'manual:' + request_id, 'source_name': 'Manual entry',
                        'title': card['card_name'][:100], 'created': now(), 'mode': mode,
                        'cards': [card], 'inventory_status': 'not_received', 'inventory_intent': None,
                        'purchase': None, 'requires_purchase': mode == 'trade', 'customer_reference': '',
                        'notes': '', 'channel': 'tcgplayer', 'storage_strategy': 'bin', 'storage_location': '',
                        'prepared': False, 'intake_source': 'manual-item', 'pickup_pending': False,
                        'cash_percent': pref['cashPercent'], 'credit_percent': pref['creditPercent'], 'files': {}, 'error': ''}
                    capture_original(receipt, 'manual')
                receipt.setdefault('pricing_game', selected_game)
                explicit_games = {row.get('game', '') for row in receipt['cards']}
                if '' not in explicit_games:
                    receipt['mixed_games'] = len(explicit_games) > 1
                    receipt['pricing_game'] = next(iter(explicit_games)) if len(explicit_games) == 1 else ''
                self.prepare_pricing(receipt)
                return receipt, False

            receipt, newly_saved = self.manual_recovery.commit(data, body_hash, payload_hash, build)
            if newly_saved and not _defer_pricing:
                try:
                    self.pricing.enqueue_receipt(copy.deepcopy(receipt))
                except Exception:
                    # SQLite already committed the saved outcome. Research is
                    # a separate retry obligation and cannot reject the save.
                    try:
                        self.manual_recovery.note_pricing(request_id, 'retry_required')
                    except Exception:
                        pass  # durable saved + pending pricing remains honest
                else:
                    try:
                        self.manual_recovery.note_pricing(request_id, 'enqueued')
                    except Exception:
                        pass
            return (receipt, newly_saved) if _defer_pricing else receipt

    def _owned_manual(self, context, action):
        with self.cloud.manual_owner_guard(context) as owner:
            try:
                result = action()
            except Exception as error:
                error.auth_context = owner
                raise
            return dict(result, authContext=owner)

    def owned_manual_pending(self, context):
        return self._owned_manual(context, self.manual_item_pending)

    def owned_manual_status(self, request_id, context):
        return self._owned_manual(context, lambda: self.manual_item_status(request_id))

    def owned_manual_register(self, data, context):
        return self._owned_manual(context, lambda: self.register_manual_item(data))

    def owned_manual_reconcile(self, data, context):
        return self._owned_manual(context, lambda: self.reconcile_manual_item(data))

    def owned_manual_acknowledge(self, data, context):
        return self._owned_manual(context, lambda: self.acknowledge_manual_item(data))

    def owned_manual_execute(self, data, context):
        with self.cloud.manual_owner_guard(context) as owner:
            try:
                receipt, newly_saved = self.add_manual_item(data, registered_only=True, _defer_pricing=True)
            except Exception as error:
                error.auth_context = owner
                raise
            outcome = {'receipt': receipt, 'authContext': owner}
        if not newly_saved:
            return outcome
        # Saved-before-pricing-error remains monotone. No provider work is held
        # under the auth-owner OS lock. Already-saved replay never enqueues again.
        try:
            self.pricing.enqueue_receipt(copy.deepcopy(receipt))
        except Exception:
            try:self.manual_recovery.note_pricing(data['requestId'], 'retry_required')
            except Exception:pass
        else:
            try:self.manual_recovery.note_pricing(data['requestId'], 'enqueued')
            except Exception:pass
        return outcome

    def register_manual_item(self, data):
        pref = self.preferences()
        with self.lock:
            _, _, outcome = self.manual_recovery.register(data, pref['pricingGame'])
            return dict(outcome, registered=True)

    def execute_manual_item(self, data):
        return self.add_manual_item(data, registered_only=True)

    def manual_item_status(self, request_id):
        with self.lock:
            return self.manual_recovery.status(request_id)

    def manual_item_pending(self):
        with self.lock:
            return self.manual_recovery.pending()

    def reconcile_manual_item(self, data):
        pref = self.preferences()
        with self.lock:
            return self.manual_recovery.reconcile(data, pref['pricingGame'])

    def acknowledge_manual_item(self, data):
        with self.lock:
            return self.manual_recovery.acknowledge(data.get('requestId', ''))

    def active_receipt(self, receipt_id):
        receipt = self.store.receipt(receipt_id)
        if receipt.get('deleted_at'):
            raise StationError('This receipt was deleted. Restore it before using it.')
        return receipt

    def delete_receipt(self, receipt_id, revision):
        with self.lock:
            receipt = self.store.receipt(receipt_id)
            if receipt.get('deleted_at'):
                return receipt
            require_shared_editable(receipt)
            if receipt['revision'] != revision:
                raise StationError('This receipt changed in another window. Reload it before deleting.')
            if receipt['inventory_status'] in ('committing', 'needs_attention'):
                raise StationError('Resolve the saved receiving operation before deleting this receipt.')
            receipt['deleted_at'] = now()
            self.store.save_receipt(receipt, ('deleted', 'Receipt removed from the active list. Square stock and receiving history kept.'))
            return receipt

    def restore_receipt(self, receipt_id):
        with self.lock:
            receipt = self.store.receipt(receipt_id)
            if 'original_receiving_recovery' in receipt:
                raise StationError('Open the original receiving preview and explicitly restore this same stock record. Its original plan must be verified first.')
            if receipt.get('deleted_at'):
                receipt.pop('deleted_at')
                self.store.save_receipt(receipt, ('restored', 'Receipt restored with its original inventory status. No stock changed.'))
            return receipt

    def validate_card(self, card):
        result = dict(card)
        # Browser/manual/scanner input is never authority for a hosted SKU.
        # Only a verified immutable server receipt can reconstruct this marker.
        result.pop('hosted_sku_resolution',None)
        for key in ('card_name', 'card_num', 'card_set', 'condition', 'printing', 'language', 'storage_location', 'sku_override',
                    'game', 'game_label', 'grader', 'grade', 'grade_qualifier', 'cert_number', 'serial_number',
                    'year', 'sport', 'league', 'manufacturer', 'team', 'player'):
            result[key] = str(result.get(key, '') or '').strip()
            if key in ('sport', 'league') and (len(result[key]) > 100 or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in result[key])):
                raise StationError('Sport and league must be at most 100 characters and contain no control characters.')
            if len(result[key]) > 500 or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in result[key]):
                raise StationError('Card identity fields must be at most 500 characters and contain no control characters.')
        if result['game']:
            game, label = normalize_game(result['game'])
            result['game'] = game
            result['game_label'] = result['game_label'] or label
        if any(result[key] for key in ('grader', 'grade', 'grade_qualifier', 'cert_number')):
            if not result['grader'] or not result['grade']:
                raise StationError('A slab needs both grading company and grade; keep its certificate as text.')
            labels = (' '.join((result['grader'], result['grade'])),
                      ' '.join((result['grader'], result['grade'], result['grade_qualifier'])),
                      ' '.join((result['grader'], result['grade_qualifier'], result['grade'])))
            normalized = lambda value: ' '.join(value.casefold().split())
            if normalized(result['condition']) not in {'graded', 'slab', *map(normalized, labels)}:
                raise StationError('The slab condition conflicts with its grading fields. Update the displayed grade and condition together.')
            result['condition'] = ' '.join(part for part in (result['grader'], result['grade'], result['grade_qualifier']) if part)
            result['item_type'] = 'slab'
        if not result['card_name'] or not result['condition'] or not result['printing']:
            raise StationError('Each card needs a name, condition, and finish / treatment.')
        quantity = str(result.get('qty', ''))
        if not quantity.isdecimal() or not 1 <= int(quantity) <= 100_000:
            raise StationError('Card quantity must be a whole number from 1 to 100,000.')
        result['qty'] = int(quantity)
        if result['cert_number'] and result['qty'] != 1:
            raise StationError('A certified slab must have one copy per certificate; enter each slab separately.')
        result['final_price'] = money(result.get('final_price', 0))
        if 'price_confirmed' in result and not isinstance(result['price_confirmed'], bool):
            raise StationError('Price confirmation must be true or false.')
        if result['final_price'] == 0 and result.get('price_confirmed') is False:
            result['price_missing'] = True
        if result.get('price_missing'):
            if result['final_price'] > 0 or result.get('price_confirmed') is True:
                result['price_missing'] = False
                result['price_confirmed'] = True
            elif result.get('reviewed'):
                raise StationError('Enter a selling price for every included card. Explicitly confirm a zero price before marking it reviewed.')
        for key in ('include', 'reviewed'):
            if not isinstance(result.get(key), bool):
                raise StationError('Review and inclusion flags must be true or false.')
        override = result['sku_override']
        if override and not (override.isascii() and override.isdigit() and len(override) == 12):
            raise StationError('An existing Square SKU must be exactly 12 digits.')
        result['sku'] = override or self.core.generate_card_sku(result)
        result['intake_identity'] = identity_key(result)
        resolution = result.get('square_sku_resolution')
        if isinstance(resolution, dict):
            if (resolution.get('source_sku') == result['sku'] and resolution.get('price_cents') == price_cents(result)
                    and resolution.get('identity') == card_identity(self.core, result)
                    and str(resolution.get('sku', '')).isascii() and str(resolution.get('sku', '')).isdigit()
                    and len(str(resolution.get('sku', ''))) == 12):
                result['sku'] = resolution['sku']
            else:
                result.pop('square_sku_resolution', None)
        return result

    def save_receipt(self, receipt_id, data):
        with self.lock:
            old = self.active_receipt(receipt_id)
            require_shared_editable(old)
            recovered='original_trade_recovery' in old
            if recovered:
                from station_trade_recovery import validate_recovered_projection
                validate_recovered_projection(old)
                for key in ('mode','title','customer_reference','pricing_game','cash_percent','credit_percent'):
                    if key in data and data[key]!=old.get(key):
                        raise StationError('Original trade terms and card identities are fixed. Review only current retail prices and storage.')
                if 'inventory_intent' in data and data['inventory_intent']!=old.get('inventory_intent'):
                    from station_trade_recovery import recovered_marker
                    marker=recovered_marker(old)
                    if data['inventory_intent'] not in (None,'new') or marker['inventoryVerification']!='no_operation':
                        raise StationError('Check original inventory history before explicitly choosing Add new copies. An existing operation must be recovered.')
            if data.get('revision') != old['revision']:
                raise StationError('This receipt changed in another window. Reload it before saving.')
            if old['inventory_status'] in ('committing', 'needs_attention'):
                raise StationError('Receiving is in progress or requires a saved retry. Card details are locked.')
            physical_states = {card['row_id']: self._physical_review_state(card)
                               for card in old['cards']}
            # Stage edits so a rejected physical change preserves the loaded row.
            old = copy.deepcopy(old)
            mode = data.get('mode', old['mode'])
            prior_game = old.get('pricing_game', '')
            if mode not in MODES:
                raise StationError('Choose a valid workflow.')
            if mode == 'trade' and old['inventory_status'] == 'received' and not old['purchase']:
                raise StationError('Already received stock cannot become a new trade-in purchase.')
            old['mode'] = mode
            if 'pricing_game' in data:
                selected_game, selected_label = normalize_game(data['pricing_game'])
                per_card_games = {card.get('game', '') for card in old['cards']}
                mixed_selection = not selected_game and data['pricing_game'] == '' and '' not in per_card_games
                if (not selected_game and not mixed_selection) or len(selected_label) > 100:
                    raise StationError('Choose a game for this batch.')
                if selected_game and any(game and game != selected_game for game in per_card_games):
                    raise StationError('This batch has explicit card games. Correct the per-card game or keep the batch game consistent.')
                if (old.get('purchase') or old['inventory_status'] == 'received') and selected_game != old.get('pricing_game', ''):
                    raise StationError('The game is locked after purchase or receiving.')
                old['pricing_game'] = selected_game
            if mode == 'trade':
                old['requires_purchase'] = True
            for key in ('title', 'notes', 'customer_reference', 'storage_location'):
                if key in data:
                    old[key] = str(data[key]).strip()[:2000]
            for key, allowed in [('inventory_intent', (None, 'new', 'existing')), ('channel', ('tcgplayer', 'ebay')),
                                 ('storage_strategy', ('bin', 'display'))]:
                if key in data:
                    if data[key] not in allowed:
                        raise StationError('Invalid workflow setting.')
                    old[key] = data[key]
            for key in ('cash_percent', 'credit_percent'):
                if key in data:
                    old[key] = money(data[key])
                    if old[key] > 100:
                        raise StationError('Offer percentages must be 0–100.')
            physical_changed_rows = set()
            invalidate_current_outputs = False
            if 'cards' in data:
                prior = {c['row_id']: c for c in old['cards']}
                rows = []
                for incoming in data['cards']:
                    if incoming.get('row_id') not in prior and not incoming.get('split_from'):
                        raise StationError('Unknown card row.')
                    base = prior.get(incoming.get('row_id')) or prior.get(incoming.get('split_from'))
                    if not base:
                        raise StationError('The original split row was not found.')
                    base_physical_key, physical_review_required = physical_states[base['row_id']]
                    merged = dict(base)
                    merged.update({key: incoming[key] for key in CARD_FIELDS if key in incoming})
                    if base.get('game') and not merged.get('game'):
                        raise StationError('Choose the game for this card. An explicit game cannot be removed from its identity.')
                    merged['row_id'] = incoming.get('row_id') or uuid.uuid4().hex
                    if merged.get('final_price')!=base.get('final_price'):
                        merged['operator_price']=True
                        merged.pop('label_rounding',None)
                    requested_reviewed = merged.get('reviewed')
                    if type(requested_reviewed) is not bool:
                        raise StationError('Review and inclusion flags must be true or false.')
                    # Check edited values without granting an echoed review first.
                    merged['reviewed'] = False
                    validated = self.validate_card(merged)
                    validated['reviewed'] = requested_reviewed
                    current_physical_key = _physical_key(validated)
                    physical_changed = (current_physical_key != base_physical_key or
                        Identity.from_card(price_identity(validated, old.get('pricing_game', ''))) !=
                        Identity.from_card(price_identity(base, old.get('pricing_game', ''))))
                    value_changed = (validated['row_id'] != base['row_id'] or
                        any(validated.get(key) != base.get(key) for key in
                            ('qty', 'final_price', 'price_confirmed', 'price_missing',
                             'sku_override', 'include')))
                    if physical_changed:
                        if (base.get('sku_override') or 'square_sku_resolution' in base
                                or 'hosted_sku_resolution' in base):
                            raise StationError('This card has a saved SKU override or resolution. Explicit reviewed rebinding is required before changing its physical identity.')
                        for key in ('intake_value', 'price_approval', 'pricing_acknowledged',
                                    'pricing_notice', 'research_baseline', 'research_handled',
                                    'physical_review', 'label_rounding', 'automatic_price'):
                            validated.pop(key, None)
                        validated['reviewed'] = False
                        validated['physical_review_required'] = True
                        physical_changed_rows.add(validated['row_id'])
                    elif physical_review_required or value_changed or base.get('reviewed') is not True:
                        # Autosave echoes cannot grant review or lift a hold.
                        validated['reviewed'] = False
                    review_revoked = base.get('reviewed') is True and validated['reviewed'] is False
                    if physical_changed or value_changed or review_revoked:
                        invalidate_current_outputs = True
                    if validated['reviewed'] and validated.get('price_missing'):
                        raise StationError('Enter a selling price for every included card. Explicitly confirm a zero price before marking it reviewed.')
                    rows.append(validated)
                if not rows or len({c['row_id'] for c in rows}) != len(rows):
                    raise StationError('Keep at least one row and unique row identifiers.')
                if old['inventory_status'] == 'received' or old['purchase']:
                    mutable = ('storage_location', 'final_price', 'reviewed', 'price_confirmed') if old['purchase'] and old['inventory_status'] != 'received' else ('storage_location',)
                    # Older saved rows predate these optional metadata fields.
                    frozen = lambda c: {k: c.get(k, '') if k in ('sport', 'league') else c.get(k)
                                        for k in CARD_FIELDS if k not in mutable}
                    if len(rows) != len(old['cards']) or any(frozen(a) != frozen(b) for a, b in zip(rows, old['cards'])):
                        raise StationError('Purchased or received cards are locked. Create a separate correction receipt.')
                if [card['row_id'] for card in rows] != [card['row_id'] for card in old['cards']]:
                    invalidate_current_outputs = True
                old['cards'] = rows
                if invalidate_current_outputs:
                    for output in ('pdf', 'zpl', 'listing', 'ticket'):
                        old['files'].pop(output, None)
                    old['prepared'] = False
                explicit_games = {card.get('game', '') for card in rows}
                if '' not in explicit_games:
                    old['mixed_games'] = len(explicit_games) > 1
                    old['pricing_game'] = next(iter(explicit_games)) if len(explicit_games) == 1 else ''
            if prior_game != old.get('pricing_game', ''):
                for card in old['cards']:
                    card.pop('intake_value', None)
                    card.pop('price_approval', None)
                    card['reviewed'] = False
                for output in ('pdf', 'zpl', 'listing', 'ticket'):
                    old['files'].pop(output, None)
                old['prepared'] = False
            review_value_fields = ('row_id', 'reviewed', 'qty', 'final_price',
                                   'price_confirmed', 'price_missing', 'sku_override', 'include')
            before_pricing_state = [tuple(card.get(key) for key in review_value_fields)
                                    for card in old['cards']]
            self.prepare_pricing(old)
            after_pricing_state = [tuple(card.get(key) for key in review_value_fields)
                                   for card in old['cards']]
            if after_pricing_state != before_pricing_state:
                for output in ('pdf', 'zpl', 'listing', 'ticket'):
                    old['files'].pop(output, None)
                old['prepared'] = False
            for card in old['cards']:
                if card.get('row_id') in physical_changed_rows:
                    card.pop('research_baseline', None)
            if recovered:
                validate_recovered_projection(old)
                # A later price edit requires a new explicit retail review.
                prior=self.active_receipt(receipt_id)
                if any(a.get(key)!=b.get(key) for a,b in zip(prior['cards'],old['cards']) for key in ('final_price','reviewed','price_confirmed','price_missing')):
                    old['retail_review_required']=True
            if old.get('hosted_receive',{}).get('state')=='confirmed':
                included=self.hosted_receiving.confirmed_cards(old,[card for card in old['cards'] if card.get('include',True)])
                authoritative={card['row_id']:card for card in included}
                old['cards']=[authoritative.get(card['row_id'],card) for card in old['cards']]
            self.store.save_receipt(old, ('saved', f'Receipt saved in {mode}.'))
            if old['inventory_status'] != 'received':
                self.pricing.enqueue_receipt(old)
            return old

    def prepare_pricing(self, receipt):
        apply_label_rule(receipt)
        for card in receipt['cards']:
            key=Identity.from_card(price_identity(card,receipt.get('pricing_game',''))).cache_key
            baseline=card.get('research_baseline',{})
            if baseline.get('key')!=key:
                card['research_baseline']={'key':key,'retail':card['final_price'],
                    'intake':card.get('intake_value',card['final_price'])}

    def apply_safe_prices(self, receipt_id, revision, row_ids=None):
        """Apply supported small changes only from an idle UI with a current revision."""
        with self.lock:
            receipt=self.active_receipt(receipt_id)
            require_shared_editable(receipt)
            if receipt['revision']!=revision:
                raise StationError('This batch changed. Save or reload it before applying research.')
            if receipt['inventory_status'] in ('received','committing','needs_attention'):
                return {'receipt':receipt,'applied':0,'alerts':0}
            if row_ids is not None and (not isinstance(row_ids,list) or len(row_ids)>500 or any(not isinstance(x,str) for x in row_ids)):
                raise StationError('Choose up to 500 pricing rows per update.')
            selected=set(row_ids) if row_ids is not None else None
            pref=self.preferences();applied=alerts=verified=0
            if not pref['pricingEnabled']:return {'receipt':receipt,'applied':0,'alerts':0}
            results={}
            for card in receipt['cards']:
                if not card.get('include',True) or (selected is not None and card['row_id'] not in selected):continue
                key=Identity.from_card(price_identity(card,receipt.get('pricing_game',''))).cache_key
                if key not in results:results[key]=self.pricing.get(key)
                result=results[key]
                if result.get('retail_price') is None:continue
                token=key+':'+str(result.get('checked_at'))
                if card.get('research_handled')==token:continue
                baseline=card.get('research_baseline',{})
                if (card.get('operator_price') or card.get('entry_source')=='manual' or card.get('price_approval',{}).get('retail')
                        or baseline.get('key')!=key or baseline.get('retail')!=card['final_price']):
                    continue
                current=card['final_price'];proposed=retail_label_price(result['retail_price'],receipt.get('pricing_game'))
                reasons=list(result.get('flags') or []) if result.get('observations') else []
                if extreme(current,proposed,pref):reasons.append('The suggested retail price differs from the current price by the store’s discrepancy threshold.')
                has_retail_files=any(k in receipt.get('files',{}) for k in ('pdf','zpl','listing','ticket'))
                if result.get('auto_eligible') and not reasons and pref['pricingAutoCorrect'] and not has_retail_files:
                    intake_change=not receipt.get('purchase') and result.get('intake_price') is not None and result['intake_price']!=card.get('intake_value',current)
                    if proposed==current and not intake_change:
                        card['research_handled']=token;verified+=1;continue
                    if not receipt.get('purchase') and result.get('intake_price') is not None:
                        card['intake_value']=money(result['intake_price'])
                    card['final_price']=proposed;card['reviewed']=False
                    card['research_handled']=token
                    card['automatic_price']={'previous':current,'price':proposed,'at':now(),'key':key}
                    card['research_baseline']['retail']=proposed
                    applied+=1
                elif reasons and (result.get('observations') or result.get('status')=='reference'):
                    card['pricing_notice']={'key':key,'checked_at':result['checked_at'],'reasons':reasons}
                    card['reviewed']=False;card['research_handled']=token;alerts+=1
            if applied or alerts or verified:
                self.prepare_pricing(receipt)
                if receipt.get('original_trade_recovery') and (applied or alerts):receipt['retail_review_required']=True
                self.store.save_receipt(receipt,('pricing_review',f'{applied} small price corrections applied; {alerts} discrepancies flagged. No stock changed.'))
            return {'receipt':receipt,'applied':applied,'alerts':alerts}

    def approve_price(self, receipt_id, data):
        """Approval is tied to one saved identity, result and unchanged current value."""
        with self.lock:
            receipt = self.active_receipt(receipt_id)
            require_shared_editable(receipt)
            if receipt['revision'] != data.get('revision'):
                raise StationError('This batch changed. Reopen the price suggestion before approving.')
            if receipt['inventory_status'] in ('received', 'committing', 'needs_attention'):
                raise StationError('Receiving has locked these prices. Use a correction batch.')
            card = next((c for c in receipt['cards'] if c['row_id'] == data.get('rowId')), None)
            if not card:
                raise StationError('The card was not found in this batch.')
            physical_key, _ = self._physical_review_state(card)
            key = Identity.from_card(price_identity(card, receipt.get('pricing_game', ''))).cache_key
            if key != data.get('key'):
                raise StationError('The card identity changed. Research the corrected card first.')
            profile = data.get('profile')
            if profile not in ('intake', 'retail'):
                raise StationError('Choose intake or retail pricing.')
            if profile == 'intake' and receipt.get('purchase'):
                raise StationError('The accepted purchase is locked. Retail prices can still be reviewed before receiving.')
            result = self.pricing.get(key)
            proposed = result.get(profile + '_price')
            if proposed is None or result.get('checked_at') != data.get('checkedAt') or money(proposed) != money(data.get('suggestedPrice')):
                raise StationError('The price suggestion changed or is unavailable. Review the current result before approving.')
            field = 'intake_value' if profile == 'intake' else 'final_price'
            previous = card.get(field, card['final_price'])
            if money(previous) != money(data.get('currentPrice')):
                raise StationError('The current price changed. Review it before approving.')
            card[field] = money(proposed)
            if profile=='retail':card['operator_price']=True
            card.pop('pricing_notice',None)
            card['reviewed'] = False
            if receipt.get('original_trade_recovery'):receipt['retail_review_required']=True
            card['price_approval'] = dict(card.get('price_approval', {}), **{profile: {'key': key, 'checked_at': result['checked_at'],
                'previous': previous, 'approved': proposed, 'at': now(), 'coverage': result['status'],
                'physical_identity_version': PHYSICAL_IDENTITY_VERSION, 'physical_key': physical_key}})
            for output in ('pdf', 'zpl', 'listing', 'ticket'):
                receipt['files'].pop(output, None)
            receipt['prepared'] = False
            self.prepare_pricing(receipt)
            self.store.save_receipt(receipt, ('price_approved', f'{profile.title()} price approved for {card["card_name"]}: ${previous:.2f} → ${proposed:.2f}. No stock changed.'))
            return receipt

    def review_cards(self, receipt_id, data):
        """Review explicit current saved rows; fingerprints confer no authority."""
        if type(data) is not dict or set(data) != {'revision', 'rowIds'}:
            raise StationError('Review the current saved cards with their receipt revision and row IDs.')
        revision, row_ids = data['revision'], data['rowIds']
        if type(revision) is not int:
            raise StationError('Use the current saved receipt revision before reviewing.')
        if (type(row_ids) is not list or not row_ids
                or any(type(row_id) is not str or not row_id for row_id in row_ids)
                or len(set(row_ids)) != len(row_ids)):
            raise StationError('Choose unique current card rows to review.')
        with self.lock:
            current = self.active_receipt(receipt_id)
            require_shared_editable(current)
            if revision != current['revision']:
                raise StationError('This receipt changed. Reopen the saved cards before reviewing.')
            if current['inventory_status'] in ('received', 'committing', 'needs_attention'):
                raise StationError('Receiving has locked this receipt. Review a correction batch instead.')
            receipt = copy.deepcopy(current)
            recovered = 'original_trade_recovery' in receipt
            if recovered:
                from station_trade_recovery import validate_recovered_projection
                validate_recovered_projection(receipt)
            cards = receipt['cards']
            if type(cards) is not list or len(row_ids) > len(cards):
                raise StationError('Choose current saved card rows to review.')
            by_id = {}
            for card in cards:
                if (type(card) is not dict or type(card.get('row_id')) is not str
                        or not card['row_id'] or card['row_id'] in by_id):
                    raise StationError('The saved card rows require a fresh review.')
                by_id[card['row_id']] = card
            if any(row_id not in by_id for row_id in row_ids):
                raise StationError('A selected card is no longer in this receipt. Reopen the saved cards.')
            selected = []
            for row_id in row_ids:
                card = by_id[row_id]
                current_key, required = self._physical_review_state(card)
                if required and (card.get('sku_override') or 'square_sku_resolution' in card
                                 or 'hosted_sku_resolution' in card):
                    raise StationError('This card has a saved SKU override or resolution. Explicit reviewed rebinding is required before changing its physical identity.')
                checked = self.validate_card(copy.deepcopy(card))
                if (_physical_key(checked) != current_key or
                        any(checked.get(key) != card.get(key) for key in
                            ('qty', 'final_price', 'price_confirmed', 'price_missing'))):
                    raise StationError('The saved card needs a correction. Save and reopen it before reviewing.')
                if (checked.get('price_missing') or
                        checked['final_price'] == 0 and checked.get('price_confirmed') is not True):
                    raise StationError('Enter or explicitly confirm the selling price before reviewing this card.')
                if card.get('pricing_notice') and type(card['pricing_notice']) is not dict:
                    raise StationError('The saved pricing notice requires a fresh review.')
                selected.append((card, current_key, required))
            # All targets passed before any staged review metadata changes.
            for card, current_key, required in selected:
                card['reviewed'] = True
                if required:
                    if 'physical_review' not in card:
                        card['physical_review'] = {
                            'version': PHYSICAL_IDENTITY_VERSION, 'key': current_key}
                    card['physical_review_required'] = False
                if card.get('pricing_notice'):
                    card['pricing_acknowledged'] = dict(card['pricing_notice'], at=now(),
                                                       kept_price=card['final_price'])
                    card.pop('pricing_notice', None)
                    card['operator_price'] = True
            if recovered:
                receipt['retail_review_required'] = True
                validate_recovered_projection(receipt)
            self.store.save_receipt(receipt, ('cards_reviewed',
                f'{len(selected)} saved card rows explicitly reviewed. No stock changed.'))
            return receipt

    def _physical_review_state(self, card):
        """Validate comparison records without granting action or staff authority."""
        current_key = _physical_key(card)
        required = card.get('physical_review_required', False)
        if type(required) is not bool:
            raise StationError('Card identity requires a fresh review.')
        if 'physical_review' in card:
            record = card['physical_review']
            if (type(record) is not dict or set(record) != {'version', 'key'}
                    or not _physical_binding_matches(record.get('version'), record.get('key'), current_key)):
                raise StationError('Card identity requires a fresh review.')
        if 'price_approval' in card:
            approvals = card['price_approval']
            if type(approvals) is not dict:
                raise StationError('Card identity requires a fresh review.')
            for approval in approvals.values():
                if type(approval) is not dict:
                    raise StationError('Card identity requires a fresh review.')
                has_version = 'physical_identity_version' in approval
                has_key = 'physical_key' in approval
                if (has_version or has_key) and (not has_version or not has_key or
                        not _physical_binding_matches(approval.get('physical_identity_version'),
                                                      approval.get('physical_key'), current_key)):
                    raise StationError('Card identity requires a fresh review.')
        return current_key, required

    def _require_physical_review(self, card):
        """Apply the physical hold; existing authorization gates remain separate."""
        _, required = self._physical_review_state(card)
        if required:
            raise StationError('Review the changed physical card identity before continuing.')

    def approved_cards(self, receipt):
        require_shared_editable(receipt)
        from station_recovery_review import require_recovery_outputs
        require_recovery_outputs(receipt)
        cards = [self.validate_card(c) for c in receipt['cards'] if c.get('include', True)]
        if not cards:
            raise StationError('Include at least one card.')
        for card in cards:
            self._require_physical_review(card)
        if any(c.get('price_missing') for c in cards):
            raise StationError('Enter or explicitly confirm a selling price for every included card before labels or inventory.')
        if any(not c['reviewed'] for c in cards):
            raise StationError('Review the identity, condition, finish and price of every included card first.')
        confirmed_hosted=receipt.get('hosted_receive',{}).get('state')=='confirmed'
        if receipt.get('requires_purchase') and not receipt['purchase'] and not confirmed_hosted:
            raise StationError('Record an accepted buy before receiving or labeling a trade-in.')
        return self.hosted_receiving.confirmed_cards(receipt,cards) if confirmed_hosted else cards

    def accept_buy(self, receipt_id, offer_type):
        with self.lock:
            self.profile.require_legacy('local cash or credit acceptance')
            receipt = self.active_receipt(receipt_id)
            require_shared_editable(receipt)
            if centrally_bound(receipt):raise StationError('This batch belongs to central hosted intake. Use hosted trade acceptance with recent enrolled MFA; local cash/store-credit acceptance cannot replace it.')
            if receipt['purchase']:
                return receipt
            if receipt['mode'] != 'trade' or offer_type not in ('cash', 'credit'):
                raise StationError('Choose a cash or store-credit offer on a trade-in receipt.')
            included = [c for c in receipt['cards'] if c.get('include', True)]
            for card in included:
                self._require_physical_review(card)
            if not included or any(not c['reviewed'] or c.get('price_missing') for c in included):
                raise StationError('Review all included cards before recording the accepted offer.')
            retail = sum(Decimal(str(c.get('intake_value', c['final_price']))) * c['qty'] for c in included)
            percent = Decimal(str(receipt[offer_type + '_percent']))
            amount = money(retail * percent / 100)
            receipt['purchase'] = {'type': offer_type, 'amount': amount, 'at': now(),
                                   'intake_total': money(retail),
                                   'items': [{'row_id': c['row_id'], 'qty': c['qty'], 'intake_value': c.get('intake_value', c['final_price'])} for c in included]}
            root = Path(self.core.OUTPUT_DIR)
            root.mkdir(parents=True, exist_ok=True)
            buy_file = receipt['id'] + '-accepted-buy.pdf'
            self.buy_receipt(root / buy_file, receipt, included)
            receipt['files']['buy'] = buy_file
            self.store.save_receipt(receipt, ('buy_accepted', f'Accepted {offer_type} offer: ${amount:.2f}. Payment is recorded outside this app.'))
            return receipt

    def shared_trade_record(self, receipt_id, expected_session_id):
        """Render only a confirmed hosted agreement; never recover/accept a pending one."""
        from station_purchase_record import render
        temporary = None;published=None;prepared=None
        def financial_token(view):
            proof=view.get('recordProof')
            if proof is not None:return proof['financialToken']
            # Recovered projections already have their strict immutable adapter.
            receipt,trade=view['receipt'],view['trade']
            if 'original_trade_recovery' not in receipt:raise StationError('The accepted financial proof could not be verified.')
            facts={'purchase':receipt['purchase'],'sourceHash':receipt['shared_trade']['source_hash'],
                'tradeId':trade['id'],'receiptHash':trade['receipt_hash'],'acceptedReceipt':trade['accepted_receipt'],'result':trade['acceptance_result']}
            return hashlib.sha256(json.dumps(facts,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        # This is the in-process client lock, not the OS session-file lock.
        # No network or PDF work runs while the OS session guard is held.
        with self.cloud.lock:
            view = self.shared_trades.record(receipt_id, expected_session_id)
            receipt, trade = view['receipt'], view['trade']
            original_token=financial_token(view)
            try:
                # Receipt IDs use the station's R<date>-<suffix> format. Hash the
                # exact reference for a filename; never assume it is a UUID.
                safe_id = hashlib.sha256(receipt['id'].encode('utf-8')).hexdigest()[:32]
                root = Path(self.core.OUTPUT_DIR)
                root.mkdir(parents=True, exist_ok=True)
                descriptor, name = tempfile.mkstemp(prefix='.ss-agreement-', suffix='.tmp', dir=root)
                os.close(descriptor)
                temporary = Path(name)
                proof = render(temporary, receipt, trade, self.core.APP_DIR)
                with temporary.open('r+b') as stream:
                    stream.flush(); os.fsync(stream.fileno())
                from station_cloud import CloudError
                try:refreshed=self.shared_trades.record(receipt_id,expected_session_id)
                except CloudError:raise
                except StationError as error:
                    raise StationError('The saved agreement changed while printing. '+str(error)) from None
                if financial_token(refreshed)!=original_token or refreshed['trade'].get('receipt_hash')!=proof['receiptHash']:
                    raise StationError('The saved agreement changed while printing. Refresh its original receipt; no new acceptance was made.')
                current=refreshed['receipt'];authority=refreshed['recordAuthority']
                expected_body=self.store.record_publication_snapshot(current)
                filename=safe_id+'-accepted-trade-'+proof['receiptHash'][:16]+'-'+uuid.uuid4().hex+'.pdf'
                prepared=self.store.prepare_record_publication(current,filename,proof['offerType'])
                destination=root/filename
                def publish():
                    nonlocal temporary,published
                    if destination.exists():raise StationError('The new document path is already occupied. Print again to use a fresh path.')
                    # Windows rename refuses an occupied destination; no older
                    # valid record is ever a target for this attempt.
                    os.rename(temporary,destination);temporary=None;published=destination
                with self.cloud._session_guard():
                    self.cloud.assert_record_session_unlocked(expected_session_id,authority['tenantId'],authority['store'])
                    with self.lock:
                        try:current=self.store.commit_record_publication(expected_body,prepared,publish)
                        except BaseException:
                            if published is not None:
                                try:
                                    if not self.store.record_publication_referenced(receipt_id,filename,prepared['detail']):published.unlink(missing_ok=True)
                                except (OSError,sqlite3.Error,StationError):pass
                            raise
                return dict(refreshed,receipt=current)
            except StationError:
                raise
            except (OSError, ValueError,sqlite3.Error):
                raise StationError('The accepted agreement is saved, but its PDF could not be created. Check available storage and retry printing; do not accept the trade again.') from None
            finally:
                if temporary is not None and temporary.parent.resolve() == Path(self.core.OUTPUT_DIR).resolve():
                    try:temporary.unlink(missing_ok=True)
                    except OSError:pass

    def buy_receipt(self, path, receipt, cards):
        require_ordinary_receipt(receipt)
        from reportlab.pdfgen import canvas
        from reportlab.lib.utils import simpleSplit
        c=canvas.Canvas(str(path),pagesize=(612,792))
        y=735
        def heading():
            c.setFont('Helvetica-Bold',20);c.drawString(40,750,'Accepted buy record')
            c.setFont('Helvetica',9);c.drawString(40,730,receipt['id']+' | '+receipt['purchase']['at'][:10])
        heading()
        y=704
        c.setFont('Helvetica',10)
        c.drawString(40,y,'Reference: '+receipt.get('customer_reference','')[:85]);y-=22
        c.setFont('Helvetica-Bold',13)
        c.drawString(40,y,f"Agreed {receipt['purchase']['type']} offer: ${receipt['purchase']['amount']:.2f}");y-=20
        c.setFont('Helvetica',8);c.drawString(40,y,'Acceptance record only. Payment or store credit is handled outside this application.');y-=30
        for card in cards:
            if y<70:
                c.showPage();heading();y=700
            c.setFont('Helvetica-Bold',10)
            for line in simpleSplit(f"{card['qty']} x {card['card_name']}",'Helvetica-Bold',10,515)[:2]:
                c.drawString(40,y,line);y-=13
            c.setFont('Helvetica',8)
            detail=f"{card['card_set']} #{card['card_num']} | {card['condition']} | {card['printing']} | {card['language']}"
            for line in simpleSplit(detail,'Helvetica',8,515)[:2]:
                c.drawString(40,y,line);y-=11
            c.drawString(40,y,f"Intake value per copy before buy percentage: ${card.get('intake_value', card['final_price']):.2f}");y-=22
        c.save()

    def journal_post(self, receipt_id, key, endpoint, payload, headers):
        self.profile.require_legacy('original local Square journal')
        with self.store.db() as db:
            row = db.execute('SELECT request,response FROM operations WHERE receipt_id=? AND key=?', (receipt_id,key)).fetchone()
            if row:
                saved = json.loads(row['request'])
                if saved['endpoint'] != endpoint:
                    raise StationError('Connection changed during a saved operation. Restore the original environment.')
                payload = saved['payload']
                if row['response']:
                    return StoredResponse(json.loads(row['response']))
            else:
                db.execute('INSERT INTO operations VALUES (?,?,?,NULL)',
                    (receipt_id,key,json.dumps({'endpoint':endpoint,'payload':payload})))
        response = self.core.requests.post(endpoint, headers=headers, json=payload, timeout=30)
        response.raise_for_status()
        result = response.json()
        if not result.get('errors'):
            with self.store.db() as db:
                db.execute('UPDATE operations SET response=? WHERE receipt_id=? AND key=?', (json.dumps(result),receipt_id,key))
        return response

    def receive(self, receipt_id):
        # Single receiving lane prevents parallel receipt commits, including repeated clicks.
        with self.lock:
            self.profile.require_legacy('local Square receiving')
            receipt = self.active_receipt(receipt_id)
            require_shared_editable(receipt)
            if receipt['inventory_status'] == 'received':
                return receipt
            if centrally_bound(receipt):
                raise StationError('This batch belongs to central hosted intake. Open Hosted receiving to review its original server plan. It cannot fall back to a local Square token. No stock was added by this action.')
            if receipt['mode'] == 'bulk':
                raise StationError('Bulk sift does not receive inventory. Move this receipt to a receiving workflow.')
            if receipt['inventory_intent'] == 'existing':
                raise StationError('This receipt is set to not add inventory (already-owned stock or labels only). Change the inventory choice before receiving new copies.')
            if receipt['inventory_intent'] != 'new':
                raise StationError('Choose whether this batch should add inventory before receiving it.')
            cards = self.approved_cards(receipt)
            config = self.preferences()
            token = self.vault.read()
            if not token or not config.get('squareLocationId'):
                raise StationError('Ask an admin to save and test the Square connection and receiving location.')
            connection = {k: config[k] for k in ('squareEnvironment','squareLocationId')}
            if receipt.get('square_connection') and receipt['square_connection'] != connection:
                raise StationError('Restore the Square environment and location used by this receipt before retrying.')
            receipt['square_connection'] = connection
            if 'catalog_mode' not in receipt:
                with self.store.db() as db:
                    pending = db.execute("SELECT 1 FROM operations WHERE receipt_id=? AND (key LIKE 'catalog:%' OR key LIKE 'stock:%') LIMIT 1", (receipt_id,)).fetchone()
                # Old ambiguous writes must retain their original payload/receiving algorithm.
                receipt['catalog_mode'] = 'legacy' if pending else 'price_variations'
            receipt['inventory_status'] = 'committing'
            self.store.save_receipt(receipt, ('receiving', 'Approved receipt submitted to Square.'))
            try:
                result = self.core.upload_to_square(cards, token, environment=config['squareEnvironment'],
                    location_id=config['squareLocationId'], log_fn=lambda _: None,
                    request_log=lambda key,url,payload,headers: self.journal_post(receipt_id,key,url,payload,headers),
                    price_variations=receipt['catalog_mode'] == 'price_variations')
                receipt['inventory_result'] = result
                if not result['errors'] and 'sku_resolutions' in result:
                    resolved_rows = []
                    for card in receipt['cards']:
                        if not card.get('include', True):
                            continue
                        validated = self.validate_card(card)
                        key = resolution_key(self.core.barcode_value(validated), price_cents(validated))
                        resolution = result['sku_resolutions'].get(key)
                        if not resolution:
                            raise StationError('Square receiving completed without confirming every label SKU. Retry this saved batch.')
                        checked = self.validate_card(dict(card, square_sku_resolution=resolution))
                        if checked.get('square_sku_resolution') != resolution or checked['sku'] != resolution['sku']:
                            raise StationError('Square returned an inconsistent label SKU. Retry this saved batch.')
                        resolved_rows.append((card, resolution))
                    for card, resolution in resolved_rows:
                        card['square_sku_resolution'] = resolution
                        card['sku'] = resolution['sku']
                    # Previously generated files may contain the original, differently priced SKU.
                    for key in ('pdf', 'zpl', 'listing', 'ticket'):
                        receipt['files'].pop(key, None)
                    receipt['prepared'] = False
                receipt['inventory_status'] = 'needs_attention' if result['errors'] else 'received'
                receipt['error'] = '\n'.join(result['errors'])
            except Exception:
                receipt['inventory_status'] = 'needs_attention'
                receipt['error'] = 'Square could not confirm the operation. Retry this receipt; its saved requests will be reused.'
            if receipt['inventory_status'] == 'needs_attention':
                with self.store.db() as db:
                    mutated = db.execute("SELECT 1 FROM operations WHERE receipt_id=? AND (key LIKE 'catalog:%' OR key LIKE 'stock:%') LIMIT 1", (receipt_id,)).fetchone()
                    if not mutated:
                        # Preflight failures have not written Square stock/catalog. Allow correction.
                        db.execute('DELETE FROM operations WHERE receipt_id=?', (receipt_id,))
                        receipt['inventory_status'] = 'not_received'
                        receipt.pop('square_connection', None)
            self.store.save_receipt(receipt, (receipt['inventory_status'], receipt['error'] or 'Incoming stock confirmed in Square.'))
            return receipt

    def labels(self, receipt_id, layout=None, dpi=None, *, copy_offset=0, copy_count=None,
               job_id=None, expected_session_id=None):
        from station_label_publication import OrdinaryLabels
        return OrdinaryLabels(self).labels(receipt_id,layout,dpi,copy_offset=copy_offset,
            copy_count=copy_count,job_id=job_id,expected_session_id=expected_session_id)

    def prepare_online(self, receipt_id):
        with self.lock:
            receipt = self.active_receipt(receipt_id)
            cards = self.approved_cards(receipt)
            if receipt['mode'] != 'online':
                raise StationError('Open Online preparation to create a listing batch.')
            if not receipt['storage_location'] and any(not c['storage_location'] for c in cards):
                raise StationError('Assign a bin or display-case location before preparing this batch.')
            if any(c.get('hosted_sku_resolution') and spreadsheet_safe(self.core.barcode_value(c))!=self.core.barcode_value(c) for c in cards):
                raise StationError('An exact hosted SKU begins with a spreadsheet formula character. CSV preparation is blocked because making it spreadsheet-safe would change the SKU. Use the exact PDF/ZPL labels; do not alter the provider SKU.')
            root = Path(self.core.OUTPUT_DIR)
            root.mkdir(parents=True, exist_ok=True)
            prefix = receipt_id + '-listing-' + uuid.uuid4().hex[:6]
            with (root/(prefix+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
                writer = csv.writer(f)
                writer.writerow(['Square SKU','Card Name','Set','Number','Condition','Finish','Language','Qty','Price','Storage','Channel'])
                for c in cards:
                    values = [self.core.barcode_value(c),c['card_name'],c['card_set'],c['card_num'],c['condition'],c['printing'],
                              c['language'],c['qty'],f'{c["final_price"]:.2f}',c['storage_location'] or receipt['storage_location'],receipt['channel']]
                    # Spreadsheet exports must not interpret card names as formulas.
                    writer.writerow([spreadsheet_safe(v) if isinstance(v, str) else v for v in values])
            ticket = prefix+'.pdf'
            self.ticket(root/ticket, receipt, cards)
            receipt['files'].update(listing=prefix+'.csv', ticket=ticket)
            receipt['prepared'] = True
            self.store.save_receipt(receipt, ('listing_prepared', f'{receipt["channel"]} review sheet and storage ticket generated. Not published.'))
            return receipt

    def ticket(self, path, receipt, cards):
        from reportlab.pdfgen import canvas
        from reportlab.lib.utils import simpleSplit
        c = canvas.Canvas(str(path),pagesize=(144,72))
        lines = [receipt['channel'].upper()+' • '+receipt['storage_strategy'].upper(), receipt['id'],
                 receipt['storage_location'] or 'See row storage locations',
                 f'{len(cards)} rows / {sum(card["qty"] for card in cards)} copies', 'PREPARATION TICKET — NOT PUBLISHED']
        y=61
        for i,line in enumerate(lines):
            font,size=('Helvetica-Bold',8) if i==0 else ('Helvetica',6.5)
            c.setFont(font,size)
            for part in simpleSplit(line,font,size,132)[:2]:
                c.drawString(6,y,part);y-=9
        c.save()

    def create_task(self, data):
        required = ('order_reference','card_name','storage_location')
        if any(not str(data.get(k,'')).strip() for k in required):
            raise StationError('Provide an order reference, card and storage location.')
        quantity = str(data.get('qty',1))
        if not quantity.isdecimal() or not 1 <= int(quantity) <= 100_000:
            raise StationError('Enter a valid whole-number quantity.')
        task = {k:str(data.get(k,'')).strip()[:500] for k in ('order_reference','card_name','storage_location','channel','notes')}
        task.update(id=uuid.uuid4().hex, qty=int(quantity), status='pending', created=now())
        with self.store.db() as db:
            db.execute('INSERT INTO tasks VALUES (?,?,?)',(task['id'],now(),json.dumps(task)))
        return task

    def tasks(self):
        with self.store.db() as db:
            return [json.loads(row[0]) for row in db.execute('SELECT body FROM tasks ORDER BY updated DESC LIMIT 150')]

    def complete_task(self, task_id):
        with self.store.db() as db:
            row = db.execute('SELECT body FROM tasks WHERE id=?',(task_id,)).fetchone()
            if not row:
                raise StationError('Pull task not found.')
            task=json.loads(row[0]);task.update(status='pulled', completed=now())
            db.execute('UPDATE tasks SET updated=?,body=? WHERE id=?',(now(),json.dumps(task),task_id))
        return task

    def start_watcher(self):
        if self.watcher:
            return
        self.watcher=threading.Thread(target=self.watch_loop, daemon=True)
        self.watcher.start()

    def watch_loop(self):
        while not self.stop_event.wait(2):
            try:
                self.poll_exports()
            except Exception as exc:
                self.watch_status = dict(self.pickup_status(), state='error', message=str(exc))

    @staticmethod
    def export_files(folder):
        return sorted((p for p in Path(folder).iterdir()
                       if p.suffix.lower() == '.csv' and p.is_file() and not p.is_symlink()),
                      key=lambda p: (p.stat().st_mtime_ns, p.name))

    @staticmethod
    def file_signature(path):
        stat = path.stat()
        return [stat.st_size, stat.st_mtime_ns]

    def export_baseline(self, folder):
        try:
            return {'folder': str(Path(folder).resolve()),
                    'files': {p.name: {'signature': self.file_signature(p)} for p in self.export_files(folder)}}
        except OSError:
            raise StationError('The export folder could not be read. Check its location and permissions.') from None

    def poll_exports(self):
        with self.lock:
            config = self.preferences()
            folder = config.get('watchFolder', '')
            status = self.pickup_status()
            if not folder:
                self.watch_status = status
                self.watch_observed.clear()
                return
            root = str(Path(folder).resolve())
            checkpoint = self.store.get('export_checkpoint', {})
            if checkpoint.get('folder') != root:
                # Also covers upgrading an already configured station once.
                checkpoint = self.export_baseline(folder)
                self.store.put('export_checkpoint', checkpoint)
                self.watch_observed.clear()
            files = self.export_files(folder)
            records = checkpoint['files']
            present = {p.name for p in files}
            updated = False
            for name in list(records):
                if name not in present:
                    del records[name]
                    updated = True
            self.watch_observed = {k: v for k, v in self.watch_observed.items() if k[0] == root and k[1] in present}
            read_errors = []
            for path in files:
                if self.stop_event.is_set():
                    return
                try:
                    signature = self.file_signature(path)
                    if records.get(path.name, {}).get('signature') == signature:
                        continue
                    key = (root, path.name)
                    if self.watch_observed.get(key) != signature:
                        self.watch_observed[key] = signature
                        continue
                    if signature[0] > 20_000_000:
                        raise StationError('File exceeds the 20 MB limit.')
                    content = path.read_text(encoding='utf-8-sig')
                    if self.file_signature(path) != signature:
                        continue
                    self.import_csv(content, path.name, config['watchMode'], intake_source='folder')
                    records[path.name] = {'signature': signature}
                    updated = True
                except OSError:
                    # A browser or scanner can still hold the file. Retry after it settles.
                    read_errors.append(f'{path.name}: Could not read this export. Check file access; pickup will retry.')
                    continue
                except (ValueError, UnicodeError, csv.Error, InvalidOperation) as exc:
                    records[path.name] = {'signature': signature, 'error': f'{path.name}: {exc}'}
                    updated = True
            if updated:
                self.store.put('export_checkpoint', checkpoint)
            errors = read_errors + [r['error'] for r in records.values() if r.get('error')]
            self.watch_status = dict(status, state='error' if errors else 'watching',
                                     message=errors[0] if errors else 'Ready for the next supported CSV export.')
