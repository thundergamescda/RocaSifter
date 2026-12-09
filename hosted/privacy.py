"""Owner-attested export of explicitly linked hosted customer data, never deletion.

The read snapshot is streamed, not saved to a server file/table. Audit metadata
records authorization and lifecycle only; it never contains the exported payload.
"""
from dataclasses import dataclass
from datetime import date, datetime, timezone
from decimal import Decimal
import hashlib
import hmac
import json
import re
import threading
import time
import uuid
from psycopg.types.json import Jsonb
from .security import ServiceError
from .ledger import is_adjustment_resolution,validate_adjustment_resolution

EXPORT_SCHEMA = 'stock-and-sleeve.hosted-customer-export'
EXPORT_VERSION = 4
SCOPE_LIMITATIONS = [
    'Only records structurally linked to this customer in this hosted store are selected, as of one database snapshot. Duplicate accounts and incidental free-text mentions are not searched.',
    'Original physical-intake manifests and claim requests are selected only through a consumed claim bound to this customer\'s accepted trade. Unconsumed claims and competing draft references have unconfirmed ownership and require separate owner review.',
    'Receiving operations, plan revisions, requests, outcomes, exceptions and safe step/proof metadata are selected only for accepted-trade receiving on that same consumed, customer-bound claim. Inventory-only operations, unlinked operations and competing drafts are withheld for separate owner review.',
    'Plan-intent hashes and retirement metadata require an explicitly classified accepted-trade intent matching that consumed claim\'s bound trade and receipt hash. Legacy unclassified intents, inventory-only intents, competing drafts and unregistered retirement tombstones are withheld for separate owner review.',
    'Receiving JSON is an explicit reviewed-field projection. Raw catalog parents/siblings, encrypted provider bodies, staff session bindings and authorization material are excluded; stored plan/receipt/proof hashes refer to original evidence, not the projected copy.',
    'Discovery projections include only order items and dispatch receipts with exact order-resource equality joined to same-store, same-customer, effect-backed POS observations. Refund discovery hints and dispatches lack an independent native refund-source ownership edge and remain tenant-only for owner review, even if a JSON event hint matches. Independently linked POS refund records remain in their own dataset. Other unproved records, discovery runs, page-wide data, cursors and session bindings are withheld.',
    'Local desktop databases, pending journals, scanner files, printer queues, generated files and previous downloads are not inspected.',
    'Backups, support copies, unlinked events and records held by Square or other providers are not searched. This export makes no provider calls.',
    'Staff credentials, passwords, sessions, MFA/recovery material and provider tokens are excluded. Customer-related audit details use an explicit field projection.',
    'Credential-like JSON keys are removed defensively and counted. Stored source hashes describe original evidence, not any redacted projection.',
    'The owner must review incidental third-party free text and deliver the copy privately. This is not a determination that a legal rights request is fulfilled.',
    'No deletion, anonymization, offboarding purge or record-retention decision is performed. Downloaded copies and backups need the approved separate handling policy.',
]


@dataclass(frozen=True)
class Dataset:
    name: str
    query: str


def dataset(name, columns, table, where, order):
    return Dataset(name, f'/* privacy:{name} */ SELECT {columns} FROM {table} WHERE {where} ORDER BY {order}')


CUSTOMER = 'tenant_id=%(tenant)s AND customer_id=%(customer)s'
OWN_ENTRIES = f'SELECT id FROM ss_credit_entries WHERE {CUSTOMER}'
OWN_LOTS = f'SELECT id FROM ss_credit_lots WHERE {CUSTOMER}'
OWN_RESERVATIONS = f'SELECT id FROM ss_reservations WHERE {CUSTOMER}'
OWN_TRADES = f'SELECT id FROM ss_trade_receipts WHERE {CUSTOMER}'
OWN_INTAKES = '''SELECT i.id FROM ss_intake_claims i JOIN ss_trade_receipts t
    ON t.tenant_id=i.tenant_id AND t.id=i.bound_trade_id AND t.physical_intake_id=i.id
    WHERE i.tenant_id=%(tenant)s AND t.customer_id=%(customer)s AND i.state='consumed'
    AND t.state IN ('accepted_cash','accepted_credit')'''
OWN_RECEIVING = f'''SELECT r.id FROM ss_receiving_operations r
    WHERE r.tenant_id=%(tenant)s AND r.workflow_kind='accepted_trade' AND r.claim_id IN ({OWN_INTAKES})'''
OWN_PLAN_INTENTS = '''SELECT p.request_key FROM ss_receiving_plan_intents p
    JOIN ss_intake_claims i ON i.tenant_id=p.tenant_id AND i.id=p.claim_id
    JOIN ss_trade_receipts t ON t.tenant_id=i.tenant_id AND t.id=i.bound_trade_id AND t.physical_intake_id=i.id
    WHERE p.tenant_id=%(tenant)s AND t.customer_id=%(customer)s AND i.state='consumed'
    AND t.state IN ('accepted_cash','accepted_credit') AND p.workflow_kind='accepted_trade'
    AND p.accepted_trade_id=t.id AND p.accepted_receipt_hash=t.receipt_hash'''
DATASETS = (
    dataset('customer', 'id,display_name,contact,square_customer_id,privacy_basis,balance_cents,version,created_at',
            'ss_customers', 'tenant_id=%(tenant)s AND id=%(customer)s', 'id'),
    dataset('credit_entries', 'id,customer_id,amount_cents,balance_after_cents,kind,source_key,reference,reason,staff_id,at',
            'ss_credit_entries', CUSTOMER, 'at,id'),
    dataset('credit_lots', 'id,customer_id,source_entry_id,lot_index,origin_code,policy_id,policy_version,issued_cents,remaining_cents,parent_lot_id,created_at',
            'ss_credit_lots', CUSTOMER, 'created_at,id'),
    dataset('lot_mutations', 'm.entry_id,m.lot_id,m.amount_cents,m.kind,m.created_at',
            'ss_credit_lot_mutations m JOIN ss_credit_lots l ON l.tenant_id=m.tenant_id AND l.id=m.lot_id JOIN ss_credit_entries e ON e.tenant_id=m.tenant_id AND e.id=m.entry_id',
            'm.tenant_id=%(tenant)s AND l.customer_id=%(customer)s AND e.customer_id=%(customer)s', 'm.created_at,m.entry_id,m.lot_id'),
    dataset('reservations', 'id,customer_id,amount_cents,state,order_id,request_key,staff_id,created_at,updated_at,last_order_version,last_order_state',
            'ss_reservations', CUSTOMER, 'created_at,id'),
    dataset('lot_reservations', 'a.reservation_id,a.lot_id,a.reserved_cents,a.consumed_cents,a.restored_cents',
            'ss_credit_lot_reservations a JOIN ss_reservations r ON r.tenant_id=a.tenant_id AND r.id=a.reservation_id JOIN ss_credit_lots l ON l.tenant_id=a.tenant_id AND l.id=a.lot_id',
            'a.tenant_id=%(tenant)s AND r.customer_id=%(customer)s AND l.customer_id=%(customer)s', 'a.reservation_id,a.lot_id'),
    dataset('reservation_terms', 't.reservation_id,t.terms_version,t.terms,t.terms_hash,t.created_at',
            'ss_reservation_terms t JOIN ss_reservations r ON r.tenant_id=t.tenant_id AND r.id=t.reservation_id',
            't.tenant_id=%(tenant)s AND r.customer_id=%(customer)s', 't.reservation_id'),
    dataset('square_settlements', 's.reservation_id,s.source_order_id,s.entry_id,s.applied_cents,s.currency,s.discount_uid,s.settled_order_version,s.terms_hash,s.consumed_allocations,s.created_at',
            'ss_square_settlements s JOIN ss_reservations r ON r.tenant_id=s.tenant_id AND r.id=s.reservation_id JOIN ss_credit_entries e ON e.tenant_id=s.tenant_id AND e.id=s.entry_id',
            's.tenant_id=%(tenant)s AND r.customer_id=%(customer)s AND e.customer_id=%(customer)s', 's.created_at,s.reservation_id'),
    dataset('credit_returns', 'k.return_order_id,k.source_order_id,k.entry_id,k.restored_cents,k.return_order_version,k.proof_hash,k.proof,k.created_at',
            'ss_credit_returns k JOIN ss_square_settlements s ON s.tenant_id=k.tenant_id AND s.source_order_id=k.source_order_id JOIN ss_reservations r ON r.tenant_id=s.tenant_id AND r.id=s.reservation_id JOIN ss_credit_entries e ON e.tenant_id=k.tenant_id AND e.id=k.entry_id',
            'k.tenant_id=%(tenant)s AND r.customer_id=%(customer)s AND e.customer_id=%(customer)s', 'k.created_at,k.return_order_id,k.source_order_id'),
    dataset('trade_receipts', 'id,customer_id,title,source_reference,creation_hash,state,version,currency,cash_bps,credit_bps,cash_override_cents,credit_override_cents,override_reason,intake_total_cents,cash_offer_cents,credit_offer_cents,lines_hash,created_by,updated_by,created_at,updated_at,selected_offer,accepted_amount_cents,accepted_at,accepted_by,ledger_entry_id,receipt_hash,accepted_receipt,acceptance_result,voided_at,voided_by,void_reason,physical_intake_id,physical_manifest_hash',
            'ss_trade_receipts', CUSTOMER, 'created_at,id'),
    dataset('trade_lines', 'l.id,l.trade_id,l.ordinal,l.identity,l.quantity,l.unit_intake_cents,l.included,l.reviewed,l.line_total_cents,l.source_line_key',
            'ss_trade_receipt_lines l JOIN ss_trade_receipts t ON t.tenant_id=l.tenant_id AND t.id=l.trade_id',
            'l.tenant_id=%(tenant)s AND t.customer_id=%(customer)s', 'l.trade_id,l.ordinal,l.id'),
    dataset('physical_intakes', 'i.id,i.physical_reference,i.source_manifest,i.manifest_hash,i.semantic_hash,i.raw_csv_sha256,i.additional_delivery_of,i.additional_delivery_reason,i.state,i.version,i.bound_trade_id,i.created_by,i.created_at,i.consumed_at,i.consumed_by',
            'ss_intake_claims i', f'i.tenant_id=%(tenant)s AND i.id IN ({OWN_INTAKES})', 'i.created_at,i.id'),
    dataset('physical_intake_requests', 'q.request_key,q.intent_hash,q.claim_id,q.result,q.created_at',
            'ss_intake_requests q', f'q.tenant_id=%(tenant)s AND q.claim_id IN ({OWN_INTAKES})', 'q.created_at,q.request_key'),
    dataset('receiving_plan_intents', '''p.request_key,p.intent_hash,p.wire_hash,p.claim_id,p.workflow_kind,p.accepted_trade_id,
            p.accepted_receipt_hash,p.created_by,p.created_at,q.operation_id,q.created_at AS outcome_recorded_at,
            CASE WHEN q.result->>'retired'='true' THEN 'retired_before_creation'
                 WHEN q.operation_id IS NOT NULL THEN 'plan_created' ELSE 'registered' END AS request_state,
            CASE WHEN q.result->>'retired'='true' THEN q.result->>'original_plan_sha256' END AS retired_original_plan_sha256,
            CASE WHEN q.result->>'retired'='true' THEN q.result->>'retirement_basis' END AS retirement_basis''',
            'ss_receiving_plan_intents p LEFT JOIN ss_receiving_requests q ON q.tenant_id=p.tenant_id AND q.request_key=p.request_key AND q.action=\'plan\'',
            f'p.tenant_id=%(tenant)s AND p.request_key IN ({OWN_PLAN_INTENTS})', 'p.created_at,p.request_key'),
    dataset('receiving_operations', 'r.id,r.claim_id,r.workflow_kind,r.revision,r.plan_hash,r.plan,r.state,r.first_admitted_at,r.inventory_proof,r.catalog_proof,r.catalog_resolutions,r.receipt,r.created_by,r.updated_by,r.created_at,r.updated_at',
            'ss_receiving_operations r', f'r.tenant_id=%(tenant)s AND r.id IN ({OWN_RECEIVING})', 'r.created_at,r.id'),
    dataset('receiving_plan_revisions', 'r.operation_id,r.revision,r.plan_hash,r.plan,r.created_by,r.created_at',
            'ss_receiving_plan_revisions r', f'r.tenant_id=%(tenant)s AND r.operation_id IN ({OWN_RECEIVING})', 'r.operation_id,r.revision'),
    dataset('receiving_steps', 's.operation_id,s.ordinal,s.endpoint,s.api_version,s.body_hash,s.provider_key,s.occurred_at,s.authorized_by,s.admitted_at',
            'ss_receiving_steps s', f's.tenant_id=%(tenant)s AND s.operation_id IN ({OWN_RECEIVING})', 's.operation_id,s.ordinal'),
    dataset('receiving_requests', 'q.request_key,q.action,q.intent_hash,q.operation_id,q.result,q.created_at',
            'ss_receiving_requests q', f'q.tenant_id=%(tenant)s AND q.operation_id IN ({OWN_RECEIVING})', 'q.created_at,q.request_key'),
    dataset('receiving_request_outcomes', 'o.request_key,q.operation_id,o.result,o.created_at',
            'ss_receiving_request_outcomes o JOIN ss_receiving_requests q ON q.tenant_id=o.tenant_id AND q.request_key=o.request_key',
            f'o.tenant_id=%(tenant)s AND q.operation_id IN ({OWN_RECEIVING})', 'o.created_at,o.request_key'),
    dataset('receiving_attempts', 'a.id,a.operation_id,a.generation,a.action,a.evidence,a.created_at',
            'ss_receiving_attempts a', f'a.tenant_id=%(tenant)s AND a.operation_id IN ({OWN_RECEIVING})', 'a.created_at,a.id'),
    dataset('receiving_exceptions', 'x.operation_id,x.code,x.occurrences,x.first_seen_at,x.last_seen_at',
            'ss_receiving_exceptions x', f'x.tenant_id=%(tenant)s AND x.operation_id IN ({OWN_RECEIVING})', 'x.first_seen_at,x.operation_id,x.code'),
    dataset('idempotency_records', 'q.key,q.operation,q.body_hash,q.result,q.at', 'ss_requests q',
            f'''q.tenant_id=%(tenant)s AND ((q.operation='ledger' AND
                (q.result->>'customer_id'=%(customer_text)s OR q.result->>'entry_id' IN (SELECT id::text FROM ss_credit_entries WHERE {CUSTOMER})
                 OR q.result->>'reservation_id' IN (SELECT id::text FROM ss_reservations WHERE {CUSTOMER})))
                OR (q.operation='trade' AND q.result->>'trade_id' IN (SELECT id::text FROM ss_trade_receipts WHERE {CUSTOMER})))''', 'q.at,q.key'),
    dataset('reconciliation_exceptions', 'x.id,x.source_key,x.code,x.reservation_id,x.event_id,x.resource_id,x.details,x.status,x.occurrences,x.first_seen_at,x.last_seen_at,x.resolved_at,x.resolved_by',
            'ss_reconciliation_exceptions x',
            f'x.tenant_id=%(tenant)s AND x.reservation_id IN ({OWN_RESERVATIONS})', 'x.first_seen_at,x.id'),
    dataset('origin_policies', 'p.policy_id,p.version,p.origin_code,p.policy_reference,p.currency,p.discount_id,p.discount_catalog_version,p.discount_tax_basis,p.approved,p.approved_at,p.approved_by,p.approval_reference,p.created_at',
            'ss_credit_origin_policies p',
            f'p.tenant_id=%(tenant)s AND EXISTS (SELECT 1 FROM ss_credit_lots l WHERE l.tenant_id=p.tenant_id AND l.customer_id=%(customer)s AND l.policy_id=p.policy_id AND l.policy_version=p.version)', 'p.policy_id,p.version'),
    dataset('policy_revocations', 'p.policy_id,p.policy_version,p.revoked_by,p.reason,p.revoked_at',
            'ss_credit_policy_revocations p',
            'p.tenant_id=%(tenant)s AND EXISTS (SELECT 1 FROM ss_credit_lots l WHERE l.tenant_id=p.tenant_id AND l.customer_id=%(customer)s AND l.policy_id=p.policy_id AND l.policy_version=p.policy_version)', 'p.revoked_at,p.policy_id,p.policy_version'),
    dataset('audit', 'a.id,a.staff_id,a.action,a.entity_id,a.details,a.at', 'ss_audit a',
            f'''a.tenant_id=%(tenant)s AND (a.entity_id=%(customer_text)s OR a.details->>'customer_id'=%(customer_text)s
                OR a.entity_id IN (SELECT id::text FROM ss_credit_entries WHERE {CUSTOMER})
                OR a.entity_id IN (SELECT id::text FROM ss_reservations WHERE {CUSTOMER})
                OR a.entity_id IN (SELECT id::text FROM ss_trade_receipts WHERE {CUSTOMER})
                OR a.entity_id IN (SELECT linked.id::text FROM ({OWN_INTAKES}) linked)
                OR a.entity_id IN (SELECT linked.id::text FROM ({OWN_RECEIVING}) linked)
                OR (a.action='receiving-plan-request-retired' AND a.entity_id IN ({OWN_PLAN_INTENTS})))''', 'a.at,a.id'),
)
DATASET_NAMES = tuple(item.name for item in DATASETS)

# Optional component records are selected only after installed-catalog attestation.
# Unattributed tenant-only observations never enter a customer's export.
POS_DATASETS = (
    dataset('pos_credit_effects', "e.id,e.customer_id,e.order_id,e.square_customer_id,e.outcome,e.code,e.observed_cents,e.posted_cents,e.entry_id,e.financial_hash,e.policy_version,e.financial->>'discount_id' AS discount_id,e.financial->>'discount_uid' AS discount_uid,e.financial->>'currency' AS currency,e.created_at",
            'ss_pos_credit_effects e', 'e.tenant_id=%(tenant)s AND e.customer_id=%(customer)s', 'e.created_at,e.id'),
    dataset('pos_credit_observations', 'o.id,o.effect_id,o.customer_id,o.order_id,o.kind,o.code,o.financial_hash,o.created_at',
            'ss_pos_credit_observations o JOIN ss_pos_credit_effects e ON e.tenant_id=o.tenant_id AND e.id=o.effect_id',
            'o.tenant_id=%(tenant)s AND o.customer_id=%(customer)s AND e.customer_id=%(customer)s', 'o.created_at,o.id'),
    dataset('pos_credit_allocations', 'a.effect_id,a.customer_id,a.lot_id,a.amount_cents,a.restored_cents',
            'ss_pos_credit_allocations a JOIN ss_pos_credit_effects e ON e.tenant_id=a.tenant_id AND e.id=a.effect_id JOIN ss_credit_lots l ON l.tenant_id=a.tenant_id AND l.id=a.lot_id',
            'a.tenant_id=%(tenant)s AND a.customer_id=%(customer)s AND e.customer_id=%(customer)s AND l.customer_id=%(customer)s', 'a.effect_id,a.lot_id'),
    dataset('pos_credit_returns', 'r.id,r.effect_id,r.customer_id,r.return_order_id,r.return_key,r.financial_hash,r.restored_cents,r.entry_id,r.created_at',
            'ss_pos_credit_returns r JOIN ss_pos_credit_effects e ON e.tenant_id=r.tenant_id AND e.id=r.effect_id',
            'r.tenant_id=%(tenant)s AND r.customer_id=%(customer)s AND e.customer_id=%(customer)s', 'r.created_at,r.id'),
    dataset('pos_credit_resolutions', 'r.id,r.effect_id,r.customer_id,r.staff_id,r.reason,r.reference,r.created_at',
            'ss_pos_credit_resolutions r JOIN ss_pos_credit_effects e ON e.tenant_id=r.tenant_id AND e.id=r.effect_id',
            'r.tenant_id=%(tenant)s AND r.customer_id=%(customer)s AND e.customer_id=%(customer)s', 'r.created_at,r.id'),
)
POS_DATASET_NAMES = tuple(item.name for item in POS_DATASETS)
POS_INTEGRITY = (
    "SELECT 1 FROM ss_pos_credit_effects p LEFT JOIN ss_credit_entries e ON e.tenant_id=p.tenant_id AND e.id=p.entry_id WHERE p.tenant_id=%(tenant)s AND (p.customer_id=%(customer)s OR e.customer_id=%(customer)s) AND (p.entry_id IS NOT NULL AND (e.id IS NULL OR p.customer_id IS DISTINCT FROM e.customer_id)) LIMIT 1",
    "SELECT 1 FROM ss_pos_credit_observations o LEFT JOIN ss_pos_credit_effects e ON e.tenant_id=o.tenant_id AND e.id=o.effect_id WHERE o.tenant_id=%(tenant)s AND (o.customer_id=%(customer)s OR e.customer_id=%(customer)s) AND (o.customer_id IS DISTINCT FROM e.customer_id OR (o.customer_id IS NOT NULL AND e.id IS NULL)) LIMIT 1",
    "SELECT 1 FROM ss_pos_credit_allocations a JOIN ss_pos_credit_effects e ON e.tenant_id=a.tenant_id AND e.id=a.effect_id JOIN ss_credit_lots l ON l.tenant_id=a.tenant_id AND l.id=a.lot_id WHERE a.tenant_id=%(tenant)s AND (a.customer_id=%(customer)s OR e.customer_id=%(customer)s OR l.customer_id=%(customer)s) AND (a.customer_id IS DISTINCT FROM e.customer_id OR a.customer_id IS DISTINCT FROM l.customer_id) LIMIT 1",
    "SELECT 1 FROM ss_pos_credit_returns r JOIN ss_pos_credit_effects e ON e.tenant_id=r.tenant_id AND e.id=r.effect_id LEFT JOIN ss_credit_entries x ON x.tenant_id=r.tenant_id AND x.id=r.entry_id WHERE r.tenant_id=%(tenant)s AND (r.customer_id=%(customer)s OR e.customer_id=%(customer)s OR x.customer_id=%(customer)s) AND (r.customer_id IS DISTINCT FROM e.customer_id OR (r.entry_id IS NOT NULL AND (x.id IS NULL OR x.customer_id IS DISTINCT FROM r.customer_id))) LIMIT 1",
    "SELECT 1 FROM ss_pos_credit_resolutions r JOIN ss_pos_credit_effects e ON e.tenant_id=r.tenant_id AND e.id=r.effect_id WHERE r.tenant_id=%(tenant)s AND (r.customer_id=%(customer)s OR e.customer_id=%(customer)s) AND r.customer_id IS DISTINCT FROM e.customer_id LIMIT 1",
    "SELECT 1 FROM ss_credit_order_owners o LEFT JOIN ss_pos_credit_effects e ON e.tenant_id=o.tenant_id AND e.id=o.owner_id WHERE o.tenant_id=%(tenant)s AND o.domain='POS' AND (o.customer_id=%(customer)s OR e.customer_id=%(customer)s) AND (e.id IS NULL OR o.customer_id IS DISTINCT FROM e.customer_id OR o.environment<>e.environment OR o.merchant_id<>e.merchant_id OR o.order_id<>e.order_id) LIMIT 1",
)
# Operational discovery records require an existing validated customer/effect edge.
# Discovery installation/enablement flags never hide retained installed evidence.
OWN_DISCOVERY_ITEMS = """SELECT di.id FROM ss_discovery_items di
 JOIN ss_discovery_runs dr ON dr.tenant_id=di.tenant_id AND dr.id=di.run_id
 WHERE di.tenant_id=%(tenant)s AND EXISTS(
  SELECT 1 FROM ss_pos_credit_observations o JOIN ss_pos_credit_effects e
   ON e.tenant_id=o.tenant_id AND e.id=o.effect_id AND e.customer_id=o.customer_id
  WHERE o.tenant_id=di.tenant_id AND o.customer_id=%(customer)s AND e.customer_id=%(customer)s
   AND o.facts->>'event_id'=di.event_id
   AND di.kind='order' AND di.resource_id=o.order_id
   AND o.environment=dr.plan->>'environment' AND o.merchant_id=dr.plan->>'merchant_id'
   AND NOT EXISTS(SELECT 1 FROM ss_pos_credit_observations other
    WHERE other.tenant_id=di.tenant_id AND other.facts->>'event_id'=di.event_id
     AND other.customer_id IS NOT NULL AND other.customer_id<>o.customer_id))"""
DISCOVERY_DATASETS = (
    dataset('pos_discovery_items',
            'i.id,i.run_id,i.epoch,i.kind,i.resource_id,i.hint_sha256,i.latest_hint_sha256,'
            'i.dirty,i.result_state,i.result_code,i.created_at',
            'ss_discovery_items i', f'i.tenant_id=%(tenant)s AND i.id IN ({OWN_DISCOVERY_ITEMS})',
            'i.created_at,i.id'),
    dataset('pos_discovery_dispatches',
            'd.id,d.item_id,d.event_id,d.attempt,d.control_revision,d.authority_sha256,d.authorized_at',
            'ss_discovery_dispatches d JOIN ss_discovery_items i '
            'ON i.tenant_id=d.tenant_id AND i.run_id=d.run_id AND i.id=d.item_id AND i.event_id=d.event_id',
            f'd.tenant_id=%(tenant)s AND i.id IN ({OWN_DISCOVERY_ITEMS})', 'd.authorized_at,d.id'),
)
DISCOVERY_DATASET_NAMES = tuple(item.name for item in DISCOVERY_DATASETS)

AUDIT_DETAIL_FIELDS = frozenset(('customer_id','entry_id','credit_entry_id','reservation_id','amount_cents','restored_cents',
    'kind','offer_type','code','order_version','version','line_count','receipt_hash','terms_hash','proof_hash','discount_uid',
    'policy_reference','export_id','purpose','verification_method','case_reference_sha256','outcome','failure_code',
    'record_counts','content_chain_sha256','start_audit_id','redacted_fields',
    'manifest_hash','physical_intake_id','physical_manifest_hash','semantic_hash','additional_delivery_of',
    'plan_hash','body_hash','receiving_id','revision','original_plan_sha256',
    'request_key','resolution_id','financial_body_hash','original_body_sha256'))
FORBIDDEN_KEY = re.compile(r'password|passwd|secret|token|credential|session|csrf|mfa|recovery|authorization', re.I)

# Receiving's stored JSON may gain catalog snapshots or provider payloads later.
# New keys never become exportable merely because the business schema adds them.
RECEIVING_LINE_FIELDS = frozenset(('review_line_id','source_line_key','accepted_line_id','identity','identity_hash',
    'quantity','selling_cents','zero_price_confirmed','reviewed','binding_id','binding_version','binding_evidence_hash',
    'source_sku','target_sku','variation_id','parent_id','currency','action','confirmed_quantity','template_id','template_version',
    'source_binding_id','source_binding_evidence_hash','template_evidence_hash','binding_role','review_line_ids'))
RECEIVING_IDENTITY_FIELDS = frozenset(('name','game','game_label','kind','set','number','condition','language','printing',
    'grading_company','grade','grade_qualifier','certification','sport','year','league','manufacturer','team','player','serial_number'))
RECEIVING_PROVIDER_FIELDS = frozenset(('merchant_id','environment','application_id','location_id'))
RECEIVING_PROOF_FIELDS = frozenset(('kind','request_hash','response_hash','evidence_hash'))
RECEIVING_VIEW_FIELDS = frozenset(('physical_intake_id','physical_manifest_hash','source_snapshot_hash','workflow_kind',
    'accepted_trade_id','accepted_receipt_hash','receiving_id','revision','state','plan_hash','inventory_confirmed',
    'catalog_write_performed','receipt_schema_version','received_at','receipt_hash','provider_proof_hash',
    'new_inventory_confirmed','excluded_not_received_ack','external_ownership_confirmed','location_id',
    'requires_fresh_mfa','blocked_reasons','catalog_confirmed','catalog_proof_hash','catalog_resolutions_hash'))
RECEIVING_RECORD_FIELDS = {
    'receiving_plan_intents':frozenset(('request_key','intent_hash','wire_hash','claim_id','workflow_kind','accepted_trade_id',
        'accepted_receipt_hash','created_by','created_at','operation_id','outcome_recorded_at','request_state',
        'retired_original_plan_sha256','retirement_basis')),
    'receiving_operations':frozenset(('id','claim_id','workflow_kind','revision','plan_hash','plan','state','first_admitted_at','inventory_proof','catalog_proof','catalog_resolutions','receipt','created_by','updated_by','created_at','updated_at')),
    'receiving_plan_revisions':frozenset(('operation_id','revision','plan_hash','plan','created_by','created_at')),
    'receiving_steps':frozenset(('operation_id','ordinal','endpoint','api_version','body_hash','provider_key','occurred_at','authorized_by','admitted_at')),
    'receiving_requests':frozenset(('request_key','action','intent_hash','operation_id','result','created_at')),
    'receiving_request_outcomes':frozenset(('request_key','operation_id','result','created_at')),
    'receiving_attempts':frozenset(('id','operation_id','generation','action','evidence','created_at')),
    'receiving_exceptions':frozenset(('operation_id','code','occurrences','first_seen_at','last_seen_at')),
}


def json_line(value):
    def encode(item):
        if isinstance(item, (uuid.UUID, date, datetime)):return str(item) if isinstance(item, uuid.UUID) else item.isoformat()
        if isinstance(item, Decimal):return str(item)
        raise TypeError('Unsupported export value.')
    return (json.dumps(value, default=encode, ensure_ascii=False, allow_nan=False,
                       sort_keys=True, separators=(',', ':')) + '\n').encode('utf-8')


def attestation(data, actor, customer):
    fields = {'expected_store','confirmed_customer_id','purpose','verification_method','case_reference',
              'identity_verified','authority_confirmed','scope_reviewed','copy_handling_confirmed','agent_authority_verified'}
    if not isinstance(data, dict) or set(data) != fields:
        raise ServiceError('Complete the export identity, purpose and copy-handling attestations.')
    if data['expected_store'] != actor.get('slug') or str(data['confirmed_customer_id']) != str(customer):
        raise ServiceError('The selected store or customer changed. Refresh before exporting.', 409)
    if data['purpose'] not in ('customer_access','customer_portability','correction_review'):
        raise ServiceError('Select the reason for this customer export.')
    if data['verification_method'] not in ('existing_verified_channel','in_person_known_customer','authorized_representative'):
        raise ServiceError('Select how the customer identity was verified.')
    if any(data[key] is not True for key in ('identity_verified','authority_confirmed','scope_reviewed','copy_handling_confirmed')):
        raise ServiceError('Verify identity, authority, scope and private copy handling before exporting.')
    if type(data['agent_authority_verified']) is not bool or (data['verification_method']=='authorized_representative' and data['agent_authority_verified'] is not True):
        raise ServiceError('Verify representative authority before exporting to an agent.')
    reference = data['case_reference']
    if not isinstance(reference, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_./:#-]{2,99}', reference):
        raise ServiceError('Use an internal case reference of 3–100 letters/numbers or _ . / : # -; do not enter identity documents or contact details.')
    return {'purpose':data['purpose'],'verification_method':data['verification_method'],
            'case_reference_sha256':hashlib.sha256(reference.encode()).hexdigest(),
            'identity_verified':True,'authority_confirmed':True,'scope_reviewed':True,'copy_handling_confirmed':True,
            'agent_authority_verified':data['agent_authority_verified']}


@dataclass(frozen=True)
class Limits:
    page_rows: int = 50
    max_seconds: float = 120
    max_record_bytes: int = 1024 * 1024
    max_page_bytes: int = 2 * 1024 * 1024
    max_stream_bytes: int = 128 * 1024 * 1024
    browser_max_bytes: int = 32 * 1024 * 1024
    recent_sign_in_seconds: int = 15 * 60

    def __post_init__(self):
        if (type(self.page_rows) is not int or not 1 <= self.page_rows <= 100 or not 0 < self.max_seconds <= 300
                or not 1024 <= self.max_record_bytes <= 8*1024*1024 or not 1024 <= self.max_stream_bytes <= 512*1024*1024
                or not self.max_record_bytes+1024 <= self.max_page_bytes <= 16*1024*1024
                or not 1024 <= self.browser_max_bytes <= 64*1024*1024
                or type(self.recent_sign_in_seconds) is not int or not 60 <= self.recent_sign_in_seconds <= 1800):
            raise ValueError('Privacy export engineering limits are invalid.')


class Privacy:
    def __init__(self, database, *, authorize_session, proof_key, limits=None, clock=None, wall_clock=None):
        self.database,self.authorize_session=database,authorize_session
        self.proof_key=proof_key.encode() if isinstance(proof_key,str) else proof_key
        self.limits,self.clock=limits or Limits(),clock or time.monotonic
        self.wall_clock=wall_clock or (lambda:datetime.now(timezone.utc))
        self.active=threading.BoundedSemaphore(1)

    def authorize(self, actor, token):
        if actor.get('role')!='owner':raise ServiceError('Only the store owner can export customer data.',403)
        current=self.authorize_session(token)
        if (current.get('role')!='owner' or str(current.get('tenant_id'))!=str(actor.get('tenant_id'))
                or str(current.get('staff_id'))!=str(actor.get('staff_id')) or not current.get('session_hash')
                or not hmac.compare_digest(str(current['session_hash']),str(actor.get('session_hash','')))
                or current.get('mfa_enabled') and current.get('mfa_authenticated') is not True):
            raise ServiceError('The authorized owner session changed. Sign in again before exporting.',401)
        proof=current.get('mfa_authenticated_at') if current.get('mfa_enabled') else current.get('session_created_at')
        if not isinstance(proof,datetime) or proof.tzinfo is None:
            raise ServiceError('Customer export requires a recent sign-in. Return to the workspace, sign out and sign in again.',401)
        age=(self.wall_clock()-proof).total_seconds()
        if age < -5 or age>self.limits.recent_sign_in_seconds:
            raise ServiceError('Customer export requires sign-in within the last 15 minutes. Return to the workspace, sign out and sign in again.',401)
        return current

    def binding(self, actor, export_id):
        if not self.proof_key:raise ServiceError('Export audit security is not configured.',503)
        return hmac.new(self.proof_key,(str(export_id)+':'+str(actor['session_hash'])).encode(),hashlib.sha256).hexdigest()

    def audit(self, actor, export_id, action, details):
        with self.database.transaction() as db:
            return db.execute('''INSERT INTO ss_audit(tenant_id,staff_id,action,entity_id,details)
                                 VALUES (%s,%s,%s,%s,%s) RETURNING id''',
                              (actor['tenant_id'],actor['staff_id'],action,str(export_id),Jsonb(details))).fetchone()['id']

    def begin(self, actor, customer_id, data, token):
        self.authorize(actor,token)
        try:customer=uuid.UUID(str(customer_id))
        except (ValueError,TypeError):raise ServiceError('Customer ID is invalid.') from None
        checked=attestation(data,actor,customer)
        capacity=getattr(self.database,'_max_size',5)
        if type(capacity) is int and capacity<3:
            raise ServiceError('Customer export needs reserved database capacity for authorization and audit.',503)
        if not self.active.acquire(blocking=False):
            raise ServiceError('An export is already active on this service worker. Wait for it to finish or cancel.',429)
        output=Export(self,actor,customer,checked,token)
        try:output.open()
        except Exception:
            output.close()
            raise
        return output

    def confirm(self, actor, export_id, data, token):
        self.authorize(actor,token)
        if (not isinstance(data,dict) or set(data)!={'start_audit_id','content_chain_sha256','record_counts'}
                or type(data['start_audit_id']) is not int or data['start_audit_id']<1
                or not isinstance(data['content_chain_sha256'],str) or not re.fullmatch('[a-f0-9]{64}',data['content_chain_sha256'])
                or not isinstance(data['record_counts'],dict) or set(data['record_counts']) not in (set(DATASET_NAMES),set(DATASET_NAMES+POS_DATASET_NAMES),
                    set(DATASET_NAMES+POS_DATASET_NAMES+DISCOVERY_DATASET_NAMES))
                or any(type(count) is not int or count<0 for count in data['record_counts'].values())):
            raise ServiceError('A complete counted and hash-verified export footer is required.')
        with self.database.transaction() as db:
            # Serialize replayed acknowledgements without storing the export itself.
            db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',(str(actor['tenant_id'])+':privacy-confirm:'+str(export_id),))
            staff=db.execute('SELECT role,enabled FROM ss_staff WHERE tenant_id=%s AND id=%s FOR SHARE',
                             (actor['tenant_id'],actor['staff_id'])).fetchone()
            session=db.execute('SELECT token_hash FROM ss_sessions WHERE tenant_id=%s AND staff_id=%s AND token_hash=%s AND expires_at>now() FOR SHARE',
                               (actor['tenant_id'],actor['staff_id'],actor['session_hash'])).fetchone()
            if not staff or not staff['enabled'] or staff['role']!='owner' or not session:
                raise ServiceError('The authorized owner session changed.',401)
            start=db.execute("SELECT details FROM ss_audit WHERE id=%s AND tenant_id=%s AND staff_id=%s AND entity_id=%s AND action='customer-export-started'",
                             (data['start_audit_id'],actor['tenant_id'],actor['staff_id'],str(export_id))).fetchone()
            if not start or not hmac.compare_digest(start['details'].get('session_binding',''),self.binding(actor,export_id)):
                raise ServiceError('This export belongs to a different owner session.',409)
            end=db.execute("SELECT details FROM ss_audit WHERE id>%s AND tenant_id=%s AND staff_id=%s AND entity_id=%s AND action='customer-export-stream-ended' ORDER BY id DESC LIMIT 1",
                           (data['start_audit_id'],actor['tenant_id'],actor['staff_id'],str(export_id))).fetchone()
            if (not end or end['details'].get('outcome')!='footer_produced'
                    or end['details'].get('record_counts')!=data['record_counts']
                    or end['details'].get('content_chain_sha256')!=data['content_chain_sha256']):
                raise ServiceError('This export did not finish with a matching verified footer. No completed download is authorized.',409)
            previous=db.execute("SELECT id FROM ss_audit WHERE id>%s AND tenant_id=%s AND staff_id=%s AND entity_id=%s AND action='customer-export-client-verified' LIMIT 1",
                                (data['start_audit_id'],actor['tenant_id'],actor['staff_id'],str(export_id))).fetchone()
            if not previous:
                db.execute('INSERT INTO ss_audit(tenant_id,staff_id,action,entity_id,details) VALUES (%s,%s,%s,%s,%s)',
                           (actor['tenant_id'],actor['staff_id'],'customer-export-client-verified',str(export_id),
                            Jsonb({'customer_id':start['details']['customer_id'],'start_audit_id':data['start_audit_id'],
                                   'record_counts':data['record_counts'],'content_chain_sha256':data['content_chain_sha256'],
                                   'meaning':'Client reported count/hash verification; delivery to a customer is not confirmed.'})))
        return {'verified':True,'already_verified':bool(previous),'delivery_confirmed':False}


class Export:
    def __init__(self, service, actor, customer, checked, token):
        self.service,self.actor,self.customer,self.checked,self.token=service,dict(actor),customer,checked,token
        self.id=uuid.uuid4();self.started=service.clock();self.context=None;self.db=None;self.closed=False
        self.start_audit_id=None;self.footer_produced=False;self.failure_code=None
        self.counts={name:0 for name in DATASET_NAMES};self.expected={};self.chain=bytes(32)
        self.datasets=DATASETS
        self.bytes_generated=0;self.pages=0;self.redacted=0;self.square_customer_id=None
        self.params={'tenant':actor['tenant_id'],'customer':customer,'customer_text':str(customer)}

    def check(self):
        if self.service.clock()-self.started>self.service.limits.max_seconds:
            raise ServiceError('Export exceeded its processing limit. No complete export was generated.',413)
        self.service.authorize(self.actor,self.token)

    def open(self):
        self.context=self.service.database.transaction();self.db=self.context.__enter__()
        self.db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        self.db.execute("SET LOCAL statement_timeout='15000ms'")
        self.db.execute("SET LOCAL idle_in_transaction_session_timeout='30000ms'")
        snapshot=self.db.execute('SELECT transaction_timestamp() AS snapshot_at,(SELECT max(version) FROM ss_schema_versions) AS schema_version').fetchone()
        self.snapshot_at,self.database_version=snapshot['snapshot_at'],snapshot['schema_version']
        customer=self.db.execute('SELECT id,square_customer_id FROM ss_customers WHERE tenant_id=%s AND id=%s',
                                 (self.actor['tenant_id'],self.customer)).fetchone()
        if not customer:raise ServiceError('Customer not found in this store.',404)
        self.square_customer_id=customer['square_customer_id']
        from .pos_credit_schema import readiness
        if readiness(self.db)=='installed':
            self.datasets=DATASETS+POS_DATASETS
            self.counts.update({name:0 for name in POS_DATASET_NAMES})
            for query in POS_INTEGRITY:
                self.check()
                if self.db.execute('/* privacy-pos-integrity */ '+query,self.params).fetchone():
                    raise ServiceError('Linked POS credit evidence is inconsistent. Owner review is required before export.',409)
        from .pos_discovery_schema import readiness as discovery_readiness
        if discovery_readiness(self.db)=='installed':
            # Optional installed evidence is selected even while processing is OFF.
            self.datasets=self.datasets+DISCOVERY_DATASETS
            self.counts.update({name:0 for name in DISCOVERY_DATASET_NAMES})
        # Foreign keys prove tenant links, not that a corrupted association belongs
        # to the same customer. Fail rather than exporting a cross-customer edge.
        checks=(
            'SELECT 1 FROM ss_credit_lots l JOIN ss_credit_entries e ON e.tenant_id=l.tenant_id AND e.id=l.source_entry_id WHERE l.tenant_id=%(tenant)s AND (l.customer_id=%(customer)s OR e.customer_id=%(customer)s) AND l.customer_id<>e.customer_id LIMIT 1',
            'SELECT 1 FROM ss_credit_lot_mutations m JOIN ss_credit_lots l ON l.tenant_id=m.tenant_id AND l.id=m.lot_id JOIN ss_credit_entries e ON e.tenant_id=m.tenant_id AND e.id=m.entry_id WHERE m.tenant_id=%(tenant)s AND (l.customer_id=%(customer)s OR e.customer_id=%(customer)s) AND l.customer_id<>e.customer_id LIMIT 1',
            'SELECT 1 FROM ss_credit_lot_reservations a JOIN ss_credit_lots l ON l.tenant_id=a.tenant_id AND l.id=a.lot_id JOIN ss_reservations r ON r.tenant_id=a.tenant_id AND r.id=a.reservation_id WHERE a.tenant_id=%(tenant)s AND (l.customer_id=%(customer)s OR r.customer_id=%(customer)s) AND l.customer_id<>r.customer_id LIMIT 1',
            'SELECT 1 FROM ss_square_settlements s JOIN ss_reservations r ON r.tenant_id=s.tenant_id AND r.id=s.reservation_id JOIN ss_credit_entries e ON e.tenant_id=s.tenant_id AND e.id=s.entry_id WHERE s.tenant_id=%(tenant)s AND (r.customer_id=%(customer)s OR e.customer_id=%(customer)s) AND r.customer_id<>e.customer_id LIMIT 1',
            'SELECT 1 FROM ss_credit_returns k JOIN ss_square_settlements s ON s.tenant_id=k.tenant_id AND s.source_order_id=k.source_order_id JOIN ss_reservations r ON r.tenant_id=s.tenant_id AND r.id=s.reservation_id JOIN ss_credit_entries e ON e.tenant_id=k.tenant_id AND e.id=k.entry_id WHERE k.tenant_id=%(tenant)s AND (r.customer_id=%(customer)s OR e.customer_id=%(customer)s) AND r.customer_id<>e.customer_id LIMIT 1',
            'SELECT 1 FROM ss_trade_receipts t JOIN ss_credit_entries e ON e.tenant_id=t.tenant_id AND e.id=t.ledger_entry_id WHERE t.tenant_id=%(tenant)s AND (t.customer_id=%(customer)s OR e.customer_id=%(customer)s) AND t.customer_id<>e.customer_id LIMIT 1',
            f'''SELECT 1 FROM ss_receiving_operations r JOIN ss_intake_claims i ON i.tenant_id=r.tenant_id AND i.id=r.claim_id
                JOIN ss_trade_receipts t ON t.tenant_id=i.tenant_id AND t.id=i.bound_trade_id
                WHERE r.tenant_id=%(tenant)s AND r.id IN ({OWN_RECEIVING}) AND
                (r.plan->>'accepted_trade_id' IS DISTINCT FROM t.id::text OR
                 r.plan->>'accepted_receipt_hash' IS DISTINCT FROM t.receipt_hash OR
                 r.plan->>'physical_intake_id' IS DISTINCT FROM i.id::text OR
                 r.plan->>'physical_manifest_hash' IS DISTINCT FROM i.manifest_hash) LIMIT 1''',
            f'''SELECT 1 FROM ss_receiving_plan_intents p JOIN ss_receiving_requests q
                ON q.tenant_id=p.tenant_id AND q.request_key=p.request_key AND q.action='plan'
                WHERE p.tenant_id=%(tenant)s AND p.request_key IN ({OWN_PLAN_INTENTS}) AND q.result->>'retired'='true'
                AND (q.operation_id IS NOT NULL OR q.result->>'state' IS DISTINCT FROM 'retired_before_creation'
                     OR q.result->>'request_key' IS DISTINCT FROM p.request_key
                     OR q.result->>'original_plan_sha256' IS DISTINCT FROM p.wire_hash
                     OR q.result->>'receiving_id' IS NOT NULL
                     OR q.result->>'retirement_basis' IS DISTINCT FROM 'registered_original_wire') LIMIT 1''',
        )
        for query in checks:
            self.check()
            if self.db.execute('/* privacy-integrity */ '+query,self.params).fetchone():
                raise ServiceError('Linked customer evidence is inconsistent. Owner review is required before export.',409)
        for item in self.datasets:
            self.check()
            self.expected[item.name]=int(self.db.execute(f'/* privacy-count:{item.name} */ SELECT count(*) AS count FROM ({item.query}) AS selected',self.params).fetchone()['count'])
        self.start_audit_id=self.service.audit(self.actor,self.id,'customer-export-started',
            self.checked|{'customer_id':str(self.customer),'session_binding':self.service.binding(self.actor,self.id),
                          'schema_version':EXPORT_VERSION,'snapshot_at':self.snapshot_at.isoformat()})

    def clean(self, value, depth=0):
        if depth>30:raise ServiceError('Linked export evidence exceeds the supported nesting limit.',413)
        if isinstance(value,dict):
            result={}
            for key,item in value.items():
                if FORBIDDEN_KEY.search(str(key)):
                    self.redacted+=1;continue
                if key=='customer_id' and str(item) not in (str(self.customer),str(self.square_customer_id)):
                    raise ServiceError('Linked customer evidence is inconsistent. No complete export was generated.',409)
                if key=='tenant_id' and str(item)!=str(self.actor['tenant_id']):
                    raise ServiceError('Linked store evidence is inconsistent. No complete export was generated.',409)
                if key=='customer' and isinstance(item,dict) and 'id' in item and str(item['id'])!=str(self.customer):
                    raise ServiceError('Accepted receipt customer evidence is inconsistent. No complete export was generated.',409)
                if key=='square_customer_id' and item not in (None,self.square_customer_id):
                    raise ServiceError('Square customer evidence needs owner review before export.',409)
                result[key]=self.clean(item,depth+1)
            return result
        if isinstance(value,(list,tuple)):return [self.clean(item,depth+1) for item in value]
        return value

    def receiving(self, value, form='view'):
        """No raw provider/catalog JSON is exported, including future fields."""
        if value is None:return None
        if not isinstance(value,dict):raise ServiceError('Receiving export evidence is inconsistent.',409)
        forms={'proof':RECEIVING_PROOF_FIELDS,'line':RECEIVING_LINE_FIELDS,'identity':RECEIVING_IDENTITY_FIELDS,
               'provider':RECEIVING_PROVIDER_FIELDS,'evidence':frozenset(('code','proof'))}
        allowed=RECEIVING_RECORD_FIELDS.get(form,forms.get(form,RECEIVING_VIEW_FIELDS|
            {'lines','targets','confirmed_targets','catalog_resolutions','catalog_proof','provider','selected_quantities','excluded_quantities','receipt','client_label_profile'}))
        result={}
        for key,item in value.items():
            if key not in allowed:
                self.redacted+=1;continue
            if key in ('plan','result','receipt'):result[key]=self.receiving(item)
            elif key in ('inventory_proof','catalog_proof','proof'):result[key]=self.receiving(item,'proof')
            elif key=='evidence':result[key]=self.receiving(item,'evidence')
            elif key=='identity':result[key]=self.receiving(item,'identity')
            elif key=='provider':result[key]=self.receiving(item,'provider')
            elif key=='client_label_profile':
                if (not isinstance(item,dict) or set(item)!={'stock','layout','dpi'} or item['stock'] not in ('2x1','3x1','4x2')
                    or item['layout'] not in ('standard','fold','side') or type(item['dpi']) is not int or item['dpi'] not in (203,300)):
                    raise ServiceError('Receiving label profile needs owner review before export.',409)
                result[key]=dict(item)
            elif key=='catalog_resolutions' and item is None:result[key]=None
            elif key in ('lines','targets','confirmed_targets','catalog_resolutions'):
                if not isinstance(item,list) or len(item)>1000:raise ServiceError('Receiving rows need owner review before export.',409)
                result[key]=[self.receiving(row,'line') for row in item]
            elif key in ('selected_quantities','excluded_quantities'):
                if not isinstance(item,dict) or any(not isinstance(k,str) or not re.fullmatch('[a-f0-9]{64}',k) or type(v) is not int or v<0 for k,v in item.items()):
                    raise ServiceError('Receiving quantity evidence needs owner review before export.',409)
                result[key]=dict(item)
            elif key=='blocked_reasons':
                if not isinstance(item,list) or any(not isinstance(entry,str) or len(entry)>200 for entry in item):
                    raise ServiceError('Receiving outcome evidence needs owner review before export.',409)
                result[key]=list(item)
            elif key=='review_line_ids':
                if not isinstance(item,list) or not 1<=len(item)<=1000 or len(set(item))!=len(item):
                    raise ServiceError('Receiving row aliases need owner review before export.',409)
                try:result[key]=[str(uuid.UUID(entry)) for entry in item]
                except (ValueError,TypeError,AttributeError):raise ServiceError('Receiving row aliases are inconsistent.',409) from None
            elif isinstance(item,(dict,list,tuple)):
                raise ServiceError('Receiving scalar evidence is inconsistent. No complete export was generated.',409)
            elif key.endswith(('_hash','_sha256')) and item is not None and (not isinstance(item,str) or not re.fullmatch('[a-f0-9]{64}',item)):
                raise ServiceError('Receiving hash evidence is inconsistent. No complete export was generated.',409)
            else:result[key]=item
        return result

    def line(self, value, *, chained=True):
        content=json_line(value)
        if self.bytes_generated+len(content)>self.service.limits.max_stream_bytes:
            raise ServiceError('Export exceeded its byte limit. No complete export was generated.',413)
        self.bytes_generated+=len(content)
        if chained:self.chain=hashlib.sha256(self.chain+content).digest()
        return content

    def iter_bytes(self):
        try:
            self.check()
            yield self.line({'kind':'manifest','schema':EXPORT_SCHEMA,'version':EXPORT_VERSION,'export_id':str(self.id),
                'start_audit_id':self.start_audit_id,'store':self.actor['slug'],'customer_id':str(self.customer),
                'snapshot_at':self.snapshot_at,'database_schema_version':self.database_version,'record_counts':self.expected,
                'attestation':self.checked,'scope_limitations':SCOPE_LIMITATIONS,
                'hash_algorithm':'SHA256 chain: start with 32 zero bytes; SHA256(previous digest || each UTF-8 manifest/page line including LF). Footer is excluded.',
                'engineering_limits':{'page_rows':self.service.limits.page_rows,'max_seconds':self.service.limits.max_seconds,
                                      'max_record_bytes':self.service.limits.max_record_bytes,'max_stream_bytes':self.service.limits.max_stream_bytes,
                                      'max_page_bytes':self.service.limits.max_page_bytes,'cursor_fetch_rows':1,
                                      'browser_max_bytes':self.service.limits.browser_max_bytes,
                                      'recent_sign_in_seconds':self.service.limits.recent_sign_in_seconds}})
            for item in self.datasets:
                self.check()
                with self.db.cursor(name='privacy_'+uuid.uuid4().hex) as cursor:
                    cursor.itersize=1
                    cursor.execute(item.query,self.params)
                    values=[];page_bytes=0
                    while True:
                        if self.service.clock()-self.started>self.service.limits.max_seconds:
                            raise ServiceError('Export exceeded its processing limit. No complete export was generated.',413)
                        rows=cursor.fetchmany(1)
                        if not rows:break
                        for row in rows:
                            value=dict(row)
                            if item.name=='idempotency_records' and is_adjustment_resolution(value.get('result')):
                                if value.get('operation')!='ledger':
                                    raise ServiceError('Adjustment resolution export evidence is inconsistent.',409)
                                original=validate_adjustment_resolution(value['result'],tenant=self.actor['tenant_id'],
                                    customer_id=self.customer,key=value['key'],financial_hash=value['body_hash'])
                                # Never export an opaque encoding that bypasses
                                # defensive credential-key/customer cleaning.
                                # Retained hashes still identify the original,
                                # not this possibly redacted decoded projection.
                                value['result']={key:entry for key,entry in value['result'].items() if key!='original_body_b64'}
                                value['result']['original_payload']=original
                            if item.name=='audit':
                                details=value.get('details',{})
                                if not isinstance(details,dict):raise ServiceError('Customer audit evidence is inconsistent.',409)
                                self.redacted+=len(set(details)-AUDIT_DETAIL_FIELDS)
                                value['details']={key:entry for key,entry in details.items() if key in AUDIT_DETAIL_FIELDS}
                            value=self.clean(value)
                            if item.name in RECEIVING_RECORD_FIELDS:value=self.receiving(value,item.name)
                            record_bytes=len(json_line(value))
                            if record_bytes>self.service.limits.max_record_bytes:
                                raise ServiceError('A linked record exceeds the export limit. No complete export was generated.',413)
                            # Reserve ample space for the fixed page envelope.
                            # Fetching1 avoids materializing50 large JSON rows
                            # before applying this byte bound.
                            if values and (page_bytes+record_bytes>self.service.limits.max_page_bytes-1024
                                           or len(values)>=self.service.limits.page_rows):
                                self.counts[item.name]+=len(values);self.pages+=1;self.check()
                                yield self.line({'kind':'page','dataset':item.name,'page':self.pages,'records':values,'count':len(values)})
                                values=[];page_bytes=0
                            values.append(value)
                            page_bytes+=record_bytes
                    if values:
                        self.counts[item.name]+=len(values);self.pages+=1
                        self.check()
                        yield self.line({'kind':'page','dataset':item.name,'page':self.pages,'records':values,'count':len(values)})
            self.check()
            if self.counts!=self.expected:raise ServiceError('Export counts did not match the snapshot. No complete export was generated.',409)
            yield self.line({'kind':'complete','schema':EXPORT_SCHEMA,'version':EXPORT_VERSION,'export_id':str(self.id),
                'start_audit_id':self.start_audit_id,'record_counts':self.counts,'pages':self.pages,
                'content_chain_sha256':self.chain.hex(),'bytes_before_footer':self.bytes_generated,'redacted_fields':self.redacted},chained=False)
            self.footer_produced=True
        except GeneratorExit:
            self.failure_code='client_interrupted';raise
        except Exception as error:
            self.failure_code=('authorization_changed' if isinstance(error,ServiceError) and error.status in (401,403)
                               else 'engineering_limit' if isinstance(error,ServiceError) and error.status==413 else 'stream_failed')
            yield json_line({'kind':'error','export_id':str(self.id),'code':self.failure_code,
                             'error':'No complete export was generated. Refresh your owner session or contact support with this export ID.'})
        finally:
            self.close()

    def close(self):
        if self.closed:return
        self.closed=True
        cleanup_ok=True
        try:
            if self.context is not None:self.context.__exit__(None,None,None)
        except Exception:
            cleanup_ok=False
        finally:
            self.db=None;self.context=None;self.token=''
            self.service.active.release()
        if self.start_audit_id is not None:
            outcome='footer_produced' if self.footer_produced and cleanup_ok else 'interrupted'
            try:
                self.service.audit(self.actor,self.id,'customer-export-stream-ended',
                    {'customer_id':str(self.customer),'start_audit_id':self.start_audit_id,'outcome':outcome,
                     'failure_code':self.failure_code or (None if cleanup_ok else 'snapshot_cleanup_failed'),
                     'record_counts':dict(self.counts),'content_chain_sha256':self.chain.hex(),'redacted_fields':self.redacted})
            except Exception:
                # The browser must receive normal EOF and confirm the persisted
                # end audit before it can call any download complete.
                if self.footer_produced:raise ServiceError('Export audit did not finish. No completed download is authorized.',503) from None
