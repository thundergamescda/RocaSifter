"""Disabled post-sale Square credit accounting; never a checkout reservation.

Only server-owned worker callers supply provider resources and live lease context.
This module does not perform provider IO, install schemas or enable any store.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import uuid
from psycopg.types.json import Jsonb
from .security import ServiceError
from .database import audit
from .pos_credit_schema import readiness
from .settlement import _id, _money, RedemptionTerms, plan_return
from .credit_authority import require_credit_authority

FINANCIAL_FIELDS = frozenset(('environment','merchant_id','location_id','order_id','square_customer_id',
    'currency','discount_id','discount_catalog_version','discount_tax_basis','discount_uid','applied_cents',
    'allocations','source_order_id','return_order_id','returns'))
MAX_CENTS = 100_000_000


@dataclass(frozen=True)
class PosDecision:
    action: str
    code: str
    financial: dict | None = None
    amount_cents: int = 0


def _canonical(value):
    if isinstance(value, dict):
        return {key: _canonical(value[key]) for key in sorted(value)}
    if isinstance(value, (list, tuple)):
        return sorted((_canonical(item) for item in value), key=lambda item: json.dumps(item,sort_keys=True,separators=(',',':')))
    return value


def financial_fingerprint(financial):
    if not isinstance(financial, dict):
        raise ValueError('A financial fact object is required.')
    facts = {key: financial[key] for key in FINANCIAL_FIELDS if key in financial}
    return hashlib.sha256(json.dumps(_canonical(facts),sort_keys=True,separators=(',',':')).encode()).hexdigest()


def _time(value):
    try:
        stamp = value if isinstance(value, datetime) else datetime.fromisoformat(value.replace('Z','+00:00'))
        return stamp if stamp.tzinfo is not None else None
    except (ValueError, TypeError, AttributeError):
        return None


def plan_pos_order(policy, order, payments=(), catalog_discount=None):
    """Conservative supported finality matrix; monetary facts exclude observations."""
    if not isinstance(policy,dict) or policy.get('enabled') is not True:
        return PosDecision('ignore','pos_policy_disabled')
    if type(policy.get('discount_catalog_version')) is not int or policy['discount_catalog_version']<1:
        return PosDecision('review','invalid_policy_catalog_version')
    if not isinstance(order,dict) or not _id(order.get('id')):
        return PosDecision('review','invalid_order')
    if order.get('location_id') != policy.get('location_id'):
        return PosDecision('review','location_mismatch')
    if type(order.get('version')) is not int or order['version'] < 1:
        return PosDecision('review','invalid_order_version')
    if order.get('state') in ('OPEN','DRAFT'):
        return PosDecision('pending','order_not_terminal')
    if order.get('state') == 'CANCELED':
        return PosDecision('ignore','order_canceled')
    if order.get('state') != 'COMPLETED':
        return PosDecision('review','unknown_order_state')
    closed, effective = _time(order.get('closed_at')), _time(policy.get('effective_at'))
    if closed is None or effective is None:
        return PosDecision('review','sale_boundary_unproven')
    if closed < effective:
        return PosDecision('review','sale_before_policy_boundary')
    total = _money(order.get('total_money'),'USD')
    if total is None or total > MAX_CENTS or policy.get('currency') != 'USD':
        return PosDecision('review','invalid_order_currency_or_total')
    discounts = order.get('discounts')
    if not isinstance(discounts,list) or any(not isinstance(item,dict) for item in discounts):
        return PosDecision('review','invalid_discounts')
    matches = [item for item in discounts if item.get('catalog_object_id') == policy.get('discount_id')]
    if not matches:
        return PosDecision('ignore','no_tracked_discount')
    if len(matches) != 1:
        return PosDecision('review','tracked_discount_not_unique')
    discount = matches[0]; uid = discount.get('uid')
    if not _id(uid,60) or sum(item.get('uid') == uid for item in discounts) != 1:
        return PosDecision('review','invalid_discount_uid')
    amount = _money(discount.get('applied_money'),'USD')
    if amount is None or amount > MAX_CENTS:
        return PosDecision('review','invalid_applied_credit')
    if amount == 0:
        return PosDecision('ignore','completed_without_credit_use')
    version = discount.get('catalog_version')
    if (type(version) is not int or version != policy.get('discount_catalog_version')
            or discount.get('type') not in ('FIXED_AMOUNT','VARIABLE_AMOUNT')
            or discount.get('percentage') not in (None,'')):
        return PosDecision('review','discount_catalog_terms_mismatch')
    if catalog_discount is None:
        return PosDecision('pending','catalog_discount_unavailable')
    data = catalog_discount.get('discount_data') if isinstance(catalog_discount,dict) else None
    if (not isinstance(data,dict) or catalog_discount.get('id') != policy.get('discount_id')
            or type(catalog_discount.get('version')) is not int or catalog_discount.get('version') != version or catalog_discount.get('type') != 'DISCOUNT'
            or (catalog_discount.get('is_deleted') is not None and catalog_discount.get('is_deleted') is not False)
            or data.get('discount_type') != discount['type'] or data.get('percentage') not in (None,'')
            or data.get('modify_tax_basis') != policy.get('discount_tax_basis')
            or policy.get('discount_tax_basis') not in ('MODIFY_TAX_BASIS','DO_NOT_MODIFY_TAX_BASIS')
            or (data.get('discount_type') == 'FIXED_AMOUNT' and _money(data.get('amount_money'),'USD') is None)):
        return PosDecision('review','catalog_discount_unverified')
    lines = order.get('line_items')
    if not isinstance(lines,list) or not lines:
        return PosDecision('review','discount_allocation_unproven')
    allocations = []; seen = set()
    for line in lines:
        if not isinstance(line,dict) or not _id(line.get('uid'),60) or line['uid'] in seen:
            return PosDecision('review','invalid_line_identity')
        seen.add(line['uid']); links = line.get('applied_discounts',[])
        if not isinstance(links,list) or any(not isinstance(link,dict) for link in links):
            return PosDecision('review','discount_allocation_unproven')
        selected = [link for link in links if link.get('discount_uid') == uid]
        if len(selected) > 1:
            return PosDecision('review','discount_allocation_duplicated')
        for link in selected:
            value = _money(link.get('applied_money'),'USD')
            if value is None:
                return PosDecision('review','discount_allocation_unproven')
            if value:
                allocations.append({'line_item_uid':line['uid'],'discount_uid':uid,'amount_cents':value})
    if sum(item['amount_cents'] for item in allocations) != amount:
        return PosDecision('review','discount_allocation_mismatch')
    if total == 0:
        # Physical POS zero-payment completion/return evidence is a release gate.
        return PosDecision('review','unsupported_zero_total')
    tenders = order.get('tenders')
    if not isinstance(tenders,list) or not tenders or not isinstance(payments,(list,tuple)):
        return PosDecision('pending','payment_completion_unproven')
    by_id = {}
    for payment in payments:
        if not isinstance(payment,dict) or not _id(payment.get('id')) or payment['id'] in by_id:
            return PosDecision('review','payment_identity_unproven')
        by_id[payment['id']] = payment
    tender_ids = set(); payment_ids = set(); paid = 0; customers = set()
    if order.get('customer_id') is not None:
        if not _id(order.get('customer_id')):
            return PosDecision('review','customer_identity_invalid')
        customers.add(order['customer_id'])
    for tender in tenders:
        if not isinstance(tender,dict) or not _id(tender.get('id')) or tender['id'] in tender_ids:
            return PosDecision('review','tender_identity_unproven')
        tender_ids.add(tender['id']); value = _money(tender.get('amount_money'),'USD')
        if value is None or value <= 0:
            return PosDecision('review','tender_amount_unproven')
        if tender.get('type') == 'CARD':
            payment_id = tender.get('payment_id'); payment = by_id.get(payment_id)
            if not payment or payment_id in payment_ids:
                return PosDecision('pending','payment_completion_unproven')
            payment_ids.add(payment_id)
            if payment.get('status') in ('APPROVED','PENDING'):
                return PosDecision('pending','payment_not_completed')
            if payment.get('status') != 'COMPLETED':
                return PosDecision('review','payment_not_completed')
            refunded=payment.get('refunded_money')
            if refunded is not None and _money(refunded,'USD') != 0:
                return PosDecision('pending','payment_has_refund_requires_original_history')
            if (payment.get('order_id') != order['id'] or payment.get('location_id') != policy['location_id']
                    or _money(payment.get('amount_money'),'USD') != value):
                return PosDecision('review','payment_sale_mismatch')
            if payment.get('customer_id') is not None:
                if not _id(payment['customer_id']):
                    return PosDecision('review','customer_identity_invalid')
                customers.add(payment['customer_id'])
        elif tender.get('type') != 'CASH':
            return PosDecision('review','unsupported_tender')
        paid += value
    if len(customers) > 1:
        return PosDecision('review','payment_customer_mismatch')
    if paid != total:
        return PosDecision('pending','sale_not_fully_paid')
    financial = {key:policy[key] for key in ('environment','merchant_id','location_id','discount_id',
        'discount_catalog_version','discount_tax_basis','currency')}
    financial.update(order_id=order['id'],square_customer_id=next(iter(customers),None),
        discount_uid=uid,applied_cents=amount,allocations=_canonical(allocations))
    return PosDecision('ready','verified_pos_sale',financial,amount)


def _order_lock(db, tenant, environment, merchant, order_id):
    if environment not in ('sandbox','production') or not _id(merchant) or not _id(order_id):
        raise ServiceError('The trusted provider order scope is incomplete.',409)
    key = json.dumps([str(tenant),environment,merchant,order_id],separators=(',',':'))
    db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',('pos-order:'+key,))
    return db.execute('''SELECT * FROM ss_credit_order_owners WHERE tenant_id=%s
        AND environment=%s AND merchant_id=%s AND order_id=%s FOR UPDATE''',
        (tenant,environment,merchant,order_id)).fetchone()


def _insert_owner(db, tenant, environment, merchant, order_id, domain, owner_id, customer_id):
    db.execute('''INSERT INTO ss_credit_order_owners(tenant_id,environment,merchant_id,order_id,domain,owner_id,customer_id)
                  VALUES (%s,%s,%s,%s,%s,%s,%s)''',
               (tenant,environment,merchant,order_id,domain,owner_id,customer_id))


def _reserved_scope(db, tenant, reservation_id):
    row = db.execute('''SELECT r.id,r.order_id,r.customer_id,t.terms,t.terms_hash FROM ss_reservations r
        LEFT JOIN ss_reservation_terms t ON t.tenant_id=r.tenant_id AND t.reservation_id=r.id
        WHERE r.tenant_id=%s AND r.id=%s''',(tenant,reservation_id)).fetchone()
    if not row or not isinstance(row['terms'],dict):
        raise ServiceError('Legacy reservation scope needs owner review.',409)
    from .settlement import evidence_hash
    terms = row['terms']
    if (evidence_hash(terms) != row['terms_hash'] or terms.get('order_id') != row['order_id']
            or terms.get('environment') not in ('sandbox','production') or not _id(terms.get('merchant_id'))):
        raise ServiceError('Immutable reservation scope is inconsistent.',409)
    return row, terms


def fence_reserved(db, tenant, reservation_id):
    """Must precede every reserved financial customer lock; baseline no-op if absent."""
    if readiness(db) == 'uninstalled':
        return
    row, terms = _reserved_scope(db,tenant,reservation_id)
    owner = _order_lock(db,tenant,terms['environment'],terms['merchant_id'],row['order_id'])
    # Re-read the raw immutable scope after waiting for the order lock.
    again, current = _reserved_scope(db,tenant,reservation_id)
    if again['terms_hash'] != row['terms_hash'] or current != terms:
        raise ServiceError('Reservation scope changed while acquiring ownership.',409)
    if owner:
        if owner['domain'] != 'RESERVED' or str(owner['owner_id']) != str(reservation_id) or owner['customer_id'] != row['customer_id']:
            raise ServiceError('This Square order already belongs to another credit outcome.',409)
    else:
        _insert_owner(db,tenant,terms['environment'],terms['merchant_id'],row['order_id'],'RESERVED',reservation_id,row['customer_id'])


def reserve_order(db, tenant, binding, reservation_id, customer_id):
    """Bilateral new-reservation fence. Never validates or creates checkout terms."""
    if readiness(db) == 'uninstalled':
        return
    if not isinstance(binding,dict):
        raise ServiceError('A verified server checkout binding is required.',409)
    environment, merchant, order_id = binding.get('environment'), binding.get('merchant_id'), binding.get('order_id')
    owner = _order_lock(db,tenant,environment,merchant,order_id)
    legacy = db.execute('SELECT id FROM ss_reservations WHERE tenant_id=%s AND order_id=%s',(tenant,order_id)).fetchone()
    new_terms=False
    if legacy:
        if str(legacy['id']) != str(reservation_id):
            fence_reserved(db,tenant,legacy['id'])
            raise ServiceError('This order already has a reserved credit outcome.',409)
        snapshot=db.execute('SELECT 1 FROM ss_reservation_terms WHERE tenant_id=%s AND reservation_id=%s',(tenant,reservation_id)).fetchone()
        if snapshot:
            fence_reserved(db,tenant,reservation_id)
        else:
            # Trusted initial term writer: its deferred ownership constraint
            # requires the matching immutable terms to exist at commit.
            new_terms=True
    if owner and (owner['domain'] != 'RESERVED' or str(owner['owner_id']) != str(reservation_id) or str(owner['customer_id'])!=str(customer_id)):
        raise ServiceError('This order already has a terminal credit owner.',409)
    if not owner and (not legacy or new_terms):
        if not db.execute('SELECT id FROM ss_customers WHERE tenant_id=%s AND id=%s',(tenant,customer_id)).fetchone():
            raise ServiceError('Customer not found in this store.',404)
        _insert_owner(db,tenant,environment,merchant,order_id,'RESERVED',reservation_id,customer_id)


def _account_statuses(db, tenant, customer_ids):
    """Private batch for one caller-owned transaction; never caches across it."""
    result={ident:{'pos_credit_review_required':False,'credit_spendable_confirmed':True} for ident in customer_ids}
    if readiness(db) == 'uninstalled' or not customer_ids:
        return result
    rows = db.execute('''SELECT DISTINCT e.customer_id FROM ss_pos_credit_effects e WHERE e.tenant_id=%s AND e.customer_id=ANY(%s) AND
        ((e.outcome='BLOCKED' AND NOT EXISTS(SELECT 1 FROM ss_pos_credit_resolutions r WHERE r.tenant_id=e.tenant_id AND r.effect_id=e.id))
        OR EXISTS(SELECT 1 FROM ss_pos_credit_observations o WHERE o.tenant_id=e.tenant_id AND o.effect_id=e.id AND o.kind='CONFLICT'
           AND NOT EXISTS(SELECT 1 FROM ss_pos_credit_resolutions r WHERE r.tenant_id=e.tenant_id AND r.effect_id=e.id AND o.id=ANY(r.observed_conflicts))))
        ''',(tenant,list(customer_ids))).fetchall()
    for row in rows:
        result[row['customer_id']]={'pos_credit_review_required':True,'credit_spendable_confirmed':False}
    return result


def account_status(db, tenant, customer_id):
    return _account_statuses(db,tenant,[customer_id])[customer_id]


def _authority(db, tenant, authority, job):
    from .pos_credit_schema import require_worker_role
    require_worker_role(db)
    if not isinstance(authority,dict) or not isinstance(job,dict):
        raise ServiceError('A server provider authority and current worker lease are required.',409)
    connection = db.execute('SELECT * FROM ss_square_connections WHERE tenant_id=%s FOR SHARE',(tenant,)).fetchone()
    clock = db.execute('SELECT clock_timestamp() AS at').fetchone()['at']
    if (not connection or connection['revoked_at'] or connection.get('pending_notice_cursor') is not None
            or connection['expires_at'] <= clock or not _id(authority.get('application_id'))
            or connection.get('oauth_application_id') != authority['application_id']
            or connection['environment'] != authority.get('environment')
            or connection['merchant_id'] != authority.get('merchant_id')
            or str(connection.get('authorization_generation')) != str(authority.get('authorization_generation'))):
        raise ServiceError('Current Square authority changed; reconciliation is paused.',409)
    lease = db.execute('''SELECT * FROM ss_square_jobs WHERE event_id=%s AND tenant_id=%s
        AND lease_token=%s AND state='processing' FOR UPDATE''',(job.get('event_id'),tenant,job.get('lease_token'))).fetchone()
    if not lease or not lease['lease_until'] or lease['lease_until'] <= clock:
        raise ServiceError('The reconciliation lease is no longer current.',409)
    return connection


def _observation(db, tenant, scope, kind, code, *, effect=None, customer=None, financial=None, order=None, authority=None, job=None):
    facts = {key:value for key,value in {
        'order_version':order.get('version') if isinstance(order,dict) else None,
        'application_id':authority.get('application_id') if isinstance(authority,dict) else None,
        'generation':str(authority.get('authorization_generation')) if isinstance(authority,dict) else None,
        'event_id':job.get('event_id') if isinstance(job,dict) else None}.items() if value is not None}
    db.execute('''INSERT INTO ss_pos_credit_observations(tenant_id,id,effect_id,customer_id,environment,merchant_id,order_id,kind,code,financial_hash,facts)
                  VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)''',
               (tenant,uuid.uuid4(),effect,customer,scope['environment'],scope['merchant_id'],scope['order_id'],kind,code,
                financial_fingerprint(financial) if financial else None,Jsonb(facts)))


def _result(effect, *, duplicate=False, code=None, needs_review=False):
    return {'state':effect['outcome'].lower(),'code':code or effect['code'],'duplicate':duplicate,
            'posted_cents':effect['posted_cents'],'effect_id':str(effect['id']),
            'customer_id':str(effect['customer_id']) if effect['customer_id'] else None,
            'needs_review':bool(needs_review or effect['outcome']=='BLOCKED')}


class PostSaleCredit:
    def __init__(self,database,*,enabled=False):
        if type(enabled) is not bool:
            raise ValueError('POS activation must be an explicit boolean.')
        self.database,self.enabled=database,enabled

    def reconcile_order(self,tenant_id,order,*,payments=(),catalog_discount=None,authority=None,job=None):
        if not self.enabled:
            return {'state':'disabled','code':'pos_processing_disabled','posted_cents':0}
        if not isinstance(order,dict) or not _id(order.get('id')):
            raise ServiceError('A retrieved original order is required.',409)
        with self.database.transaction() as db:
            if readiness(db) == 'uninstalled':
                return {'state':'review','code':'pos_schema_not_installed','posted_cents':0}
            if not isinstance(authority,dict):
                raise ServiceError('Server provider authority is required.',409)
            owner = _order_lock(db,tenant_id,authority.get('environment'),authority.get('merchant_id'),order['id'])
            _authority(db,tenant_id,authority,job)
            scope={'environment':authority['environment'],'merchant_id':authority['merchant_id'],'order_id':order['id']}
            legacy=db.execute('SELECT id FROM ss_reservations WHERE tenant_id=%s AND order_id=%s',(tenant_id,order['id'])).fetchone()
            if legacy:
                fence_reserved(db,tenant_id,legacy['id'])
                return {'state':'reserved','code':'reserved_domain_owns_order','posted_cents':0}
            if owner and owner['domain'] == 'RESERVED':
                return {'state':'reserved','code':'reserved_domain_owns_order','posted_cents':0}
            prior=db.execute('''SELECT * FROM ss_pos_credit_effects WHERE tenant_id=%s AND environment=%s AND merchant_id=%s AND order_id=%s''',
                (tenant_id,scope['environment'],scope['merchant_id'],scope['order_id'])).fetchone()
            if owner and (not prior or str(owner['owner_id']) != str(prior['id'])):
                raise ServiceError('The durable POS ownership record is inconsistent.',409)
            control=db.execute('SELECT active_version FROM ss_pos_credit_controls WHERE tenant_id=%s FOR SHARE',(tenant_id,)).fetchone()
            selected=prior['policy_version'] if prior else control['active_version'] if control else None
            policy=db.execute('SELECT * FROM ss_pos_credit_policies WHERE tenant_id=%s AND version=%s FOR SHARE',
                              (tenant_id,selected)).fetchone() if selected else None
            if policy:
                policy=dict(policy)
                approver=db.execute('SELECT role,enabled FROM ss_staff WHERE tenant_id=%s AND id=%s FOR SHARE',
                                    (tenant_id,policy['approved_by'])).fetchone()
                if not approver or approver['role'] != 'owner' or not approver['enabled']:
                    policy=None
            if not policy or policy['environment'] != scope['environment'] or policy['merchant_id'] != scope['merchant_id']:
                return {'state':'review','code':'pos_policy_unverified','posted_cents':0}
            # An immutable existing effect is recovered under its original policy;
            # current application/generation is validated, never a new money key.
            if prior:
                policy['enabled']=True
            decision=plan_pos_order(policy,order,payments,catalog_discount)
            if decision.action != 'ready':
                kind='PENDING' if decision.action == 'pending' else 'REVIEW'
                terminal_ignored=bool(prior) and decision.action=='ignore' and (
                    (order.get('state')=='COMPLETED' and decision.code in ('no_tracked_discount','completed_without_credit_use'))
                    or (order.get('state')=='CANCELED' and decision.code=='order_canceled'))
                conflict=bool(prior) and (decision.action=='review' or terminal_ignored)
                if conflict:
                    kind='CONFLICT'
                _observation(db,tenant_id,scope,kind,decision.code,effect=prior['id'] if prior else None,
                    customer=prior['customer_id'] if prior else None,order=order,authority=authority,job=job)
                _authority(db,tenant_id,authority,job)
                return {'state':'review' if conflict else 'ignored' if decision.action=='ignore' else decision.action,
                        'code':decision.code,'posted_cents':0,'needs_review':bool(conflict or decision.action=='review')}
            hashed=financial_fingerprint(decision.financial)
            if prior:
                same=hashed == prior['financial_hash']
                _observation(db,tenant_id,scope,'DUPLICATE' if same else 'CONFLICT',
                    'same_financial_effect' if same else 'terminal_financial_conflict',
                    effect=prior['id'],customer=prior['customer_id'],financial=decision.financial,order=order,authority=authority,job=job)
                _authority(db,tenant_id,authority,job)
                return _result(prior,duplicate=same,code=None if same else 'terminal_financial_conflict',needs_review=not same)
            customer=db.execute('SELECT * FROM ss_customers WHERE tenant_id=%s AND square_customer_id=%s FOR UPDATE',
                (tenant_id,decision.financial['square_customer_id'])).fetchone() if decision.financial['square_customer_id'] else None
            effect_id=uuid.uuid4();entry=None;allocations=[];code='customer_mapping_unverified';posted=0
            if customer:
                status=account_status(db,tenant_id,customer['id'])
                if status['pos_credit_review_required']:
                    code='account_has_unresolved_pos_conflict'
                else:
                    from .credit_lots import choose_pos_allocations
                    try:
                        allocations=choose_pos_allocations(db,tenant_id,customer['id'],decision.amount_cents,decision.financial)
                        code='verified_pos_credit_applied';posted=decision.amount_cents
                    except ServiceError:
                        code='eligible_credit_insufficient_or_unreviewed'
            _insert_owner(db,tenant_id,scope['environment'],scope['merchant_id'],scope['order_id'],'POS',effect_id,customer['id'] if customer else None)
            if posted:
                entry=uuid.uuid4();balance=customer['balance_cents']-posted
                db.execute('UPDATE ss_customers SET balance_cents=%s,version=version+1 WHERE tenant_id=%s AND id=%s',
                           (balance,tenant_id,customer['id']))
                db.execute('''INSERT INTO ss_credit_entries(id,tenant_id,customer_id,amount_cents,balance_after_cents,kind,source_key,reference,reason)
                    VALUES (%s,%s,%s,%s,%s,'pos_discount_redeem',%s,%s,'Verified ordinary Square POS credit use')''',
                    (entry,tenant_id,customer['id'],-posted,balance,'pos:'+str(effect_id),order['id']))
            outcome='APPLIED' if posted else 'BLOCKED'
            db.execute('''INSERT INTO ss_pos_credit_effects(tenant_id,id,environment,merchant_id,order_id,customer_id,square_customer_id,
                financial_hash,financial,outcome,code,observed_cents,posted_cents,entry_id,policy_version)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)''',
                (tenant_id,effect_id,scope['environment'],scope['merchant_id'],scope['order_id'],
                 customer['id'] if customer else None,decision.financial['square_customer_id'],hashed,Jsonb(decision.financial),
                 outcome,code,decision.amount_cents,posted,entry,policy['version']))
            if posted:
                from .credit_lots import consume_pos_lots
                consume_pos_lots(db,tenant_id,customer['id'],effect_id,entry,allocations)
            _observation(db,tenant_id,scope,outcome,code,effect=effect_id,customer=customer['id'] if customer else None,
                financial=decision.financial,order=order,authority=authority,job=job)
            audit(db,tenant_id,None,'pos-credit-'+outcome.lower(),effect_id,
                  {'customer_id':str(customer['id']) if customer else None,'entry_id':str(entry) if entry else None,
                   'amount_cents':posted,'code':code,'proof_hash':hashed})
            _authority(db,tenant_id,authority,job)
            return _result({'id':effect_id,'outcome':outcome,'code':code,'posted_cents':posted,'customer_id':customer['id'] if customer else None})

    def reconcile_return(self,tenant_id,source_order_id,return_order,payment_refunds,*,payments=(),authority=None,job=None):
        if not self.enabled:
            return {'state':'disabled','code':'pos_processing_disabled','posted_cents':0}
        with self.database.transaction() as db:
            if readiness(db) == 'uninstalled':
                return {'state':'review','code':'pos_schema_not_installed','posted_cents':0}
            if not isinstance(authority,dict):
                raise ServiceError('Server provider authority is required.',409)
            owner=_order_lock(db,tenant_id,authority.get('environment'),authority.get('merchant_id'),source_order_id)
            _authority(db,tenant_id,authority,job)
            effect=db.execute('''SELECT * FROM ss_pos_credit_effects WHERE tenant_id=%s AND environment=%s AND merchant_id=%s AND order_id=%s''',
                (tenant_id,authority['environment'],authority['merchant_id'],source_order_id)).fetchone()
            if not effect:
                return {'state':'pending','code':'pos_original_not_reconciled','posted_cents':0}
            if not owner or owner['domain'] != 'POS' or owner['owner_id'] != effect['id']:
                raise ServiceError('The original POS owner is inconsistent.',409)
            if effect['customer_id']:
                customer=db.execute('SELECT * FROM ss_customers WHERE tenant_id=%s AND id=%s FOR UPDATE',
                                    (tenant_id,effect['customer_id'])).fetchone()
                if not customer or customer['square_customer_id'] != effect['square_customer_id']:
                    raise ServiceError('The original customer mapping changed.',409)
            scope={'environment':effect['environment'],'merchant_id':effect['merchant_id'],'order_id':source_order_id}
            financial=effect['financial']
            if effect['outcome'] != 'APPLIED':
                _observation(db,tenant_id,scope,'RETURN','zero_debit_source_no_credit',effect=effect['id'],
                    customer=effect['customer_id'],order=return_order,authority=authority,job=job)
                _authority(db,tenant_id,authority,job)
                return {'state':'blocked','code':'zero_debit_source_no_credit','posted_cents':0}
            terms=RedemptionTerms(source_order_id,effect['square_customer_id'],financial['location_id'],financial['discount_id'],
                financial['discount_uid'],effect['posted_cents'],'original-pos-receipt','USD')
            # The pure reserved return planner validates itemized source-linked
            # discounts/refund completion only; it does not create a reservation.
            decision=plan_return(terms,return_order,payment_refunds)
            returned=return_order.get('returns',[]) if isinstance(return_order,dict) else []
            relevant=[item for item in returned if isinstance(item,dict) and item.get('source_order_id')==source_order_id]
            identities=[];return_facts=[]
            for item in relevant:
                for discount in item.get('return_discounts',[]):
                    if discount.get('source_discount_uid') == financial['discount_uid']:
                        identities.append([item.get('uid'),discount.get('uid'),financial['discount_uid']])
                        return_facts.append({'uid':item.get('uid'),'discount_uid':discount.get('uid'),
                            'source_discount_uid':financial['discount_uid'],'amount_cents':_money(discount.get('applied_money'),'USD'),
                            'lines':sorted(line.get('source_line_item_uid','') for line in item.get('return_line_items',[]))})
            by_payment={item.get('id'):item for item in payments if isinstance(item,dict)}
            known_lines={item['line_item_uid'] for item in financial['allocations']}
            source_lines_ok=bool(relevant) and all(line.get('source_line_item_uid') in known_lines
                for item in relevant for line in item.get('return_line_items',[]))
            chain_ok=bool(payment_refunds) and all(isinstance(refund,dict)
                and refund.get('order_id')==return_order.get('id') and refund.get('payment_id') in by_payment
                and by_payment[refund['payment_id']].get('order_id')==source_order_id
                and by_payment[refund['payment_id']].get('location_id')==financial['location_id']
                and by_payment[refund['payment_id']].get('customer_id') in (None,effect['square_customer_id'])
                for refund in payment_refunds)
            if decision.action != 'restore' or not chain_ok or not identities or not source_lines_ok:
                code=decision.code if decision.action != 'restore' else 'refund_sale_chain_unproven'
                _observation(db,tenant_id,scope,'PENDING' if decision.action=='pending' else 'CONFLICT',code,
                    effect=effect['id'],customer=effect['customer_id'],order=return_order,authority=authority,job=job)
                _authority(db,tenant_id,authority,job)
                return {'state':'pending' if decision.action=='pending' else 'review','code':code,'posted_cents':0}
            return_id=return_order['id']
            key=hashlib.sha256(json.dumps(_canonical(identities),separators=(',',':')).encode()).hexdigest()
            rf={'environment':effect['environment'],'merchant_id':effect['merchant_id'],'location_id':financial['location_id'],
                'source_order_id':source_order_id,'return_order_id':return_id,'square_customer_id':effect['square_customer_id'],
                'discount_id':financial['discount_id'],'discount_uid':financial['discount_uid'],'currency':'USD','returns':return_facts}
            hashed=financial_fingerprint(rf)
            existing=db.execute('''SELECT * FROM ss_pos_credit_returns WHERE tenant_id=%s AND effect_id=%s AND return_order_id=%s AND return_key=%s''',
                                (tenant_id,effect['id'],return_id,key)).fetchone()
            if existing:
                same=existing['financial_hash']==hashed
                _observation(db,tenant_id,scope,'DUPLICATE' if same else 'CONFLICT',
                    'same_return_effect' if same else 'terminal_return_conflict',effect=effect['id'],customer=effect['customer_id'],
                    order=return_order,authority=authority,job=job)
                _authority(db,tenant_id,authority,job)
                return {'state':'restored' if same else 'review','code':'already_restored' if same else 'terminal_return_conflict',
                        'duplicate':same,'posted_cents':0,'restored_cents':existing['restored_cents'] if same else 0}
            # Same containing return order with a changed allocation identity
            # cannot evade conflict by generating a fresh key.
            previous=db.execute('SELECT 1 FROM ss_pos_credit_returns WHERE tenant_id=%s AND effect_id=%s AND return_order_id=%s',
                                (tenant_id,effect['id'],return_id)).fetchone()
            total=int(db.execute('SELECT COALESCE(SUM(restored_cents),0) AS amount FROM ss_pos_credit_returns WHERE tenant_id=%s AND effect_id=%s',
                                 (tenant_id,effect['id'])).fetchone()['amount'])
            if previous or total+decision.amount_cents>effect['posted_cents']:
                _observation(db,tenant_id,scope,'CONFLICT','return_exceeds_or_changes_source',effect=effect['id'],
                    customer=effect['customer_id'],order=return_order,authority=authority,job=job)
                _authority(db,tenant_id,authority,job)
                return {'state':'review','code':'return_exceeds_or_changes_source','posted_cents':0}
            entry=uuid.uuid4();balance=customer['balance_cents']+decision.amount_cents
            db.execute('UPDATE ss_customers SET balance_cents=%s,version=version+1 WHERE tenant_id=%s AND id=%s',(balance,tenant_id,customer['id']))
            db.execute('''INSERT INTO ss_credit_entries(id,tenant_id,customer_id,amount_cents,balance_after_cents,kind,source_key,reference,reason)
                VALUES (%s,%s,%s,%s,%s,'pos_discount_return',%s,%s,'Verified source-linked POS credit return')''',
                (entry,tenant_id,customer['id'],decision.amount_cents,balance,'pos-return:'+str(effect['id'])+':'+return_id+':'+key,source_order_id))
            from .credit_lots import restore_pos_lots
            restore_pos_lots(db,tenant_id,customer['id'],effect['id'],entry,decision.amount_cents)
            db.execute('''INSERT INTO ss_pos_credit_returns(tenant_id,id,effect_id,customer_id,return_order_id,return_key,financial_hash,financial,restored_cents,entry_id)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)''',
                (tenant_id,uuid.uuid4(),effect['id'],customer['id'],return_id,key,hashed,Jsonb(rf),decision.amount_cents,entry))
            _observation(db,tenant_id,scope,'RETURN','verified_pos_return',effect=effect['id'],customer=customer['id'],
                order=return_order,authority=authority,job=job)
            audit(db,tenant_id,None,'pos-credit-restored',effect['id'],{'customer_id':str(customer['id']),
                'entry_id':str(entry),'amount_cents':decision.amount_cents,'proof_hash':hashed})
            _authority(db,tenant_id,authority,job)
            return {'state':'restored','code':'verified_pos_return','posted_cents':0,'restored_cents':decision.amount_cents,'duplicate':False}

    def resolve(self,actor,effect_id,data):
        if actor.get('role') != 'owner':
            raise ServiceError('Only the current owner can resolve this review gate.',403)
        reason=str(data.get('reason','')).strip();reference=str(data.get('reference','')).strip()
        if not 3<=len(reason)<=1000 or not 1<=len(reference)<=200:
            raise ServiceError('A resolution reason and reference are required.')
        from .ledger import Ledger
        ledger=Ledger(self.database);tenant=actor['tenant_id']
        with self.database.transaction() as db:
            if readiness(db) != 'installed':
                raise ServiceError('POS review is not installed.',409)
            from .pos_credit_schema import require_worker_role
            require_worker_role(db)
            hashed,old=ledger._begin_request(db,tenant,data.get('request_key'),{'effect':str(effect_id),'reason':reason,'reference':reference})
            effect=db.execute('SELECT * FROM ss_pos_credit_effects WHERE tenant_id=%s AND id=%s',(tenant,effect_id)).fetchone()
            if not effect or not effect['customer_id']:
                raise ServiceError('An exactly attributed POS effect is required.',409)
            _order_lock(db,tenant,effect['environment'],effect['merchant_id'],effect['order_id'])
            require_credit_authority(db,actor,fresh_mfa=old is None)
            if old is not None:
                return old
            db.execute('SELECT id FROM ss_customers WHERE tenant_id=%s AND id=%s FOR UPDATE',(tenant,effect['customer_id'])).fetchone()
            conflicts=db.execute("SELECT id FROM ss_pos_credit_observations WHERE tenant_id=%s AND effect_id=%s AND kind='CONFLICT' ORDER BY id LIMIT 1001",
                                 (tenant,effect['id'])).fetchall()
            if len(conflicts)>1000:
                raise ServiceError('This account needs a separately bounded reconciliation review.',409)
            db.execute('''INSERT INTO ss_pos_credit_resolutions(tenant_id,id,effect_id,customer_id,staff_id,reason,reference,observed_conflicts)
                          VALUES (%s,%s,%s,%s,%s,%s,%s,%s)''',(tenant,uuid.uuid4(),effect['id'],effect['customer_id'],actor['staff_id'],reason,reference,[row['id'] for row in conflicts]))
            audit(db,tenant,actor['staff_id'],'pos-credit-review-resolved',effect['id'],{'customer_id':str(effect['customer_id']),'code':'owner_review_only'})
            require_credit_authority(db,actor)
            return ledger._finish(db,tenant,data['request_key'],hashed,{'effect_id':str(effect['id']),'review_resolved':True,'financial_outcome':effect['outcome'],'posted_cents':effect['posted_cents']})
