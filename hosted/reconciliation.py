"""Guarded, leased Square reconciliation worker. Disabled unless explicitly enabled.

Jobs contain resource IDs only. The worker retrieves current provider resources
through the tenant's server OAuth connection and invokes the transactional ledger
domain. It never performs a Square write or releases credit on a timeout.
"""
import argparse
import os
import time
import uuid
from .database import Database
from .security import ServiceError
from .settlement import Settlement, record_exception, _id, _decode_snapshot, plan_order
from .square import Square


class ResourceError(Exception):
    def __init__(self, code, *, transient=False):
        self.code, self.transient = code, transient
        super().__init__(code)


class LeaseLost(Exception):
    pass


class AuthorizationPending(Exception):
    pass


class Reconciler:
    def __init__(self, database, square, *, enabled=False, pos_enabled=False, discovery_enabled=False, lease_seconds=90, max_attempts=8):
        if type(enabled) is not bool or type(pos_enabled) is not bool or type(discovery_enabled) is not bool or type(lease_seconds) is not int or not 30 <= lease_seconds <= 600 or type(max_attempts) is not int or not 1 <= max_attempts <= 20:
            raise ValueError('Invalid reconciliation worker settings.')
        self.database, self.square, self.enabled = database, square, enabled
        self.lease_seconds, self.max_attempts = lease_seconds, max_attempts
        self.settlement = Settlement(database)
        self.pos_enabled = enabled and pos_enabled
        self.discovery_enabled = discovery_enabled

    def run_once(self, *, tenant_id=None):
        if not self.enabled:
            return {'status': 'disabled', 'processed': False}
        if not self.square.configured():
            return {'status': 'not_configured', 'processed': False}
        if tenant_id is not None:
            try:tenant_id = uuid.UUID(str(tenant_id))
            except (ValueError, TypeError):raise ValueError('Tenant filter must be a UUID.') from None
        job = self._claim(tenant_id)
        if not job:
            return {'status': 'idle', 'processed': False}
        try:
            if (job['event_type'] in ('resource.order.refresh', 'resource.refund.refresh')
                    and not (self.enabled and self.pos_enabled and self.discovery_enabled)):
                return self._pause_discovery(job)
            if job['attempts'] > self.max_attempts:
                return self._finish(job, 'exception', 'retry_budget_exhausted')
            result = self._process(job)
            if result.get('needs_review'):
                return self._finish(job, 'exception', result.get('code', 'ledger_review_required'))
            if result.get('action') == 'pending' or result.get('state') == 'pending':
                return self._retry(job, result.get('code', 'resource_pending'))
            return self._finish(job, 'done', result.get('code', 'reconciled'))
        except AuthorizationPending:
            return self._finish(job, 'pending', 'authorization_pending')
        except LeaseLost:
            return {'status': 'lease_lost', 'processed': True, 'event_id': job['event_id']}
        except ResourceError as error:
            return self._retry(job, error.code) if error.transient else self._finish(job, 'exception', error.code)
        except ServiceError as error:
            if job['event_type'] in ('resource.order.refresh','resource.refund.refresh'):
                from .pos_discovery import DiscoveryPaused,DiscoveryError
                if isinstance(error,DiscoveryPaused):
                    return self._pause_discovery(job)
                if isinstance(error,DiscoveryError):
                    return self._finish(job,'exception',error.code)
            if error.status in (429, 500, 502, 503, 504):
                return self._retry(job, 'provider_or_service_unavailable')
            return self._finish(job, 'exception', 'authorization_or_ledger_review_required')
        except Exception:
            # No raw exception message/SQL parameters/resource bodies in logs.
            return self._retry(job, 'unexpected_reconciliation_failure')

    def _claim(self, tenant_id):
        token = uuid.uuid4()
        tenant_clause = ' AND tenant_id=%s' if tenant_id is not None else ''
        parameters = ([tenant_id] if tenant_id is not None else []) + [token, self.lease_seconds]
        with self.database.transaction() as db:
            row=db.execute('''WITH chosen AS (
                    SELECT event_id FROM ss_square_jobs WHERE available_at<=now()
                    AND NOT EXISTS(SELECT 1 FROM ss_square_connections c WHERE c.tenant_id=ss_square_jobs.tenant_id AND c.pending_notice_cursor IS NOT NULL)
                    AND (state='pending' OR (state='processing' AND (lease_until IS NULL OR lease_until<now())))''' + tenant_clause + '''
                    ORDER BY available_at,created_at,event_id FOR UPDATE SKIP LOCKED LIMIT 1)
                    UPDATE ss_square_jobs j SET state='processing',attempts=j.attempts+1,
                    lease_token=%s,lease_until=now()+(%s * interval '1 second'),finished_at=NULL
                    FROM chosen WHERE j.event_id=chosen.event_id RETURNING j.*''', parameters).fetchone()
            if row:
                connection=db.execute('SELECT authorization_generation FROM ss_square_connections WHERE tenant_id=%s FOR SHARE',
                                      (row['tenant_id'],)).fetchone()
                row=dict(row)
                row['_authorization_generation']=str(connection['authorization_generation']) if connection else None
            return row

    def _authorization_hold(self,db,job):
        row=db.execute('SELECT authorization_generation,pending_notice_cursor FROM ss_square_connections WHERE tenant_id=%s FOR SHARE',
                       (job['tenant_id'],)).fetchone()
        if row and row.get('pending_notice_cursor') is not None:return True
        generation=str(row['authorization_generation']) if row else None
        return '_authorization_generation' in job and generation!=job['_authorization_generation']

    def _heartbeat(self, job):
        with self.database.transaction() as db:
            row = db.execute('''UPDATE ss_square_jobs SET lease_until=now()+(%s * interval '1 second')
                                WHERE event_id=%s AND tenant_id=%s AND lease_token=%s AND state='processing'
                                RETURNING event_id''',
                             (self.lease_seconds, job['event_id'], job['tenant_id'], job['lease_token'])).fetchone()
            if row and self._authorization_hold(db,job):raise AuthorizationPending()
        if not row:
            raise LeaseLost()

    def _get(self, job, kind, resource_id):
        if not _id(resource_id) or resource_id in ('.', '..'):
            raise ResourceError('resource_reference_invalid')
        self._heartbeat(job)
        result = self.square.retrieve(job['tenant_id'], kind, resource_id)
        self._heartbeat(job)
        key = {'orders': 'order', 'payments': 'payment', 'refunds': 'refund'}[kind]
        resource = result.get(key) if isinstance(result, dict) else None
        if not isinstance(resource, dict) or resource.get('id') != resource_id:
            raise ResourceError('retrieved_resource_mismatch')
        return resource

    def _pause_discovery(self,job):
        # No provider call, monetary change or retry-budget consumption while OFF.
        with self.database.transaction() as db:
            row=db.execute("""UPDATE ss_square_jobs SET state='pending',
                attempts=GREATEST(attempts-1,0),lease_token=NULL,lease_until=NULL,finished_at=NULL,
                available_at=clock_timestamp()+interval '60 seconds',last_error_code='discovery_disabled'
                WHERE tenant_id=%s AND event_id=%s AND lease_token=%s AND state='processing'
                AND event_type IN ('resource.order.refresh','resource.refund.refresh') RETURNING event_id""",
                (job['tenant_id'],job['event_id'],job['lease_token'])).fetchone()
        return {'status':'pending' if row else 'lease_lost','processed':True,
                'event_id':job['event_id'],'code':'discovery_disabled'}

    def _process(self, job):
        event = job['event_type']
        if event in ('resource.order.refresh','resource.refund.refresh'):
            from .pos_discovery import Discovery
            discovery=Discovery(self.database,self.square,flag_reader=lambda:(
                self.discovery_enabled,self.enabled,self.pos_enabled))
            return discovery.dispatch(job,self)
        if event in ('order.created', 'order.updated'):
            return self._order(job, self._get(job, 'orders', job['resource_id']))
        if event in ('payment.created', 'payment.updated'):
            payment = self._get(job, 'payments', job['resource_id'])
            if not payment.get('order_id'):
                return {'state': 'ignored', 'code': 'payment_without_order'}
            return self._order(job, self._get(job, 'orders', payment['order_id']))
        if event in ('refund.created', 'refund.updated'):
            return self._refund(job)
        raise ResourceError('unsupported_reconciliation_event')

    def _order(self, job, order):
        if self.pos_enabled:
            with self.database.transaction() as db:
                reserved=db.execute('SELECT id FROM ss_reservations WHERE tenant_id=%s AND order_id=%s',
                                    (job['tenant_id'],order['id'])).fetchone()
            if not reserved:
                return self._pos_order(job,order)
        catalog=None;catalog_error=None;terms=None
        with self.database.transaction() as db:
            reservation = db.execute('SELECT id FROM ss_reservations WHERE tenant_id=%s AND order_id=%s',
                                     (job['tenant_id'], order['id'])).fetchone()
            if not reservation:
                store = db.execute('SELECT discount_id FROM ss_tenants WHERE id=%s', (job['tenant_id'],)).fetchone()
                discounts = order.get('discounts', [])
                if (order.get('state') == 'COMPLETED' and store and store['discount_id'] and isinstance(discounts, list) and
                        any(isinstance(item, dict) and item.get('catalog_object_id') == store['discount_id'] for item in discounts)):
                    raise ResourceError('unreserved_credit_discount')
                return {'state': 'ignored', 'code': 'order_has_no_credit_reservation'}
            snapshot=db.execute('SELECT * FROM ss_reservation_terms WHERE tenant_id=%s AND reservation_id=%s',
                                (job['tenant_id'],reservation['id'])).fetchone()
            try:terms,_=_decode_snapshot(snapshot)
            except ServiceError:pass # The atomic adapter persists the specific review condition.
        if terms is not None and plan_order(terms,order).code=='catalog_discount_unverified':
            self._heartbeat(job)
            try:
                response=self.square.retrieve(job['tenant_id'],'catalog',terms.discount_id,
                                              catalog_version=terms.discount_catalog_version)
                catalog=response.get('object',{}) if isinstance(response,dict) else {}
                if not isinstance(catalog,dict):catalog={}
            except ServiceError:
                # A timeout/permission error is not evidence to spend or release.
                # Keep the reservation in durable review; never fall back to the
                # latest catalog version or an assumed default tax basis.
                catalog_error='catalog_discount_unavailable'
        self._heartbeat(job)
        return self.settlement.reconcile_order(job['tenant_id'], reservation['id'], order,
                                               catalog_discount=catalog,catalog_error=catalog_error)

    def _pos_authority(self,job):
        application=self.square.config.get('SQUARE_APPLICATION_ID')
        with self.database.transaction() as db:
            row=db.execute('SELECT merchant_id,environment,authorization_generation FROM ss_square_connections WHERE tenant_id=%s',
                           (job['tenant_id'],)).fetchone()
        if not row:raise ResourceError('pos_connection_missing')
        return {'application_id':application,'environment':self.square.environment,'merchant_id':row['merchant_id'],
                'authorization_generation':job.get('_authorization_generation')}

    def _pos_order(self,job,order):
        from .pos_credit import PostSaleCredit
        from .pos_credit_schema import readiness
        authority=self._pos_authority(job);catalog=None;payments=[];discount_id=None;fetch_resources=False
        with self.database.transaction() as db:
            installed=readiness(db)=='installed'
            if installed:
                prior=db.execute('''SELECT financial FROM ss_pos_credit_effects WHERE tenant_id=%s AND environment=%s
                    AND merchant_id=%s AND order_id=%s''',(job['tenant_id'],authority['environment'],authority['merchant_id'],order['id'])).fetchone()
                policy=db.execute('''SELECT p.discount_id,p.enabled FROM ss_pos_credit_controls c JOIN ss_pos_credit_policies p
                    ON p.tenant_id=c.tenant_id AND p.version=c.active_version WHERE c.tenant_id=%s''',(job['tenant_id'],)).fetchone()
                discount_id=prior['financial']['discount_id'] if prior else policy['discount_id'] if policy else None
                fetch_resources=bool(prior or (policy and policy['enabled']))
        if installed and fetch_resources:
            ids=set()
            for tender in order.get('tenders',[]) if isinstance(order.get('tenders'),list) else []:
                ident=tender.get('payment_id') if isinstance(tender,dict) and tender.get('type')=='CARD' else None
                if _id(ident) and ident not in ids:
                    ids.add(ident);payments.append(self._get(job,'payments',ident))
            discounts=order.get('discounts',[])
            matches=[item for item in discounts if isinstance(item,dict) and item.get('catalog_object_id')==discount_id] if isinstance(discounts,list) else []
            if len(matches)==1 and type(matches[0].get('catalog_version')) is int and 0<matches[0]['catalog_version']<2**63:
                self._heartbeat(job)
                try:
                    value=self.square.retrieve(job['tenant_id'],'catalog',discount_id,catalog_version=matches[0]['catalog_version'])
                    catalog=value.get('object') if isinstance(value,dict) else None
                except ServiceError:
                    catalog=None
                self._heartbeat(job)
        result=PostSaleCredit(self.database,enabled=True).reconcile_order(job['tenant_id'],order,payments=payments,
            catalog_discount=catalog,authority=authority,job=job)
        return result|{'needs_review':bool(result.get('needs_review')) or result.get('state') in ('review','blocked')}

    def _pos_refund(self,job,refund,payment,sale):
        from .pos_credit import PostSaleCredit
        from .pos_credit_schema import readiness
        authority=self._pos_authority(job)
        with self.database.transaction() as db:
            if readiness(db)=='uninstalled':return None
            effect=db.execute('''SELECT id FROM ss_pos_credit_effects WHERE tenant_id=%s AND environment=%s AND merchant_id=%s AND order_id=%s''',
                              (job['tenant_id'],authority['environment'],authority['merchant_id'],sale['id'])).fetchone()
            reserved=db.execute('SELECT id FROM ss_reservations WHERE tenant_id=%s AND order_id=%s',(job['tenant_id'],sale['id'])).fetchone()
        if reserved:return None
        if not effect:return {'state':'pending','code':'pos_original_not_reconciled'}
        returned=self._get(job,'orders',refund['order_id'])
        references=returned.get('refunds');proof=[];payments={payment['id']:payment}
        if not isinstance(references,list) or not references:raise ResourceError('refund_completion_unproven')
        ids=set()
        for reference in references:
            if not isinstance(reference,dict) or not _id(reference.get('tender_id')) or not _id(reference.get('id')):
                raise ResourceError('refund_reference_unproven')
            ident=reference['tender_id']+'_'+reference['id']
            if not _id(ident) or ident in ids:raise ResourceError('refund_reference_unproven')
            ids.add(ident);current=refund if ident==refund['id'] else self._get(job,'refunds',ident)
            proof.append(current)
            if _id(current.get('payment_id')) and current['payment_id'] not in payments:
                payments[current['payment_id']]=self._get(job,'payments',current['payment_id'])
        if refund['id'] not in ids:raise ResourceError('refund_does_not_match_return_order')
        result=PostSaleCredit(self.database,enabled=True).reconcile_return(job['tenant_id'],sale['id'],returned,proof,
            payments=list(payments.values()),authority=authority,job=job)
        return result|{'needs_review':bool(result.get('needs_review')) or result.get('state') in ('review','blocked')}

    def _refund(self, job):
        refund = self._get(job, 'refunds', job['resource_id'])
        if refund.get('status') == 'PENDING':
            raise ResourceError('payment_refund_pending', transient=True)
        if refund.get('status') != 'COMPLETED' or refund.get('unlinked') is True:
            raise ResourceError('payment_refund_not_completed_or_linked')
        if not _id(refund.get('payment_id')) or not _id(refund.get('order_id')):
            raise ResourceError('refund_sale_or_return_reference_missing')
        payment = self._get(job, 'payments', refund['payment_id'])
        if not _id(payment.get('order_id')):
            raise ResourceError('refund_original_order_missing')
        sale = self._get(job, 'orders', payment['order_id'])
        if self.pos_enabled:
            result=self._pos_refund(job,refund,payment,sale)
            if result is not None:return result
        original = self._order(job, sale)
        if original.get('state') == 'ignored' or original.get('needs_review') or original.get('action') == 'pending':
            return original
        if original.get('state') != 'consumed':
            raise ResourceError('refund_original_credit_not_consumed')
        returned = self._get(job, 'orders', refund['order_id'])
        if returned['id'] == sale['id'] or not isinstance(returned.get('returns'), list) or not any(
                isinstance(item, dict) and item.get('source_order_id') == sale['id'] for item in returned['returns']):
            raise ResourceError('refund_return_allocation_missing')
        references = returned.get('refunds')
        if not isinstance(references, list) or not references:
            raise ResourceError('refund_completion_unproven')
        ids = []
        for reference in references:
            if not isinstance(reference, dict) or not _id(reference.get('tender_id')) or not _id(reference.get('id')):
                raise ResourceError('refund_reference_unproven')
            ident = reference['tender_id'] + '_' + reference['id']
            if not _id(ident) or ident in ids:
                raise ResourceError('refund_reference_unproven')
            ids.append(ident)
        if refund['id'] not in ids:
            raise ResourceError('refund_does_not_match_return_order')
        proof = [refund if ident == refund['id'] else self._get(job, 'refunds', ident) for ident in ids]
        self._heartbeat(job)
        return self.settlement.reconcile_return(job['tenant_id'], sale['id'], returned, proof)

    def _retry(self, job, code):
        if job['attempts'] >= self.max_attempts:
            return self._finish(job, 'exception', code)
        delay = min(5 * (2 ** min(job['attempts'] - 1, 8)), 900)
        return self._finish(job, 'pending', code, delay=delay)

    def _finish(self, job, state, code, *, delay=0):
        with self.database.transaction() as db:
            row = db.execute('''SELECT event_id FROM ss_square_jobs WHERE event_id=%s AND tenant_id=%s
                                AND lease_token=%s AND state='processing' FOR UPDATE''',
                             (job['event_id'], job['tenant_id'], job['lease_token'])).fetchone()
            if not row:
                return {'status': 'lease_lost', 'processed': True, 'event_id': job['event_id']}
            if self._authorization_hold(db,job):
                # A connection hold/change is not a failed reconciliation
                # attempt or proof to release credit. Restore this claim's
                # budget increment; retain the original event and terms.
                db.execute('''UPDATE ss_square_jobs SET state='pending',attempts=GREATEST(attempts-1,0),
                              lease_token=NULL,lease_until=NULL,finished_at=NULL,
                              available_at=now(),last_error_code='authorization_pending'
                              WHERE event_id=%s AND tenant_id=%s AND lease_token=%s AND state='processing' ''',
                           (job['event_id'],job['tenant_id'],job['lease_token']))
                return {'status':'authorization_pending','processed':True,'event_id':job['event_id']}
            if state == 'exception':
                record_exception(db, job['tenant_id'], 'job:' + job['event_id'], code,
                                 event_id=job['event_id'], resource_id=job['resource_id'],
                                 details={'event_type': job['event_type'], 'attempts': job['attempts']})
            db.execute('''UPDATE ss_square_jobs SET state=%s,last_error_code=CASE WHEN %s='done' THEN NULL ELSE %s END,lease_token=NULL,lease_until=NULL,
                          available_at=now()+(%s * interval '1 second'),
                          finished_at=CASE WHEN %s IN ('done','exception') THEN now() ELSE NULL END
                          WHERE event_id=%s AND tenant_id=%s''',
                       (state, state, code, delay, state, job['event_id'], job['tenant_id']))
        return {'status': state, 'processed': True, 'event_id': job['event_id'], 'code': code}


def main():
    parser = argparse.ArgumentParser(description='Disabled-by-default Square reconciliation worker')
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--tenant', type=uuid.UUID)
    args = parser.parse_args()
    if os.environ.get('SS_RECONCILIATION_ENABLED') != '1':
        print('Reconciliation is disabled. No jobs or balances changed.');return
    url = os.environ.get('DATABASE_URL')
    if not url:raise SystemExit('Private database configuration is required.')
    config = {key: os.environ.get(key, '') for key in ('APP_ENCRYPTION_KEYS', 'SQUARE_APPLICATION_ID',
              'SQUARE_APPLICATION_SECRET', 'SQUARE_WEBHOOK_SIGNATURE_KEY')}
    config.update(SQUARE_ENVIRONMENT=os.environ.get('SQUARE_ENVIRONMENT', 'sandbox'),
                  PUBLIC_BASE_URL=os.environ.get('PUBLIC_BASE_URL') or os.environ.get('RENDER_EXTERNAL_URL', ''))
    database = Database(url)
    worker = Reconciler(database, Square(database, config), enabled=True,
                        pos_enabled=os.environ.get('SS_POS_CREDIT_RECONCILIATION_ENABLED') == '1',
                        discovery_enabled=os.environ.get('SS_POS_CREDIT_DISCOVERY_ENABLED') == '1')
    try:
        while True:
            result = worker.run_once(tenant_id=args.tenant)
            print('Reconciliation status=' + result['status'], flush=True)
            if args.once or result['status'] == 'not_configured':break
            if not result['processed']:time.sleep(5)
    except Exception as error:
        print('Reconciliation stopped with error type=' + type(error).__name__, flush=True)
        raise SystemExit(1) from None
    finally:database.close()


if __name__ == '__main__':main()
