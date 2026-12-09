"""Tenant-scoped credit operations serialized with PostgreSQL row locks."""
import base64
import binascii
import hashlib
import json
import math
import uuid
from psycopg.types.json import Jsonb
from .security import ServiceError, amount, identifier, provider_id
from .database import audit
from .credit_authority import require_credit_authority


ADJUSTMENT_RESOLUTION_FORMAT = 'stock-sleeve.adjustment-resolution.v1'
ADJUSTMENT_RESOLUTION_BODY_LIMIT = 524288
ADJUSTMENT_RESOLUTION_METADATA_LIMIT = 4096
ADJUSTMENT_RESOLUTION_RESPONSE_LIMIT = 703148
_ADJUSTMENT_FIELDS = ('request_key','amount_cents','kind','reference','reason','version')
_RESOLUTION_COMMON = frozenset(('format','outcome','tenant_id','customer_id','request_key',
    'original_body_bytes','original_body_b64','original_body_sha256','original_fingerprint',
    'financial_body_hash','effective_original_version'))
_RESOLUTION_TERMINAL = frozenset(('observed_version','resolution_id','resolved_by','confirmation'))


class AdjustmentResolutionError(ServiceError):
    def __init__(self,message,status=409,*,code='ADJUSTMENT_RESOLUTION_INVALID'):
        super().__init__(message,status)
        self.code=code


def _resolution_error():
    return AdjustmentResolutionError('The original adjustment proof is inconsistent. Keep the saved action for owner review.')


def is_adjustment_resolution(value):
    # Malformed typed records must not fall through to ordinary saved-credit
    # success. Existing ledger/customer/reservation/trade results lack these keys.
    return isinstance(value,dict) and bool(set(value)&{'format','outcome','original_body_b64','resolution_id'})


def _resolution_uuid(value):
    if not isinstance(value,str) or str(uuid.UUID(value))!=value:raise ValueError()
    return value


def _resolution_pairs(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError('Duplicate JSON field.')
        result[key]=value
    return result


def _resolution_constant(value):
    raise ValueError('Non-finite JSON value.')


def _adjustment_binding(customer_id,key,original):
    """Current producer encoding; never sort nested original JSON objects.

    Unsupported historic/writer-invalid values are not proof of no effect.
    Keep their journal held. The old writer's str(...).strip() normalization
    and numeric version equality are deliberately retained, including legacy
    bool/integral-float versions; only the opaque original preserves their type.
    """
    if not isinstance(original,dict) or set(original)!=set(_ADJUSTMENT_FIELDS):
        raise AdjustmentResolutionError('Send the exact saved six-field adjustment.',400)
    identifier(key,'Request key')
    if original['request_key']!=key:raise _resolution_error()
    try:
        customer_id=str(uuid.UUID(str(customer_id)))
        value=amount(original['amount_cents']);kind=original['kind']
        if kind not in ('opening','adjust_add','adjust_remove'):return None
        reason=str(original['reason']).strip();reference=str(original['reference']).strip()
        if not 3<=len(reason)<=1000 or not 1<=len(reference)<=200:return None
        version=original['version']
        if not isinstance(version,(int,float)) or not math.isfinite(version) or not 0<=version<=9223372036854775807:
            return None
        effective=int(version)
        if effective!=version:return None
        saved={field:original[field] for field in _ADJUSTMENT_FIELDS}
        raw=json.dumps(saved,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode('utf-8')
        if len(raw)>ADJUSTMENT_RESOLUTION_BODY_LIMIT:return None
        financial={'customer':customer_id,'amount':value,'kind':kind,'reason':reason,'reference':reference}
        hashed=hashlib.sha256(json.dumps(financial,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return {'original':saved,'raw':raw,'financial':financial,'effective':effective,'common':{
            'format':ADJUSTMENT_RESOLUTION_FORMAT,'tenant_id':None,'customer_id':customer_id,'request_key':key,
            'original_body_bytes':len(raw),'original_body_b64':base64.b64encode(raw).decode('ascii'),
            'original_body_sha256':hashlib.sha256(raw).hexdigest(),
            'original_fingerprint':hashlib.sha256(json.dumps(saved,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
            'financial_body_hash':hashed,'effective_original_version':effective}}
    except (ServiceError,TypeError,ValueError,OverflowError,UnicodeError,RecursionError):
        return None


def _validate_resolution_common(value,*,tenant,customer_id=None,key=None,financial_hash=None):
    try:
        if not isinstance(value,dict) or value.get('format')!=ADJUSTMENT_RESOLUTION_FORMAT:raise ValueError()
        for field in ('tenant_id','customer_id'):_resolution_uuid(value[field])
        if value['tenant_id']!=str(tenant):raise ValueError()
        if customer_id is not None and value['customer_id']!=str(customer_id):raise ValueError()
        identifier(value['request_key'],'Request key')
        if key is not None and value['request_key']!=key:raise ValueError()
        if type(value['original_body_bytes']) is not int or not 0<value['original_body_bytes']<=ADJUSTMENT_RESOLUTION_BODY_LIMIT:raise ValueError()
        encoded=value['original_body_b64']
        if not isinstance(encoded,str) or len(encoded)>4*((ADJUSTMENT_RESOLUTION_BODY_LIMIT+2)//3):raise ValueError()
        raw=base64.b64decode(encoded,validate=True)
        if len(raw)!=value['original_body_bytes'] or base64.b64encode(raw).decode('ascii')!=encoded:raise ValueError()
        original=json.loads(raw.decode('utf-8'),object_pairs_hook=_resolution_pairs,parse_constant=_resolution_constant)
        binding=_adjustment_binding(value['customer_id'],value['request_key'],original)
        if binding is None or binding['raw']!=raw:raise ValueError()
        for field,expected in binding['common'].items():
            if field!='tenant_id' and (type(value[field]) is not type(expected) or value[field]!=expected):raise ValueError()
        if financial_hash is not None and value['financial_body_hash']!=financial_hash:raise ValueError()
        return binding
    except (KeyError,TypeError,ValueError,OverflowError,UnicodeError,RecursionError,binascii.Error):
        raise _resolution_error() from None


def validate_adjustment_resolution(value,*,tenant,customer_id=None,key=None,financial_hash=None):
    """Validate a durable NOT_APPLIED record before replay, rejection or export."""
    binding=_validate_resolution_common(value,tenant=tenant,customer_id=customer_id,key=key,financial_hash=financial_hash)
    try:
        if set(value)!=_RESOLUTION_COMMON|_RESOLUTION_TERMINAL or value['outcome']!='NOT_APPLIED':raise ValueError()
        if type(value['observed_version']) is not int or not binding['effective']<value['observed_version']<=9223372036854775807:raise ValueError()
        _resolution_uuid(value['resolution_id']);_resolution_uuid(value['resolved_by'])
        if value['confirmation']!='staff_explicit_no_effect':raise ValueError()
    except (KeyError,TypeError,ValueError):raise _resolution_error() from None
    return binding['original']


def _resolution_wire(value):
    """Prepare the complete actual response before any resolution write.

    The original appears once, as opaque Base64. JSONB cannot reorder it.
    Flask must return these exact bytes, without default ASCII re-encoding.
    """
    if value.get('outcome')=='NOT_APPLIED':
        validate_adjustment_resolution(value,tenant=value.get('tenant_id'))
    elif value.get('outcome')=='COMMITTED':
        binding=_validate_resolution_common(value,tenant=value.get('tenant_id'))
        result=value.get('result')
        try:
            if set(value)!=_RESOLUTION_COMMON|{'result'} or not isinstance(result,dict) or set(result)!={'entry_id','balance_cents','version'}:raise ValueError()
            _resolution_uuid(result['entry_id'])
            if type(result['balance_cents']) is not int or not 0<=result['balance_cents']<=9223372036854775807:raise ValueError()
            if type(result['version']) is not int or result['version']!=binding['effective']+1 or not 0<=result['version']<=9223372036854775807:raise ValueError()
        except (KeyError,TypeError,ValueError):raise _resolution_error() from None
    elif (set(value)!={'format','outcome','tenant_id','customer_id','request_key'} or
          value.get('format')!=ADJUSTMENT_RESOLUTION_FORMAT or value.get('outcome')!='UNKNOWN'):
        raise _resolution_error()
    try:
        metadata={key:item for key,item in value.items() if key!='original_body_b64'}
        if len(json.dumps(metadata,sort_keys=True,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode('utf-8'))>ADJUSTMENT_RESOLUTION_METADATA_LIMIT:
            raise ValueError()
        wire=json.dumps(value,sort_keys=True,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode('utf-8')
        if len(wire)>ADJUSTMENT_RESOLUTION_RESPONSE_LIMIT:raise ValueError()
        return wire
    except (TypeError,ValueError,OverflowError,UnicodeError,RecursionError):
        raise AdjustmentResolutionError('The original adjustment proof exceeds its supported response bounds. Keep the saved action.',413,
                                        code='ADJUSTMENT_RESOLUTION_UNCONFIRMED') from None


def _durable_ledger_relations(db,*,require_marker=False):
    """Require real shared request/customer storage without installing schema."""
    relations=db.execute('''SELECT c.relname,c.relkind,c.relpersistence,n.oid AS namespace_oid,n.nspname
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE c.oid IN (pg_catalog.to_regclass('ss_requests'),pg_catalog.to_regclass('ss_customers'))
        OR (%s AND c.oid=pg_catalog.to_regclass('ss_schema_versions'))''',(require_marker,)).fetchall()
    names={'ss_requests','ss_customers'}|({'ss_schema_versions'} if require_marker else set())
    # A matching temporary or unlogged table is not a durable terminal barrier.
    # Resolve names exactly as the following SQL will, before reading any key.
    if (len(relations)!=len(names) or {row['relname'] for row in relations}!=names or
            len({row['namespace_oid'] for row in relations})!=1 or
            any(row['relkind']!='r' or row['relpersistence']!='p' or
                row['nspname'].startswith('pg_') or row['nspname']=='information_schema'
                for row in relations)):
        return False
    return True


def _resolution_schema_ready(db):
    """Read-only core15 shape prerequisite. Never install or repair schema."""
    if not _durable_ledger_relations(db,require_marker=True):return False
    rows=db.execute('''SELECT c.relname,a.attname,pg_catalog.format_type(a.atttypid,a.atttypmod) AS type,a.attnotnull
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid
        WHERE c.oid IN (to_regclass('ss_requests'),to_regclass('ss_customers'),to_regclass('ss_schema_versions'))
        AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped''').fetchall()
    found={(row['relname'],row['attname']):(row['type'],row['attnotnull']) for row in rows}
    required={('ss_requests','tenant_id'):('uuid',True),('ss_requests','key'):('text',True),
        ('ss_requests','body_hash'):('text',True),('ss_requests','result'):('jsonb',True),
        ('ss_requests','operation'):('text',True),('ss_requests','at'):('timestamp with time zone',True),
        ('ss_customers','tenant_id'):('uuid',True),('ss_customers','id'):('uuid',True),
        ('ss_customers','display_name'):('text',True),('ss_customers','contact'):('text',True),
        ('ss_customers','square_customer_id'):('text',False),('ss_customers','privacy_basis'):('text',True),
        ('ss_customers','balance_cents'):('bigint',True),('ss_customers','version'):('bigint',True),
        ('ss_customers','created_at'):('timestamp with time zone',True),
        ('ss_schema_versions','version'):('integer',True),
        ('ss_schema_versions','installed_at'):('timestamp with time zone',True)}
    if any(found.get(name)!=shape for name,shape in required.items()):return False
    keys=db.execute('''SELECT c.relname,array_agg(a.attname ORDER BY k.ordinality) AS columns
        FROM pg_catalog.pg_constraint p JOIN pg_catalog.pg_class c ON c.oid=p.conrelid
        CROSS JOIN LATERAL unnest(p.conkey) WITH ORDINALITY k(attnum,ordinality)
        JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid AND a.attnum=k.attnum
        WHERE p.contype='p' AND c.oid IN (to_regclass('ss_requests'),to_regclass('ss_customers'))
        GROUP BY c.relname''').fetchall()
    primary={row['relname']:list(row['columns']) for row in keys}
    return (primary.get('ss_requests')==['tenant_id','key'] and primary.get('ss_customers')==['tenant_id','id'] and
            db.execute('SELECT 1 FROM ss_schema_versions WHERE version=15').fetchone() is not None)


def require_role(actor,*roles):
    if actor['role'] not in roles:raise ServiceError('Your store role cannot perform this action.',403)


class Ledger:
    def __init__(self,database):self.database=database

    def _customer(self,db,tenant,customer_id,lock=False,*,_pos_status=None):
        try:customer_id=uuid.UUID(str(customer_id))
        except ValueError:raise ServiceError('Customer ID is invalid.') from None
        row=db.execute('SELECT * FROM ss_customers WHERE tenant_id=%s AND id=%s'+(' FOR UPDATE' if lock else ''),(tenant,customer_id)).fetchone()
        if not row:raise ServiceError('Customer not found.',404)
        reserved=db.execute("SELECT COALESCE(SUM(amount_cents),0) AS held FROM ss_reservations WHERE tenant_id=%s AND customer_id=%s AND state IN ('reserved','exception')",(tenant,customer_id)).fetchone()['held']
        from .pos_credit import account_status
        return dict(row)|{'reserved_cents':int(reserved),'available_cents':row['balance_cents']-int(reserved)}|(_pos_status if _pos_status is not None else account_status(db,tenant,customer_id))

    def _begin_request(self,db,tenant,key,body):
        identifier(key,'Request key')
        hashed=hashlib.sha256(json.dumps(body,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        # Serialize identical request keys, including the gap before first insertion.
        db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',(str(tenant)+':'+key,))
        if not _durable_ledger_relations(db):
            raise AdjustmentResolutionError('Shared credit request storage is unavailable. Keep the saved action.',503,
                                            code='ADJUSTMENT_RESOLUTION_UNAVAILABLE')
        old=db.execute('SELECT * FROM ss_requests WHERE tenant_id=%s AND key=%s',(tenant,key)).fetchone()
        if old and old['body_hash']!=hashed:raise ServiceError('Request key was reused with different details.',409)
        return hashed,old['result'] if old else None

    def _finish(self,db,tenant,key,hashed,result,*,operation='ledger'):
        if operation not in ('ledger','trade'):raise ValueError('Unsupported request operation.')
        db.execute('INSERT INTO ss_requests(tenant_id,key,body_hash,result,operation) VALUES (%s,%s,%s,%s,%s)',(tenant,key,hashed,Jsonb(result),operation))
        return result

    def customers(self,actor,query=''):
        if not isinstance(query,str) or len(query)>200:raise ServiceError('Keep customer searches under 200 characters.')
        with self.database.transaction() as db:
            rows=db.execute("SELECT id FROM ss_customers WHERE tenant_id=%s AND strpos(lower(display_name||' '||contact||' '||coalesce(square_customer_id,'')),lower(%s))>0 ORDER BY display_name,id LIMIT 100",(actor['tenant_id'],query)).fetchall()
            from .pos_credit import _account_statuses
            statuses=_account_statuses(db,actor['tenant_id'],[row['id'] for row in rows])
            return [self._customer(db,actor['tenant_id'],row['id'],_pos_status=statuses[row['id']]) for row in rows]

    def account(self,actor,customer_id):
        with self.database.transaction() as db:
            customer=self._customer(db,actor['tenant_id'],customer_id)
            entries=db.execute('SELECT id,amount_cents,balance_after_cents,kind,reference,reason,at FROM ss_credit_entries WHERE tenant_id=%s AND customer_id=%s ORDER BY at DESC,id DESC LIMIT 100',
                               (actor['tenant_id'],customer['id'])).fetchall()
            return {'customer':customer,'entries':entries,'scope':'hosted'}

    def request_status(self,actor,key):
        identifier(key,'Request key')
        with self.database.transaction() as db:
            # Same lock as _begin_request: wait for an in-flight ledger commit
            # before telling a desktop whether its uncertain action completed.
            db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',(str(actor['tenant_id'])+':'+key,))
            if not _durable_ledger_relations(db):
                raise AdjustmentResolutionError('Shared credit request storage is unavailable. Keep the saved action.',503,
                                                code='ADJUSTMENT_RESOLUTION_UNAVAILABLE')
            row=db.execute('SELECT result,operation,body_hash FROM ss_requests WHERE tenant_id=%s AND key=%s',(actor['tenant_id'],key)).fetchone()
            if row and is_adjustment_resolution(row['result']):
                require_credit_authority(db,actor,fresh_mfa=False)
                if row['operation']!='ledger':raise _resolution_error()
                validate_adjustment_resolution(row['result'],tenant=actor['tenant_id'],key=key,financial_hash=row['body_hash'])
                raise AdjustmentResolutionError('Update and recheck this saved adjustment with its original details.',503,
                                                code='ADJUSTMENT_RESOLUTION_UPDATE_REQUIRED')
            if row and row['operation']=='trade':require_role(actor,'owner','manager','buyer')
            return {'found':bool(row),'result':row['result'] if row else None}

    def create_customer(self,actor,data):
        name=str(data.get('display_name','')).strip();contact=str(data.get('contact','')).strip()
        if not 1<=len(name)<=200 or len(contact)>320:raise ServiceError('Enter a name and keep contact details under 320 characters.')
        if data.get('permission_confirmed') is not True:raise ServiceError('Confirm authority to record this customer for store credit.')
        square=data.get('square_customer_id') or None
        if square:square=provider_id(square,'Square customer ID')
        ident=str(uuid.uuid4());tenant=actor['tenant_id']
        body={'name':name,'contact':contact,'square':square,'purpose':'store-credit-account'}
        with self.database.transaction() as db:
            hashed,old=self._begin_request(db,tenant,data.get('request_key'),body)
            if old:return old
            db.execute('INSERT INTO ss_customers(id,tenant_id,display_name,contact,square_customer_id,privacy_basis) VALUES (%s,%s,%s,%s,%s,%s)',
                       (ident,tenant,name,contact,square,'staff-confirmed-customer-credit-purpose'))
            audit(db,tenant,actor['staff_id'],'credit-customer-created',ident)
            return self._finish(db,tenant,data['request_key'],hashed,{'customer_id':ident})

    def adjust(self,actor,customer_id,data,*,resolution_protocol=None):
        value=amount(data.get('amount_cents'));kind=data.get('kind')
        if kind=='trade_credit':raise ServiceError('Trade credit must come from an explicitly accepted hosted trade receipt; it cannot be entered as a manual adjustment.',409)
        if kind not in ('opening','adjust_add','adjust_remove'):raise ServiceError('Select a supported credit entry.')
        reason=str(data.get('reason','')).strip();reference=str(data.get('reference','')).strip()
        if not 3<=len(reason)<=1000 or not 1<=len(reference)<=200:raise ServiceError('A reason and reference are required.')
        tenant=actor['tenant_id'];source='trade:'+reference if kind=='trade_credit' else 'request:'+str(data.get('request_key'))
        with self.database.transaction() as db:
            hashed,old=self._begin_request(db,tenant,data.get('request_key'),{'customer':str(customer_id),'amount':value,'kind':kind,'reason':reason,'reference':reference})
            require_credit_authority(db,actor,fresh_mfa=old is None)
            if old is not None and is_adjustment_resolution(old):
                row=db.execute('SELECT operation FROM ss_requests WHERE tenant_id=%s AND key=%s',(tenant,data['request_key'])).fetchone()
                try:
                    if row['operation']!='ledger':raise _resolution_error()
                    validate_adjustment_resolution(old,tenant=tenant,customer_id=customer_id,key=data['request_key'],financial_hash=hashed)
                except AdjustmentResolutionError:
                    # No unvalidated terminal-shaped record may send a new or
                    # old desktop through definite-rejection journal cleanup.
                    raise AdjustmentResolutionError('The saved adjustment proof could not be confirmed. Keep the saved action.',503,
                                                    code='ADJUSTMENT_RESOLUTION_UNCONFIRMED') from None
                if resolution_protocol=='1':
                    raise AdjustmentResolutionError('This saved adjustment was resolved without applying credit. Recheck its original proof.',409,
                                                    code='ADJUSTMENT_TERMINALLY_NOT_APPLIED')
                raise AdjustmentResolutionError('Update and recheck this saved adjustment before taking another action.',503,
                                                code='ADJUSTMENT_RESOLUTION_UPDATE_REQUIRED')
            if old is not None:return old
            c=self._customer(db,tenant,customer_id,lock=True)
            if data.get('version')!=c['version']:raise ServiceError('The balance changed. Refresh before adjusting.',409)
            if kind=='opening' and db.execute('SELECT 1 FROM ss_credit_entries WHERE tenant_id=%s AND customer_id=%s',(tenant,c['id'])).fetchone():
                raise ServiceError('An opening balance can only be the first entry.',409)
            signed=-value if kind=='adjust_remove' else value
            if c['available_cents']+signed<0:raise ServiceError('Insufficient available credit, including reservations.',409)
            if db.execute('SELECT 1 FROM ss_credit_entries WHERE tenant_id=%s AND source_key=%s',(tenant,source)).fetchone():
                raise ServiceError('This source has already issued credit.',409)
            balance=c['balance_cents']+signed;entry=str(uuid.uuid4())
            db.execute('UPDATE ss_customers SET balance_cents=%s,version=version+1 WHERE tenant_id=%s AND id=%s',(balance,tenant,c['id']))
            db.execute('''INSERT INTO ss_credit_entries(id,tenant_id,customer_id,amount_cents,balance_after_cents,kind,source_key,reference,reason,staff_id)
                          VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)''',(entry,tenant,c['id'],signed,balance,kind,source,reference,reason,actor['staff_id']))
            from .credit_lots import record_credit_lot,debit_available_lots
            if signed>0:record_credit_lot(db,tenant,c['id'],entry)
            else:debit_available_lots(db,tenant,c['id'],entry)
            audit(db,tenant,actor['staff_id'],'credit-adjusted',c['id'],{'entry_id':entry,'amount_cents':signed,'kind':kind})
            require_credit_authority(db,actor)
            return self._finish(db,tenant,data['request_key'],hashed,{'entry_id':entry,'balance_cents':balance,'version':c['version']+1})

    def resolve_adjustment(self,actor,customer_id,key,original,*,confirm_no_effect=False,creation_enabled=False):
        """Resolve only a pre-existing customer's exact manual-adjustment key.

        This creates no financial effect and never calls adjust. Deployment
        must quiesce all pre-contract workers before enabling new barriers;
        OFF forbids creation but cannot erase or bypass an existing barrier.
        """
        if type(confirm_no_effect) is not bool or type(creation_enabled) is not bool:
            raise AdjustmentResolutionError('Resolution consent and policy must be explicit.',400)
        try:customer_id=str(uuid.UUID(str(customer_id)))
        except (ValueError,TypeError,AttributeError):raise AdjustmentResolutionError('Customer ID is invalid.',400) from None
        binding=_adjustment_binding(customer_id,key,original)
        tenant=actor['tenant_id']
        unknown={'format':ADJUSTMENT_RESOLUTION_FORMAT,'outcome':'UNKNOWN','tenant_id':str(tenant),
                 'customer_id':customer_id,'request_key':key}
        with self.database.transaction() as db:
            # Always first: the same tenant:key namespace as the old writer.
            db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',(str(tenant)+':'+key,))
            if not _resolution_schema_ready(db):
                raise AdjustmentResolutionError('Adjustment resolution prerequisites are unavailable. Keep the saved action.',503,
                                                code='ADJUSTMENT_RESOLUTION_UNAVAILABLE')
            row=db.execute('SELECT * FROM ss_requests WHERE tenant_id=%s AND key=%s',(tenant,key)).fetchone()
            require_credit_authority(db,actor,fresh_mfa=False)
            if binding is None:return _resolution_wire(unknown)
            hashed=binding['common']['financial_body_hash']
            if row:
                if row['operation']!='ledger' or row['body_hash']!=hashed:raise _resolution_error()
                if is_adjustment_resolution(row['result']):
                    validate_adjustment_resolution(row['result'],tenant=tenant,customer_id=customer_id,key=key,financial_hash=hashed)
                    if any(row['result'].get(field)!=value for field,value in binding['common'].items() if field!='tenant_id'):
                        raise _resolution_error()
                    wire=_resolution_wire(row['result'])
                    require_credit_authority(db,actor,fresh_mfa=False)
                    return wire
                result=row['result']
                # Existing incompatible results are never candidates for a
                # no-effect barrier, including customer/reservation results.
                if not isinstance(result,dict) or set(result)!={'entry_id','balance_cents','version'}:raise _resolution_error()
                try:entry_id=_resolution_uuid(result['entry_id'])
                except (KeyError,ValueError,TypeError):raise _resolution_error() from None
                entry=db.execute('''SELECT customer_id,source_key,kind,amount_cents,reference,reason,balance_after_cents
                    FROM ss_credit_entries WHERE tenant_id=%s AND id=%s''',(tenant,entry_id)).fetchone()
                financial=binding['financial'];signed=-financial['amount'] if financial['kind']=='adjust_remove' else financial['amount']
                if (not entry or str(entry['customer_id'])!=customer_id or entry['source_key']!='request:'+key or
                    entry['kind']!=financial['kind'] or entry['amount_cents']!=signed or entry['reference']!=financial['reference'] or
                    entry['reason']!=financial['reason'] or entry['balance_after_cents']!=result['balance_cents']):raise _resolution_error()
                proof=binding['common']|{'tenant_id':str(tenant),'outcome':'COMMITTED','result':result}
                wire=_resolution_wire(proof)
                require_credit_authority(db,actor,fresh_mfa=False)
                return wire
            if not confirm_no_effect or not creation_enabled:return _resolution_wire(unknown)
            require_credit_authority(db,actor,fresh_mfa=True)
            try:customer=self._customer(db,tenant,customer_id,lock=True)
            except ServiceError as error:
                if error.status==404:return _resolution_wire(unknown)
                raise
            if customer['version']<=binding['effective']:return _resolution_wire(unknown)
            proof=binding['common']|{'tenant_id':str(tenant),'outcome':'NOT_APPLIED',
                'observed_version':customer['version'],'resolution_id':str(uuid.uuid4()),
                'resolved_by':str(actor['staff_id']),'confirmation':'staff_explicit_no_effect'}
            wire=_resolution_wire(proof)
            # Build and bound the entire wire response before even audit.
            audit(db,tenant,actor['staff_id'],'credit-adjustment-not-applied',customer_id,
                {'customer_id':customer_id,'request_key':key,'resolution_id':proof['resolution_id'],
                 'financial_body_hash':hashed,'original_body_sha256':proof['original_body_sha256']})
            require_credit_authority(db,actor,fresh_mfa=True)
            self._finish(db,tenant,key,hashed,proof)
        # Database.transaction has committed successfully before bytes escape.
        return wire

    def reserve(self,actor,customer_id,data,*,checkout_binding=None):
        value=amount(data.get('amount_cents'));tenant=actor['tenant_id']
        order=data.get('order_id') or None
        if order:order=provider_id(order,'Square order ID')
        with self.database.transaction() as db:
            hashed,old=self._begin_request(db,tenant,data.get('request_key'),{'customer':str(customer_id),'amount':value,'order':order,'binding':checkout_binding})
            if old:
                from .pos_credit import fence_reserved
                fence_reserved(db,tenant,old['reservation_id'])
                return old
            store=db.execute('SELECT * FROM ss_tenants WHERE id=%s',(tenant,)).fetchone()
            if not store['credit_checkout_enabled']:raise ServiceError('Credit checkout is disabled until tax and Square device approval.',409)
            if not isinstance(checkout_binding,dict) or not order or checkout_binding.get('order_id')!=order:
                raise ServiceError('A verified server checkout binding is required. Browser-supplied credit terms are not accepted.',409)
            ident=str(uuid.uuid4())
            from .pos_credit import reserve_order
            reserve_order(db,tenant,checkout_binding,ident,customer_id)
            c=self._customer(db,tenant,customer_id,lock=True)
            if c['pos_credit_review_required']:raise ServiceError('Unresolved POS credit usage needs owner review before another app-authorized redemption.',409)
            if not c['square_customer_id']:raise ServiceError('Link this customer to Square before checkout.')
            if c['available_cents']<value:raise ServiceError('Insufficient available credit.',409)
            db.execute("INSERT INTO ss_reservations(id,tenant_id,customer_id,amount_cents,state,order_id,request_key,staff_id) VALUES (%s,%s,%s,%s,'reserved',%s,%s,%s)",
                       (ident,tenant,c['id'],value,order,data['request_key'],actor['staff_id']))
            from .settlement import record_reservation_terms
            record_reservation_terms(db,tenant,ident,checkout_binding,reserved_cents=value,customer_id=c['id'])
            audit(db,tenant,actor['staff_id'],'credit-reserved',ident,{'amount_cents':value})
            return self._finish(db,tenant,data['request_key'],hashed,{'reservation_id':ident,'state':'reserved','amount_cents':value})
