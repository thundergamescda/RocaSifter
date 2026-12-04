"""Explicit maintenance-only discovery installation; no startup migration."""
import hashlib
from pathlib import Path
import json
import re
from psycopg import sql
from .security import ServiceError
from .pos_credit_schema import (readiness as pos_readiness, _unsafe_role,
                                _reject_reserved_temp_relations)

SQL_SHA256 = 'e95790cc5ed297fdac5da88a9c237a3becbdcd3b3e14d9729f1e4bbb6bcf9e67'
COMPONENT_VERSION = 1
TABLES = ('ss_discovery_installation', 'ss_discovery_runs', 'ss_discovery_pages',
          'ss_discovery_items', 'ss_discovery_dispatches')
FUNCTIONS = ('ss_discovery_guard',)
MAX_CATALOG_BYTES = 262144
RUN_MUTABLE = ('state', 'control_revision', 'lease_token', 'lease_until', 'epoch',
               'cursor_ciphertext', 'cursor_issued_at', 'scan_attempts', 'page_count', 'resource_count',
               'response_bytes', 'last_code')
ITEM_MUTABLE = ('latest_hint_sha256', 'dirty', 'result_state', 'result_code')


def _failure():
    return ServiceError('Discovery installation needs owner review; no new work was authorized.', 409)


def _digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), default=str).encode()
    if len(raw) > MAX_CATALOG_BYTES:
        raise _failure()
    return hashlib.sha256(raw).hexdigest()


def _footprint(db):
    rows = db.execute("""SELECT 'relation:'||c.relname AS name FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname=current_schema() AND
        substring(c.relname,1,13)='ss_discovery_'
        UNION ALL SELECT 'function:'||p.proname FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname=current_schema() AND substring(p.proname,1,13)='ss_discovery_'
        UNION ALL SELECT 'trigger:'||t.tgname FROM pg_catalog.pg_trigger t
        JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname=current_schema() AND NOT t.tgisinternal AND substring(t.tgname,1,13)='ss_discovery_'
        ORDER BY name LIMIT 128""").fetchall()
    if len(rows) >= 128:
        raise _failure()
    return [row['name'] for row in rows]


def _catalog(db):
    # OIDs and sequence values are not attestations. Definitions, types, owners,
    # access policies and enabled guards are. Only this finite component is read.
    relations = db.execute("""SELECT c.relname,c.relkind,c.relpersistence,c.relrowsecurity,c.relforcerowsecurity,
        pg_catalog.pg_get_userbyid(c.relowner) AS owner,c.relacl::text AS acl
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname=current_schema() AND c.relname=ANY(%s) ORDER BY c.relname""",
        (list(TABLES),)).fetchall()
    if len(relations) != len(TABLES) or any(row['relkind'] != 'r' for row in relations):
        raise _failure()
    columns = db.execute("""SELECT c.relname,a.attname,a.attnum,pg_catalog.format_type(a.atttypid,a.atttypmod) AS type,
        a.attnotnull,a.attidentity,a.attgenerated,a.attacl::text AS acl,pg_catalog.pg_get_expr(d.adbin,d.adrelid) AS default_value
        FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
        WHERE n.nspname=current_schema() AND c.relname=ANY(%s) AND a.attnum>0 AND NOT a.attisdropped
        ORDER BY c.relname,a.attnum LIMIT 256""", (list(TABLES),)).fetchall()
    constraints = db.execute("""SELECT c.relname,x.conname,x.contype,x.convalidated,
        pg_catalog.pg_get_constraintdef(x.oid,false) AS definition
        FROM pg_catalog.pg_constraint x JOIN pg_catalog.pg_class c ON c.oid=x.conrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname=current_schema() AND c.relname=ANY(%s)
        ORDER BY c.relname,x.conname LIMIT 256""", (list(TABLES),)).fetchall()
    indexes = db.execute("""SELECT t.relname AS table_name,x.relname AS index_name,
        pg_catalog.pg_get_indexdef(i.indexrelid) AS definition,
        pg_catalog.pg_get_userbyid(x.relowner) AS owner,x.relacl::text AS acl,
        i.indisvalid,i.indisready,i.indisunique
        FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class x ON x.oid=i.indexrelid
        JOIN pg_catalog.pg_class t ON t.oid=i.indrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=x.relnamespace
        WHERE n.nspname=current_schema() AND (t.relname=ANY(%s) OR
        x.relname='ss_discovery_jobs_tenant_event_uq')
        ORDER BY t.relname,x.relname LIMIT 128""", (list(TABLES),)).fetchall()
    triggers = db.execute("""SELECT c.relname,t.tgname,t.tgenabled,pg_catalog.pg_get_triggerdef(t.oid,false) AS definition
        FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname=current_schema() AND NOT t.tgisinternal AND
        (c.relname=ANY(%s) OR substring(t.tgname,1,13)='ss_discovery_')
        ORDER BY c.relname,t.tgname LIMIT 128""", (list(TABLES),)).fetchall()
    functions = db.execute("""SELECT p.proname,pg_catalog.pg_get_functiondef(p.oid) AS definition,
        p.prosecdef,p.proconfig,p.proacl::text AS acl,pg_catalog.pg_get_userbyid(p.proowner) AS owner
        FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname=current_schema() AND substring(p.proname,1,13)='ss_discovery_'
        ORDER BY p.proname LIMIT 16""").fetchall()
    if (len(functions) != len(FUNCTIONS) or sorted(row['proname'] for row in functions) != sorted(FUNCTIONS)
            or any(row['prosecdef'] for row in functions)
            or any(row['tgenabled'] != 'O' for row in triggers)
            or any(not row['convalidated'] for row in constraints)
            or any(not row['indisvalid'] or not row['indisready'] for row in indexes)):
        raise _failure()
    return {'relations': relations, 'columns': columns, 'constraints': constraints,
            'indexes': indexes, 'triggers': triggers, 'functions': functions, 'footprint': _footprint(db)}


def _ddl():
    raw = Path(__file__).with_suffix('.sql').read_bytes()
    if len(raw) > 32768 or hashlib.sha256(raw).hexdigest() != SQL_SHA256:
        raise _failure()
    return raw.decode('utf-8')


def readiness(db):
    _reject_reserved_temp_relations(db)
    if not _footprint(db):
        return 'uninstalled'
    _ddl()
    try:
        row = db.execute('SELECT * FROM ss_discovery_installation WHERE singleton=true').fetchone()
        if (not row or row['component_key'] != 'pos-resource-discovery'
                or row['component_version'] != COMPONENT_VERSION or row['ddl_sha256'] != SQL_SHA256
                or row['catalog_sha256'] != _digest(_catalog(db))
                or pos_readiness(db) != 'installed'):
            raise _failure()
    except ServiceError:
        raise
    except Exception:
        raise _failure() from None
    return 'installed'


def require_worker_role(db):
    if readiness(db) != 'installed':
        raise _failure()
    names = db.execute('SELECT current_user AS role_current,session_user AS role_session').fetchone()
    installed = db.execute('SELECT worker_role FROM ss_discovery_installation WHERE singleton=true').fetchone()
    if any(name != installed['worker_role'] for name in names.values()):
        raise ServiceError('Use the installed restricted discovery worker LOGIN.', 403)
    for name in set(names.values()):
        if _unsafe_role(db, name):
            raise ServiceError('Owner, role-management or persistent-DDL authority cannot process discovery.', 403)
        forbidden = db.execute('''SELECT 1 FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
            WHERE n.nspname=current_schema() AND c.relname='ss_discovery_installation' AND
            (pg_catalog.has_table_privilege(%s,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
             OR pg_catalog.has_any_column_privilege(%s,c.oid,'INSERT')
             OR pg_catalog.has_any_column_privilege(%s,c.oid,'UPDATE')) LIMIT 1''', (name, name, name)).fetchone()
        if forbidden:
            raise ServiceError('Discovery worker can rewrite installation evidence.', 403)


def _operator(db, operator_role):
    _reject_reserved_temp_relations(db)
    row = db.execute('''SELECT current_user AS current,session_user AS session,
        pg_catalog.pg_get_userbyid(n.nspowner) AS owner,current_schema() AS schema
        FROM pg_catalog.pg_namespace n WHERE n.nspname=current_schema()''').fetchone()
    if (type(operator_role) is not str or not row or
            any(row[key] != operator_role for key in ('current', 'session', 'owner'))):
        raise ServiceError('Use the explicitly selected schema-owner maintenance connection.', 403)
    return row['schema']


def _pos_seal(db):
    if pos_readiness(db) != 'installed':
        raise ServiceError('Install and verify POS credit independently before discovery.', 409)
    return dict(db.execute('SELECT ddl_sha256,catalog_sha256 FROM ss_pos_credit_installation WHERE singleton=true').fetchone())


def install(database, *, operator_role, worker_role, maintenance_approved=False,
            provider_contract_reference=''):
    """Caller must separately approve real role/schema/provider prerequisites.

    The reference records an operator evidence reference, not proof that an
    arbitrary string establishes exact-version provider support.
    """
    if (maintenance_approved is not True or type(provider_contract_reference) is not str
            or not re.fullmatch(r'[A-Za-z0-9 .:_/-]{8,200}', provider_contract_reference)):
        raise ServiceError('Explicit bounded maintenance and provider-contract evidence reference are required.', 403)
    if type(worker_role) is not str or not 1 <= len(worker_role.encode('utf-8')) <= 63 or '\x00' in worker_role:
        raise ServiceError('Select a valid existing worker role name.', 403)
    statement = _ddl()
    with database.transaction() as db:
        db.execute("SET LOCAL lock_timeout='5s'")
        db.execute("SET LOCAL statement_timeout='15s'")
        db.execute('SELECT pg_advisory_xact_lock(81726001)')
        schema = _operator(db, operator_role)
        before = _pos_seal(db)
        if readiness(db) == 'installed':
            row = db.execute('SELECT worker_role,provider_contract_reference FROM ss_discovery_installation WHERE singleton=true').fetchone()
            if row['worker_role'] != worker_role or row['provider_contract_reference'] != provider_contract_reference:
                raise _failure()
            return {'state': 'installed', 'created': False, 'component_version': COMPONENT_VERSION}
        key = db.execute('''SELECT a.attname,a.attnotnull FROM pg_catalog.pg_attribute a
            JOIN pg_catalog.pg_class c ON c.oid=a.attrelid
            JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
            WHERE n.nspname=current_schema() AND c.relname='ss_square_jobs'
            AND a.attname IN ('event_id','tenant_id') AND NOT a.attisdropped
            ORDER BY a.attname''').fetchall()
        primary = db.execute('''SELECT pg_catalog.pg_get_constraintdef(x.oid,false) AS definition
            FROM pg_catalog.pg_constraint x JOIN pg_catalog.pg_class c ON c.oid=x.conrelid
            JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=current_schema()
            AND c.relname='ss_square_jobs' AND x.contype='p' ''').fetchall()
        if (key != [{'attname': 'event_id', 'attnotnull': True}, {'attname': 'tenant_id', 'attnotnull': True}]
                or primary != [{'definition': 'PRIMARY KEY (event_id)'}]):
            raise _failure()
        role = db.execute('SELECT rolcanlogin,rolinherit FROM pg_catalog.pg_roles WHERE rolname=%s', (worker_role,)).fetchone()
        if (type(worker_role) is not str or worker_role == operator_role or not role
                or not role['rolcanlogin'] or role['rolinherit'] or _unsafe_role(db, worker_role)):
            raise ServiceError('Select a separate existing unprivileged NOINHERIT LOGIN worker.', 403)
        quoted = '"' + schema.replace('"', '""') + '"'
        # No parameters: percent characters in literal DDL are never placeholders.
        # Identifier substitution applies only to the owned fixed schema sentinel.
        db.execute(statement.replace('__SS_DISC_SCHEMA__', quoted), prepare=False)
        ident = sql.Identifier(worker_role)
        db.execute(sql.SQL('GRANT USAGE ON SCHEMA {} TO {}').format(sql.Identifier(schema), ident))
        for table in TABLES:
            db.execute(sql.SQL('GRANT SELECT ON {}.{} TO {}').format(sql.Identifier(schema), sql.Identifier(table), ident))
        for table in TABLES[1:]:
            db.execute(sql.SQL('GRANT INSERT ON {}.{} TO {}').format(sql.Identifier(schema), sql.Identifier(table), ident))
        for table, columns in (('ss_discovery_runs', RUN_MUTABLE), ('ss_discovery_items', ITEM_MUTABLE)):
            db.execute(sql.SQL('GRANT UPDATE ({}) ON {}.{} TO {}').format(
                sql.SQL(',').join(map(sql.Identifier, columns)), sql.Identifier(schema), sql.Identifier(table), ident))
        signature = _digest(_catalog(db))
        db.execute('''INSERT INTO ss_discovery_installation
            (singleton,component_key,component_version,ddl_sha256,catalog_sha256,
             installer_role,worker_role,provider_contract_reference)
            VALUES (true,'pos-resource-discovery',1,%s,%s,current_user,%s,%s)''',
            (SQL_SHA256, signature, worker_role, provider_contract_reference))
        if readiness(db) != 'installed' or _pos_seal(db) != before:
            raise _failure()
        return {'state': 'installed', 'created': True, 'component_version': COMPONENT_VERSION}


def uninstall_empty(database, *, operator_role, maintenance_approved=False):
    """Never purge records, drop shared jobs or cascade financial dependencies."""
    if maintenance_approved is not True:
        raise ServiceError('Explicit owner maintenance approval is required.', 403)
    with database.transaction() as db:
        db.execute("SET LOCAL lock_timeout='5s'")
        db.execute("SET LOCAL statement_timeout='15s'")
        db.execute('SELECT pg_advisory_xact_lock(81726001)')
        schema = _operator(db, operator_role)
        before = _pos_seal(db)
        if readiness(db) == 'uninstalled':
            return {'state': 'uninstalled', 'removed': False}
        # Serialize against current component DML while retaining all records.
        db.execute(sql.SQL('LOCK TABLE {} IN ACCESS EXCLUSIVE MODE').format(
            sql.SQL(',').join(sql.Identifier(schema, table) for table in TABLES)))
        if any(db.execute(sql.SQL('SELECT 1 FROM {}.{} LIMIT 1').format(
                sql.Identifier(schema), sql.Identifier(table))).fetchone() for table in TABLES[1:]):
            raise ServiceError('Operational evidence exists. Retention/privacy review is required; nothing was removed.', 409)
        for table in ('ss_discovery_dispatches', 'ss_discovery_items', 'ss_discovery_pages',
                      'ss_discovery_runs', 'ss_discovery_installation'):
            db.execute(sql.SQL('DROP TABLE {}.{}').format(sql.Identifier(schema), sql.Identifier(table)))
        db.execute(sql.SQL('DROP FUNCTION {}.ss_discovery_guard()').format(sql.Identifier(schema)))
        db.execute(sql.SQL('DROP INDEX {}.ss_discovery_jobs_tenant_event_uq').format(sql.Identifier(schema)))
        if readiness(db) != 'uninstalled' or _pos_seal(db) != before:
            raise _failure()
        return {'state': 'uninstalled', 'removed': True}
