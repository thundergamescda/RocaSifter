"""Explicit, bounded POS-credit component installation and catalog attestation.

No import-time IO, pool creation, app wiring or startup migration. A fresh
installation executes only the pinned literal DDL, then seals that creation's
catalog. Existing partial/untrusted catalogs are never adopted as a baseline.
"""
import hashlib
import json
from pathlib import Path
from psycopg import sql
from .security import ServiceError

MIGRATION_VERSION = 17
SQL_SHA256 = '707d6a2b3dea5a1fa41ee6bc1eeea2909860c4676a9c4675ebac769089eda0ad'
TABLES = (
    'ss_pos_credit_installation', 'ss_pos_credit_policies', 'ss_pos_credit_controls',
    'ss_credit_order_owners', 'ss_pos_credit_effects', 'ss_pos_credit_observations',
    'ss_pos_credit_allocations', 'ss_pos_credit_returns', 'ss_pos_credit_resolutions',
)
FUNCTIONS = ('ss_pos_credit_immutable', 'ss_pos_credit_allocation_guard', 'ss_pos_credit_lot_guard', 'ss_pos_credit_owner_guard')
MAX_CATALOG_BYTES = 262144


def _failure():
    return ServiceError('POS credit schema needs owner repair; credit spendability is not confirmed.', 409)


def _digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), default=str).encode()
    if len(raw) > MAX_CATALOG_BYTES:
        raise _failure()
    return hashlib.sha256(raw).hexdigest()


def _footprint(db):
    rows = db.execute("""SELECT 'relation:'||c.relname AS name FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname=current_schema() AND
        (c.relname LIKE 'ss_pos_%' OR c.relname='ss_credit_order_owners')
        UNION ALL SELECT 'function:'||p.proname FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname=current_schema() AND p.proname LIKE 'ss_pos_credit_%'
        UNION ALL SELECT 'trigger:'||t.tgname FROM pg_catalog.pg_trigger t
        JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname=current_schema() AND NOT t.tgisinternal AND t.tgname LIKE 'ss_pos_%'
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
        x.relname IN ('ss_pos_entry_customer','ss_pos_lot_customer'))
        ORDER BY t.relname,x.relname LIMIT 128""", (list(TABLES),)).fetchall()
    triggers = db.execute("""SELECT c.relname,t.tgname,t.tgenabled,pg_catalog.pg_get_triggerdef(t.oid,false) AS definition
        FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname=current_schema() AND NOT t.tgisinternal AND
        (c.relname=ANY(%s) OR t.tgname LIKE 'ss_pos_%%')
        ORDER BY c.relname,t.tgname LIMIT 128""", (list(TABLES),)).fetchall()
    functions = db.execute("""SELECT p.proname,pg_catalog.pg_get_functiondef(p.oid) AS definition,
        p.prosecdef,p.proconfig,p.proacl::text AS acl,pg_catalog.pg_get_userbyid(p.proowner) AS owner
        FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname=current_schema() AND p.proname LIKE 'ss_pos_credit_%'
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
    if len(raw) > 65536 or hashlib.sha256(raw).hexdigest() != SQL_SHA256:
        raise _failure()
    return raw.decode('utf-8')


def _reject_reserved_temp_relations(db):
    # TEMP is not globally revoked. Its application-reserved relation names
    # must never shadow unqualified marker, installation or financial tables.
    # Query only pg_catalog before touching any application relation.
    row=db.execute('''SELECT c.relname FROM pg_catalog.pg_class c
        WHERE c.relnamespace=pg_catalog.pg_my_temp_schema()
        AND pg_catalog.substr(c.relname,1,3)='ss_' LIMIT 1''').fetchone()
    if row:
        raise _failure()


def readiness(db):
    _reject_reserved_temp_relations(db)
    marker = db.execute('SELECT version FROM ss_schema_versions WHERE version=%s', (MIGRATION_VERSION,)).fetchone()
    footprint = _footprint(db)
    if not marker and not footprint:
        return 'uninstalled'
    if not marker or not footprint:
        raise _failure()
    _ddl()
    try:
        row = db.execute('SELECT ddl_sha256,catalog_sha256 FROM ss_pos_credit_installation WHERE singleton=true').fetchone()
        if not row or row['ddl_sha256'] != SQL_SHA256 or row['catalog_sha256'] != _digest(_catalog(db)):
            raise _failure()
    except ServiceError:
        raise
    except Exception:
        raise _failure() from None
    return 'installed'


def _unsafe_role(db, name):
    privileged=db.execute('''SELECT 1 FROM pg_catalog.pg_roles r WHERE
        (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls)
        AND pg_catalog.pg_has_role(%s,r.oid,'MEMBER') LIMIT 1''',(name,)).fetchone()
    owner=db.execute('''SELECT 1 FROM pg_catalog.pg_namespace n WHERE n.nspname=current_schema()
        AND pg_catalog.pg_has_role(%s,n.nspowner,'MEMBER')
        UNION ALL SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname=current_schema() AND pg_catalog.pg_has_role(%s,c.relowner,'MEMBER') LIMIT 1''',(name,name)).fetchone()
    ddl=db.execute('''SELECT pg_catalog.has_schema_privilege(%s,current_schema(),'CREATE') OR
        pg_catalog.has_database_privilege(%s,current_database(),'CREATE') AS allowed''',(name,name)).fetchone()['allowed']
    table_ddl=db.execute('''SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname=current_schema() AND c.relkind IN ('r','p') AND
        pg_catalog.has_table_privilege(%s,c.oid,'TRIGGER,TRUNCATE') LIMIT 1''',(name,)).fetchone()
    return bool(privileged or owner or ddl or table_ddl)


def require_worker_role(db):
    """No owner/DDL/session-owner fallback or testing waiver is accepted."""
    _reject_reserved_temp_relations(db)
    names=db.execute('SELECT current_user AS role_current,session_user AS role_session').fetchone()
    installed=db.execute('SELECT worker_role FROM ss_pos_credit_installation WHERE singleton=true').fetchone()
    if not installed or not installed['worker_role'] or any(name!=installed['worker_role'] for name in names.values()):
        raise ServiceError('Use the installed restricted credit worker connection.',403)
    for name in set(names.values()):
        if _unsafe_role(db,name):
            raise ServiceError('Owner, role-management or persistent-DDL-capable connections cannot process POS credit.',403)
        forbidden=db.execute('''SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
            WHERE n.nspname=current_schema() AND c.relname=ANY(%s) AND
            (pg_catalog.has_table_privilege(%s,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR
             pg_catalog.has_any_column_privilege(%s,c.oid,'INSERT')) LIMIT 1''',
            (['ss_pos_credit_installation','ss_pos_credit_policies','ss_pos_credit_controls'],name,name)).fetchone()
        updates=db.execute('''SELECT c.relname,a.attname FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid
            WHERE n.nspname=current_schema() AND c.relname=ANY(%s) AND a.attnum>0 AND NOT a.attisdropped
            AND pg_catalog.has_column_privilege(%s,c.oid,a.attnum,'UPDATE') AND
            NOT(c.relname IN ('ss_pos_credit_policies','ss_pos_credit_controls') AND a.attname='lock_guard') LIMIT 1''',
            (['ss_pos_credit_installation','ss_pos_credit_policies','ss_pos_credit_controls'],name)).fetchone()
        if forbidden or updates:
            raise ServiceError('The worker can rewrite protected POS policy or installation evidence.',403)


def install(database, *, operator_role, worker_role=None):
    """Explicit operator-only API; callers must separately authorize schema installation."""
    statement = _ddl()
    with database.transaction() as db:
        db.execute('SELECT pg_advisory_xact_lock(81726001)')
        role=db.execute('''SELECT current_user AS role_current,session_user AS role_session,
            pg_catalog.pg_get_userbyid(n.nspowner) AS schema_owner FROM pg_catalog.pg_namespace n
            WHERE n.nspname=current_schema()''').fetchone()
        if (not isinstance(operator_role,str) or not role or role['role_current']!=operator_role
                or role['role_session']!=operator_role or role['schema_owner']!=operator_role):
            raise ServiceError('Use the explicitly selected trusted schema-owner installation connection.',403)
        if readiness(db) == 'installed':
            previous=db.execute('SELECT worker_role FROM ss_pos_credit_installation WHERE singleton=true').fetchone()
            if worker_role is not None and previous['worker_role']!=worker_role:
                raise ServiceError('The sealed worker role differs; explicit component review is required.',409)
            return {'state': 'installed', 'created': False, 'version': MIGRATION_VERSION}
        schema = db.execute('SELECT current_schema() AS name').fetchone()['name']
        if not isinstance(schema, str) or not schema or len(schema) > 63:
            raise _failure()
        quoted = '"' + schema.replace('"', '""') + '"'
        db.execute(statement.replace('__SS_POS_SCHEMA__', quoted), prepare=False)
        if worker_role is not None:
            worker=db.execute('SELECT rolcanlogin FROM pg_catalog.pg_roles WHERE rolname=%s',(worker_role,)).fetchone()
            if not isinstance(worker_role,str) or worker_role==operator_role or not worker or not worker['rolcanlogin'] or _unsafe_role(db,worker_role):
                raise ServiceError('Select an existing separate unprivileged login worker role.',403)
            ident=sql.Identifier(worker_role)
            db.execute(sql.SQL('GRANT USAGE ON SCHEMA {} TO {}').format(sql.Identifier(schema),ident))
            for table in TABLES:
                db.execute(sql.SQL('GRANT SELECT ON {}.{} TO {}').format(sql.Identifier(schema),sql.Identifier(table),ident))
            for table in ('ss_credit_order_owners','ss_pos_credit_effects','ss_pos_credit_observations','ss_pos_credit_allocations','ss_pos_credit_returns','ss_pos_credit_resolutions'):
                db.execute(sql.SQL('GRANT INSERT ON {}.{} TO {}').format(sql.Identifier(schema),sql.Identifier(table),ident))
            for table,column in (('ss_credit_order_owners','owner_id'),('ss_pos_credit_allocations','restored_cents'),('ss_pos_credit_policies','lock_guard'),('ss_pos_credit_controls','lock_guard')):
                db.execute(sql.SQL('GRANT UPDATE ({}) ON {}.{} TO {}').format(sql.Identifier(column),sql.Identifier(schema),sql.Identifier(table),ident))
        signature = _digest(_catalog(db))
        db.execute('''INSERT INTO ss_pos_credit_installation(singleton,ddl_sha256,catalog_sha256,installer_role,worker_role)
                      VALUES (true,%s,%s,current_user,%s)''', (SQL_SHA256, signature,worker_role))
        if readiness(db) != 'installed':
            raise _failure()
        return {'state': 'installed', 'created': True, 'version': MIGRATION_VERSION}
