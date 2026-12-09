"""PostgreSQL transactions, tenant scope and versioned schema installation."""
from contextlib import contextmanager
from pathlib import Path
import os
import re
import threading
from psycopg import OperationalError, ProgrammingError
from psycopg.conninfo import conninfo_to_dict
from psycopg.pq import ConnStatus, TransactionStatus
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool


# Core migrations and explicit component migrations share ss_schema_versions.
# Reserve component markers centrally. Core migrations never install label
# protocol9/component16 or POS credit/component17.
CORE_SCHEMA_VERSION = 15
RESERVED_COMPONENT_SCHEMA_VERSIONS = ((16, 'intake-labels-protocol-v9'), (17, 'pos-credit-v1'))


def _core_migration_sql():
    """Validate our owned literal marker grammar, not arbitrary caller SQL."""
    statement = (Path(__file__).parent / 'schema.sql').read_text()
    marker_lines = [line.strip() for line in statement.splitlines()
                    if line.strip().startswith('INSERT INTO ss_schema_versions')]
    grammar = re.compile(r'INSERT INTO ss_schema_versions\(version\) VALUES \(([1-9][0-9]{0,2})\) ON CONFLICT DO NOTHING;')
    matches = [grammar.fullmatch(line) for line in marker_lines]
    if any(match is None for match in matches):
        raise RuntimeError('Invalid core schema migration source; component versions are reserved.')
    versions = tuple(int(match.group(1)) for match in matches)
    reserved = {version for version, _ in RESERVED_COMPONENT_SCHEMA_VERSIONS}
    if versions != tuple(range(1, CORE_SCHEMA_VERSION + 1)) or reserved.intersection(versions):
        raise RuntimeError('Invalid core schema migration source; component versions are reserved.')
    return statement

def _tls_mode(url):
    """Preserve explicit URL > environment TLS policy; never weaken verification.

    A service can override environment defaults, so an opaque service requires
    an explicit URL mode. Nested database conninfo is unsupported, not expanded.
    Otherwise require encryption for the private pilot; system trust retains
    libpq's verify-full default. Require alone does not authenticate a hostname.
    Trust paths and all other connection parameters remain libpq-owned.
    """
    if not isinstance(url,str):raise ValueError('Invalid database connection configuration.')
    try:parameters=conninfo_to_dict(url)
    except (ProgrammingError,TypeError,ValueError):
        raise ValueError('Invalid database connection configuration.') from None
    dbname=parameters.get('dbname') or os.environ.get('PGDATABASE','')
    if '=' in dbname or dbname.startswith(('postgres://','postgresql://')):
        raise ValueError('Nested database connection configuration is not supported.')
    mode=parameters.get('sslmode')
    if mode is None:
        if parameters.get('service') or os.environ.get('PGSERVICE'):
            raise ValueError('Database services require an explicit TLS mode in the connection string.')
        mode=os.environ.get('PGSSLMODE')
        if mode is None:
            root=parameters.get('sslrootcert') or os.environ.get('PGSSLROOTCERT')
            mode='verify-full' if root=='system' else 'require'
    if mode not in ('require','verify-ca','verify-full'):
        raise ValueError('Database TLS mode must be require, verify-ca or verify-full.')
    return mode


class Database:
    def __init__(self,url,*,max_size=5,schema=None):
        kwargs={'row_factory':dict_row,'connect_timeout':10,'sslmode':_tls_mode(url)}
        if schema is not None:
            if not re.fullmatch(r'ss_test_[a-f0-9]{32}',schema):raise ValueError('Invalid isolated test schema.')
            kwargs['options']='-c search_path='+schema+',pg_catalog'
        # Create worker threads in the serving process, not during WSGI import.
        # An eagerly opened pool can be inherited across a prefork server start
        # with no functioning maintenance threads in the child.
        self._url,self._kwargs,self._max_size=url,kwargs,max_size
        self._pool=None
        self._pid=os.getpid()
        self._pool_lock=threading.Lock()

    @property
    def pool(self):
        pid=os.getpid()
        if self._pid!=pid:
            self._pid=pid;self._pool=None;self._pool_lock=threading.Lock()
        with self._pool_lock:
            if self._pool is None:
                pool=ConnectionPool(self._url,min_size=1,max_size=self._max_size,
                                    open=False,timeout=10,kwargs=self._kwargs)
                try:pool.open(wait=True,timeout=10)
                except Exception:
                    pool.close();raise
                self._pool=pool
            return self._pool

    @contextmanager
    def transaction(self):
        """Return normally only after this context's real commit/release.

        Psycopg may silently skip exit work on a closed connection, and marks
        a transaction COMMITTED before sending its command. Check both sides
        of the library exit, not just its status field. A nested success means
        a released savepoint; durability still belongs to its outer commit.
        The pool owns this connection exclusively for the context's lifetime.
        """
        with self.pool.connection() as db:
            with db.transaction() as transaction:
                # With no explicit savepoint name, the public property is empty
                # for the main transaction and populated for nested contexts.
                nested=bool(transaction.savepoint_name)
                yield db
                # Do not let a close/BAD connection skip COMMIT, or let a
                # swallowed SQL error turn COMMIT into an acknowledged ROLLBACK.
                if (db.closed or db.info.status!=ConnStatus.OK or
                        db.info.transaction_status!=TransactionStatus.INTRANS):
                    raise OperationalError('Database transaction could not be confirmed before commit.')
            expected=TransactionStatus.INTRANS if nested else TransactionStatus.IDLE
            if (transaction.status!=transaction.Status.COMMITTED or db.closed or
                    db.info.status!=ConnStatus.OK or db.info.transaction_status!=expected):
                raise OperationalError('Database transaction commit or savepoint release was not confirmed.')

    def migrate(self):
        statement = _core_migration_sql()
        with self.transaction() as db:
            db.execute('SELECT pg_advisory_xact_lock(81726001)')
            db.execute(statement,prepare=False)

    def ready(self):
        with self.transaction() as db:
            return db.execute('SELECT version FROM ss_schema_versions WHERE version=15').fetchone() is not None

    def close(self):
        if self._pool is not None and self._pid==os.getpid():self._pool.close()


def audit(db,tenant,staff,action,entity,details=None):
    db.execute('INSERT INTO ss_audit(tenant_id,staff_id,action,entity_id,details) VALUES (%s,%s,%s,%s,%s)',
               (tenant,staff,action,str(entity),Jsonb(details or {})))
