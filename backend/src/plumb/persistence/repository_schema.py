"""Canonical SQLite schema definitions, O(1) DDL verification, and orthogonal query builder.

Single source of truth for ``records`` indexes, causal/dirty triggers, forward ``schema_rev``
downgrade protection, and boolean-distributive collection queries.
"""

from __future__ import annotations

import re
import sqlite3

_SCHEMA = """CREATE TABLE IF NOT EXISTS records (
    collection TEXT NOT NULL,
    id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    body TEXT NOT NULL,
    created_seq INTEGER,
    PRIMARY KEY (collection, id))"""
_CAUSAL_COLLECTIONS = frozenset({'events', 'decisions'})
_CURRENT_SCHEMA_REV = 2

_PK_TASK_COLLECTIONS_SQL = (
    "'tasks', 'budgets', 'goal_criteria', 'lab_environments', "
    "'task_capabilities', 'lab_authorizations', 'scheduling_demands'"
)
_CROSS_TASK_COLLECTIONS_SQL = (
    "'tasks', 'sessions', 'dialogue_runtimes', 'scheduling_demands', "
    "'provider_cooldowns', 'provider_cooldown', 'application_resources', "
    "'lab_operations', 'conversations', 'conversation_turns', "
    "'conversation_messages', 'conversation_actions'"
)

_IF_NOT_EXISTS_RE = re.compile(
    r'^CREATE\s+(UNIQUE\s+)?(INDEX|TRIGGER)\s+IF\s+NOT\s+EXISTS\s+',
    re.IGNORECASE,
)


def _norm_schema_sql(sql: str | None) -> str:
    collapsed = ' '.join((sql or '').strip().rstrip(';').split())
    return _IF_NOT_EXISTS_RE.sub(
        lambda m: f"CREATE {m.group(1).upper() if m.group(1) else ''}{m.group(2).upper()} ",
        collapsed,
    )


def _sql_tid_expr(row_ref: str) -> str:
    """Return a strict two-valued non-NULL SQL TEXT expression resolving a record's task_id (or ``''``)."""
    return (
        "CASE "
        f"WHEN {row_ref}.collection IN ({_PK_TASK_COLLECTIONS_SQL}) "
        f"THEN COALESCE({row_ref}.id, '') "
        f"WHEN json_valid({row_ref}.body) = 1 "
        f"AND COALESCE(json_type({row_ref}.body, '$.task_id'), '') = 'text' "
        f"AND COALESCE(json_extract({row_ref}.body, '$.task_id'), '') != '' "
        f"THEN json_extract({row_ref}.body, '$.task_id') "
        f"WHEN {row_ref}.collection = 'deliveries' "
        f"AND json_valid({row_ref}.body) = 1 "
        f"AND COALESCE(json_type({row_ref}.body, '$.work_order_id'), '') = 'text' "
        "THEN COALESCE(("
        "SELECT CASE "
        "WHEN json_valid(w.body) = 1 AND COALESCE(json_type(w.body, '$.task_id'), '') = 'text' "
        "THEN COALESCE(json_extract(w.body, '$.task_id'), '') "
        "ELSE '' END "
        "FROM records w "
        f"WHERE w.collection = 'work_orders' AND w.id = json_extract({row_ref}.body, '$.work_order_id')"
        "), '') "
        "ELSE '' END"
    )


def _build_expected_index_sqls() -> dict[str, str]:
    out: dict[str, str] = {}
    for field in ('task_id', 'status', 'work_order_id', 'kind', 'by', 'conversation_id'):
        name = f'records_{field}'
        out[name] = f"CREATE INDEX {name} ON records (collection, json_extract(body, '$.{field}'), id)"
    out['records_coll_conv_status'] = (
        "CREATE INDEX records_coll_conv_status ON records "
        "(collection, json_extract(body, '$.conversation_id'), json_extract(body, '$.status'), id)"
    )
    out['records_coll_task_kind'] = (
        "CREATE INDEX records_coll_task_kind ON records "
        "(collection, json_extract(body, '$.task_id'), json_extract(body, '$.kind'), id)"
    )
    out['records_coll_task_status'] = (
        "CREATE INDEX records_coll_task_status ON records "
        "(collection, json_extract(body, '$.task_id'), json_extract(body, '$.status'), id)"
    )
    out['records_coll_task_wo'] = (
        "CREATE INDEX records_coll_task_wo ON records "
        "(collection, json_extract(body, '$.task_id'), json_extract(body, '$.work_order_id'), id)"
    )
    out['records_coll_task_by'] = (
        "CREATE INDEX records_coll_task_by ON records "
        "(collection, json_extract(body, '$.task_id'), json_extract(body, '$.by'), id)"
    )
    out['records_lab_uncleaned'] = (
        "CREATE INDEX records_lab_uncleaned ON records "
        "(collection, json_extract(body, '$.cleanup_confirmed'), id) "
        "WHERE collection='lab_operations' AND json_extract(body, '$.cleanup_confirmed')=0"
    )
    out['records_event_epoch'] = (
        "CREATE INDEX records_event_epoch ON records "
        "(collection, json_extract(body, '$.task_id'), id) "
        "WHERE collection='events' AND json_type(body, '$.epoch') IS NOT NULL"
    )
    out['records_event_attempt'] = (
        "CREATE INDEX records_event_attempt ON records "
        "(collection, json_extract(body, '$.task_id'), id) "
        "WHERE collection='events' AND json_type(body, '$.attempt') IS NOT NULL"
    )
    out['records_event_host_tool'] = (
        "CREATE INDEX records_event_host_tool ON records "
        "(collection, json_extract(body, '$.task_id'), json_extract(body, '$.tool'), id) "
        "WHERE collection='events' AND json_extract(body, '$.kind')='host_tool'"
    )
    return out


def _build_dirty_trigger_sql(suffix: str, verb_clause: str, row_ref: str) -> str:
    cur_tid_sql = _sql_tid_expr(row_ref)
    if suffix == 'upd':
        old_tid_sql = _sql_tid_expr('OLD')
        old_task_bump = (
            "INSERT INTO _task_seq (task_id, seq) "
            f"SELECT old_tid, 1 FROM (SELECT ({old_tid_sql}) AS old_tid, ({cur_tid_sql}) AS new_tid) "
            "WHERE old_tid != '' AND old_tid != new_tid "
            "ON CONFLICT(task_id) DO UPDATE SET seq = seq + 1; "
        )
        unscoped_cond = (
            f"NEW.collection IN ({_CROSS_TASK_COLLECTIONS_SQL}) "
            f"OR OLD.collection IN ({_CROSS_TASK_COLLECTIONS_SQL}) "
            f"OR ({cur_tid_sql}) = '' "
            f"OR ({old_tid_sql}) = ''"
        )
    else:
        old_task_bump = ""
        unscoped_cond = (
            f"{row_ref}.collection IN ({_CROSS_TASK_COLLECTIONS_SQL}) "
            f"OR ({cur_tid_sql}) = ''"
        )
    return (
        f"CREATE TRIGGER trg_records_dirty_{suffix} "
        f"AFTER {verb_clause} ON records "
        f"WHEN {row_ref}.collection NOT IN ('session_leases', 'static_checker_blobs') "
        "BEGIN "
        "UPDATE _repo_seq SET dirty_seq = dirty_seq + 1 WHERE id = 1; "
        "INSERT INTO _task_seq (task_id, seq) "
        f"SELECT tid, 1 FROM (SELECT ({cur_tid_sql}) AS tid) "
        "WHERE tid != '' "
        "ON CONFLICT(task_id) DO UPDATE SET seq = seq + 1; "
        + old_task_bump
        + f"UPDATE _repo_seq SET unscoped_seq = unscoped_seq + 1 WHERE id = 1 AND ({unscoped_cond}); "
        "END"
    )


def _build_expected_trigger_sqls() -> dict[str, str]:
    out: dict[str, str] = {
        'trg_records_seq_ins': (
            'CREATE TRIGGER trg_records_seq_ins '
            'AFTER INSERT ON records '
            'WHEN NEW.created_seq IS NULL '
            'BEGIN '
            'UPDATE _repo_seq SET insert_seq = MAX(insert_seq, NEW.rowid - 1) + 1 WHERE id = 1; '
            'UPDATE records SET created_seq = (SELECT insert_seq FROM _repo_seq WHERE id = 1) '
            'WHERE rowid = NEW.rowid; '
            'END'
        ),
        'trg_records_seq_sync_ins': (
            'CREATE TRIGGER trg_records_seq_sync_ins '
            'AFTER INSERT ON records '
            'WHEN NEW.created_seq IS NOT NULL '
            'BEGIN '
            'UPDATE _repo_seq SET insert_seq = MAX(insert_seq, NEW.created_seq, NEW.rowid) WHERE id = 1; '
            'END'
        ),
    }
    for suffix, verb_clause, row_ref in (
        ('ins', 'INSERT', 'NEW'),
        ('upd', 'UPDATE OF collection, id, revision, body', 'NEW'),
        ('del', 'DELETE', 'OLD'),
    ):
        out[f'trg_records_dirty_{suffix}'] = _build_dirty_trigger_sql(suffix, verb_clause, row_ref)
    return out


_EXPECTED_INDEX_SQLS = _build_expected_index_sqls()
_EXPECTED_TRIGGER_SQLS = _build_expected_trigger_sqls()
_REQUIRED_TRIGGERS = frozenset(_EXPECTED_TRIGGER_SQLS)
_EXPECTED_INDEX_NORM_SQLS = {k: _norm_schema_sql(v) for k, v in _EXPECTED_INDEX_SQLS.items()}
_EXPECTED_TRIGGER_NORM_SQLS = {k: _norm_schema_sql(v) for k, v in _EXPECTED_TRIGGER_SQLS.items()}


def _read_schema_rev(db: sqlite3.Connection) -> int | None:
    row = db.execute('SELECT schema_rev FROM _repo_seq WHERE id = 1').fetchone()
    rev = row[0] if row else None
    if rev is not None and (type(rev) is not int or not 0 <= rev <= _CURRENT_SCHEMA_REV):
        raise ValueError(
            f'Database schema_rev {rev!r} is newer than supported ({_CURRENT_SCHEMA_REV}) '
            'or invalid; refusing to write to prevent schema downgrade.'
        )
    return rev


def assert_write_version_current(db: sqlite3.Connection) -> None:
    # The outer write lock pins both markers. A long-lived connection may outlive an
    # upgrade, even one that changes only the revision row and leaves all DDL intact.
    if db.execute('PRAGMA user_version').fetchone()[0] != 1:
        raise ValueError('Database user_version changed; reopen the workspace before writing.')
    if _read_schema_rev(db) != _CURRENT_SCHEMA_REV:
        raise ValueError('Database schema_rev changed; reopen the workspace before writing.')


def inspect_writable_schema_version(
    db: sqlite3.Connection,
) -> tuple[int, list[tuple], set[str], set[str], int | None]:
    """Validate forward schema versions before any DDL/DML touches disk."""
    version = db.execute('PRAGMA user_version').fetchone()[0]
    if version > 1:
        raise ValueError('Database schema is newer or belongs to the legacy implementation.')
    master_rows = db.execute('SELECT type, name, tbl_name, sql FROM sqlite_master').fetchall()
    tables = {name for typ, name, _tbl, _sql in master_rows if typ == 'table'}
    seq_cols: set[str] = set()
    rev: int | None = None
    if '_repo_seq' in tables:
        seq_cols = {row[1] for row in db.execute('PRAGMA table_info(_repo_seq)').fetchall()}
        if 'schema_rev' in seq_cols:
            rev = _read_schema_rev(db)
    return version, master_rows, tables, seq_cols, rev


def assert_writable_schema_supported(db: sqlite3.Connection) -> None:
    """Fail-closed guard against overwriting newer ``user_version`` or ``schema_rev`` workspaces."""
    inspect_writable_schema_version(db)


def _triggers_current(master_rows: list[tuple]) -> bool:
    triggers = {
        name: _norm_schema_sql(sql)
        for typ, name, tbl, sql in master_rows
        if typ == 'trigger' and tbl == 'records' and sql
    }
    return all(triggers.get(name) == exp for name, exp in _EXPECTED_TRIGGER_NORM_SQLS.items())


def is_schema_current(db: sqlite3.Connection) -> bool:
    """O(1) single-pass catalog check (~108 VM steps, zero ``records`` table scan, zero DDL)."""
    version, master_rows, tables, seq_cols, rev = inspect_writable_schema_version(db)
    if version != 1 or not {'records', '_repo_seq', '_task_seq'}.issubset(tables):
        return False
    if not {'dirty_seq', 'unscoped_seq', 'insert_seq', 'schema_rev'}.issubset(seq_cols):
        return False
    if rev != _CURRENT_SCHEMA_REV:
        return False
    rec_cols = {row[1] for row in db.execute('PRAGMA table_info(records)').fetchall()}
    if 'created_seq' not in rec_cols:
        return False
    mode_row = db.execute('PRAGMA journal_mode').fetchone()
    if not mode_row or str(mode_row[0]).lower() not in ('wal', 'memory'):
        return False
    if not _triggers_current(master_rows):
        return False
    indexes = {
        name: _norm_schema_sql(sql)
        for typ, name, tbl, sql in master_rows
        if typ == 'index' and tbl == 'records' and sql
    }
    return all(indexes.get(name) == exp for name, exp in _EXPECTED_INDEX_NORM_SQLS.items())


def _reconcile_created_seq_column(db: sqlite3.Connection) -> None:
    rec_cols = {row[1] for row in db.execute('PRAGMA table_info(records)')}
    if 'created_seq' not in rec_cols:
        db.execute('ALTER TABLE records ADD COLUMN created_seq INTEGER')
        db.execute('UPDATE records SET created_seq = rowid WHERE created_seq IS NULL')
        return
    if db.execute('SELECT 1 FROM records WHERE created_seq IS NULL LIMIT 1').fetchone() is None:
        return
    inverted = db.execute(
        'SELECT 1 FROM ('
        'SELECT created_seq, LAG(created_seq) OVER (ORDER BY rowid) AS prev_seq '
        'FROM records WHERE created_seq IS NOT NULL'
        ') WHERE prev_seq IS NOT NULL AND created_seq < prev_seq LIMIT 1'
    ).fetchone()
    if inverted is None:
        db.execute('UPDATE records SET created_seq = rowid')
    else:
        db.execute('UPDATE records SET created_seq = rowid WHERE created_seq IS NULL')


def _reconcile_seq_tables(db: sqlite3.Connection) -> None:
    db.execute(
        'CREATE TABLE IF NOT EXISTS _repo_seq ('
        'id INTEGER PRIMARY KEY CHECK (id = 1), '
        'dirty_seq INTEGER NOT NULL, '
        'unscoped_seq INTEGER NOT NULL DEFAULT 0, '
        'insert_seq INTEGER NOT NULL DEFAULT 0, '
        'schema_rev INTEGER NOT NULL DEFAULT 0)'
    )
    seq_cols = {row[1] for row in db.execute('PRAGMA table_info(_repo_seq)')}
    if 'unscoped_seq' not in seq_cols:
        db.execute('ALTER TABLE _repo_seq ADD COLUMN unscoped_seq INTEGER NOT NULL DEFAULT 0')
    if 'insert_seq' not in seq_cols:
        db.execute('ALTER TABLE _repo_seq ADD COLUMN insert_seq INTEGER NOT NULL DEFAULT 0')
    if 'schema_rev' not in seq_cols:
        db.execute('ALTER TABLE _repo_seq ADD COLUMN schema_rev INTEGER NOT NULL DEFAULT 0')
    db.execute(
        'INSERT OR IGNORE INTO _repo_seq (id, dirty_seq, unscoped_seq, insert_seq, schema_rev) '
        'VALUES (1, 0, 0, 0, 0)'
    )
    db.execute(
        'UPDATE _repo_seq SET insert_seq = MAX(insert_seq, '
        'COALESCE((SELECT MAX(COALESCE(created_seq, rowid)) FROM records), 0)) WHERE id = 1'
    )
    db.execute(
        'CREATE TABLE IF NOT EXISTS _task_seq ('
        'task_id TEXT PRIMARY KEY, '
        'seq INTEGER NOT NULL) WITHOUT ROWID'
    )


def apply_schema_migration(db: sqlite3.Connection) -> None:
    """Idempotently migrate or heal schema objects to ``_CURRENT_SCHEMA_REV``."""
    version, master_rows, tables, _seq_cols, _rev = inspect_writable_schema_version(db)
    if version == 0 and tables and 'records' not in tables:
        raise ValueError('Legacy database requires explicit migration; it is not a rewrite workspace.')
    db.execute(_SCHEMA)
    for trig_name in _EXPECTED_TRIGGER_SQLS:
        db.execute(f'DROP TRIGGER IF EXISTS {trig_name}')
    _reconcile_created_seq_column(db)
    existing_indexes = {
        name: _norm_schema_sql(sql)
        for typ, name, tbl, sql in master_rows
        if typ == 'index' and tbl == 'records' and sql
    }
    for idx_name, idx_sql in _EXPECTED_INDEX_SQLS.items():
        if existing_indexes.get(idx_name) != _EXPECTED_INDEX_NORM_SQLS[idx_name]:
            db.execute(f'DROP INDEX IF EXISTS {idx_name}')
            db.execute(idx_sql)
    _reconcile_seq_tables(db)
    for trig_sql in _EXPECTED_TRIGGER_SQLS.values():
        db.execute(trig_sql)
    if '_repo_seq' in tables and not _triggers_current(master_rows):
        # Old triggers may already have missed changes. There is no reliable list of
        # affected tasks, so expire both cursor types once in the same repair commit.
        db.execute('UPDATE _repo_seq SET dirty_seq = dirty_seq + 1, '
                   'unscoped_seq = unscoped_seq + 1 WHERE id = 1')
    db.execute('UPDATE _repo_seq SET schema_rev = ? WHERE id = 1', (_CURRENT_SCHEMA_REV,))
    db.execute('PRAGMA user_version=1')


def _build_base_predicates(
    collection: str,
    *,
    task_id=None,
    work_order_task_id=None,
    status=None,
    work_order_id=None,
    author=None,
    cleanup_confirmed=None,
    conversation_id=None,
    has_epoch: bool = False,
    has_attempt: bool = False,
) -> tuple[list[str], list]:
    if collection in ('events', 'lab_operations'):
        base_preds: list[str] = [f"collection='{collection}'"]
        base_vals: list = []
    else:
        base_preds = ['collection=?']
        base_vals = [collection]
    if cleanup_confirmed is not None:
        base_preds.append(f"json_extract(body, '$.cleanup_confirmed')={1 if cleanup_confirmed else 0}")
    if has_epoch:
        base_preds.append("json_type(body, '$.epoch') IS NOT NULL")
    if has_attempt:
        base_preds.append("json_type(body, '$.attempt') IS NOT NULL")
    for field, value in (
        ('task_id', task_id),
        ('status', status),
        ('work_order_id', work_order_id),
        ('by', author),
        ('conversation_id', conversation_id),
    ):
        if value is not None:
            base_preds.append(f"json_extract(body, '$.{field}')=?")
            base_vals.append(value)
    if work_order_task_id is not None:
        base_preds.append(
            "json_extract(body, '$.work_order_id') IN ("
            "SELECT id FROM records WHERE collection='work_orders' AND json_extract(body, '$.task_id')=?)"
        )
        base_vals.append(work_order_task_id)
    return base_preds, base_vals


def build_collection_query(
    collection: str, *, has_created_seq: bool, task_id=None, work_order_task_id=None,
    status=None, work_order_id=None, author=None, kinds_tuple: tuple[str, ...] | None = None,
    tool=None, cleanup_confirmed=None, conversation_id=None, has_epoch: bool = False, has_attempt: bool = False,
) -> tuple[str, list]:
    """Build a 100% predicate-orthogonal SQL query hitting partial and expression indexes."""
    base_preds, base_vals = _build_base_predicates(
        collection, task_id=task_id, work_order_task_id=work_order_task_id, status=status,
        work_order_id=work_order_id, author=author, cleanup_confirmed=cleanup_confirmed,
        conversation_id=conversation_id, has_epoch=has_epoch, has_attempt=has_attempt,
    )
    is_causal = collection in _CAUSAL_COLLECTIONS
    cseq_expr = 'created_seq' if has_created_seq else 'NULL AS created_seq'
    if collection == 'events' and tool is not None and kinds_tuple is not None and 'host_tool' in kinds_tuple:
        other_kinds = tuple(k for k in kinds_tuple if k != 'host_tool')
        if not other_kinds:
            preds = [*base_preds, "json_extract(body, '$.kind')='host_tool'", "json_extract(body, '$.tool')=?"]
            return f"SELECT id, body, revision, {cseq_expr}, rowid FROM records WHERE " + ' AND '.join(preds), [*base_vals, tool]
        in_clause = ','.join('?' for _ in other_kinds)
        left_where = ' AND '.join([*base_preds, f"json_extract(body, '$.kind') IN ({in_clause})"])
        right_where = ' AND '.join([*base_preds, "json_extract(body, '$.kind')='host_tool'", "json_extract(body, '$.tool')=?"])
        inner_cols = f'id, body, revision, {cseq_expr}, rowid AS _rid'
        sql = (
            f"SELECT id, body, revision, created_seq, _rid FROM ("
            f"SELECT {inner_cols} FROM records WHERE {left_where} "
            f"UNION ALL SELECT {inner_cols} FROM records WHERE {right_where})"
        )
        return sql, [*base_vals, *other_kinds, *base_vals, tool]
    preds, vals = list(base_preds), list(base_vals)
    if tool is not None:
        preds.append("json_extract(body, '$.tool')=?")
        vals.append(tool)
    if kinds_tuple is not None:
        preds.append("json_extract(body, '$.kind') IN (" + ','.join('?' for _ in kinds_tuple) + ')')
        vals.extend(kinds_tuple)
    index = ' INDEXED BY records_work_order_id' if collection == 'deliveries' and work_order_task_id is not None else ''
    if is_causal:
        return f"SELECT id, body, revision, {cseq_expr}, rowid FROM records{index} WHERE " + ' AND '.join(preds), vals
    return f"SELECT id, body, revision FROM records{index} WHERE " + ' AND '.join(preds) + ' ORDER BY id', vals
