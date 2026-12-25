"""Knowledge-fact persistence (docs/04 §7) — one collection over the shared P0 Repository.

A promoted fact is a state machine (published → frozen / retracted), so it is loaded as a ``Stored``
pair (record + revision) for read-modify-CAS-write, exactly like the kernel's tasks (docs/06 §4 P1).
Reusing ``Repository`` keeps the revision-CAS and replay guarantees without a second SQL schema.

SQLite FTS5 indexes only active facts. Product and exact artifact-version filters remain
part of retrieval, and each lifecycle write updates the index in the same transaction.
"""

from contextlib import contextmanager

from plumb.kernel.store import Stored
from plumb.persistence.repository import Repository
from plumb.workflow.knowledge.records import ACTIVE_STATES, KnowledgeFact

FACTS = 'knowledge_facts'


class KnowledgeStore:
    """Typed persistence for promoted knowledge facts over the shared Repository."""

    def __init__(self, repository: Repository):
        self._repo = repository

    @contextmanager
    def transaction(self):
        with self._repo.transaction() as repository:
            yield KnowledgeStore(repository)

    def audit(self, action, fact):
        sequence = (
            self._repo.count_collection('knowledge_audit')
            if hasattr(self._repo, 'count_collection')
            else len(self._repo.list_collection('knowledge_audit'))
        ) + 1
        self._repo.save('knowledge_audit', f'knowledge-{sequence}',
                        {'action': action, 'fact': fact.as_dict(), 'simulation': True}, 0)

    def create_fact(self, fact: KnowledgeFact) -> Stored[KnowledgeFact]:
        with self._repo.transaction() as repository:
            revision = repository.save(FACTS, fact.fact_id, fact.as_dict(), 0)
            _index_fact(repository, fact)
        return Stored(fact, revision)

    def load_fact(self, fact_id: str) -> Stored[KnowledgeFact] | None:
        row = self._repo.load(FACTS, fact_id)
        if row is None:
            return None
        body, revision = row
        return Stored(KnowledgeFact.from_dict(body), revision)

    def save_fact(self, stored: Stored[KnowledgeFact]) -> Stored[KnowledgeFact]:
        with self._repo.transaction() as repository:
            revision = repository.save(
                FACTS, stored.record.fact_id, stored.record.as_dict(), stored.revision
            )
            _index_fact(repository, stored.record)
        return Stored(stored.record, revision)

    def facts(self) -> list[KnowledgeFact]:
        return [
            KnowledgeFact.from_dict(body) for _id, body, _rev in self._repo.list_collection(FACTS)
        ]

    def active_for_subject(self, subject: str, product_id=None, version=None) -> KnowledgeFact | None:
        """The live (published/frozen) fact on ``subject``, if any — the conflict-check target."""
        for fact in self.facts():
            if (fact.subject == subject and fact.status in ACTIVE_STATES
                    and (product_id is None or fact.product_id == product_id)
                    and (version is None or fact.applicable_version == version)):
                return fact
        return None

    def search(self, query: str, *, product_id=None, version=None) -> list[KnowledgeFact]:
        """Search a literal FTS phrase without interpreting the caller's text as query syntax."""
        if not isinstance(query, str):
            raise ValueError('Knowledge query must be text.')
        with self._repo.transaction() as repository:
            _prepare_index(repository)
            clauses, values = [], []
            if query.strip():
                clauses.append('knowledge_fts MATCH ?')
                values.append('"' + query.replace('"', '""') + '"')
            for column, value in (('product_id', product_id), ('version', version)):
                if value is not None:
                    clauses.append(f'{column} = ?')
                    values.append(value)
            where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''
            with repository._connect() as connection:
                rows = connection.execute('SELECT fact_id FROM knowledge_fts' + where +
                                           ' ORDER BY fact_id', values).fetchall()
            return [KnowledgeFact.from_dict(repository.load(FACTS, row[0])[0]) for row in rows]


def _prepare_index(repository):
    with repository._connect() as connection:
        connection.execute('CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_fts USING fts5('
                           'fact_id UNINDEXED, product_id UNINDEXED, version UNINDEXED, subject, statement)')
        indexed = {row[0] for row in connection.execute('SELECT fact_id FROM knowledge_fts')}
        # Existing ledgers predate the index. Import them without replacing any fact or provenance.
        for identifier, body, _revision in repository.list_collection(FACTS):
            if identifier not in indexed and body['status'] in ACTIVE_STATES:
                _insert_index(connection, KnowledgeFact.from_dict(body))


def _insert_index(connection, fact):
    connection.execute('INSERT INTO knowledge_fts(fact_id,product_id,version,subject,statement) '
                       'VALUES(?,?,?,?,?)', (fact.fact_id, fact.product_id, fact.applicable_version,
                                            fact.subject, fact.statement))


def _index_fact(repository, fact):
    _prepare_index(repository)
    with repository._connect() as connection:
        connection.execute('DELETE FROM knowledge_fts WHERE fact_id=?', (fact.fact_id,))
        if fact.status in ACTIVE_STATES:
            _insert_index(connection, fact)
