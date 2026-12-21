"""Storage boundary Protocol (Dependency Inversion).

Retrieval and ingestion depend on `GraphStore`, never on `neo4j` directly.
This enables fast unit testing with an in-memory fake and keeps the DB engine swappable.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from threatgraph.domain.models import Entity, Relationship, ReviewItem


@dataclass(frozen=True)
class LoadSummary:
    entities_upserted: int
    aliases_upserted: int
    tactics_upserted: int
    relationships_upserted: int
    relationships_skipped_dangling: int
    review_items_upserted: int


@dataclass(frozen=True)
class DatasetVersionRecord:
    version_id: str
    source: str
    commit_sha: str
    schema_version: str
    entity_count: int
    relationship_count: int


class GraphStore(Protocol):
    """Abstract interface implemented by Neo4jStore (and fakes in unit tests)."""

    def ensure_schema(self) -> None:
        """Create constraints and indexes idempotently."""
        ...

    def upsert_entities(self, entities: tuple[Entity, ...]) -> tuple[int, int, int]:
        """Upsert entities, first-class :Alias (+ NAMED_BY), and :Tactic (+ IN_TACTIC).

        Returns (entities_upserted, aliases_upserted, tactics_upserted).
        """
        ...

    def upsert_relationships(self, relationships: tuple[Relationship, ...]) -> tuple[int, int]:
        """Upsert relationships with full OpenCTI-style provenance.

        Returns (upserted, skipped_dangling).
        """
        ...

    def upsert_review_items(self, items: tuple[ReviewItem, ...]) -> int:
        """Store ambiguous entity-resolution candidates for human review."""
        ...

    def record_dataset_version(self, record: DatasetVersionRecord) -> None:
        """Record the ingested dataset version for reproducibility."""
        ...

    def count_graph(self) -> dict[str, int]:
        """Return high-level counts (entities, aliases, tactics, relationships, review_items)."""
        ...

    def close(self) -> None:
        """Release underlying driver/connection resources."""
        ...
