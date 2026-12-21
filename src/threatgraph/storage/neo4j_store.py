"""Neo4j 5 Community implementation of `GraphStore`.

Models OpenCTI / STIX 2.1 concepts natively in the property graph:
- Base label `:Entity` + STIX type label (`:IntrusionSet`, `:Malware`, `:AttackPattern`, ...)
- OpenCTI `standard_id` (+ `opencti_type`, `x_mitre_id`, `alias_ids`) indexed alongside `id`
- First-class `:Tactic` nodes (`IN_TACTIC`) replacing packed `kill_chain` strings
- First-class `:Alias` nodes (`HAS_ALIAS`) + `:Organization` vendor attribution (`NAMED_BY`)
- First-class relationship provenance (`edge_id`, `source`, `method`, `confidence`, `inferred`,
  `detail`, `tags`, `start_time`, `stop_time`)
- `:ReviewItem` nodes for ambiguous collisions & `:DatasetVersion` for reproducibility
- Lucene full-text indexes + 384-d HNSW cosine vector index in the same store
"""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Any

from neo4j import Driver, GraphDatabase

from threatgraph.domain.models import Entity, Relationship, ReviewItem
from threatgraph.progress import make_progress
from threatgraph.retrieval.embeddings import build_entity_text
from threatgraph.storage.protocol import DatasetVersionRecord

_BATCH_SIZE = 1000
_EMBEDDING_DIM = 384

_SCHEMA_STATEMENTS: tuple[str, ...] = (
    # Uniqueness constraints
    "CREATE CONSTRAINT entity_id IF NOT EXISTS FOR (e:Entity) REQUIRE e.id IS UNIQUE",
    "CREATE CONSTRAINT alias_id IF NOT EXISTS FOR (a:Alias) REQUIRE a.id IS UNIQUE",
    "CREATE CONSTRAINT tactic_id IF NOT EXISTS FOR (t:Tactic) REQUIRE t.id IS UNIQUE",
    "CREATE CONSTRAINT review_item_id IF NOT EXISTS FOR (r:ReviewItem) REQUIRE r.id IS UNIQUE",
    "CREATE CONSTRAINT dataset_ver_id IF NOT EXISTS FOR (d:DatasetVersion) REQUIRE d.id IS UNIQUE",
    # Range indexes for fast lookups & filtering
    "CREATE INDEX entity_standard_id IF NOT EXISTS FOR (e:Entity) ON (e.standard_id)",
    "CREATE INDEX entity_opencti_type IF NOT EXISTS FOR (e:Entity) ON (e.opencti_type)",
    "CREATE INDEX entity_ext_id IF NOT EXISTS FOR (e:Entity) ON (e.external_id)",
    "CREATE INDEX entity_revoked IF NOT EXISTS FOR (e:Entity) ON (e.revoked)",
    "CREATE INDEX entity_dataset IF NOT EXISTS FOR (e:Entity) ON (e.source_dataset)",
    "CREATE INDEX entity_tlp IF NOT EXISTS FOR (e:Entity) ON (e.tlp)",
    "CREATE INDEX alias_norm IF NOT EXISTS FOR (a:Alias) ON (a.normalized)",
    "CREATE INDEX location_iso IF NOT EXISTS FOR (l:Location) ON (l.iso)",
    # Full-text search (Lucene BM25)
    (
        "CREATE FULLTEXT INDEX entity_fulltext IF NOT EXISTS "
        "FOR (e:Entity) ON EACH [e.name, e.external_id, e.description]"
    ),
    "CREATE FULLTEXT INDEX alias_fulltext IF NOT EXISTS FOR (a:Alias) ON EACH [a.value]",
    # Vector search (native HNSW cosine, local all-MiniLM-L6-v2 384-d)
    (
        "CREATE VECTOR INDEX entity_vector IF NOT EXISTS "
        "FOR (e:Entity) ON e.embedding "
        f"OPTIONS {{indexConfig: {{`vector.dimensions`: {_EMBEDDING_DIM}, "
        "`vector.similarity_function`: 'cosine'}}"
    ),
)


class Neo4jStore:
    """Idempotent batched Neo4j loader implementing `GraphStore`."""

    def __init__(self, uri: str, user: str, password: str) -> None:
        self._driver: Driver = GraphDatabase.driver(uri, auth=(user, password))

    def close(self) -> None:
        self._driver.close()

    def fetch_cve_mentions(self) -> dict[str, list[tuple[str, str]]]:
        """Return `{CVE-YYYY-NNNN: [(entity_id, entity_type), ...]}` from existing entities."""
        import re

        cve_re = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
        with self._driver.session() as session:
            rows = session.execute_read(
                lambda tx: [
                    dict(r)
                    for r in tx.run(
                        "MATCH (e:Entity) "
                        "WHERE NOT e:Vulnerability "
                        "  AND (e.description CONTAINS 'CVE-' OR e.name CONTAINS 'CVE-' "
                        "       OR coalesce(e.external_refs_json, '') CONTAINS 'CVE-') "
                        "RETURN e.id AS id, e.entity_type AS etype, "
                        "       e.name AS name, e.description AS desc, "
                        "       coalesce(e.external_refs_json, '') AS refs"
                    )
                ]
            )
        mentions: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for r in rows:
            blob = f"{r['name']} {r['desc']} {r['refs']}"
            for cve in {m.upper() for m in cve_re.findall(blob)}:
                mentions[cve].append((str(r["id"]), str(r["etype"])))
        return dict(mentions)

    def fetch_existing_report_ids(self) -> frozenset[str]:
        """Return IDs of `:Report` nodes already stored in Neo4j for incremental sync."""
        with self._driver.session() as session:
            rows = session.execute_read(
                lambda tx: [dict(r) for r in tx.run("MATCH (r:Report) RETURN r.id AS id")]
            )
        return frozenset(str(r["id"]) for r in rows)

    def fetch_entity_lookup_by_norm(self) -> dict[str, str]:
        """Return `{normalized_name: entity_id}` prioritizing authoritative knowledge nodes."""
        with self._driver.session() as session:
            rows = session.execute_read(
                lambda tx: [
                    dict(r)
                    for r in tx.run(
                        "MATCH (e:Entity)-[:HAS_ALIAS]->(a:Alias) "
                        "WHERE e.source_dataset IN ['threat-actor', 'mitre-intrusion-set', "
                        "  'mitre-attack-pattern', 'mitre-software', 'malpedia', "
                        "  'ransomware', 'tool'] "
                        "RETURN a.normalized AS norm, e.id AS id, e.source_dataset AS ds "
                        "ORDER BY e.source_dataset = 'threat-actor' DESC, "
                        "         e.source_dataset = 'mitre-attack-pattern' DESC"
                    )
                ]
            )
        lookup: dict[str, str] = {}
        for r in rows:
            norm = str(r["norm"])
            if norm not in lookup:
                lookup[norm] = str(r["id"])
        return lookup

    def fetch_entities_for_embedding(self) -> tuple[tuple[str, str, str | None], ...]:
        """Return `(entity_id, text_to_embed, existing_text_hash)` for all entities."""
        with self._driver.session() as session:
            rows = session.execute_read(
                lambda tx: [
                    dict(r)
                    for r in tx.run(
                        "MATCH (e:Entity) "
                        "OPTIONAL MATCH (e)-[:HAS_ALIAS]->(a:Alias) "
                        "RETURN e.id AS id, e.name AS name, e.entity_type AS etype, "
                        "       e.description AS desc, e.text_hash AS th, "
                        "       collect(DISTINCT a.value) AS aliases"
                    )
                ]
            )
        return tuple(
            (
                str(r["id"]),
                build_entity_text(
                    name=str(r["name"]),
                    entity_type=str(r.get("etype") or "Entity"),
                    aliases=tuple(str(a) for a in r["aliases"] if a),
                    description=str(r.get("desc") or ""),
                ),
                str(r["th"]) if r.get("th") else None,
            )
            for r in rows
        )

    def upsert_embeddings(
        self,
        rows: tuple[tuple[str, list[float], str, str], ...],
    ) -> int:
        """Write `(entity_id, embedding, text_hash, model_name)` in batches."""
        if not rows:
            return 0
        payload = [
            {"id": eid, "embedding": vec, "text_hash": th, "model": model}
            for eid, vec, th, model in rows
        ]
        with self._driver.session() as session:
            for i in range(0, len(payload), _BATCH_SIZE):
                session.run(
                    "UNWIND $rows AS row "
                    "MATCH (e:Entity {id: row.id}) "
                    "SET e.embedding = row.embedding, "
                    "    e.text_hash = row.text_hash, "
                    "    e.embedding_model = row.model",
                    rows=payload[i : i + _BATCH_SIZE],
                ).consume()
        return len(payload)

    def ensure_schema(self) -> None:
        with self._driver.session() as session:
            for stmt in _SCHEMA_STATEMENTS:
                session.run(stmt).consume()

    def upsert_entities(self, entities: tuple[Entity, ...]) -> tuple[int, int, int]:
        by_label: dict[str, list[dict[str, Any]]] = defaultdict(list)
        alias_rows: list[dict[str, Any]] = []
        tactic_rows: list[dict[str, Any]] = []

        for e in entities:
            by_label[e.entity_type.value].append(
                {
                    "id": e.id,
                    "standard_id": e.standard_id,
                    "entity_type": e.entity_type.value,
                    "opencti_type": e.opencti_type.value if e.opencti_type else None,
                    "x_mitre_id": e.x_mitre_id,
                    "alias_ids": list(e.alias_ids),
                    "name": e.name,
                    "description": e.description,
                    "external_id": e.external_id,
                    "source_dataset": e.source_dataset,
                    "source_file": e.source_file,
                    "dataset_commit": e.dataset_commit,
                    "created_by": e.created_by,
                    "created_by_ref": e.created_by_ref,
                    "published": e.published,
                    "tlp": e.tlp,
                    "object_marking_refs": list(e.object_marking_refs),
                    "revoked": e.revoked,
                    "platforms": list(e.platforms),
                    "severity": e.severity,
                    "iso": e.iso,
                    "logsource_product": e.logsource_product,
                    "logsource_category": e.logsource_category,
                    "pattern": e.pattern,
                    "pattern_type": e.pattern_type,
                    "x_opencti_main_observable_type": e.x_opencti_main_observable_type,
                    "x_opencti_score": e.x_opencti_score,
                    "valid_from": e.valid_from,
                    "valid_until": e.valid_until,
                    "hashes_json": json.dumps(dict(e.hashes), ensure_ascii=False)
                    if e.hashes
                    else None,
                    "external_refs_json": json.dumps(
                        [r.model_dump() for r in e.external_refs], ensure_ascii=False
                    ),
                    "content_hash": e.content_hash,
                }
            )
            for alias in e.aliases:
                alias_rows.append(
                    {
                        "entity_id": e.id,
                        "alias_id": f"alias:{alias.normalized}",
                        "value": alias.value,
                        "normalized": alias.normalized,
                        "producer_uuid": alias.producer_uuid,
                    }
                )
            for phase in e.kill_chain_phases:
                tactic_rows.append(
                    {
                        "entity_id": e.id,
                        "tactic_id": f"tactic:{phase.kill_chain_name}:{phase.phase_name}",
                        "matrix": phase.kill_chain_name,
                        "name": phase.phase_name,
                    }
                )

        with self._driver.session() as session, make_progress() as progress:
            e_task = progress.add_task("Upserting entities", total=len(entities))
            for label, rows in by_label.items():
                for i in range(0, len(rows), _BATCH_SIZE):
                    chunk = rows[i : i + _BATCH_SIZE]
                    session.run(
                        f"UNWIND $rows AS row "
                        f"MERGE (e:Entity {{id: row.id}}) "
                        f"SET e += row, e:{label}",
                        rows=chunk,
                    ).consume()
                    progress.advance(e_task, len(chunk))

            a_task = progress.add_task("Upserting aliases", total=len(alias_rows))
            for i in range(0, len(alias_rows), _BATCH_SIZE):
                chunk = alias_rows[i : i + _BATCH_SIZE]
                session.run(
                    "UNWIND $rows AS row "
                    "MATCH (e:Entity {id: row.entity_id}) "
                    "MERGE (a:Alias {id: row.alias_id}) "
                    "SET a.value = row.value, a.normalized = row.normalized "
                    "MERGE (e)-[:HAS_ALIAS]->(a) "
                    "WITH a, row WHERE row.producer_uuid IS NOT NULL "
                    "MATCH (org:Entity {id: row.producer_uuid}) "
                    "MERGE (a)-[:NAMED_BY]->(org)",
                    rows=chunk,
                ).consume()
                progress.advance(a_task, len(chunk))

            t_task = progress.add_task("Upserting tactics", total=len(tactic_rows))
            for i in range(0, len(tactic_rows), _BATCH_SIZE):
                chunk = tactic_rows[i : i + _BATCH_SIZE]
                session.run(
                    "UNWIND $rows AS row "
                    "MATCH (e:Entity {id: row.entity_id}) "
                    "MERGE (t:Tactic {id: row.tactic_id}) "
                    "SET t.matrix = row.matrix, t.name = row.name "
                    "MERGE (e)-[:IN_TACTIC]->(t)",
                    rows=chunk,
                ).consume()
                progress.advance(t_task, len(chunk))

        return len(entities), len(alias_rows), len(tactic_rows)

    def upsert_relationships(self, relationships: tuple[Relationship, ...]) -> tuple[int, int]:
        by_type: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for rel in relationships:
            by_type[rel.rel_type.value].append(
                {
                    "edge_id": rel.edge_id,
                    "standard_id": rel.standard_id,
                    "source_ref": rel.source_ref,
                    "target_ref": rel.target_ref,
                    "source": rel.source,
                    "source_file": rel.source_file,
                    "dataset_commit": rel.dataset_commit,
                    "method": rel.method.value,
                    "confidence": rel.confidence,
                    "inferred": rel.inferred,
                    "detail": rel.detail,
                    "explanation_ids": list(rel.explanation_ids),
                    "tags": list(rel.tags),
                    "start_time": rel.start_time,
                    "stop_time": rel.stop_time,
                    "object_marking_refs": list(rel.object_marking_refs),
                    "attribute_count": rel.attribute_count,
                }
            )

        upserted = 0
        skipped_dangling = 0
        with self._driver.session() as session, make_progress() as progress:
            r_task = progress.add_task("Upserting relationships", total=len(relationships))
            for rel_type, rows in by_type.items():
                for i in range(0, len(rows), _BATCH_SIZE):
                    batch = rows[i : i + _BATCH_SIZE]
                    res = session.run(
                        f"UNWIND $rows AS row "
                        f"MATCH (a:Entity {{id: row.source_ref}}) "
                        f"OPTIONAL MATCH (b:Entity {{id: row.target_ref}}) "
                        f"WITH a, b, row WHERE b IS NOT NULL "
                        f"MERGE (a)-[r:{rel_type} {{edge_id: row.edge_id}}]->(b) "
                        f"SET r += row "
                        f"RETURN count(r) AS n",
                        rows=batch,
                    ).single()
                    n = int(res["n"]) if res else 0
                    upserted += n
                    skipped_dangling += len(batch) - n
                    progress.advance(r_task, len(batch))

        return upserted, skipped_dangling

    def upsert_review_items(self, items: tuple[ReviewItem, ...]) -> int:
        if not items:
            return 0
        rows = [
            {
                "id": f"review:{item.source_id}:{item.reason}",
                "source_id": item.source_id,
                "source_name": item.source_name,
                "candidate_ids": list(item.candidate_ids),
                "reason": item.reason,
            }
            for item in items
        ]
        with self._driver.session() as session:
            for i in range(0, len(rows), _BATCH_SIZE):
                session.run(
                    "UNWIND $rows AS row MERGE (r:ReviewItem {id: row.id}) SET r += row",
                    rows=rows[i : i + _BATCH_SIZE],
                ).consume()
        return len(rows)

    def record_dataset_version(self, record: DatasetVersionRecord) -> None:
        with self._driver.session() as session:
            session.run(
                "MERGE (d:DatasetVersion {id: $id}) "
                "SET d.source = $source, d.commit_sha = $commit_sha, "
                "    d.schema_version = $schema_version, "
                "    d.entity_count = $entity_count, "
                "    d.relationship_count = $relationship_count, "
                "    d.ingested_at = datetime()",
                id=record.version_id,
                source=record.source,
                commit_sha=record.commit_sha,
                schema_version=record.schema_version,
                entity_count=record.entity_count,
                relationship_count=record.relationship_count,
            ).consume()

    def count_graph(self) -> dict[str, int]:
        with self._driver.session() as session:
            return session.execute_read(self._read_counts)

    @staticmethod
    def _read_counts(tx: Any) -> dict[str, int]:
        queries = {
            "entities": "MATCH (n:Entity) RETURN count(n) AS c",
            "aliases": "MATCH (n:Alias) RETURN count(n) AS c",
            "tactics": "MATCH (n:Tactic) RETURN count(n) AS c",
            "relationships": "MATCH (:Entity)-[r]->(:Entity) RETURN count(r) AS c",
            "review_items": "MATCH (n:ReviewItem) RETURN count(n) AS c",
        }
        out: dict[str, int] = {}
        for key, q in queries.items():
            rec = tx.run(q).single()
            out[key] = int(rec["c"]) if rec else 0
        return out
