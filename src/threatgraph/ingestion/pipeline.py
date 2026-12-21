"""End-to-end idempotent ingestion pipeline: parse -> resolve -> infer -> load."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from threatgraph.domain.models import Entity, EntityType, Relationship
from threatgraph.ingestion.resolver import ResolutionStats, resolve_all
from threatgraph.ingestion.rules import InferenceStats, run_inference_rules
from threatgraph.ingestion.sources.circl_misp import fetch_circl_events, parse_misp_event
from threatgraph.ingestion.sources.cisa_kev import fetch_kev_json, parse_kev_catalog
from threatgraph.ingestion.sources.misp_galaxy import DEFAULT_SCOPE, ParseStats, parse_misp_galaxy
from threatgraph.storage.protocol import DatasetVersionRecord, GraphStore, LoadSummary

SCHEMA_VERSION = "2.0.0"


@dataclass(frozen=True)
class PipelineReport:
    parse: ParseStats
    resolution: ResolutionStats
    inference: InferenceStats
    load: LoadSummary
    elapsed_seconds: float


def run_misp_galaxy_pipeline(
    store: GraphStore,
    clusters_dir: Path,
    dataset_commit: str,
    *,
    scope: tuple[str, ...] = DEFAULT_SCOPE,
    enable_inference: bool = True,
) -> PipelineReport:
    """Run the full idempotent ingestion pipeline against any `GraphStore`."""
    import time

    t0 = time.perf_counter()

    # 1. Extract & validate source JSON into STIX-inspired domain models.
    parsed = parse_misp_galaxy(clusters_dir, dataset_commit=dataset_commit, scope=scope)

    # 2. Tiered reversible SAME_AS resolution + property-to-edge extraction.
    resolved = resolve_all(parsed.entities, parsed.relationships, clusters_dir)
    base_relationships = parsed.relationships + resolved.relationships

    # 3. OpenCTI-compatible inference rules (marked inferred=True, detail=<rule_id>).
    if enable_inference:
        known_ids = frozenset(e.id for e in parsed.entities)
        etype_map = {e.id: e.entity_type for e in parsed.entities}
        inferred = run_inference_rules(
            base_relationships,
            dataset_commit=dataset_commit,
            known_entity_ids=known_ids,
            entity_types=etype_map,
        )
        all_relationships = base_relationships + inferred.relationships
        inf_stats = inferred.stats
    else:
        all_relationships = base_relationships
        inf_stats = InferenceStats()

    # 4. Idempotent batched load into the graph store.
    store.ensure_schema()
    n_ent, n_alias, n_tactic = store.upsert_entities(parsed.entities)
    n_rel, n_dangling = store.upsert_relationships(all_relationships)
    n_review = store.upsert_review_items(resolved.review_items)

    store.record_dataset_version(
        DatasetVersionRecord(
            version_id=f"misp-galaxy:{dataset_commit}:{SCHEMA_VERSION}",
            source="MISP/misp-galaxy",
            commit_sha=dataset_commit,
            schema_version=SCHEMA_VERSION,
            entity_count=n_ent,
            relationship_count=n_rel,
        )
    )

    elapsed = round(time.perf_counter() - t0, 3)
    return PipelineReport(
        parse=parsed.stats,
        resolution=resolved.stats,
        inference=inf_stats,
        load=LoadSummary(
            entities_upserted=n_ent,
            aliases_upserted=n_alias,
            tactics_upserted=n_tactic,
            relationships_upserted=n_rel,
            relationships_skipped_dangling=n_dangling,
            review_items_upserted=n_review,
        ),
        elapsed_seconds=elapsed,
    )


class EvidenceGraphStore(GraphStore, Protocol):
    def fetch_cve_mentions(self) -> dict[str, list[tuple[str, str]]]: ...
    def fetch_existing_report_ids(self) -> frozenset[str]: ...
    def fetch_entity_lookup_by_norm(self) -> dict[str, str]: ...


def run_evidence_pipeline(
    store: EvidenceGraphStore,
    *,
    include_kev: bool = True,
    include_circl: bool = True,
    circl_limit: int = 25,
) -> LoadSummary:
    """Ingest live CISA KEV vulnerabilities and CIRCL MISP OSINT reports/IOCs."""
    entities: list[Entity] = []
    rels: list[Relationship] = []

    if include_kev:
        raw_mentions = store.fetch_cve_mentions()
        typed_mentions = {
            cve: [(eid, EntityType(etype)) for eid, etype in pairs]
            for cve, pairs in raw_mentions.items()
        }
        kev_ents, kev_rels = parse_kev_catalog(fetch_kev_json(), cve_mentions=typed_mentions)
        entities.extend(kev_ents)
        rels.extend(kev_rels)

    if include_circl:
        known_lookup = store.fetch_entity_lookup_by_norm()
        existing_reports = store.fetch_existing_report_ids()
        for event in fetch_circl_events(limit=circl_limit, skip_ids=existing_reports):
            c_ents, c_rels = parse_misp_event(event, known_entities_by_norm=known_lookup)
            entities.extend(c_ents)
            rels.extend(c_rels)

    all_rels = tuple(rels)
    if entities and all_rels:
        etype_map = {e.id: e.entity_type for e in entities}
        inferred = run_inference_rules(
            all_rels,
            dataset_commit="live-evidence",
            entity_types=etype_map,
        )
        all_rels = all_rels + inferred.relationships

    store.ensure_schema()
    n_ent, n_alias, n_tactic = store.upsert_entities(tuple(entities))
    n_rel, n_dangling = store.upsert_relationships(all_rels)
    return LoadSummary(
        entities_upserted=n_ent,
        aliases_upserted=n_alias,
        tactics_upserted=n_tactic,
        relationships_upserted=n_rel,
        relationships_skipped_dangling=n_dangling,
        review_items_upserted=0,
    )
