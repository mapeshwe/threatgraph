"""Grounded retrieval service exposing all 9 SOC & CTI tools.

Pure orchestration over `GraphReader` + optional `Embedder` + Reciprocal Rank Fusion (RRF).
Zero direct database or MCP imports — reusable by CLI, FastMCP, FastAPI, and eval runners.
"""

from __future__ import annotations

from threatgraph.domain.responses import (
    CoverageGapsResponse,
    DetectionsResponse,
    EntityDetailResponse,
    EntitySummary,
    MitigationsResponse,
    PathsResponse,
    RelationshipsResponse,
    ResolveResponse,
    SearchResponse,
    TargetingResponse,
)
from threatgraph.retrieval.reader import Embedder, GraphReader
from threatgraph.retrieval.rrf import RankedChannel, reciprocal_rank_fusion

_MAX_LIMIT = 50


def _clamp(limit: int, maximum: int = _MAX_LIMIT) -> int:
    return max(1, min(int(limit), maximum))


def _dedupe_ids(ids: list[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    out: list[str] = []
    for item in ids:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return tuple(out)


class RetrievalService:
    """High-level grounded retrieval API backed by any `GraphReader`."""

    def __init__(self, reader: GraphReader, embedder: Embedder | None = None) -> None:
        self._reader = reader
        self._embedder = embedder

    def _resolve_single(
        self,
        identifier: str,
        *,
        entity_types: tuple[str, ...] = (),
        tlp_clearance: str = "clear",
    ) -> tuple[EntitySummary | None, tuple[EntitySummary, ...]]:
        """Resolve UUID or exact alias/external-ID -> (entity, ambiguous_candidates)."""
        by_id = self._reader.find_by_id(identifier, tlp_clearance=tlp_clearance)
        if by_id is not None:
            return by_id, ()
        matches = self._reader.find_by_alias_or_ext_id(
            identifier, entity_types=entity_types, tlp_clearance=tlp_clearance, limit=10
        )
        if len(matches) == 1:
            return matches[0], ()
        if len(matches) > 1:
            ids = tuple(m.id for m in matches)
            if self._reader.are_equivalent(ids):
                return matches[0], ()
            return None, matches
        return None, ()

    def resolve_entity(
        self,
        query: str,
        *,
        entity_types: tuple[str, ...] = (),
        include_revoked: bool = False,
        tlp_clearance: str = "clear",
        limit: int = 10,
    ) -> ResolveResponse:
        bounded = _clamp(limit)
        matches = self._reader.find_by_alias_or_ext_id(
            query,
            entity_types=entity_types,
            include_revoked=include_revoked,
            tlp_clearance=tlp_clearance,
            limit=bounded,
        )
        if not matches:
            return ResolveResponse(found=False, message=f"No entity matched '{query}'.")
        ambiguous = len(matches) > 1
        return ResolveResponse(
            found=True,
            ambiguous=ambiguous,
            message="Multiple entities match; disambiguate using id." if ambiguous else None,
            candidates=matches if ambiguous else (),
            results=matches,
            evidence_ids=_dedupe_ids([f"ENT:{m.id}" for m in matches]),
            total_available=len(matches),
        )

    def hybrid_search(
        self,
        query: str,
        *,
        entity_types: tuple[str, ...] = (),
        include_revoked: bool = False,
        tlp_clearance: str = "clear",
        limit: int = 10,
    ) -> SearchResponse:
        bounded = _clamp(limit)
        channels: list[RankedChannel] = []

        exact = self._reader.find_by_alias_or_ext_id(
            query,
            entity_types=entity_types,
            include_revoked=include_revoked,
            tlp_clearance=tlp_clearance,
            limit=bounded,
        )
        if exact:
            channels.append(RankedChannel(name="exact_alias", items=exact, weight=2.0))

        fulltext = self._reader.fulltext_search(
            query,
            entity_types=entity_types,
            include_revoked=include_revoked,
            tlp_clearance=tlp_clearance,
            limit=max(bounded * 2, 20),
        )
        if fulltext:
            channels.append(RankedChannel(name="fulltext_bm25", items=fulltext, weight=1.0))

        if self._embedder is not None:
            embedding = self._embedder.embed_query(query)
            vector = self._reader.vector_search(
                embedding,
                entity_types=entity_types,
                include_revoked=include_revoked,
                tlp_clearance=tlp_clearance,
                limit=max(bounded * 2, 20),
            )
            if vector:
                channels.append(RankedChannel(name="vector_cosine", items=vector, weight=1.0))

        if not channels:
            return SearchResponse(found=False, message=f"No entities found for '{query}'.")

        fused = reciprocal_rank_fusion(tuple(channels), limit=bounded)
        return SearchResponse(
            found=bool(fused),
            results=fused,
            channels_used=tuple(c.name for c in channels),
            evidence_ids=_dedupe_ids([f"ENT:{r.id}" for r in fused]),
            total_available=len(fused),
        )

    def get_entity(
        self,
        identifier: str,
        *,
        entity_types: tuple[str, ...] = (),
        tlp_clearance: str = "clear",
    ) -> EntityDetailResponse:
        entity, cands = self._resolve_single(
            identifier, entity_types=entity_types, tlp_clearance=tlp_clearance
        )
        if entity is None:
            if cands:
                return EntityDetailResponse(
                    found=False,
                    ambiguous=True,
                    message="Multiple entities match; retry with an explicit id.",
                    candidates=cands,
                    evidence_ids=_dedupe_ids([f"ENT:{c.id}" for c in cands]),
                )
            return EntityDetailResponse(found=False, message=f"Entity '{identifier}' not found.")

        details = self._reader.get_entity_details(entity.id, tlp_clearance=tlp_clearance)
        if details is None:
            return EntityDetailResponse(found=False, message=f"Entity '{identifier}' not found.")
        (
            summary,
            desc,
            sev,
            ls_prod,
            ls_cat,
            aliases,
            tactics,
            platforms,
            replaced_by,
            refs,
        ) = details
        return EntityDetailResponse(
            found=True,
            entity=summary,
            description=desc,
            severity=sev,
            logsource_product=ls_prod,
            logsource_category=ls_cat,
            aliases=aliases,
            tactics=tactics,
            platforms=platforms,
            replaced_by=replaced_by,
            external_refs=refs[:15],
            evidence_ids=(f"ENT:{summary.id}",),
            total_available=1,
        )

    def get_relationships(
        self,
        identifier: str,
        *,
        rel_types: tuple[str, ...] = (),
        direction: str = "both",
        explicit_only: bool = False,
        entity_types: tuple[str, ...] = (),
        tlp_clearance: str = "clear",
        limit: int = 25,
    ) -> RelationshipsResponse:
        bounded = _clamp(limit)
        entity, cands = self._resolve_single(
            identifier, entity_types=entity_types, tlp_clearance=tlp_clearance
        )
        if entity is None:
            if cands:
                return RelationshipsResponse(
                    found=False,
                    ambiguous=True,
                    message="Multiple entities match; retry with an explicit id.",
                    candidates=cands,
                )
            return RelationshipsResponse(found=False, message=f"Entity '{identifier}' not found.")

        rels, total = self._reader.get_relationships(
            entity.id,
            rel_types=rel_types,
            direction=direction,
            explicit_only=explicit_only,
            tlp_clearance=tlp_clearance,
            limit=bounded,
        )
        if not rels:
            return RelationshipsResponse(
                found=False,
                entity=entity,
                message="No matching relationships in the knowledge base.",
                evidence_ids=(f"ENT:{entity.id}",),
            )
        eids = [f"ENT:{entity.id}"]
        for r in rels:
            eids.append(f"EDGE:{r.edge_id}")
            eids.append(f"ENT:{r.other.id}")
        return RelationshipsResponse(
            found=True,
            entity=entity,
            relationships=rels,
            evidence_ids=_dedupe_ids(eids),
            truncated=total > len(rels),
            total_available=total,
        )

    def get_actor_mitigations(
        self,
        identifier: str,
        *,
        tlp_clearance: str = "clear",
        limit: int = 10,
    ) -> MitigationsResponse:
        bounded = _clamp(limit)
        entity, cands = self._resolve_single(
            identifier, entity_types=("IntrusionSet",), tlp_clearance=tlp_clearance
        )
        if entity is None:
            if cands:
                return MitigationsResponse(
                    found=False,
                    ambiguous=True,
                    message="Multiple actors match; retry with an explicit id.",
                    candidates=cands,
                )
            return MitigationsResponse(found=False, message=f"Actor '{identifier}' not found.")

        n_tech, items = self._reader.get_actor_mitigations(
            entity.id, tlp_clearance=tlp_clearance, limit=bounded
        )
        if n_tech == 0:
            return MitigationsResponse(
                found=False,
                entity=entity,
                message="No technique links recorded for this actor.",
                evidence_ids=(f"ENT:{entity.id}",),
            )
        eids = [f"ENT:{entity.id}"]
        for item in items:
            eids.extend(item.evidence_ids)
        return MitigationsResponse(
            found=True,
            entity=entity,
            techniques_used=n_tech,
            mitigations=items,
            evidence_ids=_dedupe_ids(eids),
            coverage_note=f"Ranked over {n_tech} linked techniques (with sub-technique roll-up).",
            total_available=len(items),
        )

    def get_detections(
        self,
        identifier: str,
        *,
        platform: str | None = None,
        min_severity: str | None = None,
        tlp_clearance: str = "clear",
        limit: int = 20,
    ) -> DetectionsResponse:
        bounded = _clamp(limit)
        entity, cands = self._resolve_single(identifier, tlp_clearance=tlp_clearance)
        if entity is None:
            if cands:
                return DetectionsResponse(
                    found=False,
                    ambiguous=True,
                    message="Multiple entities match; retry with an explicit id.",
                    candidates=cands,
                )
            return DetectionsResponse(found=False, message=f"Entity '{identifier}' not found.")

        items, total = self._reader.get_detections(
            entity.id,
            platform=platform,
            min_severity=min_severity,
            tlp_clearance=tlp_clearance,
            limit=bounded,
        )
        if not items:
            return DetectionsResponse(
                found=False,
                entity=entity,
                message="No matching detection rules found.",
                evidence_ids=(f"ENT:{entity.id}",),
            )
        eids = [f"ENT:{entity.id}"]
        for item in items:
            eids.extend(item.evidence_ids)
        return DetectionsResponse(
            found=True,
            entity=entity,
            detections=items,
            evidence_ids=_dedupe_ids(eids),
            truncated=total > len(items),
            total_available=total,
        )

    def get_coverage_gaps(
        self,
        identifier: str,
        *,
        platform: str | None = None,
        include_pre_attack: bool = False,
        tlp_clearance: str = "clear",
        limit: int = 50,
    ) -> CoverageGapsResponse:
        bounded = _clamp(limit)
        entity, cands = self._resolve_single(
            identifier, entity_types=("IntrusionSet",), tlp_clearance=tlp_clearance
        )
        if entity is None:
            if cands:
                return CoverageGapsResponse(
                    found=False,
                    ambiguous=True,
                    message="Multiple actors match; retry with an explicit id.",
                    candidates=cands,
                )
            return CoverageGapsResponse(found=False, message=f"Actor '{identifier}' not found.")

        checked, gaps = self._reader.get_coverage_gaps(
            entity.id,
            platform=platform,
            include_pre_attack=include_pre_attack,
            tlp_clearance=tlp_clearance,
            limit=bounded,
        )
        if checked == 0:
            return CoverageGapsResponse(
                found=False,
                entity=entity,
                message="No applicable techniques linked to this actor.",
                evidence_ids=(f"ENT:{entity.id}",),
            )
        eids = [f"ENT:{entity.id}", *[f"ENT:{g.id}" for g in gaps]]
        note = f"{len(gaps)} of {checked} checked techniques have no Detection edge" + (
            "" if include_pre_attack else " (pre-attack/recon excluded)."
        )
        return CoverageGapsResponse(
            found=True,
            entity=entity,
            techniques_checked=checked,
            gaps=gaps,
            evidence_ids=_dedupe_ids(eids),
            coverage_note=note,
            total_available=len(gaps),
        )

    def get_targeting(
        self,
        *,
        origin_iso: str | None = None,
        target_sector: str | None = None,
        target_country_iso: str | None = None,
        tlp_clearance: str = "clear",
        limit: int = 25,
    ) -> TargetingResponse:
        bounded = _clamp(limit)
        actors, total = self._reader.get_targeting(
            origin_iso=origin_iso,
            target_sector=target_sector,
            target_country_iso=target_country_iso,
            tlp_clearance=tlp_clearance,
            limit=bounded,
        )
        if not actors:
            return TargetingResponse(found=False, message="No actors matched the targeting filter.")
        return TargetingResponse(
            found=True,
            actors=actors,
            evidence_ids=_dedupe_ids([f"ENT:{a.id}" for a in actors]),
            truncated=total > len(actors),
            total_available=total,
        )

    def find_paths(
        self,
        src: str,
        dest: str,
        *,
        max_hops: int = 4,
        tlp_clearance: str = "clear",
        limit: int = 5,
    ) -> PathsResponse:
        src_ent, src_cands = self._resolve_single(src, tlp_clearance=tlp_clearance)
        if src_ent is None:
            return PathsResponse(
                found=False,
                ambiguous=bool(src_cands),
                message=f"Could not uniquely resolve source '{src}'.",
                candidates=src_cands,
            )
        dst_ent, dst_cands = self._resolve_single(dest, tlp_clearance=tlp_clearance)
        if dst_ent is None:
            return PathsResponse(
                found=False,
                ambiguous=bool(dst_cands),
                message=f"Could not uniquely resolve destination '{dest}'.",
                candidates=dst_cands,
            )
        paths = self._reader.find_paths(
            src_ent.id,
            dst_ent.id,
            max_hops=max_hops,
            tlp_clearance=tlp_clearance,
            limit=_clamp(limit, 10),
        )
        if not paths:
            return PathsResponse(
                found=False,
                message=(
                    f"No path within {max(1, min(max_hops, 4))} hops "
                    f"between '{src}' and '{dest}'."
                ),
                evidence_ids=(f"ENT:{src_ent.id}", f"ENT:{dst_ent.id}"),
            )
        eids: list[str] = []
        for p in paths:
            eids.extend(f"ENT:{n.id}" for n in p.nodes)
            eids.extend(f"EDGE:{h.edge_id}" for h in p.hops)
        return PathsResponse(
            found=True,
            paths=paths,
            evidence_ids=_dedupe_ids(eids),
            total_available=len(paths),
        )
