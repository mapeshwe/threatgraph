"""Entity resolution (reversible SAME_AS links) and property-to-edge extraction.

Tier 0 is OpenCTI's own upsert identity: two records of the same OpenCTI type whose
`standard_id` or alias ids intersect (identifier.js `generateAliasesId`; middleware upsert on
`standard_id` / `i_aliases_ids`) are, for OpenCTI, the *same object*. OpenCTI merges them in
place; threatgraph renders that identical decision as a reversible `SAME_AS` star
(`method=standard_id_match`, confidence 100) so source provenance is never destroyed.

Threatgraph extensions (not OpenCTI behaviour):
- Tiers 2-3 (MITRE external-id and type-aware alias matching for MISP->MITRE records).
- Ambiguous matches (>1 candidate, or a Tier-0 cluster joining conflicting MITRE ids) go to
  `ReviewItem` for human review instead of being merged.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from threatgraph.domain.models import (
    Entity,
    EntityType,
    ProvenanceMethod,
    Relationship,
    RelationType,
    ReviewItem,
    make_edge_id,
    normalize_name,
)

# Regexes for extracting MITRE ATT&CK external IDs from refs URLs, names, and synonyms.
_GROUP_ID_RE = re.compile(r"\b(G\d{4})\b", re.IGNORECASE)
_SOFTWARE_ID_RE = re.compile(r"\b(S\d{4})\b", re.IGNORECASE)

# Compatible type groups for alias-based SAME_AS matching.
_COMPATIBLE_TYPES: dict[EntityType, frozenset[EntityType]] = {
    EntityType.INTRUSION_SET: frozenset({EntityType.INTRUSION_SET}),
    EntityType.MALWARE: frozenset({EntityType.MALWARE, EntityType.TOOL}),
    EntityType.TOOL: frozenset({EntityType.MALWARE, EntityType.TOOL}),
}

_EXT_ID_CONFIDENCE = 95
_ALIAS_CONFIDENCE = 75
_PROP_CONFIDENCE = 85
_STANDARD_ID_CONFIDENCE = 100
# Tier-0 clusters larger than this are held for review (generic aliases chaining records).
_MAX_UPSERT_CLUSTER = 12
# Preferred cluster representative datasets (authoritative MITRE first).
_DATASET_PRIORITY = (
    "mitre-intrusion-set",
    "mitre-software",
    "mitre-attack-pattern",
    "mitre-course-of-action",
    "mitre-campaign",
)


@dataclass
class ResolutionStats:
    explicit_same_as: int = 0
    standard_id_same_as: int = 0
    standard_id_clusters_reviewed: int = 0
    external_id_same_as: int = 0
    alias_same_as: int = 0
    review_items: int = 0
    property_origin_edges: int = 0
    property_target_sector_edges: int = 0
    property_target_location_edges: int = 0
    skipped_existing_pair: int = 0
    unmatched_property_values: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class ResolutionResult:
    relationships: tuple[Relationship, ...]
    review_items: tuple[ReviewItem, ...]
    stats: ResolutionStats


def _pair_key(a: str, b: str) -> tuple[str, str]:
    return (a, b) if a <= b else (b, a)


def _mitre_ids(entity: Entity) -> set[str]:
    """Authoritative MITRE ids carried by the record itself (not ids merely mentioned)."""
    ids: set[str] = set()
    ext = (entity.external_id or "").strip().upper()
    if _GROUP_ID_RE.fullmatch(ext) or _SOFTWARE_ID_RE.fullmatch(ext):
        ids.add(ext)
    if entity.x_mitre_id:
        ids.add(entity.x_mitre_id.upper())
    return ids


def resolve_opencti_upsert_identity(
    entities: tuple[Entity, ...],
    linked_pairs: set[tuple[str, str]],
    stats: ResolutionStats,
) -> tuple[list[Relationship], list[ReviewItem]]:
    """Tier 0: OpenCTI upsert identity (shared `standard_id` / alias id within one type)."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    by_key: dict[tuple[str, str], str] = {}
    by_id: dict[str, Entity] = {}
    for e in entities:
        if e.opencti_type is None:
            continue
        by_id[e.id] = e
        parent.setdefault(e.id, e.id)
        for key in (e.standard_id, *e.alias_ids):
            scoped = (e.opencti_type.value, key)
            if scoped in by_key:
                union(e.id, by_key[scoped])
            else:
                by_key[scoped] = e.id

    clusters: dict[str, list[Entity]] = defaultdict(list)
    for eid, e in by_id.items():
        clusters[find(eid)].append(e)

    rels: list[Relationship] = []
    reviews: list[ReviewItem] = []
    for members in clusters.values():
        if len(members) < 2:
            continue
        members.sort(key=lambda m: m.id)
        conflicting = {mid for m in members for mid in _mitre_ids(m)}
        groups_or_sw = {m for m in conflicting if m[0] in {"G", "S"}}
        if len(members) > _MAX_UPSERT_CLUSTER or len(groups_or_sw) > 1:
            stats.standard_id_clusters_reviewed += 1
            stats.review_items += 1
            reviews.append(
                ReviewItem(
                    source_id=members[0].id,
                    source_name=members[0].name,
                    candidate_ids=tuple(m.id for m in members[1:]),
                    reason=(
                        "opencti upsert cluster joins conflicting MITRE ids"
                        if len(groups_or_sw) > 1
                        else "opencti upsert cluster too large"
                    ),
                )
            )
            continue

        def _rank(m: Entity) -> tuple[int, str]:
            ds = m.source_dataset
            return (
                _DATASET_PRIORITY.index(ds) if ds in _DATASET_PRIORITY else len(_DATASET_PRIORITY),
                m.id,
            )

        rep = min(members, key=_rank)
        for m in members:
            if m.id == rep.id:
                continue
            pk = _pair_key(m.id, rep.id)
            if pk in linked_pairs:
                stats.skipped_existing_pair += 1
                continue
            linked_pairs.add(pk)
            shared = ({m.standard_id, *m.alias_ids} & {rep.standard_id, *rep.alias_ids}) or {
                m.standard_id
            }
            rels.append(
                Relationship(
                    edge_id=make_edge_id(
                        m.id, rep.id, RelationType.SAME_AS, ProvenanceMethod.STANDARD_ID_MATCH
                    ),
                    rel_type=RelationType.SAME_AS,
                    source_ref=m.id,
                    target_ref=rep.id,
                    source="threatgraph:resolver",
                    source_file=m.source_file,
                    dataset_commit=m.dataset_commit,
                    method=ProvenanceMethod.STANDARD_ID_MATCH,
                    confidence=_STANDARD_ID_CONFIDENCE,
                    inferred=True,
                    detail=f"opencti_upsert:{sorted(shared)[0]}",
                )
            )
            stats.standard_id_same_as += 1
    return rels, reviews


def _extract_mitre_ids(entity: Entity, pattern: re.Pattern[str]) -> set[str]:
    blobs: list[str] = [entity.name]
    if entity.external_id:
        blobs.append(entity.external_id)
    blobs.extend(a.value for a in entity.aliases)
    blobs.extend(ref.url for ref in entity.external_refs if ref.url)
    found: set[str] = set()
    for text in blobs:
        for match in pattern.findall(text):
            found.add(match.upper())
    return found


def resolve_same_as(
    entities: tuple[Entity, ...],
    existing_relationships: tuple[Relationship, ...],
    stats: ResolutionStats | None = None,
) -> tuple[tuple[Relationship, ...], tuple[ReviewItem, ...], ResolutionStats]:
    """Create reversible SAME_AS links between MISP and MITRE records.

    Resolution tiers (highest confidence wins; never auto-links ambiguous matches):
      1. Explicit `SAME_AS` already present in `existing_relationships`.
      2. Unique MITRE external ID (`G####` / `S####`) found in refs/aliases/external_id.
      3. Unique normalized name/alias match within compatible `EntityType` groups.
      4. Ambiguous (>1 candidate) -> recorded in `ReviewItem`.
    """
    stats = stats if stats is not None else ResolutionStats()
    by_id: dict[str, Entity] = {e.id: e for e in entities}

    # Track already-linked pairs (undirected) so we don't duplicate explicit links.
    linked_pairs: set[tuple[str, str]] = set()
    for rel in existing_relationships:
        if rel.rel_type is RelationType.SAME_AS:
            linked_pairs.add(_pair_key(rel.source_ref, rel.target_ref))
            if rel.source_ref in by_id and rel.target_ref in by_id:
                stats.explicit_same_as += 1

    # Index authoritative MITRE target records by external ID and normalized aliases.
    mitre_groups_by_gid: dict[str, str] = {}
    mitre_groups_by_alias: dict[str, set[str]] = defaultdict(set)
    mitre_sw_by_sid: dict[str, str] = {}
    mitre_sw_by_alias: dict[str, set[str]] = defaultdict(set)

    for e in entities:
        if e.source_dataset == "mitre-intrusion-set":
            if e.external_id:
                mitre_groups_by_gid[e.external_id.upper()] = e.id
            # Strip trailing " - G0007" so bare name matches too.
            bare = e.name.split(" - ")[0]
            for name in {bare, e.name, *(a.value for a in e.aliases)}:
                norm = normalize_name(name)
                if norm:
                    mitre_groups_by_alias[norm].add(e.id)
        elif e.source_dataset == "mitre-software":
            if e.external_id:
                mitre_sw_by_sid[e.external_id.upper()] = e.id
            bare = e.name.split(" - ")[0]
            for name in {bare, e.name, *(a.value for a in e.aliases)}:
                norm = normalize_name(name)
                if norm:
                    mitre_sw_by_alias[norm].add(e.id)

    new_rels: list[Relationship] = []
    review_items: list[ReviewItem] = []

    # Tier 0: OpenCTI upsert identity.
    tier0_rels, tier0_reviews = resolve_opencti_upsert_identity(entities, linked_pairs, stats)
    new_rels.extend(tier0_rels)
    review_items.extend(tier0_reviews)
    held_for_review = {r.source_id for r in tier0_reviews} | {
        cid for r in tier0_reviews for cid in r.candidate_ids
    }

    def _emit_same_as(
        src: Entity, target_id: str, method: ProvenanceMethod, confidence: int, detail: str
    ) -> None:
        pk = _pair_key(src.id, target_id)
        if pk in linked_pairs or src.id == target_id:
            stats.skipped_existing_pair += 1
            return
        # Ensure target is type-compatible.
        target = by_id[target_id]
        allowed = _COMPATIBLE_TYPES.get(src.entity_type, frozenset())
        if target.entity_type not in allowed:
            return
        linked_pairs.add(pk)
        new_rels.append(
            Relationship(
                edge_id=make_edge_id(src.id, target_id, RelationType.SAME_AS, method),
                rel_type=RelationType.SAME_AS,
                source_ref=src.id,
                target_ref=target_id,
                source="threatgraph:resolver",
                source_file=src.source_file,
                dataset_commit=src.dataset_commit,
                method=method,
                confidence=confidence,
                inferred=True,
                detail=detail,
            )
        )
        if method is ProvenanceMethod.EXTERNAL_ID_MATCH:
            stats.external_id_same_as += 1
        elif method is ProvenanceMethod.ALIAS_MATCH:
            stats.alias_same_as += 1

    # Helper to resolve one source entity against a MITRE index.
    def _match_entity(
        src: Entity,
        id_pattern: re.Pattern[str],
        by_ext_id: dict[str, str],
        by_alias: dict[str, set[str]],
        label: str,
    ) -> None:
        # Skip records already held for review by Tier 0 (never double-queue).
        if src.id in held_for_review:
            return
        # Skip if already explicitly linked to any entity in this target set.
        target_ids_set = set(by_ext_id.values())
        if any(_pair_key(src.id, tid) in linked_pairs for tid in target_ids_set):
            return

        # Tier 2: external ID match.
        ext_hits = {
            by_ext_id[gid] for gid in _extract_mitre_ids(src, id_pattern) if gid in by_ext_id
        }
        if len(ext_hits) == 1:
            target_id = next(iter(ext_hits))
            _emit_same_as(
                src,
                target_id,
                ProvenanceMethod.EXTERNAL_ID_MATCH,
                _EXT_ID_CONFIDENCE,
                f"{label}:ext_id",
            )
            return
        if len(ext_hits) > 1:
            review_items.append(
                ReviewItem(
                    source_id=src.id,
                    source_name=src.name,
                    candidate_ids=tuple(sorted(ext_hits)),
                    reason=f"multiple {label} external IDs matched",
                )
            )
            stats.review_items += 1
            return

        # Tier 3: type-aware normalized alias match.
        alias_hits: set[str] = set()
        for a in src.aliases:
            alias_hits |= by_alias.get(a.normalized, set())
        if len(alias_hits) == 1:
            target_id = next(iter(alias_hits))
            _emit_same_as(
                src, target_id, ProvenanceMethod.ALIAS_MATCH, _ALIAS_CONFIDENCE, f"{label}:alias"
            )
        elif len(alias_hits) > 1:
            review_items.append(
                ReviewItem(
                    source_id=src.id,
                    source_name=src.name,
                    candidate_ids=tuple(sorted(alias_hits)),
                    reason=f"ambiguous {label} alias collision",
                )
            )
            stats.review_items += 1

    for entity in entities:
        if entity.source_dataset in {"threat-actor", "microsoft-activity-group", "360net"}:
            _match_entity(
                entity,
                _GROUP_ID_RE,
                mitre_groups_by_gid,
                mitre_groups_by_alias,
                "mitre-intrusion-set",
            )
        elif entity.source_dataset in {"tool", "malpedia", "ransomware", "rat"}:
            _match_entity(
                entity, _SOFTWARE_ID_RE, mitre_sw_by_sid, mitre_sw_by_alias, "mitre-software"
            )

    return tuple(new_rels), tuple(review_items), stats


def extract_property_edges(
    entities: tuple[Entity, ...],
    clusters_dir: Path,
    stats: ResolutionStats | None = None,
) -> tuple[Relationship, ...]:
    """Turn structured `threat-actor` meta fields into queryable graph relationships.

    - `meta.country` (ISO-2)              -> ORIGINATES_FROM :Location
    - `meta.cfr-target-category`          -> TARGETS         :Sector
    - `meta.targeted-sector`              -> TARGETS         :Sector
    - `meta.cfr-suspected-victims`        -> TARGETS         :Location (exact country name match)
    """
    stats = stats if stats is not None else ResolutionStats()
    ta_path = clusters_dir / "threat-actor.json"
    if not ta_path.is_file():
        return ()

    country_by_iso: dict[str, str] = {}
    country_by_name: dict[str, str] = {}
    sector_by_name: dict[str, str] = {}
    for e in entities:
        if e.source_dataset == "country":
            if e.iso:
                country_by_iso[e.iso.upper()] = e.id
            country_by_name[normalize_name(e.name)] = e.id
        elif e.source_dataset == "sector":
            sector_by_name[normalize_name(e.name)] = e.id

    data = json.loads(ta_path.read_text(encoding="utf-8"))
    by_id = {e.id for e in entities}
    edges: list[Relationship] = []
    seen_edges: set[str] = set()

    def _add(
        src_id: str, dst_id: str, rel_type: RelationType, detail: str, commit: str
    ) -> str | None:
        if src_id not in by_id or dst_id not in by_id or src_id == dst_id:
            return None
        eid = make_edge_id(src_id, dst_id, rel_type, ProvenanceMethod.PROPERTY_EXTRACTION)
        if eid in seen_edges:
            return None
        seen_edges.add(eid)
        edges.append(
            Relationship(
                edge_id=eid,
                rel_type=rel_type,
                source_ref=src_id,
                target_ref=dst_id,
                source="threatgraph:property_extractor",
                source_file="threat-actor.json",
                dataset_commit=commit,
                method=ProvenanceMethod.PROPERTY_EXTRACTION,
                confidence=_PROP_CONFIDENCE,
                inferred=True,
                detail=detail,
            )
        )
        return eid

    entity_commits = {e.id: e.dataset_commit for e in entities}

    for raw_val in data.get("values", []):
        src_id = raw_val.get("uuid")
        if not isinstance(src_id, str) or src_id not in entity_commits:
            continue
        commit = entity_commits[src_id]
        meta = raw_val.get("meta") if isinstance(raw_val.get("meta"), dict) else {}

        # Origin country (ISO-2 code).
        iso = meta.get("country")
        if isinstance(iso, str) and iso.strip():
            dst_id = country_by_iso.get(iso.strip().upper())
            if dst_id and _add(
                src_id, dst_id, RelationType.ORIGINATES_FROM, "meta.country", commit
            ):
                stats.property_origin_edges += 1
            elif not dst_id:
                stats.unmatched_property_values[f"country:{iso}"] = (
                    stats.unmatched_property_values.get(f"country:{iso}", 0) + 1
                )

        # Target sectors (exact normalized match against sector galaxy).
        for field_name in ("cfr-target-category", "targeted-sector"):
            raw_list = meta.get(field_name)
            if not isinstance(raw_list, list):
                continue
            for item in raw_list:
                if not isinstance(item, str) or not item.strip():
                    continue
                dst_id = sector_by_name.get(normalize_name(item))
                if dst_id and _add(
                    src_id, dst_id, RelationType.TARGETS, f"meta.{field_name}", commit
                ):
                    stats.property_target_sector_edges += 1

        # Suspected victim countries (exact normalized match against country galaxy).
        victims = meta.get("cfr-suspected-victims")
        if isinstance(victims, list):
            for item in victims:
                if not isinstance(item, str) or not item.strip():
                    continue
                dst_id = country_by_name.get(normalize_name(item))
                if dst_id and _add(
                    src_id, dst_id, RelationType.TARGETS, "meta.cfr-suspected-victims", commit
                ):
                    stats.property_target_location_edges += 1

    return tuple(edges)


def resolve_all(
    entities: tuple[Entity, ...],
    explicit_relationships: tuple[Relationship, ...],
    clusters_dir: Path,
) -> ResolutionResult:
    """Run tiered SAME_AS resolution + property-to-edge extraction."""
    stats = ResolutionStats()
    same_as_rels, review_items, stats = resolve_same_as(
        entities, explicit_relationships, stats=stats
    )
    prop_rels = extract_property_edges(entities, clusters_dir, stats=stats)
    return ResolutionResult(
        relationships=same_as_rels + prop_rels,
        review_items=review_items,
        stats=stats,
    )
