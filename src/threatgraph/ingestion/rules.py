"""OpenCTI-compatible inference rules engine (pure function, reversible & auditable).

Ported from OpenCTI Community Edition (Apache-2.0, `opencti-platform/opencti-graphql/src/`):
- `rules/relationToRelationBuilder.ts` & `rules/relationWithRelationBuilder.ts`
- `database/utils.ts` (`computeAverage`) & `utils/format.js` (`computeRangeIntersection`)
- `rules/*`: `attribution_use`, `attribution_targets`, `attribution_attribution`,
  `attribution_origin`, `attribution_indicator_indicates`, `parent_technique_use`,
  `location_location`, `location_targets`, `part_part`, `part-of_targets`,
  `indicate_sighted`, `sighting_indicator`, `sighting_observable`,
  `infrastructure_observable_related`, `vulnerability_software_to_system`,
  `vulnerability_software_to_infra`, `vulnerability_infra_to_organization`.

Threatgraph extensions (prefixed `tg_` to distinguish them from OpenCTI built-in rules):
- `tg_same_as_uses`: (X)-[:SAME_AS]-(Y) ∧ (Y)-[:USES]->(T) => (X)-[:USES]->(T)
- `tg_same_as_targets`: (X)-[:SAME_AS]-(Y) ∧ (Y)-[:TARGETS]->(T) => (X)-[:TARGETS]->(T)
- `tg_infra_obs_threat_related`: (Infra)-[:COMMUNICATES_WITH|HOSTS]->(Obs) ∧
  (Ind)-[:BASED_ON]->(Obs) ∧ (Ind)-[:INDICATES]->(T) => (Infra)-[:RELATED_TO]->(T)

Every derived edge carries:
- `inferred = True`
- `method = ProvenanceMethod.INFERRED`
- `detail = <rule_id>`
- `explanation_ids = (<edge_id_1>, <edge_id_2>)`
- `confidence = round((edge1.confidence + edge2.confidence) / 2)` (JS `Math.round` semantics)
- `start_time`, `stop_time` from OpenCTI's `computeRangeIntersection`
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import ROUND_HALF_UP, Decimal

from threatgraph.domain.models import (
    EntityType,
    ProvenanceMethod,
    Relationship,
    RelationType,
    make_edge_id,
)


@dataclass
class InferenceStats:
    by_rule: Counter[str] = field(default_factory=Counter)
    total_inferred: int = 0


@dataclass(frozen=True)
class InferenceResult:
    relationships: tuple[Relationship, ...]
    stats: InferenceStats


@dataclass(frozen=True)
class _RelToRelSpec:
    rule_id: str
    left_type: RelationType
    right_type: RelationType
    creation_type: RelationType
    left_from_types: frozenset[EntityType] | None = None
    right_to_types: frozenset[EntityType] | None = None


@dataclass(frozen=True)
class _RelWithRelSpec:
    rule_id: str
    left_type: RelationType
    right_type: RelationType
    creation_type: RelationType


_REL_TO_REL_SPECS: tuple[_RelToRelSpec, ...] = (
    _RelToRelSpec(
        "attribution_attribution",
        RelationType.ATTRIBUTED_TO,
        RelationType.ATTRIBUTED_TO,
        RelationType.ATTRIBUTED_TO,
    ),
    _RelToRelSpec(
        "attribution_indicator_indicates",
        RelationType.INDICATES,
        RelationType.ATTRIBUTED_TO,
        RelationType.INDICATES,
    ),
    _RelToRelSpec(
        "attribution_origin",
        RelationType.ATTRIBUTED_TO,
        RelationType.LOCATED_AT,
        RelationType.ORIGINATES_FROM,
        left_from_types=frozenset({EntityType.INTRUSION_SET, EntityType.CAMPAIGN}),
        right_to_types=frozenset({EntityType.LOCATION}),
    ),
    _RelToRelSpec(
        "parent_technique_use",
        RelationType.USES,
        RelationType.SUBTECHNIQUE_OF,
        RelationType.USES,
    ),
    _RelToRelSpec(
        "location_location",
        RelationType.LOCATED_AT,
        RelationType.LOCATED_AT,
        RelationType.LOCATED_AT,
        left_from_types=frozenset({EntityType.LOCATION}),
        right_to_types=frozenset({EntityType.LOCATION}),
    ),
    _RelToRelSpec(
        "location_targets",
        RelationType.TARGETS,
        RelationType.LOCATED_AT,
        RelationType.TARGETS,
    ),
    _RelToRelSpec(
        "part_part",
        RelationType.PART_OF,
        RelationType.PART_OF,
        RelationType.PART_OF,
    ),
    _RelToRelSpec(
        "part-of_targets",
        RelationType.TARGETS,
        RelationType.PART_OF,
        RelationType.TARGETS,
    ),
    _RelToRelSpec(
        "vulnerability_software_to_system",
        RelationType.USES,
        RelationType.HAS,
        RelationType.HAS,
        left_from_types=frozenset({EntityType.SYSTEM}),
        right_to_types=frozenset({EntityType.VULNERABILITY}),
    ),
    _RelToRelSpec(
        "vulnerability_software_to_infra",
        RelationType.CONSISTS_OF,
        RelationType.HAS,
        RelationType.HAS,
        left_from_types=frozenset({EntityType.INFRASTRUCTURE}),
        right_to_types=frozenset({EntityType.VULNERABILITY}),
    ),
    _RelToRelSpec(
        "vulnerability_infra_to_organization",
        RelationType.OWNS,
        RelationType.HAS,
        RelationType.HAS,
        left_from_types=frozenset({EntityType.ORGANIZATION}),
        right_to_types=frozenset({EntityType.VULNERABILITY}),
    ),
)

_REL_WITH_REL_SPECS: tuple[_RelWithRelSpec, ...] = (
    _RelWithRelSpec(
        "attribution_use",
        RelationType.USES,
        RelationType.ATTRIBUTED_TO,
        RelationType.USES,
    ),
    _RelWithRelSpec(
        "attribution_targets",
        RelationType.TARGETS,
        RelationType.ATTRIBUTED_TO,
        RelationType.TARGETS,
    ),
)


def compute_average(a: int, b: int) -> int:
    """Ported from `database/utils.ts` (`computeAverage`): half-up rounding like JS Math.round."""
    return int(Decimal((a + b) / 2).quantize(Decimal("1"), rounding=ROUND_HALF_UP))


def _parse_ts(val: str | None) -> datetime | None:
    if not val:
        return None
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def compute_range_intersection(
    start_a: str | None,
    stop_a: str | None,
    start_b: str | None,
    stop_b: str | None,
) -> tuple[str | None, str | None]:
    """Ported from `utils/format.js` (`computeRangeIntersection`)."""
    if start_a is None and stop_a is None and start_b is None and stop_b is None:
        return None, None
    sa, ea = _parse_ts(start_a), _parse_ts(stop_a)
    sb, eb = _parse_ts(start_b), _parse_ts(stop_b)
    if sa is None and ea is None:
        return start_b, stop_b
    if sb is None and eb is None:
        return start_a, stop_a

    min_dt = datetime.min.replace(tzinfo=UTC)
    max_dt = datetime.max.replace(tzinfo=UTC)
    a0, a1 = sa or min_dt, ea or max_dt
    b0, b1 = sb or min_dt, eb or max_dt

    if a0 < b1 and b0 < a1:
        start_dt = max(a0, b0)
        end_dt = min(a1, b1)
    else:
        start_dt = min(a0, b0)
        end_dt = max(a1, b1)

    out_start = None if start_dt == min_dt else start_dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    out_end = None if end_dt == max_dt else end_dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return out_start, out_end


def _run_single_pass(
    relationships: tuple[Relationship, ...],
    dataset_commit: str,
    known_entity_ids: frozenset[str] | None,
    entity_types: dict[str, EntityType] | None,
    enabled_rules: frozenset[str] | None,
    existing_inferred_triples: set[tuple[str, str, RelationType]],
    stats: InferenceStats,
) -> tuple[Relationship, ...]:
    """Execute one pass of OpenCTI-style inference rules."""
    inferred_by_triple: dict[tuple[str, str, RelationType], Relationship] = {}

    by_type_out: dict[RelationType, dict[str, list[Relationship]]] = defaultdict(
        lambda: defaultdict(list)
    )
    same_as_undir: dict[str, list[Relationship]] = defaultdict(list)

    for rel in relationships:
        if known_entity_ids is not None and (
            rel.source_ref not in known_entity_ids or rel.target_ref not in known_entity_ids
        ):
            continue
        by_type_out[rel.rel_type][rel.source_ref].append(rel)
        if rel.rel_type is RelationType.SAME_AS:
            same_as_undir[rel.source_ref].append(rel)
            same_as_undir[rel.target_ref].append(rel)

    def _rule_on(rule_id: str) -> bool:
        return enabled_rules is None or rule_id in enabled_rules

    def _type_ok(node_id: str, allowed: frozenset[EntityType] | None) -> bool:
        if allowed is None or not entity_types:
            return True
        nt = entity_types.get(node_id)
        return nt is None or nt in allowed

    EmitFn = Callable[[str, str, RelationType, Relationship, Relationship, str], None]

    def _emit(
        src: str,
        dst: str,
        rel_type: RelationType,
        r1: Relationship,
        r2: Relationship,
        rule_id: str,
    ) -> None:
        if src == dst or not _rule_on(rule_id):
            return
        triple = (src, dst, rel_type)
        if triple in existing_inferred_triples or triple in inferred_by_triple:
            return
        start_t, stop_t = compute_range_intersection(
            r1.start_time, r1.stop_time, r2.start_time, r2.stop_time
        )
        inferred_by_triple[triple] = Relationship(
            edge_id=make_edge_id(src, dst, rel_type, ProvenanceMethod.INFERRED),
            rel_type=rel_type,
            source_ref=src,
            target_ref=dst,
            source="threatgraph:inference",
            source_file=r1.source_file,
            dataset_commit=dataset_commit,
            method=ProvenanceMethod.INFERRED,
            confidence=compute_average(r1.confidence, r2.confidence),
            inferred=True,
            detail=rule_id,
            explanation_ids=(r1.edge_id, r2.edge_id),
            start_time=start_t,
            stop_time=stop_t,
        )
        stats.by_rule[rule_id] += 1
        stats.total_inferred += 1

    emit: EmitFn = _emit

    # 1. Generic relation-to-relation rules: (A)-[L]->(B) ∧ (B)-[R]->(C) => (A)-[C_TYPE]->(C)
    for spec in _REL_TO_REL_SPECS:
        if not _rule_on(spec.rule_id):
            continue
        right_out = by_type_out[spec.right_type]
        for src_a, left_rels in by_type_out[spec.left_type].items():
            if not _type_ok(src_a, spec.left_from_types):
                continue
            for l_rel in left_rels:
                for r_rel in right_out.get(l_rel.target_ref, ()):
                    if _type_ok(r_rel.target_ref, spec.right_to_types):
                        emit(
                            src_a, r_rel.target_ref, spec.creation_type, l_rel, r_rel, spec.rule_id
                        )

    # 2. Generic relation-with-relation rules: (A)-[L]->(B) ∧ (A)-[R]->(C) => (C)-[C_TYPE]->(B)
    for wspec in _REL_WITH_REL_SPECS:
        if not _rule_on(wspec.rule_id):
            continue
        left_out = by_type_out[wspec.left_type]
        for src_a, right_rels in by_type_out[wspec.right_type].items():
            for r_rel in right_rels:
                for l_rel in left_out.get(src_a, ()):
                    emit(
                        r_rel.target_ref,
                        l_rel.target_ref,
                        wspec.creation_type,
                        l_rel,
                        r_rel,
                        wspec.rule_id,
                    )

    # 3. Sighting rules (IndicateSightedRule, SightingIndicatorRule, SightingObservableRule)
    if _rule_on("indicate_sighted"):
        for ind_id, ind_rels in by_type_out[RelationType.INDICATES].items():
            for s_rel in by_type_out[RelationType.STIX_SIGHTING].get(ind_id, ()):
                for ind_rel in ind_rels:
                    emit(
                        ind_rel.target_ref,
                        s_rel.target_ref,
                        RelationType.TARGETS,
                        ind_rel,
                        s_rel,
                        "indicate_sighted",
                    )

    if _rule_on("sighting_indicator"):
        for ind_id, s_rels in by_type_out[RelationType.STIX_SIGHTING].items():
            for s_rel in s_rels:
                for bo_rel in by_type_out[RelationType.BASED_ON].get(ind_id, ()):
                    emit(
                        bo_rel.target_ref,
                        s_rel.target_ref,
                        RelationType.STIX_SIGHTING,
                        s_rel,
                        bo_rel,
                        "sighting_indicator",
                    )

    if _rule_on("sighting_observable"):
        for ind_id, bo_rels in by_type_out[RelationType.BASED_ON].items():
            for bo_rel in bo_rels:
                for s_rel in by_type_out[RelationType.STIX_SIGHTING].get(bo_rel.target_ref, ()):
                    emit(
                        ind_id,
                        s_rel.target_ref,
                        RelationType.STIX_SIGHTING,
                        bo_rel,
                        s_rel,
                        "sighting_observable",
                    )

    # 4. InfrastructureObservableRelatedRule:
    #    (A)-[USES]->(Infra) ∧ (Infra)-[CONSISTS_OF]->(Obs) => (Obs)-[RELATED_TO]->(A)
    if _rule_on("infrastructure_observable_related"):
        consists = by_type_out[RelationType.CONSISTS_OF]
        for src_a, use_rels in by_type_out[RelationType.USES].items():
            for u_rel in use_rels:
                if (
                    entity_types
                    and entity_types.get(u_rel.target_ref) is not EntityType.INFRASTRUCTURE
                ):
                    continue
                for c_rel in consists.get(u_rel.target_ref, ()):
                    emit(
                        c_rel.target_ref,
                        src_a,
                        RelationType.RELATED_TO,
                        u_rel,
                        c_rel,
                        "infrastructure_observable_related",
                    )

    # 5. Threatgraph extensions (prefixed `tg_`)
    if _rule_on("tg_same_as_uses") or _rule_on("tg_same_as_targets"):
        for node_id, link_rels in same_as_undir.items():
            for link in link_rels:
                peer_id = link.target_ref if link.source_ref == node_id else link.source_ref
                for u_rel in by_type_out[RelationType.USES].get(peer_id, ()):
                    emit(
                        node_id, u_rel.target_ref, RelationType.USES, link, u_rel, "tg_same_as_uses"
                    )
                for t_rel in by_type_out[RelationType.TARGETS].get(peer_id, ()):
                    emit(
                        node_id,
                        t_rel.target_ref,
                        RelationType.TARGETS,
                        link,
                        t_rel,
                        "tg_same_as_targets",
                    )

    if _rule_on("tg_infra_obs_threat_related"):
        obs_to_ind: dict[str, list[Relationship]] = defaultdict(list)
        for ind_id, bo_rels in by_type_out[RelationType.BASED_ON].items():
            for _bo in bo_rels:
                for ind_rel in by_type_out[RelationType.INDICATES].get(ind_id, ()):
                    obs_to_ind[_bo.target_ref].append(ind_rel)
        for rtype in (RelationType.COMMUNICATES_WITH, RelationType.HOSTS):
            for infra_id, inf_rels in by_type_out[rtype].items():
                if entity_types and entity_types.get(infra_id) is not EntityType.INFRASTRUCTURE:
                    continue
                for inf_rel in inf_rels:
                    for ind_rel in obs_to_ind.get(inf_rel.target_ref, ()):
                        emit(
                            infra_id,
                            ind_rel.target_ref,
                            RelationType.RELATED_TO,
                            inf_rel,
                            ind_rel,
                            "tg_infra_obs_threat_related",
                        )

    return tuple(inferred_by_triple.values())


def run_inference_rules(
    relationships: tuple[Relationship, ...],
    dataset_commit: str,
    known_entity_ids: frozenset[str] | None = None,
    entity_types: dict[str, EntityType] | None = None,
    enabled_rules: frozenset[str] | None = None,
    max_iterations: int = 3,
) -> InferenceResult:
    """Apply OpenCTI-style fixed-point inference rules (Rule A -> Rule B chaining)."""
    stats = InferenceStats()
    existing_inferred_triples: set[tuple[str, str, RelationType]] = {
        (r.source_ref, r.target_ref, r.rel_type) for r in relationships if r.inferred
    }
    working = list(relationships)
    all_inferred: list[Relationship] = []

    for _ in range(max(1, max_iterations)):
        new_rels = _run_single_pass(
            tuple(working),
            dataset_commit=dataset_commit,
            known_entity_ids=known_entity_ids,
            entity_types=entity_types,
            enabled_rules=enabled_rules,
            existing_inferred_triples=existing_inferred_triples,
            stats=stats,
        )
        if not new_rels:
            break
        all_inferred.extend(new_rels)
        working.extend(new_rels)
        for r in new_rels:
            existing_inferred_triples.add((r.source_ref, r.target_ref, r.rel_type))

    return InferenceResult(relationships=tuple(all_inferred), stats=stats)
