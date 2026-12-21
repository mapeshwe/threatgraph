"""Tests for OpenCTI inference engine port (Phase 6)."""

from __future__ import annotations

from threatgraph.domain.models import (
    EntityType,
    ProvenanceMethod,
    Relationship,
    RelationType,
    make_edge_id,
)
from threatgraph.ingestion.rules import run_inference_rules


def _rel(
    src: str,
    dst: str,
    rtype: RelationType,
    *,
    conf: int = 80,
    start_time: str | None = None,
    stop_time: str | None = None,
) -> Relationship:
    return Relationship(
        edge_id=make_edge_id(src, dst, rtype, ProvenanceMethod.EXPLICIT),
        rel_type=rtype,
        source_ref=src,
        target_ref=dst,
        source="test",
        source_file="test.json",
        dataset_commit="ecbf77af",
        method=ProvenanceMethod.EXPLICIT,
        confidence=conf,
        start_time=start_time,
        stop_time=stop_time,
    )


def test_inferred_edges_use_average_confidence_range_intersection_and_explanations() -> None:
    r1 = _rel(
        "camp-1",
        "t-sub",
        RelationType.USES,
        conf=70,
        start_time="2024-01-01T00:00:00.000Z",
        stop_time="2024-06-01T00:00:00.000Z",
    )
    r2 = _rel(
        "camp-1",
        "apt-1",
        RelationType.ATTRIBUTED_TO,
        conf=81,
        start_time="2024-03-01T00:00:00.000Z",
        stop_time="2024-09-01T00:00:00.000Z",
    )
    res = run_inference_rules((r1, r2), dataset_commit="ecbf77af")
    (inf,) = res.relationships
    assert inf.detail == "attribution_use"
    assert (inf.source_ref, inf.rel_type, inf.target_ref) == ("apt-1", RelationType.USES, "t-sub")
    # OpenCTI computeAverage([70, 81]) = round(75.5) = 76
    assert inf.confidence == 76
    # computeRangeIntersection: overlapping -> max(start), min(end)
    assert inf.start_time == "2024-03-01T00:00:00.000Z"
    assert inf.stop_time == "2024-06-01T00:00:00.000Z"
    assert inf.explanation_ids == (r1.edge_id, r2.edge_id)


def test_additional_opencti_rules_and_per_rule_toggle() -> None:
    etypes = {
        "c1": EntityType.CAMPAIGN,
        "apt1": EntityType.INTRUSION_SET,
        "ta1": EntityType.ORGANIZATION,
        "city": EntityType.LOCATION,
        "fr": EntityType.LOCATION,
        "eu": EntityType.LOCATION,
        "org-a": EntityType.ORGANIZATION,
        "org-b": EntityType.ORGANIZATION,
        "org-c": EntityType.ORGANIZATION,
        "infra": EntityType.INFRASTRUCTURE,
        "obs": EntityType.OBSERVABLE,
        "vul": EntityType.VULNERABILITY,
        "ind": EntityType.INDICATOR,
    }
    rels = (
        _rel("c1", "apt1", RelationType.ATTRIBUTED_TO, conf=80),
        _rel("apt1", "ta1", RelationType.ATTRIBUTED_TO, conf=80),
        _rel("apt1", "fr", RelationType.LOCATED_AT, conf=80),
        _rel("city", "fr", RelationType.LOCATED_AT, conf=80),
        _rel("fr", "eu", RelationType.LOCATED_AT, conf=80),
        _rel("org-a", "org-b", RelationType.PART_OF, conf=80),
        _rel("org-b", "org-c", RelationType.PART_OF, conf=80),
        _rel("apt1", "org-a", RelationType.TARGETS, conf=80),
        _rel("ind", "c1", RelationType.INDICATES, conf=80),
        _rel("apt1", "infra", RelationType.USES, conf=80),
        _rel("infra", "obs", RelationType.CONSISTS_OF, conf=80),
        _rel("org-a", "infra", RelationType.OWNS, conf=80),
        _rel("infra", "vul", RelationType.HAS, conf=80),
    )
    res = run_inference_rules(rels, dataset_commit="c", entity_types=etypes)
    details = {(r.source_ref, r.rel_type, r.target_ref): r.detail for r in res.relationships}
    assert details[("c1", RelationType.ATTRIBUTED_TO, "ta1")] == "attribution_attribution"
    assert details[("c1", RelationType.ORIGINATES_FROM, "fr")] == "attribution_origin"
    assert details[("city", RelationType.LOCATED_AT, "eu")] == "location_location"
    assert details[("org-a", RelationType.PART_OF, "org-c")] == "part_part"
    assert details[("apt1", RelationType.TARGETS, "org-b")] == "part-of_targets"
    assert details[("ind", RelationType.INDICATES, "apt1")] == "attribution_indicator_indicates"
    assert details[("obs", RelationType.RELATED_TO, "apt1")] == "infrastructure_observable_related"
    assert details[("org-a", RelationType.HAS, "vul")] == "vulnerability_infra_to_organization"

    # Per-rule toggle: only location_location enabled.
    only_loc = run_inference_rules(
        rels,
        dataset_commit="c",
        entity_types=etypes,
        enabled_rules=frozenset({"location_location"}),
    )
    assert {r.detail for r in only_loc.relationships} == {"location_location"}
