"""Tests for STIX 2.1 bundle export & stix2-validator compliance (Phase 7)."""

from __future__ import annotations

import pytest

stix2validator = pytest.importorskip("stix2validator")

from threatgraph.domain.models import (  # noqa: E402
    EntityType,
    ProvenanceMethod,
    Relationship,
    RelationType,
    build_opencti_identity,
    make_edge_id,
)
from threatgraph.domain.opencti import generate_sighting_id  # noqa: E402
from threatgraph.domain.stix_export import export_stix_bundle  # noqa: E402
from threatgraph.ingestion.sources.circl_misp import parse_misp_event  # noqa: E402
from threatgraph.ingestion.sources.cisa_kev import parse_kev_catalog  # noqa: E402


def test_exported_stix_bundle_passes_stix2_validator() -> None:
    apt_id = build_opencti_identity(EntityType.INTRUSION_SET, name="APT28", aliases=("Fancy Bear",))
    ap_id = build_opencti_identity(
        EntityType.ATTACK_PATTERN,
        name="Spearphishing",
        source_dataset="mitre-attack-pattern",
        external_id="T1566",
    )
    from threatgraph.domain.models import Alias, Entity

    apt = Entity(
        id="apt28-uuid",
        standard_id=apt_id.standard_id,
        entity_type=EntityType.INTRUSION_SET,
        opencti_type=apt_id.opencti_type,
        name="APT28",
        source_dataset="mitre-intrusion-set",
        source_file="mitre-intrusion-set.json",
        dataset_commit="ecbf77af",
        aliases=(Alias(value="Fancy Bear", normalized="fancy bear"),),
        content_hash="h1",
    )
    ap = Entity(
        id="ap-uuid",
        standard_id=ap_id.standard_id,
        entity_type=EntityType.ATTACK_PATTERN,
        opencti_type=ap_id.opencti_type,
        x_mitre_id="T1566",
        name="Spearphishing",
        source_dataset="mitre-attack-pattern",
        source_file="mitre-attack-pattern.json",
        dataset_commit="ecbf77af",
        content_hash="h2",
    )
    uses_rel = Relationship(
        edge_id=make_edge_id("apt28-uuid", "ap-uuid", RelationType.USES, ProvenanceMethod.EXPLICIT),
        rel_type=RelationType.USES,
        source_ref="apt28-uuid",
        target_ref="ap-uuid",
        source="test",
        source_file="test.json",
        dataset_commit="ecbf77af",
        method=ProvenanceMethod.EXPLICIT,
        confidence=90,
    )

    kev_ents, kev_rels = parse_kev_catalog(
        {"vulnerabilities": [{"cveID": "CVE-2024-1234", "vulnerabilityName": "Test Bug"}]},
        cve_mentions={"CVE-2024-1234": [("apt28-uuid", EntityType.INTRUSION_SET)]},
    )
    misp_ents, misp_rels = parse_misp_event(
        {
            "Event": {
                "uuid": "evt-7",
                "info": "OSINT - APT28 infra",
                "date": "2026-12-10",
                "Orgc": {"name": "CIRCL"},
                "Tag": [{"name": "tlp:green"}, {"name": 'misp-galaxy:threat-actor="APT28"'}],
                "Attribute": [
                    {"uuid": "ind-7", "type": "ip-dst", "value": "198.51.100.7", "to_ids": True}
                ],
            }
        },
        known_entities_by_norm={"apt28": "apt28-uuid"},
    )
    org_std = next(e.standard_id for e in misp_ents if e.entity_type is EntityType.ORGANIZATION)
    sighting = Relationship(
        edge_id=make_edge_id(
            "ind-7", org_std, RelationType.STIX_SIGHTING, ProvenanceMethod.EXPLICIT
        ),
        standard_id=generate_sighting_id(
            next(e.standard_id for e in misp_ents if e.id == "ind-7"),
            [org_std],
            "2026-12-10T00:00:00.000Z",
        ),
        rel_type=RelationType.STIX_SIGHTING,
        source_ref="ind-7",
        target_ref=org_std,
        source="test",
        source_file="test.json",
        dataset_commit="live",
        method=ProvenanceMethod.EXPLICIT,
        confidence=85,
        start_time="2026-12-10T00:00:00.000Z",
        attribute_count=2,
    )

    bundle = export_stix_bundle(
        (apt, ap, *kev_ents, *misp_ents),
        (uses_rel, *kev_rels, *misp_rels, sighting),
    )
    assert bundle["type"] == "bundle"
    types_in_bundle = {obj["type"] for obj in bundle["objects"]}
    assert {
        "intrusion-set",
        "attack-pattern",
        "vulnerability",
        "report",
        "indicator",
        "ipv4-addr",
        "identity",
        "relationship",
        "sighting",
    } <= types_in_bundle

    report_obj = next(o for o in bundle["objects"] if o["type"] == "report")
    assert apt.standard_id in report_obj["object_refs"]
    assert all(not r.startswith("evt-") for r in report_obj["object_refs"])

    options = stix2validator.ValidationOptions(strict=False)
    results = stix2validator.validate_instance(bundle, options=options)
    assert results.is_valid, [str(e) for e in results.errors]
