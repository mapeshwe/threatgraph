"""Tests for OpenCTI containers (Report object_refs), markings, authors & sightings (Phase 3)."""

from __future__ import annotations

from threatgraph.domain.models import (
    EntityType,
    ProvenanceMethod,
    Relationship,
    RelationType,
    make_edge_id,
)
from threatgraph.domain.opencti import (
    OpenCTIType,
    generate_sighting_id,
    generate_standard_id,
    stix_relationship_type,
    tlp_marking_id,
)
from threatgraph.ingestion.sources.circl_misp import parse_misp_event
from threatgraph.ingestion.sources.cisa_kev import parse_kev_catalog


def test_report_uses_object_ref_and_author_identity() -> None:
    event = {
        "Event": {
            "uuid": "evt-3",
            "info": "OSINT - Phishing wave",
            "date": "2026-12-10",
            "Orgc": {"name": "CIRCL"},
            "Tag": [
                {"name": "tlp:amber"},
                {"name": 'misp-galaxy:threat-actor="APT28"'},
            ],
            "Attribute": [
                {"uuid": "attr-1", "type": "domain", "value": "evil.example", "to_ids": True}
            ],
        }
    }
    entities, rels = parse_misp_event(event, known_entities_by_norm={"apt28": "apt28-uuid"})
    by_id = {e.id: e for e in entities}

    circl_std = generate_standard_id(OpenCTIType.ORGANIZATION, name="CIRCL")
    assert circl_std in by_id
    assert by_id[circl_std].entity_type is EntityType.ORGANIZATION

    report = by_id["evt-3"]
    assert report.published == "2026-12-10T00:00:00.000Z"
    assert report.created_by_ref == circl_std
    assert report.object_marking_refs == (tlp_marking_id("amber"),)

    triples = {(r.source_ref, r.rel_type, r.target_ref) for r in rels}
    domain_std = generate_standard_id(OpenCTIType.DOMAIN_NAME, value="evil.example")
    assert ("evt-3", RelationType.OBJECT, "apt28-uuid") in triples
    assert ("evt-3", RelationType.OBJECT, domain_std) in triples
    assert ("evt-3", RelationType.OBJECT, "attr-1") in triples


def test_kev_emits_cisa_author_entity_and_created_by_ref() -> None:
    payload = {"vulnerabilities": [{"cveID": "CVE-2024-9999", "vulnerabilityName": "Test"}]}
    entities, _ = parse_kev_catalog(payload)
    by_type = {e.entity_type: e for e in entities}
    cisa = by_type[EntityType.ORGANIZATION]
    vuln = by_type[EntityType.VULNERABILITY]
    assert cisa.name == "CISA"
    assert vuln.created_by_ref == cisa.standard_id


def test_sighting_is_a_relationship_with_count_and_stix_type() -> None:
    ind_id = generate_standard_id(OpenCTIType.INDICATOR, pattern="[domain-name:value = 'a.test']")
    org_id = generate_standard_id(OpenCTIType.ORGANIZATION, name="ACME")
    rel = Relationship(
        edge_id=make_edge_id(ind_id, org_id, RelationType.STIX_SIGHTING, ProvenanceMethod.EXPLICIT),
        standard_id=generate_sighting_id(ind_id, [org_id], "2026-01-01T00:00:00.000Z"),
        rel_type=RelationType.STIX_SIGHTING,
        source_ref=ind_id,
        target_ref=org_id,
        source="test",
        source_file="test.json",
        dataset_commit="live",
        method=ProvenanceMethod.EXPLICIT,
        confidence=90,
        start_time="2026-01-01T00:00:00.000Z",
        attribute_count=3,
    )
    assert stix_relationship_type(rel.rel_type) == "stix-sighting-relationship"
    assert rel.attribute_count == 3
    assert rel.standard_id is not None and rel.standard_id.startswith("sighting--")
