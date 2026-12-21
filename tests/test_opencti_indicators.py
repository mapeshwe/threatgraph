"""Tests for OpenCTI Indicator & Observable properties (Phase 4)."""

from __future__ import annotations

from threatgraph.domain.models import EntityType, RelationType
from threatgraph.domain.opencti import OpenCTIType
from threatgraph.ingestion.sources.circl_misp import parse_misp_event


def test_indicator_has_stix_pattern_type_main_observable_and_score() -> None:
    event = {
        "Event": {
            "uuid": "evt-4",
            "info": "OSINT - Indicator fields",
            "date": "2026-12-19",
            "Attribute": [
                {
                    "uuid": "ind-1",
                    "type": "domain",
                    "value": "Bad.Example",
                    "to_ids": True,
                },
                {
                    "uuid": "ind-2",
                    "type": "sha256",
                    "value": "ab" * 32,
                    "to_ids": True,
                },
            ],
        }
    }
    entities, rels = parse_misp_event(event)
    by_id = {e.id: e for e in entities}

    ind_dom = by_id["ind-1"]
    assert ind_dom.entity_type is EntityType.INDICATOR
    assert ind_dom.pattern == "[domain-name:value = 'Bad.Example']"
    assert ind_dom.pattern_type == "stix"
    assert ind_dom.x_opencti_main_observable_type == OpenCTIType.DOMAIN_NAME.value
    assert ind_dom.valid_from == "2026-12-19T00:00:00.000Z"
    assert ind_dom.x_opencti_score is not None and 0 <= ind_dom.x_opencti_score <= 100

    ind_file = by_id["ind-2"]
    assert ind_file.pattern == f"[file:hashes.'SHA-256' = '{'ab' * 32}']"
    assert ind_file.x_opencti_main_observable_type == OpenCTIType.STIX_FILE.value

    obs_file = next(
        e
        for e in entities
        if e.entity_type is EntityType.OBSERVABLE and e.opencti_type is OpenCTIType.STIX_FILE
    )
    assert dict(obs_file.hashes) == {"SHA-256": "ab" * 32}

    based_on = [r for r in rels if r.rel_type is RelationType.BASED_ON]
    assert len(based_on) == 2
    assert all(r.confidence == 90 for r in based_on)
