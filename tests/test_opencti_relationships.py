"""Tests for OpenCTI relationship vocabulary and allowed-pair validation (Phase 2)."""

from __future__ import annotations

import pytest

from threatgraph.domain.models import EntityType, RelationType
from threatgraph.domain.opencti import (
    OpenCTIType,
    is_relationship_allowed,
    stix_relationship_type,
)
from threatgraph.ingestion.sources.cisa_kev import parse_kev_catalog


def test_stix_relationship_names_match_opencti() -> None:
    assert stix_relationship_type(RelationType.LOCATED_AT) == "located-at"
    assert stix_relationship_type(RelationType.HAS) == "has"
    assert stix_relationship_type(RelationType.CONSISTS_OF) == "consists-of"
    assert stix_relationship_type(RelationType.PART_OF) == "part-of"
    assert stix_relationship_type(RelationType.BELONGS_TO) == "belongs-to"
    assert stix_relationship_type(RelationType.OWNS) == "owns"
    assert stix_relationship_type(RelationType.USES) == "uses"


@pytest.mark.parametrize(
    ("from_type", "to_type", "rel_type", "expected"),
    [
        (OpenCTIType.INTRUSION_SET, OpenCTIType.ATTACK_PATTERN, "uses", True),
        (OpenCTIType.INTRUSION_SET, OpenCTIType.VULNERABILITY, "targets", True),
        (OpenCTIType.INTRUSION_SET, OpenCTIType.VULNERABILITY, "exploits", False),
        (OpenCTIType.MALWARE, OpenCTIType.VULNERABILITY, "exploits", True),
        (OpenCTIType.TOOL, OpenCTIType.VULNERABILITY, "exploits", False),
        (OpenCTIType.TOOL, OpenCTIType.VULNERABILITY, "targets", True),
        (OpenCTIType.SYSTEM, OpenCTIType.VULNERABILITY, "has", True),
        (OpenCTIType.COUNTRY, OpenCTIType.REGION, "located-at", True),
        (OpenCTIType.INFRASTRUCTURE, OpenCTIType.IPV4_ADDR, "consists-of", True),
        (OpenCTIType.INDICATOR, OpenCTIType.IPV4_ADDR, "based-on", True),
        (OpenCTIType.SECTOR, OpenCTIType.ATTACK_PATTERN, "uses", False),
        # related-to and revoked-by are always allowed in OpenCTI (stix.ts).
        (OpenCTIType.SECTOR, OpenCTIType.ATTACK_PATTERN, "related-to", True),
        (OpenCTIType.INTRUSION_SET, OpenCTIType.INTRUSION_SET, "revoked-by", True),
    ],
)
def test_check_stix_core_relationship_mapping(
    from_type: OpenCTIType, to_type: OpenCTIType, rel_type: str, expected: bool
) -> None:
    assert is_relationship_allowed(from_type, to_type, rel_type) is expected


def test_kev_uses_opencti_allowed_verbs_for_actor_tool_and_malware() -> None:
    payload = {
        "catalogVersion": "2026.12.20",
        "vulnerabilities": [{"cveID": "CVE-2024-0001", "vulnerabilityName": "Test Vuln"}],
    }
    mentions = {
        "CVE-2024-0001": [
            ("apt-1", EntityType.INTRUSION_SET),
            ("tool-1", EntityType.TOOL),
            ("mal-1", EntityType.MALWARE),
            ("det-1", EntityType.DETECTION),
        ]
    }
    _, rels = parse_kev_catalog(payload, cve_mentions=mentions)
    by_src = {r.source_ref: r.rel_type for r in rels}
    assert by_src["apt-1"] is RelationType.TARGETS
    assert by_src["tool-1"] is RelationType.TARGETS
    assert by_src["mal-1"] is RelationType.EXPLOITS
    assert by_src["det-1"] is RelationType.DETECTS
