from datetime import UTC, datetime

from threatgraph.domain.models import EntityType, RelationType
from threatgraph.domain.opencti import OpenCTIType, generate_standard_id
from threatgraph.ingestion.sources.circl_misp import compute_ioc_decay, parse_misp_event
from threatgraph.ingestion.sources.cisa_kev import parse_kev_catalog


def test_parse_kev_catalog_and_stitch_cve_mentions() -> None:
    payload = {
        "catalogVersion": "2026.12.19",
        "vulnerabilities": [
            {
                "cveID": "CVE-2022-38028",
                "vendorProject": "Microsoft",
                "product": "Windows",
                "vulnerabilityName": "Windows Print Spooler Elevation of Privilege",
                "shortDescription": "Allows privilege escalation.",
                "knownRansomwareCampaignUse": "Known",
                "dateAdded": "2023-04-01",
                "notes": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-38028",
            }
        ],
    }
    mentions = {
        "CVE-2022-38028": [
            ("vuln:CVE-2022-38028", EntityType.VULNERABILITY),  # self-mention must be ignored
            ("apt28-id", EntityType.INTRUSION_SET),
            ("atr-1", EntityType.DETECTION),
        ]
    }
    entities, rels = parse_kev_catalog(payload, cve_mentions=mentions)
    vulns = [e for e in entities if e.entity_type is EntityType.VULNERABILITY]
    assert len(vulns) == 1
    vuln = vulns[0]
    assert vuln.entity_type is EntityType.VULNERABILITY
    assert vuln.external_id == "CVE-2022-38028"
    assert vuln.severity == "critical"
    assert {r.rel_type for r in rels} == {RelationType.TARGETS, RelationType.DETECTS}


def test_parse_misp_event_creates_report_indicator_observable_and_links() -> None:
    event = {
        "Event": {
            "uuid": "evt-1",
            "info": "OSINT - APT28 phishing infrastructure",
            "date": "2026-12-10",
            "Orgc": {"name": "CIRCL"},
            "Tag": [
                {"name": "tlp:green"},
                {"name": 'misp-galaxy:threat-actor="APT28"'},
            ],
            "Attribute": [
                {
                    "uuid": "attr-1",
                    "type": "ip-dst",
                    "value": "198.51.100.42",
                    "to_ids": True,
                    "comment": "C2 server",
                }
            ],
        }
    }
    entities, rels = parse_misp_event(event, known_entities_by_norm={"apt28": "apt28-uuid"})
    by_type = {e.entity_type: e for e in entities}
    assert EntityType.REPORT in by_type
    assert EntityType.INDICATOR in by_type
    assert EntityType.OBSERVABLE in by_type
    assert by_type[EntityType.OBSERVABLE].tlp == "green"

    triples = {(r.source_ref, r.rel_type, r.target_ref) for r in rels}
    assert ("evt-1", RelationType.OBJECT, "apt28-uuid") in triples
    obs_id = generate_standard_id(OpenCTIType.IPV4_ADDR, value="198.51.100.42")
    assert ("attr-1", RelationType.BASED_ON, obs_id) in triples
    assert ("attr-1", RelationType.INDICATES, "apt28-uuid") in triples
    assert "IPv4-Addr" in by_type[EntityType.OBSERVABLE].platforms


def test_compute_ioc_decay_ages_stale_indicators() -> None:
    ref = datetime(2026, 12, 20, tzinfo=UTC)
    fresh_score, fresh_sev = compute_ioc_decay("2026-12-19", reference_date=ref)
    stale_score, stale_sev = compute_ioc_decay("2025-01-01", reference_date=ref)
    assert fresh_score >= 95 and fresh_sev == "high"
    assert stale_score <= 10 and stale_sev == "low"


def test_misp_event_identities_follow_opencti() -> None:
    event = {
        "Event": {
            "uuid": "evt-2",
            "info": "OSINT - Mixed IOCs",
            "date": "2026-12-10",
            "Attribute": [
                {"uuid": "a1", "type": "ip-src", "value": "2001:db8::1", "to_ids": True},
                {"uuid": "a2", "type": "ip-dst", "value": "2001:db8::1", "to_ids": False},
                {"uuid": "a3", "type": "url", "value": "http://Evil.Example/A", "to_ids": True},
                {"uuid": "a4", "type": "sha256", "value": "ab" * 32, "to_ids": True},
            ],
        }
    }
    entities, _ = parse_misp_event(event)
    by_id = {e.id: e for e in entities}
    report = by_id["evt-2"]
    assert report.standard_id == generate_standard_id(
        OpenCTIType.REPORT, name="OSINT - Mixed IOCs", published="2026-12-10T00:00:00.000Z"
    )
    ipv6 = generate_standard_id(OpenCTIType.IPV6_ADDR, value="2001:db8::1")
    assert by_id[ipv6].opencti_type is OpenCTIType.IPV6_ADDR  # ip-src + ip-dst converge
    url_id = generate_standard_id(OpenCTIType.URL, value="http://Evil.Example/A")
    assert by_id[url_id].name == "http://Evil.Example/A"  # case preserved
    assert by_id["a4"].standard_id == generate_standard_id(
        OpenCTIType.INDICATOR, pattern=f"[file:hashes.'SHA-256' = '{'ab' * 32}']"
    )


def test_kev_vulnerability_standard_id_is_keyed_on_cve() -> None:
    payload = {"vulnerabilities": [{"cveID": "cve-2021-44228", "vulnerabilityName": "Log4Shell"}]}
    entities, _ = parse_kev_catalog(payload)
    vuln = next(e for e in entities if e.entity_type is EntityType.VULNERABILITY)
    assert vuln.standard_id == generate_standard_id(
        OpenCTIType.VULNERABILITY, name="CVE-2021-44228"
    )
