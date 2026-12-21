"""Parity tests: our vendored OpenCTI identifiers vs. the official pycti / stix2 implementations.

pycti is a dev-only dependency pinned to the same OpenCTI release we port from
(`threatgraph.domain.opencti.OPENCTI_VERSION`). If these tests fail after a pycti bump, the
upstream ID algorithm changed and our port must be re-synced.
"""

from __future__ import annotations

import pytest

pycti = pytest.importorskip("pycti")
stix2 = pytest.importorskip("stix2")

from threatgraph.domain import opencti as oc  # noqa: E402

NAMES = ["APT28", "  Fancy Bear ", "Équipe Ünïcødé", "Lazarus Group", 'quote"name']


@pytest.mark.parametrize("name", NAMES)
def test_name_keyed_sdo_ids_match_pycti(name: str) -> None:
    assert oc.generate_standard_id(oc.OpenCTIType.INTRUSION_SET, name=name) == (
        pycti.IntrusionSet.generate_id(name)
    )
    assert oc.generate_standard_id(oc.OpenCTIType.CAMPAIGN, name=name) == (
        pycti.Campaign.generate_id(name)
    )
    assert oc.generate_standard_id(oc.OpenCTIType.MALWARE, name=name) == (
        pycti.Malware.generate_id(name)
    )
    assert oc.generate_standard_id(oc.OpenCTIType.TOOL, name=name) == pycti.Tool.generate_id(name)
    assert oc.generate_standard_id(oc.OpenCTIType.VULNERABILITY, name=name) == (
        pycti.Vulnerability.generate_id(name)
    )
    assert oc.generate_standard_id(oc.OpenCTIType.INFRASTRUCTURE, name=name) == (
        pycti.Infrastructure.generate_id(name)
    )
    assert oc.generate_standard_id(oc.OpenCTIType.DATA_COMPONENT, name=name) == (
        pycti.DataComponent.generate_id(name)
    )


@pytest.mark.parametrize("mitre_id", [None, "T1059", "t1059.001 ", "AML.T0043"])
def test_attack_pattern_and_course_of_action_ids_match_pycti(mitre_id: str | None) -> None:
    assert oc.generate_standard_id(
        oc.OpenCTIType.ATTACK_PATTERN, name="Command Interpreter", x_mitre_id=mitre_id
    ) == pycti.AttackPattern.generate_id("Command Interpreter", mitre_id)
    assert oc.generate_standard_id(
        oc.OpenCTIType.COURSE_OF_ACTION, name="Audit", x_mitre_id=mitre_id
    ) == pycti.CourseOfAction.generate_id("Audit", mitre_id)


@pytest.mark.parametrize(
    ("otype", "identity_class"),
    [
        (oc.OpenCTIType.SECTOR, "class"),
        (oc.OpenCTIType.ORGANIZATION, "organization"),
        (oc.OpenCTIType.SYSTEM, "system"),
    ],
)
def test_identity_ids_include_identity_class(otype: oc.OpenCTIType, identity_class: str) -> None:
    assert oc.generate_standard_id(otype, name="Finance") == pycti.Identity.generate_id(
        "Finance", identity_class
    )


def test_sector_and_organization_with_same_name_do_not_collide() -> None:
    sector = oc.generate_standard_id(oc.OpenCTIType.SECTOR, name="Finance")
    org = oc.generate_standard_id(oc.OpenCTIType.ORGANIZATION, name="Finance")
    assert sector != org


@pytest.mark.parametrize("otype", [oc.OpenCTIType.COUNTRY, oc.OpenCTIType.REGION])
def test_location_ids_match_pycti(otype: oc.OpenCTIType) -> None:
    assert oc.generate_standard_id(otype, name="France") == pycti.Location.generate_id(
        "France", otype.value
    )


def test_report_indicator_ids_match_pycti() -> None:
    published = "2024-03-01T00:00:00.000Z"
    assert oc.generate_standard_id(
        oc.OpenCTIType.REPORT, name="OSINT: APT28 phishing", published=published
    ) == pycti.Report.generate_id("OSINT: APT28 phishing", published)
    pattern = "[ipv4-addr:value = '198.51.100.42']"
    assert oc.generate_standard_id(oc.OpenCTIType.INDICATOR, pattern=pattern) == (
        pycti.Indicator.generate_id(pattern)
    )


def test_relationship_sighting_kill_chain_and_marking_ids_match_pycti() -> None:
    src = pycti.IntrusionSet.generate_id("APT28")
    dst = pycti.AttackPattern.generate_id("Phishing", "T1566")
    assert oc.generate_relationship_id("uses", src, dst) == (
        pycti.StixCoreRelationship.generate_id("uses", src, dst)
    )
    start, stop = "2020-01-01T00:00:00.000Z", "2021-01-01T00:00:00.000Z"
    assert oc.generate_relationship_id("uses", src, dst, start, stop) == (
        pycti.StixCoreRelationship.generate_id("uses", src, dst, start, stop)
    )
    ind = pycti.Indicator.generate_id("[domain-name:value = 'evil.example']")
    org = pycti.Identity.generate_id("ACME", "organization")
    assert oc.generate_sighting_id(ind, [org]) == (
        pycti.StixSightingRelationship.generate_id(ind, [org])
    )
    assert oc.generate_sighting_id(ind, [org], start, stop) == (
        pycti.StixSightingRelationship.generate_id(ind, [org], start, stop)
    )
    assert oc.generate_kill_chain_phase_id("execution", "mitre-attack") == (
        pycti.KillChainPhase.generate_id("execution", "mitre-attack")
    )
    for level in ("clear", "green", "amber", "amber+strict", "red"):
        assert oc.tlp_marking_id(level) == pycti.MarkingDefinition.generate_id(
            "TLP", f"TLP:{level.upper()}"
        )


@pytest.mark.parametrize(
    ("otype", "value", "stix_obj"),
    [
        (oc.OpenCTIType.IPV4_ADDR, "198.51.100.42", stix2.IPv4Address),
        (oc.OpenCTIType.IPV6_ADDR, "2001:db8::1", stix2.IPv6Address),
        (oc.OpenCTIType.DOMAIN_NAME, "Evil.Example", stix2.DomainName),
        (oc.OpenCTIType.URL, "http://Evil.Example/Path?A=1", stix2.URL),
        (oc.OpenCTIType.EMAIL_ADDR, "bad@evil.example", stix2.EmailAddress),
    ],
)
def test_observable_ids_match_stix2(otype: oc.OpenCTIType, value: str, stix_obj: type) -> None:
    assert oc.generate_standard_id(otype, value=value) == stix_obj(value=value).id


@pytest.mark.parametrize(
    ("algo", "digest"),
    [
        ("MD5", "d41d8cd98f00b204e9800998ecf8427e"),
        ("SHA-1", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        ("SHA-256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ],
)
def test_file_ids_match_stix2(algo: str, digest: str) -> None:
    expected = stix2.File(hashes={algo: digest}).id
    assert oc.generate_standard_id(oc.OpenCTIType.STIX_FILE, hashes={algo: digest}) == expected


def test_alias_ids_follow_opencti_generate_aliases_id() -> None:
    ids = oc.generate_alias_ids(oc.OpenCTIType.INTRUSION_SET, ["Fancy Bear", " Sofacy ", ""])
    assert ids == (
        pycti.IntrusionSet.generate_id("Fancy Bear"),
        pycti.IntrusionSet.generate_id("Sofacy"),
    )
    # Non-aliased types never get alias identifiers (identifier.js#generateAliasesId).
    assert oc.generate_alias_ids(oc.OpenCTIType.VULNERABILITY, ["Log4Shell"]) == ()
    # Attack patterns keyed by x_mitre_id: every alias collapses onto the same id.
    ap = oc.generate_alias_ids(oc.OpenCTIType.ATTACK_PATTERN, ["Spearphishing"], x_mitre_id="T1566")
    assert ap == (pycti.AttackPattern.generate_id("x", "T1566"),)
