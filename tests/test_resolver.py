import json
from pathlib import Path

from threatgraph.domain.models import (
    Alias,
    Entity,
    EntityType,
    ExternalReference,
    ProvenanceMethod,
    Relationship,
    RelationType,
    build_opencti_identity,
    make_edge_id,
    normalize_name,
)
from threatgraph.ingestion.resolver import extract_property_edges, resolve_same_as
from threatgraph.ingestion.rules import run_inference_rules
from threatgraph.ingestion.sources.misp_galaxy import stix_name


def _entity(
    uid: str,
    name: str,
    etype: EntityType,
    dataset: str,
    *,
    ext_id: str | None = None,
    aliases: tuple[str, ...] = (),
    ref_urls: tuple[str, ...] = (),
    iso: str | None = None,
) -> Entity:
    identity = build_opencti_identity(
        etype,
        name=stix_name(name, ext_id),
        source_dataset=dataset,
        external_id=ext_id,
        aliases=aliases,
    )
    return Entity(
        id=uid,
        standard_id=identity.standard_id,
        entity_type=etype,
        opencti_type=identity.opencti_type,
        x_mitre_id=identity.x_mitre_id,
        alias_ids=identity.alias_ids,
        name=name,
        external_id=ext_id,
        source_dataset=dataset,
        source_file=f"{dataset}.json",
        dataset_commit="ecbf77af",
        aliases=tuple(Alias(value=a, normalized=normalize_name(a)) for a in (name, *aliases)),
        external_refs=tuple(ExternalReference(source_name="src", url=u) for u in ref_urls),
        iso=iso,
        content_hash="h",
    )


def _rel(src: str, dst: str, rtype: RelationType, *, conf: int = 80) -> Relationship:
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
    )


def test_resolve_same_as_ext_id_alias_collision_and_type_guard() -> None:
    m_g1 = _entity(
        "m-g1",
        "APT28 - G0007",
        EntityType.INTRUSION_SET,
        "mitre-intrusion-set",
        ext_id="G0007",
        aliases=("Fancy Bear",),
    )
    m_g2 = _entity(
        "m-g2",
        "MuddyWater - G0069",
        EntityType.INTRUSION_SET,
        "mitre-intrusion-set",
        ext_id="G0069",
        aliases=("Seedworm",),
    )
    m_g3 = _entity(
        "m-g3",
        "DupGroup - G0099",
        EntityType.INTRUSION_SET,
        "mitre-intrusion-set",
        ext_id="G0099",
        aliases=("Shadow",),
    )
    m_g4 = _entity(
        "m-g4",
        "DupGroup2 - G0100",
        EntityType.INTRUSION_SET,
        "mitre-intrusion-set",
        ext_id="G0100",
        aliases=("Shadow",),
    )

    ta_ext = _entity(
        "ta-1",
        "FancyGroup",
        EntityType.INTRUSION_SET,
        "threat-actor",
        ref_urls=("https://attack.mitre.org/groups/G0007",),
    )
    ta_alias = _entity(
        "ta-2", "Static Kitten", EntityType.INTRUSION_SET, "threat-actor", aliases=("Seedworm",)
    )
    ta_ambig = _entity("ta-3", "Shadow", EntityType.INTRUSION_SET, "threat-actor")
    tool_sofacy = _entity("tool-1", "CORESHELL", EntityType.TOOL, "tool", aliases=("Fancy Bear",))

    rels, reviews, stats = resolve_same_as(
        (m_g1, m_g2, m_g3, m_g4, ta_ext, ta_alias, ta_ambig, tool_sofacy), ()
    )

    by_src = {r.source_ref: r for r in rels}
    assert by_src["ta-1"].target_ref == "m-g1"
    assert by_src["ta-1"].method is ProvenanceMethod.EXTERNAL_ID_MATCH
    assert by_src["ta-1"].confidence == 95

    assert by_src["ta-2"].target_ref == "m-g2"
    # Shared alias "Seedworm" => shared OpenCTI alias id => OpenCTI upsert identity (Tier 0).
    assert by_src["ta-2"].method is ProvenanceMethod.STANDARD_ID_MATCH
    assert by_src["ta-2"].confidence == 100

    # Type-aware guard: tool with "Fancy Bear" alias must NOT match IntrusionSet.
    assert "tool-1" not in by_src

    # "Shadow" would make OpenCTI merge two distinct MITRE groups: held for review instead.
    assert "ta-3" not in by_src
    assert stats.review_items == 1
    assert stats.standard_id_clusters_reviewed == 1
    assert reviews[0].source_id == "m-g3"
    assert reviews[0].candidate_ids == ("m-g4", "ta-3")


def test_tier0_opencti_upsert_identity_links_misp_and_mitre_records() -> None:
    mitre = _entity(
        "m-apt28",
        "APT28 - G0007",
        EntityType.INTRUSION_SET,
        "mitre-intrusion-set",
        ext_id="G0007",
    )
    misp = _entity("ta-apt28", "APT28", EntityType.INTRUSION_SET, "threat-actor")
    tool = _entity("tool-apt28", "APT28", EntityType.TOOL, "tool")  # different OpenCTI type
    assert mitre.standard_id == misp.standard_id  # MISP " - G0007" suffix stripped for ids

    rels, reviews, stats = resolve_same_as((mitre, misp, tool), ())
    assert reviews == ()
    assert stats.standard_id_same_as == 1
    (rel,) = rels
    assert (rel.source_ref, rel.target_ref) == ("ta-apt28", "m-apt28")  # MITRE is representative
    assert rel.method is ProvenanceMethod.STANDARD_ID_MATCH
    assert rel.detail == f"opencti_upsert:{mitre.standard_id}"


def test_extract_property_edges(tmp_path: Path) -> None:
    ta = _entity("ta-1", "APT28", EntityType.INTRUSION_SET, "threat-actor")
    ru = _entity("c-ru", "russian federation", EntityType.LOCATION, "country", iso="RU")
    fr = _entity("c-fr", "france", EntityType.LOCATION, "country", iso="FR")
    gov = _entity("s-gov", "Government", EntityType.SECTOR, "sector")

    (tmp_path / "threat-actor.json").write_text(
        json.dumps(
            {
                "type": "threat-actor",
                "values": [
                    {
                        "uuid": "ta-1",
                        "value": "APT28",
                        "meta": {
                            "country": "RU",
                            "cfr-target-category": ["Government"],
                            "cfr-suspected-victims": ["France"],
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    edges = extract_property_edges((ta, ru, fr, gov), tmp_path)
    triples = {(e.source_ref, e.rel_type, e.target_ref, e.method) for e in edges}
    assert (
        "ta-1",
        RelationType.ORIGINATES_FROM,
        "c-ru",
        ProvenanceMethod.PROPERTY_EXTRACTION,
    ) in triples
    assert ("ta-1", RelationType.TARGETS, "s-gov", ProvenanceMethod.PROPERTY_EXTRACTION) in triples
    assert ("ta-1", RelationType.TARGETS, "c-fr", ProvenanceMethod.PROPERTY_EXTRACTION) in triples


def test_opencti_inference_rules() -> None:
    explicit = (
        _rel("camp-1", "t-sub", RelationType.USES, conf=90),
        _rel("camp-1", "g-1", RelationType.ATTRIBUTED_TO, conf=70),
        _rel("camp-1", "c-ua", RelationType.TARGETS, conf=80),
        _rel("t-sub", "t-parent", RelationType.SUBTECHNIQUE_OF, conf=100),
        _rel("c-ua", "reg-eu", RelationType.LOCATED_AT, conf=100),
        _rel("misp-apt", "g-1", RelationType.SAME_AS, conf=75),
        _rel("g-1", "t-other", RelationType.USES, conf=90),
    )

    result = run_inference_rules(explicit, dataset_commit="ecbf77af")
    by_triple = {(r.source_ref, r.rel_type, r.target_ref): r for r in result.relationships}

    # attribution_use: round((90 + 70) / 2) = 80
    assert by_triple[("g-1", RelationType.USES, "t-sub")].detail == "attribution_use"
    assert by_triple[("g-1", RelationType.USES, "t-sub")].confidence == 80
    assert by_triple[("g-1", RelationType.USES, "t-sub")].inferred is True

    # attribution_targets
    assert by_triple[("g-1", RelationType.TARGETS, "c-ua")].detail == "attribution_targets"

    # parent_technique_use
    assert by_triple[("camp-1", RelationType.USES, "t-parent")].detail == "parent_technique_use"

    # location_targets
    assert by_triple[("camp-1", RelationType.TARGETS, "reg-eu")].detail == "location_targets"

    # tg_same_as_uses: round((75 + 90) / 2) = 83
    assert by_triple[("misp-apt", RelationType.USES, "t-other")].detail == "tg_same_as_uses"
    assert by_triple[("misp-apt", RelationType.USES, "t-other")].confidence == 83


def test_opencti_sighting_infra_and_vulnerability_rules() -> None:
    etypes = {
        "ind-1": EntityType.INDICATOR,
        "obs-1": EntityType.OBSERVABLE,
        "apt-1": EntityType.INTRUSION_SET,
        "sys-1": EntityType.SYSTEM,
        "sys-2": EntityType.SYSTEM,
        "infra-1": EntityType.INFRASTRUCTURE,
        "sw-1": EntityType.TOOL,
        "cve-1": EntityType.VULNERABILITY,
    }
    rels = (
        _rel("ind-1", "apt-1", RelationType.INDICATES, conf=80),
        _rel("ind-1", "obs-1", RelationType.BASED_ON, conf=95),
        _rel("obs-1", "sys-1", RelationType.STIX_SIGHTING, conf=85),
        _rel("ind-1", "sys-2", RelationType.STIX_SIGHTING, conf=80),
        _rel("infra-1", "obs-1", RelationType.COMMUNICATES_WITH, conf=70),
        _rel("sys-1", "sw-1", RelationType.USES, conf=90),
        _rel("infra-1", "sw-1", RelationType.CONSISTS_OF, conf=85),
        _rel("sw-1", "cve-1", RelationType.HAS, conf=95),
    )

    result = run_inference_rules(rels, dataset_commit="ecbf77af", entity_types=etypes)
    by_triple = {(r.source_ref, r.rel_type, r.target_ref): r for r in result.relationships}

    assert by_triple[("obs-1", RelationType.STIX_SIGHTING, "sys-2")].detail == "sighting_indicator"
    assert by_triple[("apt-1", RelationType.TARGETS, "sys-2")].detail == "indicate_sighted"
    assert (
        by_triple[("infra-1", RelationType.RELATED_TO, "apt-1")].detail
        == "tg_infra_obs_threat_related"
    )
    assert (
        by_triple[("sys-1", RelationType.HAS, "cve-1")].detail == "vulnerability_software_to_system"
    )
    assert (
        by_triple[("infra-1", RelationType.HAS, "cve-1")].detail
        == "vulnerability_software_to_infra"
    )


def test_fixed_point_chaining_across_rules() -> None:
    # Chain: (Ind)-[:BASED_ON]->(Obs)-[:STIX_SIGHTING]->(Sys)
    #   pass 1 (sighting_observable): (Ind)-[:STIX_SIGHTING]->(Sys)
    #   pass 2 (indicate_sighted):    (Apt)-[:TARGETS]->(Sys)
    rels = (
        _rel("ind-1", "obs-1", RelationType.BASED_ON, conf=95),
        _rel("obs-1", "sys-1", RelationType.STIX_SIGHTING, conf=80),
        _rel("ind-1", "apt-1", RelationType.INDICATES, conf=85),
    )
    res = run_inference_rules(rels, dataset_commit="ecbf77af", max_iterations=3)
    by_triple = {(r.source_ref, r.rel_type, r.target_ref): r for r in res.relationships}
    assert by_triple[("ind-1", RelationType.STIX_SIGHTING, "sys-1")].detail == "sighting_observable"
    assert by_triple[("apt-1", RelationType.TARGETS, "sys-1")].detail == "indicate_sighted"
    # pass 1: round((95 + 80) / 2) = 88; pass 2: round((88 + 85) / 2) = 87
    assert by_triple[("apt-1", RelationType.TARGETS, "sys-1")].confidence == 87
