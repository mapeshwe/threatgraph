import pytest
from pydantic import ValidationError

from threatgraph.domain.models import (
    Alias,
    Entity,
    EntityType,
    ExternalReference,
    KillChainPhase,
    ProvenanceMethod,
    Relationship,
    RelationType,
    build_opencti_identity,
    make_edge_id,
    make_extension_standard_id,
    normalize_name,
)
from threatgraph.domain.opencti import OpenCTIType


def _sample_entity() -> Entity:
    return Entity(
        id="5b4ee3ea-eee3-4c8e-8323-85ae32658754",
        standard_id=build_opencti_identity(EntityType.INTRUSION_SET, name="APT28").standard_id,
        entity_type=EntityType.INTRUSION_SET,
        name="APT28",
        description="Cyber espionage group.",
        external_id="G0007",
        source_dataset="threat-actor",
        source_file="threat-actor.json",
        dataset_commit="ecbf77af",
        created_by="MISP Project",
        aliases=(
            Alias(
                value="Forest Blizzard",
                normalized=normalize_name("Forest Blizzard"),
                producer_name="Microsoft",
            ),
        ),
        external_refs=(
            ExternalReference(
                source_name="mitre-attack",
                external_id="G0007",
                url="https://attack.mitre.org/groups/G0007",
            ),
        ),
        kill_chain_phases=(
            KillChainPhase(kill_chain_name="attack-Windows", phase_name="execution"),
        ),
        content_hash="abc123",
    )


def _sample_relationship(
    source_ref: str = "id-a",
    target_ref: str = "id-b",
    confidence: int = 80,
) -> Relationship:
    return Relationship(
        edge_id=make_edge_id(source_ref, target_ref, RelationType.USES, ProvenanceMethod.EXPLICIT),
        rel_type=RelationType.USES,
        source_ref=source_ref,
        target_ref=target_ref,
        source="misp-galaxy:mitre-intrusion-set",
        source_file="mitre-intrusion-set.json",
        dataset_commit="ecbf77af",
        method=ProvenanceMethod.EXPLICIT,
        confidence=confidence,
    )


def test_normalize_name() -> None:
    assert normalize_name("  Fancy   Bear\t") == "fancy bear"


def test_opencti_identity_is_deterministic_and_type_scoped() -> None:
    id1 = build_opencti_identity(EntityType.INTRUSION_SET, name="APT28")
    id2 = build_opencti_identity(EntityType.INTRUSION_SET, name="  apt28 ")
    tool = build_opencti_identity(EntityType.TOOL, name="APT28")
    assert id1.standard_id == id2.standard_id
    assert id1.standard_id.startswith("intrusion-set--")
    assert id1.opencti_type is OpenCTIType.INTRUSION_SET
    assert tool.standard_id.startswith("tool--")
    assert id1.standard_id != tool.standard_id


def test_opencti_identity_mitre_id_only_from_mitre_datasets() -> None:
    mitre = build_opencti_identity(
        EntityType.ATTACK_PATTERN,
        name="Phishing",
        source_dataset="mitre-attack-pattern",
        external_id="T1566",
    )
    other = build_opencti_identity(
        EntityType.ATTACK_PATTERN, name="Phishing", source_dataset="misc", external_id="T1566"
    )
    assert mitre.x_mitre_id == "T1566"
    assert other.x_mitre_id is None
    assert mitre.standard_id != other.standard_id


def test_opencti_identity_alias_ids_exclude_name_and_extension_types() -> None:
    ident = build_opencti_identity(
        EntityType.INTRUSION_SET, name="APT28", aliases=("APT28", "Fancy Bear")
    )
    assert len(ident.alias_ids) == 1
    assert ident.standard_id not in ident.alias_ids
    asset = build_opencti_identity(EntityType.ASSET, name="PLC", source_dataset="mitre-asset")
    assert asset.opencti_type is None
    assert asset.standard_id == make_extension_standard_id(EntityType.ASSET, "PLC")
    assert asset.standard_id.startswith("x-threatgraph-asset--")


def test_location_and_detection_types_depend_on_dataset() -> None:
    region = build_opencti_identity(EntityType.LOCATION, name="Europe", source_dataset="region")
    country = build_opencti_identity(EntityType.LOCATION, name="France", source_dataset="country")
    dc = build_opencti_identity(
        EntityType.DETECTION, name="Process Creation", source_dataset="mitre-data-component"
    )
    sigma = build_opencti_identity(EntityType.DETECTION, name="Rule", source_dataset="sigma-rules")
    assert region.opencti_type is OpenCTIType.REGION
    assert country.opencti_type is OpenCTIType.COUNTRY
    assert dc.opencti_type is OpenCTIType.DATA_COMPONENT
    assert sigma.opencti_type is None


def test_make_edge_id_changes_with_method() -> None:
    explicit = make_edge_id("a", "b", RelationType.SAME_AS, ProvenanceMethod.EXPLICIT)
    inferred = make_edge_id("a", "b", RelationType.SAME_AS, ProvenanceMethod.ALIAS_MATCH)
    assert explicit.startswith("edge_")
    assert explicit != inferred


def test_entity_is_immutable() -> None:
    entity = _sample_entity()
    with pytest.raises(ValidationError):
        entity.name = "mutated"


def test_relationship_rejects_self_loop() -> None:
    with pytest.raises(ValidationError, match="Self-loop relationship rejected"):
        _sample_relationship(source_ref="same-id", target_ref="same-id")


@pytest.mark.parametrize("bad_confidence", [-1, 101])
def test_relationship_rejects_out_of_range_confidence(bad_confidence: int) -> None:
    with pytest.raises(ValidationError):
        _sample_relationship(confidence=bad_confidence)


def test_valid_relationship_creation() -> None:
    rel = _sample_relationship()
    assert rel.rel_type is RelationType.USES
    assert rel.method is ProvenanceMethod.EXPLICIT
    assert rel.inferred is False
