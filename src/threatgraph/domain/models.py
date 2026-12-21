"""STIX 2.1 / OpenCTI-aligned domain ontology for threatgraph.

Rules for this package:
- Zero infrastructure imports (no neo4j, sqlite3, fastapi, mcp, sentence_transformers).
- Immutable value objects (`frozen=True` + tuples) so nothing mutates entities mid-pipeline.
- Enforce structural invariants at construction time (confidence bounds, no self-loops).

Identity (`standard_id`, alias ids) is computed by `threatgraph.domain.opencti`, a faithful
port of OpenCTI's identifier algorithm. Entity types with no OpenCTI equivalent (`Asset`,
`CaseStudy`, non-data-component `Detection`) are threatgraph extensions and receive an
`x-threatgraph-*` standard id built the same way.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, model_validator

from threatgraph.domain.opencti import (
    OASIS_NAMESPACE,
    OBSERVABLE_TYPES,
    OpenCTIType,
    canonicalize,
    generate_alias_ids,
    generate_standard_id,
    normalize_opencti_name,
)


class EntityType(StrEnum):
    """STIX 2.1-aligned node labels (knowledge + evidence layers)."""

    INTRUSION_SET = "IntrusionSet"
    CAMPAIGN = "Campaign"
    MALWARE = "Malware"
    TOOL = "Tool"
    ATTACK_PATTERN = "AttackPattern"
    TACTIC = "Tactic"
    MITIGATION = "Mitigation"
    DETECTION = "Detection"
    SECTOR = "Sector"
    LOCATION = "Location"
    ASSET = "Asset"
    CASE_STUDY = "CaseStudy"
    ORGANIZATION = "Organization"
    # Evidence & vulnerability layer (STIX 2.1)
    VULNERABILITY = "Vulnerability"
    REPORT = "Report"
    INDICATOR = "Indicator"
    OBSERVABLE = "Observable"
    # Telemetry, system & infrastructure layer (OpenCTI STIX 2.1)
    SYSTEM = "System"
    INFRASTRUCTURE = "Infrastructure"


# EntityType -> OpenCTI entity_type (where the mapping does not depend on the source dataset).
_OPENCTI_TYPE_BY_ENTITY: dict[EntityType, OpenCTIType] = {
    EntityType.INTRUSION_SET: OpenCTIType.INTRUSION_SET,
    EntityType.CAMPAIGN: OpenCTIType.CAMPAIGN,
    EntityType.MALWARE: OpenCTIType.MALWARE,
    EntityType.TOOL: OpenCTIType.TOOL,
    EntityType.ATTACK_PATTERN: OpenCTIType.ATTACK_PATTERN,
    EntityType.MITIGATION: OpenCTIType.COURSE_OF_ACTION,
    EntityType.SECTOR: OpenCTIType.SECTOR,
    EntityType.ORGANIZATION: OpenCTIType.ORGANIZATION,
    EntityType.SYSTEM: OpenCTIType.SYSTEM,
    EntityType.VULNERABILITY: OpenCTIType.VULNERABILITY,
    EntityType.REPORT: OpenCTIType.REPORT,
    EntityType.INDICATOR: OpenCTIType.INDICATOR,
    EntityType.INFRASTRUCTURE: OpenCTIType.INFRASTRUCTURE,
}
# Dataset-dependent mappings.
_LOCATION_TYPE_BY_DATASET: dict[str, OpenCTIType] = {
    "country": OpenCTIType.COUNTRY,
    "region": OpenCTIType.REGION,
}
_DETECTION_TYPE_BY_DATASET: dict[str, OpenCTIType] = {
    "mitre-data-component": OpenCTIType.DATA_COMPONENT,
}
# Only MITRE datasets carry a real `x_mitre_id` (OpenCTI keys AP/CoA on it when present).
_MITRE_ID_DATASETS = frozenset(
    {
        "mitre-attack-pattern",
        "mitre-atlas-attack-pattern",
        "mitre-course-of-action",
        "mitre-atlas-course-of-action",
    }
)
_MITRE_ID_RE = re.compile(r"^(?:T\d{4}(?:\.\d{3})?|M\d{4}|AML\.[TM]\d{4}(?:\.\d{3})?)$", re.I)


class RelationType(StrEnum):
    """Normalized relationship vocabulary."""

    USES = "USES"
    MITIGATES = "MITIGATES"
    DETECTS = "DETECTS"
    COMPOSED_OF = "COMPOSED_OF"
    SUBTECHNIQUE_OF = "SUBTECHNIQUE_OF"
    IN_TACTIC = "IN_TACTIC"
    TARGETS = "TARGETS"
    ORIGINATES_FROM = "ORIGINATES_FROM"
    ATTRIBUTED_TO = "ATTRIBUTED_TO"
    LOCATED_AT = "LOCATED_AT"
    CONSISTS_OF = "CONSISTS_OF"
    PART_OF = "PART_OF"
    BELONGS_TO = "BELONGS_TO"
    OWNS = "OWNS"
    SAME_AS = "SAME_AS"
    REVOKED_BY = "REVOKED_BY"
    RELATED_TO = "RELATED_TO"
    # Evidence & vulnerability layer (STIX 2.1)
    INDICATES = "INDICATES"
    BASED_ON = "BASED_ON"
    OBJECT = "OBJECT"
    EXPLOITS = "EXPLOITS"
    # Telemetry, system & infrastructure layer (OpenCTI STIX 2.1)
    STIX_SIGHTING = "STIX_SIGHTING"
    ON_SYSTEM = "ON_SYSTEM"
    HOSTS = "HOSTS"
    COMMUNICATES_WITH = "COMMUNICATES_WITH"
    HAS = "HAS"


class ProvenanceMethod(StrEnum):
    """Records *how* a relationship was created so analysts can separate fact from inference."""

    EXPLICIT = "explicit"
    # OpenCTI upsert identity: same `standard_id` or alias id within the same OpenCTI type.
    STANDARD_ID_MATCH = "standard_id_match"
    EXTERNAL_ID_MATCH = "external_id_match"
    ALIAS_MATCH = "alias_match"
    PROPERTY_EXTRACTION = "property_extraction"
    INFERRED = "inferred"


def normalize_name(text: str) -> str:
    """Lowercase, strip, and collapse internal whitespace for deterministic matching."""
    return " ".join(text.lower().strip().split())


def resolve_opencti_type(
    entity_type: EntityType,
    source_dataset: str = "",
    observable_type: OpenCTIType | None = None,
) -> OpenCTIType | None:
    """Map an EntityType (+ source dataset) to its OpenCTI entity_type, or None (extension)."""
    if entity_type is EntityType.OBSERVABLE:
        if observable_type is None or observable_type not in OBSERVABLE_TYPES:
            raise ValueError("Observable entities require a supported observable_type")
        return observable_type
    if entity_type is EntityType.LOCATION:
        return _LOCATION_TYPE_BY_DATASET.get(source_dataset, OpenCTIType.COUNTRY)
    if entity_type is EntityType.DETECTION:
        return _DETECTION_TYPE_BY_DATASET.get(source_dataset)
    return _OPENCTI_TYPE_BY_ENTITY.get(entity_type)


def make_extension_standard_id(entity_type: EntityType, name: str) -> str:
    """Deterministic id for threatgraph-only types, built exactly like OpenCTI name-keyed ids."""
    kebab = re.sub(r"(?<!^)(?=[A-Z])", "-", entity_type.value).lower()
    payload = canonicalize({"name": normalize_opencti_name(name)})
    return f"x-threatgraph-{kebab}--{uuid.uuid5(OASIS_NAMESPACE, payload)}"


@dataclass(frozen=True)
class OpenCTIIdentity:
    opencti_type: OpenCTIType | None
    standard_id: str
    x_mitre_id: str | None
    alias_ids: tuple[str, ...]


def build_opencti_identity(
    entity_type: EntityType,
    *,
    name: str,
    source_dataset: str = "",
    external_id: str | None = None,
    aliases: Iterable[str] = (),
    published: str | None = None,
    pattern: str | None = None,
    value: str | None = None,
    hashes: Mapping[str, str] | None = None,
    observable_type: OpenCTIType | None = None,
) -> OpenCTIIdentity:
    """Compute OpenCTI type, `standard_id`, `x_mitre_id` and alias ids for one entity."""
    otype = resolve_opencti_type(entity_type, source_dataset, observable_type)
    if otype is None:
        return OpenCTIIdentity(None, make_extension_standard_id(entity_type, name), None, ())

    x_mitre_id = None
    if (
        source_dataset in _MITRE_ID_DATASETS
        and external_id
        and _MITRE_ID_RE.match(external_id.strip())
    ):
        x_mitre_id = external_id.strip().upper()

    standard_id = generate_standard_id(
        otype,
        name=name,
        x_mitre_id=x_mitre_id,
        published=published,
        pattern=pattern,
        value=value,
        hashes=hashes,
    )
    alias_values = [a for a in aliases if normalize_opencti_name(a) != normalize_opencti_name(name)]
    alias_ids = tuple(
        aid
        for aid in generate_alias_ids(otype, alias_values, x_mitre_id=x_mitre_id)
        if aid != standard_id
    )
    return OpenCTIIdentity(otype, standard_id, x_mitre_id, alias_ids)


def make_edge_id(
    source_ref: str,
    target_ref: str,
    rel_type: RelationType,
    method: ProvenanceMethod,
) -> str:
    """Generate a stable, citation-friendly edge ID (`edge_<16-hex>`)."""
    raw = f"{source_ref}|{rel_type.value}|{target_ref}|{method.value}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    return f"edge_{digest}"


class ExternalReference(BaseModel):
    model_config = ConfigDict(frozen=True)

    source_name: str
    external_id: str | None = None
    url: str | None = None


class KillChainPhase(BaseModel):
    model_config = ConfigDict(frozen=True)

    kill_chain_name: str
    phase_name: str


class Alias(BaseModel):
    model_config = ConfigDict(frozen=True)

    value: str = Field(min_length=1)
    normalized: str = Field(min_length=1)
    producer_uuid: str | None = None
    producer_name: str | None = None


class Entity(BaseModel):
    """Canonical STIX-inspired CTI entity produced by every source adapter."""

    model_config = ConfigDict(frozen=True)

    id: str = Field(min_length=1)
    standard_id: str = Field(min_length=1)
    entity_type: EntityType
    # OpenCTI identity layer (None => threatgraph extension type).
    opencti_type: OpenCTIType | None = None
    x_mitre_id: str | None = None
    alias_ids: tuple[str, ...] = ()
    name: str = Field(min_length=1)
    description: str = ""
    external_id: str | None = None
    source_dataset: str = Field(min_length=1)
    source_file: str = Field(min_length=1)
    dataset_commit: str = Field(min_length=1)
    created_by: str = ""
    created_by_ref: str | None = None
    published: str | None = None
    tlp: str = "clear"
    object_marking_refs: tuple[str, ...] = ()
    revoked: bool = False
    aliases: tuple[Alias, ...] = ()
    external_refs: tuple[ExternalReference, ...] = ()
    kill_chain_phases: tuple[KillChainPhase, ...] = ()
    platforms: tuple[str, ...] = ()
    severity: str | None = None
    iso: str | None = None
    logsource_product: str | None = None
    logsource_category: str | None = None
    # OpenCTI Indicator / Observable properties
    pattern: str | None = None
    pattern_type: str | None = None
    x_opencti_main_observable_type: str | None = None
    x_opencti_score: int | None = Field(default=None, ge=0, le=100)
    valid_from: str | None = None
    valid_until: str | None = None
    hashes: tuple[tuple[str, str], ...] = ()
    content_hash: str = Field(min_length=1)


class Relationship(BaseModel):
    """First-class typed, directed relationship with mandatory provenance metadata."""

    model_config = ConfigDict(frozen=True)

    edge_id: str = Field(min_length=1)
    standard_id: str | None = None
    rel_type: RelationType
    source_ref: str = Field(min_length=1)
    target_ref: str = Field(min_length=1)
    source: str = Field(min_length=1)
    source_file: str = Field(min_length=1)
    dataset_commit: str = Field(min_length=1)
    method: ProvenanceMethod
    confidence: int = Field(ge=0, le=100)
    inferred: bool = False
    detail: str | None = None
    explanation_ids: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    start_time: str | None = None
    stop_time: str | None = None
    object_marking_refs: tuple[str, ...] = ()
    attribute_count: int | None = None

    @model_validator(mode="after")
    def reject_self_loop(self) -> Relationship:
        if self.source_ref == self.target_ref:
            raise ValueError(
                f"Self-loop relationship rejected: {self.source_ref} -[{self.rel_type}]-> self"
            )
        return self


class ReviewItem(BaseModel):
    """An ambiguous entity-resolution candidate held for human review (never auto-merged)."""

    model_config = ConfigDict(frozen=True)

    source_id: str
    source_name: str
    candidate_ids: tuple[str, ...]
    reason: str
