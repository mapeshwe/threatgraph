"""Grounded, typed response contracts returned by every retrieval tool.

Every response enforces the same safety & grounding invariants:
- `found`: explicit boolean so callers never guess when nothing matches.
- `ambiguous` + `candidates`: never silently pick one entity on a collision.
- `evidence_ids`: stable `ENT:<id>` / `EDGE:<edge_id>` keys for deterministic citation checking.
- `truncated` + `total_available`: transparent bounding for LLM context budgets.
- `untrusted_content_warning`: signals that descriptions originate from external CTI text
  (prompt-injection defense, e.g. `agent-threat-rules` payloads).
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class EntitySummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    standard_id: str
    entity_type: str
    name: str
    external_id: str | None = None
    source_dataset: str
    revoked: bool = False
    description_excerpt: str = ""
    score: float | None = None


class AliasAttribution(BaseModel):
    model_config = ConfigDict(frozen=True)

    value: str
    coined_by: str | None = None


class EdgeEvidence(BaseModel):
    model_config = ConfigDict(frozen=True)

    edge_id: str
    rel_type: str
    direction: str  # "out" | "in"
    other: EntitySummary
    method: str
    confidence: int = Field(ge=0, le=100)
    inferred: bool = False
    detail: str | None = None
    source_file: str


class MitigationItem(BaseModel):
    model_config = ConfigDict(frozen=True)

    mitigation: EntitySummary
    techniques_covered: int
    example_techniques: tuple[str, ...] = ()
    evidence_ids: tuple[str, ...] = ()


class DetectionItem(BaseModel):
    model_config = ConfigDict(frozen=True)

    detection: EntitySummary
    severity: str | None = None
    logsource_product: str | None = None
    logsource_category: str | None = None
    techniques_detected: tuple[str, ...] = ()
    evidence_ids: tuple[str, ...] = ()


class PathHop(BaseModel):
    model_config = ConfigDict(frozen=True)

    edge_id: str
    rel_type: str
    from_name: str
    to_name: str
    method: str
    confidence: int
    inferred: bool


class PathEvidence(BaseModel):
    model_config = ConfigDict(frozen=True)

    nodes: tuple[EntitySummary, ...]
    hops: tuple[PathHop, ...]


class GroundedResponse(BaseModel):
    """Base envelope for every retrieval tool output."""

    model_config = ConfigDict(frozen=True)

    found: bool
    ambiguous: bool = False
    message: str | None = None
    candidates: tuple[EntitySummary, ...] = ()
    evidence_ids: tuple[str, ...] = ()
    truncated: bool = False
    total_available: int = 0
    coverage_note: str | None = None
    untrusted_content_warning: bool = True


class ResolveResponse(GroundedResponse):
    results: tuple[EntitySummary, ...] = ()


class SearchResponse(GroundedResponse):
    results: tuple[EntitySummary, ...] = ()
    channels_used: tuple[str, ...] = ()


class EntityDetailResponse(GroundedResponse):
    entity: EntitySummary | None = None
    description: str = ""
    severity: str | None = None
    logsource_product: str | None = None
    logsource_category: str | None = None
    aliases: tuple[AliasAttribution, ...] = ()
    tactics: tuple[str, ...] = ()
    platforms: tuple[str, ...] = ()
    replaced_by: tuple[str, ...] = ()
    external_refs: tuple[str, ...] = ()


class RelationshipsResponse(GroundedResponse):
    entity: EntitySummary | None = None
    relationships: tuple[EdgeEvidence, ...] = ()


class MitigationsResponse(GroundedResponse):
    entity: EntitySummary | None = None
    techniques_used: int = 0
    mitigations: tuple[MitigationItem, ...] = ()


class DetectionsResponse(GroundedResponse):
    entity: EntitySummary | None = None
    detections: tuple[DetectionItem, ...] = ()


class CoverageGapsResponse(GroundedResponse):
    entity: EntitySummary | None = None
    techniques_checked: int = 0
    gaps: tuple[EntitySummary, ...] = ()


class TargetingResponse(GroundedResponse):
    actors: tuple[EntitySummary, ...] = ()


class PathsResponse(GroundedResponse):
    paths: tuple[PathEvidence, ...] = ()
