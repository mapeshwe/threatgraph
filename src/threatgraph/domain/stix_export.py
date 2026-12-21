"""Pure-domain STIX 2.1 bundle exporter for OpenCTI-aligned entities and relationships."""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Sequence
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

from threatgraph.domain.models import Entity, Relationship, RelationType
from threatgraph.domain.opencti import (
    IDENTITY_CLASS,
    OBSERVABLE_TYPES,
    STIX_TYPE,
    OpenCTIType,
    generate_relationship_id,
    generate_sighting_id,
    stix_relationship_type,
)

_DEFAULT_TS = "1970-01-01T00:00:00.000Z"


def _stix_ts(ts: str | None) -> str | None:
    if not ts:
        return None
    if len(ts) == 10 and ts[4] == "-" and ts[7] == "-":
        return f"{ts}T00:00:00.000Z"
    return ts


def _sanitize_uri(url: str) -> str:
    """Percent-encode illegal RFC-3986 characters (e.g. `|` or extra `#` in fragments)."""
    parts = urlsplit(url.strip())
    fragment = parts.fragment.replace("#", "%23").replace("|", "%7C")
    path = quote(parts.path, safe="/:@!$&'()*+,;=-._~%")
    query = quote(parts.query, safe="=&/:?@!$'()*+,;-._~%")
    return urlunsplit((parts.scheme, parts.netloc, path, query, fragment))


_STIX_ALIASED_TYPES = frozenset(
    {
        OpenCTIType.INTRUSION_SET,
        OpenCTIType.CAMPAIGN,
        OpenCTIType.MALWARE,
        OpenCTIType.TOOL,
        OpenCTIType.INFRASTRUCTURE,
    }
)


def _entity_to_stix(
    entity: Entity,
    report_refs: dict[str, list[str]],
) -> dict[str, Any] | None:
    otype = entity.opencti_type
    if otype is None:
        return None
    stix_type = STIX_TYPE[otype]
    obj: dict[str, Any] = {
        "type": stix_type,
        "spec_version": "2.1",
        "id": entity.standard_id,
    }
    if otype in OBSERVABLE_TYPES:
        if otype is OpenCTIType.STIX_FILE:
            obj["hashes"] = dict(entity.hashes)
        else:
            obj["value"] = entity.name
        if entity.object_marking_refs:
            obj["object_marking_refs"] = list(entity.object_marking_refs)
        return obj

    ts = _stix_ts(entity.published or entity.valid_from) or _DEFAULT_TS
    obj["created"] = ts
    obj["modified"] = ts
    obj["name"] = entity.name

    if entity.description:
        obj["description"] = entity.description
    if entity.created_by_ref:
        obj["created_by_ref"] = entity.created_by_ref
    if entity.object_marking_refs:
        obj["object_marking_refs"] = list(entity.object_marking_refs)
    if entity.revoked:
        obj["revoked"] = True
    if entity.external_refs:
        obj["external_references"] = [
            {
                k: v
                for k, v in {
                    "source_name": r.source_name,
                    "external_id": r.external_id,
                    "url": _sanitize_uri(r.url) if r.url else None,
                }.items()
                if v is not None
            }
            for r in entity.external_refs
        ]
    if entity.aliases and otype in _STIX_ALIASED_TYPES:
        aliases = [a.value for a in entity.aliases if a.value != entity.name]
        if aliases:
            obj["aliases"] = aliases
    if entity.x_mitre_id and otype in {OpenCTIType.ATTACK_PATTERN, OpenCTIType.COURSE_OF_ACTION}:
        obj["x_mitre_id"] = entity.x_mitre_id

    if otype in IDENTITY_CLASS:
        obj["identity_class"] = IDENTITY_CLASS[otype]
    elif otype is OpenCTIType.MALWARE:
        obj["is_family"] = True
    elif otype is OpenCTIType.COUNTRY:
        obj["country"] = entity.iso or entity.name
        obj["x_opencti_location_type"] = otype.value
    elif otype is OpenCTIType.REGION:
        obj["region"] = entity.name.lower().replace(" ", "-")
        obj["x_opencti_location_type"] = otype.value
    elif otype is OpenCTIType.REPORT:
        obj["published"] = entity.published or _DEFAULT_TS
        refs = report_refs.get(entity.id, [])
        if not refs:
            return None
        obj["object_refs"] = refs
    elif otype is OpenCTIType.INDICATOR:
        if not entity.pattern or not entity.pattern_type:
            return None
        obj["pattern"] = entity.pattern
        obj["pattern_type"] = entity.pattern_type
        obj["valid_from"] = entity.valid_from or _DEFAULT_TS
        if entity.valid_until:
            obj["valid_until"] = entity.valid_until
        if entity.x_opencti_main_observable_type:
            obj["x_opencti_main_observable_type"] = entity.x_opencti_main_observable_type
        if entity.x_opencti_score is not None:
            obj["x_opencti_score"] = entity.x_opencti_score

    obj["x_threatgraph_source_dataset"] = entity.source_dataset
    obj["x_threatgraph_dataset_commit"] = entity.dataset_commit
    return obj


def _relationship_to_stix(
    rel: Relationship,
    std_by_id: dict[str, str],
) -> dict[str, Any] | None:
    if rel.rel_type in {RelationType.OBJECT, RelationType.SAME_AS}:
        return None
    src_std = std_by_id.get(rel.source_ref)
    tgt_std = std_by_id.get(rel.target_ref)
    if not src_std or not tgt_std or src_std == tgt_std:
        return None

    start_ts = _stix_ts(rel.start_time)
    stop_ts = _stix_ts(rel.stop_time)
    ts = start_ts or _DEFAULT_TS
    if rel.rel_type is RelationType.STIX_SIGHTING:
        sid = rel.standard_id or generate_sighting_id(src_std, [tgt_std], start_ts, stop_ts)
        obj: dict[str, Any] = {
            "type": "sighting",
            "spec_version": "2.1",
            "id": sid,
            "created": ts,
            "modified": ts,
            "sighting_of_ref": src_std,
            "where_sighted_refs": [tgt_std],
            "confidence": rel.confidence,
        }
        if start_ts:
            obj["first_seen"] = start_ts
        if stop_ts:
            obj["last_seen"] = stop_ts
        if rel.attribute_count is not None:
            obj["count"] = rel.attribute_count
    else:
        stix_rel = stix_relationship_type(rel.rel_type)
        rid = rel.standard_id or generate_relationship_id(
            stix_rel, src_std, tgt_std, start_ts, stop_ts
        )
        obj = {
            "type": "relationship",
            "spec_version": "2.1",
            "id": rid,
            "created": ts,
            "modified": ts,
            "relationship_type": stix_rel,
            "source_ref": src_std,
            "target_ref": tgt_std,
            "confidence": rel.confidence,
        }
        if start_ts:
            obj["start_time"] = start_ts
        if stop_ts:
            obj["stop_time"] = stop_ts

    if rel.object_marking_refs:
        obj["object_marking_refs"] = list(rel.object_marking_refs)
    if rel.inferred:
        obj["x_threatgraph_inferred"] = True
    if rel.explanation_ids:
        obj["x_threatgraph_explanation_ids"] = list(rel.explanation_ids)
    obj["x_threatgraph_method"] = rel.method.value
    return obj


def export_stix_bundle(
    entities: Sequence[Entity],
    relationships: Sequence[Relationship],
    *,
    bundle_id: str | None = None,
) -> dict[str, Any]:
    """Export OpenCTI-aligned entities and relationships as a STIX 2.1 Bundle."""
    std_by_id: dict[str, str] = {
        e.id: e.standard_id for e in entities if e.opencti_type is not None
    }

    report_refs: dict[str, list[str]] = defaultdict(list)
    for rel in relationships:
        if rel.rel_type is RelationType.OBJECT:
            tgt_std = std_by_id.get(rel.target_ref)
            if tgt_std and tgt_std not in report_refs[rel.source_ref]:
                report_refs[rel.source_ref].append(tgt_std)

    objects_by_id: dict[str, dict[str, Any]] = {}
    for entity in entities:
        stix_obj = _entity_to_stix(entity, report_refs)
        if stix_obj is not None:
            objects_by_id.setdefault(stix_obj["id"], stix_obj)

    for rel in relationships:
        stix_rel = _relationship_to_stix(rel, std_by_id)
        if stix_rel is not None:
            objects_by_id.setdefault(stix_rel["id"], stix_rel)

    return {
        "type": "bundle",
        "id": bundle_id or f"bundle--{uuid.uuid4()}",
        "objects": list(objects_by_id.values()),
    }
