"""Pure-function parser adapter: MISP Galaxy JSON -> canonical STIX-inspired domain models.

Explicitly handles the real quirks discovered in misp-galaxy @ ecbf77af:
- `revoked` is a top-level field on each cluster value (not inside `meta`).
- Some files declare a `type` different from their filename (`x-mitre-detection-strategy`,
  `x-mitre-analytic`).
- Digit-leading dataset `360net` maps to `EntityType.INTRUSION_SET`.
- `used-by` is reversed into canonical `USES` direction.
- D3FEND verbs (`blocks`, `analyzes`, `filters`, ...) map to `MITIGATES` with `detail=<verb>`.
- Sigma / ATR `related-to` links map to `DETECTS`.
- `kill_chain` strings (`"attack-Windows:execution"`) parse into typed `KillChainPhase`.
- `name-attribution` entries (`"Alias:<producer-uuid>"`) enrich `Alias` with vendor info.
- Self-loops, missing UUIDs/names, and empty aliases are skipped and counted (never silently lost).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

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
    normalize_name,
)
from threatgraph.progress import make_progress

# Curated v1 scope (26 cluster files, ~19.7k records).
DEFAULT_SCOPE: tuple[str, ...] = (
    # who
    "threat-actor",
    "mitre-intrusion-set",
    "microsoft-activity-group",
    "mitre-campaign",
    "360net",
    # with what
    "mitre-software",
    "malpedia",
    "tool",
    "ransomware",
    "rat",
    # how
    "mitre-attack-pattern",
    "mitre-atlas-attack-pattern",
    "mitre-asset",
    # defend
    "mitre-course-of-action",
    "mitre-d3fend",
    "mitre-atlas-course-of-action",
    # detect
    "sigma-rules",
    "mitre-detection-strategy",
    "mitre-analytic",
    "mitre-data-component",
    "agent-threat-rules",
    # context
    "sector",
    "country",
    "region",
    "producer",
    "mitre-atlas-case-study",
)

# Maps cluster filename stem -> canonical STIX-inspired EntityType.
CLUSTER_ENTITY_TYPE: dict[str, EntityType] = {
    "threat-actor": EntityType.INTRUSION_SET,
    "mitre-intrusion-set": EntityType.INTRUSION_SET,
    "microsoft-activity-group": EntityType.INTRUSION_SET,
    "360net": EntityType.INTRUSION_SET,
    "mitre-campaign": EntityType.CAMPAIGN,
    "mitre-software": EntityType.MALWARE,
    "malpedia": EntityType.MALWARE,
    "ransomware": EntityType.MALWARE,
    "rat": EntityType.MALWARE,
    "tool": EntityType.TOOL,
    "mitre-attack-pattern": EntityType.ATTACK_PATTERN,
    "mitre-atlas-attack-pattern": EntityType.ATTACK_PATTERN,
    "mitre-asset": EntityType.ASSET,
    "mitre-course-of-action": EntityType.MITIGATION,
    "mitre-d3fend": EntityType.MITIGATION,
    "mitre-atlas-course-of-action": EntityType.MITIGATION,
    "sigma-rules": EntityType.DETECTION,
    "mitre-detection-strategy": EntityType.DETECTION,
    "mitre-analytic": EntityType.DETECTION,
    "mitre-data-component": EntityType.DETECTION,
    "agent-threat-rules": EntityType.DETECTION,
    "sector": EntityType.SECTOR,
    "country": EntityType.LOCATION,
    "region": EntityType.LOCATION,
    "producer": EntityType.ORGANIZATION,
    "mitre-atlas-case-study": EntityType.CASE_STUDY,
}

# Maps MISP estimative-language likelihood tags to numeric confidence (0..100).
_LIKELIHOOD_CONFIDENCE: dict[str, int] = {
    "almost-certain": 95,
    "very-likely": 85,
    "likely": 75,
    "roughly-even-chance": 50,
    "unlikely": 25,
    "very-unlikely": 15,
    "remote": 5,
}
_LIKELIHOOD_RE = re.compile(r'estimative-language:likelihood-probability="([^"]+)"')
_EXT_ID_SUFFIX_RE = re.compile(r"\s+-\s+([A-Za-z0-9.]+)$")

# Raw relationship verbs that map directly to our canonical RelationType.
_DIRECT_REL_MAP: dict[str, RelationType] = {
    "uses": RelationType.USES,
    "deploys": RelationType.USES,
    "delivers": RelationType.USES,
    "executes": RelationType.USES,
    "mitigates": RelationType.MITIGATES,
    "detects": RelationType.DETECTS,
    "composed-of": RelationType.COMPOSED_OF,
    "subtechnique-of": RelationType.SUBTECHNIQUE_OF,
    "targets": RelationType.TARGETS,
    "attributed-to": RelationType.ATTRIBUTED_TO,
    "located-in": RelationType.LOCATED_AT,
    "located-at": RelationType.LOCATED_AT,
    "consists-of": RelationType.CONSISTS_OF,
    "part-of": RelationType.PART_OF,
    "belongs-to": RelationType.BELONGS_TO,
    "owns": RelationType.OWNS,
    "similar": RelationType.SAME_AS,
    "revoked-by": RelationType.REVOKED_BY,
}

# Raw relationship verbs whose direction is inverted relative to our canonical type.
_REVERSED_REL_MAP: dict[str, RelationType] = {
    "used-by": RelationType.USES,
    "is-deployed-by": RelationType.USES,
    "executed-by": RelationType.USES,
}

_DETECTION_DATASETS = frozenset({"sigma-rules", "agent-threat-rules"})


@dataclass
class ParseStats:
    """Explicit accounting of anomalies encountered during parsing (never silent drops)."""

    files_parsed: int = 0
    entities_parsed: int = 0
    relationships_parsed: int = 0
    revoked_count: int = 0
    skipped_missing_id_or_name: int = 0
    skipped_empty_aliases: int = 0
    skipped_self_loops: int = 0
    skipped_empty_rel_type: int = 0
    unmapped_rel_types: Counter[str] = field(default_factory=Counter)


@dataclass(frozen=True)
class ParseResult:
    entities: tuple[Entity, ...]
    relationships: tuple[Relationship, ...]
    stats: ParseStats


def _parse_confidence(tags: tuple[str, ...], default: int = 80) -> int:
    for tag in tags:
        match = _LIKELIHOOD_RE.search(tag)
        if match:
            level = match.group(1).strip().lower()
            if level in _LIKELIHOOD_CONFIDENCE:
                return _LIKELIHOOD_CONFIDENCE[level]
    return default


def _parse_kill_chain(raw_kc: Any) -> tuple[KillChainPhase, ...]:
    if not isinstance(raw_kc, list):
        return ()
    phases: list[KillChainPhase] = []
    seen: set[tuple[str, str]] = set()
    for entry in raw_kc:
        if not isinstance(entry, str) or ":" not in entry:
            continue
        kc_name, phase_name = entry.split(":", 1)
        kc_name, phase_name = kc_name.strip(), phase_name.strip()
        if kc_name and phase_name and (kc_name, phase_name) not in seen:
            seen.add((kc_name, phase_name))
            phases.append(KillChainPhase(kill_chain_name=kc_name, phase_name=phase_name))
    return tuple(phases)


def _parse_refs(raw_refs: Any, source_name: str) -> tuple[ExternalReference, ...]:
    if not isinstance(raw_refs, list):
        return ()
    refs: list[ExternalReference] = []
    for item in raw_refs:
        if isinstance(item, str) and item.strip():
            refs.append(ExternalReference(source_name=source_name, url=item.strip()))
    return tuple(refs)


def _parse_str_tuple(raw: Any) -> tuple[str, ...]:
    if isinstance(raw, str):
        val = raw.strip()
        return (val,) if val else ()
    if isinstance(raw, list):
        return tuple(s.strip() for s in raw if isinstance(s, str) and s.strip())
    return ()


def _parse_name_attributions(
    raw_attr: Any, producers: dict[str, str]
) -> dict[str, tuple[str, str | None]]:
    """Map normalized alias -> (producer_uuid, producer_name) from `name-attribution`."""
    mapping: dict[str, tuple[str, str | None]] = {}
    if not isinstance(raw_attr, list):
        return mapping
    for entry in raw_attr:
        if not isinstance(entry, str) or ":" not in entry:
            continue
        alias_name, producer_uuid = entry.rsplit(":", 1)
        norm = normalize_name(alias_name)
        pid = producer_uuid.strip()
        if norm and pid:
            mapping[norm] = (pid, producers.get(pid))
    return mapping


def _build_aliases(
    canonical_name: str,
    raw_synonyms: Any,
    attributions: dict[str, tuple[str, str | None]],
    stats: ParseStats,
) -> tuple[Alias, ...]:
    raw_items: list[str] = [canonical_name]
    if isinstance(raw_synonyms, list):
        for s in raw_synonyms:
            if not isinstance(s, str) or not s.strip():
                stats.skipped_empty_aliases += 1
                continue
            raw_items.append(s)

    seen_norm: set[str] = set()
    aliases: list[Alias] = []
    for item in raw_items:
        cleaned = item.strip()
        norm = normalize_name(cleaned)
        if not norm or norm in seen_norm:
            continue
        seen_norm.add(norm)
        prod_uuid, prod_name = attributions.get(norm, (None, None))
        aliases.append(
            Alias(
                value=cleaned,
                normalized=norm,
                producer_uuid=prod_uuid,
                producer_name=prod_name,
            )
        )
    return tuple(aliases)


def _map_relationship(
    raw_type: str,
    src_uuid: str,
    dst_uuid: str,
    source_dataset: str,
    stats: ParseStats,
) -> tuple[RelationType, str, str, str | None]:
    """Return (canonical_type, source_ref, target_ref, detail)."""
    lowered = raw_type.strip().lower()
    if lowered in _DIRECT_REL_MAP:
        return _DIRECT_REL_MAP[lowered], src_uuid, dst_uuid, None
    if lowered in _REVERSED_REL_MAP:
        return _REVERSED_REL_MAP[lowered], dst_uuid, src_uuid, lowered
    if source_dataset == "mitre-d3fend":
        return RelationType.MITIGATES, src_uuid, dst_uuid, lowered
    if source_dataset in _DETECTION_DATASETS and lowered == "related-to":
        return RelationType.DETECTS, src_uuid, dst_uuid, lowered
    stats.unmapped_rel_types[lowered] += 1
    return RelationType.RELATED_TO, src_uuid, dst_uuid, lowered


def _content_hash(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def load_producers(clusters_dir: Path) -> dict[str, str]:
    """Build `{producer_uuid: producer_name}` lookup for alias vendor attribution."""
    producer_file = clusters_dir / "producer.json"
    if not producer_file.is_file():
        return {}
    data = json.loads(producer_file.read_text(encoding="utf-8"))
    return {
        str(v["uuid"]): str(v["value"])
        for v in data.get("values", [])
        if v.get("uuid") and v.get("value")
    }


def _extract_external_id(name: str, meta: dict[str, Any]) -> str | None:
    ext = meta.get("external_id")
    if isinstance(ext, str) and ext.strip():
        return ext.strip()
    match = _EXT_ID_SUFFIX_RE.search(name)
    return match.group(1) if match else None


def stix_name(name: str, external_id: str | None) -> str:
    """Strip MISP's `"<name> - <external_id>"` suffix so ids key on the real object name.

    MISP Galaxy renders MITRE objects as e.g. `"APT28 - G0007"`; OpenCTI's MITRE connector
    stores `name="APT28"`. Keying the OpenCTI `standard_id` on the bare name makes the
    MITRE and MISP records for the same object converge exactly like an OpenCTI upsert.
    """
    match = _EXT_ID_SUFFIX_RE.search(name)
    if match and (external_id is None or match.group(1).upper() == external_id.upper()):
        bare = name[: match.start()].strip()
        return bare or name
    return name


def parse_cluster_file(
    path: Path,
    dataset_commit: str,
    producers: dict[str, str] | None = None,
    stats: ParseStats | None = None,
) -> ParseResult:
    """Parse a single misp-galaxy cluster JSON file into canonical Entities & Relationships."""
    stats = stats if stats is not None else ParseStats()
    producers = producers or {}

    stem = path.stem
    entity_type = CLUSTER_ENTITY_TYPE.get(stem)
    if entity_type is None:
        raise ValueError(f"No EntityType mapping configured for cluster file '{path.name}'")

    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    source_name = str(data.get("source") or f"misp-galaxy:{stem}")
    entities: list[Entity] = []
    relationships: list[Relationship] = []

    for raw_val in data.get("values", []):
        uuid_val = raw_val.get("uuid")
        name_val = raw_val.get("value")
        if not isinstance(uuid_val, str) or not uuid_val.strip():
            stats.skipped_missing_id_or_name += 1
            continue
        if not isinstance(name_val, str) or not name_val.strip():
            stats.skipped_missing_id_or_name += 1
            continue

        uid = uuid_val.strip()
        name = name_val.strip()
        meta = raw_val.get("meta") if isinstance(raw_val.get("meta"), dict) else {}

        # Fix B1: `revoked` is a top-level field on cluster values (not inside `meta`).
        revoked = bool(raw_val.get("revoked", False))
        if revoked:
            stats.revoked_count += 1

        external_id = _extract_external_id(name, meta)
        attributions = _parse_name_attributions(meta.get("name-attribution"), producers)
        aliases = _build_aliases(name, meta.get("synonyms"), attributions, stats)
        severity = meta.get("severity") or meta.get("level")
        iso = meta.get("ISO")
        identity = build_opencti_identity(
            entity_type,
            name=stix_name(name, external_id),
            source_dataset=stem,
            external_id=external_id,
            aliases=[a.value for a in aliases if a.value != name],
        )

        entity = Entity(
            id=uid,
            standard_id=identity.standard_id,
            entity_type=entity_type,
            opencti_type=identity.opencti_type,
            x_mitre_id=identity.x_mitre_id,
            alias_ids=identity.alias_ids,
            name=name,
            description=str(raw_val.get("description") or ""),
            external_id=external_id,
            source_dataset=stem,
            source_file=path.name,
            dataset_commit=dataset_commit,
            created_by=source_name,
            revoked=revoked,
            aliases=aliases,
            external_refs=_parse_refs(meta.get("refs"), source_name),
            kill_chain_phases=_parse_kill_chain(meta.get("kill_chain")),
            platforms=_parse_str_tuple(meta.get("mitre_platforms")),
            severity=str(severity).strip().lower() if isinstance(severity, str) else None,
            iso=str(iso).strip().upper() if isinstance(iso, str) and iso.strip() else None,
            logsource_product=(
                str(meta["logsource.product"]).strip().lower()
                if isinstance(meta.get("logsource.product"), str)
                else None
            ),
            logsource_category=(
                str(meta["logsource.category"]).strip().lower()
                if isinstance(meta.get("logsource.category"), str)
                else None
            ),
            content_hash=_content_hash(raw_val),
        )
        entities.append(entity)
        stats.entities_parsed += 1

        for raw_rel in raw_val.get("related") or []:
            dest_uuid = raw_rel.get("dest-uuid")
            raw_rel_type = raw_rel.get("type")
            if not isinstance(dest_uuid, str) or not dest_uuid.strip():
                stats.skipped_missing_id_or_name += 1
                continue
            if not isinstance(raw_rel_type, str) or not raw_rel_type.strip():
                stats.skipped_empty_rel_type += 1
                continue

            dst = dest_uuid.strip()
            if uid == dst:
                stats.skipped_self_loops += 1
                continue

            tags = _parse_str_tuple(raw_rel.get("tags"))
            rel_type, src_ref, dst_ref, detail = _map_relationship(
                raw_rel_type, uid, dst, stem, stats
            )
            rel = Relationship(
                edge_id=make_edge_id(src_ref, dst_ref, rel_type, ProvenanceMethod.EXPLICIT),
                rel_type=rel_type,
                source_ref=src_ref,
                target_ref=dst_ref,
                source=f"misp-galaxy:{stem}",
                source_file=path.name,
                dataset_commit=dataset_commit,
                method=ProvenanceMethod.EXPLICIT,
                confidence=_parse_confidence(tags),
                inferred=False,
                detail=detail,
                tags=tags,
            )
            relationships.append(rel)
            stats.relationships_parsed += 1

    stats.files_parsed += 1
    return ParseResult(
        entities=tuple(entities),
        relationships=tuple(relationships),
        stats=stats,
    )


def parse_misp_galaxy(
    clusters_dir: Path,
    dataset_commit: str,
    scope: tuple[str, ...] = DEFAULT_SCOPE,
) -> ParseResult:
    """Parse all scoped misp-galaxy cluster files into one combined ParseResult."""
    producers = load_producers(clusters_dir)
    stats = ParseStats()
    all_entities: list[Entity] = []
    all_relationships: list[Relationship] = []

    with make_progress() as progress:
        task = progress.add_task("Parsing misp-galaxy", total=len(scope))
        for name in scope:
            path = clusters_dir / f"{name}.json"
            if not path.is_file():
                raise FileNotFoundError(f"Expected cluster file missing: {path}")
            result = parse_cluster_file(
                path, dataset_commit=dataset_commit, producers=producers, stats=stats
            )
            all_entities.extend(result.entities)
            all_relationships.extend(result.relationships)
            progress.advance(task)

    return ParseResult(
        entities=tuple(all_entities),
        relationships=tuple(all_relationships),
        stats=stats,
    )
