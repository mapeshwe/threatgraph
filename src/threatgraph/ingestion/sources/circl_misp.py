"""CIRCL MISP OSINT Feed adapter -> :Report, :Indicator, :Observable + galaxy tag stitching."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Any

import httpx

from threatgraph.domain.models import (
    Alias,
    Entity,
    EntityType,
    ProvenanceMethod,
    Relationship,
    RelationType,
    build_opencti_identity,
    make_edge_id,
    normalize_name,
)
from threatgraph.domain.opencti import (
    INDICATOR_DEFAULT_SCORE,
    OpenCTIType,
    build_stix_pattern,
    compute_indicator_decay,
    tlp_marking_id,
)
from threatgraph.progress import log_step, make_progress

CIRCL_FEED_BASE = "https://www.circl.lu/doc/misp/feed-osint"
_GALAXY_TAG_RE = re.compile(r'^misp-galaxy:([^=]+)="([^"]+)"$')

# MISP attribute type -> OpenCTI observable type (IP family resolved per value).
_OBS_ATTR_TYPES: dict[str, OpenCTIType] = {
    "ip-src": OpenCTIType.IPV4_ADDR,
    "ip-dst": OpenCTIType.IPV4_ADDR,
    "domain": OpenCTIType.DOMAIN_NAME,
    "hostname": OpenCTIType.DOMAIN_NAME,
    "url": OpenCTIType.URL,
    "md5": OpenCTIType.STIX_FILE,
    "sha1": OpenCTIType.STIX_FILE,
    "sha256": OpenCTIType.STIX_FILE,
    "email-src": OpenCTIType.EMAIL_ADDR,
    "email-dst": OpenCTIType.EMAIL_ADDR,
}
_HASH_ALGO: dict[str, str] = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}


def observable_type_for(atype: str, value: str) -> OpenCTIType | None:
    """Resolve the OpenCTI observable type of a MISP attribute (IPv6 detected by value)."""
    otype = _OBS_ATTR_TYPES.get(atype)
    if otype is OpenCTIType.IPV4_ADDR:
        try:
            if ipaddress.ip_network(value, strict=False).version == 6:
                return OpenCTIType.IPV6_ADDR
        except ValueError:
            return None
    return otype


def stix_published(date: str) -> str | None:
    """MISP event `date` (YYYY-MM-DD) -> STIX timestamp used as the Report `published`."""
    if not date:
        return None
    try:
        dt = datetime.fromisoformat(date[:10])
    except ValueError:
        return None
    return dt.strftime("%Y-%m-%dT00:00:00.000Z")


def compute_ioc_decay(
    date_str: str,
    *,
    reference_date: datetime | None = None,
    main_observable_type: str | None = None,
    initial_score: int = 100,
) -> tuple[int, str]:
    """Compute OpenCTI polynomial IOC decay `(score 100..0, severity tag)`."""
    if not date_str:
        return INDICATOR_DEFAULT_SCORE, "medium"
    try:
        datetime.fromisoformat(date_str[:10])
    except ValueError:
        return INDICATOR_DEFAULT_SCORE, "medium"
    res = compute_indicator_decay(
        date_str[:10],
        main_observable_type=main_observable_type,
        initial_score=initial_score,
        reference_date=reference_date,
    )
    severity = "high" if res.score >= 70 else "medium" if res.score >= 35 else "low"
    return res.score, severity


def fetch_circl_events(
    *,
    base_url: str = CIRCL_FEED_BASE,
    limit: int = 25,
    timeout: float = 30.0,
    max_workers: int = 8,
    skip_ids: frozenset[str] = frozenset(),
) -> list[dict[str, Any]]:
    """Fetch up to `limit` newest events concurrently, skipping already-loaded IDs."""
    manifest_resp = httpx.get(f"{base_url}/manifest.json", timeout=timeout, follow_redirects=True)
    manifest_resp.raise_for_status()
    manifest: dict[str, dict[str, Any]] = manifest_resp.json()

    ordered = sorted(
        manifest.items(),
        key=lambda kv: int(kv[1].get("timestamp") or 0),
        reverse=True,
    )[:limit]
    to_fetch = [uid for uid, _ in ordered if uid not in skip_ids]
    if not to_fetch:
        log_step("CIRCL feed: all requested events already in graph.")
        return []

    log_step(
        f"CIRCL feed: downloading {len(to_fetch)} events "
        f"(skipped {len(ordered) - len(to_fetch)} already in graph)..."
    )
    events: list[dict[str, Any]] = []
    with httpx.Client(timeout=timeout, follow_redirects=True) as client:

        def _get(uid: str) -> dict[str, Any] | None:
            try:
                r = client.get(f"{base_url}/{uid}.json")
                if r.status_code == 200:
                    data: dict[str, Any] = r.json()
                    return data
            except httpx.HTTPError:
                return None
            return None

        with make_progress() as progress:
            task = progress.add_task("Downloading CIRCL events", total=len(to_fetch))
            with ThreadPoolExecutor(max_workers=max(1, min(max_workers, 12))) as pool:
                futures = {pool.submit(_get, uid): uid for uid in to_fetch}
                for fut in as_completed(futures):
                    res = fut.result()
                    if res is not None:
                        events.append(res)
                    progress.advance(task)
    return events


def _extract_tlp(tags: list[dict[str, Any]]) -> str:
    for t in tags:
        name = str(t.get("name") or "").lower()
        if name.startswith("tlp:"):
            level = name.split(":", 1)[1].strip()
            if level in {"clear", "white"}:
                return "clear"
            if level in {"green", "amber", "red"}:
                return level
    return "clear"


def _extract_galaxy_targets(
    tags: list[dict[str, Any]],
    known_entities_by_norm: dict[str, str],
) -> list[str]:
    matched_ids: list[str] = []
    for t in tags:
        name = str(t.get("name") or "")
        m = _GALAXY_TAG_RE.match(name)
        if not m:
            continue
        val_norm = normalize_name(m.group(2))
        if val_norm in known_entities_by_norm:
            matched_ids.append(known_entities_by_norm[val_norm])
    return matched_ids


def parse_misp_event(
    payload: dict[str, Any],
    *,
    known_entities_by_norm: dict[str, str] | None = None,
    feed_name: str = "circl-misp-osint",
) -> tuple[tuple[Entity, ...], tuple[Relationship, ...]]:
    """Convert one MISP Event JSON into :Report, :Indicator, :Observable & links."""
    raw_event = payload.get("Event")
    event: dict[str, Any] = raw_event if isinstance(raw_event, dict) else payload
    event_uuid = str(event.get("uuid") or "").strip()
    info = str(event.get("info") or "").strip()
    if not event_uuid or not info:
        return (), ()

    orgc = str((event.get("Orgc") or {}).get("name") or "CIRCL").strip()
    date = str(event.get("date") or "")
    event_tags = event.get("Tag") or []
    tlp = _extract_tlp(event_tags)
    marking_refs = (tlp_marking_id(tlp),)
    known = known_entities_by_norm or {}
    event_targets = _extract_galaxy_targets(event_tags, known)

    entities: dict[str, Entity] = {}
    rels: dict[str, Relationship] = {}

    org_identity = build_opencti_identity(
        EntityType.ORGANIZATION, name=orgc, source_dataset=feed_name
    )
    org_id = org_identity.standard_id
    entities[org_id] = Entity(
        id=org_id,
        standard_id=org_id,
        entity_type=EntityType.ORGANIZATION,
        opencti_type=org_identity.opencti_type,
        name=orgc,
        source_dataset=feed_name,
        source_file=f"{event_uuid}.json",
        dataset_commit=date or "live",
        tlp=tlp,
        object_marking_refs=marking_refs,
        content_hash=hashlib.sha256(orgc.encode()).hexdigest()[:16],
    )

    def _add_rel(
        src: str, dst: str, rtype: RelationType, method: ProvenanceMethod, conf: int, detail: str
    ) -> None:
        if src == dst:
            return
        eid = make_edge_id(src, dst, rtype, method)
        rels[eid] = Relationship(
            edge_id=eid,
            rel_type=rtype,
            source_ref=src,
            target_ref=dst,
            source=f"threatgraph:{feed_name}",
            source_file=f"{event_uuid}.json",
            dataset_commit=date or "live",
            method=method,
            confidence=conf,
            inferred=False,
            detail=detail,
            start_time=date or None,
            object_marking_refs=marking_refs,
        )

    # 1. :Report node
    published = stix_published(date) or "1970-01-01T00:00:00.000Z"
    report_identity = build_opencti_identity(
        EntityType.REPORT, name=info, source_dataset=feed_name, published=published
    )
    entities[event_uuid] = Entity(
        id=event_uuid,
        standard_id=report_identity.standard_id,
        entity_type=EntityType.REPORT,
        opencti_type=report_identity.opencti_type,
        name=info,
        description=f"MISP Event ({date}) by {orgc}: {info}".strip(),
        external_id=event_uuid,
        source_dataset=feed_name,
        source_file=f"{event_uuid}.json",
        dataset_commit=date or "live",
        created_by=orgc,
        created_by_ref=org_id,
        published=published,
        tlp=tlp,
        object_marking_refs=marking_refs,
        content_hash=hashlib.sha256(info.encode()).hexdigest()[:16],
    )

    for target_id in event_targets:
        _add_rel(
            event_uuid,
            target_id,
            RelationType.OBJECT,
            ProvenanceMethod.ALIAS_MATCH,
            85,
            "misp-galaxy-tag",
        )

    # 2. Attributes -> :Observable + optional :Indicator (when to_ids=True)
    raw_attrs: list[dict[str, Any]] = list(event.get("Attribute") or [])
    for obj in event.get("Object") or []:
        raw_attrs.extend(obj.get("Attribute") or [])

    for attr in raw_attrs:
        atype = str(attr.get("type") or "").strip().lower()
        val = str(attr.get("value") or "").strip()
        otype = observable_type_for(atype, val) if val else None
        if otype is None:
            continue

        # Observables are identified by their OpenCTI/STIX SCO id (value is case-preserving),
        # so `ip-src` and `ip-dst` attributes for the same address converge on one node.
        hash_algo = _HASH_ALGO.get(atype)
        obs_identity = build_opencti_identity(
            EntityType.OBSERVABLE,
            name=val,
            source_dataset=feed_name,
            value=None if hash_algo else val,
            hashes={hash_algo: val} if hash_algo else None,
            observable_type=otype,
        )
        obs_id = obs_identity.standard_id
        obs_hash = hashlib.sha256(obs_id.encode()).hexdigest()[:16]
        stix_subtype = otype.value
        decay_score, decay_sev = compute_ioc_decay(date)
        entities[obs_id] = Entity(
            id=obs_id,
            standard_id=obs_identity.standard_id,
            entity_type=EntityType.OBSERVABLE,
            opencti_type=otype,
            name=val,
            description=str(attr.get("comment") or f"{stix_subtype} ({atype}) from {info}")[:300],
            external_id=val,
            source_dataset=feed_name,
            source_file=f"{event_uuid}.json",
            dataset_commit=date or "live",
            created_by=orgc,
            created_by_ref=org_id,
            tlp=tlp,
            object_marking_refs=marking_refs,
            aliases=(Alias(value=val, normalized=normalize_name(val)),),
            platforms=(stix_subtype, atype),
            hashes=((hash_algo, val),) if hash_algo else (),
            content_hash=obs_hash,
        )
        _add_rel(
            event_uuid,
            obs_id,
            RelationType.OBJECT,
            ProvenanceMethod.EXPLICIT,
            90,
            atype,
        )

        if bool(attr.get("to_ids", False)):
            ind_id = str(attr.get("uuid") or f"ind:{obs_hash}")
            pattern = build_stix_pattern(otype, val, hash_algo)
            ind_identity = build_opencti_identity(
                EntityType.INDICATOR, name=pattern, source_dataset=feed_name, pattern=pattern
            )
            decay = compute_indicator_decay(
                published if date else None,
                main_observable_type=stix_subtype,
                initial_score=INDICATOR_DEFAULT_SCORE,
            )
            ind_sev = "high" if decay.score >= 70 else "medium" if decay.score >= 35 else "low"
            entities[ind_id] = Entity(
                id=ind_id,
                standard_id=ind_identity.standard_id,
                entity_type=EntityType.INDICATOR,
                opencti_type=ind_identity.opencti_type,
                name=f"[{atype}] {val}",
                description=str(attr.get("comment") or f"MISP IDS indicator from {info}")[:300],
                external_id=val,
                source_dataset=feed_name,
                source_file=f"{event_uuid}.json",
                dataset_commit=date or "live",
                created_by=orgc,
                created_by_ref=org_id,
                tlp=tlp,
                object_marking_refs=marking_refs,
                revoked=decay.revoked,
                aliases=(Alias(value=val, normalized=normalize_name(val)),),
                pattern=pattern,
                pattern_type="stix",
                x_opencti_main_observable_type=stix_subtype,
                x_opencti_score=decay.score,
                valid_from=decay.valid_from,
                valid_until=decay.valid_until,
                severity=ind_sev,
                content_hash=obs_hash,
            )
            _add_rel(
                ind_id,
                obs_id,
                RelationType.BASED_ON,
                ProvenanceMethod.EXPLICIT,
                90,
                atype,
            )
            _add_rel(
                event_uuid,
                ind_id,
                RelationType.OBJECT,
                ProvenanceMethod.EXPLICIT,
                90,
                atype,
            )
            attr_targets = _extract_galaxy_targets(attr.get("Tag") or [], known)
            for target_id in set(event_targets + attr_targets):
                _add_rel(
                    ind_id,
                    target_id,
                    RelationType.INDICATES,
                    ProvenanceMethod.ALIAS_MATCH,
                    75,
                    "misp-event-tag",
                )

    return tuple(entities.values()), tuple(rels.values())
