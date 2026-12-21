"""CISA Known Exploited Vulnerabilities (KEV) adapter -> :Vulnerability + CVE stitching."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

import httpx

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

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def fetch_kev_json(url: str = CISA_KEV_URL, timeout: float = 30.0) -> dict[str, Any]:
    resp = httpx.get(url, timeout=timeout, follow_redirects=True)
    resp.raise_for_status()
    data: dict[str, Any] = resp.json()
    return data


def extract_cve_ids(text: str) -> set[str]:
    return {m.upper() for m in _CVE_RE.findall(text)}


def parse_kev_catalog(
    payload: dict[str, Any],
    *,
    cve_mentions: dict[str, list[tuple[str, EntityType]]] | None = None,
) -> tuple[tuple[Entity, ...], tuple[Relationship, ...]]:
    """Convert CISA KEV JSON into :Vulnerability entities and CVE-stitch relationships."""
    catalog_ver = str(payload.get("catalogVersion") or "unknown")
    entities: list[Entity] = []
    relationships: list[Relationship] = []
    mentions = cve_mentions or {}
    cisa_identity = build_opencti_identity(
        EntityType.ORGANIZATION, name="CISA", source_dataset="cisa-kev"
    )
    cisa_id = cisa_identity.standard_id
    cisa_emitted = False

    for item in payload.get("vulnerabilities", []):
        cve_id = str(item.get("cveID") or "").strip().upper()
        if not cve_id:
            continue
        if not cisa_emitted:
            entities.append(
                Entity(
                    id=cisa_id,
                    standard_id=cisa_id,
                    entity_type=EntityType.ORGANIZATION,
                    opencti_type=cisa_identity.opencti_type,
                    name="CISA",
                    source_dataset="cisa-kev",
                    source_file="known_exploited_vulnerabilities.json",
                    dataset_commit=catalog_ver,
                    content_hash=hashlib.sha256(b"CISA").hexdigest()[:16],
                )
            )
            cisa_emitted = True
        vuln_name = str(item.get("vulnerabilityName") or cve_id).strip()
        vendor = str(item.get("vendorProject") or "").strip()
        product = str(item.get("product") or "").strip()
        desc = str(item.get("shortDescription") or "").strip()
        notes = str(item.get("notes") or "").strip()
        ransomware_known = str(item.get("knownRansomwareCampaignUse") or "").lower() == "known"
        severity = "critical" if ransomware_known else "high"
        platform = " ".join(p for p in (vendor, product) if p)

        refs = tuple(
            ExternalReference(source_name="cisa-kev", external_id=cve_id, url=u.strip())
            for u in notes.split(";")
            if u.strip().startswith("http")
        )
        uid = f"vuln:{cve_id}"
        chash = hashlib.sha256(json.dumps(item, sort_keys=True).encode()).hexdigest()[:16]
        # OpenCTI keys vulnerabilities on `name`, which is the CVE id (vulnerability.ts).
        identity = build_opencti_identity(
            EntityType.VULNERABILITY, name=cve_id, source_dataset="cisa-kev"
        )

        entities.append(
            Entity(
                id=uid,
                standard_id=identity.standard_id,
                entity_type=EntityType.VULNERABILITY,
                opencti_type=identity.opencti_type,
                name=f"{cve_id}: {vuln_name}" if vuln_name != cve_id else cve_id,
                description=(
                    f"{desc} [Known ransomware use: "
                    f"{item.get('knownRansomwareCampaignUse', 'Unknown')}; "
                    f"added {item.get('dateAdded', '')}]"
                ).strip(),
                external_id=cve_id,
                source_dataset="cisa-kev",
                source_file="known_exploited_vulnerabilities.json",
                dataset_commit=catalog_ver,
                created_by="CISA",
                created_by_ref=cisa_id,
                aliases=(Alias(value=cve_id, normalized=normalize_name(cve_id)),),
                external_refs=refs,
                platforms=(platform,) if platform else (),
                severity=severity,
                content_hash=chash,
            )
        )

        # Stitch existing graph entities that mention this CVE ID.
        for src_id, src_type in mentions.get(cve_id, ()):
            if src_id == uid:
                continue
            rel_type = (
                RelationType.DETECTS
                if src_type is EntityType.DETECTION
                else RelationType.EXPLOITS
                if src_type is EntityType.MALWARE
                else RelationType.TARGETS
                if src_type in {EntityType.INTRUSION_SET, EntityType.TOOL}
                else RelationType.RELATED_TO
            )
            relationships.append(
                Relationship(
                    edge_id=make_edge_id(src_id, uid, rel_type, ProvenanceMethod.EXTERNAL_ID_MATCH),
                    rel_type=rel_type,
                    source_ref=src_id,
                    target_ref=uid,
                    source="threatgraph:cisa_kev",
                    source_file="known_exploited_vulnerabilities.json",
                    dataset_commit=catalog_ver,
                    method=ProvenanceMethod.EXTERNAL_ID_MATCH,
                    confidence=90,
                    inferred=True,
                    detail=f"cve_mention:{cve_id}",
                )
            )

    return tuple(entities), tuple(relationships)
