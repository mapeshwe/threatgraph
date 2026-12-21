"""OpenCTI identity layer — faithful port of OpenCTI's deterministic identifier algorithm.

Ported from OpenCTI Community Edition (Apache-2.0), release `OPENCTI_VERSION`:
- `opencti-platform/opencti-graphql/src/schema/identifier.js`
  (`stixBaseEntityContribution`, `stixBaseCyberObservableContribution`,
  `stixBaseRelationshipContribution`, `stixBaseSightingContribution`, `generateAliasesId`,
  `normalizeName`, static TLP marking ids)
- module registrations: `modules/indicator/indicator.ts` (`pattern`),
  `modules/vulnerability/vulnerability.ts`, `modules/organization/organization.ts`,
  `modules/dataComponent/dataComponent.ts`
- `schema/stixDomainObject.ts` (`STIX_DOMAIN_OBJECT_ALIASED`, `isStixObjectAliased`)

Parity with the official Python client (`pycti.<Entity>.generate_id`) and `stix2` SCO ids is
enforced by `tests/test_opencti_ids.py`.

This module is pure (no infrastructure imports) so it can live in the domain layer.
"""

from __future__ import annotations

import json
import math
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

OPENCTI_VERSION = "7.261215.0"
OPENCTI_COMMIT = "15b5151fc827751934a29a10a2c558e4be5daf03"

# OASIS STIX 2.1 namespace used by OpenCTI for every deterministic id (identifier.js).
OASIS_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")


class OpenCTIType(StrEnum):
    """OpenCTI internal `entity_type` names (subset used by threatgraph)."""

    INTRUSION_SET = "Intrusion-Set"
    CAMPAIGN = "Campaign"
    MALWARE = "Malware"
    TOOL = "Tool"
    ATTACK_PATTERN = "Attack-Pattern"
    COURSE_OF_ACTION = "Course-Of-Action"
    DATA_COMPONENT = "Data-Component"
    SECTOR = "Sector"
    ORGANIZATION = "Organization"
    SYSTEM = "System"
    COUNTRY = "Country"
    REGION = "Region"
    VULNERABILITY = "Vulnerability"
    REPORT = "Report"
    INDICATOR = "Indicator"
    INFRASTRUCTURE = "Infrastructure"
    # STIX Cyber Observables
    IPV4_ADDR = "IPv4-Addr"
    IPV6_ADDR = "IPv6-Addr"
    DOMAIN_NAME = "Domain-Name"
    URL = "Url"
    STIX_FILE = "StixFile"
    EMAIL_ADDR = "Email-Addr"


# OpenCTI entity_type -> STIX 2.1 `type` (id prefix).
STIX_TYPE: dict[OpenCTIType, str] = {
    OpenCTIType.INTRUSION_SET: "intrusion-set",
    OpenCTIType.CAMPAIGN: "campaign",
    OpenCTIType.MALWARE: "malware",
    OpenCTIType.TOOL: "tool",
    OpenCTIType.ATTACK_PATTERN: "attack-pattern",
    OpenCTIType.COURSE_OF_ACTION: "course-of-action",
    OpenCTIType.DATA_COMPONENT: "x-mitre-data-component",
    OpenCTIType.SECTOR: "identity",
    OpenCTIType.ORGANIZATION: "identity",
    OpenCTIType.SYSTEM: "identity",
    OpenCTIType.COUNTRY: "location",
    OpenCTIType.REGION: "location",
    OpenCTIType.VULNERABILITY: "vulnerability",
    OpenCTIType.REPORT: "report",
    OpenCTIType.INDICATOR: "indicator",
    OpenCTIType.INFRASTRUCTURE: "infrastructure",
    OpenCTIType.IPV4_ADDR: "ipv4-addr",
    OpenCTIType.IPV6_ADDR: "ipv6-addr",
    OpenCTIType.DOMAIN_NAME: "domain-name",
    OpenCTIType.URL: "url",
    OpenCTIType.STIX_FILE: "file",
    OpenCTIType.EMAIL_ADDR: "email-addr",
}

# pycti prefixes Data-Component ids with `data-component--` (opencti_data_component.py).
_ID_PREFIX_OVERRIDE: dict[OpenCTIType, str] = {OpenCTIType.DATA_COMPONENT: "data-component"}

IDENTITY_CLASS: dict[OpenCTIType, str] = {
    OpenCTIType.SECTOR: "class",
    OpenCTIType.ORGANIZATION: "organization",
    OpenCTIType.SYSTEM: "system",
}

LOCATION_TYPES = frozenset({OpenCTIType.COUNTRY, OpenCTIType.REGION})

OBSERVABLE_TYPES = frozenset(
    {
        OpenCTIType.IPV4_ADDR,
        OpenCTIType.IPV6_ADDR,
        OpenCTIType.DOMAIN_NAME,
        OpenCTIType.URL,
        OpenCTIType.STIX_FILE,
        OpenCTIType.EMAIL_ADDR,
    }
)

# schema/stixDomainObject.ts: STIX_DOMAIN_OBJECT_ALIASED + identities + locations.
ALIASED_TYPES = frozenset(
    {
        OpenCTIType.COURSE_OF_ACTION,
        OpenCTIType.ATTACK_PATTERN,
        OpenCTIType.CAMPAIGN,
        OpenCTIType.INFRASTRUCTURE,
        OpenCTIType.INTRUSION_SET,
        OpenCTIType.MALWARE,
        OpenCTIType.TOOL,
        *IDENTITY_CLASS,
        *LOCATION_TYPES,
    }
)

# Types keyed by `name` only.
_NAME_KEYED = frozenset(
    {
        OpenCTIType.INTRUSION_SET,
        OpenCTIType.CAMPAIGN,
        OpenCTIType.MALWARE,
        OpenCTIType.TOOL,
        OpenCTIType.VULNERABILITY,
        OpenCTIType.INFRASTRUCTURE,
        OpenCTIType.DATA_COMPONENT,
    }
)
_MITRE_KEYED = frozenset({OpenCTIType.ATTACK_PATTERN, OpenCTIType.COURSE_OF_ACTION})

# identifier.js static marking ids.
_TLP_MARKING_IDS: dict[str, str] = {
    "clear": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "white": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "green": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "amber": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "amber+strict": "marking-definition--826578e1-40ad-459f-bc73-ede076f81f37",
    "red": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}

# identifier.js `hashes` resolver: preferred single hash used for the id.
_HASH_PREFERENCE = ("MD5", "SHA-1", "SHA-256", "SHA-512", "SHA3-256", "SHA3-512", "SSDEEP")


def normalize_opencti_name(value: str) -> str:
    """identifier.js `normalizeName`: lowercase + trim (no internal whitespace collapsing)."""
    return (value or "").lower().strip()


def canonicalize(data: Mapping[str, object]) -> str:
    """RFC 8785 (JCS) canonical JSON for the flat/nested string payloads OpenCTI hashes.

    For string-only payloads with ASCII keys, JCS == sorted keys, no whitespace, and
    ES6 string escaping, which Python's `json.dumps(ensure_ascii=False)` matches.
    """
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _uuid5_id(prefix: str, data: Mapping[str, object]) -> str:
    return f"{prefix}--{uuid.uuid5(OASIS_NAMESPACE, canonicalize(data))}"


def _id_prefix(otype: OpenCTIType) -> str:
    return _ID_PREFIX_OVERRIDE.get(otype, STIX_TYPE[otype])


def _preferred_hash(hashes: Mapping[str, str]) -> dict[str, str]:
    upper = {k.upper(): v for k, v in hashes.items() if v}
    for algo in _HASH_PREFERENCE:
        if algo in upper:
            return {algo: upper[algo]}
    raise ValueError("StixFile id requires at least one supported hash")


def generate_standard_id(
    otype: OpenCTIType,
    *,
    name: str | None = None,
    x_mitre_id: str | None = None,
    published: str | None = None,
    pattern: str | None = None,
    value: str | None = None,
    hashes: Mapping[str, str] | None = None,
) -> str:
    """Compute the OpenCTI `standard_id` from the type's ID-contributing properties."""
    prefix = _id_prefix(otype)
    if otype in _NAME_KEYED:
        return _uuid5_id(prefix, {"name": normalize_opencti_name(_require(name, otype))})
    if otype in _MITRE_KEYED:
        mitre = normalize_opencti_name(x_mitre_id or "")
        if mitre:
            return _uuid5_id(prefix, {"x_mitre_id": mitre})
        return _uuid5_id(prefix, {"name": normalize_opencti_name(_require(name, otype))})
    if otype in IDENTITY_CLASS:
        return _uuid5_id(
            prefix,
            {
                "name": normalize_opencti_name(_require(name, otype)),
                "identity_class": IDENTITY_CLASS[otype],
            },
        )
    if otype in LOCATION_TYPES:
        return _uuid5_id(
            prefix,
            {
                "name": normalize_opencti_name(_require(name, otype)),
                "x_opencti_location_type": otype.value,
            },
        )
    if otype is OpenCTIType.REPORT:
        return _uuid5_id(
            prefix,
            {
                "name": normalize_opencti_name(_require(name, otype)),
                "published": _require(published, otype),
            },
        )
    if otype is OpenCTIType.INDICATOR:
        return _uuid5_id(prefix, {"pattern": _require(pattern, otype).strip()})
    if otype is OpenCTIType.STIX_FILE:
        if not hashes:
            raise ValueError("StixFile id requires hashes")
        return _uuid5_id(prefix, {"hashes": _preferred_hash(hashes)})
    if otype in OBSERVABLE_TYPES:
        return _uuid5_id(prefix, {"value": _require(value, otype)})
    raise ValueError(f"No OpenCTI id contribution registered for {otype}")


def generate_alias_ids(
    otype: OpenCTIType,
    aliases: Iterable[str],
    *,
    x_mitre_id: str | None = None,
) -> tuple[str, ...]:
    """identifier.js `generateAliasesId`: one standard id per alias, for aliased types only."""
    if otype not in ALIASED_TYPES:
        return ()
    seen: dict[str, None] = {}
    for raw in aliases:
        alias = (raw or "").strip()
        if not alias:
            continue
        seen[generate_standard_id(otype, name=alias, x_mitre_id=x_mitre_id)] = None
    return tuple(seen)


def generate_relationship_id(
    relationship_type: str,
    source_ref: str,
    target_ref: str,
    start_time: str | None = None,
    stop_time: str | None = None,
) -> str:
    """identifier.js `stixBaseRelationshipContribution` (endpoints = their standard ids)."""
    data: dict[str, object] = {
        "relationship_type": relationship_type,
        "source_ref": source_ref,
        "target_ref": target_ref,
    }
    if start_time is not None:
        data["start_time"] = start_time
        if stop_time is not None:
            data["stop_time"] = stop_time
    return _uuid5_id("relationship", data)


def generate_sighting_id(
    sighting_of_ref: str,
    where_sighted_refs: list[str],
    first_seen: str | None = None,
    last_seen: str | None = None,
) -> str:
    """identifier.js `stixBaseSightingContribution`."""
    data: dict[str, object] = {
        "type": "sighting",
        "sighting_of_ref": sighting_of_ref,
        "where_sighted_refs": list(where_sighted_refs),
    }
    if first_seen is not None:
        data["first_seen"] = first_seen
        if last_seen is not None:
            data["last_seen"] = last_seen
    return _uuid5_id("sighting", data)


def generate_kill_chain_phase_id(phase_name: str, kill_chain_name: str) -> str:
    return _uuid5_id(
        "kill-chain-phase", {"phase_name": phase_name, "kill_chain_name": kill_chain_name}
    )


def tlp_marking_id(level: str) -> str:
    """Static OpenCTI TLP marking-definition ids (identifier.js MARKING_TLP_*)."""
    key = level.strip().lower().removeprefix("tlp:")
    if key not in _TLP_MARKING_IDS:
        raise ValueError(f"Unknown TLP level: {level!r}")
    return _TLP_MARKING_IDS[key]


# Ported from OpenCTI `database/stix.ts` (`stixCoreRelationshipsMapping`).
ALLOWED_RELATIONSHIPS: dict[tuple[OpenCTIType | str, OpenCTIType | str], frozenset[str]] = {
    (OpenCTIType.ATTACK_PATTERN, OpenCTIType.ATTACK_PATTERN): frozenset(
        {"derived-from", "subtechnique-of"}
    ),
    (OpenCTIType.ATTACK_PATTERN, OpenCTIType.COUNTRY): frozenset({"targets"}),
    (OpenCTIType.ATTACK_PATTERN, OpenCTIType.MALWARE): frozenset({"delivers", "uses"}),
    (OpenCTIType.ATTACK_PATTERN, OpenCTIType.ORGANIZATION): frozenset({"targets"}),
    (OpenCTIType.ATTACK_PATTERN, OpenCTIType.REGION): frozenset({"targets"}),
    (OpenCTIType.ATTACK_PATTERN, OpenCTIType.SECTOR): frozenset({"targets"}),
    (OpenCTIType.ATTACK_PATTERN, OpenCTIType.SYSTEM): frozenset({"targets"}),
    (OpenCTIType.ATTACK_PATTERN, OpenCTIType.TOOL): frozenset({"uses"}),
    (OpenCTIType.ATTACK_PATTERN, OpenCTIType.VULNERABILITY): frozenset({"targets"}),
    (OpenCTIType.CAMPAIGN, OpenCTIType.ATTACK_PATTERN): frozenset({"uses"}),
    (OpenCTIType.CAMPAIGN, OpenCTIType.CAMPAIGN): frozenset({"derived-from"}),
    (OpenCTIType.CAMPAIGN, OpenCTIType.COUNTRY): frozenset({"originates-from", "targets"}),
    (OpenCTIType.CAMPAIGN, OpenCTIType.INFRASTRUCTURE): frozenset({"compromises", "uses"}),
    (OpenCTIType.CAMPAIGN, OpenCTIType.INTRUSION_SET): frozenset({"attributed-to"}),
    (OpenCTIType.CAMPAIGN, OpenCTIType.MALWARE): frozenset({"uses"}),
    (OpenCTIType.CAMPAIGN, OpenCTIType.ORGANIZATION): frozenset({"targets"}),
    (OpenCTIType.CAMPAIGN, OpenCTIType.REGION): frozenset({"originates-from", "targets"}),
    (OpenCTIType.CAMPAIGN, OpenCTIType.SECTOR): frozenset({"targets"}),
    (OpenCTIType.CAMPAIGN, OpenCTIType.SYSTEM): frozenset({"targets"}),
    (OpenCTIType.CAMPAIGN, OpenCTIType.TOOL): frozenset({"uses"}),
    (OpenCTIType.CAMPAIGN, OpenCTIType.VULNERABILITY): frozenset({"targets"}),
    (OpenCTIType.COUNTRY, OpenCTIType.COUNTRY): frozenset({"derived-from"}),
    (OpenCTIType.COUNTRY, OpenCTIType.REGION): frozenset({"located-at"}),
    (OpenCTIType.COURSE_OF_ACTION, OpenCTIType.ATTACK_PATTERN): frozenset({"mitigates"}),
    (OpenCTIType.COURSE_OF_ACTION, OpenCTIType.COURSE_OF_ACTION): frozenset({"derived-from"}),
    (OpenCTIType.COURSE_OF_ACTION, OpenCTIType.INDICATOR): frozenset({"investigates", "mitigates"}),
    (OpenCTIType.COURSE_OF_ACTION, OpenCTIType.MALWARE): frozenset({"mitigates", "remediates"}),
    (OpenCTIType.COURSE_OF_ACTION, OpenCTIType.TOOL): frozenset({"mitigates"}),
    (OpenCTIType.COURSE_OF_ACTION, OpenCTIType.VULNERABILITY): frozenset(
        {"mitigates", "remediates"}
    ),
    (OpenCTIType.INDICATOR, OpenCTIType.ATTACK_PATTERN): frozenset({"indicates"}),
    (OpenCTIType.INDICATOR, OpenCTIType.CAMPAIGN): frozenset({"indicates"}),
    (OpenCTIType.INDICATOR, OpenCTIType.INDICATOR): frozenset({"derived-from"}),
    (OpenCTIType.INDICATOR, OpenCTIType.INFRASTRUCTURE): frozenset({"indicates"}),
    (OpenCTIType.INDICATOR, OpenCTIType.INTRUSION_SET): frozenset({"indicates"}),
    (OpenCTIType.INDICATOR, OpenCTIType.MALWARE): frozenset({"indicates"}),
    (OpenCTIType.INDICATOR, "Stix-Cyber-Observable"): frozenset({"based-on"}),
    (OpenCTIType.INDICATOR, OpenCTIType.TOOL): frozenset({"indicates"}),
    (OpenCTIType.INDICATOR, OpenCTIType.VULNERABILITY): frozenset({"indicates"}),
    (OpenCTIType.INFRASTRUCTURE, OpenCTIType.ATTACK_PATTERN): frozenset({"detects"}),
    (OpenCTIType.INFRASTRUCTURE, OpenCTIType.COUNTRY): frozenset({"located-at"}),
    (OpenCTIType.INFRASTRUCTURE, OpenCTIType.INFRASTRUCTURE): frozenset(
        {"communicates-with", "consists-of", "controls", "derived-from", "supports", "uses"}
    ),
    (OpenCTIType.INFRASTRUCTURE, OpenCTIType.MALWARE): frozenset({"controls", "delivers", "hosts"}),
    (OpenCTIType.INFRASTRUCTURE, OpenCTIType.ORGANIZATION): frozenset({"obs_belongs-to"}),
    (OpenCTIType.INFRASTRUCTURE, OpenCTIType.REGION): frozenset({"located-at"}),
    (OpenCTIType.INFRASTRUCTURE, "Stix-Cyber-Observable"): frozenset({"consists-of"}),
    (OpenCTIType.INFRASTRUCTURE, OpenCTIType.TOOL): frozenset({"hosts"}),
    (OpenCTIType.INFRASTRUCTURE, OpenCTIType.VULNERABILITY): frozenset({"has"}),
    (OpenCTIType.INTRUSION_SET, OpenCTIType.ATTACK_PATTERN): frozenset({"uses"}),
    (OpenCTIType.INTRUSION_SET, OpenCTIType.CAMPAIGN): frozenset({"attributed-to"}),
    (OpenCTIType.INTRUSION_SET, OpenCTIType.COUNTRY): frozenset({"originates-from", "targets"}),
    (OpenCTIType.INTRUSION_SET, OpenCTIType.INFRASTRUCTURE): frozenset(
        {"compromises", "hosts", "owns", "uses"}
    ),
    (OpenCTIType.INTRUSION_SET, OpenCTIType.INTRUSION_SET): frozenset({"derived-from", "part-of"}),
    (OpenCTIType.INTRUSION_SET, OpenCTIType.MALWARE): frozenset({"uses"}),
    (OpenCTIType.INTRUSION_SET, OpenCTIType.ORGANIZATION): frozenset({"targets"}),
    (OpenCTIType.INTRUSION_SET, OpenCTIType.REGION): frozenset({"originates-from", "targets"}),
    (OpenCTIType.INTRUSION_SET, OpenCTIType.SECTOR): frozenset({"targets"}),
    (OpenCTIType.INTRUSION_SET, OpenCTIType.SYSTEM): frozenset({"targets"}),
    (OpenCTIType.INTRUSION_SET, OpenCTIType.TOOL): frozenset({"uses"}),
    (OpenCTIType.INTRUSION_SET, OpenCTIType.VULNERABILITY): frozenset({"targets"}),
    (OpenCTIType.MALWARE, OpenCTIType.ATTACK_PATTERN): frozenset({"uses"}),
    (OpenCTIType.MALWARE, OpenCTIType.COUNTRY): frozenset({"originates-from", "targets"}),
    (OpenCTIType.MALWARE, OpenCTIType.INFRASTRUCTURE): frozenset(
        {"beacons-to", "exfiltrates-to", "targets", "uses"}
    ),
    (OpenCTIType.MALWARE, OpenCTIType.INTRUSION_SET): frozenset({"authored-by"}),
    (OpenCTIType.MALWARE, OpenCTIType.MALWARE): frozenset(
        {"controls", "derived-from", "downloads", "drops", "uses", "variant-of"}
    ),
    (OpenCTIType.MALWARE, OpenCTIType.ORGANIZATION): frozenset({"targets"}),
    (OpenCTIType.MALWARE, OpenCTIType.REGION): frozenset({"originates-from", "targets"}),
    (OpenCTIType.MALWARE, OpenCTIType.SECTOR): frozenset({"targets"}),
    (OpenCTIType.MALWARE, OpenCTIType.SYSTEM): frozenset({"targets"}),
    (OpenCTIType.MALWARE, OpenCTIType.TOOL): frozenset({"downloads", "drops", "uses"}),
    (OpenCTIType.MALWARE, OpenCTIType.VULNERABILITY): frozenset({"exploits", "targets"}),
    (OpenCTIType.ORGANIZATION, OpenCTIType.INFRASTRUCTURE): frozenset({"owns"}),
    (OpenCTIType.ORGANIZATION, OpenCTIType.ORGANIZATION): frozenset({"derived-from", "part-of"}),
    (OpenCTIType.ORGANIZATION, OpenCTIType.VULNERABILITY): frozenset({"has"}),
    (OpenCTIType.REGION, OpenCTIType.REGION): frozenset({"derived-from", "located-at"}),
    (OpenCTIType.SECTOR, OpenCTIType.COUNTRY): frozenset({"located-at"}),
    (OpenCTIType.SECTOR, OpenCTIType.REGION): frozenset({"located-at"}),
    (OpenCTIType.SECTOR, OpenCTIType.SECTOR): frozenset({"derived-from", "part-of"}),
    (OpenCTIType.SYSTEM, OpenCTIType.COUNTRY): frozenset({"located-at"}),
    (OpenCTIType.SYSTEM, OpenCTIType.ORGANIZATION): frozenset({"obs_belongs-to"}),
    (OpenCTIType.SYSTEM, OpenCTIType.REGION): frozenset({"located-at"}),
    (OpenCTIType.SYSTEM, OpenCTIType.SYSTEM): frozenset({"derived-from"}),
    (OpenCTIType.SYSTEM, OpenCTIType.VULNERABILITY): frozenset({"has"}),
    (OpenCTIType.TOOL, OpenCTIType.ATTACK_PATTERN): frozenset({"uses"}),
    (OpenCTIType.TOOL, OpenCTIType.COUNTRY): frozenset({"targets"}),
    (OpenCTIType.TOOL, OpenCTIType.INFRASTRUCTURE): frozenset({"targets", "uses"}),
    (OpenCTIType.TOOL, OpenCTIType.MALWARE): frozenset({"delivers", "drops"}),
    (OpenCTIType.TOOL, OpenCTIType.ORGANIZATION): frozenset({"targets"}),
    (OpenCTIType.TOOL, OpenCTIType.REGION): frozenset({"targets"}),
    (OpenCTIType.TOOL, OpenCTIType.SECTOR): frozenset({"targets"}),
    (OpenCTIType.TOOL, OpenCTIType.SYSTEM): frozenset({"targets"}),
    (OpenCTIType.TOOL, OpenCTIType.TOOL): frozenset({"derived-from"}),
    (OpenCTIType.TOOL, OpenCTIType.VULNERABILITY): frozenset({"has", "targets"}),
    (OpenCTIType.VULNERABILITY, OpenCTIType.VULNERABILITY): frozenset({"derived-from"}),
}


def is_relationship_allowed(from_type: OpenCTIType, to_type: OpenCTIType, rel_type: str) -> bool:
    """Ported from OpenCTI `database/stix.ts` (`checkStixCoreRelationshipMapping`)."""
    norm = rel_type.strip().lower()
    if norm in {"related-to", "revoked-by"}:
        return True
    if to_type in OBSERVABLE_TYPES and norm in ALLOWED_RELATIONSHIPS.get(
        (from_type, "Stix-Cyber-Observable"), ()
    ):
        return True
    if from_type in OBSERVABLE_TYPES and norm in ALLOWED_RELATIONSHIPS.get(
        ("Stix-Cyber-Observable", to_type), ()
    ):
        return True
    return norm in ALLOWED_RELATIONSHIPS.get((from_type, to_type), ())


def stix_relationship_type(rel_type: object) -> str:
    """Convert a `RelationType` (e.g. `LOCATED_AT`) or enum value to OpenCTI's kebab-case."""
    raw = getattr(rel_type, "value", str(rel_type))
    if raw == "STIX_SIGHTING":
        return "stix-sighting-relationship"
    return raw.lower().replace("_", "-")


# ---------------------------------------------------------------------------
# Indicator Decay (ported from OpenCTI `modules/decayRule/decayRule-domain.ts`
# and `modules/indicator/indicator-domain.ts` + `indicator-utils.ts`).
# ---------------------------------------------------------------------------

DECAY_FACTOR = 3.0
INDICATOR_DEFAULT_SCORE = 50


@dataclass(frozen=True)
class DecayRuleConfig:
    name: str
    decay_lifetime: int
    decay_pound: float
    decay_points: tuple[int, ...]
    decay_revoke_score: int
    observable_types: frozenset[str] = frozenset()
    order: int = 1


BUILT_IN_DECAY_RULE_DOMAIN_NAME = DecayRuleConfig(
    name="Built-in domain name",
    decay_lifetime=300,
    decay_pound=0.7,
    decay_points=(80, 50),
    decay_revoke_score=20,
    observable_types=frozenset({OpenCTIType.DOMAIN_NAME.value}),
)

BUILT_IN_DECAY_RULE_IP_URL = DecayRuleConfig(
    name="Built-in IP and URL",
    decay_lifetime=47,
    decay_pound=0.55,
    decay_points=(80, 50),
    decay_revoke_score=20,
    observable_types=frozenset(
        {OpenCTIType.IPV4_ADDR.value, OpenCTIType.IPV6_ADDR.value, OpenCTIType.URL.value}
    ),
)

BUILT_IN_DECAY_RULE_FILE_ARTEFACT = DecayRuleConfig(
    name="Built-in files and artifact",
    decay_lifetime=460,
    decay_pound=0.3,
    decay_points=(80,),
    decay_revoke_score=20,
    observable_types=frozenset({OpenCTIType.STIX_FILE.value, "Artifact"}),
)

FALLBACK_DECAY_RULE = DecayRuleConfig(
    name="Built-in default",
    decay_lifetime=470,
    decay_pound=0.35,
    decay_points=(80, 50),
    decay_revoke_score=20,
    order=0,
)

BUILT_IN_DECAY_RULES: tuple[DecayRuleConfig, ...] = (
    BUILT_IN_DECAY_RULE_DOMAIN_NAME,
    BUILT_IN_DECAY_RULE_IP_URL,
    BUILT_IN_DECAY_RULE_FILE_ARTEFACT,
    FALLBACK_DECAY_RULE,
)


def select_decay_rule(main_observable_type: str | None) -> DecayRuleConfig:
    """Ported from `checkDecayRules` (`decayRule-domain.ts`)."""
    if main_observable_type:
        for rule in BUILT_IN_DECAY_RULES:
            if main_observable_type in rule.observable_types:
                return rule
    return FALLBACK_DECAY_RULE


def compute_score_from_expected_time(
    initial_score: int, days_from_start: float, rule: DecayRuleConfig
) -> float:
    """Ported from `computeScoreFromExpectedTime` (`decayRule-domain.ts`)."""
    if days_from_start > rule.decay_lifetime:
        return 0.0
    if days_from_start <= 0:
        return float(initial_score)
    return float(
        initial_score
        * (
            1.0
            - ((days_from_start / rule.decay_lifetime) ** (1.0 / (DECAY_FACTOR * rule.decay_pound)))
        )
    )


def compute_time_from_expected_score(
    initial_score: int, score: float, rule: DecayRuleConfig
) -> float:
    """Ported from `computeTimeFromExpectedScore` (`decayRule-domain.ts`)."""
    if initial_score == 0:
        return 0.0
    if score >= initial_score:
        return 0.0
    if score <= 0:
        return float(rule.decay_lifetime)
    return float(
        (math.e ** (math.log(1.0 - (score / initial_score)) * (DECAY_FACTOR * rule.decay_pound)))
        * rule.decay_lifetime
    )


@dataclass(frozen=True)
class IndicatorDecayResult:
    score: int
    valid_from: str
    valid_until: str
    revoked: bool
    rule_name: str


def compute_indicator_decay(
    valid_from_str: str | None,
    *,
    main_observable_type: str | None = None,
    initial_score: int = INDICATOR_DEFAULT_SCORE,
    reference_date: datetime | None = None,
) -> IndicatorDecayResult:
    """Compute OpenCTI indicator score, `valid_until`, and `revoked` status."""
    now = reference_date or datetime.now(UTC)
    if valid_from_str:
        try:
            vf = datetime.fromisoformat(valid_from_str.replace("Z", "+00:00"))
            if vf.tzinfo is None:
                vf = vf.replace(tzinfo=UTC)
        except ValueError:
            vf = now
    else:
        vf = now

    rule = select_decay_rule(main_observable_type)
    revoke_days = compute_time_from_expected_score(initial_score, rule.decay_revoke_score, rule)
    vu = vf + timedelta(days=max(revoke_days, 1.0 / 86400.0))
    elapsed_days = max(0.0, (now - vf).total_seconds() / 86400.0)
    raw_score = compute_score_from_expected_time(initial_score, elapsed_days, rule)
    score = max(0, min(100, round(raw_score)))
    revoked = now >= vu or score <= rule.decay_revoke_score
    return IndicatorDecayResult(
        score=score,
        valid_from=vf.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        valid_until=vu.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        revoked=revoked,
        rule_name=rule.name,
    )


# STIX 2.1 pattern object paths per observable type (main observable type of an indicator).
_PATTERN_PATH: dict[OpenCTIType, str] = {
    OpenCTIType.IPV4_ADDR: "ipv4-addr:value",
    OpenCTIType.IPV6_ADDR: "ipv6-addr:value",
    OpenCTIType.DOMAIN_NAME: "domain-name:value",
    OpenCTIType.URL: "url:value",
    OpenCTIType.EMAIL_ADDR: "email-addr:value",
}


def _escape_pattern_literal(value: str) -> str:
    # STIX 2.1 patterning: string literals are single-quoted; escape `\` and `'`.
    return value.replace("\\", "\\\\").replace("'", "\\'")


def build_stix_pattern(otype: OpenCTIType, value: str, hash_algo: str | None = None) -> str:
    """Build the single-comparison STIX pattern for an observable (indicator main type)."""
    literal = _escape_pattern_literal(value)
    if otype is OpenCTIType.STIX_FILE:
        if not hash_algo:
            raise ValueError("StixFile patterns require a hash algorithm")
        return f"[file:hashes.'{hash_algo.upper()}' = '{literal}']"
    if otype not in _PATTERN_PATH:
        raise ValueError(f"No STIX pattern path for {otype}")
    return f"[{_PATTERN_PATH[otype]} = '{literal}']"


def _require(value: str | None, otype: OpenCTIType) -> str:
    if value is None:
        raise ValueError(f"Missing ID-contributing property for {otype}")
    return value
