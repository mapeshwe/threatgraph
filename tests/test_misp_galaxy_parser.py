import json
from pathlib import Path
from typing import Any

import pytest

from threatgraph.domain.models import EntityType, ProvenanceMethod, RelationType
from threatgraph.ingestion.sources.misp_galaxy import (
    load_producers,
    parse_cluster_file,
    parse_misp_galaxy,
)


def _write_cluster(path: Path, payload: dict[str, Any]) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_parse_handles_revoked_aliases_attribution_and_self_loop(tmp_path: Path) -> None:
    producers_file = _write_cluster(
        tmp_path / "producer.json",
        {
            "type": "producer",
            "values": [{"uuid": "prod-ms", "value": "Microsoft"}],
        },
    )
    producers = load_producers(tmp_path)
    assert producers == {"prod-ms": "Microsoft"}
    assert producers_file.exists()

    ta_file = _write_cluster(
        tmp_path / "threat-actor.json",
        {
            "type": "threat-actor",
            "source": "MISP Project",
            "values": [
                {
                    "uuid": "apt28-uuid",
                    "value": "APT28",
                    "description": "Russian threat group.",
                    "revoked": True,
                    "meta": {
                        "synonyms": ["Forest Blizzard", "", "  "],
                        "name-attribution": ["Forest Blizzard:prod-ms"],
                        "refs": ["https://attack.mitre.org/groups/G0007"],
                    },
                    "related": [
                        {"dest-uuid": "apt28-uuid", "type": "similar"},  # self-loop
                        {
                            "dest-uuid": "g0007-uuid",
                            "type": "similar",
                            "tags": ['estimative-language:likelihood-probability="almost-certain"'],
                        },
                    ],
                }
            ],
        },
    )

    result = parse_cluster_file(ta_file, dataset_commit="ecbf77af", producers=producers)
    assert len(result.entities) == 1
    entity = result.entities[0]
    assert entity.entity_type is EntityType.INTRUSION_SET
    assert entity.revoked is True
    assert result.stats.revoked_count == 1
    assert result.stats.skipped_empty_aliases == 2
    assert result.stats.skipped_self_loops == 1

    fb = next(a for a in entity.aliases if a.normalized == "forest blizzard")
    assert fb.producer_uuid == "prod-ms"
    assert fb.producer_name == "Microsoft"

    assert len(result.relationships) == 1
    rel = result.relationships[0]
    assert rel.rel_type is RelationType.SAME_AS
    assert rel.method is ProvenanceMethod.EXPLICIT
    assert rel.confidence == 95


def test_parse_reverses_used_by_and_maps_kill_chain(tmp_path: Path) -> None:
    tool_file = _write_cluster(
        tmp_path / "tool.json",
        {
            "type": "tool",
            "values": [
                {
                    "uuid": "tool-1",
                    "value": "HOOKEDGE",
                    "related": [{"dest-uuid": "actor-1", "type": "used-by"}],
                }
            ],
        },
    )
    res_tool = parse_cluster_file(tool_file, dataset_commit="abc")
    rel = res_tool.relationships[0]
    assert rel.rel_type is RelationType.USES
    assert rel.source_ref == "actor-1"
    assert rel.target_ref == "tool-1"
    assert rel.detail == "used-by"

    ap_file = _write_cluster(
        tmp_path / "mitre-attack-pattern.json",
        {
            "type": "mitre-attack-pattern",
            "values": [
                {
                    "uuid": "t1059-001",
                    "value": "PowerShell - T1059.001",
                    "meta": {
                        "external_id": "T1059.001",
                        "kill_chain": ["attack-Windows:execution", "attack-Linux:execution"],
                        "mitre_platforms": ["Windows", "Linux"],
                    },
                }
            ],
        },
    )
    res_ap = parse_cluster_file(ap_file, dataset_commit="abc")
    ap = res_ap.entities[0]
    assert ap.external_id == "T1059.001"
    assert len(ap.kill_chain_phases) == 2
    assert ap.kill_chain_phases[0].kill_chain_name == "attack-Windows"
    assert ap.kill_chain_phases[0].phase_name == "execution"
    assert ap.platforms == ("Windows", "Linux")


def test_parse_maps_d3fend_sigma_and_declared_type_quirk(tmp_path: Path) -> None:
    d3_file = _write_cluster(
        tmp_path / "mitre-d3fend.json",
        {
            "type": "mitre-d3fend",
            "values": [
                {
                    "uuid": "d3-eal",
                    "value": "Executable Allowlisting",
                    "related": [{"dest-uuid": "t1059", "type": "blocks"}],
                }
            ],
        },
    )
    d3_res = parse_cluster_file(d3_file, dataset_commit="abc")
    assert d3_res.relationships[0].rel_type is RelationType.MITIGATES
    assert d3_res.relationships[0].detail == "blocks"

    sigma_file = _write_cluster(
        tmp_path / "sigma-rules.json",
        {
            "type": "sigma-rules",
            "values": [
                {
                    "uuid": "sig-1",
                    "value": "Suspicious PowerShell",
                    "meta": {
                        "level": "high",
                        "logsource.product": "windows",
                        "logsource.category": "process_creation",
                    },
                    "related": [{"dest-uuid": "t1059-001", "type": "related-to"}],
                }
            ],
        },
    )
    sig_res = parse_cluster_file(sigma_file, dataset_commit="abc")
    assert sig_res.entities[0].severity == "high"
    assert sig_res.entities[0].logsource_product == "windows"
    assert sig_res.relationships[0].rel_type is RelationType.DETECTS

    # File declares STIX custom type `x-mitre-detection-strategy` != filename stem.
    det_file = _write_cluster(
        tmp_path / "mitre-detection-strategy.json",
        {
            "type": "x-mitre-detection-strategy",
            "values": [{"uuid": "det-1", "value": "DET0516"}],
        },
    )
    det_res = parse_cluster_file(det_file, dataset_commit="abc")
    assert det_res.entities[0].entity_type is EntityType.DETECTION


def test_parse_misp_galaxy_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        parse_misp_galaxy(tmp_path, dataset_commit="abc", scope=("threat-actor",))


def test_parse_cluster_file_rejects_unknown_cluster_type(tmp_path: Path) -> None:
    unknown = _write_cluster(tmp_path / "firearms.json", {"type": "firearms", "values": []})
    with pytest.raises(ValueError, match="No EntityType mapping configured"):
        parse_cluster_file(unknown, dataset_commit="abc")


def test_parser_assigns_opencti_identity(tmp_path: Path) -> None:
    from threatgraph.domain.opencti import OpenCTIType, generate_standard_id

    _write_cluster(
        tmp_path / "mitre-attack-pattern.json",
        {
            "values": [
                {"uuid": "ap-1", "value": "Phishing - T1566", "meta": {"external_id": "T1566"}}
            ]
        },
    )
    _write_cluster(
        tmp_path / "mitre-intrusion-set.json",
        {
            "values": [
                {
                    "uuid": "g-1",
                    "value": "APT28 - G0007",
                    "meta": {"external_id": "G0007", "synonyms": ["Fancy Bear"]},
                }
            ]
        },
    )
    _write_cluster(tmp_path / "country.json", {"values": [{"uuid": "c-1", "value": "france"}]})
    ap = parse_cluster_file(tmp_path / "mitre-attack-pattern.json", "c").entities[0]
    grp = parse_cluster_file(tmp_path / "mitre-intrusion-set.json", "c").entities[0]
    ctry = parse_cluster_file(tmp_path / "country.json", "c").entities[0]
    assert ap.x_mitre_id == "T1566"
    assert ap.standard_id == generate_standard_id(
        OpenCTIType.ATTACK_PATTERN, name="x", x_mitre_id="T1566"
    )
    assert grp.name == "APT28 - G0007"  # display name untouched
    assert grp.standard_id == generate_standard_id(OpenCTIType.INTRUSION_SET, name="APT28")
    assert generate_standard_id(OpenCTIType.INTRUSION_SET, name="Fancy Bear") in grp.alias_ids
    assert ctry.opencti_type is OpenCTIType.COUNTRY
