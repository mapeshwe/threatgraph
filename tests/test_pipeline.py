import json
from pathlib import Path
from typing import Any

from threatgraph.domain.models import Entity, Relationship, ReviewItem
from threatgraph.ingestion.pipeline import run_misp_galaxy_pipeline
from threatgraph.storage.protocol import DatasetVersionRecord


class FakeGraphStore:
    """In-memory `GraphStore` proving Dependency Inversion and pipeline idempotency."""

    def __init__(self) -> None:
        self.schema_ensured = False
        self.entities: dict[str, Entity] = {}
        self.aliases: set[tuple[str, str]] = set()
        self.tactics: set[tuple[str, str]] = set()
        self.relationships: dict[str, Relationship] = {}
        self.review_items: dict[str, ReviewItem] = {}
        self.versions: list[DatasetVersionRecord] = []

    def ensure_schema(self) -> None:
        self.schema_ensured = True

    def upsert_entities(self, entities: tuple[Entity, ...]) -> tuple[int, int, int]:
        alias_count = 0
        tactic_count = 0
        for e in entities:
            self.entities[e.id] = e
            for a in e.aliases:
                self.aliases.add((e.id, a.normalized))
                alias_count += 1
            for p in e.kill_chain_phases:
                self.tactics.add((p.kill_chain_name, p.phase_name))
                tactic_count += 1
        return len(entities), alias_count, tactic_count

    def upsert_relationships(self, relationships: tuple[Relationship, ...]) -> tuple[int, int]:
        upserted = 0
        dangling = 0
        for r in relationships:
            if r.source_ref not in self.entities or r.target_ref not in self.entities:
                dangling += 1
                continue
            self.relationships[r.edge_id] = r
            upserted += 1
        return upserted, dangling

    def upsert_review_items(self, items: tuple[ReviewItem, ...]) -> int:
        for item in items:
            self.review_items[f"{item.source_id}:{item.reason}"] = item
        return len(items)

    def record_dataset_version(self, record: DatasetVersionRecord) -> None:
        self.versions.append(record)

    def count_graph(self) -> dict[str, int]:
        return {
            "entities": len(self.entities),
            "aliases": len(self.aliases),
            "tactics": len(self.tactics),
            "relationships": len(self.relationships),
            "review_items": len(self.review_items),
        }

    def close(self) -> None:
        pass


def _write(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload), encoding="utf-8")


def test_pipeline_end_to_end_and_idempotent(tmp_path: Path) -> None:
    _write(
        tmp_path / "country.json",
        {
            "type": "country",
            "values": [{"uuid": "c-ru", "value": "russian federation", "meta": {"ISO": "RU"}}],
        },
    )
    _write(
        tmp_path / "sector.json",
        {"type": "sector", "values": [{"uuid": "s-gov", "value": "Government"}]},
    )
    _write(
        tmp_path / "mitre-attack-pattern.json",
        {
            "type": "mitre-attack-pattern",
            "values": [
                {
                    "uuid": "t-1059",
                    "value": "Command and Scripting Interpreter - T1059",
                    "meta": {"external_id": "T1059", "kill_chain": ["attack-Windows:execution"]},
                },
                {
                    "uuid": "t-1059-001",
                    "value": "PowerShell - T1059.001",
                    "meta": {
                        "external_id": "T1059.001",
                        "kill_chain": ["attack-Windows:execution"],
                    },
                    "related": [{"dest-uuid": "t-1059", "type": "subtechnique-of"}],
                },
            ],
        },
    )
    _write(
        tmp_path / "mitre-intrusion-set.json",
        {
            "type": "mitre-intrusion-set",
            "values": [
                {
                    "uuid": "g-0007",
                    "value": "APT28 - G0007",
                    "meta": {"external_id": "G0007", "synonyms": ["Fancy Bear"]},
                    "related": [{"dest-uuid": "t-1059-001", "type": "uses"}],
                }
            ],
        },
    )
    _write(
        tmp_path / "threat-actor.json",
        {
            "type": "threat-actor",
            "values": [
                {
                    "uuid": "ta-apt28",
                    "value": "APT28",
                    "meta": {
                        "country": "RU",
                        "cfr-target-category": ["Government"],
                        "refs": ["https://attack.mitre.org/groups/G0007"],
                    },
                    "related": [{"dest-uuid": "missing-uuid", "type": "uses"}],
                }
            ],
        },
    )

    store = FakeGraphStore()
    scope = ("country", "sector", "mitre-attack-pattern", "mitre-intrusion-set", "threat-actor")

    r1 = run_misp_galaxy_pipeline(store, tmp_path, dataset_commit="ecbf77af", scope=scope)
    counts_after_first = store.count_graph()

    # Re-running the entire pipeline must produce the exact same graph counts (idempotent).
    run_misp_galaxy_pipeline(store, tmp_path, dataset_commit="ecbf77af", scope=scope)
    counts_after_second = store.count_graph()

    assert store.schema_ensured is True
    assert counts_after_first == counts_after_second
    assert counts_after_first["entities"] == 6
    assert counts_after_first["tactics"] == 1
    assert r1.load.relationships_skipped_dangling == 1
    # MISP "APT28" and MITRE "APT28 - G0007" share an OpenCTI standard_id (Tier 0 upsert).
    assert r1.resolution.standard_id_same_as == 1
    assert r1.resolution.property_origin_edges == 1
    assert r1.resolution.property_target_sector_edges == 1
    # Inferred edges must include parent_technique_use + tg_same_as_uses!
    assert r1.inference.by_rule["parent_technique_use"] >= 1
    assert r1.inference.by_rule["tg_same_as_uses"] >= 1
