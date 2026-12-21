from threatgraph.domain.responses import (
    AliasAttribution,
    DetectionItem,
    EdgeEvidence,
    EntitySummary,
    MitigationItem,
    PathEvidence,
    PathHop,
)
from threatgraph.retrieval.rrf import RankedChannel, reciprocal_rank_fusion
from threatgraph.retrieval.service import RetrievalService


def _sum(uid: str, name: str, etype: str = "IntrusionSet", ext: str | None = None) -> EntitySummary:
    return EntitySummary(
        id=uid,
        standard_id=f"std--{uid}",
        entity_type=etype,
        name=name,
        external_id=ext,
        source_dataset="test",
    )


class FakeEmbedder:
    def embed_query(self, text: str) -> list[float]:
        return [0.1, 0.2, 0.3]


class FakeGraphReader:
    def __init__(self) -> None:
        self.apt28 = _sum("apt28", "APT28", "IntrusionSet", "G0007")
        self.zebrocy = _sum("zebrocy", "Zebrocy", "Malware", "S0251")
        self.m1038 = _sum("m1038", "Execution Prevention - M1038", "Mitigation", "M1038")
        self.sig1 = _sum("sig1", "Suspicious PowerShell", "Detection")
        self.t1583 = _sum("t1583", "Domains - T1583.001", "AttackPattern", "T1583.001")
        self.amb1 = _sum("amb1", "Shadow A", "IntrusionSet")
        self.amb2 = _sum("amb2", "Shadow B", "IntrusionSet")

    def find_by_id(self, entity_id: str, *, tlp_clearance: str = "clear") -> EntitySummary | None:
        return {
            "apt28": self.apt28,
            "zebrocy": self.zebrocy,
        }.get(entity_id)

    def are_equivalent(self, entity_ids: tuple[str, ...]) -> bool:
        return len(entity_ids) <= 1

    def find_by_alias_or_ext_id(
        self,
        query: str,
        *,
        entity_types: tuple[str, ...] = (),
        include_revoked: bool = False,
        tlp_clearance: str = "clear",
        limit: int = 10,
    ) -> tuple[EntitySummary, ...]:
        q = query.lower().strip()
        if q in {"apt28", "fancy bear", "g0007"}:
            return (self.apt28,)
        if q == "zebrocy":
            return (self.zebrocy,)
        if q == "shadow":
            return (self.amb1, self.amb2)
        return ()

    def fulltext_search(
        self,
        query: str,
        *,
        entity_types: tuple[str, ...] = (),
        include_revoked: bool = False,
        tlp_clearance: str = "clear",
        limit: int = 20,
    ) -> tuple[EntitySummary, ...]:
        return (self.zebrocy, self.apt28)

    def vector_search(
        self,
        embedding: list[float],
        *,
        entity_types: tuple[str, ...] = (),
        include_revoked: bool = False,
        tlp_clearance: str = "clear",
        limit: int = 20,
    ) -> tuple[EntitySummary, ...]:
        return (self.apt28,)

    def get_entity_details(
        self, entity_id: str, *, tlp_clearance: str = "clear"
    ) -> (
        tuple[
            EntitySummary,
            str,
            str | None,
            str | None,
            str | None,
            tuple[AliasAttribution, ...],
            tuple[str, ...],
            tuple[str, ...],
            tuple[str, ...],
            tuple[str, ...],
        ]
        | None
    ):
        if entity_id != "apt28":
            return None
        return (
            self.apt28,
            "Russian threat group.",
            None,
            None,
            None,
            (AliasAttribution(value="Forest Blizzard", coined_by="Microsoft"),),
            ("attack-Windows:execution",),
            ("Windows",),
            (),
            ("https://attack.mitre.org/groups/G0007",),
        )

    def get_relationships(
        self,
        entity_id: str,
        *,
        rel_types: tuple[str, ...] = (),
        direction: str = "both",
        explicit_only: bool = False,
        tlp_clearance: str = "clear",
        limit: int = 25,
    ) -> tuple[tuple[EdgeEvidence, ...], int]:
        edge = EdgeEvidence(
            edge_id="edge_1",
            rel_type="USES",
            direction="out",
            other=self.zebrocy,
            method="explicit",
            confidence=90,
            inferred=False,
            source_file="mitre-intrusion-set.json",
        )
        return (edge,), 10  # simulate truncation (1 shown of 10)

    def get_actor_mitigations(
        self, entity_id: str, *, tlp_clearance: str = "clear", limit: int = 10
    ) -> tuple[int, tuple[MitigationItem, ...]]:
        return 95, (
            MitigationItem(
                mitigation=self.m1038,
                techniques_covered=12,
                example_techniques=("PowerShell - T1059.001",),
                evidence_ids=("ENT:m1038", "EDGE:edge_mit"),
            ),
        )

    def get_detections(
        self,
        entity_id: str,
        *,
        platform: str | None = None,
        min_severity: str | None = None,
        tlp_clearance: str = "clear",
        limit: int = 20,
    ) -> tuple[tuple[DetectionItem, ...], int]:
        return (
            DetectionItem(
                detection=self.sig1,
                severity="high",
                logsource_product="windows",
                techniques_detected=("PowerShell - T1059.001",),
                evidence_ids=("ENT:sig1", "EDGE:edge_det"),
            ),
        ), 1

    def get_coverage_gaps(
        self,
        entity_id: str,
        *,
        platform: str | None = None,
        include_pre_attack: bool = False,
        tlp_clearance: str = "clear",
        limit: int = 50,
    ) -> tuple[int, tuple[EntitySummary, ...]]:
        return 40, (self.t1583,)

    def get_targeting(
        self,
        *,
        origin_iso: str | None = None,
        target_sector: str | None = None,
        target_country_iso: str | None = None,
        tlp_clearance: str = "clear",
        limit: int = 25,
    ) -> tuple[tuple[EntitySummary, ...], int]:
        if origin_iso == "RU":
            return (self.apt28,), 1
        return (), 0

    def find_paths(
        self,
        src_id: str,
        dest_id: str,
        *,
        max_hops: int = 4,
        tlp_clearance: str = "clear",
        limit: int = 5,
    ) -> tuple[PathEvidence, ...]:
        return (
            PathEvidence(
                nodes=(self.zebrocy, self.apt28),
                hops=(
                    PathHop(
                        edge_id="edge_path1",
                        rel_type="USES",
                        from_name="APT28",
                        to_name="Zebrocy",
                        method="explicit",
                        confidence=90,
                        inferred=False,
                    ),
                ),
            ),
        )

    def close(self) -> None:
        pass


def test_rrf_boosts_multi_channel_hits_and_dedupes() -> None:
    a = _sum("a", "A")
    b = _sum("b", "B")
    c = _sum("c", "C")
    fused = reciprocal_rank_fusion(
        (
            RankedChannel("exact", (a, a), weight=2.0),  # duplicate ignored
            RankedChannel("bm25", (b, a, c), weight=1.0),
            RankedChannel("vec", (a, c), weight=1.0),
        ),
        k=60,
        limit=3,
    )
    # c appears in 2 channels (bm25 + vec) so it outranks single-channel b.
    assert [x.id for x in fused] == ["a", "c", "b"]
    assert fused[0].score is not None and fused[0].score > (fused[1].score or 0.0)


def test_all_nine_grounded_tools() -> None:
    svc = RetrievalService(FakeGraphReader(), embedder=FakeEmbedder())

    # 1. resolve_entity (exact + ambiguous + missing)
    r_ok = svc.resolve_entity("Fancy Bear")
    assert r_ok.found is True and r_ok.ambiguous is False
    assert "ENT:apt28" in r_ok.evidence_ids
    r_amb = svc.resolve_entity("Shadow")
    assert r_amb.ambiguous is True and len(r_amb.candidates) == 2
    assert svc.resolve_entity("APT-9999").found is False

    # 2. hybrid_search
    s = svc.hybrid_search("Fancy Bear")
    assert s.found is True
    assert s.channels_used == ("exact_alias", "fulltext_bm25", "vector_cosine")
    assert s.results[0].id == "apt28"
    assert s.untrusted_content_warning is True

    # 3. get_entity
    d = svc.get_entity("APT28")
    assert d.found is True and d.aliases[0].coined_by == "Microsoft"
    assert d.evidence_ids == ("ENT:apt28",)

    # 4. get_relationships (checks truncation + evidence IDs)
    rels = svc.get_relationships("APT28")
    assert rels.found is True and rels.truncated is True and rels.total_available == 10
    assert "EDGE:edge_1" in rels.evidence_ids

    # 5. get_actor_mitigations
    mits = svc.get_actor_mitigations("APT28")
    assert mits.found is True and mits.techniques_used == 95
    assert "EDGE:edge_mit" in mits.evidence_ids
    assert mits.coverage_note is not None

    # 6. get_detections
    dets = svc.get_detections("APT28", platform="windows", min_severity="high")
    assert dets.found is True and dets.detections[0].severity == "high"
    assert "EDGE:edge_det" in dets.evidence_ids

    # 7. get_coverage_gaps
    gaps = svc.get_coverage_gaps("APT28")
    assert gaps.found is True and gaps.techniques_checked == 40
    assert gaps.gaps[0].external_id == "T1583.001"

    # 8. get_targeting
    tgt = svc.get_targeting(origin_iso="RU")
    assert tgt.found is True and tgt.actors[0].id == "apt28"
    assert svc.get_targeting(origin_iso="ZZ").found is False

    # 9. find_paths
    paths = svc.find_paths("Zebrocy", "APT28")
    assert paths.found is True and "EDGE:edge_path1" in paths.evidence_ids
