"""Read-only retrieval boundary (`GraphReader` + `Embedder` Protocols) and `Neo4jReader`.

Security & safety guarantees on every query:
- Strictly `session.execute_read(...)` with a 5 s transaction timeout.
- Parameterised Cypher only — zero string interpolation of user input.
- Bounded hop counts (`max_hops <= 4`) and bounded row limits.
- Optional TLP clearance filter applied inside Cypher *before* data leaves the DB.
"""

from __future__ import annotations

import json
from typing import Any, Protocol

from neo4j import Driver, GraphDatabase, unit_of_work

from threatgraph.domain.models import normalize_name
from threatgraph.domain.responses import (
    AliasAttribution,
    DetectionItem,
    EdgeEvidence,
    EntitySummary,
    MitigationItem,
    PathEvidence,
    PathHop,
)

_QUERY_TIMEOUT_SECONDS = 5.0
_TLP_ORDER: dict[str, tuple[str, ...]] = {
    "clear": ("clear",),
    "green": ("clear", "green"),
    "amber": ("clear", "green", "amber"),
    "red": ("clear", "green", "amber", "red"),
}


class Embedder(Protocol):
    """Minimal embedding provider interface (local MiniLM, API, or fake in tests)."""

    def embed_query(self, text: str) -> list[float]: ...


class GraphReader(Protocol):
    """Read-only query interface consumed by `RetrievalService`."""

    def find_by_id(
        self, entity_id: str, *, tlp_clearance: str = "clear"
    ) -> EntitySummary | None: ...

    def are_equivalent(self, entity_ids: tuple[str, ...]) -> bool:
        """Return True if all entity_ids belong to one SAME_AS equivalence component."""
        ...

    def find_by_alias_or_ext_id(
        self,
        query: str,
        *,
        entity_types: tuple[str, ...] = (),
        include_revoked: bool = False,
        tlp_clearance: str = "clear",
        limit: int = 10,
    ) -> tuple[EntitySummary, ...]: ...

    def fulltext_search(
        self,
        query: str,
        *,
        entity_types: tuple[str, ...] = (),
        include_revoked: bool = False,
        tlp_clearance: str = "clear",
        limit: int = 20,
    ) -> tuple[EntitySummary, ...]: ...

    def vector_search(
        self,
        embedding: list[float],
        *,
        entity_types: tuple[str, ...] = (),
        include_revoked: bool = False,
        tlp_clearance: str = "clear",
        limit: int = 20,
    ) -> tuple[EntitySummary, ...]: ...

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
    ): ...

    def get_relationships(
        self,
        entity_id: str,
        *,
        rel_types: tuple[str, ...] = (),
        direction: str = "both",
        explicit_only: bool = False,
        tlp_clearance: str = "clear",
        limit: int = 25,
    ) -> tuple[tuple[EdgeEvidence, ...], int]: ...

    def get_actor_mitigations(
        self,
        entity_id: str,
        *,
        tlp_clearance: str = "clear",
        limit: int = 10,
    ) -> tuple[int, tuple[MitigationItem, ...]]: ...

    def get_detections(
        self,
        entity_id: str,
        *,
        platform: str | None = None,
        min_severity: str | None = None,
        tlp_clearance: str = "clear",
        limit: int = 20,
    ) -> tuple[tuple[DetectionItem, ...], int]: ...

    def get_coverage_gaps(
        self,
        entity_id: str,
        *,
        platform: str | None = None,
        include_pre_attack: bool = False,
        tlp_clearance: str = "clear",
        limit: int = 50,
    ) -> tuple[int, tuple[EntitySummary, ...]]: ...

    def get_targeting(
        self,
        *,
        origin_iso: str | None = None,
        target_sector: str | None = None,
        target_country_iso: str | None = None,
        tlp_clearance: str = "clear",
        limit: int = 25,
    ) -> tuple[tuple[EntitySummary, ...], int]: ...

    def find_paths(
        self,
        src_id: str,
        dest_id: str,
        *,
        max_hops: int = 4,
        tlp_clearance: str = "clear",
        limit: int = 5,
    ) -> tuple[PathEvidence, ...]: ...

    def close(self) -> None: ...


def _to_summary(node: Any, score: float | None = None) -> EntitySummary:
    desc = str(node.get("description") or "")
    return EntitySummary(
        id=str(node["id"]),
        standard_id=str(node.get("standard_id") or node["id"]),
        entity_type=str(node.get("entity_type") or "Entity"),
        name=str(node["name"]),
        external_id=node.get("external_id"),
        source_dataset=str(node.get("source_dataset") or ""),
        revoked=bool(node.get("revoked", False)),
        description_excerpt=desc[:300],
        score=round(float(score), 4) if score is not None else None,
    )


def _allowed_tlps(clearance: str) -> list[str]:
    return list(_TLP_ORDER.get(clearance.lower(), ("clear",)))


class Neo4jReader:
    """Read-only Neo4j 5 implementation of `GraphReader`."""

    def __init__(self, uri: str, user: str, password: str) -> None:
        self._driver: Driver = GraphDatabase.driver(uri, auth=(user, password))

    def close(self) -> None:
        self._driver.close()

    def _read(self, cypher: str, **params: Any) -> list[dict[str, Any]]:
        @unit_of_work(timeout=_QUERY_TIMEOUT_SECONDS)
        def _work(tx: Any) -> list[dict[str, Any]]:
            return [dict(r) for r in tx.run(cypher, **params)]

        with self._driver.session() as session:
            return session.execute_read(_work)

    def find_by_id(self, entity_id: str, *, tlp_clearance: str = "clear") -> EntitySummary | None:
        rows = self._read(
            "MATCH (e:Entity {id: $id}) WHERE e.tlp IN $tlps RETURN e LIMIT 1",
            id=entity_id,
            tlps=_allowed_tlps(tlp_clearance),
        )
        return _to_summary(rows[0]["e"]) if rows else None

    def are_equivalent(self, entity_ids: tuple[str, ...]) -> bool:
        """Check whether all candidate IDs connect via SAME_AS edges from the first candidate."""
        if len(entity_ids) <= 1:
            return True
        rows = self._read(
            "MATCH (seed:Entity {id: $seed}) "
            "OPTIONAL MATCH (seed)-[:SAME_AS*1..2]-(peer:Entity) "
            "WHERE peer.id IN $others "
            "RETURN count(DISTINCT peer) AS matched",
            seed=entity_ids[0],
            others=list(entity_ids[1:]),
        )
        matched = int(rows[0]["matched"]) if rows else 0
        return matched == len(entity_ids) - 1

    def find_by_alias_or_ext_id(
        self,
        query: str,
        *,
        entity_types: tuple[str, ...] = (),
        include_revoked: bool = False,
        tlp_clearance: str = "clear",
        limit: int = 10,
    ) -> tuple[EntitySummary, ...]:
        norm = normalize_name(query)
        raw = query.strip()
        rows = self._read(
            "CALL () { "
            "  MATCH (:Alias {normalized: $norm})<-[:HAS_ALIAS]-(e:Entity) RETURN e "
            "  UNION "
            "  MATCH (e:Entity) WHERE e.external_id IN $ext_cands RETURN e "
            "} "
            "WITH DISTINCT e "
            "WHERE e.tlp IN $tlps "
            "  AND ($inc_rev OR NOT e.revoked) "
            "  AND (size($etypes) = 0 OR e.entity_type IN $etypes) "
            "RETURN e "
            "ORDER BY e.source_dataset = 'threat-actor' DESC, "
            "         e.source_dataset = 'mitre-intrusion-set' DESC, e.name "
            "LIMIT $limit",
            norm=norm,
            ext_cands=list({raw, raw.upper(), raw.lower()}),
            etypes=list(entity_types),
            inc_rev=include_revoked,
            tlps=_allowed_tlps(tlp_clearance),
            limit=limit,
        )
        return tuple(_to_summary(r["e"], score=1.0) for r in rows)

    def fulltext_search(
        self,
        query: str,
        *,
        entity_types: tuple[str, ...] = (),
        include_revoked: bool = False,
        tlp_clearance: str = "clear",
        limit: int = 20,
    ) -> tuple[EntitySummary, ...]:
        rows = self._read(
            "CALL db.index.fulltext.queryNodes('entity_fulltext', $q) YIELD node AS e, score "
            "WHERE e.tlp IN $tlps "
            "  AND ($inc_rev OR NOT e.revoked) "
            "  AND (size($etypes) = 0 OR e.entity_type IN $etypes) "
            "RETURN e, score ORDER BY score DESC LIMIT $limit",
            q=query,
            etypes=list(entity_types),
            inc_rev=include_revoked,
            tlps=_allowed_tlps(tlp_clearance),
            limit=limit,
        )
        return tuple(_to_summary(r["e"], score=r["score"]) for r in rows)

    def vector_search(
        self,
        embedding: list[float],
        *,
        entity_types: tuple[str, ...] = (),
        include_revoked: bool = False,
        tlp_clearance: str = "clear",
        limit: int = 20,
    ) -> tuple[EntitySummary, ...]:
        # Fetch extra candidates so post-filtering by type/TLP/revoked still yields `limit`.
        rows = self._read(
            "CALL db.index.vector.queryNodes('entity_vector', $k, $emb) YIELD node AS e, score "
            "WHERE e.tlp IN $tlps "
            "  AND ($inc_rev OR NOT e.revoked) "
            "  AND (size($etypes) = 0 OR e.entity_type IN $etypes) "
            "RETURN e, score ORDER BY score DESC LIMIT $limit",
            k=max(limit * 3, 30),
            emb=embedding,
            etypes=list(entity_types),
            inc_rev=include_revoked,
            tlps=_allowed_tlps(tlp_clearance),
            limit=limit,
        )
        return tuple(_to_summary(r["e"], score=r["score"]) for r in rows)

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
        rows = self._read(
            "MATCH (e:Entity {id: $id}) WHERE e.tlp IN $tlps "
            "OPTIONAL MATCH (e)-[:HAS_ALIAS]->(a:Alias) "
            "OPTIONAL MATCH (a)-[:NAMED_BY]->(org:Entity) "
            "WITH e, collect(DISTINCT {v: a.value, by: org.name}) AS aliases "
            "OPTIONAL MATCH (e)-[:IN_TACTIC]->(t:Tactic) "
            "WITH e, aliases, collect(DISTINCT t.matrix + ':' + t.name) AS tactics "
            "OPTIONAL MATCH (e)-[:REVOKED_BY]->(new_e:Entity) "
            "RETURN e, aliases, tactics, collect(DISTINCT new_e.name) AS replaced_by",
            id=entity_id,
            tlps=_allowed_tlps(tlp_clearance),
        )
        if not rows:
            return None
        row = rows[0]
        node = row["e"]
        aliases = tuple(
            AliasAttribution(value=str(a["v"]), coined_by=a["by"])
            for a in row["aliases"]
            if a.get("v")
        )
        tactics = tuple(sorted(str(t) for t in row["tactics"] if t))
        platforms = tuple(str(p) for p in (node.get("platforms") or []))
        replaced_by = tuple(sorted(str(x) for x in row["replaced_by"] if x))
        raw_refs = json.loads(node.get("external_refs_json") or "[]")
        refs = tuple(str(r["url"]) for r in raw_refs if isinstance(r, dict) and r.get("url"))
        return (
            _to_summary(node),
            str(node.get("description") or ""),
            node.get("severity"),
            node.get("logsource_product"),
            node.get("logsource_category"),
            aliases,
            tactics,
            platforms,
            replaced_by,
            refs,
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
        dir_clause = (
            "startNode(r) = e"
            if direction == "out"
            else "endNode(r) = e"
            if direction == "in"
            else "true"
        )
        rows = self._read(
            f"MATCH (e:Entity {{id: $id}})-[r]-(other:Entity) "
            f"WHERE {dir_clause} "
            f"  AND other.tlp IN $tlps "
            f"  AND (size($rtypes) = 0 OR type(r) IN $rtypes) "
            f"  AND (NOT $explicit_only OR NOT coalesce(r.inferred, false)) "
            f"RETURN type(r) AS rtype, startNode(r) = e AS is_out, r, other "
            f"ORDER BY coalesce(r.inferred, false) ASC, coalesce(r.confidence, 0) DESC "
            f"LIMIT $limit",
            id=entity_id,
            tlps=_allowed_tlps(tlp_clearance),
            rtypes=[rt.upper() for rt in rel_types],
            explicit_only=explicit_only,
            limit=limit,
        )
        total_rows = self._read(
            f"MATCH (e:Entity {{id: $id}})-[r]-(other:Entity) "
            f"WHERE {dir_clause} "
            f"  AND other.tlp IN $tlps "
            f"  AND (size($rtypes) = 0 OR type(r) IN $rtypes) "
            f"  AND (NOT $explicit_only OR NOT coalesce(r.inferred, false)) "
            f"RETURN count(r) AS total",
            id=entity_id,
            tlps=_allowed_tlps(tlp_clearance),
            rtypes=[rt.upper() for rt in rel_types],
            explicit_only=explicit_only,
        )
        total = int(total_rows[0]["total"]) if total_rows else len(rows)
        items = tuple(
            EdgeEvidence(
                edge_id=str(row["r"]["edge_id"]),
                rel_type=str(row["rtype"]),
                direction="out" if row["is_out"] else "in",
                other=_to_summary(row["other"]),
                method=str(row["r"].get("method") or "explicit"),
                confidence=int(row["r"].get("confidence") or 0),
                inferred=bool(row["r"].get("inferred", False)),
                detail=row["r"].get("detail"),
                source_file=str(row["r"].get("source_file") or ""),
            )
            for row in rows
        )
        return items, total

    def get_actor_mitigations(
        self,
        entity_id: str,
        *,
        tlp_clearance: str = "clear",
        limit: int = 10,
    ) -> tuple[int, tuple[MitigationItem, ...]]:
        tlps = _allowed_tlps(tlp_clearance)
        count_rows = self._read(
            "MATCH (:Entity {id: $id})-[:USES]->(t:AttackPattern) "
            "WHERE t.tlp IN $tlps AND NOT t.revoked "
            "RETURN count(DISTINCT t) AS n",
            id=entity_id,
            tlps=tlps,
        )
        n_tech = int(count_rows[0]["n"]) if count_rows else 0
        if n_tech == 0:
            return 0, ()
        rows = self._read(
            "MATCH (a:Entity {id: $id})-[u:USES]->(t:AttackPattern) "
            "WHERE t.tlp IN $tlps AND NOT t.revoked "
            "MATCH (t)-[:SUBTECHNIQUE_OF*0..1]->(:AttackPattern)"
            "<-[mi:MITIGATES]-(m:Mitigation) "
            "WHERE m.tlp IN $tlps AND NOT m.revoked "
            "WITH m, collect(DISTINCT t.name) AS techs, "
            "     collect(DISTINCT mi.edge_id)[0..5] AS edge_ids "
            "RETURN m, size(techs) AS covered, techs[0..5] AS sample, edge_ids "
            "ORDER BY m.source_dataset = 'mitre-course-of-action' DESC, "
            "         covered DESC, m.name LIMIT $limit",
            id=entity_id,
            tlps=tlps,
            limit=limit,
        )
        items = tuple(
            MitigationItem(
                mitigation=_to_summary(r["m"]),
                techniques_covered=int(r["covered"]),
                example_techniques=tuple(str(x) for x in r["sample"]),
                evidence_ids=tuple(
                    [f"ENT:{r['m']['id']}"] + [f"EDGE:{eid}" for eid in r["edge_ids"]]
                ),
            )
            for r in rows
        )
        return n_tech, items

    def get_detections(
        self,
        entity_id: str,
        *,
        platform: str | None = None,
        min_severity: str | None = None,
        tlp_clearance: str = "clear",
        limit: int = 20,
    ) -> tuple[tuple[DetectionItem, ...], int]:
        sev_rank = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        min_rank = sev_rank.get((min_severity or "").lower(), -1)
        rows = self._read(
            "MATCH (e:Entity {id: $id}) "
            "OPTIONAL MATCH (e)-[:USES]->(used_t:AttackPattern) "
            "WITH e, CASE WHEN e:AttackPattern THEN [e] ELSE collect(DISTINCT used_t) END AS techs "
            "UNWIND techs AS t "
            "MATCH (d:Detection)-[det:DETECTS]->(t) "
            "WHERE d.tlp IN $tlps AND NOT d.revoked "
            "  AND ($platform IS NULL "
            "       OR toLower(coalesce(d.logsource_product, '')) = toLower($platform)) "
            "WITH d, collect(DISTINCT t.name) AS tnames, "
            "     collect(DISTINCT det.edge_id)[0..5] AS eids "
            "RETURN d, tnames, eids LIMIT 500",
            id=entity_id,
            tlps=_allowed_tlps(tlp_clearance),
            platform=platform,
        )
        filtered = [
            r
            for r in rows
            if min_rank < 0
            or sev_rank.get(str(r["d"].get("severity") or "").lower(), -1) >= min_rank
        ]
        filtered.sort(
            key=lambda r: (
                -sev_rank.get(str(r["d"].get("severity") or "").lower(), -1),
                -len(r["tnames"]),
                str(r["d"]["name"]),
            )
        )
        total = len(filtered)
        items = tuple(
            DetectionItem(
                detection=_to_summary(r["d"]),
                severity=r["d"].get("severity"),
                logsource_product=r["d"].get("logsource_product"),
                logsource_category=r["d"].get("logsource_category"),
                techniques_detected=tuple(str(x) for x in r["tnames"][:5]),
                evidence_ids=tuple([f"ENT:{r['d']['id']}"] + [f"EDGE:{e}" for e in r["eids"]]),
            )
            for r in filtered[:limit]
        )
        return items, total

    def get_coverage_gaps(
        self,
        entity_id: str,
        *,
        platform: str | None = None,
        include_pre_attack: bool = False,
        tlp_clearance: str = "clear",
        limit: int = 50,
    ) -> tuple[int, tuple[EntitySummary, ...]]:
        rows = self._read(
            "MATCH (:Entity {id: $id})-[:USES]->(t:AttackPattern) "
            "WHERE t.tlp IN $tlps AND NOT t.revoked "
            "  AND ($platform IS NULL "
            "       OR any(p IN coalesce(t.platforms, []) WHERE toLower(p) = toLower($platform))) "
            "  AND ($inc_pre OR NOT EXISTS { "
            "        MATCH (t)-[:IN_TACTIC]->(tac:Tactic) "
            "        WHERE tac.matrix STARTS WITH 'pre-attack' "
            "           OR tac.name IN ['reconnaissance', 'resource-development'] "
            "      }) "
            "WITH DISTINCT t ORDER BY t.name "
            "WITH collect(t) AS checked "
            "RETURN size(checked) AS total_checked, "
            "       [g IN checked WHERE NOT EXISTS { "
            "         MATCH (:Detection)-[:DETECTS]->(g) }][0..$limit] AS gaps",
            id=entity_id,
            tlps=_allowed_tlps(tlp_clearance),
            platform=platform,
            inc_pre=include_pre_attack,
            limit=limit,
        )
        if not rows:
            return 0, ()
        total_checked = int(rows[0]["total_checked"])
        gaps = tuple(_to_summary(g) for g in rows[0]["gaps"])
        return total_checked, gaps

    def get_targeting(
        self,
        *,
        origin_iso: str | None = None,
        target_sector: str | None = None,
        target_country_iso: str | None = None,
        tlp_clearance: str = "clear",
        limit: int = 25,
    ) -> tuple[tuple[EntitySummary, ...], int]:
        rows = self._read(
            "MATCH (a:IntrusionSet) "
            "WHERE a.tlp IN $tlps AND NOT a.revoked "
            "  AND ($origin IS NULL OR EXISTS { "
            "        MATCH (a)-[:ORIGINATES_FROM]->(:Location {iso: toUpper($origin)}) }) "
            "  AND ($sector IS NULL OR EXISTS { "
            "        MATCH (a)-[:TARGETS]->(s:Sector) "
            "        WHERE toLower(s.name) CONTAINS toLower($sector) }) "
            "  AND ($country IS NULL OR EXISTS { "
            "        MATCH (a)-[:TARGETS]->(:Location {iso: toUpper($country)}) }) "
            "WITH DISTINCT a ORDER BY a.name "
            "WITH collect(a) AS all_actors "
            "RETURN size(all_actors) AS total, all_actors[0..$limit] AS page",
            origin=origin_iso,
            sector=target_sector,
            country=target_country_iso,
            tlps=_allowed_tlps(tlp_clearance),
            limit=limit,
        )
        if not rows:
            return (), 0
        return tuple(_to_summary(a) for a in rows[0]["page"]), int(rows[0]["total"])

    def find_paths(
        self,
        src_id: str,
        dest_id: str,
        *,
        max_hops: int = 4,
        tlp_clearance: str = "clear",
        limit: int = 5,
    ) -> tuple[PathEvidence, ...]:
        bounded_hops = max(1, min(int(max_hops), 4))
        rows = self._read(
            f"MATCH (a:Entity {{id: $src}}), (b:Entity {{id: $dst}}) "
            f"MATCH p = allShortestPaths((a)-[*1..{bounded_hops}]-(b)) "
            f"WHERE all(n IN nodes(p) WHERE n:Entity AND n.tlp IN $tlps) "
            f"RETURN nodes(p) AS ns, relationships(p) AS rs LIMIT $limit",
            src=src_id,
            dst=dest_id,
            tlps=_allowed_tlps(tlp_clearance),
            limit=limit,
        )
        paths: list[PathEvidence] = []
        for row in rows:
            nodes = tuple(_to_summary(n) for n in row["ns"])
            hops = tuple(
                PathHop(
                    edge_id=str(rel["edge_id"]),
                    rel_type=str(rel.type),
                    from_name=str(rel.start_node["name"]),
                    to_name=str(rel.end_node["name"]),
                    method=str(rel.get("method") or "explicit"),
                    confidence=int(rel.get("confidence") or 0),
                    inferred=bool(rel.get("inferred", False)),
                )
                for rel in row["rs"]
            )
            paths.append(PathEvidence(nodes=nodes, hops=hops))
        return tuple(paths)
