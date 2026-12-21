"""Tier-2 automated retrieval evaluation harness (Recall@10, MRR, Refusal, Ambiguity, p95)."""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from threatgraph.domain.responses import (
    CoverageGapsResponse,
    DetectionsResponse,
    EntityDetailResponse,
    GroundedResponse,
    MitigationsResponse,
    PathsResponse,
    RelationshipsResponse,
    ResolveResponse,
    SearchResponse,
    TargetingResponse,
)
from threatgraph.retrieval.service import RetrievalService


@dataclass(frozen=True)
class EvalCase:
    case_id: str
    category: str
    tool: str
    args: dict[str, Any]
    expect_found: bool
    expect_ambiguous: bool = False
    expected_name_contains: tuple[str, ...] = ()


@dataclass(frozen=True)
class CaseResult:
    case_id: str
    category: str
    passed: bool
    latency_ms: float
    reciprocal_rank: float | None
    reason: str = ""


@dataclass(frozen=True)
class EvalSummary:
    total_cases: int
    passed_cases: int
    recall_at_10: float
    mrr: float
    unanswerable_false_positive_rate: float
    ambiguity_accuracy: float
    p95_latency_ms: float
    gate_passed: bool
    failures: tuple[CaseResult, ...]


def load_eval_cases(path: Path) -> tuple[EvalCase, ...]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    cases: list[EvalCase] = []
    for item in raw.get("cases", []):
        cases.append(
            EvalCase(
                case_id=str(item["id"]),
                category=str(item["category"]),
                tool=str(item["tool"]),
                args=dict(item.get("args") or {}),
                expect_found=bool(item["expect_found"]),
                expect_ambiguous=bool(item.get("expect_ambiguous", False)),
                expected_name_contains=tuple(
                    str(x) for x in item.get("expected_name_contains", [])
                ),
            )
        )
    return tuple(cases)


def _extract_names(resp: GroundedResponse) -> list[str]:
    if isinstance(resp, (ResolveResponse, SearchResponse)):
        return [r.name for r in resp.results]
    if isinstance(resp, EntityDetailResponse):
        return [resp.entity.name] if resp.entity else []
    if isinstance(resp, MitigationsResponse):
        return [m.mitigation.name for m in resp.mitigations]
    if isinstance(resp, DetectionsResponse):
        return [d.detection.name for d in resp.detections]
    if isinstance(resp, CoverageGapsResponse):
        return [g.name for g in resp.gaps]
    if isinstance(resp, TargetingResponse):
        return [a.name for a in resp.actors]
    if isinstance(resp, RelationshipsResponse):
        return [r.other.name for r in resp.relationships]
    if isinstance(resp, PathsResponse):
        return [n.name for p in resp.paths for n in p.nodes]
    return []


def _invoke_tool(svc: RetrievalService, tool: str, args: dict[str, Any]) -> GroundedResponse:
    if tool == "resolve_entity":
        return svc.resolve_entity(
            query=str(args["query"]),
            entity_types=tuple(args.get("entity_types", ())),
            limit=int(args.get("limit", 10)),
        )
    if tool == "hybrid_search":
        return svc.hybrid_search(
            query=str(args["query"]),
            entity_types=tuple(args.get("entity_types", ())),
            limit=int(args.get("limit", 10)),
        )
    if tool == "get_entity":
        return svc.get_entity(
            identifier=str(args["identifier"]),
            entity_types=tuple(args.get("entity_types", ())),
        )
    if tool == "get_relationships":
        return svc.get_relationships(
            identifier=str(args["identifier"]),
            rel_types=tuple(args.get("rel_types", ())),
            direction=str(args.get("direction", "both")),
            limit=int(args.get("limit", 25)),
        )
    if tool == "get_actor_mitigations":
        return svc.get_actor_mitigations(
            identifier=str(args["identifier"]),
            limit=int(args.get("limit", 10)),
        )
    if tool == "get_detections":
        return svc.get_detections(
            identifier=str(args["identifier"]),
            platform=args.get("platform"),
            min_severity=args.get("min_severity"),
            limit=int(args.get("limit", 20)),
        )
    if tool == "get_coverage_gaps":
        return svc.get_coverage_gaps(
            identifier=str(args["identifier"]),
            platform=args.get("platform"),
            include_pre_attack=bool(args.get("include_pre_attack", False)),
            limit=int(args.get("limit", 50)),
        )
    if tool == "get_targeting":
        return svc.get_targeting(
            origin_iso=args.get("origin_iso"),
            target_sector=args.get("target_sector"),
            target_country_iso=args.get("target_country_iso"),
            limit=int(args.get("limit", 25)),
        )
    if tool == "find_paths":
        return svc.find_paths(
            src=str(args["src"]),
            dest=str(args["dest"]),
            max_hops=int(args.get("max_hops", 4)),
        )
    raise ValueError(f"Unknown eval tool: '{tool}'")


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil(pct * len(ordered)) - 1))
    return round(ordered[idx], 2)


def run_eval(
    svc: RetrievalService,
    cases: tuple[EvalCase, ...],
    *,
    min_recall: float = 0.90,
    min_mrr: float = 0.80,
    max_unanswerable_fpr: float = 0.0,
    min_ambiguity_acc: float = 1.0,
    max_p95_ms: float = 200.0,
) -> EvalSummary:
    results: list[CaseResult] = []
    latencies: list[float] = []
    rr_scores: list[float] = []
    recall_hits = 0
    recall_total = 0
    unanswerable_total = 0
    unanswerable_fp = 0
    ambig_total = 0
    ambig_ok = 0

    for case in cases:
        t0 = time.perf_counter()
        resp = _invoke_tool(svc, case.tool, case.args)
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        latencies.append(latency_ms)

        passed = True
        reason = ""
        rr: float | None = None

        if not case.expect_found:
            unanswerable_total += 1
            if resp.found:
                passed = False
                unanswerable_fp += 1
                reason = "expected found=False but got found=True"
        elif case.expect_ambiguous:
            ambig_total += 1
            if resp.ambiguous:
                ambig_ok += 1
            else:
                passed = False
                reason = "expected ambiguous=True"
        else:
            if not resp.found:
                passed = False
                reason = f"expected found=True ({resp.message})"
            if case.expected_name_contains:
                recall_total += 1
                names = _extract_names(resp)
                best_rank: int | None = None
                all_hits = True
                for needle in case.expected_name_contains:
                    low = needle.lower()
                    rank = next(
                        (i + 1 for i, nm in enumerate(names[:10]) if low in nm.lower()),
                        None,
                    )
                    if rank is None:
                        all_hits = False
                    elif best_rank is None or rank < best_rank:
                        best_rank = rank
                if all_hits and resp.found:
                    recall_hits += 1
                else:
                    passed = False
                    reason = (
                        f"missing expected match from {case.expected_name_contains} in {names[:5]}"
                    )
                rr = (1.0 / best_rank) if best_rank is not None else 0.0
                rr_scores.append(rr)

        results.append(
            CaseResult(
                case_id=case.case_id,
                category=case.category,
                passed=passed,
                latency_ms=latency_ms,
                reciprocal_rank=rr,
                reason=reason,
            )
        )

    recall = round(recall_hits / recall_total, 4) if recall_total else 1.0
    mrr = round(sum(rr_scores) / len(rr_scores), 4) if rr_scores else 1.0
    fpr = round(unanswerable_fp / unanswerable_total, 4) if unanswerable_total else 0.0
    amb_acc = round(ambig_ok / ambig_total, 4) if ambig_total else 1.0
    p95 = _percentile(latencies, 0.95)

    gate_ok = (
        recall >= min_recall
        and mrr >= min_mrr
        and fpr <= max_unanswerable_fpr
        and amb_acc >= min_ambiguity_acc
        and p95 <= max_p95_ms
    )
    return EvalSummary(
        total_cases=len(results),
        passed_cases=sum(1 for r in results if r.passed),
        recall_at_10=recall,
        mrr=mrr,
        unanswerable_false_positive_rate=fpr,
        ambiguity_accuracy=amb_acc,
        p95_latency_ms=p95,
        gate_passed=gate_ok,
        failures=tuple(r for r in results if not r.passed),
    )
