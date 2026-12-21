"""CLI entrypoint for threatgraph: load, count, search, eval, mcp."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from threatgraph.config import Settings
from threatgraph.domain.stix_export import export_stix_bundle
from threatgraph.evals.runner import load_eval_cases, run_eval
from threatgraph.ingestion.pipeline import run_evidence_pipeline, run_misp_galaxy_pipeline
from threatgraph.ingestion.resolver import resolve_all
from threatgraph.ingestion.sources.misp_galaxy import DEFAULT_SCOPE, parse_misp_galaxy
from threatgraph.interfaces.mcp_server import run_stdio_server
from threatgraph.progress import log_done, log_step, print_summary_table
from threatgraph.retrieval.embeddings import run_embedding_pipeline, try_default_embedder
from threatgraph.retrieval.reader import Neo4jReader
from threatgraph.retrieval.service import RetrievalService
from threatgraph.storage.neo4j_store import Neo4jStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="threatgraph", description="Neo4j grounded CTI graph")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("load", help="Run idempotent parse -> resolve -> infer -> Neo4j load")
    p_ev = sub.add_parser("load-evidence", help="Ingest CISA KEV + CIRCL MISP OSINT evidence")
    p_ev.add_argument("--circl-limit", type=int, default=25)
    p_ev.add_argument("--no-kev", action="store_true")
    p_ev.add_argument("--no-circl", action="store_true")
    sub.add_parser("embed", help="Incrementally compute local 384-d embeddings in Neo4j")
    sub.add_parser("count", help="Print graph node/relationship counts")

    p_search = sub.add_parser("search", help="Run hybrid search")
    p_search.add_argument("query")
    p_search.add_argument("--limit", type=int, default=10)

    p_eval = sub.add_parser("eval", help="Run Tier-2 golden retrieval benchmark")
    p_eval.add_argument("--cases", type=Path, default=Path("evals/golden_retrieval.yaml"))

    p_export = sub.add_parser("export-stix", help="Export scoped misp-galaxy as STIX 2.1 bundle")
    p_export.add_argument("--out", type=Path, required=True)
    p_export.add_argument("--scope", nargs="*", default=list(DEFAULT_SCOPE))

    sub.add_parser("mcp", help="Run FastMCP stdio server")

    args = parser.parse_args(argv)

    if args.command == "mcp":
        run_stdio_server()
        return 0

    settings = Settings()  # type: ignore[call-arg]  # loaded from env / .env
    if args.command == "export-stix":
        parsed = parse_misp_galaxy(
            settings.misp_galaxy_path / "clusters",
            dataset_commit=settings.misp_galaxy_commit,
            scope=tuple(args.scope),
        )
        resolved = resolve_all(
            parsed.entities, parsed.relationships, settings.misp_galaxy_path / "clusters"
        )
        bundle = export_stix_bundle(parsed.entities, parsed.relationships + resolved.relationships)
        args.out.write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")
        log_done(f"Exported {len(bundle['objects'])} STIX 2.1 objects to {args.out}")
        return 0

    pwd = settings.neo4j_password.get_secret_value()

    if args.command == "load":
        store = Neo4jStore(settings.neo4j_uri, settings.neo4j_user, pwd)
        try:
            log_step(f"Loading misp-galaxy @ {settings.misp_galaxy_commit}...")
            report = run_misp_galaxy_pipeline(
                store=store,
                clusters_dir=settings.misp_galaxy_path / "clusters",
                dataset_commit=settings.misp_galaxy_commit,
            )
            print_summary_table(
                "misp-galaxy Load Summary",
                [
                    ("Entities upserted", report.load.entities_upserted),
                    ("Aliases upserted", report.load.aliases_upserted),
                    ("Tactics upserted", report.load.tactics_upserted),
                    ("Relationships upserted", report.load.relationships_upserted),
                    ("Inferred edges", report.inference.total_inferred),
                    ("Review items", report.load.review_items_upserted),
                    ("Dangling skipped", report.load.relationships_skipped_dangling),
                    ("Elapsed (s)", report.elapsed_seconds),
                ],
            )
            log_done("misp-galaxy load complete.")
            return 0
        finally:
            store.close()

    if args.command == "load-evidence":
        store = Neo4jStore(settings.neo4j_uri, settings.neo4j_user, pwd)
        try:
            log_step("Fetching & loading live evidence (KEV / CIRCL MISP)...")
            summary_ev = run_evidence_pipeline(
                store,
                include_kev=not args.no_kev,
                include_circl=not args.no_circl,
                circl_limit=args.circl_limit,
            )
            print_summary_table(
                "Evidence Load Summary",
                [
                    ("Entities upserted", summary_ev.entities_upserted),
                    ("Aliases upserted", summary_ev.aliases_upserted),
                    ("Relationships upserted", summary_ev.relationships_upserted),
                    ("Dangling skipped", summary_ev.relationships_skipped_dangling),
                ],
            )
            log_done("Evidence load complete.")
            return 0
        finally:
            store.close()

    if args.command == "embed":
        embedder = try_default_embedder()
        if embedder is None:
            print(
                "sentence-transformers is not installed. Run: uv sync --extra embeddings",
                file=sys.stderr,
            )
            return 1
        store = Neo4jStore(settings.neo4j_uri, settings.neo4j_user, pwd)
        try:
            log_step("Checking entities for incremental embedding...")
            store.ensure_schema()
            emb_report = run_embedding_pipeline(store, embedder)
            print_summary_table(
                "Embedding Summary",
                [
                    ("Model", emb_report.model_name),
                    ("Total entities", emb_report.total_entities),
                    ("Newly embedded", emb_report.embedded_count),
                    ("Skipped unchanged", emb_report.skipped_unchanged),
                    ("Elapsed (s)", emb_report.elapsed_seconds),
                ],
            )
            log_done("Embedding sync complete.")
            return 0
        finally:
            store.close()

    if args.command == "count":
        store = Neo4jStore(settings.neo4j_uri, settings.neo4j_user, pwd)
        try:
            print(json.dumps(store.count_graph(), indent=2))
            return 0
        finally:
            store.close()

    reader = Neo4jReader(settings.neo4j_uri, settings.neo4j_user, pwd)
    try:
        embedder = try_default_embedder()
        if embedder is not None and args.command == "eval":
            # Warm up local model before timing eval cases (PRD §7).
            embedder.embed_query("warmup")
        service = RetrievalService(reader, embedder=embedder)
        if args.command == "search":
            res = service.hybrid_search(args.query, limit=args.limit)
            print(json.dumps(res.model_dump(), indent=2))
            return 0

        if args.command == "eval":
            cases = load_eval_cases(args.cases)
            summary = run_eval(service, cases)
            print(
                json.dumps(
                    {
                        "total_cases": summary.total_cases,
                        "passed_cases": summary.passed_cases,
                        "recall_at_10": summary.recall_at_10,
                        "mrr": summary.mrr,
                        "unanswerable_fpr": summary.unanswerable_false_positive_rate,
                        "ambiguity_accuracy": summary.ambiguity_accuracy,
                        "p95_latency_ms": summary.p95_latency_ms,
                        "gate_passed": summary.gate_passed,
                        "failures": [f.__dict__ for f in summary.failures],
                    },
                    indent=2,
                )
            )
            return 0 if summary.gate_passed else 1
    finally:
        reader.close()

    return 1


if __name__ == "__main__":
    sys.exit(main())
