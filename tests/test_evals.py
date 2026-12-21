from pathlib import Path

from test_retrieval import FakeGraphReader

from threatgraph.evals.runner import EvalCase, load_eval_cases, run_eval
from threatgraph.interfaces.mcp_server import create_mcp_server
from threatgraph.retrieval.service import RetrievalService


def test_golden_eval_yaml_loads_and_covers_all_categories() -> None:
    cases = load_eval_cases(Path("evals/golden_retrieval.yaml"))
    assert len(cases) >= 20
    categories = {c.category for c in cases}
    assert {
        "alias_attribution",
        "mitigations",
        "detections_atlas",
        "targeting_paths",
        "refusal_ambiguity",
    } <= categories


def test_eval_runner_scores_pass_and_gate() -> None:
    svc = RetrievalService(FakeGraphReader())
    cases = (
        EvalCase("c1", "alias", "resolve_entity", {"query": "Fancy Bear"}, True, False, ("APT28",)),
        EvalCase("c2", "refusal", "resolve_entity", {"query": "APT-9999"}, False),
        EvalCase("c3", "ambig", "resolve_entity", {"query": "Shadow"}, True, True),
    )
    summary = run_eval(svc, cases)
    assert summary.total_cases == 3
    assert summary.passed_cases == 3
    assert summary.recall_at_10 == 1.0
    assert summary.mrr == 1.0
    assert summary.unanswerable_false_positive_rate == 0.0
    assert summary.ambiguity_accuracy == 1.0
    assert summary.gate_passed is True


def test_mcp_server_registers_all_nine_tools() -> None:
    server = create_mcp_server(RetrievalService(FakeGraphReader()))
    # FastMCP exposes registered tool metadata via `_tool_manager`.
    names = set(server._tool_manager._tools.keys())
    assert names == {
        "resolve_entity",
        "hybrid_search",
        "get_entity",
        "get_relationships",
        "get_actor_mitigations",
        "get_detections",
        "get_coverage_gaps",
        "get_targeting",
        "find_paths",
    }
