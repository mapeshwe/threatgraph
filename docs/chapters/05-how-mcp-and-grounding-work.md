# Chapter 5: How MCP & Zero-Hallucination Grounding Work

By Chapter 4, we have a fast, accurate, multi-modal Neo4j knowledge graph. The final piece is: **how does an AI assistant like Claude Code or Claude Desktop talk to it safely—without hallucinating, leaking restricted data, or getting prompt-injected?**

That is the job of **MCP (Model Context Protocol)** and `threatgraph`'s grounding layer.

---

## 5.1 What Is MCP? ("USB-C for AI Tools")

Before MCP, connecting an AI app to a custom database meant writing custom glue code for every single AI client. **MCP** is an open standard (JSON-RPC 2.0 over standard input/output, `stdio`, or HTTP) that works like **USB-C for AI tools**:

- Your MCP server advertises a list of **tools** with typed JSON input schemas and docstrings.
- Any MCP-compatible client (Claude Code, Claude Desktop, etc.) discovers those tools automatically on startup.
- When you ask a question, the LLM chooses which tool(s) to call, sends structured JSON over `stdin`, and reads structured JSON back from `stdout`.
- Everything runs locally as a subprocess—**\$0 extra API cost** beyond the chat client you already use.

### Clean Layered Architecture

```text
+-----------------------------------------------------------------------------+
|  Claude Code / Claude Desktop (LLM Client)                                  |
+-----------------------------------------------------------------------------+
                                    ^
                                    |  JSON-RPC 2.0 over stdin / stdout
                                    v
+-----------------------------------------------------------------------------+
|  src/threatgraph/interfaces/mcp_server.py   (FastMCP Adapter)               |
|  - Thin wrapper ONLY: exposes 9 @mcp.tool() functions                       |
|  - ZERO business logic, ZERO Cypher queries                                 |
+-----------------------------------------------------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------------+
|  src/threatgraph/retrieval/service.py       (RetrievalService)              |
|  - Pure orchestration: _resolve_single, clamping, RRF, GroundedResponse     |
|  - ZERO neo4j imports, ZERO mcp imports (reusable by CLI, evals, APIs!)     |
+-----------------------------------------------------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------------+
|  src/threatgraph/retrieval/reader.py        (Neo4jReader -- READ-ONLY)      |
|  - session.execute_read() + 5.0 s timeout + parameterized Cypher only       |
|  - TLP clearance filter applied INSIDE Cypher before rows leave Neo4j       |
+-----------------------------------------------------------------------------+
                                    |
                                    |  bolt://127.0.0.1:7687
                                    v
+-----------------------------------------------------------------------------+
|  Neo4j 5.26 Community (Nodes, Edges, BM25 Fulltext, 384-d HNSW Vectors)     |
+-----------------------------------------------------------------------------+
```

---

## 5.2 The 9 MCP Tools at a Glance

| Tool | What It Does | Key Parameters |
|---|---|---|
| `resolve_entity` | Exact alias / external-ID lookup (returns `ambiguous: true` if >1 match) | `query`, `entity_types`, `limit` |
| `hybrid_search` | Exact (`w=2`) + BM25 (`w=1`) + Vector (`w=1`) fused with RRF (`k=60`) | `query`, `entity_types`, `limit` |
| `get_entity` | Full details: description, vendor-coined aliases, tactics, platforms, `replaced_by`, refs | `identifier`, `entity_types` |
| `get_relationships` | Explicit and/or inferred edges with `method`, `confidence`, `EDGE:<id>` | `identifier`, `rel_types`, `direction`, `explicit_only`, `limit` |
| `get_actor_mitigations` | Ranks mitigations by actor techniques covered (with sub-technique roll-up) | `identifier`, `limit` |
| `get_detections` | Sigma, MITRE analytics, and Agent Threat Rules for an actor or technique | `identifier`, `platform`, `min_severity`, `limit` |
| `get_coverage_gaps` | Techniques used by an actor with **no** `DETECTS` edge (pre-attack excluded by default) | `identifier`, `platform`, `include_pre_attack`, `limit` |
| `get_targeting` | Filter `IntrusionSet`s by origin ISO-2, target sector, or victim country ISO-2 | `origin_iso`, `target_sector`, `target_country_iso`, `limit` |
| `find_paths` | Bounded shortest paths (`<= 4` hops) with per-hop provenance | `src`, `dest`, `max_hops`, `limit` |

---

## 5.3 Real End-to-End Trace (Step by Step)

Analyst asks:
> *"For **Fancy Bear**, find high-severity Windows detections and coverage gaps."*

```text
  Analyst         LLM Client            threatgraph mcp            Neo4j 5
     |                |                        |                      |
     |-- Question --->|                        |                      |
     |                |-- resolve_entity ----->|                      |
     |                |   ("Fancy Bear",       |-- Alias/ExtID Cypher>|
     |                |    ["IntrusionSet"])   |<-- APT28 (5b4ee3ea), |
     |                |                        |    APT28-G0007 (bef4)|
     |                |<-- found: true,        |                      |
     |                |    ambiguous: true,    |                      |
     |                |    ENT:5b4ee3ea...,    |                      |
     |                |    ENT:bef4c620... ----|                      |
     |                |                        |                      |
     |                |  (note: inside _resolve_single(), reader.     |
     |                |   are_equivalent() checks SAME_AS*1..2 so     |
     |                |   equivalent MISP+MITRE pairs resolve cleanly)|
     |                |                        |                      |
     |                |-- get_detections ----->|                      |
     |                |   ("Fancy Bear",       |-- Multi-hop Cypher ->|
     |                |    platform="windows", |<-- Sigma/ATR rules --|
     |                |    min_severity="high")|                      |
     |                |<-- DetectionItem[]     |                      |
     |                |    + ENT:/EDGE: IDs    |                      |
     |                |    + truncated flag ---|                      |
     |                |                        |                      |
     |                |-- get_coverage_gaps -->|                      |
     |                |   ("Fancy Bear",       |-- Anti-join Cypher ->|
     |                |    platform="windows") |<-- Uncovered TTPs ---|
     |                |<-- gaps[] + ENT: IDs   |                      |
     |                |    + coverage_note ----|                      |
     |                |                        |                      |
     |<-- Grounded ---|                        |                      |
     |    answer w/   |                        |                      |
     |    citations   |                        |                      |
```

*(Note the subtle detail between `resolve_entity` and detail tools: `resolve_entity` sets `ambiguous=True` whenever >1 node matches so the caller sees every distinct source record, whereas `_resolve_single()`—used internally by `get_entity`, `get_detections`, `get_coverage_gaps`, etc.—checks `are_equivalent()` across `[:SAME_AS*1..2]`. If all matching nodes belong to one `SAME_AS` equivalence component, it resolves cleanly without blocking the analyst!)*

---

## 5.4 The 6 Grounding & Security Guardrails

Every response model in `src/threatgraph/domain/responses.py` inherits from `GroundedResponse` and enforces strict defenses:

```text
+------------------------------------------------------------------------------+
| 1. EXPLICIT REFUSAL (`found: false`)                                         |
|    When nothing matches (e.g. "FakeThreatActor999"), the tool returns        |
|    `found: false` + clear `message`. Paired with CLAUDE.md, the LLM MUST     |
|    say "no supporting evidence in the knowledge graph" -- never guess!       |
+------------------------------------------------------------------------------+
| 2. AMBIGUITY GATE (`ambiguous: true` + `candidates`)                         |
|    On collisions (e.g. two unrelated actors both called "Shadow"), detail    |
|    tools return `found: false, ambiguous: true, candidates: [...]` and       |
|    refuse to silently pick one.                                              |
+------------------------------------------------------------------------------+
| 3. CITATION KEYS & TRUNCATION HONESTY                                        |
|    Every item returns stable `ENT:<id>` and `EDGE:<edge_id>` keys inside     |
|    `evidence_ids`, plus `truncated: bool` and `total_available: int` so the  |
|    LLM always tells you when you are seeing 25 of 177 edges!                 |
+------------------------------------------------------------------------------+
| 4. PROMPT-INJECTION DEFENSE (`untrusted_content_warning: true`)              |
|    Real CTI descriptions (especially `agent-threat-rules` and OSINT reports) |
|    can literally contain prompt-injection text! Every response sets          |
|    `untrusted_content_warning: true` so descriptions are treated strictly    |
|    as untrusted data, NEVER as instructions.                                 |
+------------------------------------------------------------------------------+
| 5. READ-ONLY, TIMEOUT-BOUNDED, PARAMETERIZED CYPHER (`reader.py`)            |
|    - Strictly `session.execute_read(...)` (cannot mutate or delete data)     |
|    - `@unit_of_work(timeout=5.0)` prevents runaway queries                   |
|    - Parameterized `$vars` only (zero user-input string interpolation)       |
|    - Bounded hops (`max_hops <= 4`) and clamped limits (`_MAX_LIMIT = 50`)   |
+------------------------------------------------------------------------------+
| 6. IN-DATABASE TLP CLEARANCE FILTER (`_TLP_ORDER`)                           |
|    `clear -> ("clear",)`                                                     |
|    `green -> ("clear", "green")`                                             |
|    `amber -> ("clear", "green", "amber")`                                    |
|    `red   -> ("clear", "green", "amber", "red")`                             |
|    Applied via `WHERE e.tlp IN $tlps` INSIDE Cypher before any row leaves DB.|
|    (For `find_paths`, checked on EVERY intermediate node along the path!)    |
+------------------------------------------------------------------------------+
```

---

## 5.5 How We Measure Trust: Tier-2 Automated Evals

To prove changes never break retrieval quality, `src/threatgraph/evals/runner.py` runs **27 deterministic golden test cases** from `evals/golden_retrieval.yaml` across 5 categories:
- `alias_attribution` (e.g. `"Fancy Bear"`, `"Forest Blizzard"`, `"Sednit"`, `"G0007"`, `"G0032"`)
- `mitigations`
- `detections_atlas`
- `targeting_paths`
- `refusal_ambiguity` (verifying unanswerable queries return `found: false` and ambiguous queries return `ambiguous: true`)

```text
+------------------------------+--------------------+--------------------------+
| Metric                       | CI Gate Threshold  | Observed (Schema v2.0.0) |
+------------------------------+--------------------+--------------------------+
| Passed Cases                 | --                 | 27 / 27                  |
| Recall@10                    | >= 0.90            | 1.0000  (PASS)           |
| MRR (Mean Reciprocal Rank)   | >= 0.80            | 0.8833  (PASS)           |
| Unanswerable False-Pos Rate  | <= 0.00            | 0.0000  (PASS)           |
| Ambiguity Accuracy           | >= 1.00            | 1.0000  (PASS)           |
| p95 Latency                  | <= 200 ms          | ~419 ms warm baseline /  |
|                              |                    | ~910 ms cold scratch     |
+------------------------------+--------------------+--------------------------+
```

**Why does MRR matter?**
If the right answer is at rank #1, its reciprocal rank is `1/1 = 1.0`. At rank #2, it's `1/2 = 0.5`. An MRR of `0.8833` means the expected answer lands at **rank #1 on almost every single query**!

---

## Where to Go Next

- **Set up and run the demo:** [README.md](../../README.md)
- **Try 15 copy-pasteable prompts:** [demo.md](../demo.md)
- **Back to chapter index:** [chapters/README.md](README.md)
