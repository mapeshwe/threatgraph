# `threatgraph` — The Complete Guide (Chapters)

Welcome! This series explains **`threatgraph`** from first principles—assuming **zero prior background** in cybersecurity threat intelligence, graph databases, vector search, or AI tool protocols (MCP). Every single diagram, number, formula, and behavior in these chapters is grounded directly in the `threatgraph` source code (Schema `v2.0.0`).

---

## The 30-Second Picture

```text
+==============================================================================+
|                        THE PROBLEM threatgraph SOLVES                        |
+==============================================================================+
|                                                                              |
|  Raw cyber threat data on the internet is:                                   |
|    - Scattered across dozens of feeds (MISP, MITRE, CISA, CIRCL, Sigma...)   |
|    - Full of duplicate names ("APT28" = "Fancy Bear" = "Forest Blizzard")    |
|    - Packed with dead/stale IOCs and messy JSON quirks                       |
|    - Impossible for a plain LLM to answer accurately without hallucinating   |
|                                                                              |
+------------------------------------------------------------------------------+
                                      |
                                      v
+==============================================================================+
|                       HOW threatgraph SOLVES IT                              |
+==============================================================================+

   [ Raw Feeds ]              [ Ingestion Engine ]             [ Neo4j 5 Graph ]
  +--------------+          +----------------------+         +------------------+
  | MISP Galaxy  |--------->| 1. Parse & Normalize |         | :Entity + STIX   |
  | (26 clusters)|          | 2. OpenCTI IDs (v5)  |-------->| :Alias / :Org    |
  +--------------+          | 3. 4-Tier SAME_AS    |         | :Tactic          |
  | CISA KEV     |--------->|    + ReviewItem      |         | :ReviewItem      |
  | (Live CVEs)  |          |    + Prop Extractor  |         | :DatasetVersion  |
  +--------------+          | 4. 20 Inference Rules|         | BM25 Fulltext    |
  | CIRCL MISP   |--------->| 5. Polynomial Decay  |         | 384-d HNSW Index |
  | (Live OSINT) |          | 6. Batched Upserts   |         +--------+---------+
  +--------------+          +----------------------+                  |
                                                                      |
                                                                      v
   [ Human Analyst ]                                         +------------------+
   Claude Code /                                             | Retrieval Layer  |
   Claude Desktop   <==== JSON-RPC (stdio) ====>  [ FastMCP ]| - Exact Alias    |
   "Show Windows            (MCP Protocol)          9 Read-   |   (w = 2.0)      |
    detections &            with ENT:/EDGE:         Only     | - Lucene BM25    |
    gaps for                citations &             Tools    |   (w = 1.0)      |
    Fancy Bear"             untrusted_content_               | - Vector Cosine  |
                            warning: true                    |   (w = 1.0)      |
                                                             | - RRF (k = 60)   |
                                                             | - Graph Cypher   |
                                                             +------------------+
```

---

## Chapters

| Chapter | Title | What You Will Learn |
|---|---|---|
| [**Chapter 1**](01-the-threat-intel-world.md) | **The Data Explained (From Zero)** | What CTI is, the Pyramid of Pain, STIX 2.1, OpenCTI, MISP Galaxy (all 26 clusters + real raw records & 7 JSON quirks), CISA KEV, and CIRCL MISP OSINT. |
| [**Chapter 2**](02-modeling-the-knowledge-graph.md) | **Modeling the Knowledge Graph** | Why graphs beat tables & plain RAG, Neo4j property graphs, dual labels, the 3-layer ontology, OpenCTI deterministic `standard_id` (UUIDv5), first-class `:Alias`/`:Tactic` nodes, `ALLOWED_RELATIONSHIPS`, and OpenCTI core vs. `threatgraph` extensions. |
| [**Chapter 3**](03-ingestion-resolution-and-inference.md) | **Ingestion, Resolution, Inference & Decay** | The end-to-end pipeline (`parse -> resolve -> infer -> load`), 4-tier reversible `SAME_AS` + `:ReviewItem` human queue, property-to-edge extraction, 17 OpenCTI + 3 `tg_*` inference rules (`explanation_ids`), polynomial IOC decay, Neo4j indexing, and STIX 2.1 export. |
| [**Chapter 4**](04-search-and-retrieval-value.md) | **Where the Value Comes From: Search + Graph** | Exact alias lookup vs. Lucene BM25 vs. 384-d Vector embeddings, Reciprocal Rank Fusion (RRF) with worked math, and why multi-hop graph traversal unlocks mitigations, detections, gaps, targeting, and evidence paths. |
| [**Chapter 5**](05-how-mcp-and-grounding-work.md) | **How MCP & Zero-Hallucination Grounding Work** | What MCP is, stdio JSON-RPC architecture, all 9 tools, a real step-by-step call trace, the 6 safety/security guardrails (refusal, ambiguity, citations, prompt-injection defense, read-only Cypher, TLP), and Tier-2 automated evals. |

---

## Quick Companion Links

- Setup & running the demo: [README.md](../../README.md)
- Copy-pasteable demo prompts: [demo.md](../demo.md)
- Concise technical reference: [data-modeling-and-ingestion.md](../data-modeling-and-ingestion.md)
