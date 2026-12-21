# Chapter 4: Where the Value Comes From — Search + Graph

If you put all this data into Neo4j, how do you actually **find** the right answer?

A common mistake is thinking *"just add vector search!"* or *"just add keyword search!"* Every single retrieval method has a massive blind spot. **`threatgraph`'s real value comes from stacking four complementary layers together:**

```text
+--------------------+------------------+------------------+------------------+
| Analyst Query      | Exact Alias      | Full-Text BM25   | Vector Cosine    |
+--------------------+------------------+------------------+------------------+
| "G0007"            | WINS (instant!)  | Weak             | BAD (opaque ID!) |
| "Forest Blizzard"  | WINS (alias!)    | Hits if in text  | Weak             |
| "comsvcs.dll"      | Misses           | WINS (exact tok) | Mediocre         |
| "stealing windows  | Misses           | Weak (word       | WINS (semantic   |
|  passwords memory" |                  |  mismatch!)      |  meaning!)       |
| "APT28 gaps with   | Needs Graph!     | Needs Graph!     | Needs Graph!     |
|  ZERO detections"  |                  |                  |                  |
+--------------------+------------------+------------------+------------------+
```

Let's unpack all four layers with plain-English intuition and the exact math from the codebase.

---

## 4.1 Channel 1: Exact Alias & External-ID Lookup (`weight = 2.0`)

**What it does (`reader.py` -> `find_by_alias_or_ext_id`):**
Unions two indexed lookups in a single Cypher `CALL ()` block:
1. Matches the normalized query against first-class `:Alias` nodes (`(:Alias {normalized: $norm})<-[:HAS_ALIAS]-(e:Entity)`).
2. Matches exact, uppercased, or lowercased `external_id` (`WHERE e.external_id IN $ext_cands`).

Then it filters by TLP clearance, `revoked` status, and optional `entity_types`, and sorts authoritative datasets first (`threat-actor` → `mitre-intrusion-set` → `name`).

**Why `weight = 2.0`?** When an analyst types `"G0007"`, `"T1003.001"`, `"CVE-2022-38028"`, or `"Forest Blizzard"`, an exact structured match is far more trustworthy than a fuzzy text or vector guess—so RRF gives this channel double weight!

---

## 4.2 Channel 2: Lucene Full-Text BM25 (`weight = 1.0`)

**What is BM25 in plain English?**
Think of a smart librarian scoring how well each document matches the exact words you typed, using three common-sense rules:
1. **Rare words matter more (IDF — Inverse Document Frequency):** The word `"windows"` appears in thousands of rules (low value); `"comsvcs.dll"` or `"Shtinkering"` appears in only a handful (huge value!).
2. **Diminishing returns (TF Saturation):** Seeing `"lsass"` 3 times in a description is much better than 1 time, but seeing it 50 times isn't 16× better—it prevents keyword stuffing.
3. **Length normalization:** A short, focused rule mentioning `"procdump"` beats a giant essay that mentions `"procdump"` once in passing.

In `threatgraph`, Neo4j's built-in Lucene index `entity_fulltext` indexes `[e.name, e.external_id, e.description]`. `hybrid_search` asks BM25 for `limit = max(bounded * 2, 20)` candidates so strong hits have room to be fused with other channels.

---

## 4.3 Channel 3: Semantic Vector Search (`weight = 1.0`)

**What is a vector embedding in plain English?**
Imagine plotting every concept in the world on a map. Instead of 2 coordinates `(latitude, longitude)`, a small neural network (**`sentence-transformers/all-MiniLM-L6-v2`**, ~80 MB, runs 100% locally on CPU, **\$0 API cost**) turns each entity into **384 numbers**—a point in a 384-dimensional meaning space.

Concepts that *mean* similar things land close together, **even when they share zero words**:
- Query: `"stealing passwords from Windows memory"`
- Entity: `"LSASS Memory (AttackPattern). Also known as: ... credential dumping ... sekurlsa ..."`
- Their vectors point in almost the same direction (**cosine similarity** close to `1.0`)!

```text
  384-d Meaning Space (simplified to 2D):

     ^
     |         * "stealing passwords from Windows memory" (query)
     |          \  small angle -> high cosine similarity!
     |           * LSASS Memory (T1003.001)
     |             * Mimikatz (S0002)
     |
     |                                    * Direct Prompt Injection (ATR)
     |                                      * LLM Jailbreak (ATLAS)
     +----------------------------------------------------------------->
```

### Smart Engineering Details in `embeddings.py` & `reader.py`:
- **What text gets embedded (`build_entity_text`):**
  `"{name} ({entity_type}). Also known as: {up to 15 aliases}. {description}"`
  Raw URLs and external reference JSON are intentionally *excluded* so noisy URL strings don't pollute semantic similarity!
- **Incremental caching (`compute_text_hash`):** Hashes `"{model_name}\n{text}"` (SHA-256, 16 hex chars). Re-running `threatgraph embed` skips unchanged entities and automatically re-embeds only new/edited entities (or everything if you swap models).
- **HNSW + Over-fetching for post-filters:** Neo4j stores vectors in an HNSW (Hierarchical Navigable Small World) approximate nearest-neighbor graph index (`entity_vector`). Because `tlp`, `revoked`, and `entity_type` filters run *after* the vector lookup, `vector_search()` over-fetches `k = max(limit * 3, 30)` candidates so filtering doesn't leave you short of `limit` results.

---

## 4.4 Reciprocal Rank Fusion (RRF, `k = 60`)

Now you have up to three ranked lists—and a math problem:
- Exact Alias returns `score = 1.0` (binary hit).
- Lucene BM25 returns unbounded scores like `14.7`, `9.2`, `3.1`.
- Vector Cosine returns numbers like `0.81`, `0.78`, `0.62`.

**You cannot simply add those raw scores together**—BM25's `14.7` would completely drown out Vector Cosine's `0.81`!

`src/threatgraph/retrieval/rrf.py` solves this elegantly with **Reciprocal Rank Fusion (RRF)**. It ignores incompatible raw scores and uses only each item's **1-based rank** inside each channel:

```text
  score(entity_id) = SUM over channels c of:  weight_c / (k + rank_c(entity_id))

  where:
    k = 60  (smoothing constant -- prevents rank #1 in one noisy channel from
             crushing a solid #2/#3 consensus hit across multiple channels)
    weight_exact_alias = 2.0
    weight_fulltext    = 1.0
    weight_vector      = 1.0
```

### Worked Example (Query: `"Fancy Bear"`)

```text
+---------------+-------------+-------------+-------------+--------------------+
| Candidate     | Exact Alias | BM25 Rank   | Vector Rank | RRF Fused Score    |
|               | (w = 2.0)   | (w = 1.0)   | (w = 1.0)   |                    |
+---------------+-------------+-------------+-------------+--------------------+
| APT28         | rank 1      | rank 2      | rank 1      | 2/61 + 1/62 + 1/61 |
| (MISP)        |  = 0.03279  |  = 0.01613  |  = 0.01639  | = 0.06531  (#1!)   |
+---------------+-------------+-------------+-------------+--------------------+
| APT28 - G0007 | rank 2      | rank 1      | rank 2      | 2/62 + 1/61 + 1/62 |
| (MITRE)       |  = 0.03226  |  = 0.01639  |  = 0.01613  | = 0.06478  (#2!)   |
+---------------+-------------+-------------+-------------+--------------------+
| Tsar Team     | not found   | rank 4      | rank 5      | 0    + 1/64 + 1/65 |
| (other ref)   |  = 0.00000  |  = 0.01563  |  = 0.01538  | = 0.03101  (#3)    |
+---------------+-------------+-------------+-------------+--------------------+
```

**Deterministic tie-breaking:** `rrf.py` breaks ties by `(-score, entity_id)` so retrieval rankings and CI benchmarks never flicker randomly between runs.

---

## 4.5 Layer 4: Graph Traversal (Where the Real Magic Happens)

Search (Exact + BM25 + Vector + RRF) solves **Step 1: landing on the right entry node**. The **actual SOC/CTI intelligence** comes from walking the edges in Neo4j (`src/threatgraph/retrieval/reader.py`):

### 1. Mitigation Ranking with Sub-Technique Roll-Up (`get_actor_mitigations`)
```text
  (APT28) -[:USES]-> (T1059.001 PowerShell) -[:SUBTECHNIQUE_OF*0..1]-> (T1059)
                                                                          ^
                                                                     [:MITIGATES]
                                                                          |
                                                          (M1038 Execution Prevention)
```
Even if a mitigation is attached to parent technique `T1059` instead of sub-technique `T1059.001`, `*0..1` rolls it up and ranks mitigations by `techniques_covered` (prioritizing MITRE Course of Action records).

### 2. Detection Lookup (`get_detections`)
Works whether you pass an **actor** (expands `(actor)-[:USES]->(t)<-[:DETECTS]-(d)`) OR a **technique** directly (checks `(d)-[:DETECTS]->(t)`). Filters by `logsource_product` (e.g. `"windows"`) and `min_severity` (`informational=0`, `low=1`, `medium=2`, `high=3`, `critical=4`).

### 3. Coverage Gap Analysis (`get_coverage_gaps`)
Answers the question **no vector DB can ever answer**—*what are we missing?*
```text
  MATCH (:Entity {id: $id})-[:USES]->(t:AttackPattern)
  WHERE NOT EXISTS { MATCH (:Detection)-[:DETECTS]->(t) }
```
Automatically excludes `pre-attack`, `reconnaissance`, and `resource-development` tactics unless `include_pre_attack=true`, because SOC teams rarely write SIEM rules for pre-compromise recon.

### 4. Fact vs. Inference Audit (`get_relationships`)
Toggle `explicit_only=true` (raw facts only) vs. `explicit_only=false` (facts + OpenCTI inferred edges). Results sort **explicit edges first**, then highest `confidence` descending—with every edge returning its `EDGE:<edge_id>`, `method`, `confidence`, `inferred`, `detail` (rule ID), and `source_file`.

### 5. Victimology Filtering (`get_targeting`)
Filters `:IntrusionSet` nodes using the property-extracted graph edges:
- `origin_iso` (`ORIGINATES_FROM -> :Location {iso}`)
- `target_sector` (`TARGETS -> :Sector` substring match)
- `target_country_iso` (`TARGETS -> :Location {iso}`)

### 6. Bounded Multi-Hop Evidence Paths (`find_paths`)
Uses `allShortestPaths((a)-[*1..{max_hops}]-(b))` (hard-capped at `max_hops <= 4`) and checks TLP clearance on *every single node along the path*, returning every node and `PathHop` (`edge_id`, `rel_type`, `method`, `confidence`, `inferred`).

---

**Next:** [**Chapter 5**](05-how-mcp-and-grounding-work.md) explains what **MCP** is, traces a live analyst question end-to-end across all layers, and details the **6 safety guardrails + automated evals** that prevent hallucinations.
