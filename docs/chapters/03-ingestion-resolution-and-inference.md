# Chapter 3: Ingestion, Resolution, Inference & Decay

Chapters 1 and 2 covered *what* the raw data is and *how* we model it. This chapter follows the data step by step as it moves through the **idempotent ingestion pipeline** (`src/threatgraph/ingestion/pipeline.py`, `SCHEMA_VERSION = "2.0.0"`), from messy JSON on disk/network into a clean, auditable, STIX-exportable Neo4j graph.

---

## 3.1 The End-to-End Pipeline

`pipeline.py` exposes two entrypoints—one for the static knowledge base (`misp-galaxy`) and one for live evidence (`CISA KEV` + `CIRCL MISP OSINT`):

```text
ENTRYPOINT A: run_misp_galaxy_pipeline()  (`uv run threatgraph load`)
----------------------------------------------------------------------
  26 Cluster JSONs
        |
        v
  [Stage 1: Parse]        parse_misp_galaxy()        (misp_galaxy.py)
        |                 - Cleans 7 quirks, computes OpenCTI standard_id &
        |                   alias_ids, emits ParseStats (zero silent drops)
        v
  [Stage 2: Resolve]      resolve_all()              (resolver.py)
        |                 - 4-tier reversible SAME_AS + :ReviewItem gate
        |                 - Property-to-edge extraction (meta.country, etc.)
        v
  [Stage 3: Infer]        run_inference_rules()      (rules.py)
        |                 - Fixed-point (max_iterations=3)
        |                 - 17 OpenCTI rules + 3 tg_* extensions
        v
  [Stage 4: Load]         Neo4jStore                 (neo4j_store.py)
                          - ensure_schema() + 1,000-row batched MERGEs
                          - :Entity, :Alias, :Tactic, edges, :ReviewItem
                          - Records :DatasetVersion (commit + schema 2.0.0)


ENTRYPOINT B: run_evidence_pipeline()  (`uv run threatgraph load-evidence`)
---------------------------------------------------------------------------
  CISA KEV JSON --------> parse_kev_catalog()  (cisa_kev.py)
                            - Scans existing Neo4j entities for CVE mentions
                            - Emits CISA :Org, :Vulnerability, stitched edges
                                   \
                                    +--> run_inference_rules() --> Neo4jStore
                                   /
  CIRCL MISP OSINT -----> fetch_circl_events() (skips existing :Report IDs)
                          parse_misp_event()   (circl_misp.py)
                            - Polynomial decay (x_opencti_score, valid_until)
                            - Emits Orgc :Org, :Report, :Indicator, :Observable
```

**Idempotent by design:** Running `load` or `load-evidence` twice produces the exact same graph counts—every node merges on `id`, every edge merges on `edge_id`, and CIRCL skips already-ingested report UUIDs.

---

## 3.2 Stage 2: Reversible Entity Resolution (`resolver.py`)

When `threat-actor.json` has `"APT28"` and `mitre-intrusion-set.json` has `"APT28 - G0007"`, many systems destructively overwrite/merge them into one row. **That destroys provenance**—if an automated match is ever wrong, you cannot undo it without wiping and rebuilding.

`threatgraph` keeps **both source records intact** and connects equivalents with a **reversible `SAME_AS` edge** carrying `method` and `confidence`:

```text
                       4-TIER ENTITY RESOLUTION TREE
                       -----------------------------
    Candidate source entity (e.g. threat-actor, microsoft-activity-group,
                             360net, tool, malpedia, ransomware, rat)
                                    |
                                    v
  +-------------------------------------------------------------------+
  | TIER 0: OpenCTI Upsert Identity  [method = STANDARD_ID_MATCH]     |
  |   Union-Find on (opencti_type, standard_id or alias_id)           |
  |   - Cluster <= 12 members AND <= 1 MITRE G####/S#### ID?          |
  |     YES --> Star of SAME_AS edges (confidence = 100)              |
  |             MITRE dataset chosen as representative!               |
  |     NO  --> HOLD FOR HUMAN: emit :ReviewItem (NEVER auto-merge!)  |
  +-------------------------------------------------------------------+
                                    | (if not already linked/held)
                                    v
  +-------------------------------------------------------------------+
  | TIER 1: Explicit Dataset Link    [method = EXPLICIT]              |
  |   Already declared in raw JSON (`type: "similar"`)                |
  |   Confidence from estimative-language tag (e.g. "likely" = 75)    |
  +-------------------------------------------------------------------+
                                    | (if not already linked)
                                    v
  +-------------------------------------------------------------------+
  | TIER 2: Unique MITRE External ID [method = EXTERNAL_ID_MATCH]     |
  |   Regex extracts G#### / S#### from name, external_id, aliases,   |
  |   and reference URLs:                                             |
  |     - Exactly 1 hit --> SAME_AS (confidence = 95)                 |
  |     - > 1 hits      --> :ReviewItem (ambiguous!)                  |
  +-------------------------------------------------------------------+
                                    | (if 0 hits)
                                    v
  +-------------------------------------------------------------------+
  | TIER 3: Type-Aware Alias Match   [method = ALIAS_MATCH]           |
  |   Normalized alias lookup ONLY within _COMPATIBLE_TYPES:          |
  |     IntrusionSet <--> IntrusionSet                                |
  |     Malware/Tool <--> Malware/Tool                                |
  |   (Prevents a tool named "Fancy Bear" from linking to APT28!)     |
  |     - Exactly 1 hit --> SAME_AS (confidence = 75)                 |
  |     - > 1 hits      --> :ReviewItem (ambiguous!)                  |
  +-------------------------------------------------------------------+
```

### Property-to-Edge Extraction (`extract_property_edges`)
`resolver.py` also turns flat metadata fields inside `threat-actor.json` into real queryable edges (`method = PROPERTY_EXTRACTION`, `confidence = 85`, `inferred = True`):
- `meta.country` (ISO-2, e.g. `"RU"`) → `ORIGINATES_FROM` → `:Location`
- `meta.cfr-target-category` & `meta.targeted-sector` → `TARGETS` → `:Sector`
- `meta.cfr-suspected-victims` → `TARGETS` → `:Location` (exact normalized country name match)

---

## 3.3 Stage 3: The OpenCTI Inference Engine (`rules.py`)

Suppose our graph knows three separate facts:
1. `Campaign X` `USES` `T1059.001` (PowerShell)
2. `T1059.001` `SUBTECHNIQUE_OF` `T1059` (Command and Scripting Interpreter)
3. `Campaign X` `ATTRIBUTED_TO` `APT28`

A human analyst immediately sees that **`APT28` uses both `T1059.001` and its parent `T1059`**. OpenCTI's inference engine computes those logical consequences automatically in a **fixed-point loop** (`max_iterations = 3`) so Rule A's output can trigger Rule B:

```text
  PASS 1 (rule: sighting_observable)
    (Indicator) --[BASED_ON (conf 95)]--> (Observable)
                                               |
                                       [STIX_SIGHTING (conf 80)]
                                               v
                                           (System)
    ==> INFERS: (Indicator) --[STIX_SIGHTING (conf 88)]--> (System)
                explanation_ids = (edge_based_on, edge_obs_sighting)

  PASS 2 (rule: indicate_sighted)
    (Indicator) --[INDICATES (conf 85)]--> (APT28)
         |
         +--[STIX_SIGHTING (conf 88)]--> (System)
    ==> INFERS: (APT28) --[TARGETS (conf 87)]--> (System)
                explanation_ids = (edge_indicates, edge_pass1_sighting)
```

### How Every Inferred Edge Is Scored & Audited
Ported directly from OpenCTI's `relationToRelationBuilder.ts`, `relationWithRelationBuilder.ts`, `database/utils.ts`, and `utils/format.js`:
- **Confidence (`computeAverage`):** Half-up rounding (matching JavaScript's `Math.round((c1 + c2) / 2)` via Python `Decimal.ROUND_HALF_UP`).
- **Timestamps (`computeRangeIntersection`):** If the two input edges' `[start_time, stop_time]` periods overlap, returns their intersection `[max(start), min(end)]`; if disjoint, returns their bounding span `[min(start), max(end)]`.
- **Auditability (`explanation_ids`):** Every derived edge stores `(r1.edge_id, r2.edge_id)`, `inferred = True`, `method = INFERRED`, and `detail = <rule_id>`.
- **Per-rule toggle (`enabled_rules`):** Pass `enabled_rules=frozenset({...})` to run only selected rules.

### All 20 Rules (17 OpenCTI Core + 3 `tg_*` Extensions)

| Rule ID | Origin | Pattern | Derived Edge |
|---|---|---|---|
| `attribution_use` | OpenCTI | `(A)-[USES]->(B)` ∧ `(A)-[ATTRIBUTED_TO]->(C)` | `(C)-[USES]->(B)` |
| `attribution_targets` | OpenCTI | `(A)-[TARGETS]->(B)` ∧ `(A)-[ATTRIBUTED_TO]->(C)` | `(C)-[TARGETS]->(B)` |
| `attribution_attribution` | OpenCTI | `(A)-[ATTRIBUTED_TO]->(B)` ∧ `(B)-[ATTRIBUTED_TO]->(C)` | `(A)-[ATTRIBUTED_TO]->(C)` |
| `attribution_origin` | OpenCTI | `(A)-[ATTRIBUTED_TO]->(B)` ∧ `(B)-[LOCATED_AT]->(C)` | `(A)-[ORIGINATES_FROM]->(C)` |
| `attribution_indicator_indicates` | OpenCTI | `(Ind)-[INDICATES]->(A)` ∧ `(A)-[ATTRIBUTED_TO]->(B)` | `(Ind)-[INDICATES]->(B)` |
| `parent_technique_use` | OpenCTI | `(A)-[USES]->(sub)` ∧ `(sub)-[SUBTECHNIQUE_OF]->(p)` | `(A)-[USES]->(p)` |
| `location_location` | OpenCTI | `(A)-[LOCATED_AT]->(B)` ∧ `(B)-[LOCATED_AT]->(C)` | `(A)-[LOCATED_AT]->(C)` |
| `location_targets` | OpenCTI | `(A)-[TARGETS]->(B)` ∧ `(B)-[LOCATED_AT]->(C)` | `(A)-[TARGETS]->(C)` |
| `part_part` | OpenCTI | `(A)-[PART_OF]->(B)` ∧ `(B)-[PART_OF]->(C)` | `(A)-[PART_OF]->(C)` |
| `part-of_targets` | OpenCTI | `(A)-[TARGETS]->(B)` ∧ `(B)-[PART_OF]->(C)` | `(A)-[TARGETS]->(C)` |
| `indicate_sighted` | OpenCTI | `(Ind)-[INDICATES]->(T)` ∧ `(Ind)-[STIX_SIGHTING]->(S)` | `(T)-[TARGETS]->(S)` |
| `sighting_indicator` | OpenCTI | `(Ind)-[STIX_SIGHTING]->(S)` ∧ `(Ind)-[BASED_ON]->(Obs)` | `(Obs)-[STIX_SIGHTING]->(S)` |
| `sighting_observable` | OpenCTI | `(Ind)-[BASED_ON]->(Obs)` ∧ `(Obs)-[STIX_SIGHTING]->(S)` | `(Ind)-[STIX_SIGHTING]->(S)` |
| `infrastructure_observable_related` | OpenCTI | `(A)-[USES]->(Infra)` ∧ `(Infra)-[CONSISTS_OF]->(Obs)` | `(Obs)-[RELATED_TO]->(A)` |
| `vulnerability_software_to_system` | OpenCTI | `(Sys)-[USES]->(SW)` ∧ `(SW)-[HAS]->(Vuln)` | `(Sys)-[HAS]->(Vuln)` |
| `vulnerability_software_to_infra` | OpenCTI | `(Infra)-[CONSISTS_OF]->(SW)` ∧ `(SW)-[HAS]->(Vuln)` | `(Infra)-[HAS]->(Vuln)` |
| `vulnerability_infra_to_organization` | OpenCTI | `(Org)-[OWNS]->(Infra)` ∧ `(Infra)-[HAS]->(Vuln)` | `(Org)-[HAS]->(Vuln)` |
| `tg_same_as_uses` | Extension | `(X)-[SAME_AS]-(Y)` ∧ `(Y)-[USES]->(T)` | `(X)-[USES]->(T)` |
| `tg_same_as_targets` | Extension | `(X)-[SAME_AS]-(Y)` ∧ `(Y)-[TARGETS]->(T)` | `(X)-[TARGETS]->(T)` |
| `tg_infra_obs_threat_related` | Extension | `(Infra)-[COMMUNICATES_WITH\|HOSTS]->(Obs)` ∧ `(Ind)-[BASED_ON]->(Obs)` ∧ `(Ind)-[INDICATES]->(T)` | `(Infra)-[RELATED_TO]->(T)` |

**Real numbers from a clean `misp-galaxy` load (Schema `v2.0.0`, scratch Neo4j):**
- **19,671** entities · **22,682** unique `:Alias` nodes · **293** `:Tactic` nodes
- **116,993** relationships (of which **72,690** are inferred edges!)
- **50** `:ReviewItem` nodes held safely for human inspection

---

## 3.4 Polynomial Indicator Decay (`opencti.py`)

Attackers burn IP addresses in weeks, domains in months, and keep malware files around for a year or more. Blocking a 2-year-old IP address just creates false positives.

`src/threatgraph/domain/opencti.py` ports OpenCTI's exact polynomial decay formula (`modules/decayRule/decayRule-domain.ts`):

```text
  DECAY_FACTOR = 3.0       INDICATOR_DEFAULT_SCORE = 50       revoke_score = 20

  score(t) = initial_score * ( 1 - (t / decay_lifetime) ^ (1 / (3.0 * decay_pound)) )

  Inverse (solves for exact `valid_until` when score hits `revoke_score = 20`):
  days(s)  = exp( ln(1 - s / initial_score) * (3.0 * decay_pound) ) * decay_lifetime

  Auto-revocation: revoked = (now >= valid_until) OR (score <= 20)
```

| Built-in Rule | Applies To (`x_opencti_main_observable_type`) | `decay_lifetime` | `decay_pound` | `decay_points` | `revoke_score` |
|---|---|---|---|---|---|
| **IP and URL** | `IPv4-Addr`, `IPv6-Addr`, `Url` | **47 days** | `0.55` | `(80, 50)` | `20` |
| **Domain name** | `Domain-Name` | **300 days** | `0.70` | `(80, 50)` | `20` |
| **Files and artifact** | `StixFile`, `Artifact` | **460 days** | `0.30` | `(80,)` | `20` |
| **Default fallback** | Everything else | **470 days** | `0.35` | `(80, 50)` | `20` |

Here is what those decay curves look like over time (starting from `initial_score = 100` for visual clarity):

```text
  Score
  100 |*                                        Legend:
   80 | .  +      #                             * = IP / URL (47d lifetime)
   60 |  .   +       #                          + = Domain   (300d lifetime)
   40 |   .    +        #                       # = File     (460d lifetime)
   20 |----*------+--------#----  <-- revoke_score = 20 (auto-revoked below!)
    0 +----+------+--------+----> Days
      0   47     300      460
```

---

## 3.5 Stage 4: Neo4j Schema, Indexes & STIX 2.1 Export

When `Neo4jStore.ensure_schema()` runs (`src/threatgraph/storage/neo4j_store.py`), it configures one unified Neo4j 5 database with:

- **5 uniqueness constraints:** `entity_id`, `alias_id`, `tactic_id`, `review_item_id`, `dataset_ver_id`
- **8 range indexes:** `standard_id`, `opencti_type`, `external_id`, `revoked`, `source_dataset`, `tlp`, `alias_norm`, `location_iso`
- **2 Lucene BM25 full-text indexes:** `entity_fulltext` (`name`, `external_id`, `description`) and `alias_fulltext` (`a.value`)
- **1 HNSW cosine vector index:** `entity_vector` (384 dimensions, cosine similarity)
- **Batched idempotent writes:** `_BATCH_SIZE = 1000` rows per Cypher `UNWIND` batch; dangling targets are counted (never crashing or silently vanishing).

### STIX 2.1 Export (`stix_export.py` & `threatgraph export-stix`)
`src/threatgraph/domain/stix_export.py` exports OpenCTI-aligned entities and relationships back out as a valid STIX 2.1 `bundle`:
- `Report` `OBJECT` edges become `report.object_refs`.
- `STIX_SIGHTING` edges become STIX `sighting` objects (with `sighting_of_ref`, `where_sighted_refs`, `count`, `first_seen`, `last_seen`).
- Date-only timestamps normalize to `YYYY-MM-DDT00:00:00.000Z`, and illegal URI characters (like `|` or extra `#` in reference URLs) are percent-encoded.
- Custom provenance rides safely in `x_threatgraph_*` properties (`x_threatgraph_inferred`, `x_threatgraph_explanation_ids`, `x_threatgraph_method`, etc.).
- Verified with `stix2-validator`: **3,439** exported `misp-galaxy` objects passed with **0 errors**.

---

**Next:** [**Chapter 4**](04-search-and-retrieval-value.md) explains why combining **Exact Alias + BM25 Full-Text + 384-d Vectors + RRF + Graph Traversal** produces far better answers than any single method alone.
