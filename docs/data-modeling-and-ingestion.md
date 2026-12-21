# Data Modelling & Ingestion Guide (`threatgraph`)

This document explains **what raw CTI data `threatgraph` ingests**, **how it is modelled using STIX 2.1 / OpenCTI principles**, and **how the end-to-end ingestion pipeline works in code**.

---

## 1. The Big Picture

`threatgraph` turns messy, multi-source threat intelligence feeds into a **grounded, auditable Neo4j knowledge graph**. Every entity and relationship is validated through immutable Pydantic domain models, enriched with deterministic IDs and provenance metadata, and loaded idempotently.

```mermaid
flowchart LR
    subgraph Sources["Raw Sources"]
        MG["MISP Galaxy\n(26 cluster JSONs)"]
        KEV["CISA KEV\n(JSON feed)"]
        CIRCL["CIRCL MISP OSINT\n(Event JSONs)"]
    end

    subgraph Pipeline["Ingestion Pipeline (pipeline.py)"]
        P["1. Parse\n(sources/*.py)"]
        R["2. Resolve & Extract\n(resolver.py)"]
        I["3. OpenCTI Inference\n(rules.py)"]
        L["4. Idempotent Load\n(neo4j_store.py)"]
    end

    subgraph Store["Neo4j 5 Graph"]
        G[("Entities, Aliases, Tactics\nTyped Edges + Provenance\nBM25 + 384-d Vector Index")]
    end

    MG --> P
    KEV --> P
    CIRCL --> P
    P --> R --> I --> L --> G
```

Two entrypoints orchestrate this in [`pipeline.py`](file:///home/manas/Documents/ideas/CTI/threatgraph/src/threatgraph/ingestion/pipeline.py):
- `run_misp_galaxy_pipeline(...)` — ingests the static knowledge base (actors, malware, ATT&CK, D3FEND, Sigma, sectors, countries).
- `run_evidence_pipeline(...)` — ingests live vulnerability & OSINT evidence (`CISA KEV` + `CIRCL MISP`) and stitches it into the existing knowledge graph.

---

## 2. The Raw Data Sources

### 2.1 MISP Galaxy (`data/misp-galaxy/`)

[MISP Galaxy](https://github.com/MISP/misp-galaxy) is a community-maintained collection of JSON datasets describing threat actors, malware, tools, ATT&CK patterns, mitigations, and context.

Inside `data/misp-galaxy/`:
- **`clusters/*.json`** — The actual knowledge records. Each cluster file has a top-level `source` and a `values` array. Each item in `values` has:
  - `uuid`: Source UUID
  - `value`: Canonical name (e.g. `"APT28"`, `"Cobalt Strike"`)
  - `description`: Free-text summary (treated as untrusted external text at query time)
  - `revoked`: Top-level boolean indicating deprecated/superseded records
  - `meta`: Unstructured dictionary containing `synonyms`, `external_id`, `refs`, `kill_chain`, `mitre_platforms`, `country`, `cfr-target-category`, `targeted-sector`, `cfr-suspected-victims`, `name-attribution`, etc.
  - `related`: List of `{ "dest-uuid": "...", "type": "...", "tags": [...] }` links.
- **`vocabularies/**/*.json`** — Controlled taxonomies/enumerations used to standardize metadata fields (for example, [`vocabularies/threat-actor/type.json`](file:///home/manas/Documents/ideas/CTI/threatgraph/data/misp-galaxy/vocabularies/threat-actor/type.json) defines `ThreatActorTypeVocab` such as `"Cyber Espionage Operations"`, `"State Actor / Agency"`, `"Hacktivist"`).

#### Curated Scope (`DEFAULT_SCOPE`)
`misp-galaxy` contains over a hundred cluster files (including non-cyber domains). [`misp_galaxy.py`](file:///home/manas/Documents/ideas/CTI/threatgraph/src/threatgraph/ingestion/sources/misp_galaxy.py) curates **26 cluster files** grouped by CTI function:

| CTI Question | Cluster Files | Canonical `EntityType` |
|---|---|---|
| **Who** | `threat-actor`, `mitre-intrusion-set`, `microsoft-activity-group`, `360net` | `IntrusionSet` |
| **Campaigns** | `mitre-campaign` | `Campaign` |
| **With what** | `mitre-software`, `malpedia`, `ransomware`, `rat` | `Malware` |
| **Tools** | `tool` | `Tool` |
| **How** | `mitre-attack-pattern`, `mitre-atlas-attack-pattern` | `AttackPattern` |
| **Assets** | `mitre-asset` | `Asset` |
| **Defend** | `mitre-course-of-action`, `mitre-d3fend`, `mitre-atlas-course-of-action` | `Mitigation` |
| **Detect** | `sigma-rules`, `mitre-detection-strategy`, `mitre-analytic`, `mitre-data-component`, `agent-threat-rules` | `Detection` |
| **Context** | `sector`, `country`, `region`, `producer`, `mitre-atlas-case-study` | `Sector`, `Location`, `Organization`, `CaseStudy` |

#### Real-World Quirks Handled by the Parser
Raw CTI JSON is inconsistent. [`misp_galaxy.py`](file:///home/manas/Documents/ideas/CTI/threatgraph/src/threatgraph/ingestion/sources/misp_galaxy.py) explicitly normalizes several quirks:
1. **Top-level `revoked`**: `revoked` sits on the cluster value itself, not inside `meta`.
2. **Reversed verbs**: Verbs like `used-by`, `is-deployed-by`, and `executed-by` are flipped (`dst -> src`) into canonical `USES` edges.
3. **Domain-specific verbs**: D3FEND verbs (`blocks`, `analyzes`, `filters`, ...) map to `MITIGATES` with `detail=<verb>`. Sigma / ATR `related-to` links map to `DETECTS`.
4. **Confidence tags**: `estimative-language:likelihood-probability="..."` tags are converted to numeric confidence (`almost-certain` → `95`, `very-likely` → `85`, `likely` → `75`, `roughly-even-chance` → `50`, `unlikely` → `25`, `very-unlikely` → `15`, `remote` → `5`; default `80`).
5. **Kill chain strings**: `"attack-Windows:execution"` is split into structured `KillChainPhase(kill_chain_name, phase_name)` objects.
6. **Alias vendor attribution**: `name-attribution` entries (`"Fancy Bear:<producer-uuid>"`) are joined against `producer.json` so each alias knows *which vendor* coined it.
7. **Zero silent drops**: Missing UUIDs/names, empty aliases, self-loops, and unmapped relationship verbs are counted in `ParseStats`.

---

### 2.2 CISA KEV (`cisa_kev.py`)

[`cisa_kev.py`](file:///home/manas/Documents/ideas/CTI/threatgraph/src/threatgraph/ingestion/sources/cisa_kev.py) fetches CISA's Known Exploited Vulnerabilities JSON feed and produces:
- `:Vulnerability` entities (`id="vuln:CVE-..."`, `severity="critical"` if `knownRansomwareCampaignUse == "Known"` else `"high"`).
- **CVE stitching**: Scans existing graph entities (`fetch_cve_mentions()`) for `CVE-YYYY-NNNN` mentions in names, descriptions, or external refs, and emits edges (`DETECTS` from `Detection`, `EXPLOITS` from `IntrusionSet`/`Malware`/`Tool`, `RELATED_TO` otherwise) with `method=EXTERNAL_ID_MATCH`, `confidence=90`, `inferred=True`.

---

### 2.3 CIRCL MISP OSINT Feed (`circl_misp.py`)

[`circl_misp.py`](file:///home/manas/Documents/ideas/CTI/threatgraph/src/threatgraph/ingestion/sources/circl_misp.py) fetches `manifest.json` from CIRCL's OSINT feed, skips event UUIDs already in Neo4j (`fetch_existing_report_ids()`), downloads the newest events concurrently, and produces:
- `:Report` nodes (carrying TLP level and publishing `Orgc`).
- `:Indicator` & `:Observable` nodes (for `ip-src`, `ip-dst`, `domain`, `url`, `md5`, `sha1`, `sha256`, `email-*`, etc.).
- **OpenCTI-style polynomial IOC decay** (`compute_indicator_decay` / `compute_ioc_decay`): Ported from OpenCTI's `decayRule-domain.ts` (`DECAY_FACTOR = 3.0`, 4 built-in rules for `Domain-Name`, `IPv4/IPv6/Url`, `StixFile/Artifact`, and fallback default), computing `x_opencti_score`, `valid_until`, and automatic `revoked` status when the score reaches `decay_revoke_score` (20).
- **STIX 2.1 containers & markings**: `Report` nodes link to their contents via `OBJECT` (`object_refs`), carry `published`, `created_by_ref` (linking to emitted `:Organization` author nodes), and static OpenCTI TLP `object_marking_refs`.
- **Galaxy tag stitching**: Matches `misp-galaxy:<cluster>="<value>"` tags on events against known entities in Neo4j so OSINT reports link directly to threat actors, malware, and techniques.

---

## 3. OpenCTI-Style Data Modelling

All domain models live in [`domain/models.py`](file:///home/manas/Documents/ideas/CTI/threatgraph/src/threatgraph/domain/models.py) with **zero infrastructure imports** (pure, frozen Pydantic models). Here are the core OpenCTI concepts we implement:

### 3.1 Three-Layer STIX 2.1 Ontology

`EntityType` separates the graph into three semantic layers:
1. **Knowledge Layer** (strategic & tactical): `IntrusionSet`, `Campaign`, `Malware`, `Tool`, `AttackPattern`, `Tactic`, `Mitigation`, `Detection`, `Sector`, `Location`, `Asset`, `CaseStudy`, `Organization`.
2. **Evidence & Vulnerability Layer**: `Vulnerability`, `Report`, `Indicator`, `Observable`.
3. **Telemetry & Infrastructure Layer**: `System`, `Infrastructure`, `Sighting`.

In Neo4j, every node gets **two labels**: the shared base label `:Entity` plus its specific STIX label (e.g. `:Entity:IntrusionSet`).

### 3.2 Deterministic `standard_id` (Ported from OpenCTI `identifier.js`)

In OpenCTI, two independent feeds describing the same concept (e.g., `CVE-2021-44228` or `APT28`) compute the **exact same canonical identifier** from type-specific ID-contributing properties using the OASIS STIX 2.1 UUIDv5 namespace (`00abedb4-aa42-466c-9c01-fed23315a9b7`).

[`opencti.py`](file:///home/manas/Documents/ideas/CTI/threatgraph/src/threatgraph/domain/opencti.py) ports OpenCTI `7.261215.0`'s `identifier.js` and `pycti`'s `generate_id` logic (verified by parity tests against `pycti` and `stix2` in `tests/test_opencti_ids.py`). Extension types without an OpenCTI equivalent (`Asset`, `CaseStudy`, non-data-component `Detection`) use `x-threatgraph-*` prefixes.

Relationships similarly get a deterministic `edge_id` (`edge_<16-hex>`) via `make_edge_id(...)` and OpenCTI `relationship--` / `sighting--` standard IDs at STIX export time (`stix_export.py`).

### 3.3 First-Class `:Alias`, `:Tactic`, and `:Organization` Nodes

Instead of burying synonyms and kill-chain phases inside flat string arrays on a node, [`neo4j_store.py`](file:///home/manas/Documents/ideas/CTI/threatgraph/src/threatgraph/storage/neo4j_store.py) promotes them to first-class graph nodes:
- **`(:Entity)-[:HAS_ALIAS]->(:Alias)`**: Every synonym is normalized (`a.normalized`) and indexed for exact + full-text lookup.
- **`(:Alias)-[:NAMED_BY]->(:Organization)`**: Preserves *who* coined each alias (e.g., CrowdStrike vs. Mandiant vs. Microsoft).
- **`(:Entity)-[:IN_TACTIC]->(:Tactic)`**: Replaces raw `kill_chain` strings with queryable tactic nodes (`tactic:<matrix>:<phase>`).

### 3.4 Reversible Entity Resolution (`SAME_AS` & `ReviewItem`) — `threatgraph` Extension

While OpenCTI merges duplicate records in place on `standard_id` / `i_aliases_ids`, `threatgraph` **preserves source provenance** by keeping both nodes intact and linking them with a **reversible `SAME_AS` edge** using a 4-tier strategy in [`resolver.py`](file:///home/manas/Documents/ideas/CTI/threatgraph/src/threatgraph/ingestion/resolver.py):

1. **Tier 0 — OpenCTI Upsert Identity (`STANDARD_ID_MATCH`)**: Links records of the same `opencti_type` that share a `standard_id` or `alias_ids` (`confidence=100`, matching OpenCTI's upsert decision; oversized or conflicting MITRE-ID clusters go to `ReviewItem`).
2. **Tier 1 — Explicit `SAME_AS`**: Already declared in the raw dataset.
3. **Tier 2 — Unique MITRE External ID (`G####` / `S####`)**: Extracts `G0007` or `S0154` from names, aliases, or reference URLs (`confidence=95`).
4. **Tier 3 — Type-Aware Normalized Alias Match**: Matches normalized aliases *only within compatible types* (`_COMPATIBLE_TYPES`: `IntrusionSet` ↔ `IntrusionSet`; `Malware`/`Tool` ↔ `Malware`/`Tool`, `confidence=75`).
5. **Ambiguity Gate (`ReviewItem`)**: If any tier finds **>1 candidate**, it **never guesses** and emits a `:ReviewItem` node for human review.

`resolver.py` also runs **Property-to-Edge Extraction** (`extract_property_edges`), turning `threat-actor.json` metadata into explicit graph edges (`method=PROPERTY_EXTRACTION`, `confidence=85`, `inferred=True`):
- `meta.country` (ISO-2) → `ORIGINATES_FROM` → `:Location`
- `meta.cfr-target-category` / `meta.targeted-sector` → `TARGETS` → `:Sector`
- `meta.cfr-suspected-victims` → `TARGETS` → `:Location`

### 3.5 Provenance & OpenCTI Inference Rules

Every `Relationship` in `threatgraph` carries mandatory provenance:
- `method`: `ProvenanceMethod` (`explicit`, `external_id_match`, `alias_match`, `property_extraction`, `inferred`)
- `inferred`: `bool` (`False` for raw facts, `True` for derived edges)
- `detail`: exact rule ID or raw verb (e.g., `"attribution_use"`, `"blocks"`, `"meta.country"`)
- `confidence`: `0..100`

[`rules.py`](file:///home/manas/Documents/ideas/CTI/threatgraph/src/threatgraph/ingestion/rules.py) implements a pure-function, fixed-point **OpenCTI-compatible inference engine** (plus `tg_`-prefixed threatgraph extensions). Every derived edge gets `inferred=True`, `method=INFERRED`, `detail=<rule_id>`, `explanation_ids=(edge1, edge2)`, `computeAverage` confidence (`round((c1+c2)/2)`), and `computeRangeIntersection` timestamps:

| Rule ID | Pattern | Derived Edge |
|---|---|---|
| `attribution_use` | `(A)-[:USES]->(B)` ∧ `(A)-[:ATTRIBUTED_TO]->(C)` | `(C)-[:USES]->(B)` |
| `attribution_targets` | `(A)-[:TARGETS]->(B)` ∧ `(A)-[:ATTRIBUTED_TO]->(C)` | `(C)-[:TARGETS]->(B)` |
| `attribution_attribution` | `(A)-[:ATTRIBUTED_TO]->(B)` ∧ `(B)-[:ATTRIBUTED_TO]->(C)` | `(A)-[:ATTRIBUTED_TO]->(C)` |
| `attribution_origin` | `(A)-[:ATTRIBUTED_TO]->(B)` ∧ `(B)-[:LOCATED_AT]->(C)` | `(A)-[:ORIGINATES_FROM]->(C)` |
| `attribution_indicator_indicates` | `(Ind)-[:INDICATES]->(A)` ∧ `(A)-[:ATTRIBUTED_TO]->(B)` | `(Ind)-[:INDICATES]->(B)` |
| `parent_technique_use` | `(A)-[:USES]->(sub)` ∧ `(sub)-[:SUBTECHNIQUE_OF]->(p)` | `(A)-[:USES]->(p)` |
| `location_location` | `(A)-[:LOCATED_AT]->(B)` ∧ `(B)-[:LOCATED_AT]->(C)` | `(A)-[:LOCATED_AT]->(C)` |
| `location_targets` | `(A)-[:TARGETS]->(loc)` ∧ `(loc)-[:LOCATED_AT]->(r)` | `(A)-[:TARGETS]->(r)` |
| `part_part` | `(A)-[:PART_OF]->(B)` ∧ `(B)-[:PART_OF]->(C)` | `(A)-[:PART_OF]->(C)` |
| `part-of_targets` | `(A)-[:TARGETS]->(B)` ∧ `(B)-[:PART_OF]->(C)` | `(A)-[:TARGETS]->(C)` |
| `indicate_sighted` | `(Ind)-[:INDICATES]->(T)` ∧ `(Ind)-[:STIX_SIGHTING]->(S)` | `(T)-[:TARGETS]->(S)` |
| `sighting_indicator` | `(Ind)-[:STIX_SIGHTING]->(S)` ∧ `(Ind)-[:BASED_ON]->(Obs)` | `(Obs)-[:STIX_SIGHTING]->(S)` |
| `sighting_observable` | `(Ind)-[:BASED_ON]->(Obs)` ∧ `(Obs)-[:STIX_SIGHTING]->(S)` | `(Ind)-[:STIX_SIGHTING]->(S)` |
| `infrastructure_observable_related` | `(A)-[:USES]->(Infra)` ∧ `(Infra)-[:CONSISTS_OF]->(Obs)` | `(Obs)-[:RELATED_TO]->(A)` |
| `vulnerability_software_to_system` | `(System)-[:USES]->(SW)-[:HAS]->(Vuln)` | `(System)-[:HAS]->(Vuln)` |
| `vulnerability_software_to_infra` | `(Infra)-[:CONSISTS_OF]->(SW)-[:HAS]->(Vuln)` | `(Infra)-[:HAS]->(Vuln)` |
| `vulnerability_infra_to_organization` | `(Org)-[:OWNS]->(Infra)-[:HAS]->(Vuln)` | `(Org)-[:HAS]->(Vuln)` |
| `tg_same_as_uses` *(ext)* | `(X)-[:SAME_AS]-(Y)` ∧ `(Y)-[:USES]->(T)` | `(X)-[:USES]->(T)` |
| `tg_same_as_targets` *(ext)* | `(X)-[:SAME_AS]-(Y)` ∧ `(Y)-[:TARGETS]->(T)` | `(X)-[:TARGETS]->(T)` |
| `tg_infra_obs_threat_related` *(ext)* | `(Infra)-[:COMMUNICATES_WITH\|HOSTS]->(Obs)` ← `(Ind)-[:INDICATES]->(T)` | `(Infra)-[:RELATED_TO]->(T)` |

At query time, analysts and MCP tools can pass `explicit_only=true` to inspect only raw facts, or `explicit_only=false` to leverage the full inferred graph—with every edge citing its `EDGE:<edge_id>`.

---

## 4. End-to-End Ingestion Execution (`neo4j_store.py`)

When `uv run threatgraph load` runs, [`Neo4jStore`](file:///home/manas/Documents/ideas/CTI/threatgraph/src/threatgraph/storage/neo4j_store.py) executes Stage 4 idempotently in batches of `1000`:

1. **`ensure_schema()`** — Creates uniqueness constraints (`entity_id`, `alias_id`, `tactic_id`, `review_item_id`, `dataset_ver_id`), range indexes (`standard_id`, `external_id`, `revoked`, `source_dataset`, `tlp`, `alias_norm`, `location_iso`), Lucene BM25 full-text indexes (`entity_fulltext`, `alias_fulltext`), and a 384-d cosine HNSW vector index (`entity_vector`).
2. **`upsert_entities(...)`** — `MERGE (e:Entity {id: row.id}) SET e += row, e:<Label>`, followed by `:Alias` (`HAS_ALIAS`, `NAMED_BY`) and `:Tactic` (`IN_TACTIC`) merges.
3. **`upsert_relationships(...)`** — Matches both endpoints (`WHERE b IS NOT NULL`, counting any dangling targets), then `MERGE (a)-[r:<TYPE> {edge_id: row.edge_id}]->(b) SET r += row`.
4. **`upsert_review_items(...)` & `record_dataset_version(...)`** — Stores unresolved collisions in `:ReviewItem` and records the exact `commit_sha` and `SCHEMA_VERSION` in `:DatasetVersion` for reproducibility.
5. **Embeddings** — `fetch_entities_for_embedding()` checks `text_hash` so only new or changed entities are re-embedded with `all-MiniLM-L6-v2` (384-d) and written back via `upsert_embeddings()`.

---

## 5. Concept Cheat Sheet

| Concept | Classification | `threatgraph` Implementation |
|---|---|---|
| **Canonical Identity** | OpenCTI core | OASIS UUIDv5 `standard_id` + `alias_ids` in [`opencti.py`](file:///home/manas/Documents/ideas/CTI/threatgraph/src/threatgraph/domain/opencti.py) |
| **Relationship Mapping** | OpenCTI core | `ALLOWED_RELATIONSHIPS` & `is_relationship_allowed()` from `database/stix.ts` |
| **Non-destructive Stitching** | `threatgraph` extension | Reversible `SAME_AS` edges (Tier 0 OpenCTI upsert + Tiers 1–3) in [`resolver.py`](file:///home/manas/Documents/ideas/CTI/threatgraph/src/threatgraph/ingestion/resolver.py) |
| **Ambiguity Safety** | `threatgraph` extension | `ReviewItem` nodes in [`neo4j_store.py`](file:///home/manas/Documents/ideas/CTI/threatgraph/src/threatgraph/storage/neo4j_store.py) |
| **Fact vs. Inference** | OpenCTI core + `tg_*` ext | `ProvenanceMethod`, `inferred`, `explanation_ids`, [`rules.py`](file:///home/manas/Documents/ideas/CTI/threatgraph/src/threatgraph/ingestion/rules.py) |
| **Indicator Decay** | OpenCTI core | Polynomial decay (`DECAY_FACTOR=3`), 4 built-in rules, auto-revoke in [`opencti.py`](file:///home/manas/Documents/ideas/CTI/threatgraph/src/threatgraph/domain/opencti.py) |
| **First-Class Context** | `threatgraph` extension | `:Alias`, `:Organization`, `:Tactic` in [`neo4j_store.py`](file:///home/manas/Documents/ideas/CTI/threatgraph/src/threatgraph/storage/neo4j_store.py) |
| **STIX 2.1 Export** | OpenCTI / STIX 2.1 | `export-stix` CLI + [`stix_export.py`](file:///home/manas/Documents/ideas/CTI/threatgraph/src/threatgraph/domain/stix_export.py) (`stix2-validator` verified) |
| **Zero-Hallucination Retrieval** | `threatgraph` extension | `ENT:<id>`, `EDGE:<id>`, `untrusted_content_warning` in [`mcp_server.py`](file:///home/manas/Documents/ideas/CTI/threatgraph/src/threatgraph/interfaces/mcp_server.py) |
