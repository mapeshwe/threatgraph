# Chapter 2: Modeling the Knowledge Graph

Once you have MISP Galaxy, CISA KEV, and CIRCL MISP OSINT in hand, the biggest architectural decision is: **how do you store and structure this data?**

This chapter explains why spreadsheets and plain RAG fail for CTI, how Neo4j's property graph solves it, and every modeling choice in `threatgraph` Schema `v2.0.0`.

---

## 2.1 Why a Knowledge Graph? (Not Tables, Not Plain RAG)

Suppose a SOC analyst asks:
> *"Which Windows techniques used by **Fancy Bear** have NO Sigma detection rule, and which mitigations cover the most of their techniques (including sub-techniques)?"*

Look at what happens with the three common approaches:

```text
+------------------------------------------------------------------------------+
| APPROACH 1: Plain Document RAG (chunk JSON -> vector DB -> LLM)              |
|   - Chunks "Fancy Bear" from threat-actor.json (which has NO techniques!)    |
|   - Misses that "Fancy Bear" == "APT28 - G0007" in mitre-intrusion-set.json  |
|   - Cannot count "techniques with ZERO detection rules" (vector search only  |
|     finds things that EXIST -- never things that are MISSING!)               |
|   - Result: Confident hallucinations.                                        |
+------------------------------------------------------------------------------+
| APPROACH 2: Relational SQL Tables                                            |
|   - Needs 8+ join tables (entities, aliases, entity_aliases, edges, tactics, |
|     subtechniques, detections, mitigations)                                  |
|   - Variable-hop questions ("shortest path <= 4 hops between Cobalt Strike   |
|     and T1059.001") turn into slow, messy recursive CTEs.                    |
+------------------------------------------------------------------------------+
| APPROACH 3: Property Graph (Neo4j 5)  <-- WHAT threatgraph USES              |
|   - Entities are NODES, relationships are FIRST-CLASS EDGES with properties. |
|   - 1-to-4 hop traversals follow direct links in milliseconds.               |
|   - Missing detections is a 3-line graph anti-join:                          |
|       MATCH (:Entity {id: $id})-[:USES]->(t:AttackPattern)                   |
|       WHERE NOT EXISTS { MATCH (:Detection)-[:DETECTS]->(t) }                |
|   - Bonus: Neo4j 5 natively hosts BOTH Lucene BM25 full-text AND 384-d HNSW  |
|     cosine vector indexes in the exact same database!                        |
+------------------------------------------------------------------------------+
```

---

## 2.2 Property Graphs & Dual Labels

A **property graph** has only three building blocks: nodes with labels/properties, directed typed edges with properties, and indexes over them.

```text
   NODE (Labels + Properties)                DIRECTED TYPED EDGE (Properties)
  +--------------------------------+       +--------------------------------------+
  | Labels: :Entity :IntrusionSet  |       | Type:        :USES                   |
  | id:           "bef4c620-..."   |       | edge_id:     "edge_a9d4a46024b59005" |
  | standard_id:  "intrusion-set-- |------>| method:      "explicit"              |
  |                ..."            |       | confidence:  80                      |
  | opencti_type: "Intrusion-Set"  |       | inferred:    false                   |
  | name:         "APT28 - G0007"  |       | source_file: "mitre-intrusion-       |
  | external_id:  "G0007"          |       |               set.json"              |
  | tlp:          "clear"          |       +--------------------------------------+
  | revoked:      false            |                          |
  +--------------------------------+                          v
                                            +-------------------------------------+
                                            | Labels: :Entity :AttackPattern      |
                                            | id:          "65f2d882-..."         |
                                            | standard_id: "attack-pattern--..."  |
                                            | name:        "LSASS Memory -        |
                                            |               T1003.001"            |
                                            | x_mitre_id:  "T1003.001"            |
                                            +-------------------------------------+
```

Notice the **dual-label pattern** in `src/threatgraph/storage/neo4j_store.py`:
- Every domain object carries the shared base label **`:Entity`** (so global uniqueness constraints on `e.id`, BM25 full-text, vector HNSW, and `allShortestPaths` work across *all* types at once).
- Plus its specific label (**`:IntrusionSet`**, **`:Malware`**, **`:AttackPattern`**, **`:Detection`**, **`:Vulnerability`**, etc.) so targeted queries scan only that slice.

---

## 2.3 The Three Semantic Layers (`EntityType` in `models.py`)

`src/threatgraph/domain/models.py` defines 19 `EntityType` labels across three layers (plus Neo4j's structural context nodes):

```text
+==============================================================================+
| LAYER 1: KNOWLEDGE LAYER (Strategic & Tactical -- from MISP Galaxy)          |
+==============================================================================+
|  WHO:         :IntrusionSet   :Campaign       :Organization                  |
|  WITH WHAT:   :Malware        :Tool                                          |
|  HOW:         :AttackPattern  :Asset          :CaseStudy (MITRE ATLAS)       |
|  DEFEND:      :Mitigation     (ATT&CK CoA + D3FEND + ATLAS CoA)              |
|  DETECT:      :Detection      (Sigma + MITRE Analytics/DataComp + ATR)       |
|  CONTEXT:     :Sector         :Location (Country / Region)                   |
+==============================================================================+
| LAYER 2: EVIDENCE & VULNERABILITY LAYER (Live Feeds -- KEV + CIRCL MISP)     |
+==============================================================================+
|  :Vulnerability (CVE)   :Report (Container)   :Indicator   :Observable       |
+==============================================================================+
| LAYER 3: TELEMETRY & INFRASTRUCTURE LAYER (OpenCTI STIX 2.1)                 |
+==============================================================================+
|  :System (Identity)     :Infrastructure                                      |
|  (Sightings are modeled as STIX_SIGHTING relationships, NOT nodes!)          |
+==============================================================================+
| STRUCTURAL / GRAPH-NATIVE NODES (Neo4j Store)                                |
+==============================================================================+
|  :Alias  (HAS_ALIAS / NAMED_BY)    :Tactic (IN_TACTIC)                       |
|  :ReviewItem (ambiguous matches)   :DatasetVersion (commit + schema 2.0.0)   |
+==============================================================================+
```

**Pure-domain guarantee:** `src/threatgraph/domain/models.py` has **zero infrastructure imports** (no `neo4j`, no `mcp`, no `sentence_transformers`). Every `Entity` and `Relationship` is a frozen Pydantic model (`frozen=True` + tuples) that enforces invariants at construction time:
- `confidence` must be `0..100` (and `x_opencti_score` must be `0..100` when present).
- Self-loop edges (`source_ref == target_ref`) raise `ValidationError` immediately.

---

## 2.4 Deterministic OpenCTI Identity (`standard_id` & `alias_ids`)

How do two completely separate feeds agree that they are talking about the same entity?

`src/threatgraph/domain/opencti.py` ports OpenCTI `7.261215.0`'s `schema/identifier.js` algorithm verbatim (verified by 26 parity tests against `pycti` and `stix2` in `tests/test_opencti_ids.py`):

```text
  Inputs (type-specific ID-contributing properties)
        |
        v
  1. Normalize: lowercase + trim (e.g. "  APT28 " -> "apt28")
     (Observable values preserve exact case for URLs/domains/emails!)
        |
        v
  2. Canonicalize as RFC 8785 JCS JSON (sorted keys, no extra whitespace):
     +-----------------+-----------------------------------------------------+
     | OpenCTI Type    | Canonical Payload                                   |
     +-----------------+-----------------------------------------------------+
     | Intrusion-Set   | {"name":"apt28"}                                    |
     | Campaign / Tool | {"name":"<norm>"}                                   |
     | Malware / Vuln  | {"name":"<norm>"}                                   |
     | Infrastructure  | {"name":"<norm>"}                                   |
     | Data-Component  | {"name":"<norm>"}  (prefix: data-component--)       |
     | Sector          | {"identity_class":"class","name":"finance"}         |
     | Organization    | {"identity_class":"organization","name":"finance"}  |
     | System          | {"identity_class":"system","name":"erp"}            |
     | Country         | {"name":"france","x_opencti_location_type":"Country"}|
     | Region          | {"name":"europe","x_opencti_location_type":"Region"}|
     | Attack-Pattern  | {"x_mitre_id":"t1003.001"}  (or {"name":...})       |
     | Course-Of-Action| {"x_mitre_id":"m1043"}      (or {"name":...})       |
     | Report          | {"name":"<norm>","published":"2026-12-10T...Z"}     |
     | Indicator       | {"pattern":"[ipv4-addr:value = '198.51.100.42']"}   |
     | IPv4 / IPv6 /   | {"value":"<exact value>"}                           |
     | Domain / Url /  |                                                     |
     | Email-Addr      |                                                     |
     | StixFile        | {"hashes":{"SHA-256":"<digest>"}}  (preferred hash) |
     +-----------------+-----------------------------------------------------+
        |
        v
  3. UUIDv5 with the official OASIS STIX 2.1 namespace:
     00abedb4-aa42-466c-9c01-fed23315a9b7
        |
        v
  4. Prefix with STIX type -> e.g. "intrusion-set--<uuid5>"
```

### Key identity wins in Schema `v2.0.0`:
- **No cross-subtype collisions:** `"Finance"` as a `Sector` (`identity_class="class"`) and `"Finance"` as an `Organization` (`identity_class="organization"`) get *different* `identity--` IDs. Same for `Country` vs. `Region`.
- **MISP ↔ MITRE convergence (`stix_name()`):** MISP displays `"APT28 - G0007"`, while `threat-actor.json` displays `"APT28"`. `stix_name()` strips the `" - G0007"` suffix when computing `standard_id` (leaving the display `name` untouched). Both records now produce the **exact same `standard_id`**, and `alias_ids` computes one standard ID per synonym (`generate_alias_ids`) just like OpenCTI's `i_aliases_ids`.
- **Explicit extension boundary:** Types with no OpenCTI equivalent (`Asset`, `CaseStudy`, Sigma/ATR `Detection`) get `opencti_type = None` and a deterministic `x-threatgraph-<type>--<uuid5>` ID so they never masquerade as standard STIX objects.

---

## 2.5 First-Class Context Nodes (`:Alias`, `:Organization`, `:Tactic`)

Instead of stuffing synonyms and tactics into flat string arrays, `neo4j_store.py` promotes them into **queryable graph nodes**:

```text
  (:Entity:IntrusionSet {name: "APT28"})
       |
       +---[:HAS_ALIAS]---> (:Alias {id: "alias:forest blizzard",
       |                             value: "Forest Blizzard",
       |                             normalized: "forest blizzard"})
       |                          |
       |                          +---[:NAMED_BY]---> (:Entity:Organization
       |                                               {name: "Microsoft"})
       |
       +---[:HAS_ALIAS]---> (:Alias {id: "alias:pawn storm",
                                     value: "Pawn Storm",
                                     normalized: "pawn storm"})
                                  |
                                  +---[:NAMED_BY]---> (:Entity:Organization
                                                       {name: "Trend Micro"})

  (:Entity:AttackPattern {name: "LSASS Memory - T1003.001"})
       |
       +---[:IN_TACTIC]---> (:Tactic {id: "tactic:mitre-attack:credential-access",
                                      matrix: "mitre-attack",
                                      name: "credential-access"})
```

This makes exact alias lookup an indexed hop (`(:Alias {normalized: $norm})<-[:HAS_ALIAS]-(e:Entity)`) and lets `get_coverage_gaps` cleanly exclude `pre-attack`, `reconnaissance`, and `resource-development` tactics.

---

## 2.6 Relationship Vocabulary & Allowed-Pair Matrix

Not every verb makes sense between every pair of types. `src/threatgraph/domain/opencti.py` ports OpenCTI's `database/stix.ts` (`stixCoreRelationshipsMapping`) into `ALLOWED_RELATIONSHIPS` and `is_relationship_allowed(from_type, to_type, rel_type)`:

- `related-to` and `revoked-by` are always allowed between any two entities (matching OpenCTI `stix.ts`).
- Observable endpoints check the abstract `"Stix-Cyber-Observable"` entries (e.g., `Indicator --[based-on]--> Stix-Cyber-Observable`, `Infrastructure --[consists-of]--> Stix-Cyber-Observable`).
- Domain verb accuracy:
  - `Malware` → `Vulnerability`: `exploits`, `targets`
  - `Intrusion-Set` → `Vulnerability`: `targets` *(NOT `exploits`!)*
  - `Tool` → `Vulnerability`: `has`, `targets` *(NOT `exploits`!)*
  - `Country` → `Region`: `located-at` (`LOCATED_AT`, renamed from `LOCATED_IN`)
  - `System` / `Infrastructure` / `Organization` → `Vulnerability`: `has` (`HAS`, renamed from `HAS_VULNERABILITY`)
  - `Report` → contents: `object` (`OBJECT`, replacing `REFERENCES`)
  - Sightings: `STIX_SIGHTING` (`stix-sighting-relationship`, replacing `:Sighting` nodes and `SIGHTED`/`SIGHTED_AT` edges)

---

## 2.7 OpenCTI Core vs. `threatgraph` Extensions

We keep an explicit wall between **what is ported faithfully from OpenCTI** and **what is a `threatgraph`-specific design choice**:

```text
+--------------------------------------+--------------------------------------+
|       OPENCTI CORE (Ported)          |    threatgraph EXTENSIONS (Labeled)  |
+--------------------------------------+--------------------------------------+
| - OASIS UUIDv5 standard_id &         | - Reversible SAME_AS links instead   |
|   alias_ids (identifier.js)          |   of destructive in-place merges     |
| - Allowed relationship matrix        | - :ReviewItem queue for ambiguous    |
|   ALLOWED_RELATIONSHIPS (stix.ts)    |   or MITRE-conflicting clusters      |
| - STIX verbs: LOCATED_AT, HAS,       | - First-class :Alias + NAMED_BY      |
|   CONSISTS_OF, PART_OF, OWNS, OBJECT |   vendor attribution & :Tactic nodes |
| - Sightings as STIX_SIGHTING edges   | - Edge provenance: method,           |
|   (not nodes) with attribute_count   |   source_file, dataset_commit        |
| - Report OBJECT refs, published,     | - tg_-prefixed inference rules       |
|   created_by_ref, static TLP ids     |   (tg_same_as_uses, tg_same_as_...,  |
| - Indicator STIX patterns,           |    tg_infra_obs_threat_related)      |
|   x_opencti_score, valid_until       | - Custom STIX export properties:     |
| - Polynomial decay (DECAY_FACTOR=3)  |   x_threatgraph_*                    |
| - 17 OpenCTI inference rules with    | - Grounded MCP retrieval +           |
|   computeAverage + explanation_ids   |   ENT:/EDGE: citations + Tier-2 eval |
+--------------------------------------+--------------------------------------+
```

---

**Next:** [**Chapter 3**](03-ingestion-resolution-and-inference.md) walks step-by-step through how raw JSON flows through parsing, 4-tier resolution, 20 inference rules, polynomial decay, Neo4j upserts, and STIX 2.1 export.
