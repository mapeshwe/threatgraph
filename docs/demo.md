# Demo Prompts & Exploration Guide (`threatgraph`)

Copy-pasteable prompts for exploring `threatgraph` via MCP (Claude Code / Claude Desktop) or CLI, exercising all 9 grounded tools (`resolve_entity`, `hybrid_search`, `get_entity`, `get_relationships`, `get_actor_mitigations`, `get_detections`, `get_coverage_gaps`, `get_targeting`, `find_paths`).

---

## 1. Alias & Vendor Attribution (`resolve_entity`, `get_entity`)

> Resolve `'Forest Blizzard'` and `'Fancy Bear'`. Show the canonical entity, which vendors coined each alias, any linked `SAME_AS` records, and cite `ENT:` / `EDGE:` IDs.

> Resolve **Midnight Blizzard** (`APT29`). Inspect its `SAME_AS` edges to see how MISP `threat-actor`, MITRE `mitre-intrusion-set`, and Microsoft `microsoft-activity-group` records are stitched together with `method` and `confidence`.

---

## 2. Detection Engineering & Gap Analysis (`get_detections`, `get_coverage_gaps`)

> For **APT28**, list all high-severity Windows detections (Sigma, MITRE analytics, Agent Threat Rules), then show its post-initial-access coverage gaps where we have zero detection rules.

> Resolve **LockBit** (`Malware` / `IntrusionSet`). Summarize its top `USES` techniques, list any Sigma or Agent Threat Rules that detect them, and highlight the top 10 coverage gaps.

---

## 3. Mitigation & D3FEND Countermeasure Mapping (`get_actor_mitigations`, `get_relationships`)

> Rank the top 10 mitigations for **Lazarus Group** (`G0032`), including sub-technique roll-ups, and cite the supporting evidence IDs.

> For **T1055** (Process Injection), show all `MITIGATES` and `DETECTS` edges—including D3FEND techniques—and check which actors use it via `explicit_only=true` vs `explicit_only=false`.

---

## 4. Fact vs. Inference Audit (`get_relationships`)

> Show **APT29**'s `USES` and `TARGETS` relationships with `explicit_only=true`, then compare them against the full inferred graph (`explicit_only=false`) so I can see what OpenCTI inference rules added.

---

## 5. Threat Hunt & Victimology (`get_targeting`)

> Which intrusion sets originate from `RU` and target the `Government` or `Energy` sector in `UA`? Cite every actor and edge.

> Compare actors originating from `CN` targeting `Aerospace` vs. actors originating from `KP` targeting `Financial` (`US`). List shared techniques or tools if any.

---

## 6. Vulnerability Blast Radius & Multi-Hop Paths (`find_paths`)

> Find the shortest evidence paths (up to 4 hops) connecting **Cobalt Strike** to **T1059.001**, or **APT28** to **CVE-2022-38028**, with per-hop provenance.

> Look up **CVE-2021-44228** (Log4Shell) or **CVE-2023-34362** (MOVEit). Which actors, malware, or detections connect to it in the graph, and what `find_paths` links exist to **Clop** or **Lazarus**?

---

## 7. Hybrid Search & AI / Agentic Threat Modeling (`hybrid_search`)

> Search the graph for `'credential dumping LSASS memory'` across attack patterns, malware, and detections, and summarize the top hits with citations.

> Use `hybrid_search` to find **prompt injection** or **LLM jailbreak** attack patterns, case studies, and Agent Threat Rules (`Detection`), and list their relationships and mitigations.

---

## 8. Safety Gates: Ambiguity & Refusal

> Resolve **Shadow** or **Phoenix** without specifying an entity type, and show how you handle `ambiguous: true` before calling `get_entity`.

> What does the graph know about **FakeThreatActor999**?
*(Verifies clean refusal when `found: false` instead of extrapolating from training memory.)*

---

## 9. Bonus: Neo4j Browser (`http://127.0.0.1:7474`) Cypher Queries

Inspect OpenCTI inference provenance (`explanation_ids`):
```cypher
MATCH (a:Entity)-[r {inferred: true}]->(b:Entity)
WHERE r.explanation_ids IS NOT NULL
RETURN a.name, type(r), b.name, r.detail AS rule, r.confidence, r.explanation_ids
LIMIT 25;
```

Inspect OpenCTI polynomial decay & auto-revoked CIRCL indicators:
```cypher
MATCH (i:Indicator)
RETURN i.name, i.pattern, i.x_opencti_main_observable_type, i.x_opencti_score, i.valid_until, i.revoked
ORDER BY i.x_opencti_score DESC
LIMIT 25;
```
