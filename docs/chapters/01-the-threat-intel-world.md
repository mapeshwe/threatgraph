# Chapter 1: The Data Explained (From Zero)

If you have never worked in cybersecurity before, threat intelligence sounds like alphabet soup: **CTI, MISP, STIX, OpenCTI, CVE, KEV, CIRCL, ATT&CK, D3FEND, ATLAS, Sigma, TLP, IOC**.

This chapter unpacks every single one of those terms in plain English, shows **real raw records** from this repository, and explains why simply dumping these files into a folder (or a plain chatbot) does not work.

---

## 1.1 What Is Cyber Threat Intelligence (CTI)?

Imagine you are a detective investigating a string of bank robberies. You collect two very different kinds of clues:

1. **Low-level forensic clues (tactical / ephemeral):** A license plate number seen yesterday, a burner phone number, a specific getaway car IP address. Criminals throw these away every few days.
2. **High-level behavioral knowledge (strategic / durable):** Which gang is behind it, what aliases different police departments call that gang, what lock-picking techniques they always use, which bank vaults have a known faulty lock, and what alarm sensors catch that lock-picking trick.

In cybersecurity, those exact two worlds form David Bianco's **Pyramid of Pain**—how painful it is for an attacker to change each artifact if defenders block it:

```text
                        /\
                       /  \      TTPs (Attack Patterns & Techniques)
                      /----\     "How they break in" -- HARDEST to change
                     /      \    (MITRE ATT&CK, MITRE ATLAS)
                    /--------\
                   /  Tools & \  Malware, Ransomware, RATs, Cobalt Strike
                  /  Malware   \ (MITRE Software, Malpedia, Ransomware)
                 /--------------\
                / Host & Network \   Detection rules & artifacts
               /    Artifacts     \  (Sigma Rules, D3FEND, Agent Threat Rules)
              /--------------------\
             /  Domain Names & IPs  \  Servers used today, burned next week
            /------------------------\ (CIRCL MISP OSINT Indicators/Observables)
           /       File Hashes        \  MD5 / SHA-1 / SHA-256 -- trivial to change
          /____________________________\ (1-byte edit creates a brand new hash)
```

**`threatgraph` connects the entire pyramid into one connected graph:**
- **Top of the pyramid (Knowledge Layer):** Who attacks (`IntrusionSet`), how (`AttackPattern`), with what (`Malware`, `Tool`), who they target (`Sector`, `Location`), how to defend (`Mitigation`), and how to detect (`Detection`).
- **Bottom of the pyramid (Evidence Layer):** Real-world exploited software flaws (`Vulnerability` from CISA KEV) and live internet sightings/indicators (`Report`, `Indicator`, `Observable` from CIRCL MISP OSINT).

---

## 1.2 What Is STIX 2.1? (The Universal Grammar)

Before STIX existed, every security vendor invented its own spreadsheet or JSON format. Vendor A called a hacker group `"actor_name"`, Vendor B called it `"threat_group"`, and Vendor C called it `"adversary"`. Nobody could share threat intel cleanly.

**STIX 2.1 (Structured Threat Information Expression)** is an open OASIS standard that defines a **universal vocabulary and grammar** for cyber threat intelligence—just like English has nouns, verbs, folders, and classification stamps:

```text
+-----------------------------------------------------------------------------+
|                           STIX 2.1 GRAMMAR                                  |
+-----------------------------------------------------------------------------+
|                                                                             |
|  1. SDOs (STIX Domain Objects) -- The "Nouns" (high-level concepts)         |
|     - intrusion-set     (e.g., APT28)                                       |
|     - campaign          (e.g., SolarWinds Compromise)                       |
|     - malware / tool    (e.g., LockBit, Cobalt Strike, Mimikatz)            |
|     - attack-pattern    (e.g., T1003.001 LSASS Memory)                      |
|     - course-of-action  (e.g., M1043 Credential Access Protection)          |
|     - vulnerability     (e.g., CVE-2022-38028)                              |
|     - identity          (Organization, Sector, System)                      |
|     - location          (Country, Region)                                   |
|     - indicator         (a detection pattern like [ipv4-addr:value='...'])  |
|     - infrastructure    (e.g., C2 server cluster)                           |
|                                                                             |
|  2. SCOs (STIX Cyber-observable Objects) -- The "Raw Clues"                 |
|     - ipv4-addr / ipv6-addr  (198.51.100.42, 2001:db8::1)                   |
|     - domain-name            (evil.example)                                 |
|     - url                    (http://Evil.Example/Path?A=1)                 |
|     - file                   (hashes: MD5, SHA-1, SHA-256)                  |
|     - email-addr             (phish@evil.example)                           |
|                                                                             |
|  3. SROs (STIX Relationship Objects) -- The "Verbs"                         |
|     - relationship: (APT28) --[uses]--> (T1003.001)                         |
|     - sighting:     (Indicator) --[stix-sighting-relationship]--> (System)  |
|                                                                             |
|  4. Containers -- The "Folders"                                             |
|     - report: holds object_refs pointing to everything mentioned inside it  |
|                                                                             |
|  5. Markings -- The "Classification Stamps" (Traffic Light Protocol / TLP)  |
|     - TLP:CLEAR         (public, share freely)                              |
|     - TLP:GREEN         (community-only, not public)                        |
|     - TLP:AMBER         (organization + affected clients only)              |
|     - TLP:AMBER+STRICT  (organization only, do not share externally)        |
|     - TLP:RED           (named recipients only)                             |
|                                                                             |
+-----------------------------------------------------------------------------+
```

---

## 1.3 What Is OpenCTI?

If STIX 2.1 is the *language*, **OpenCTI** (Open Cyber Threat Intelligence Platform, built by Filigran, Apache-2.0 Community Edition) is the leading open-source platform that operationalizes STIX 2.1.

OpenCTI solves four hard engineering problems that STIX 2.1 leaves open:
1. **Deterministic Standard IDs (`identifier.js`):** How two completely separate feeds describing `"APT28"` or `"CVE-2021-44228"` compute the *exact same* UUIDv5 ID automatically.
2. **Allowed Relationship Matrix (`database/stix.ts`):** Which verbs are legal between which types (e.g., `Malware` can `exploits` a `Vulnerability`, whereas an `Intrusion-Set` or `Tool` `targets` a `Vulnerability`).
3. **Rule-Based Inference Engine (`src/rules/*`):** How to logically derive new facts (e.g., if `Campaign X` uses `T1059.001` and is attributed to `APT28`, then `APT28` uses `T1059.001` and its parent `T1059`).
4. **Polynomial Indicator Decay (`decayRule-domain.ts`):** How IP addresses expire much faster (47 days) than domain names (300 days) or file hashes (460 days), automatically marking dead indicators as `revoked`.

In `threatgraph` Schema `v2.0.0`, we **ported these exact algorithms from pinned OpenCTI release `7.261215.0`** (commit `15b5151fc827751934a29a10a2c558e4be5daf03`), verified by parity tests against OpenCTI's official Python client (`pycti==7.261215.0`), while keeping `threatgraph` lightweight—a single local Neo4j container instead of Elasticsearch + RabbitMQ + Redis + MinIO + OpenCTI workers.

---

## 1.4 Data Source #1: MISP & MISP Galaxy (The Knowledge Base)

### What is MISP?
**MISP (Malware Information Sharing Platform)** is the oldest and most widely used open-source threat sharing community, originally created by the Belgian Defence CERT and CIRCL (Computer Incident Response Center Luxembourg).

### What is MISP Galaxy?
Inside the MISP ecosystem, **MISP Galaxy** (`github.com/MISP/misp-galaxy`) is a community-curated Git repository of structured JSON encyclopedias ("clusters") covering threat actors, malware families, MITRE ATT&CK techniques, D3FEND countermeasures, Sigma detection rules, sectors, countries, and AI threats.

Because the full `misp-galaxy` repository has 100+ cluster files (including non-cyber topics like cancer research and fraud), **`threatgraph` curates 26 cyber-focused cluster files** (`DEFAULT_SCOPE` in `src/threatgraph/ingestion/sources/misp_galaxy.py`), totaling **~19,671 entities**:

```text
                         26 CURATED MISP-GALAXY CLUSTERS
                                 (~19,671 entities)
                                         |
  +-------------------+------------------+------------------+-------------------+
  |                   |                  |                  |                   |
  v                   v                  v                  v                   v
[ WHO ]           [ WITH WHAT ]      [ HOW ]           [ DEFEND & DETECT ]  [ CONTEXT ]
- threat-actor    - mitre-software   - mitre-attack-   - mitre-course-of-   - sector
  (1,132 records) - malpedia           pattern (1,414)   action             - country
- mitre-intrusion - ransomware       - mitre-atlas-    - mitre-d3fend (275) - region
  -set (197)      - rat                attack-pattern  - mitre-atlas-coa    - producer
- microsoft-      - tool             - mitre-asset     - sigma-rules (3,164)- mitre-atlas-
  activity-group                                       - mitre-detection-     case-study
- mitre-campaign                                         strategy
- 360net                                               - mitre-analytic
                                                       - mitre-data-component
                                                       - agent-threat-rules (844)
```

### What does a REAL raw MISP Galaxy record look like?

Here is what `APT28` and related records actually look like inside `data/misp-galaxy/clusters/`:

```text
FILE 1: threat-actor.json (community encyclopedia -- 1,132 records)
  uuid:   "5b4ee3ea-eee3-4c8e-8323-85ae32658754"
  value:  "APT28"
  meta:
    country:                "RU"
    synonyms:               ["Pawn Storm", "FANCY BEAR", "Sednit",
                             "SNAKEMACKEREL", "Tsar Team", ...]
    name-attribution:       ["APT28:da5cdcd1-7b15-4371-b7eb-ca32916d2052",
                             "Pawn Storm:3ac8f6fc-9c04-4ebd-bda2-788cc02fe4ed",
                             "Sednit:3a43aca5-6366-4168-b182-a8afec4550b5"]
    cfr-target-category:    [...]
    cfr-suspected-victims:  [...]
    targeted-sector:        [...]
  related:
    - { dest-uuid: "bef4c620-0787-42a8-a96d-b7eb6e85917c", type: "similar",
        tags: ['estimative-language:likelihood-probability="likely"'] }
    - { dest-uuid: "213cdde9-c11a-4ea9-8ce0-c868e9826fec", type: "similar",
        tags: ['estimative-language:likelihood-probability="likely"'] }

FILE 2: mitre-intrusion-set.json (MITRE ATT&CK catalog -- 197 records)
  uuid:   "bef4c620-0787-42a8-a96d-b7eb6e85917c"
  value:  "APT28 - G0007"
  meta:
    external_id: "G0007"
    synonyms:    ["APT28", "SNAKEMACKEREL", "Swallowtail", "Group 74", "Sednit"]
  related:
    - { dest-uuid: "00f90846-cbd1-4fc5-9233-df5c2bf2a662", type: "uses" }
    - { dest-uuid: "0259baeb-9f63-4c69-bf10-eb038c390688", type: "uses" }
    - { dest-uuid: "03342581-f790-4f03-ba41-e82e67392e23", type: "uses" }

FILE 3: mitre-attack-pattern.json (ATT&CK techniques -- 1,414 records)
  uuid:   "65f2d882-3f41-4d48-8a06-29af77ec9f90"
  value:  "LSASS Memory - T1003.001"
  meta:
    external_id:        "T1003.001"
    kill_chain:         [...]
    mitre_platforms:    [...]
    mitre_data_sources: [...]
  related:
    - { dest-uuid: "0a3ead4e-6d47-4ccb-854c-a6a4f9d96b22",
        type: "subtechnique-of" }    <-- points to parent T1003!

FILE 4: mitre-d3fend.json (defensive countermeasures -- 275 records)
  uuid:   "9d4ab4bf-dbcf-5dc9-a432-f67088495abe"
  value:  "Agent Authentication - D3-AA"
  meta:
    external_id: "D3-AA"
    kill_chain:  [...]
  related:
    - { dest-uuid: "21875073-b0ee-49e3-9077-1e2a885359af",
        type: "strengthens" }        <-- non-STIX D3FEND verb!

FILE 5: sigma-rules.json (detection rules -- 3,164 records)
  uuid:   "62fff148-278d-497e-8ecd-ad6083231a35"
  value:  "OneLogin User Assumed Another User"
  meta:
    level:             ...
    logsource.product: ...
    logsource.category:...
    author / falsepositive / filename / tags

FILE 6: agent-threat-rules.json (AI / agent security rules -- 844 records)
  uuid:   "7859f830-8dd6-55ee-a3c4-d942825b4294"
  value:  "Direct Prompt Injection via User Input - ATR-2026-00001"
  meta:
    cve / external_id / kill_chain / mitre_atlas / owasp_llm / severity
  related:
    - { dest-uuid: "6ff098e9-2864-579e-bebb-a0f1c92ec772",
        type: "related-to" }         <-- promoted to DETECTS!
```

Look closely at the problems that just jumped off the screen:
- **File 1 (`threat-actor.json`)** knows `APT28` is from `RU`, knows its victim metadata, and knows which vendor coined `"Pawn Storm"` vs `"Sednit"`—**but it has NO `uses` links to ATT&CK techniques!**
- **File 2 (`mitre-intrusion-set.json`)** knows `APT28 - G0007` uses ATT&CK techniques—**but it has a completely different UUID and doesn't know its country or target sectors!**
- **File 5 (`sigma-rules.json`) & File 6 (`agent-threat-rules.json`)** link detections using the generic verb `"related-to"` instead of `"detects"`.
- **File 6 (`agent-threat-rules.json`)** literally contains prompt-injection examples inside its text—which is why `threatgraph` marks every retrieved description with `untrusted_content_warning: true`!

### The 7 Real-World Data Quirks Cleaned by `misp_galaxy.py`

1. **Top-level `revoked`:** `revoked` sits at the root of each cluster value object, *not* inside `meta`.
2. **Reversed verbs:** `used-by`, `is-deployed-by`, and `executed-by` point backwards relative to canonical `USES`, so the parser flips `(src, dst) -> (dst, src)` while keeping the original verb in `detail`.
3. **Domain-specific D3FEND verbs:** Verbs like `strengthens`, `blocks`, `analyzes`, and `filters` in `mitre-d3fend.json` are normalized to `MITIGATES` with `detail=<raw_verb>`.
4. **Detection `related-to` promotion:** For `sigma-rules` and `agent-threat-rules`, `related-to` links are promoted to `DETECTS` (with `detail="related-to"`).
5. **Estimative-language confidence tags:** Tags matching `estimative-language:likelihood-probability="..."` convert to numeric confidence (`almost-certain` = 95, `very-likely` = 85, `likely` = 75, `roughly-even-chance` = 50, `unlikely` = 25, `very-unlikely` = 15, `remote` = 5; default = 80).
6. **Kill-chain string parsing:** Strings like `"attack-Windows:execution"` split on the first `:` into structured `KillChainPhase(kill_chain_name, phase_name)` objects.
7. **Alias vendor attribution:** `name-attribution` entries like `"Sednit:3a43aca5-..."` are joined against `producer.json` so every alias records *which vendor* coined it.
8. **Zero silent drops (`ParseStats`):** Missing UUIDs/names, empty aliases, skipped self-loops, empty relation types, and unmapped relation verbs are all counted explicitly (never silently discarded).

---

## 1.5 Data Source #2: CISA KEV (Live Exploited Vulnerabilities)

### What is a CVE, and what is CISA KEV?
- A **CVE** (Common Vulnerabilities and Exposures, e.g. `CVE-2022-38028`) is a unique ID for a publicly disclosed software bug. Over 250,000 CVEs exist, and most are never exploited in real attacks.
- **CISA KEV** (the U.S. Cybersecurity and Infrastructure Security Agency's **Known Exploited Vulnerabilities** catalog) is the authoritative JSON list of CVEs that attackers are **actively exploiting in the wild**, including a `knownRansomwareCampaignUse` flag (`"Known"` vs. unknown).

### What does `src/threatgraph/ingestion/sources/cisa_kev.py` do?
1. Fetches CISA's live JSON feed (`known_exploited_vulnerabilities.json`).
2. Emits a `CISA` `:Organization` node (`created_by_ref`) and a `:Vulnerability` node for each CVE (`id="vuln:CVE-..."`, `severity="critical"` if `knownRansomwareCampaignUse == "Known"` else `"high"`).
3. **CVE Stitching:** Scans existing graph entities (names, descriptions, external reference URLs) via `fetch_cve_mentions()` for `CVE-YYYY-NNNN` mentions and creates edges with `method=EXTERNAL_ID_MATCH`, `confidence=90`, `inferred=True`, and `detail="cve_mention:<CVE>"`:
   - `Detection` mentions CVE → `(:Detection)-[:DETECTS]->(:Vulnerability)`
   - `Malware` mentions CVE → `(:Malware)-[:EXPLOITS]->(:Vulnerability)`
   - `IntrusionSet` or `Tool` mentions CVE → `(:IntrusionSet|:Tool)-[:TARGETS]->(:Vulnerability)`
   - Any other type → `-[:RELATED_TO]->(:Vulnerability)`

Notice how OpenCTI's allowed-relationship rules show up right here: in STIX/OpenCTI, `Malware` can `exploits` a `Vulnerability`, whereas `IntrusionSet` and `Tool` `targets` it!

---

## 1.6 Data Source #3: CIRCL MISP OSINT Feed (Live Reports & IOCs)

### What is CIRCL MISP OSINT?
**CIRCL** (Computer Incident Response Center Luxembourg) publishes a free, continuously updated public MISP feed (`https://www.circl.lu/doc/misp/feed-osint`) containing real-world incident **Events**.

Each MISP Event JSON contains:
- Event metadata: `uuid`, `info` (title), `date`, publishing organization `Orgc`, TLP tags (e.g. `tlp:green`), and galaxy tags (e.g. `misp-galaxy:threat-actor="APT28"`).
- A list of **Attributes** (`ip-src`, `ip-dst`, `domain`, `hostname`, `url`, `md5`, `sha1`, `sha256`, `email-src`, `email-dst`) — both directly on the Event and nested inside MISP `Object`s — each carrying a `to_ids` boolean ("is this safe to alert on in an IDS/firewall?").

### What does `src/threatgraph/ingestion/sources/circl_misp.py` do?
1. Reads `manifest.json`, **skips event UUIDs already present in Neo4j** (`fetch_existing_report_ids()` for incremental sync), and downloads the newest events concurrently (up to `12` worker threads, capped by `--circl-limit`).
2. Emits:
   - An `:Organization` node for `Orgc`, linked via `created_by_ref`.
   - A `:Report` node carrying `published` (ISO timestamp) and static OpenCTI TLP `object_marking_refs`.
   - An `:Observable` node for every supported attribute (using `ipaddress.ip_network` to distinguish `IPv4-Addr` vs. `IPv6-Addr`, preserving exact URL case, and storing file hashes in `hashes`), keyed by its OpenCTI SCO `standard_id` so `ip-src` and `ip-dst` for the same IP converge on one node.
   - When `to_ids=True`, an `:Indicator` node carrying a real STIX pattern (e.g. `[ipv4-addr:value = '198.51.100.42']`), `pattern_type="stix"`, `x_opencti_main_observable_type`, and an OpenCTI **polynomial decay** score (`x_opencti_score`), `valid_from`, `valid_until`, and auto-`revoked` flag.
3. Links them cleanly via `OBJECT`, `BASED_ON` (confidence `90`), and `INDICATES` (galaxy tags matched against known entities, confidence `75`):

```text
  (:Organization {name: "CIRCL"})
       ^
       | created_by_ref
  (:Report {published, tlp, object_marking_refs})
       |
       +---[:OBJECT]---> (:IntrusionSet {name: "APT28"})
       |                        ^
       |                        | [:INDICATES] (from galaxy tag)
       +---[:OBJECT]---> (:Indicator {pattern, x_opencti_score, valid_until, revoked})
       |                        |
       |                        +---[:BASED_ON]---> (:Observable {IPv4/IPv6/Url/...})
       |                                                    ^
       +---[:OBJECT]----------------------------------------+
```

---

**Next:** Now that you understand the raw data and its quirks, [**Chapter 2**](02-modeling-the-knowledge-graph.md) explains how we model it inside Neo4j using OpenCTI's ontology.
