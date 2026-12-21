# threatgraph (Schema v2.0.0)

OpenCTI-aligned, Neo4j-backed grounded threat-intelligence knowledge graph for SOC and CTI analysts.

- Complete layman guide (Chapters 1–5, ASCII diagrams): [docs/chapters/README.md](docs/chapters/README.md)
- Data modeling & ingestion guide: [docs/data-modeling-and-ingestion.md](docs/data-modeling-and-ingestion.md)
- Demo prompts & Neo4j Browser queries: [docs/demo.md](docs/demo.md)

---

## Prerequisites

- **Python 3.12+** and [`uv`](https://docs.astral.sh/uv/)
- **Docker & Docker Compose** (for local Neo4j 5.26 Community)
- **Git** (to clone `MISP/misp-galaxy`)

---

## Step-by-Step Demo Setup

### 1. Configure environment & install dependencies

```bash
cp .env.example .env
# Edit .env and set a strong NEO4J_PASSWORD (and MISP_GALAXY_COMMIT if needed)

# Clone the knowledge base
git clone --depth 1 https://github.com/MISP/misp-galaxy data/misp-galaxy

# Install dependencies including local 384-d embeddings (all-MiniLM-L6-v2)
uv sync --extra embeddings
```

### 2. Start Neo4j 5 Community (localhost only)

```bash
docker compose --env-file .env -f infra/docker-compose.yml up -d
```

- Neo4j Browser: `http://127.0.0.1:7474`
- Bolt URI: `bolt://127.0.0.1:7687`

### 3. Ingest knowledge base, live evidence, and embeddings

```bash
# 1. Static knowledge base (26 misp-galaxy clusters -> Tier-0..3 resolution -> OpenCTI inference)
uv run threatgraph load

# 2. Live evidence (CISA KEV + CIRCL MISP OSINT; increase --circl-limit for deeper OSINT history)
uv run threatgraph load-evidence --circl-limit 25

# 3. Compute local 384-d vector embeddings for all entities (incremental by text_hash)
uv run threatgraph embed
```

> **Upgrading from Schema `1.0.0`?** Clear the old graph before re-ingesting so renamed relationship types (`LOCATED_AT`, `HAS`, `OBJECT`, `STIX_SIGHTING`) don't coexist with stale `1.0.0` edges:
> ```bash
> docker compose --env-file .env -f infra/docker-compose.yml down -v
> docker compose --env-file .env -f infra/docker-compose.yml up -d
> ```

### 4. Verify the graph & retrieval benchmark

```bash
uv run threatgraph count
uv run threatgraph eval
uv run threatgraph search "Fancy Bear"
```

### 5. Optional: Export a STIX 2.1 Bundle

```bash
uv run threatgraph export-stix --out bundle.json
```

---

## Connect to Claude Code / Claude Desktop (MCP, \$0 API cost)

Add this to your MCP client config (using absolute paths):

```json
{
  "mcpServers": {
    "threatgraph": {
      "command": "/abs/path/to/threatgraph/.venv/bin/threatgraph",
      "args": ["mcp"],
      "env": {
        "NEO4J_URI": "bolt://127.0.0.1:7687",
        "NEO4J_USER": "neo4j",
        "NEO4J_PASSWORD": "<your-password>"
      }
    }
  }
}
```

Once connected, try the copy-pasteable prompts below — or open [docs/demo.md](docs/demo.md) for all **8 full SOC playbooks** and Neo4j Browser Cypher queries.

---

## SOC Prompts to Try

| SOC Workflow | Copy-Pasteable Prompt | Tools & Value |
|---|---|---|
| **3 AM Alert Triage** | *"We got an alert for credential dumping against LSASS memory via `comsvcs.dll`. Use `hybrid_search` to find the technique, malware, and detections, list high-severity Windows rules, and show explicit (`explicit_only=true`) `USES` edges with `ENT:`/`EDGE:` IDs."* | `hybrid_search`, `get_detections`, `get_relationships` — fuses BM25 + vector + exact lookup with grounded citations. |
| **CISO Exposure Brief** | *"Which intrusion sets originate from `KP` and target `Financial` in `US`? For **Lazarus Group** (`G0032`), rank the top 10 mitigations (with sub-technique roll-ups) and list post-initial-access Windows coverage gaps."* | `get_targeting`, `get_actor_mitigations`, `get_coverage_gaps` — finds *missing* detections (impossible in plain RAG). |
| **Multi-Vendor Attribution** | *"Resolve `'Forest Blizzard'`, `'Fancy Bear'`, and `'Sednit'`. Show vendor-coined aliases and `SAME_AS` links, then compare `USES`/`TARGETS` with `explicit_only=true` vs. `explicit_only=false`."* | `resolve_entity`, `get_entity`, `get_relationships` — separates raw facts from OpenCTI-inferred edges. |
| **Emergency KEV Triage** | *"Look up **CVE-2022-38028**. Show connected actors, malware, and detections, and run `find_paths` (up to 4 hops) from **APT28** to that CVE with per-hop provenance."* | `get_relationships`, `find_paths` — traces live CISA KEV vulns to actors and hunt rules. |
| **Trust & Safety Gate** | *"Resolve **Shadow** without specifying a type, then tell me what the graph knows about **PhantomVortex-999**."* | `resolve_entity` — proves ambiguity gating (`ambiguous: true`) and clean refusal (`found: false`). |

---

## Deploying on AWS EC2 (`t3.large`)

The steps above work as-is on a **`t3.large` (2 vCPUs, 8 GB RAM)** at the default `--circl-limit 25` demo scope (~4.5–5.5 GB peak RAM). On a fresh **Ubuntu 24.04 LTS** instance:

- **Disk:** Use at least a **30 GB `gp3`** EBS volume (Ubuntu's default 8 GB root volume is too small for Docker + Neo4j + `misp-galaxy` + PyTorch).
- **Security Group:** Allow SSH (`22`) from your IP only; keep `7474` and `7687` closed publicly.
- **Bootstrap:**
  ```bash
  sudo fallocate -l 4G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
  sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2 git
  sudo usermod -aG docker $USER && newgrp docker
  curl -LsSf https://astral.sh/uv/install.sh | sh
  ```
- **Access Neo4j Browser / MCP over SSH tunnel:**
  ```bash
  ssh -L 7474:127.0.0.1:7474 -L 7687:127.0.0.1:7687 ubuntu@<EC2_PUBLIC_IP>
  ```

---

## Quality Checks

```bash
uv run ruff check src tests && uv run mypy src && uv run pytest -q
```
