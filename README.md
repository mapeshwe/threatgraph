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

Once connected, try the copy-pasteable prompts in [docs/demo.md](docs/demo.md).

---

## Quality Checks

```bash
uv run ruff check src tests && uv run mypy src && uv run pytest -q
```
