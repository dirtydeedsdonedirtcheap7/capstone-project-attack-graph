# AWS Cloud Attack Graph

Capstone Project 2 for Sunway University. Dynamic AWS IAM attack graph & autonomous threat modeling pipeline built with Neo4j, OCSF CloudTrail ETL, CISA KEV/EPSS TTC scoring, LangGraph, and Gemini 2.5 Pro RAG. This repository contains source code, small fixtures, saved benchmark results,
figures, and a reproducibility audit. It is not a production AWS security tool.

## Evidence and scope

- The Neo4j benchmark inserts a predefined graph fixture and executes a bounded
  Cypher traversal. Its committed result is a saved artifact; a running local
  Neo4j instance is required to rerun it.
- The Beta-TTC ranking benchmark uses 12 hand-authored paths and labels. It is
  an analytical prototype, not a validation against observed cloud attacks.
- The Week 8 simulation uses in-memory code and embedded signatures. Its
  reported runtime is not cloud, LLM, or network latency.
- The Athena figure is a modeled projection, not a measured Athena query.
- LocalStack scripts create or modify local cloud-emulation resources. Inspect
  the script before running; they are not required to reproduce the saved
  analytical ranking tables.

See [CHAPTER_4_VERIFIED_EVIDENCE.md](CHAPTER_4_VERIFIED_EVIDENCE.md) for exact
results, classifications, failure cases, reproducibility notes, and figure
limitations. It distinguishes saved data, simulations, and analytical
projections; do not cite modeled values as live AWS measurements.

## Requirements

- Python 3.12 is the tested runtime.
- Graphviz `dot` is required only to regenerate diagrams. Install Graphviz for
  your operating system and ensure `dot` is on `PATH`.
- A local Neo4j server is required only for the Neo4j fixture benchmark.
- A local LocalStack endpoint is required only for the LocalStack scripts.
- The Beta-TTC benchmark fetches the CISA KEV catalog over the internet and has
  a fallback path; the saved artifact does not contain a feed-fetch timestamp.

Create an isolated virtual environment and install the packages used by the
prototype scripts:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install boto3==1.40.61 graphviz==0.21 matplotlib==3.11.2 neo4j==6.4.1 numpy==2.5.5 pandas==3.1.1 pyarrow==26.0.1 scipy==1.18.1
```

`requirements.txt` is the larger captured environment freeze and includes
packages beyond those imported by the prototype scripts. The command above is
the lean runtime set for this repository.

## Reproduce local outputs

Run commands from the repository root.

```powershell
# Recompute the publication CSV tables from the saved benchmark inputs.
python scripts\run_ablations.py

# Regenerate the charts.
python scripts\generate_charts.py

# Regenerate the Graphviz diagrams (requires Graphviz on PATH).
python scripts\generate_diagrams.py

# Run the local in-memory Week 8 simulation.
python scripts\week7\run_week8_zealot_and_rag.py
```

The Beta-TTC script makes an internet request and rewrites its saved result:

```powershell
python scripts\week7\run_week7_beta_ttc_engine.py
```

The Neo4j script writes schema/index and fixture data to its configured database;
use only an isolated local instance. Its default Bolt endpoint is
`bolt://localhost:7687`.

```powershell
python scripts\run_neo4j_graph_benchmark.py
```

Other scripts under `scripts\collectors`, `scripts\etl`, and
`scripts\provisioning` may call or mutate LocalStack. They require a local
endpoint and should be reviewed before execution. The raw CloudTrail CSV
datasets, local inventory snapshots, virtual environment, and logs are excluded
from Git; they are not needed for the saved ranking/ablation outputs.

## Repository layout

- `scripts/` — prototype, data processing, validation, and figure-generation code
- `scripts/data/fixtures/` — small controlled and synthetic event fixtures
- `artifacts/` — saved benchmark outputs
- `reports/tables/` — generated publication tables
- `figures/` — dissertation figures
- `data/` — small sample telemetry and local/generated data; bulky or local-only
  data is excluded by `.gitignore`
- `infrastructure/` — LocalStack examples and policies
