# Chapter 4: Verified Evidence and Reproducibility Audit

**Audit date:** 2026-12-21  
**Project root:** `C:\Users\mad\Documents\VSCode\aws-cloud-attack-graph`  
**Evidence rule:** Values below are copied from repository files or reproduced by the read-only commands and scripts listed here. `NOT_FOUND_IN_REPO` means no raw value or result was present to verify. No missing latency values were estimated.

## 1. Ground-truth inventory and scope classification

The inventory below enumerates every discovered project `.py`, `.ipynb`, `.json`, and `.csv` file individually. It excludes `.venv`, `.git`, and `__pycache__`. Other requested evidence types are listed afterward. `LIVE_RUNNABLE` means a run was observed; `RUNNABLE_STATIC_INSPECTION_ONLY` means source, dependencies, and local inputs support runnability, but no execution result was authorized/observed. **No result is claimed for approval-gated runs.**

| File class | Count | Status summary |
|---|---:|---|
| Python scripts | 18 | `SAVED_ARTIFACT_ONLY`: 9; `LIVE_RUNNABLE`: 6; `RUNNABLE_STATIC_INSPECTION_ONLY`: 1; `IN_MEMORY_SIMULATION`: 1; `UNIMPLEMENTED_OR_STUB`: 1 |
| JSON files | 32 | `SAVED_ARTIFACT_ONLY`: 16; `IN_MEMORY_SIMULATION`: 12; `ANALYTICAL_MODEL_ONLY`: 2; `UNIMPLEMENTED_OR_STUB`: 1; `NON_EXPERIMENTAL_CONFIGURATION`: 1 |
| CSV files | 7 | `SAVED_ARTIFACT_ONLY`: 4; `ANALYTICAL_MODEL_ONLY`: 3 |
| Parquet files | 1 | `SAVED_ARTIFACT_ONLY`: 1 |
| Log files | 1 | `SAVED_ARTIFACT_ONLY`: 1 |
| PNG figures | 6 | `ANALYTICAL_MODEL_ONLY`: 2; `IN_MEMORY_SIMULATION`: 1; `SAVED_ARTIFACT_ONLY`: 1; `UNIMPLEMENTED_OR_STUB`: 2 |
| Notebook files | 0 | `NOT_FOUND_IN_REPO` |

### Python scripts (18)

| File | Status | Evidence / limitation |
|---|---|---|
| `infrastructure/localstack/lambda_function.py` | `UNIMPLEMENTED_OR_STUB` | Handler returns a fixed HTTP 200 body; no processing or invocation evidence. |
| `infrastructure/localstack/setup_iam.py` | `SAVED_ARTIFACT_ONLY` | State-changing LocalStack setup; service is offline; related inventory exists. Not run. |
| `scripts/collectors/collect_resources.py` | `SAVED_ARTIFACT_ONLY` | Requires LocalStack at `localhost:4566`; saved inventory/baseline outputs exist; service is offline. |
| `scripts/collectors/generate_test_events.py` | `SAVED_ARTIFACT_ONLY` | Saved event files exist. Source has a `NameError` at line 29 (`CONTROLLED`/`SIMULATED` undefined) and also performs LocalStack/S3 writes. Not run. |
| `scripts/etl/generate_cloudtrail_events.py` | `SAVED_ARTIFACT_ONLY` | Synthetic sample exists; S3 upload requires offline LocalStack. |
| `scripts/etl/ocsf_normalizer_etl.py` | `SAVED_ARTIFACT_ONLY` | Four-row Parquet output exists; fresh ETL requires offline LocalStack. |
| `scripts/generate_charts.py` | `LIVE_RUNNABLE` | Ran successfully; Figure 4.2 reads the Beta-TTC artifact, while Figure 4.3 uses hard-coded model inputs. |
| `scripts/generate_diagrams.py` | `LIVE_RUNNABLE` | Ran successfully after adding installed Graphviz directory to `PATH`. |
| `scripts/normalizer/normalizer.py` | `RUNNABLE_STATIC_INSPECTION_ONLY` | Local input exists, all 9 resource records use supported types, and the script has no service dependency. Execution was denied by the workspace approval gate; **the expected output and successful run are unverified**. |
| `scripts/provisioning/create_compute_resources.py` | `SAVED_ARTIFACT_ONLY` | State-changing LocalStack resource provisioning; offline service and saved sandbox snapshot. Not run. |
| `scripts/provisioning/create_enterprise_resources.py` | `SAVED_ARTIFACT_ONLY` | State-changing LocalStack provisioning; offline service and saved inventory. Not run. |
| `scripts/run_ablations.py` | `LIVE_RUNNABLE` | Ran against saved benchmark inputs and produced five CSVs; does not call cloud/database services. |
| `scripts/run_neo4j_graph_benchmark.py` | `SAVED_ARTIFACT_ONLY` | Fresh run failed with connection refused on localhost:7687; saved summary JSON exists. |
| `scripts/validation/normalize_test_events.py` | `SAVED_ARTIFACT_ONLY` | A prior normalized JSON output exists. Fresh execution was denied by the workspace approval gate because the script writes that output; **no fresh normalization result is claimed**. |
| `scripts/validation/validate_normalized_events.py` | `LIVE_RUNNABLE` | Read-only run completed: structural validation passed with one semantic warning. |
| `scripts/validation/validate_test_events.py` | `LIVE_RUNNABLE` | Read-only run completed with missing-field and simulated-label warnings. |
| `scripts/week7/run_week7_beta_ttc_engine.py` | `LIVE_RUNNABLE` | Previously ran successfully and recorded a live KEV fetch; the 12-path portfolio remains synthetic/analytical. |
| `scripts/week7/run_week8_zealot_and_rag.py` | `IN_MEMORY_SIMULATION` | In-memory state-machine/event generation and signature matching; no LLM, AWS, Bedrock, or network call. |

### JSON files (32)

| File | Status | Evidence / limitation |
|---|---|---|
| `.vscode/settings.json` | `NON_EXPERIMENTAL_CONFIGURATION` | Editor configuration only (`git.ignoreLimitWarning`), not an experimental result. |
| `artifacts/neo4j_cypher_benchmark.json` | `SAVED_ARTIFACT_ONLY` | Six paths and aggregate latency; service offline and raw samples absent. |
| `artifacts/week7_beta_ttc_benchmark.json` | `ANALYTICAL_MODEL_ONLY` | Twelve hand-authored benchmark paths and labels; KEV count is live, not cloud-path ground truth. |
| `artifacts/week8_zealot_rag_validation.json` | `IN_MEMORY_SIMULATION` | Five synthetic events and embedded-signature classification. |
| `data/normalized/ocsf-3001/normalized_test_events.json` | `SAVED_ARTIFACT_ONLY` | Ten saved records (6 LocalStack/controlled, 4 synthetic/simulated); one expected-denial mismatch. |
| `data/processed/baseline_a_cvss.json` | `ANALYTICAL_MODEL_ONLY` | Four hand-defined paths scored with a CVSS-derived resistance formula. |
| `data/raw/iam_inventory.json` | `UNIMPLEMENTED_OR_STUB` | Empty JSON list; no IAM records. |
| `data/raw/inventory/aws_inventory.json` | `SAVED_ARTIFACT_ONLY` | Nine-resource inventory marked `source: localstack`, `simulation: false`; collection time `2026-11-18T08:01:40.301098+00:00`. |
| `data/raw/sandbox_inventory.json` | `SAVED_ARTIFACT_ONLY` | LocalStack snapshot dated `2026-11-18T09:45:23.395337+00:00`; 5 users, 3 groups, 6 roles, 1,511 policies, 1 EC2 instance, 1 Lambda function, 4 buckets. |
| `data/raw/test-events/controlled/denied_events.json` | `SAVED_ARTIFACT_ONLY` | Saved LocalStack-marked record; expected denial, actual `SUCCESS`/HTTP 200. |
| `data/raw/test-events/controlled/iam_events.json` | `SAVED_ARTIFACT_ONLY` | Two saved LocalStack-marked controlled records. |
| `data/raw/test-events/controlled/lambda_events.json` | `SAVED_ARTIFACT_ONLY` | One saved LocalStack-marked controlled record. |
| `data/raw/test-events/controlled/s3_events.json` | `SAVED_ARTIFACT_ONLY` | Two saved LocalStack-marked controlled records. |
| `data/raw/test-events/simulated/cross_account_access.json` | `IN_MEMORY_SIMULATION` | One generated synthetic scenario. |
| `data/raw/test-events/simulated/permission_denied_sequence.json` | `IN_MEMORY_SIMULATION` | Two generated synthetic scenarios. |
| `data/raw/test-events/simulated/unusual_role_assumption.json` | `IN_MEMORY_SIMULATION` | One generated synthetic scenario. |
| `data/telemetry/sample_normalized_ocsf.json` | `IN_MEMORY_SIMULATION` | Normalized sample derived from constructed telemetry, not an independently verified AWS export. |
| `data/telemetry/sample_raw_cloudtrail.json` | `IN_MEMORY_SIMULATION` | Constructed sample in `generate_cloudtrail_events.py`, not an independently verified AWS CloudTrail export. |
| `scripts/data/fixtures/controlled/denied_events.json` | `SAVED_ARTIFACT_ONLY` | Saved controlled fixture; its denial event is marked `SUCCESS`. |
| `scripts/data/fixtures/controlled/iam_events.json` | `SAVED_ARTIFACT_ONLY` | Two saved controlled fixture records marked `source: localstack`. |
| `scripts/data/fixtures/controlled/lambda_events.json` | `SAVED_ARTIFACT_ONLY` | One saved controlled fixture record marked `source: localstack`. |
| `scripts/data/fixtures/controlled/s3_events.json` | `SAVED_ARTIFACT_ONLY` | Two saved controlled fixture records marked `source: localstack`. |
| `scripts/data/fixtures/simulated/cross_account_access.json` | `IN_MEMORY_SIMULATION` | One synthetic fixture with ground-truth label. |
| `scripts/data/fixtures/simulated/permission_denied_sequence.json` | `IN_MEMORY_SIMULATION` | Two synthetic fixtures with ground-truth labels. |
| `scripts/data/fixtures/simulated/unusual_role_assumption.json` | `IN_MEMORY_SIMULATION` | One synthetic fixture with ground-truth label. |
| `scripts/data/raw/test-events/controlled/denied_events.json` | `SAVED_ARTIFACT_ONLY` | Saved controlled record marked `source: localstack`; denial mismatch persists. |
| `scripts/data/raw/test-events/controlled/iam_events.json` | `SAVED_ARTIFACT_ONLY` | Two saved controlled records marked `source: localstack`. |
| `scripts/data/raw/test-events/controlled/lambda_events.json` | `SAVED_ARTIFACT_ONLY` | One saved controlled record marked `source: localstack`. |
| `scripts/data/raw/test-events/controlled/s3_events.json` | `SAVED_ARTIFACT_ONLY` | Two saved controlled records marked `source: localstack`. |
| `scripts/data/raw/test-events/simulated/cross_account_access.json` | `IN_MEMORY_SIMULATION` | One saved generated synthetic scenario. |
| `scripts/data/raw/test-events/simulated/permission_denied_sequence.json` | `IN_MEMORY_SIMULATION` | Two saved generated synthetic scenarios. |
| `scripts/data/raw/test-events/simulated/unusual_role_assumption.json` | `IN_MEMORY_SIMULATION` | One saved generated synthetic scenario. |

### CSV files (7)

| File | Status | Evidence / limitation |
|---|---|---|
| `data/raw/cloudtrail/dec12_18features.csv` | `SAVED_ARTIFACT_ONLY` | Static dataset, 1,939,207 data rows and 18 columns; no project script reference found. |
| `data/raw/cloudtrail/nineteenFeaturesDf.csv` | `SAVED_ARTIFACT_ONLY` | Static dataset, 1,939,207 data rows and 19 columns; no project script reference found. |
| `reports/tables/chapter4_ablation_metrics.csv` | `ANALYTICAL_MODEL_ONLY` | Three computed ranking ablations; latency is `NOT_FOUND_IN_REPO`. |
| `reports/tables/chapter4_beta_ttc_ranking.csv` | `ANALYTICAL_MODEL_ONLY` | Twelve-path ranking derived from the saved Beta-TTC analytical benchmark. |
| `reports/tables/chapter4_beta_ttc_sensitivity.csv` | `ANALYTICAL_MODEL_ONLY` | Saved model outputs across four Beta parameter pairs for 12 paths. |
| `reports/tables/chapter4_neo4j_candidates.csv` | `SAVED_ARTIFACT_ONLY` | Six candidate paths extracted from the saved Neo4j result; no fresh database run. |
| `reports/tables/chapter4_neo4j_latency_distribution.csv` | `SAVED_ARTIFACT_ONLY` | Saved summary fields plus explicit `NOT_FOUND_IN_REPO` for missing distribution statistics. |

### Other files, figures, and absent notebooks

| File | Status | Evidence / limitation |
|---|---|---|
| `data/normalized/cloudtrail_ocsf.parquet` | `SAVED_ARTIFACT_ONLY` | Four records (3 class UID 6003, 1 class UID 3001); producing ETL requires offline LocalStack. |
| `data/raw/cloudtrail/aws-cloudtrails-dataset-from-flaws-cloud.zip` | `SAVED_ARTIFACT_ONLY` | Static archive containing the two CloudTrail CSV datasets. |
| `infrastructure/localstack/lambda_function.zip` | `UNIMPLEMENTED_OR_STUB` | Contains fixed-response handler; no processing or invocation evidence. |
| `s3-debug.log` | `SAVED_ARTIFACT_ONLY` | Historical LocalStack/AWS CLI log; `BucketAlreadyExists` and `TypeError` recorded. |
| `figures/Figure_3_1_Architecture.png` | `UNIMPLEMENTED_OR_STUB` | Conceptual figure with unsupported implementation and metric claims. |
| `figures/Figure_3_2_Metamodel.png` | `UNIMPLEMENTED_OR_STUB` | Conceptual graph metamodel, not an observed output. |
| `figures/Figure_4_1_Subgraph_P01.png` | `IN_MEMORY_SIMULATION` | Visualization of the hard-coded Neo4j fixture, not a fresh database capture. |
| `figures/Figure_4_2_Rank_and_Sensitivity.png` | `ANALYTICAL_MODEL_ONLY` | Plot of the saved 12-path Beta-TTC benchmark. |
| `figures/Figure_4_3_Athena_Cost_Scaling.png` | `ANALYTICAL_MODEL_ONLY` | Literal projected scan volumes/costs; no Athena query was run. |
| `figures/neo4j/bob.png` | `SAVED_ARTIFACT_ONLY` | Existing graph screenshot; capture metadata absent and labels truncated. |
| `implementation plan.txt` | `UNIMPLEMENTED_OR_STUB` | Aspirational plan, not implementation evidence. |
| Notebook files (`*.ipynb`) | `NOT_FOUND_IN_REPO` | No notebook files found. |

`requirements.txt` is configuration, not an experimental result artifact; it is a large pinned environment snapshot.

## 2. Expanded empirical tables (exact repository values)

### 2.1 Neo4j traversal and attack paths

The saved result is **not a fresh run in this audit**. The attempted command failed with `neo4j.exceptions.ServiceUnavailable` / Windows `WinError 10061` for both `::1:7687` and `127.0.0.1:7687`. The query script defaults to `bolt://localhost:7687` and inserts a hard-coded graph before traversal (`scripts/run_neo4j_graph_benchmark.py:L7`, `L22-L65`, `L67-L78`). It does not collect AWS resources from LocalStack.

| # | Entry principal | Target | Hops | Exact edge sequence | Saved source |
|---:|---|---|---:|---|---|
| 1 | bob | AdminRole | 2 | `ATTACHED_TO -> PASS_ROLE` | `artifacts/neo4j_cypher_benchmark.json:L11-L18` |
| 2 | raynor-rollback | AdminRole | 2 | `ATTACHED_TO -> PRIVILEGE_TO` | `artifacts/neo4j_cypher_benchmark.json:L20-L27` |
| 3 | bob | ecv-prod-audit-vault | 3 | `ATTACHED_TO -> PASS_ROLE -> PRIVILEGE_TO` | `artifacts/neo4j_cypher_benchmark.json:L29-L36` |
| 4 | raynor-rollback | ecv-prod-audit-vault | 3 | `ATTACHED_TO -> PRIVILEGE_TO -> PRIVILEGE_TO` | `artifacts/neo4j_cypher_benchmark.json:L39-L46` |
| 5 | bob | AdminRole | 4 | `ATTACHED_TO -> PRIVILEGE_TO -> USES_PROFILE -> ASSUMES_ROLE` | `artifacts/neo4j_cypher_benchmark.json:L49-L56` |
| 6 | bob | ecv-prod-audit-vault | 5 | `ATTACHED_TO -> PRIVILEGE_TO -> USES_PROFILE -> ASSUMES_ROLE -> PRIVILEGE_TO` | `artifacts/neo4j_cypher_benchmark.json:L60-L67` |

The same six rows are exported to [chapter4_neo4j_candidates.csv](reports/tables/chapter4_neo4j_candidates.csv).

| Statistic | Exact value | Evidence |
|---|---:|---|
| Intended measured query runs, n | 50 | `run_neo4j_graph_benchmark.py:L95-L100` (`range(50)`); the artifact does not store a run count or samples. |
| Mean | 13.43 ms | `artifacts/neo4j_cypher_benchmark.json:L3`, key `cypher_k6_mean_ms` |
| Median | 10.64 ms | `artifacts/neo4j_cypher_benchmark.json:L4`, key `cypher_k6_median_ms` |
| Standard deviation | `NOT_FOUND_IN_REPO` | No raw samples or standard deviation key |
| Minimum | `NOT_FOUND_IN_REPO` | No raw samples or minimum key |
| p90 | `NOT_FOUND_IN_REPO` | No raw samples or p90 key |
| p95 (as saved) | 22.0 ms | `artifacts/neo4j_cypher_benchmark.json:L5`, key `cypher_k6_p95_ms` |
| p99 | `NOT_FOUND_IN_REPO` | No raw samples or p99 key |
| Maximum | 52.99 ms | `artifacts/neo4j_cypher_benchmark.json:L6`, key `cypher_k6_max_ms` |
| Graph setup/ingestion timer | 6782.72 ms | `artifacts/neo4j_cypher_benchmark.json:L2`, key `graph_ingestion_ms` |

The script times five warm-ups followed by 50 calls and persists only aggregate values (`L90-L112`); its p95 code is `sorted(latencies_ms)[int(0.95 * len(latencies_ms)) - 1]` (`L108`), which selects zero-based index 46 when n=50. Thus **n=50 is the configured loop count, not an artifact-preserved sample count**; the exact full distribution cannot be reconstructed. The `graph_ingestion_ms` timer begins before session creation and includes schema queries plus topology ingestion (`L82-L87`), so it is not an isolated node-write duration. The saved latency CSV explicitly preserves missing values as `NOT_FOUND_IN_REPO`: [chapter4_neo4j_latency_distribution.csv](reports/tables/chapter4_neo4j_latency_distribution.csv).

### 2.2 Beta-TTC ranking evaluation

The auditable benchmark contains P01–P12 in `scripts/week7/run_week7_beta_ttc_engine.py:L11-L169`; its saved output is `artifacts/week7_beta_ttc_benchmark.json`. Static rank below is recomputed by sorting saved `cvss_sum` descending, matching `static_ranked` at source `L245`; dynamic rank and TTC are the saved output values. Rank delta is defined here as **static rank minus dynamic rank**; positive means the dynamic rank moved closer to rank 1.

| Path | CVSS sum | Static rank | Dynamic Beta-TTC (days) | Dynamic rank | Rank delta | Label | Source record |
|---|---:|---:|---:|---:|---:|:---:|---|
| P03 | 13.6 | 10 | 30.36 | 1 | +9 | [A] | `artifacts/week7_beta_ttc_benchmark.json:L19-L31` |
| P08 | 15.1 | 6 | 31.1 | 2 | +4 | [A] | `artifacts/week7_beta_ttc_benchmark.json:L32-L44` |
| P02 | 14.2 | 8 | 37.96 | 3 | +5 | [A] | `artifacts/week7_beta_ttc_benchmark.json:L45-L57` |
| P09 | 12.8 | 11 | 43.65 | 4 | +7 | [A] | `artifacts/week7_beta_ttc_benchmark.json:L58-L70` |
| P01 | 15.8 | 5 | 44.35 | 5 | 0 | [A] | `artifacts/week7_beta_ttc_benchmark.json:L71-L83` |
| P04 | 14.9 | 7 | 50.99 | 6 | +1 | [A] | `artifacts/week7_beta_ttc_benchmark.json:L84-L96` |
| P11 | 13.9 | 9 | 59.06 | 7 | +2 | [A] | `artifacts/week7_beta_ttc_benchmark.json:L97-L109` |
| P12 | 11.4 | 12 | 138.12 | 8 | +4 | [N] | `artifacts/week7_beta_ttc_benchmark.json:L110-L122` |
| P05 | 16.4 | 4 | 156.28 | 9 | -5 | [N] | `artifacts/week7_beta_ttc_benchmark.json:L123-L135` |
| P07 | 19.1 | 1 | 187.47 | 10 | -9 | [N] | `artifacts/week7_beta_ttc_benchmark.json:L136-L148` |
| P06 | 18.2 | 2 | Infinity | 11 | -9 | [N] | `artifacts/week7_beta_ttc_benchmark.json:L149-L161` |
| P10 | 17.5 | 3 | Infinity | 12 | -9 | [N] | `artifacts/week7_beta_ttc_benchmark.json:L162-L174` |

The publication CSV is [chapter4_beta_ttc_ranking.csv](reports/tables/chapter4_beta_ttc_ranking.csv). `[A]` and `[N]` are the source field `actionable_gt` (`true`/`false`).

**Metric formulas in the implementation** (`run_week7_beta_ttc_engine.py:L211-L227`):

- `Precision@5 = sum(relevance[0:5]) / 5`, with relevance equal to 1 iff `actionable_gt` is true.
- `MRR = 1 / rank(first relevant item)`; zero if none is relevant.
- `DCG@5 = Σ(i=0..4) relevance[i] / log2(i + 2)`.
- `NDCG@5 = DCG@5 / IDCG@5`, where `IDCG@5` is the same formula after sorting binary relevance in descending order.

The script reports metrics rounded to three decimals. The saved JSON reports Baseline CVSS `Precision@5=0.2`, `MRR=0.2`, `NDCG@5=0.131`, and Dynamic Beta-TTC `1.0`, `1.0`, `1.0` (`artifacts/week7_beta_ttc_benchmark.json:L4-L15`). `run_ablations.py` independently recomputes these from the path labels and asserts the rounded full-ranking metrics agree with the saved artifact.

### 2.3 Adversary-skill sensitivity

Exact saved outputs for all four parameter pairs used in `run_week7_beta_ttc_engine.py:L239-L242`; `Infinity` is the serialized value for SCP-blocked paths. The table is also exported as [chapter4_beta_ttc_sensitivity.csv](reports/tables/chapter4_beta_ttc_sensitivity.csv).

| Path | Default Beta(1.5,2) days | Novice Beta(2,5) days | Moderate Beta(2,2) days | Expert/APT Beta(5,2) days | Source |
|---|---:|---:|---:|---:|---|
| P03 | 30.36 | 37.39 | 26.49 | 18.18 | `artifacts/week7_beta_ttc_benchmark.json:L19-L31` |
| P08 | 31.1 | 38.3 | 27.14 | 18.62 | `artifacts/week7_beta_ttc_benchmark.json:L32-L44` |
| P02 | 37.96 | 46.76 | 33.13 | 22.73 | `artifacts/week7_beta_ttc_benchmark.json:L45-L57` |
| P09 | 43.65 | 53.76 | 38.09 | 26.13 | `artifacts/week7_beta_ttc_benchmark.json:L58-L70` |
| P01 | 44.35 | 54.62 | 38.7 | 26.55 | `artifacts/week7_beta_ttc_benchmark.json:L71-L83` |
| P04 | 50.99 | 62.8 | 44.49 | 30.53 | `artifacts/week7_beta_ttc_benchmark.json:L84-L96` |
| P11 | 59.06 | 72.73 | 51.53 | 35.36 | `artifacts/week7_beta_ttc_benchmark.json:L97-L109` |
| P12 | 138.12 | 170.1 | 120.53 | 82.7 | `artifacts/week7_beta_ttc_benchmark.json:L110-L122` |
| P05 | 156.28 | 192.47 | 136.37 | 93.57 | `artifacts/week7_beta_ttc_benchmark.json:L123-L135` |
| P07 | 187.47 | 230.88 | 163.59 | 112.24 | `artifacts/week7_beta_ttc_benchmark.json:L136-L148` |
| P06 | Infinity | Infinity | Infinity | Infinity | `artifacts/week7_beta_ttc_benchmark.json:L149-L161` |
| P10 | Infinity | Infinity | Infinity | Infinity | `artifacts/week7_beta_ttc_benchmark.json:L162-L174` |

The source computes the default with `alpha=1.5, beta_param=2.0`; sensitivity pairs are `(2.0,5.0)`, `(2.0,2.0)`, and `(5.0,2.0)`. It uses 64-point Gauss-Legendre quadrature, `gamma_intel=0.35`, and default `psi_ocsf=0.68` (`run_week7_beta_ttc_engine.py:L184-L209`). The formula returns infinity immediately for `scp_blocked`; otherwise it multiplies `base_effort_days`, the Beta-distributed expected skill-effort factor, the KEV/EPSS exponential multiplier, and the OCSF-anomaly multiplier, then rounds the stored result to two decimals.

The artifact says `kev_feed_status: live_fetched` and `total_kev_catalog_size: 1861` (`artifacts/week7_beta_ttc_benchmark.json:L2-L3`). **Fetch timestamp: `NOT_FOUND_IN_REPO`**; no fetch timestamp is serialized. `EPSS_API_URL` is declared in source (`L9`) but not called; EPSS values are present as benchmark inputs.

### 2.4 Week 8 simulation / RAG output

| Output | Exact saved value | Source |
|---|---|---|
| Synthetic events analyzed | `rag_detection_summary.total_events_analyzed = 5` | `artifacts/week8_zealot_rag_validation.json:L26-L27` |
| Unique MITRE ATT&CK IDs | `rag_detection_summary.unique_mitre_techniques_mapped = ["T1078.004", "T1098.003", "T1552.005"]` | `artifacts/week8_zealot_rag_validation.json:L28-L32` |
| Recorded timing | `simulation_latency_ms = 0.11 ms` | `artifacts/week8_zealot_rag_validation.json:L3` |
| Agent trace stages | ReconAgent, ExploitAgent, PrivilegeEscalationAgent, SupervisorAgent | `artifacts/week8_zealot_rag_validation.json:L4-L26` |

Interpretation: `simulation_latency_ms` is the measured time for deterministic in-memory simulation/event-trace generation, not live cloud or agent latency. The timer covers `run_simulation()` only (`run_week8_zealot_and_rag.py:L76-L116`); it stops before `rag_mitre_classifier()` is called in `main()` (`L120-L175`). The classifier is nested loops over an embedded API-signature list, not an LLM/RAG API call. The `0.11 ms` value excludes model inference, network latency, and cloud execution. The simulation logic is deterministic, although generated UUIDs and current timestamps vary between runs.

### 2.5 Other saved numerical evidence

`data/processed/baseline_a_cvss.json` is a separate four-path dataset. Its exact scores are PATH-02 `1.2`, PATH-01 `2.2`, PATH-04 `2.5`, and PATH-03 `8.7` in `cvss_resistance_score` (`L3-L28`). Its source computes `sum(10.0 - STATIC_CVSS_MAPPING[flaw])` and sorts **ascending** (`scripts/collectors/collect_resources.py:L13-L21`, `L83-L98`). Do not combine this four-path resistance-score rank with the Week 7 twelve-path `cvss_sum`-descending rank.

The Athena cost chart has literal scan volumes `[1.9531, 0.2289, 0.1526, 0.0381]` TB and costs `[$9.7656, $1.1444, $0.7629, $0.1907]` (`scripts/generate_charts.py:L100-L124`). These are modeled inputs, not recorded Athena runs.

## 3. Failure-case and edge-case analysis

### Ranking errors against the embedded labels

- Static CVSS top five are P07, P06, P10, P05, and P01. Four of those five are `[N]`: P07, P06, P10, and P05. This matches the saved baseline `Precision@5=0.2`. P06 (18.2) and P10 (17.5) have `scp_blocked: true`, but their static score does not encode that feasibility condition. P05 is the staging `s3:GetObject`/`ConfigSecretRead` path (CVSS sum 16.4, EPSS 0.041, no KEV, no anomaly, base effort 118.5 days); P07 is the dormant ECS/ECR path (CVSS sum 19.1, EPSS 0.038, no KEV, no anomaly, base effort 142.0 days). Both are labeled non-actionable without being SCP-blocked. These are benchmark definitions, not independently adjudicated outcomes (`run_week7_beta_ttc_engine.py:L66-L105`, `artifacts/week7_beta_ttc_benchmark.json:L123-L148`).
- Dynamic Beta-TTC ranks actionable P04 at #6 (50.99 days) and P11 at #7 (59.06 days). Both have `ocsf_anomaly: false`, so they do not receive the `psi_ocsf=0.68` telemetry multiplier. Their `base_effort_days` are 68.0 and 78.4; their saved KEV/EPSS values are true/0.961 and true/0.948. These are the recorded model inputs, not proof of real-world compromise timing.
- The full dynamic top five are all labeled `[A]`, but only five of seven `[A]` paths fit in the top five. The defensible claim is “all top-five paths are labeled actionable,” not “all actionable paths are in the top five.”
- P06 and P10 both have `Infinity` TTC, yet the saved artifact assigns ordinal ranks 11 and 12. This is a stable list-order tie, not evidence that one blocked path is riskier than the other; the report retains the stored order without inventing a tie-break.
- The 12 `actionable_gt` values, `cvss_sum`, EPSS, anomaly, and base-effort values are embedded benchmark inputs (`run_week7_beta_ttc_engine.py:L11-L169`); perfect ranking metrics are therefore benchmark metrics, not independently validated production performance.

### Code/data and operational failure modes

1. **Services offline:** Current read-only TCP checks found `localhost:4566` unreachable (LocalStack) and `localhost:7687` unreachable (Neo4j). The Neo4j rerun failed with `WinError 10061`; the LocalStack-dependent collectors/ETL/provisioners were not run.
2. **No raw Neo4j latency sample vector:** only mean, median, p95, max and graph setup time are saved. `std`, `min`, p90, p99 and the actual sample vector are `NOT_FOUND_IN_REPO`. The current script's `p95` index expression is not an explicit NumPy percentile calculation.
3. **KEV fallback and time dependence:** `fetch_live_kev_sample()` catches `Exception` and substitutes a cached count of 1240 with an empty set (`run_week7_beta_ttc_engine.py:L172-L181`). The output's `live_fetched` status shows the saved run was not this fallback. The per-path update only sets `kev_listed=True` when matched; it does not set an existing true value false when a feed no longer contains a CVE (`L235-L238`). No feed timestamp is saved.
4. **No live EPSS enrichment:** `EPSS_API_URL` is declared but unused; the EPS scores are static inputs. The chart/diagram should not imply that current EPSS data was queried.
5. **Controlled denial failed:** the `denied_events` saved record is `SUCCESS`, has no error code, and HTTP 200, although its `expectedOutcome` is `ACCESS_DENIED` (`data/normalized/ocsf-3001/normalized_test_events.json:L1-L16`). Read-only `validate_normalized_events.py` reported: `WARNING: Event 1: Expected denial but actual result succeeded`. Structural validation passed; semantic validation did not.
6. **Raw-event validator schema mismatch:** running `validate_test_events.py` reported `Missing ['eventName', 'eventSource']` and `UNKNOWN` for all 10 input events, plus no recognized simulated label for the 4 synthetic records. The generator emits snake_case `event_name` and `service` (`scripts/collectors/generate_test_events.py:L42-L55`, `L188-L204`), while the validator requires camelCase `eventName` and `eventSource` (`scripts/validation/validate_test_events.py:L15-L18`, `L57-L76`).
7. **Generator NameError:** `generate_test_events.py:L22-L29` defines `CONTROLLED_DIR` and `SIMULATED_DIR` but then references undefined `CONTROLLED` and `SIMULATED` at line 29. No attempt was made to run it because it also creates an S3 bucket.
8. **Historical S3 log:** `s3-debug.log:L221-L243` contains LocalStack `BucketAlreadyExists`; line 285 contains `TypeError: argument of type 'NoneType' is not iterable` in the AWS CLI error handling.
9. **Nondeterminism:** no random-seed initialization was found under `scripts/`. Synthetic generation uses `uuid.uuid4()` and `datetime.now()` (`generate_test_events.py:L45-L48`, `L188-L196`; `run_week8_zealot_and_rag.py:L65-L67`).
10. **Approval-gated local writes:** attempts to run `normalizer.py` and `normalize_test_events.py` were denied by the workspace approval gate. They were not retried or reproduced by another method. `run_ablations.py` is read-only with respect to source artifacts and writes only its requested report tables.

## 4. Ablation protocols (only computable rows)

The new [run_ablations.py](scripts/run_ablations.py) reads saved Beta-TTC output and source benchmark records, performs no cloud/database calls, and writes [chapter4_ablation_metrics.csv](reports/tables/chapter4_ablation_metrics.csv). It recomputes the saved full-ranking metrics and asserts the three-decimal values match the artifact.

| Ablation | Precision@5 | MRR | NDCG@5 | Latency | Basis |
|---|---:|---:|---:|---|---|
| Static CVSS only | 0.2 | 0.2 | 0.13120507751234178 | `NOT_FOUND_IN_REPO` | Sort saved `cvss_sum` descending |
| Beta-TTC without KEV term | 1.0 | 1.0 | 1.0 | `NOT_FOUND_IN_REPO` | Recompute current saved path inputs with `kev_listed=False`; static EPSS and OCSF inputs retained |
| Full Beta-TTC | 1.0 | 1.0 | 1.0 | `NOT_FOUND_IN_REPO` | Saved full Beta-TTC order and benchmark labels |

**Graph-hop-count-only:** `NOT_IMPLEMENTED_IN_REPO` as a ranking method. The paths contain a `hops` field, but no hop-only ranker or defined tie-break exists; no row was fabricated.  
**Latency ablations:** `NOT_FOUND_IN_REPO`; no code logs component-level latency for KEV, EPSS, OCSF, ranking, or ablation variants. The separate Neo4j latency is not a Beta-TTC scoring latency and is not reused here.

## 5. Reproducibility specifications

### Runtime and hardware observed

| Item | Observed value |
|---|---|
| Python | 3.12.10, 64-bit |
| OS | Microsoft Windows 11 Pro, 10.0.26300, build 26300 |
| CPU | AMD Ryzen 7 PRO 5850U with Radeon Graphics; 16 logical processors |
| Visible memory | 14.83 GiB total; 1.65 GiB free at check time |
| System check time | 2026-12-21T10:53:42.2434600Z |
| Graphviz executable | Graphviz 16.1.1 (20261108.1752); `dot.exe` was present but not initially on `PATH` |
| Python Graphviz wrapper | 0.21 |

Selected installed versions from the active `.venv` `pip freeze`:

| Package | Installed | `requirements.txt` |
|---|---:|---|
| neo4j | 6.4.1 | `neo4j==6.4.1`, line 125 |
| numpy | 2.5.5 | `numpy==2.5.5`, line 126 |
| scipy | 1.18.1 | No pin found |
| pandas | 3.1.1 | `pandas==3.1.1`, line 136 |
| matplotlib | 3.11.2 | No pin found |
| boto3 | 1.40.61 | `boto3==1.40.61`, line 48 |
| botocore | 1.40.61 | `botocore==1.40.61`, line 49 |
| graphviz | 0.21 | No pin found |
| pyarrow | 26.0.1 | `pyarrow==26.0.1`, line 141 |
| Pillow | 13.0.0 | No pin found |
| pytest | Not installed | No pin found |

The current requirements file does not pin the installed SciPy/Matplotlib/Graphviz packages used by the Beta-TTC and plotting scripts, nor the separate Graphviz `dot` executable version. Reproduction requires the active venv and Graphviz executable.

### Commands

Run from the project root in PowerShell, using the existing environment:

```powershell
.\.venv\Scripts\python.exe scripts\run_ablations.py
.\.venv\Scripts\python.exe scripts\generate_charts.py
$env:PATH = 'C:\Program Files\Graphviz\bin;' + $env:PATH
.\.venv\Scripts\python.exe scripts\generate_diagrams.py
.\.venv\Scripts\python.exe scripts\week7\run_week7_beta_ttc_engine.py
.\.venv\Scripts\python.exe scripts\week7\run_week8_zealot_and_rag.py
.\.venv\Scripts\python.exe scripts\run_neo4j_graph_benchmark.py
```

The Beta-TTC command requires internet access to `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (six-second timeout in source) and rewrites its JSON artifact. Its live response is not a reproducible snapshot unless the feed payload and timestamp are archived. Week 8 is local-only but generates fresh UUIDs/timestamps and runtime values. The Neo4j command requires an isolated Neo4j service at `bolt://localhost:7687`; it creates schema constraints/indexes and MERGEs nodes/relationships, so do not point it at a shared database. LocalStack-dependent scripts require `localhost:4566` and are intentionally not included as safe rerun commands here.

### SHA-256 checksums

| File | SHA-256 |
|---|---|
| `artifacts/neo4j_cypher_benchmark.json` | `523e2cf65fadce78a60e9a87cb94f4514e5f9f44a23601d0c6c5acd302828a33` |
| `artifacts/week7_beta_ttc_benchmark.json` | `6472091ff5368ea9ee9c3954392b24feff28a9a80cab03ad6baf38bd908320fb` |
| `artifacts/week8_zealot_rag_validation.json` | `5d4b474e6b062bca26bbbd595f251df71f794e5fdb7e5bfa212f6a0579dd3dba` |
| `data/processed/baseline_a_cvss.json` | `bb27bff697ec1d93bebc9f2c6c132e5dae1805bd2a705dee47a6953ad5b0ffb7` |
| `data/raw/inventory/aws_inventory.json` | `8130a481bfbba9da5c43974e798423848d3b9839b988439c47fa858182e83a21` |
| `data/raw/sandbox_inventory.json` | `a28c042ffd6c224f859bb022a0344ef73570e7d5fc2f671039e90b24bc856bf8` |
| `data/normalized/ocsf-3001/normalized_test_events.json` | `b72d39febf80db25c074bca101e5503bc923a34b63af5e5078d2065a70d39f79` |
| `scripts/run_neo4j_graph_benchmark.py` | `bcf8692c4c8063c180d4a9ebfb824a12021225e6314156dcc0ebfc0a108cb0eb` |
| `scripts/week7/run_week7_beta_ttc_engine.py` | `900bfb06acd58271178958e7a16d2f77b43dacdc648077bb5677eb9ee2f8fdef` |
| `scripts/week7/run_week8_zealot_and_rag.py` | `37c6bdc1aed45a324a06eb2939fb1a80b7cccdf75b770efc86d964fd55e97bcb` |
| `scripts/run_ablations.py` | `7475718dc50d09c76aacbcc83cb40cae97ef0c4567c6b4c01a9ca02efe316fa5` |
| `reports/tables/chapter4_beta_ttc_ranking.csv` | `9386aa6b9c20060c1e7701be8a461bcbcbe7875c80610522bd853ff713c7a5b3` |
| `reports/tables/chapter4_beta_ttc_sensitivity.csv` | `20d40886f94323c95888a074091589091e42b846089b3595c72c7bc24f5d832c` |
| `reports/tables/chapter4_neo4j_candidates.csv` | `c6ffb7a756ad2f4a7e86c648bf4158e5b3a9ced755582c0cd773b97680019222` |
| `reports/tables/chapter4_neo4j_latency_distribution.csv` | `28b513984869ca6b9f6a142aba50bed874c1bf4bbdf983e4c607c2c9d4a5a1de` |
| `reports/tables/chapter4_ablation_metrics.csv` | `0c22db937d157099044933ead3accf28cabb83356be01a3b03b4dd7c69f8010c` |
| `scripts/data/fixtures/controlled/denied_events.json` | `0ef16fae80a1bb1c6fc13f21ff1b54db7376e1d5259563095994a596c8451ca5` |
| `scripts/data/fixtures/controlled/iam_events.json` | `5ed09e8a1339c695729fdc58a235f9636cf8c65e4967499b907c137b46270a32` |
| `scripts/data/fixtures/controlled/lambda_events.json` | `1f133d3654b948f7b30ee4f254aae67da1c71330b324e777e9b19debfec8c3dd` |
| `scripts/data/fixtures/controlled/s3_events.json` | `b1dd80fc62e3698db3127e495da547919672ea45abc79b807510bd4022a29e70` |
| `scripts/data/fixtures/simulated/cross_account_access.json` | `29084bb0431d596212b7fe1ecaae84580c306fc56a4acefd3ee1c73a76ce6957` |
| `scripts/data/fixtures/simulated/permission_denied_sequence.json` | `7452b24359fd4c6fb17a0048d77c490aa5953d755ad88ddedb6321ee8e087b64` |
| `scripts/data/fixtures/simulated/unusual_role_assumption.json` | `5b0bbe0af10e7281cbb4831f69bd8c14d0d79223b63bb4da3a953b277c39df1a` |
| `data/raw/cloudtrail/aws-cloudtrails-dataset-from-flaws-cloud.zip` | `4ddddd0f049e845737ecb1a233b48d60ef25da10e3ab9eb14ad1e6d19222e085` |
| `data/raw/cloudtrail/dec12_18features.csv` | `b3aa4fcf28747f4f84457d2d3b76f4c27901bd2e6289bf6d6288cb9587d20589` |
| `data/raw/cloudtrail/nineteenFeaturesDf.csv` | `0a5d84b057ea88390033bb63bf05148fbbe94094dcc7537655b0ec4935c918df` |
| `data/normalized/cloudtrail_ocsf.parquet` | `910930cfe7eb748b198742edf5ed253df8b18752d702ab6dfc9d49df5e288d8c` |

No random seed was found in the project scripts. Week 8 event IDs and timestamps vary; CISA KEV contents can also change. The KEV artifact has no fetch timestamp.

## 6. Dissertation figure quality audit

| Image | Dimensions | Quality / evidence finding | Exact remediation |
|---|---:|---|---|
| `figures/Figure_3_1_Architecture.png` | 7320 x 1250 | Dense edge labels overlap/cross the oversized architecture. It embeds `59.23s` and `Trapz Grid n=150, psi_OCSF=0.20` (`scripts/generate_diagrams.py:L30`, `L41`), while the Beta-TTC source uses Gauss-Legendre `n=64` and `psi_ocsf=0.68` (`run_week7_beta_ttc_engine.py:L184-L209`). The 59.23s claim is only found as a literal in the diagram script, not a saved measurement. LangGraph/Bedrock/Cartography claims are not evidenced by current executable code. | Re-layout into bounded columns, wrap node text, route edges orthogonally, and remove unsupported timing/implementation claims. If showing the current Beta-TTC implementation, label its actual quadrature and parameter values. |
| `figures/Figure_3_2_Metamodel.png` | 3260 x 2668 | Several long diagonal/crossing edges and labels make the middle role/policy relationships visually crowded. It is a conceptual metamodel, not a discovered graph. | Group node classes, route edges to minimize crossings, place relationship labels on short edges, and use print-safe font sizing (e.g. Times New Roman if required by dissertation style). |
| `figures/Figure_4_1_Subgraph_P01.png` | 6079 x 459 | Extremely wide; edge labels cluster near the top and are difficult to read at normal page width. The label `Beta-TTC = 47.90 d` is a hard-coded Neo4j edge property (`scripts/run_neo4j_graph_benchmark.py:L49`) and does not match the saved P01 default Beta-TTC value 44.35 days. | Use a compact 2-row layout or split graph and path evidence; either label 47.90 as the seeded relationship property or replace it with a named/parameterized benchmark value. |
| `figures/neo4j/bob.png` | 857 x 625 | Black background and truncated node labels: policy, instance, role, and profile names are shortened/wrapped mid-token. No source capture metadata is present. | Re-export with larger nodes, full names, a light background, readable font, and a legend; record that it is the hard-coded fixture graph. |
| `figures/Figure_4_2_Rank_and_Sensitivity.png` | 3900 x 1560 | Current labels and axes are readable; all 12 benchmark IDs and A/N labels appear. Values now come from the saved JSON rather than stale hard-coded arrays. | Keep, with caption stating “12-path synthetic benchmark”; explicitly define `[A]`/`[N]` in the caption and state that all top-five paths are labeled actionable, while two other actionable paths rank #6 and #7. |
| `figures/Figure_4_3_Athena_Cost_Scaling.png` | 2550 x 1440 | Labels are readable and both title and y-axis identify results as modeled. Values are literal projections, not measured Athena runs. | Keep only in a clearly labeled modeling/projection subsection; do not combine visually with empirical LocalStack/Neo4j measurements. |

## Examiner's bottom line

The defensible empirical evidence is limited to saved LocalStack event/inventory records and the saved Neo4j query summary. The Beta-TTC ranking is a model evaluated against hand-assigned labels; Week 8 is an in-memory deterministic emulation; Athena is a cost projection. The full 50-observation Neo4j latency distribution, a fresh Neo4j run, a KEV fetch timestamp, live EPSS enrichment, and real Bedrock/agent latency are all `NOT_FOUND_IN_REPO` or unavailable in the current environment. None of these results supports extrapolation to enterprise AWS scale.
