import csv
import json
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEEK7_DIR = ROOT / "scripts" / "week7"
sys.path.insert(0, str(WEEK7_DIR))

import run_week7_beta_ttc_engine as beta_ttc

ARTIFACT = ROOT / "artifacts" / "week7_beta_ttc_benchmark.json"
NEO4J_ARTIFACT = ROOT / "artifacts" / "neo4j_cypher_benchmark.json"
OUTPUT_DIR = ROOT / "reports" / "tables"


def load_json(path):
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def ranking_metrics(ranked_paths):
    relevance = [bool(path["actionable_gt"]) for path in ranked_paths]
    precision_at_5 = sum(relevance[:5]) / 5
    first_relevant_rank = next(
        (rank for rank, is_relevant in enumerate(relevance, start=1) if is_relevant),
        None,
    )
    reciprocal_rank = 1 / first_relevant_rank if first_relevant_rank else 0.0
    dcg_at_5 = sum(
        int(relevance[index]) / math.log2(index + 2)
        for index in range(min(5, len(relevance)))
    )
    ideal_relevance = sorted(relevance, reverse=True)
    idcg_at_5 = sum(
        int(ideal_relevance[index]) / math.log2(index + 2)
        for index in range(min(5, len(ideal_relevance)))
    )
    ndcg_at_5 = dcg_at_5 / idcg_at_5 if idcg_at_5 else 0.0
    return precision_at_5, reciprocal_rank, ndcg_at_5


def write_csv(path, fieldnames, rows):
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def main():
    benchmark = load_json(ARTIFACT)
    saved_paths = benchmark["ranked_paths_dynamic"]
    source_by_id = {path["path_id"]: path for path in beta_ttc.BENCHMARK_PATHS}
    saved_by_id = {path["path_id"]: path for path in saved_paths}

    if source_by_id.keys() != saved_by_id.keys():
        raise ValueError("Saved benchmark path IDs do not match the source benchmark.")

    static_order = sorted(
        saved_paths, key=lambda path: path["cvss_sum"], reverse=True
    )
    static_rank = {
        path["path_id"]: rank for rank, path in enumerate(static_order, start=1)
    }

    ranking_rows = []
    sensitivity_rows = []
    for path in saved_paths:
        path_id = path["path_id"]
        static_position = static_rank[path_id]
        dynamic_position = path["rank"]
        ranking_rows.append(
            {
                "path_id": path_id,
                "cvss_sum": path["cvss_sum"],
                "static_cvss_rank": static_position,
                "beta_ttc_days": path["beta_ttc_days"],
                "dynamic_beta_ttc_rank": dynamic_position,
                "rank_delta_static_minus_dynamic": static_position - dynamic_position,
                "actionable_gt": "A" if path["actionable_gt"] else "N",
                "kev": path["kev"],
                "epss": path["epss"],
                "ocsf_anomaly": path["ocsf_anomaly"],
            }
        )
        sensitivity_rows.append(
            {
                "path_id": path_id,
                "beta_1_5_2_days": path["beta_ttc_days"],
                "beta_2_5_days": path["novice_days"],
                "beta_2_2_days": path["moderate_days"],
                "beta_5_2_days": path["apt_days"],
            }
        )

    neo4j = load_json(NEO4J_ARTIFACT)
    path_rows = [
        {
            "entry_principal": path["entryPrincipal"],
            "target_asset": path["targetAsset"],
            "hop_count": path["hopDepth"],
            "edge_sequence": " -> ".join(path["edgeChain"]),
        }
        for path in neo4j["discovered_paths"]
    ]

    latency_rows = [
        {"statistic": "n", "value": "50", "units": "runs", "evidence": "range(50) in benchmark source; sample count not stored in artifact"},
        {"statistic": "mean", "value": neo4j["cypher_k6_mean_ms"], "units": "ms", "evidence": "saved artifact; raw samples unavailable"},
        {"statistic": "median", "value": neo4j["cypher_k6_median_ms"], "units": "ms", "evidence": "saved artifact; raw samples unavailable"},
        {"statistic": "std", "value": "NOT_FOUND_IN_REPO", "units": "ms", "evidence": "raw samples and standard deviation not stored"},
        {"statistic": "min", "value": "NOT_FOUND_IN_REPO", "units": "ms", "evidence": "raw samples not stored"},
        {"statistic": "p90", "value": "NOT_FOUND_IN_REPO", "units": "ms", "evidence": "raw samples not stored"},
        {"statistic": "p95", "value": neo4j["cypher_k6_p95_ms"], "units": "ms", "evidence": "saved artifact; benchmark code uses sorted[int(0.95*n)-1]"},
        {"statistic": "p99", "value": "NOT_FOUND_IN_REPO", "units": "ms", "evidence": "raw samples not stored"},
        {"statistic": "max", "value": neo4j["cypher_k6_max_ms"], "units": "ms", "evidence": "saved artifact; raw samples unavailable"},
    ]

    static_ranked = [
        {"actionable_gt": source_by_id[path["path_id"]]["actionable_gt"]}
        for path in static_order
    ]

    no_kev_paths = []
    for path_id, source_path in source_by_id.items():
        saved_path = saved_by_id[path_id]
        no_kev_path = dict(source_path)
        no_kev_path["kev_listed"] = False
        no_kev_path["epss"] = saved_path["epss"]
        no_kev_path["ocsf_anomaly"] = saved_path["ocsf_anomaly"]
        no_kev_path["beta_ttc_no_kev"] = beta_ttc.compute_continuous_beta_ttc(
            no_kev_path
        )
        no_kev_paths.append(no_kev_path)
    no_kev_ranked = sorted(
        no_kev_paths, key=lambda path: path["beta_ttc_no_kev"]
    )

    full_ranked = [
        {
            "path_id": path["path_id"],
            "actionable_gt": path["actionable_gt"],
        }
        for path in saved_paths
    ]
    ablation_definitions = [
        ("static_cvss_only", static_ranked, "cvss_sum descending; no latency recorded"),
        ("beta_ttc_without_kev", no_kev_ranked, "KEV term disabled; static EPSS and OCSF inputs retained; no latency recorded"),
        ("full_beta_ttc_saved_artifact", full_ranked, "saved full Beta-TTC ordering; no latency recorded"),
    ]
    ablation_rows = []
    for name, ranked, note in ablation_definitions:
        precision, mrr, ndcg = ranking_metrics(ranked)
        ablation_rows.append(
            {
                "ablation": name,
                "precision_at_5": repr(precision),
                "mrr": repr(mrr),
                "ndcg_at_5": repr(ndcg),
                "latency_ms": "NOT_FOUND_IN_REPO",
                "notes": note,
            }
        )

    saved_metrics = benchmark["ir_comparison"]
    full_metrics = ranking_metrics(full_ranked)
    recorded = saved_metrics["Proposed_Dynamic_Beta_TTC"]
    if (
        round(full_metrics[0], 3) != recorded["Precision@5"]
        or round(full_metrics[1], 3) != recorded["MRR"]
        or round(full_metrics[2], 3) != recorded["NDCG@5"]
    ):
        raise ValueError("Recomputed full-ranking metrics do not match the saved artifact.")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    write_csv(
        OUTPUT_DIR / "chapter4_beta_ttc_ranking.csv",
        list(ranking_rows[0]),
        ranking_rows,
    )
    write_csv(
        OUTPUT_DIR / "chapter4_beta_ttc_sensitivity.csv",
        list(sensitivity_rows[0]),
        sensitivity_rows,
    )
    write_csv(
        OUTPUT_DIR / "chapter4_neo4j_candidates.csv",
        list(path_rows[0]),
        path_rows,
    )
    write_csv(
        OUTPUT_DIR / "chapter4_neo4j_latency_distribution.csv",
        list(latency_rows[0]),
        latency_rows,
    )
    write_csv(
        OUTPUT_DIR / "chapter4_ablation_metrics.csv",
        list(ablation_rows[0]),
        ablation_rows,
    )
    print(f"Wrote five publication tables to {OUTPUT_DIR}")
    for row in ablation_rows:
        print(
            row["ablation"],
            "P@5=" + row["precision_at_5"],
            "MRR=" + row["mrr"],
            "NDCG@5=" + row["ndcg_at_5"],
        )


if __name__ == "__main__":
    main()
