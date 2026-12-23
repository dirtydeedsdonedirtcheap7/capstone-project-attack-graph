import os
import json
import time
import statistics
from neo4j import GraphDatabase

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "password123")

SCHEMA_INDEX_QUERIES = [
    "CREATE CONSTRAINT iam_user_arn IF NOT EXISTS FOR (u:IAMUser) REQUIRE u.arn IS UNIQUE",
    "CREATE CONSTRAINT iam_role_arn IF NOT EXISTS FOR (r:IAMRole) REQUIRE r.arn IS UNIQUE",
    "CREATE CONSTRAINT iam_policy_arn IF NOT EXISTS FOR (p:IAMPolicy) REQUIRE p.arn IS UNIQUE",
    "CREATE CONSTRAINT ec2_id_unique IF NOT EXISTS FOR (e:EC2Instance) REQUIRE e.instanceId IS UNIQUE",
    "CREATE INDEX iam_user_acct IF NOT EXISTS FOR (u:IAMUser) ON (u.accountId)",
    "CREATE INDEX iam_role_acct IF NOT EXISTS FOR (r:IAMRole) ON (r.accountId)",
]

INGEST_TOPOLOGY_CYPHER = """
// 1. Create Sandbox & Security Core Principals, Policies, Compute, and Crown Jewels
MERGE (bob:IAMUser {arn: 'arn:aws:iam::222222222222:user/bob'})
SET bob.name = 'bob', bob.accountId = '222222222222', bob.tier = 'EntryPrincipal'

MERGE (pol_dev:IAMPolicy {arn: 'arn:aws:iam::222222222222:policy/DevComputeDeployPolicy'})
SET pol_dev.name = 'DevComputeDeployPolicy', pol_dev.cvssProxy = 7.5,
    pol_dev.actions = ['ec2:RunInstances', 'iam:PassRole']

MERGE (ec2_app:EC2Instance {instanceId: 'i-7d2f7b8487fed921c'})
SET ec2_app.name = 'sandbox-app-server', ec2_app.accountId = '222222222222',
    ec2_app.imdsv1Enabled = true, ec2_app.publicExposure = false

MERGE (prof_adm:InstanceProfile {arn: 'arn:aws:iam::222222222222:instance-profile/AdminInstanceProfile'})
SET prof_adm.name = 'AdminInstanceProfile', prof_adm.accountId = '222222222222'

MERGE (role_adm:IAMRole {arn: 'arn:aws:iam::222222222222:role/AdminRole'})
SET role_adm.name = 'AdminRole', role_adm.accountId = '222222222222',
    role_adm.isCrownJewel = true, role_adm.policy = 'AdministratorAccess'

MERGE (s3_crown:S3Bucket {arn: 'arn:aws:s3:::ecv-prod-audit-vault-111111111111'})
SET s3_crown.name = 'ecv-prod-audit-vault', s3_crown.accountId = '111111111111',
    s3_crown.isCrownJewel = true

// 2. Materialize Multi-Relational Attack Edges (PATH-01 / P01)
MERGE (bob)-[:ATTACHED_TO {edgeType: 'IdentityPolicy'}]->(pol_dev)
MERGE (pol_dev)-[:PRIVILEGE_TO {action: 'ec2:RunInstances', ocsfClass: 6003, activeTelemetry: true}]->(ec2_app)
MERGE (pol_dev)-[:PASS_ROLE {action: 'iam:PassRole', ocsfClass: 6003, activeTelemetry: true}]->(role_adm)
MERGE (ec2_app)-[:USES_PROFILE]->(prof_adm)
MERGE (prof_adm)-[:ASSUMES_ROLE {mechanism: 'IMDSv1_CredentialTheft', betaTtcDays: 47.90}]->(role_adm)
MERGE (role_adm)-[:PRIVILEGE_TO {action: 's3:GetObject', crossAccount: true}]->(s3_crown)

// 3. Add Additional Benchmark Branches (P03 Rollback, P06 SCP-Blocked, P08 Public ALB KEV)
MERGE (raynor:IAMUser {arn: 'arn:aws:iam::222222222222:user/raynor-rollback'})
SET raynor.name = 'raynor-rollback', raynor.accountId = '222222222222', raynor.tier = 'EntryPrincipal'
MERGE (pol_rb:IAMPolicy {arn: 'arn:aws:iam::222222222222:policy/RollbackPolicyV4'})
SET pol_rb.name = 'RollbackPolicyV4', pol_rb.actions = ['iam:SetDefaultPolicyVersion']
MERGE (raynor)-[:ATTACHED_TO]->(pol_rb)
MERGE (pol_rb)-[:PRIVILEGE_TO {action: 'iam:SetDefaultPolicyVersion', ocsfClass: 3001, activeTelemetry: true, betaTtcDays: 23.39}]->(role_adm)

MERGE (scp_guard:OrganizationsSCP {arn: 'arn:aws:organizations::111111111111:policy/p-region-lock-ap-southeast-5'})
SET scp_guard.name = 'ACCT.17-RegionLock-SCP'
MERGE (ec2_blocked:EC2Instance {instanceId: 'i-09a1b2c3d4e5f6789'})
SET ec2_blocked.name = 'isolated-legacy-worker', ec2_blocked.scpBlocked = true
MERGE (scp_guard)-[:CONSTRAINS {stage: 'Stage2_ExplicitDeny', betaTtcDays: 'Infinity'}]->(ec2_blocked)
"""

BOUNDED_TRAVERSAL_QUERY = """
MATCH (entry {tier: 'EntryPrincipal'})
MATCH (target {isCrownJewel: true})
MATCH path = (entry)-[:ATTACHED_TO|ASSUMES_ROLE|PASS_ROLE|USES_PROFILE|PRIVILEGE_TO*1..6]->(target)
WHERE NONE(n IN nodes(path) WHERE coalesce(n.scpBlocked, false) = true)
RETURN entry.name AS entryPrincipal,
       target.name AS targetAsset,
       length(path) AS hopDepth,
       [r IN relationships(path) | type(r)] AS edgeChain
ORDER BY hopDepth ASC
"""


def main():
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    t0 = time.perf_counter()
    with driver.session() as session:
        for q in SCHEMA_INDEX_QUERIES:
            session.run(q)
        session.run(INGEST_TOPOLOGY_CYPHER)
        ingest_ms = (time.perf_counter() - t0) * 1000.0

        # Warm-up pass (5 iterations)
        for _ in range(5):
            session.run(BOUNDED_TRAVERSAL_QUERY).data()

        # Timed benchmark (50 iterations)
        latencies_ms = []
        discovered_paths = []
        for _ in range(50):
            ts = time.perf_counter()
            records = session.run(BOUNDED_TRAVERSAL_QUERY).data()
            latencies_ms.append((time.perf_counter() - ts) * 1000.0)
            discovered_paths = records

    driver.close()

    summary = {
        "graph_ingestion_ms": round(ingest_ms, 2),
        "cypher_k6_mean_ms": round(statistics.mean(latencies_ms), 2),
        "cypher_k6_median_ms": round(statistics.median(latencies_ms), 2),
        "cypher_k6_p95_ms": round(sorted(latencies_ms)[int(0.95 * len(latencies_ms)) - 1], 2),
        "cypher_k6_max_ms": round(max(latencies_ms), 2),
        "sla_threshold_ms": 2000.0,
        "sla_passed": max(latencies_ms) < 2000.0,
        "discovered_paths": discovered_paths,
    }
    os.makedirs("artifacts", exist_ok=True)
    with open("artifacts/neo4j_cypher_benchmark.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()