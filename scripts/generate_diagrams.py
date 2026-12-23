import os
import graphviz

os.makedirs("figures", exist_ok=True)

# ---------------------------------------------------------
# FIGURE 3.1: End-to-End Dual-Path System Architecture
# ---------------------------------------------------------
dot31 = graphviz.Digraph("Fig3_1", format="png")
dot31.attr(rankdir="LR", dpi="300", fontname="Helvetica", fontsize="10", compound="true", nodesep="0.45", ranksep="0.6")
dot31.attr("node", shape="box", style="rounded,filled", fontname="Helvetica", fontsize="9", margin="0.14,0.08")

with dot31.subgraph(name="cluster_target") as c:
    c.attr(label="Target Sandbox Account (222222222222 / ap-southeast-5)\n[Local Emulation: LocalStack & Moto]", style="dashed,rounded", color="#1f4e78", fontcolor="#1f4e78")
    c.node("iam", "IAM Principals & Policies\n(5 Users, 3 Groups, 6 Roles, 8 Policies)", fillcolor="#e8f1fa", color="#1f4e78")
    c.node("compute", "Compute & Data Surface\n(EC2 Instance Profile, Lambda, S3)", fillcolor="#e8f1fa", color="#1f4e78")
    c.node("ct", "AWS CloudTrail\n(Management & Data Plane Logs)", fillcolor="#d0e2f5", color="#1f4e78")

with dot31.subgraph(name="cluster_core") as c:
    c.attr(label="Security Core Account (111111111111)\nServerless Ingestion & OCSF Lake", style="dashed,rounded", color="#2e75b6", fontcolor="#2e75b6")
    c.node("s3_raw", "S3 Staging Bucket\n(.json.gz Immutable Trail)", fillcolor="#eef7f2", color="#2e75b6")
    c.node("etl", "Lambda + Glue ETL\n(PySpark StructType Enforcement)", fillcolor="#d5ede0", color="#2e75b6")
    c.node("parquet", "OCSF v1.1.0 Parquet Lake\n(Class 3001 & 6003, Snappy)", fillcolor="#bce0cd", color="#2e75b6")

with dot31.subgraph(name="cluster_graph") as c:
    c.attr(label="Graph & Dynamic Risk Engine", style="dashed,rounded", color="#595959", fontcolor="#333333")
    c.node("carto", "Cartography Scanner\n(6-Stage IAM Policy Evaluator)", fillcolor="#fff4e5", color="#d97706")
    c.node("neo4j", "Neo4j v5 Graph DB\nG = (V, E, R) [k <= 6]", fillcolor="#fde6c4", color="#d97706")
    c.node("intel", "Threat Intelligence Feeds\n(CISA KEV + FIRST EPSS)", fillcolor="#fce8e6", color="#c5221f")
    c.node("bttc", "Continuous Beta-TTC Engine\n(Trapz Grid n=150, psi_OCSF=0.20)", fillcolor="#fad2cf", color="#c5221f")

with dot31.subgraph(name="cluster_agent") as c:
    c.attr(label="Autonomous Threat Modeling & HITL", style="dashed,rounded", color="#4a148c", fontcolor="#4a148c")
    c.node("rag", "LangGraph + Amazon Bedrock\n(2-Step MITRE ATT&CK RAG)", fillcolor="#f3e8fd", color="#6a1b9a")
    c.node("sse", "SSE Structural Verifier &\nSOC Analyst HITL Gate", fillcolor="#e1bee7", color="#6a1b9a")

dot31.edge("iam", "carto", label="Read-Only\nMetadata")
dot31.edge("compute", "carto")
dot31.edge("ct", "s3_raw", label="Cross-Acct\nDelivery")
dot31.edge("s3_raw", "etl")
dot31.edge("etl", "parquet", label="59.23s\nLatency")
dot31.edge("carto", "neo4j")
dot31.edge("parquet", "bttc", label="Active Telemetry\n(psi=0.20)")
dot31.edge("intel", "bttc", label="gamma_intel")
dot31.edge("neo4j", "bttc", label="Reachable\nPaths")
dot31.edge("bttc", "rag", label="Top-K=5\nPruned Paths")
dot31.edge("rag", "sse", label="Least-Privilege\nPolicy Diff")

dot31.render("figures/Figure_3_1_Architecture", cleanup=True)

# ---------------------------------------------------------
# FIGURE 3.2: Multi-Relational Security Graph Metamodel
# ---------------------------------------------------------
dot32 = graphviz.Digraph("Fig3_2", format="png")
dot32.attr(rankdir="TB", dpi="300", fontname="Helvetica", fontsize="10", nodesep="0.5", ranksep="0.55")
dot32.attr("node", shape="ellipse", style="filled", fontname="Helvetica", fontsize="9", margin="0.12,0.08")

dot32.node("SCP", "Organizations SCP /\nPermissions Boundary\n[6-Stage Guardrail]", shape="hexagon", fillcolor="#fce8e6", color="#c5221f")
dot32.node("User", "IAMUser\n(arn, accountId)", fillcolor="#fef3c7", color="#d97706")
dot32.node("Group", "IAMGroup\n(arn, groupName)", fillcolor="#fef3c7", color="#d97706")
dot32.node("Policy", "IAMPolicy\n(arn, defaultVersionId)", fillcolor="#dbeafe", color="#1d4ed8")
dot32.node("Role", "IAMRole\n(arn, trustPolicy)", fillcolor="#d1fae5", color="#047857")
dot32.node("InstProf", "InstanceProfile\n(arn, profileName)", fillcolor="#e0e7ff", color="#4338ca")
dot32.node("EC2", "EC2Instance\n(instanceId, publicIp)", fillcolor="#fee2e2", color="#b91c1c")
dot32.node("Lambda", "LambdaFunction\n(functionArn, runtime)", fillcolor="#fee2e2", color="#b91c1c")
dot32.node("S3", "S3Bucket / RDS\n(Target Crown Jewel)", shape="cylinder", fillcolor="#f3e8ff", color="#6d28d9")

dot32.edge("SCP", "User", label=":CONSTRAINS\n(Stage 2 & 5 Deny)", style="dashed", color="#c5221f", fontcolor="#c5221f")
dot32.edge("SCP", "Role", label=":CONSTRAINS", style="dashed", color="#c5221f", fontcolor="#c5221f")
dot32.edge("User", "Group", label=":MEMBER_OF")
dot32.edge("User", "Policy", label=":ATTACHED_TO")
dot32.edge("Group", "Policy", label=":ATTACHED_TO")
dot32.edge("Role", "Policy", label=":ATTACHED_TO")
dot32.edge("User", "Role", label=":ASSUMES_ROLE\n(sts:AssumeRole)")
dot32.edge("Policy", "Role", label=":PASS_ROLE\n(iam:PassRole)", color="#b91c1c", fontcolor="#b91c1c")
dot32.edge("Role", "InstProf", label=":ATTACHED_TO")
dot32.edge("EC2", "InstProf", label=":USES_PROFILE")
dot32.edge("Lambda", "Role", label=":EXECUTES_AS")
dot32.edge("Policy", "S3", label=":PRIVILEGE_TO\n(s3:GetObject)")

dot32.render("figures/Figure_3_2_Metamodel", cleanup=True)

# ---------------------------------------------------------
# FIGURE 4.1: Subgraph Visualization of PATH-01 / P01
# ---------------------------------------------------------
dot41 = graphviz.Digraph("Fig4_1", format="png")
dot41.attr(rankdir="LR", dpi="300", fontname="Helvetica", fontsize="10", nodesep="0.45", ranksep="0.55")
dot41.attr("node", shape="box", style="rounded,filled", fontname="Helvetica", fontsize="9", margin="0.14,0.08")

dot41.node("u_bob", "IAMUser: bob\n(arn:aws:iam::222222222222:user/bob)\n[Entry Principal]", fillcolor="#fef3c7", color="#d97706", penwidth="2")
dot41.node("pol_dev", "IAMPolicy: DevComputeDeployPolicy\nActions: ec2:RunInstances, iam:PassRole\n[CVSS Proxy: 7.5]", fillcolor="#dbeafe", color="#1d4ed8")
dot41.node("ec2_app", "EC2Instance: i-7d2f7b8487fed921c\n(sandbox-app-server)\n[IMDSv1 Enabled]", fillcolor="#fee2e2", color="#b91c1c")
dot41.node("prof_adm", "InstanceProfile:\nAdminInstanceProfile", fillcolor="#e0e7ff", color="#4338ca")
dot41.node("role_adm", "IAMRole: AdminRole\nPolicy: AdministratorAccess (*:*)\n[Target Crown Jewel]", fillcolor="#d1fae5", color="#047857", penwidth="2")

dot41.edge("u_bob", "pol_dev", label=":ATTACHED_TO\n(Identity Policy)")
dot41.edge("pol_dev", "ec2_app", label=":PRIVILEGE_TO\n(ec2:RunInstances)", color="#b91c1c", fontcolor="#b91c1c")
dot41.edge("pol_dev", "role_adm", label=":PASS_ROLE\n(iam:PassRole | OCSF 6003)", style="dashed", color="#b91c1c", fontcolor="#b91c1c")
dot41.edge("ec2_app", "prof_adm", label=":USES_PROFILE")
dot41.edge("prof_adm", "role_adm", label=":ASSUMES_ROLE\n(IMDS Credential Theft)\nBeta-TTC = 47.90 d", color="#047857", fontcolor="#047857", penwidth="1.8")

dot41.render("figures/Figure_4_1_Subgraph_P01", cleanup=True)
print("[+] Generated Figures 3.1, 3.2, and 4.1 at 300 DPI in figures/")