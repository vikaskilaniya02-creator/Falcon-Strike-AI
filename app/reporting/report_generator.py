"""
Project Falcon Strike-AI
SOC Detection Validation Report Generator

Generates JSON, HTML and Markdown reports
from the local synthetic security environment.
"""

import json
import html

from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.table import Table

from app.collectors.synthetic_collector import load_environment
from app.graph.attack_paths import calculate_risk
from app.guardrails.audit import append_event


console = Console()


def load_json(path):

    if not path.exists():
        raise FileNotFoundError(f"Missing file: {path}")

    with path.open("r", encoding="utf-8-sig") as file:
        return json.load(file)


def create_remediation(environment, detection):

    recommendations = []

    # Public endpoint assessment.

    public_endpoints = [
        node.name
        for node in environment.nodes
        if node.type == "endpoint"
        and node.exposure == "public"
    ]

    if public_endpoints:

        recommendations.append({
            "priority": "HIGH",
            "issue": "Public endpoint exposure",
            "evidence": ", ".join(public_endpoints),
            "recommendation": (
                "Review ingress restrictions, enforce authentication, "
                "and expose only services that require public access."
            )
        })

    # Wildcard permission assessment.

    wildcard_roles = []

    for node in environment.nodes:

        if node.type != "iam_role":
            continue

        if any(
            permission == "*" or permission.endswith(":*")
            for permission in node.permissions
        ):
            wildcard_roles.append(node.name)

    if wildcard_roles:

        recommendations.append({
            "priority": "CRITICAL",
            "issue": "Wildcard IAM permissions",
            "evidence": ", ".join(wildcard_roles),
            "recommendation": (
                "Replace wildcard permissions with narrowly scoped "
                "actions and resources using least privilege."
            )
        })

    # Role assumption assessment.

    if any(edge.relation == "can_assume"
           for edge in environment.edges):

        recommendations.append({
            "priority": "HIGH",
            "issue": "Cross-role trust relationship",
            "evidence": "Synthetic CAN_ASSUME relationship",
            "recommendation": (
                "Restrict role trust relationships and validate "
                "trusted principals and required conditions."
            )
        })

    # Sensitive storage assessment.

    sensitive_resources = [
        node.name
        for node in environment.nodes
        if node.classification
        and "sensitive" in node.classification.lower()
    ]

    if sensitive_resources:

        recommendations.append({
            "priority": "HIGH",
            "issue": "Sensitive storage resource",
            "evidence": ", ".join(sensitive_resources),
            "recommendation": (
                "Enforce private access, encryption, least-privilege "
                "permissions and storage access monitoring."
            )
        })

    # Detection gaps.

    for item in detection["events"]:

        if item["status"] == "missed":

            recommendations.append({
                "priority": "HIGH",
                "issue": f"Missed detection: {item['technique_id']}",
                "evidence": item["technique_name"],
                "recommendation": (
                    "Develop and validate a detection rule for the "
                    "associated synthetic observable."
                )
            })

        elif item["status"] == "partial":

            recommendations.append({
                "priority": "MEDIUM",
                "issue": f"Partial detection: {item['technique_id']}",
                "evidence": item["technique_name"],
                "recommendation": (
                    "Improve detection context and telemetry coverage "
                    "to identify the complete synthetic event."
                )
            })

    return recommendations


def create_markdown(report):

    lines = [

        "# Falcon Strike-AI",
        "",
        "# SOC Detection Validation Report",
        "",
        f"**Report ID:** {report['report_id']}",
        "",
        f"**Generated:** {report['generated_at']}",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        "",
        f"- Risk score: {report['risk_score']}/100",
        f"- Severity: {report['severity']}",
        f"- Total events: {report['total_events']}",
        f"- Detected: {report['detected']}",
        f"- Partial: {report['partial']}",
        f"- Missed: {report['missed']}",
        f"- Strict coverage: {report['strict_coverage']}%",
        f"- Effective coverage: {report['effective_coverage']}%",
        f"- MTTD: {report['mttd_seconds']} seconds",
        "",
        "## 2. Attack Path",
        "",
        "```text",
        " -> ".join(report["attack_path"]),
        "```",
        "",
        "## 3. Risk Factors",
        ""
    ]

    for factor in report["risk_factors"]:

        lines.append(f"- {factor}")

    lines.extend([
        "",
        "## 4. MITRE ATT&CK Coverage",
        "",
        "| Technique | Tactic | Status | MTTD |",
        "|---|---|---|---|"
    ])

    for item in report["technique_coverage"]:

        lines.append(
            f"| {item['technique_id']} - {item['technique_name']} "
            f"| {item['tactic']} "
            f"| {item['status'].upper()} "
            f"| {item['delay_seconds']} |"
        )

    lines.extend([
        "",
        "## 5. Prioritized Remediation",
        ""
    ])

    for index, item in enumerate(
        report["remediation"],
        start=1
    ):

        lines.extend([
            f"### {index}. {item['issue']}",
            "",
            f"**Priority:** {item['priority']}",
            "",
            f"**Evidence:** {item['evidence']}",
            "",
            f"**Recommendation:** {item['recommendation']}",
            ""
        ])

    lines.extend([
        "## 6. Known Limitations",
        ""
    ])

    for limitation in report["limitations"]:

        lines.append(f"- {limitation}")

    return "\n".join(lines)


def create_html(report):

    rows = []

    for item in report["technique_coverage"]:

        status = html.escape(item["status"].upper())

        rows.append(
            "<tr>"
            f"<td>{html.escape(item['technique_id'])}</td>"
            f"<td>{html.escape(item['technique_name'])}</td>"
            f"<td>{html.escape(item['tactic'])}</td>"
            f"<td><span class='status'>{status}</span></td>"
            f"<td>{html.escape(str(item['delay_seconds']))}</td>"
            "</tr>"
        )

    remediation_cards = []

    for item in report["remediation"]:

        remediation_cards.append(
            "<div class='card'>"
            f"<h3>{html.escape(item['issue'])}</h3>"
            f"<p><b>Priority:</b> {html.escape(item['priority'])}</p>"
            f"<p><b>Evidence:</b> {html.escape(item['evidence'])}</p>"
            f"<p>{html.escape(item['recommendation'])}</p>"
            "</div>"
        )

    path = " &rarr; ".join(
        html.escape(name)
        for name in report["attack_path"]
    )

    risk_factors = "".join(
        f"<li>{html.escape(factor)}</li>"
        for factor in report["risk_factors"]
    )

    limitations = "".join(
        f"<li>{html.escape(item)}</li>"
        for item in report["limitations"]
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">

<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>Falcon Strike-AI SOC Report</title>

<style>

body {{
    margin: 0;
    padding: 30px;
    background: #f3f5f9;
    color: #172033;
    font-family: Arial, sans-serif;
}}

.container {{
    max-width: 1150px;
    margin: auto;
    background: white;
    padding: 35px;
    border-radius: 12px;
}}

header {{
    background: #101c35;
    color: white;
    padding: 30px;
    border-radius: 10px;
}}

header h1 {{
    margin: 0;
    font-size: 30px;
}}

header p {{
    color: #cbd5e1;
}}

.metrics {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
    gap: 15px;
    margin: 25px 0;
}}

.metric {{
    background: #eef2f8;
    padding: 18px;
    border-radius: 9px;
}}

.metric h2 {{
    margin: 5px 0;
}}

section {{
    margin-top: 35px;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    margin-top: 15px;
}}

th, td {{
    padding: 13px;
    border-bottom: 1px solid #ddd;
    text-align: left;
}}

th {{
    background: #e9edf5;
}}

.status {{
    font-weight: bold;
}}

.path {{
    padding: 20px;
    background: #edf2fa;
    border-radius: 8px;
    line-height: 2;
    overflow-wrap: anywhere;
}}

.card {{
    background: #f3f5f9;
    margin: 12px 0;
    padding: 18px;
    border-left: 5px solid #64748b;
    border-radius: 7px;
}}

footer {{
    margin-top: 35px;
    color: #64748b;
    font-size: 13px;
}}

@media print {{
    body {{
        background: white;
        padding: 0;
    }}

    .container {{
        padding: 10px;
    }}
}}

</style>
</head>

<body>

<div class="container">

<header>
<h1>CROWDSTRIKE-STYLE SECURITY LAB</h1>
<h2>Falcon Strike-AI</h2>
<p>SOC Detection Validation Report</p>
<p>Report ID: {html.escape(report['report_id'])}</p>
<p>Generated: {html.escape(report['generated_at'])}</p>
</header>

<section>
<h2>1. Executive Summary</h2>

<div class="metrics">

<div class="metric">
<p>Risk Score</p>
<h2>{report['risk_score']}/100</h2>
</div>

<div class="metric">
<p>Severity</p>
<h2>{html.escape(report['severity'])}</h2>
</div>

<div class="metric">
<p>Total Events</p>
<h2>{report['total_events']}</h2>
</div>

<div class="metric">
<p>Strict Coverage</p>
<h2>{report['strict_coverage']}%</h2>
</div>

<div class="metric">
<p>Effective Coverage</p>
<h2>{report['effective_coverage']}%</h2>
</div>

<div class="metric">
<p>MTTD</p>
<h2>{report['mttd_seconds']} sec</h2>
</div>

</div>

<p>
Detected: {report['detected']} |
Partial: {report['partial']} |
Missed: {report['missed']}
</p>

</section>

<section>
<h2>2. Attack Path Analysis</h2>
<div class="path">{path}</div>

<h3>Risk Factors</h3>
<ul>{risk_factors}</ul>

</section>

<section>
<h2>3. MITRE ATT&CK Detection Coverage</h2>

<table>
<thead>
<tr>
<th>Technique ID</th>
<th>Technique</th>
<th>Tactic</th>
<th>Status</th>
<th>MTTD (seconds)</th>
</tr>
</thead>

<tbody>
{''.join(rows)}
</tbody>
</table>

</section>

<section>
<h2>4. Prioritized Remediation</h2>
{''.join(remediation_cards)}
</section>

<section>
<h2>5. Known Limitations</h2>
<ul>{limitations}</ul>
</section>

<footer>
<p>
Falcon Strike-AI | Synthetic cybersecurity validation prototype.
</p>
<p>
All detection results and performance metrics in this report
are simulated. This report does not represent a real production
security assessment.
</p>
</footer>

</div>

</body>
</html>
"""


def main():

    root = Path(__file__).resolve().parents[2]

    reports = root / "reports"

    logs = root / "logs"

    detection_file = reports / "detection_validation.json"

    campaign_file = reports / "campaign_plan.json"

    report_json = reports / "soc_report.json"

    report_markdown = reports / "soc_report.md"

    report_html = reports / "soc_report.html"

    try:

        console.print(
            "\n[bold cyan]FALCON STRIKE-AI[/bold cyan]"
        )

        console.print(
            "\n[bold green]SOC Report Generator[/bold green]"
        )

        detection = load_json(detection_file)

        campaign = load_json(campaign_file)

        environment = load_environment()

        # Reconstruct the ordered attack path.

        asset_lookup = {
            node.id: node
            for node in environment.nodes
        }

        path_ids = campaign["path_asset_ids"]

        if any(asset_id not in asset_lookup for asset_id in path_ids):
            raise ValueError("Campaign contains an unknown asset.")

        path_nodes = [
            asset_lookup[asset_id].model_dump()
            for asset_id in path_ids
        ]

        path_names = [
            node["name"]
            for node in path_nodes
        ]

        edge_lookup = {
            (edge.source, edge.target): edge.relation.upper()
            for edge in environment.edges
        }

        relationships = []

        for source, target in zip(path_ids, path_ids[1:]):

            relation = edge_lookup.get((source, target))

            if relation is None:
                raise ValueError(
                    f"Missing relationship: {source} -> {target}"
                )

            relationships.append(relation)

        risk_score, severity, risk_factors = calculate_risk(
            path_nodes,
            relationships
        )

        remediation = create_remediation(
            environment,
            detection
        )

        report = {

            "report_id": campaign["plan_id"],

            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),

            "environment": environment.environment_name,

            "source": "local_synthetic_lab",

            "risk_score": risk_score,

            "severity": severity,

            "total_events": detection["total_events"],

            "detected": detection["detected"],

            "partial": detection["partial"],

            "missed": detection["missed"],

            "strict_coverage": detection[
                "strict_detection_coverage_percent"
            ],

            "effective_coverage": detection[
                "effective_detection_coverage_percent"
            ],

            "mttd_seconds": detection["mttd_seconds"],

            "mttd_definition": detection["mttd_definition"],

            "attack_path": path_names,

            "risk_factors": risk_factors,

            "technique_coverage": detection["events"],

            "remediation": remediation,

            "limitations": [
                "The environment contains synthetic cloud assets only.",
                "Detection correlation uses a simulated SIEM stub.",
                "MTTD uses configured simulated delays, not measured production telemetry.",
                "Risk scoring is an illustrative heuristic, not a probability of compromise.",
                "No real cloud API calls, exploitation or network operations were performed."
            ]

        }

        # Generate report formats.

        reports.mkdir(
            parents=True,
            exist_ok=True
        )

        report_json.write_text(
            json.dumps(report, indent=4),
            encoding="utf-8"
        )

        report_markdown.write_text(
            create_markdown(report),
            encoding="utf-8"
        )

        report_html.write_text(
            create_html(report),
            encoding="utf-8"
        )

        # Append report generation to the audit chain.

        append_event(
            {
                "event_type": "SOC_REPORT_GENERATED",
                "report_id": report["report_id"],
                "risk_score": risk_score,
                "severity": severity,
                "total_events": detection["total_events"]
            },
            logs / "report_audit.jsonl"
        )

        console.print(
            "\n[green]SOC report generated successfully![/green]"
        )

        console.print(
            f"\nRisk Score: {risk_score}/100"
        )

        console.print(
            f"Severity: {severity}"
        )

        console.print(
            f"Detection Coverage: {report['strict_coverage']}%"
        )

        console.print(
            f"Effective Coverage: {report['effective_coverage']}%"
        )

        console.print(
            f"MTTD: {report['mttd_seconds']} seconds"
        )

        table = Table(
            title="Generated Reports"
        )

        table.add_column("Format")

        table.add_column("Location")

        table.add_row("JSON", str(report_json))

        table.add_row("Markdown", str(report_markdown))

        table.add_row("HTML", str(report_html))

        console.print("\n")

        console.print(table)

        console.print(
            "\n[bold green]SOC reporting completed.[/bold green]"
        )

    except Exception as error:

        console.print(
            f"\n[bold red]Report generation failed: "
            f"{type(error).__name__}: {error}[/bold red]"
        )


if __name__ == "__main__":
    main()
