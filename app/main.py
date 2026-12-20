
"""
FALCON STRIKE-AI
End-to-End Synthetic Security Pipeline

Coordinates:
1. Cloud collection
2. Neo4j graph construction
3. Attack-path analysis
4. Campaign planning
5. Security guardrails
6. Synthetic emulation
7. Detection validation
8. SOC reporting

All operations are local and synthetic.
"""

import json
import os
import shutil
import subprocess
import sys

from datetime import datetime, timezone
from pathlib import Path

from neo4j import GraphDatabase
from rich.console import Console
from rich.panel import Panel

from app.collectors.synthetic_collector import load_environment

from app.graph.attack_paths import (
    find_attack_paths,
    calculate_risk,
    LAB_ID
)

from app.agent.schemas import CampaignPlan

from app.guardrails.policy import evaluate_plan

from app.guardrails.audit import verify_chain


console = Console()

ROOT = Path(__file__).resolve().parents[1]

DATA_DIR = ROOT / "data"
LOGS_DIR = ROOT / "logs"
REPORTS_DIR = ROOT / "reports"

KILL_SWITCH = DATA_DIR / "KILL_SWITCH"

EVENT_FILE = LOGS_DIR / "emulation_events.jsonl"


# ---------------------------------------
# HELPER FUNCTIONS
# ---------------------------------------

def load_json(path):

    if not path.exists():
        raise FileNotFoundError(f"Missing file: {path}")

    with path.open("r", encoding="utf-8-sig") as file:
        return json.load(file)


def load_jsonl(path):

    records = []

    if not path.exists():
        raise FileNotFoundError(f"Missing file: {path}")

    with path.open("r", encoding="utf-8") as file:

        for line in file:

            if line.strip():
                records.append(json.loads(line))

    return records


def run_module(module_name):

    if KILL_SWITCH.exists():

        raise RuntimeError(
            "Emergency kill switch is active. Pipeline aborted."
        )

    console.print(
        f"\n[bold cyan]Running: {module_name}[/bold cyan]"
    )

    subprocess.run(

        [
            sys.executable,
            "-m",
            module_name
        ],

        cwd=ROOT,

        check=True

    )


def archive_previous_events():

    if not EVENT_FILE.exists():
        return

    if EVENT_FILE.stat().st_size == 0:
        return

    archive_dir = LOGS_DIR / "archive"

    archive_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    timestamp = datetime.now(
        timezone.utc
    ).strftime("%Y%m%d-%H%M%S")

    backup = (
        archive_dir
        / f"emulation_events_{timestamp}.jsonl"
    )

    shutil.copy2(EVENT_FILE, backup)

    EVENT_FILE.unlink()

    console.print(
        f"[yellow]Previous events archived: {backup.name}[/yellow]"
    )


def verify_database(environment):

    uri = os.getenv(
        "NEO4J_URI",
        "neo4j://localhost:7687"
    )

    username = os.getenv(
        "NEO4J_USERNAME",
        "neo4j"
    )

    password = os.getenv("NEO4J_PASSWORD")

    database = os.getenv(
        "NEO4J_DATABASE",
        "neo4j"
    )

    if not password:

        raise RuntimeError(
            "NEO4J_PASSWORD is missing."
        )

    driver = GraphDatabase.driver(
        uri,
        auth=(username, password)
    )

    try:

        driver.verify_connectivity()

        with driver.session(database=database) as session:

            node_count = session.run(
                """
                MATCH (n:CloudAsset {lab_id: $lab_id})
                RETURN count(n) AS total
                """,
                lab_id=LAB_ID
            ).single()["total"]

            relationship_count = session.run(
                """
                MATCH (a:CloudAsset {lab_id: $lab_id})
                      -[r]->(b:CloudAsset {lab_id: $lab_id})
                RETURN count(r) AS total
                """,
                lab_id=LAB_ID
            ).single()["total"]

            paths = session.execute_read(
                find_attack_paths,
                LAB_ID
            )

        if node_count != len(environment.nodes):

            raise RuntimeError(
                f"Graph node mismatch: {node_count}"
            )

        if relationship_count != len(environment.edges):

            raise RuntimeError(
                f"Graph relationship mismatch: {relationship_count}"
            )

        if not paths:

            raise RuntimeError(
                "No synthetic attack paths were discovered."
            )

        console.print(
            f"[green]Graph verified: {node_count} nodes, "
            f"{relationship_count} relationships.[/green]"
        )

        ranked = sorted(
            paths,
            key=lambda item: calculate_risk(
                item["path_nodes"],
                item["relationships"]
            )[0],
            reverse=True
        )

        score, severity, factors = calculate_risk(
            ranked[0]["path_nodes"],
            ranked[0]["relationships"]
        )

        console.print(
            f"[green]Attack path verified: "
            f"{score}/100 - {severity}[/green]"
        )

    finally:

        driver.close()


def verify_campaign(environment, previous_plan_id):

    plan_file = REPORTS_DIR / "campaign_plan.json"

    plan = CampaignPlan.model_validate_json(
        plan_file.read_text(encoding="utf-8-sig")
    )

    if plan.mode != "dry_run":

        raise RuntimeError(
            "Campaign is not in dry-run mode."
        )

    if plan.source_lab_id != LAB_ID:

        raise RuntimeError(
            "Campaign references an unauthorized lab."
        )

    if previous_plan_id and plan.plan_id == previous_plan_id:

        raise RuntimeError(
            "A fresh campaign plan was not generated."
        )

    violations = evaluate_plan(
        plan,
        environment,
        kill_switch_active=KILL_SWITCH.exists()
    )

    if violations:

        raise RuntimeError(
            f"Campaign rejected: {violations}"
        )

    console.print(
        f"[green]Campaign verified: {plan.plan_id}[/green]"
    )

    return plan


def verify_events(plan):

    events = load_jsonl(EVENT_FILE)

    if len(events) != len(plan.actions):

        raise RuntimeError(
            "Synthetic event count does not match campaign actions."
        )

    for event in events:

        if event["run_id"] != plan.plan_id:

            raise RuntimeError(
                "Event belongs to a different campaign."
            )

        if event["execution_mode"] != "dry_run":

            raise RuntimeError(
                "Non-dry-run event detected."
            )

        if (
            event["network_activity"] is not False
            or event["cloud_api_calls"] is not False
            or event["command_execution"] is not False
        ):

            raise RuntimeError(
                "Synthetic safety validation failed."
            )

    console.print(
        f"[green]Verified {len(events)} synthetic security events.[/green]"
    )

    return events


def verify_detection(events, plan):

    detection_file = (
        REPORTS_DIR / "detection_validation.json"
    )

    detection = load_json(detection_file)

    if detection["total_events"] != len(events):

        raise RuntimeError(
            "Detection event count mismatch."
        )

    if {
        item["event_id"]
        for item in detection["events"]
    } != {
        event["event_id"]
        for event in events
    }:

        raise RuntimeError(
            "Detection results do not match the current campaign."
        )

    if any(
        event["run_id"] != plan.plan_id
        for event in events
    ):

        raise RuntimeError(
            "Campaign correlation validation failed."
        )

    console.print(
        f"[green]Detection verified: "
        f"{detection['strict_detection_coverage_percent']}% strict coverage.[/green]"
    )

    return detection


def verify_reports(plan):

    report = load_json(
        REPORTS_DIR / "soc_report.json"
    )

    if report["report_id"] != plan.plan_id:

        raise RuntimeError(
            "SOC report belongs to a different campaign."
        )

    required_files = [
        REPORTS_DIR / "soc_report.json",
        REPORTS_DIR / "soc_report.md",
        REPORTS_DIR / "soc_report.html"
    ]

    for path in required_files:

        if not path.exists() or path.stat().st_size == 0:

            raise RuntimeError(
                f"Missing or empty report: {path.name}"
            )

    console.print(
        "[green]JSON, HTML and Markdown reports verified.[/green]"
    )

    return report


def verify_audit_logs():

    audit_files = [
        LOGS_DIR / "guardrail_audit.jsonl",
        LOGS_DIR / "emulation_audit.jsonl",
        LOGS_DIR / "detection_audit.jsonl",
        LOGS_DIR / "report_audit.jsonl"
    ]

    for path in audit_files:

        valid, last_hash = verify_chain(path)

        if not valid:

            raise RuntimeError(
                f"Audit integrity failed: {path.name}"
            )

        console.print(
            f"[green]Audit verified: {path.name}[/green]"
        )


# ---------------------------------------
# MAIN PIPELINE
# ---------------------------------------

def main():

    started_at = datetime.now(timezone.utc)

    console.print(
        Panel(
            "[bold cyan]FALCON STRIKE-AI[/bold cyan]\n"
            "END-TO-END SYNTHETIC SECURITY PIPELINE\n"
            "Version 1.0",
            border_style="cyan"
        )
    )

    try:

        # 1. Preflight checks.

        if KILL_SWITCH.exists():

            raise RuntimeError(
                "KILL SWITCH ACTIVE. Pipeline will not start."
            )

        if not os.getenv("NEO4J_PASSWORD"):

            raise RuntimeError(
                "NEO4J_PASSWORD is missing."
            )

        environment = load_environment()

        if environment.cloud_provider != "aws-simulated":

            raise RuntimeError(
                "Only synthetic cloud environments are permitted."
            )

        if environment.account_id != LAB_ID:

            raise RuntimeError(
                "Synthetic lab account allowlist failed."
            )

        REPORTS_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        LOGS_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        # Keep previous campaign reference for verification.

        previous_plan_id = None

        previous_plan_file = (
            REPORTS_DIR / "campaign_plan.json"
        )

        if previous_plan_file.exists():

            try:

                previous_plan_id = load_json(
                    previous_plan_file
                ).get("plan_id")

            except (json.JSONDecodeError, OSError):

                previous_plan_id = None

        # 2. Archive previous event data.

        archive_previous_events()

        # 3. Synthetic cloud collector.

        run_module(
            "app.collectors.synthetic_collector"
        )

        # 4. Neo4j graph construction.

        run_module(
            "app.graph.graph_builder"
        )

        verify_database(environment)

        # 5. Attack-path analysis.

        run_module(
            "app.graph.attack_paths"
        )

        # 6. Campaign planning.

        run_module(
            "app.agent.planner"
        )

        plan = verify_campaign(
            environment,
            previous_plan_id
        )

        # 7. Security guardrails.

        run_module(
            "app.guardrails.guardrail_check"
        )

        # 8. Synthetic emulation.

        run_module(
            "app.emulation.technique_runner"
        )

        events = verify_events(plan)

        # 9. Detection correlation.

        run_module(
            "app.telemetry.detection"
        )

        detection = verify_detection(
            events,
            plan
        )

        # 10. SOC reporting.

        run_module(
            "app.reporting.report_generator"
        )

        report = verify_reports(plan)

        # 11. Final audit verification.

        verify_audit_logs()

        finished_at = datetime.now(timezone.utc)

        duration = (
            finished_at - started_at
        ).total_seconds()

        console.print(
            Panel(
                "[bold green]PIPELINE COMPLETED SUCCESSFULLY[/bold green]\n\n"
                f"Campaign: {plan.plan_id}\n"
                f"Risk: {report['risk_score']}/100\n"
                f"Severity: {report['severity']}\n"
                f"Strict coverage: {report['strict_coverage']}%\n"
                f"Effective coverage: {report['effective_coverage']}%\n"
                f"MTTD: {report['mttd_seconds']} seconds\n"
                f"Events: {len(events)}\n"
                f"Duration: {duration:.2f} seconds\n\n"
                "Execution mode: SYNTHETIC DRY-RUN",
                title="FALCON STRIKE-AI FINAL SUMMARY",
                border_style="green"
            )
        )

        console.print(
            "\n[bold cyan]Open the dashboard using:[/bold cyan]"
        )

        console.print(
            "python -m streamlit run dashboard/app.py"
        )

    except Exception as error:

        console.print(
            Panel(
                f"[bold red]PIPELINE FAILED[/bold red]\n\n"
                f"{type(error).__name__}: {error}\n\n"
                "No production cloud resources were accessed.",
                border_style="red"
            )
        )

        raise SystemExit(1)


if __name__ == "__main__":
    main()
