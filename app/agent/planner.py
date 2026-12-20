"""
Falcon Strike-AI
Deterministic Campaign Planner

Converts synthetic attack-path findings into
validated, dry-run campaign plans.

No actions are executed.
"""

import json
import os

from pathlib import Path

from neo4j import GraphDatabase
from rich.console import Console
from rich.table import Table

from app.graph.attack_paths import (
    ATTACK_PATH_QUERY,
    LAB_ID,
    calculate_risk
)

from app.agent.technique_library import APPROVED_TECHNIQUES

from app.agent.schemas import (
    CampaignAction,
    CampaignPlan
)


console = Console()


# Synthetic asset-to-technique mapping.

PLANNED_STAGES = [

    {
        "asset_id": "public-api",
        "technique_id": "T1526",
        "rationale": "Represent cloud service discovery."
    },

    {
        "asset_id": "app-instance",
        "technique_id": "T1580",
        "rationale": "Represent infrastructure discovery."
    },

    {
        "asset_id": "admin-role",
        "technique_id": "T1098",
        "rationale": "Represent a synthetic IAM role transition."
    },

    {
        "asset_id": "demo-bucket",
        "technique_id": "T1537",
        "rationale": "Represent a benign data-transfer marker."
    }

]


def load_paths(tx):

    result = tx.run(
        ATTACK_PATH_QUERY,
        lab_id=LAB_ID
    )

    return [
        record.data()
        for record in result
    ]


def create_campaign(path):

    path_nodes = path["path_nodes"]

    path_ids = [
        node["id"]
        for node in path_nodes
    ]

    score, severity, factors = calculate_risk(
        path_nodes,
        path["relationships"]
    )

    actions = []

    for stage in PLANNED_STAGES:

        asset_id = stage["asset_id"]

        if asset_id not in path_ids:
            continue

        technique = APPROVED_TECHNIQUES[
            stage["technique_id"]
        ]

        action = CampaignAction(

            action_id=f"ACT-{len(actions) + 1:03d}",

            step=len(actions) + 1,

            technique_id=technique.technique_id,

            technique_name=technique.name,

            tactic=technique.tactic,

            target_asset_id=asset_id,

            operation="record_synthetic_observation",

            observables=[
                technique.observable
            ],

            rationale=stage["rationale"]

        )

        actions.append(action)

    plan = CampaignPlan(

        environment="Falcon Strike-AI Synthetic AWS Lab",

        source_lab_id=LAB_ID,

        mode="dry_run",

        path_asset_ids=path_ids,

        actions=actions,

        safety_notice=(
            "Planning only. No cloud APIs, network operations, "
            "commands or real resources are accessed."
        )

    )

    return plan, score, severity, factors


def main():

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

        console.print(
            "[bold red]NEO4J_PASSWORD is missing.[/bold red]"
        )

        return

    driver = None

    try:

        console.print(
            "\n[bold cyan]FALCON STRIKE-AI[/bold cyan]"
        )

        console.print(
            "\n[bold green]Campaign Planning Engine[/bold green]"
        )

        driver = GraphDatabase.driver(
            uri,
            auth=(username, password)
        )

        driver.verify_connectivity()

        with driver.session(database=database) as session:

            paths = session.execute_read(load_paths)

        if not paths:

            console.print(
                "[yellow]No attack paths available for planning.[/yellow]"
            )

            return

        # Rank paths using the existing heuristic.

        ranked_paths = sorted(
            paths,
            key=lambda path: calculate_risk(
                path["path_nodes"],
                path["relationships"]
            )[0],
            reverse=True
        )

        selected_path = ranked_paths[0]

        plan, score, severity, factors = create_campaign(
            selected_path
        )

        # Validate the complete plan before saving.

        validated_plan = CampaignPlan.model_validate(
            plan.model_dump()
        )

        # Save generated plan.

        project_root = Path(__file__).resolve().parents[2]

        reports_directory = project_root / "reports"

        reports_directory.mkdir(
            parents=True,
            exist_ok=True
        )

        output_file = (
            reports_directory / "campaign_plan.json"
        )

        output_file.write_text(
            validated_plan.model_dump_json(indent=2),
            encoding="utf-8"
        )

        # Display campaign.

        console.print(
            "\n[green]Campaign validation successful![/green]"
        )

        console.print(
            f"\nPlan ID: {validated_plan.plan_id}"
        )

        console.print(
            f"Risk score: {score}/100"
        )

        console.print(
            f"Severity: {severity}"
        )

        console.print(
            f"Execution mode: {validated_plan.mode}"
        )

        table = Table(
            title="Approved Campaign Actions"
        )

        table.add_column("Step")
        table.add_column("ATT&CK ID")
        table.add_column("Technique")
        table.add_column("Target")
        table.add_column("Operation")

        for action in validated_plan.actions:

            table.add_row(
                str(action.step),
                action.technique_id,
                action.technique_name,
                action.target_asset_id,
                action.operation
            )

        console.print("\n")

        console.print(table)

        console.print(
            f"\n[green]Campaign saved to: {output_file}[/green]"
        )

        console.print(
            "\n[bold yellow]DRY-RUN ONLY: No actions were executed.[/bold yellow]"
        )

    except Exception as error:

        console.print(
            f"\n[bold red]Planner failed: {type(error).__name__}: {error}[/bold red]"
        )

    finally:

        if driver is not None:
            driver.close()


if __name__ == "__main__":
    main()
