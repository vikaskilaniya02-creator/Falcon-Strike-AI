"""
Falcon Strike-AI
Synthetic Adversary Emulation Engine

Records synthetic ATT&CK-mapped security events.
No real offensive operations are performed.
"""

import json
import hashlib

from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.table import Table

from app.agent.schemas import CampaignPlan
from app.collectors.synthetic_collector import load_environment
from app.agent.technique_library import APPROVED_TECHNIQUES
from app.guardrails.policy import evaluate_plan
from app.guardrails.audit import append_event


console = Console()


def create_synthetic_event(action, plan, sequence, environment):

    technique = APPROVED_TECHNIQUES[action.technique_id]

    # Generate a deterministic synthetic marker.

    marker_input = (
        f"{plan.plan_id}:"
        f"{action.action_id}:"
        f"{action.technique_id}"
    )

    marker_hash = hashlib.sha256(
        marker_input.encode("utf-8")
    ).hexdigest()[:16]

    asset_lookup = {
        node.id: node
        for node in environment.nodes
    }

    target = asset_lookup[action.target_asset_id]

    event = {

        "event_id": f"FS-EVT-{sequence:04d}",

        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "run_id": plan.plan_id,

        "action_id": action.action_id,

        "sequence": sequence,

        "technique_id": action.technique_id,

        "technique_name": technique.name,

        "tactic": technique.tactic,

        "target_asset_id": action.target_asset_id,

        "target_asset_name": target.name,

        "observable": technique.observable,

        "synthetic_marker": f"FS-SYNTH-{marker_hash}",

        "outcome": "SIMULATED",

        "execution_mode": "dry_run",

        "network_activity": False,

        "cloud_api_calls": False,

        "command_execution": False

    }

    return event


def main():

    project_root = Path(__file__).resolve().parents[2]

    plan_file = (
        project_root / "reports" / "campaign_plan.json"
    )

    kill_switch = (
        project_root / "data" / "KILL_SWITCH"
    )

    logs_directory = project_root / "logs"

    events_file = (
        logs_directory / "emulation_events.jsonl"
    )

    audit_file = (
        logs_directory / "emulation_audit.jsonl"
    )

    if not plan_file.exists():

        console.print(
            "[bold red]Campaign plan not found.[/bold red]"
        )

        return

    try:

        # Load validated campaign.

        plan = CampaignPlan.model_validate_json(
            plan_file.read_text(encoding="utf-8-sig")
        )

        # Load synthetic environment.

        environment = load_environment()

        # Recheck all guardrails.

        violations = evaluate_plan(

            plan=plan,

            environment=environment,

            kill_switch_active=kill_switch.exists()

        )

        console.print(
            "\n[bold cyan]FALCON STRIKE-AI[/bold cyan]"
        )

        console.print(
            "\n[bold green]Synthetic Adversary Emulation Engine[/bold green]"
        )

        # Reject unsafe plans.

        if violations:

            append_event(
                {
                    "event_type": "EMULATION_BLOCKED",
                    "run_id": plan.plan_id,
                    "violations": violations
                },
                audit_file
            )

            console.print(
                "\n[bold red]Campaign blocked by security guardrails.[/bold red]"
            )

            for violation in violations:

                console.print(f"[red]{violation}[/red]")

            return

        logs_directory.mkdir(
            parents=True,
            exist_ok=True
        )

        # Record campaign start.

        append_event(
            {
                "event_type": "EMULATION_STARTED",
                "run_id": plan.plan_id,
                "mode": "dry_run"
            },
            audit_file
        )

        events = []

        for sequence, action in enumerate(
            plan.actions,
            start=1
        ):

            # Check kill switch before every stage.

            if kill_switch.exists():

                append_event(
                    {
                        "event_type": "EMULATION_ABORTED",
                        "run_id": plan.plan_id,
                        "completed_events": len(events),
                        "reason": "Emergency kill switch activated"
                    },
                    audit_file
                )

                console.print(
                    "\n[bold red]EMERGENCY STOP: Kill switch activated.[/bold red]"
                )

                console.print(
                    f"Events recorded before stop: {len(events)}"
                )

                return

            # Generate synthetic event.

            event = create_synthetic_event(
                action,
                plan,
                sequence,
                environment
            )

            # Hash-chain the complete event.

            audit_hash = append_event(
                event,
                audit_file
            )

            event["audit_record_hash"] = audit_hash

            # Save the event.

            with events_file.open(
                "a",
                encoding="utf-8"
            ) as file:

                file.write(
                    json.dumps(event) + "\n"
                )

            events.append(event)

        # Record campaign completion.

        append_event(
            {
                "event_type": "EMULATION_COMPLETED",
                "run_id": plan.plan_id,
                "events_generated": len(events)
            },
            audit_file
        )

        # Display results.

        table = Table(
            title="Synthetic Security Events"
        )

        table.add_column("Event ID")
        table.add_column("ATT&CK ID")
        table.add_column("Technique")
        table.add_column("Target")
        table.add_column("Outcome")

        for event in events:

            table.add_row(
                event["event_id"],
                event["technique_id"],
                event["technique_name"],
                event["target_asset_id"],
                event["outcome"]
            )

        console.print("\n")

        console.print(table)

        console.print(
            f"\n[green]Synthetic events generated: {len(events)}[/green]"
        )

        console.print(
            f"Event file: {events_file}"
        )

        console.print(
            f"Audit file: {audit_file}"
        )

        console.print(
            "\n[bold yellow]DRY-RUN COMPLETE: No real operations were performed.[/bold yellow]"
        )

    except Exception as error:

        console.print(
            f"\n[bold red]Emulation failed: {type(error).__name__}: {error}[/bold red]"
        )


if __name__ == "__main__":
    main()
