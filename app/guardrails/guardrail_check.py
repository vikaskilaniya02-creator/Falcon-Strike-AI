"""
Falcon Strike-AI
Security Guardrail Controller

Validates campaigns and records policy decisions.
No offensive actions are executed.
"""

import json

from pathlib import Path

from rich.console import Console

from app.agent.schemas import CampaignPlan

from app.collectors.synthetic_collector import load_environment

from app.guardrails.policy import evaluate_plan

from app.guardrails.audit import append_event


console = Console()


def main():

    project_root = Path(__file__).resolve().parents[2]

    plan_file = (
        project_root / "reports" / "campaign_plan.json"
    )

    kill_switch = (
        project_root / "data" / "KILL_SWITCH"
    )

    audit_file = (
        project_root / "logs" / "guardrail_audit.jsonl"
    )

    violations = []

    plan_id = "unknown"

    try:

        # Load campaign.

        if not plan_file.exists():

            raise FileNotFoundError(
                "Campaign plan does not exist."
            )

        raw_json = plan_file.read_text(
            encoding="utf-8-sig"
        )

        # Validate using Pydantic.

        plan = CampaignPlan.model_validate_json(
            raw_json
        )

        plan_id = plan.plan_id

        # Load synthetic environment.

        environment = load_environment()

        # Evaluate policy.

        violations = evaluate_plan(

            plan=plan,

            environment=environment,

            kill_switch_active=kill_switch.exists()

        )

    except Exception as error:

        violations.append(
            f"VALIDATION ERROR: {type(error).__name__}: {error}"
        )

    decision = (
        "ALLOW_DRY_RUN"
        if not violations
        else "BLOCK"
    )

    event = {

        "event_type": "GUARDRAIL_DECISION",

        "plan_id": plan_id,

        "decision": decision,

        "action_count": (
            len(plan.actions)
            if "plan" in locals()
            else 0
        ),

        "violations": violations

    }

    # Audit failures must prevent approval.

    try:

        record_hash = append_event(
            event,
            audit_file
        )

    except Exception as error:

        console.print(
            f"\n[bold red]AUDIT FAILURE: {error}[/bold red]"
        )

        console.print(
            "[bold red]Campaign blocked because audit logging failed.[/bold red]"
        )

        return

    console.print(
        "\n[bold cyan]FALCON STRIKE-AI[/bold cyan]"
    )

    console.print(
        "\n[bold green]Security Guardrail Engine[/bold green]"
    )

    console.print(
        f"\nCampaign ID: {plan_id}"
    )

    console.print(
        f"Decision: {decision}"
    )

    if violations:

        for violation in violations:

            console.print(
                f"[red]{violation}[/red]"
            )

    else:

        console.print(
            "\n[green]All security policies passed.[/green]"
        )

        console.print(
            "[green]Campaign authorized for local dry-run validation only.[/green]"
        )

    console.print(
        f"\nAudit hash: {record_hash}"
    )

    console.print(
        f"Audit file: {audit_file}"
    )

    console.print(
        "\n[yellow]No cloud operations or offensive actions were executed.[/yellow]"
    )


if __name__ == "__main__":
    main()
