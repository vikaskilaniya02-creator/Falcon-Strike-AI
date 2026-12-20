"""
Falcon Strike-AI
Synthetic SIEM Detection and Telemetry Engine

Correlates synthetic ATT&CK events with a simulated
detection system.
"""

import json

from pathlib import Path
from datetime import datetime, timedelta, timezone

from rich.console import Console
from rich.table import Table

from app.guardrails.audit import append_event, verify_chain


console = Console()


# ---------------------------------------
# SYNTHETIC SIEM DETECTION RULES
# ---------------------------------------

DETECTION_RULES = {

    "T1526": {
        "status": "detected",
        "delay_seconds": 2.5,
        "matched_fields": [
            "technique_id",
            "observable",
            "synthetic_marker"
        ],
        "missing_fields": []
    },

    "T1580": {
        "status": "partial",
        "delay_seconds": 4.0,
        "matched_fields": [
            "technique_id",
            "target_asset_id"
        ],
        "missing_fields": [
            "observable",
            "synthetic_marker"
        ]
    },

    "T1098": {
        "status": "detected",
        "delay_seconds": 3.2,
        "matched_fields": [
            "technique_id",
            "observable",
            "synthetic_marker"
        ],
        "missing_fields": []
    }

}


def load_events(events_file):

    events = []

    with events_file.open(
        "r",
        encoding="utf-8"
    ) as file:

        for line in file:

            if line.strip():

                events.append(json.loads(line))

    if not events:

        raise ValueError(
            "No synthetic events found."
        )

    # Prevent accidental duplicate event processing.

    event_ids = [
        event["event_id"]
        for event in events
    ]

    if len(event_ids) != len(set(event_ids)):

        raise ValueError(
            "Duplicate event IDs found. "
            "Use a clean event file before running detection."
        )

    # Reject anything that is not a synthetic dry-run event.

    for event in events:

        if event.get("execution_mode") != "dry_run":

            raise ValueError(
                "Non-dry-run event rejected."
            )

        if (
            event.get("network_activity") is not False
            or event.get("cloud_api_calls") is not False
            or event.get("command_execution") is not False
        ):

            raise ValueError(
                "Event failed synthetic safety validation."
            )

    return events


def simulate_detection(event):

    technique_id = event["technique_id"]

    rule = DETECTION_RULES.get(technique_id)

    if rule is None:

        return {

            "event_id": event["event_id"],

            "technique_id": technique_id,

            "status": "missed",

            "detection_timestamp": None,

            "delay_seconds": None,

            "matched_fields": [],

            "missing_fields": [
                "no_matching_detection_rule"
            ]

        }

    event_timestamp = datetime.fromisoformat(
        event["timestamp"].replace("Z", "+00:00")
    )

    detection_timestamp = (
        event_timestamp
        + timedelta(seconds=rule["delay_seconds"])
    )

    return {

        "alert_id": f"FS-ALERT-{event['sequence']:04d}",

        "event_id": event["event_id"],

        "technique_id": technique_id,

        "status": rule["status"],

        "detection_timestamp": detection_timestamp.isoformat(),

        "delay_seconds": rule["delay_seconds"],

        "matched_fields": rule["matched_fields"],

        "missing_fields": rule["missing_fields"]

    }


def generate_report(events):

    results = []

    for event in events:

        detection = simulate_detection(event)

        results.append({

    "event_id": event["event_id"],

    "run_id": event["run_id"],

    "technique_id": event["technique_id"],

    "technique_name": event["technique_name"],

    "tactic": event["tactic"],

    "target_asset": event["target_asset_name"],

    "status": detection["status"],

    "detection_timestamp": detection["detection_timestamp"],

    "delay_seconds": detection["delay_seconds"],

    "matched_fields": detection["matched_fields"],

    "missing_fields": detection["missing_fields"],

    "alert_id": detection.get("alert_id")

})

    total = len(results)

    detected = sum(
        item["status"] == "detected"
        for item in results
    )

    partial = sum(
        item["status"] == "partial"
        for item in results
    )

    missed = sum(
        item["status"] == "missed"
        for item in results
    )

    strict_coverage = (
        detected / total
    ) * 100

    effective_coverage = (
        (detected + partial) / total
    ) * 100

    detection_times = [
        item["delay_seconds"]
        for item in results
        if item["delay_seconds"] is not None
    ]

    mttd = (
        sum(detection_times) / len(detection_times)
        if detection_times
        else None
    )

    return {

        "report_name": "Falcon Strike-AI Detection Validation",

        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "data_source": "local_synthetic_detection_stub",

        "total_events": total,

        "detected": detected,

        "partial": partial,

        "missed": missed,

        "strict_detection_coverage_percent": round(
            strict_coverage,
            2
        ),

        "effective_detection_coverage_percent": round(
            effective_coverage,
            2
        ),

        "mttd_seconds": (
            round(mttd, 2)
            if mttd is not None
            else None
        ),

        "mttd_definition": (
            "Average simulated delay for DETECTED and PARTIAL "
            "events. MISSED events are excluded."
        ),

        "events": results

    }


def main():

    project_root = Path(__file__).resolve().parents[2]

    logs_directory = project_root / "logs"

    reports_directory = project_root / "reports"

    events_file = (
        logs_directory / "emulation_events.jsonl"
    )

    alerts_file = (
        logs_directory / "detection_alerts.jsonl"
    )

    audit_file = (
        logs_directory / "detection_audit.jsonl"
    )

    report_file = (
        reports_directory / "detection_validation.json"
    )

    try:

        console.print(
            "\n[bold cyan]FALCON STRIKE-AI[/bold cyan]"
        )

        console.print(
            "\n[bold green]Detection Engineering & Telemetry[/bold green]"
        )

        # Load and validate events.

        events = load_events(events_file)

        # Correlate events with synthetic detections.

        report = generate_report(events)

        reports_directory.mkdir(
            parents=True,
            exist_ok=True
        )

        logs_directory.mkdir(
            parents=True,
            exist_ok=True
        )

        # Save alert records for detected/partial events.

        with alerts_file.open(
            "w",
            encoding="utf-8"
        ) as file:

            for item in report["events"]:

                if item["status"] in (
                    "detected",
                    "partial"
                ):

                    file.write(
                        json.dumps(item) + "\n"
                    )

                    append_event(
                        {
                            "event_type": "DETECTION_ALERT",
                            "alert": item
                        },
                        audit_file
                    )

        # Record missed events.

        for item in report["events"]:

            if item["status"] == "missed":

                append_event(
                    {
                        "event_type": "DETECTION_MISSED",
                        "event": item
                    },
                    audit_file
                )

        # Record summary.

        append_event(
            {
                "event_type": "DETECTION_REPORT_GENERATED",
                "total_events": report["total_events"],
                "detected": report["detected"],
                "partial": report["partial"],
                "missed": report["missed"]
            },
            audit_file
        )

        # Save JSON report.

        report_file.write_text(
            json.dumps(
                report,
                indent=4
            ),
            encoding="utf-8"
        )

        # Display detection results.

        table = Table(
            title="SOC Detection Results"
        )

        table.add_column("Event ID")

        table.add_column("ATT&CK ID")

        table.add_column("Technique")

        table.add_column("Detection Status")

        table.add_column("MTTD")

        for item in report["events"]:

            delay = (
                f'{item["delay_seconds"]} sec'
                if item["delay_seconds"] is not None
                else "N/A"
            )

            table.add_row(
                item["event_id"],
                item["technique_id"],
                item["technique_name"],
                item["status"].upper(),
                delay
            )

        console.print("\n")

        console.print(table)

        console.print(
            "\n[bold]DETECTION SUMMARY[/bold]"
        )

        console.print(
            f'Total events: {report["total_events"]}'
        )

        console.print(
            f'Detected: {report["detected"]}'
        )

        console.print(
            f'Partial: {report["partial"]}'
        )

        console.print(
            f'Missed: {report["missed"]}'
        )

        console.print(
            "\n[bold cyan]DETECTION METRICS[/bold cyan]"
        )

        console.print(
            f'Strict coverage: '
            f'{report["strict_detection_coverage_percent"]}%'
        )

        console.print(
            f'Effective coverage: '
            f'{report["effective_detection_coverage_percent"]}%'
        )

        console.print(
            f'MTTD: {report["mttd_seconds"]} seconds'
        )

        console.print(
            "\n[green]Detection validation completed.[/green]"
        )

        console.print(
            f"Report: {report_file}"
        )

        console.print(
            f"Alerts: {alerts_file}"
        )

        # Verify detection audit chain.

        valid, last_hash = verify_chain(audit_file)

        console.print(
            f"\nDetection audit: {'VALID' if valid else 'INVALID'}"
        )

    except Exception as error:

        console.print(
            f"\n[bold red]Detection engine failed: "
            f"{type(error).__name__}: {error}[/bold red]"
        )


if __name__ == "__main__":
    main()
