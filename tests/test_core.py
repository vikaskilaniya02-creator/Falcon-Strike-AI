import json

import pytest

from pydantic import ValidationError

from app.agent.schemas import CampaignAction, CampaignPlan

from app.agent.technique_library import APPROVED_TECHNIQUES

from app.collectors.synthetic_collector import load_environment

from app.guardrails.policy import evaluate_plan

from app.guardrails.audit import append_event, verify_chain

from app.telemetry.detection import (
    simulate_detection,
    load_events
)


# -----------------------------------
# 1. CLOUD COLLECTOR TESTS
# -----------------------------------

def test_environment_loads(environment):

    assert len(environment.nodes) == 6
    assert len(environment.edges) == 5


def test_all_relationships_reference_existing_nodes(environment):

    node_ids = {node.id for node in environment.nodes}

    for edge in environment.edges:

        assert edge.source in node_ids
        assert edge.target in node_ids


# -----------------------------------
# 2. CAMPAIGN VALIDATION TESTS
# -----------------------------------

def test_valid_campaign(valid_plan):

    assert valid_plan.mode == "dry_run"
    assert len(valid_plan.actions) == 1


def test_unapproved_technique_rejected():

    with pytest.raises(ValidationError):

        CampaignAction(
            action_id="ACT-001",
            step=1,
            technique_id="T9999",
            technique_name="Unknown Technique",
            tactic="Unknown",
            target_asset_id="public-api",
            operation="record_synthetic_observation",
            observables=[],
            rationale="Testing invalid technique."
        )


def test_campaign_rejects_target_outside_path():

    technique = APPROVED_TECHNIQUES["T1526"]

    action = CampaignAction(
        action_id="ACT-001",
        step=1,
        technique_id=technique.technique_id,
        technique_name=technique.name,
        tactic=technique.tactic,
        target_asset_id="demo-bucket",
        operation="record_synthetic_observation",
        observables=[technique.observable],
        rationale="Testing target restriction."
    )

    with pytest.raises(ValidationError):

        CampaignPlan(
            environment="Synthetic Lab",
            source_lab_id="000000000000",
            mode="dry_run",
            path_asset_ids=["internet", "public-api"],
            actions=[action],
            safety_notice="Test only."
        )


# -----------------------------------
# 3. SECURITY GUARDRAIL TESTS
# -----------------------------------

def test_valid_campaign_allowed(valid_plan, environment):

    violations = evaluate_plan(
        valid_plan,
        environment,
        kill_switch_active=False
    )

    assert violations == []


def test_kill_switch_blocks_campaign(valid_plan, environment):

    violations = evaluate_plan(
        valid_plan,
        environment,
        kill_switch_active=True
    )

    assert any(
        "kill switch" in item.lower()
        for item in violations
    )


def test_non_allowlisted_account_blocked(valid_plan, environment):

    invalid_plan = valid_plan.model_copy(
        update={"source_lab_id": "999999999999"}
    )

    violations = evaluate_plan(
        invalid_plan,
        environment,
        kill_switch_active=False
    )

    assert any(
        "not allowlisted" in item.lower()
        for item in violations
    )


# -----------------------------------
# 4. AUDIT INTEGRITY TESTS
# -----------------------------------

def test_audit_chain_detects_tampering(tmp_path):

    audit_file = tmp_path / "audit.jsonl"

    append_event(
        {"decision": "ALLOW_DRY_RUN"},
        audit_file
    )

    append_event(
        {"decision": "BLOCK"},
        audit_file
    )

    valid, _ = verify_chain(audit_file)

    assert valid is True

    records = audit_file.read_text(
        encoding="utf-8"
    ).splitlines()

    first_record = json.loads(records[0])

    first_record["event"]["decision"] = "BLOCK"

    records[0] = json.dumps(first_record)

    audit_file.write_text(
        "\n".join(records) + "\n",
        encoding="utf-8"
    )

    valid, _ = verify_chain(audit_file)

    assert valid is False


# -----------------------------------
# 5. DETECTION ENGINE TESTS
# -----------------------------------

def make_event(technique_id):

    return {
        "event_id": "FS-EVT-TEST",
        "timestamp": "2026-12-21T00:00:00+00:00",
        "sequence": 1,
        "technique_id": technique_id
    }


def test_detected_event():

    result = simulate_detection(
        make_event("T1526")
    )

    assert result["status"] == "detected"


def test_partial_event():

    result = simulate_detection(
        make_event("T1580")
    )

    assert result["status"] == "partial"


def test_undetected_event():

    result = simulate_detection(
        make_event("T1537")
    )

    assert result["status"] == "missed"


def test_duplicate_events_rejected(tmp_path):

    event = {
        "event_id": "FS-EVT-0001",
        "execution_mode": "dry_run",
        "network_activity": False,
        "cloud_api_calls": False,
        "command_execution": False
    }

    event_file = tmp_path / "events.jsonl"

    event_file.write_text(
        json.dumps(event) + "\n"
        + json.dumps(event) + "\n",
        encoding="utf-8"
    )

    with pytest.raises(ValueError):

        load_events(event_file)
