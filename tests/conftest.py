import pytest

from app.collectors.synthetic_collector import load_environment

from app.agent.schemas import CampaignAction, CampaignPlan

from app.agent.technique_library import APPROVED_TECHNIQUES


@pytest.fixture
def environment():
    return load_environment()


@pytest.fixture
def valid_plan():

    technique = APPROVED_TECHNIQUES["T1526"]

    action = CampaignAction(
        action_id="ACT-001",
        step=1,
        technique_id=technique.technique_id,
        technique_name=technique.name,
        tactic=technique.tactic,
        target_asset_id="public-api",
        operation="record_synthetic_observation",
        observables=[technique.observable],
        rationale="Test synthetic cloud service discovery."
    )

    return CampaignPlan(
        environment="Falcon Strike-AI Synthetic AWS Lab",
        source_lab_id="000000000000",
        mode="dry_run",
        path_asset_ids=["internet", "public-api"],
        actions=[action],
        safety_notice="Synthetic testing only."
    )
