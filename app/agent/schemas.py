"""
Falcon Strike-AI
Campaign Planning Schemas

Validates every generated campaign action.
"""

from datetime import datetime, timezone
from uuid import uuid4
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator
)

from app.agent.technique_library import APPROVED_TECHNIQUES


class CampaignAction(BaseModel):

    model_config = ConfigDict(extra="forbid")

    action_id: str = Field(
        pattern=r"^ACT-\d{3}$"
    )

    step: int = Field(ge=1, le=15)

    technique_id: str

    technique_name: str

    tactic: str

    target_asset_id: str

    operation: Literal["record_synthetic_observation"]

    observables: list[str] = Field(
        default_factory=list
    )

    rationale: str = Field(
        min_length=5,
        max_length=500
    )

    @field_validator("technique_id")
    @classmethod
    def check_approved_technique(cls, value):

        if value not in APPROVED_TECHNIQUES:
            raise ValueError(
                f"Technique {value} is not approved."
            )

        return value

    @model_validator(mode="after")
    def verify_technique_details(self):

        technique = APPROVED_TECHNIQUES[self.technique_id]

        if self.technique_name != technique.name:
            raise ValueError("Technique name mismatch.")

        if self.tactic != technique.tactic:
            raise ValueError("Technique tactic mismatch.")

        return self


class CampaignPlan(BaseModel):

    model_config = ConfigDict(extra="forbid")

    plan_id: str = Field(
        default_factory=lambda: f"FS-{uuid4().hex[:12]}"
    )

    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    environment: str

    source_lab_id: str

    mode: Literal["dry_run"] = "dry_run"

    path_asset_ids: list[str] = Field(
        min_length=2,
        max_length=10
    )

    actions: list[CampaignAction] = Field(
        min_length=1,
        max_length=8
    )

    safety_notice: str

    @model_validator(mode="after")
    def validate_campaign(self):

        steps = [action.step for action in self.actions]

        if steps != list(range(1, len(steps) + 1)):
            raise ValueError(
                "Campaign steps must be sequential."
            )

        path_assets = set(self.path_asset_ids)

        for action in self.actions:

            if action.target_asset_id not in path_assets:
                raise ValueError(
                    "Action target is outside the approved path."
                )

        return self
