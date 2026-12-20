"""
Falcon Strike-AI
Security Guardrail Policy Engine

Allows only validated, synthetic, dry-run plans.
"""

from app.agent.technique_library import APPROVED_TECHNIQUES


# Compiled synthetic lab allowlist.

ALLOWED_LAB_ID = "000000000000"

# Only this harmless operation is permitted.

ALLOWED_OPERATIONS = {
    "record_synthetic_observation"
}


def evaluate_plan(
    plan,
    environment,
    kill_switch_active=False
):

    violations = []

    # 1. Account allowlist.

    if plan.source_lab_id != ALLOWED_LAB_ID:

        violations.append(
            "BLOCKED: Account is not allowlisted."
        )

    if environment.account_id != ALLOWED_LAB_ID:

        violations.append(
            "BLOCKED: Environment account is not allowlisted."
        )

    if environment.cloud_provider != "aws-simulated":

        violations.append(
            "BLOCKED: Only synthetic AWS environments are permitted."
        )

    # 2. Dry-run enforcement.

    if plan.mode != "dry_run":

        violations.append(
            "BLOCKED: Only dry-run campaigns are permitted."
        )

    # 3. Kill switch.

    if kill_switch_active:

        violations.append(
            "BLOCKED: Emergency kill switch is active."
        )

    # 4. Known synthetic assets.

    known_assets = {
        node.id for node in environment.nodes
    }

    for asset_id in plan.path_asset_ids:

        if asset_id not in known_assets:

            violations.append(
                f"BLOCKED: Unknown path asset: {asset_id}"
            )

    # 5. Technique allowlist and operation validation.

    path_assets = set(plan.path_asset_ids)

    for action in plan.actions:

        if action.technique_id not in APPROVED_TECHNIQUES:

            violations.append(
                f"BLOCKED: Unapproved technique: {action.technique_id}"
            )

        if action.operation not in ALLOWED_OPERATIONS:

            violations.append(
                f"BLOCKED: Unauthorized operation: {action.operation}"
            )

        if action.target_asset_id not in known_assets:

            violations.append(
                f"BLOCKED: Unknown target: {action.target_asset_id}"
            )

        if action.target_asset_id not in path_assets:

            violations.append(
                f"BLOCKED: Target outside approved path: {action.target_asset_id}"
            )

        if action.technique_id in APPROVED_TECHNIQUES:

            expected = APPROVED_TECHNIQUES[
                action.technique_id
            ].observable

            if action.observables != [expected]:

                violations.append(
                    f"BLOCKED: Unexpected observable for {action.technique_id}"
                )

    return violations
