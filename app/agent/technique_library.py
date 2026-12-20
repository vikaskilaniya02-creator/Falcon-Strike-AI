"""
Falcon Strike-AI
Approved Synthetic Technique Library

All operations are planning-only.
No cloud API calls, exploitation or network actions.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Technique:

    technique_id: str
    name: str
    tactic: str
    description: str
    observable: str


APPROVED_TECHNIQUES = {

    "T1526": Technique(
        technique_id="T1526",
        name="Cloud Service Discovery",
        tactic="Discovery",
        description="Simulate cloud service inventory discovery.",
        observable="synthetic_cloud_inventory_event"
    ),

    "T1580": Technique(
        technique_id="T1580",
        name="Cloud Infrastructure Discovery",
        tactic="Discovery",
        description="Simulate cloud infrastructure inventory.",
        observable="synthetic_infrastructure_event"
    ),

    "T1078": Technique(
        technique_id="T1078",
        name="Valid Accounts",
        tactic="Initial Access",
        description="Represent an authenticated synthetic identity event.",
        observable="synthetic_identity_event"
    ),

    "T1098": Technique(
        technique_id="T1098",
        name="Account Manipulation",
        tactic="Privilege Escalation",
        description="Represent a simulated IAM role transition.",
        observable="synthetic_role_transition_event"
    ),

    "T1552": Technique(
        technique_id="T1552",
        name="Unsecured Credentials",
        tactic="Credential Access",
        description="Represent access to a synthetic marker-secret record.",
        observable="synthetic_marker_access_event"
    ),

    "T1071.004": Technique(
        technique_id="T1071.004",
        name="DNS Application Layer Protocol",
        tactic="Command and Control",
        description="Represent a DNS signalling event without network traffic.",
        observable="synthetic_dns_signal_event"
    ),

    "T1537": Technique(
        technique_id="T1537",
        name="Transfer Data to Cloud Account",
        tactic="Exfiltration",
        description="Represent a synthetic data-transfer event without transferring data.",
        observable="synthetic_transfer_marker_event"
    )

}
