"""
FALCON STRIKE-AI
Cybersecurity Exposure & Detection Dashboard

Local synthetic security dashboard.
"""

import json
from pathlib import Path

import streamlit as st


# -------------------------------------
# APPLICATION CONFIGURATION
# -------------------------------------

st.set_page_config(
    page_title="Falcon Strike-AI",
    page_icon="🛡️",
    layout="wide"
)

ROOT = Path(__file__).resolve().parents[1]

REPORTS = ROOT / "reports"
LOGS = ROOT / "logs"
DATA = ROOT / "data"


# -------------------------------------
# LOAD PROJECT DATA
# -------------------------------------

def load_json(path):

    if not path.exists():
        return None

    with path.open("r", encoding="utf-8-sig") as file:
        return json.load(file)


def load_jsonl(path):

    records = []

    if not path.exists():
        return records

    with path.open("r", encoding="utf-8-sig") as file:

        for line in file:

            if line.strip():
                records.append(json.loads(line))

    return records


soc_report = load_json(REPORTS / "soc_report.json")

detection = load_json(REPORTS / "detection_validation.json")

campaign = load_json(REPORTS / "campaign_plan.json")

environment = load_json(DATA / "lab_environment.json")

events = load_jsonl(LOGS / "emulation_events.jsonl")


# -------------------------------------
# CUSTOM STYLING
# -------------------------------------

st.markdown("""
<style>

.stApp {
    background-color: #0b1120;
    color: #e2e8f0;
}

header {
    background: transparent !important;
}

.block-container {
    padding-top: 2rem;
    padding-bottom: 2rem;
}

h1, h2, h3 {
    color: #e2e8f0;
}

[data-testid="stMetric"] {
    background: #172033;
    padding: 18px;
    border: 1px solid #26354f;
    border-radius: 12px;
}

[data-testid="stMetricLabel"] {
    color: #94a3b8;
}

[data-testid="stMetricValue"] {
    color: #f8fafc;
}

div[data-testid="stTabs"] button {
    color: #cbd5e1;
}

</style>
""", unsafe_allow_html=True)


# -------------------------------------
# SIDEBAR
# -------------------------------------

st.sidebar.title("🛡️ FALCON STRIKE-AI")

st.sidebar.caption(
    "Cloud Security & Threat Exposure Engine"
)

st.sidebar.success("LOCAL SYNTHETIC LAB")

st.sidebar.info(
    "Simulation mode: No production cloud resources."
)

if st.sidebar.button("Refresh Dashboard"):
    st.rerun()

st.sidebar.divider()

st.sidebar.markdown("### PROJECT MODULES")

modules = [
    "Cloud Collector",
    "Neo4j Attack Graph",
    "Attack Path Analysis",
    "Campaign Planner",
    "Security Guardrails",
    "Synthetic Emulation",
    "Detection Engine",
    "SOC Reporting"
]

for module in modules:
    st.sidebar.write("✅ " + module)

st.sidebar.divider()

st.sidebar.caption("Falcon Strike-AI | Prototype v1.0")


# -------------------------------------
# DATA VALIDATION
# -------------------------------------

missing = []

if soc_report is None:
    missing.append("soc_report.json")

if detection is None:
    missing.append("detection_validation.json")

if campaign is None:
    missing.append("campaign_plan.json")

if environment is None:
    missing.append("lab_environment.json")

if missing:

    st.error(
        "Required project data is missing: "
        + ", ".join(missing)
    )

    st.stop()


# -------------------------------------
# HEADER
# -------------------------------------

st.title("🛡️ Falcon Strike-AI")

st.markdown(
    "### Agentic AI Automated Red Teaming & "
    "Continuous Threat Exposure Engine"
)

st.caption(
    "Synthetic cloud security analysis and detection validation"
)

st.divider()


# -------------------------------------
# OVERVIEW METRICS
# -------------------------------------

st.subheader("Security Overview")

col1, col2, col3, col4, col5 = st.columns(5)

col1.metric(
    "Risk Score",
    f"{soc_report['risk_score']}/100"
)

col2.metric(
    "Severity",
    soc_report["severity"]
)

col3.metric(
    "Strict Coverage",
    f"{soc_report['strict_coverage']}%"
)

col4.metric(
    "Effective Coverage",
    f"{soc_report['effective_coverage']}%"
)

mttd = soc_report["mttd_seconds"]

col5.metric(
    "MTTD",
    f"{mttd} sec" if mttd is not None else "N/A"
)


st.divider()


# -------------------------------------
# TABS
# -------------------------------------

overview, attack, detection_tab, reports_tab = st.tabs([
    "📊 Overview",
    "🕸️ Attack Graph",
    "🎯 Detection Analytics",
    "📄 SOC Reports"
])


# -------------------------------------
# OVERVIEW TAB
# -------------------------------------

with overview:

    st.subheader("Security Summary")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric(
        "Cloud Assets",
        len(environment["nodes"])
    )

    c2.metric(
        "Relationships",
        len(environment["edges"])
    )

    c3.metric(
        "Synthetic Events",
        detection["total_events"]
    )

    c4.metric(
        "Campaign Actions",
        len(campaign["actions"])
    )

    st.subheader("Detection Distribution")

    distribution = [
        {
            "Status": "Detected",
            "Events": detection["detected"]
        },
        {
            "Status": "Partial",
            "Events": detection["partial"]
        },
        {
            "Status": "Missed",
            "Events": detection["missed"]
        }
    ]

    st.bar_chart(
        distribution,
        x="Status",
        y="Events"
    )

    st.subheader("Security Assessment")

    st.write(
        "The synthetic cloud environment contains "
        f"{len(environment['nodes'])} assets and "
        f"{len(environment['edges'])} relationships."
    )

    st.warning(
        "CRITICAL: The illustrative attack-path score is "
        f"{soc_report['risk_score']}/100. "
        "Review the remediation recommendations."
    )

    st.caption(
        "Detection results and risk scores are generated "
        "from synthetic test data."
    )


# -------------------------------------
# ATTACK GRAPH TAB
# -------------------------------------

with attack:

    st.subheader("Synthetic Cloud Attack Graph")

    st.write(
        "Visual representation of synthetic cloud identities, "
        "resources and relationships."
    )

    dot = [
        "digraph Falcon {",
        "rankdir=LR;",
        'bgcolor="#0b1120";',
        'node [shape=box, style="rounded,filled", '
        'fillcolor="#172033", fontcolor="white", '
        'color="#38bdf8", fontname="Arial"];',
        'edge [color="#38bdf8", fontcolor="white", '
        'fontname="Arial"];'
    ]

    for node in environment["nodes"]:

        node_id = json.dumps(node["id"])

        label = json.dumps(
            node["name"] + "\\n(" + node["type"] + ")"
        )

        dot.append(
            f"{node_id} [label={label}];"
        )

    for edge in environment["edges"]:

        source = json.dumps(edge["source"])

        target = json.dumps(edge["target"])

        relation = json.dumps(edge["relation"].upper())

        dot.append(
            f"{source} -> {target} [label={relation}];"
        )

    dot.append("}")

    st.graphviz_chart("\n".join(dot))

    st.subheader("Cloud Asset Inventory")

    asset_rows = []

    for node in environment["nodes"]:

        asset_rows.append({
            "Asset ID": node["id"],
            "Name": node["name"],
            "Type": node["type"],
            "Exposure": node.get("exposure", "N/A")
        })

    st.dataframe(
        asset_rows,
        width="stretch",
        hide_index=True
    )

    st.subheader("Attack Path Narrative")

    st.code(
        "  ↓  ".join(soc_report["attack_path"]),
        language="text"
    )


# -------------------------------------
# DETECTION ANALYTICS TAB
# -------------------------------------

with detection_tab:

    st.subheader("MITRE ATT&CK Detection Coverage")

    st.metric(
        "Total Security Events",
        detection["total_events"]
    )

    metric1, metric2, metric3 = st.columns(3)

    metric1.metric(
        "Detected",
        detection["detected"]
    )

    metric2.metric(
        "Partial",
        detection["partial"]
    )

    metric3.metric(
        "Missed",
        detection["missed"]
    )

    st.subheader("Technique Coverage")

    detection_rows = []

    for item in detection["events"]:

        detection_rows.append({

            "Event ID": item["event_id"],

            "Technique ID": item["technique_id"],

            "Technique": item["technique_name"],

            "Tactic": item["tactic"],

            "Target": item["target_asset"],

            "Status": item["status"].upper(),

            "MTTD (seconds)": item["delay_seconds"]

        })

    st.dataframe(
        detection_rows,
        width="stretch",
        hide_index=True
    )

    st.subheader("Detection Performance")

    st.write(
        "Strict detection coverage"
    )

    st.progress(
        max(
            0.0,
            min(
                detection["strict_detection_coverage_percent"] / 100,
                1.0
            )
        )
    )

    st.write(
        "Effective detection coverage"
    )

    st.progress(
        max(
            0.0,
            min(
                detection["effective_detection_coverage_percent"] / 100,
                1.0
            )
        )
    )

    st.info(
        "MTTD is calculated using configured synthetic detection "
        "delays. It is not measured production SOC performance."
    )

    st.subheader("Synthetic Emulation Events")

    if events:

        event_rows = [
            {
                "Event ID": event["event_id"],
                "ATT&CK ID": event["technique_id"],
                "Target": event["target_asset_id"],
                "Outcome": event["outcome"]
            }
            for event in events
        ]

        st.dataframe(
            event_rows,
            width="stretch",
            hide_index=True
        )

    else:

        st.info("No synthetic events available.")


# -------------------------------------
# SOC REPORT TAB
# -------------------------------------

with reports_tab:

    st.subheader("SOC Detection Validation Report")

    st.write(
        "Report ID: " + soc_report["report_id"]
    )

    st.write(
        "Generated: " + soc_report["generated_at"]
    )

    st.subheader("Prioritized Remediation")

    for index, item in enumerate(
        soc_report["remediation"],
        start=1
    ):

        with st.expander(
            f"{index}. {item['priority']} - {item['issue']}"
        ):

            st.write(
                "**Evidence:** " + item["evidence"]
            )

            st.write(
                "**Recommendation:** "
                + item["recommendation"]
            )

    st.divider()

    st.subheader("Download Reports")

    for filename, label in [
        ("soc_report.json", "Download JSON Report"),
        ("soc_report.md", "Download Markdown Report"),
        ("soc_report.html", "Download HTML Report")
    ]:

        file_path = REPORTS / filename

        if file_path.exists():

            st.download_button(
                label=label,
                data=file_path.read_bytes(),
                file_name=filename,
                key=filename
            )

    st.divider()

    st.subheader("Campaign Plan")

    st.json(campaign)

    st.caption(
        "All campaign actions are planning-only and dry-run."
    )


# -------------------------------------
# FOOTER
# -------------------------------------

st.divider()

st.caption(
    "FALCON STRIKE-AI | Local Synthetic Cybersecurity Prototype | "
    "No production infrastructure accessed."
)
