# Cloud Exposure Validation Lab

### Synthetic Cloud Security Analysis & Detection Validation Platform

An educational cybersecurity engineering project that demonstrates cloud asset modelling, attack-path analysis, security guardrails, synthetic adversary emulation and SOC detection validation.

The platform combines Python, Neo4j, Pydantic and Streamlit to build a local synthetic cloud security environment.

**Project type:** Cybersecurity / Cloud Security / Detection Engineering

**Environment:** Windows 11

**Execution mode:** Local synthetic laboratory

---

## 1. Project Overview

Modern cloud environments contain identities, permissions, workloads and storage resources connected through complex relationships.

Misconfigured permissions and excessive trust relationships can create potential paths to sensitive resources.

This project demonstrates how a security analysis engine can:

- Model cloud identities and resources.
- Build an attack graph.
- Identify potential attack paths.
- Prioritize security weaknesses.
- Generate structured security campaign plans.
- Enforce security guardrails.
- Generate synthetic security telemetry.
- Validate simulated detection coverage.
- Produce SOC-ready security reports.

All initial testing uses fictional cloud assets and local synthetic events.

## 2. Key Features

### Cloud Security Modelling
- Synthetic AWS environment.
- IAM role and permission modelling.
- Cloud asset inventory.
- Identity and resource relationships.

### Attack Graph Analysis
- Neo4j graph database.
- Cypher-based path discovery.
- Cloud identity relationship modelling.
- Risk prioritization using an illustrative scoring heuristic.

### Campaign Planning
- Approved MITRE ATT&CK technique library.
- Structured campaign generation.
- Pydantic schema validation.
- Dry-run campaign planning.

### Security Guardrails
- Synthetic account allowlisting.
- Technique validation.
- Target validation.
- Emergency kill switch.
- Dry-run enforcement.
- SHA-256 hash-chained audit records.

### Synthetic Adversary Emulation
- ATT&CK-mapped synthetic events.
- Unique synthetic markers.
- JSONL telemetry.
- No real offensive operations.

### Detection Engineering
- Simulated SIEM detection rules.
- Detected, partial and missed classifications.
- Detection coverage calculations.
- Mean Time To Detect (MTTD).

### SOC Reporting
- JSON reports.
- HTML reports.
- Markdown reports.
- Prioritized remediation recommendations.

### Security Dashboard
- Streamlit interface.
- Risk overview.
- Attack graph visualization.
- Detection analytics.
- SOC report downloads.

## 3. Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application |
| Neo4j | Graph database |
| Cypher | Attack-path queries |
| Pydantic | Data validation |
| Rich | Terminal interface |
| Streamlit | Security dashboard |
| Pytest | Automated testing |
| SHA-256 | Audit hash chaining |
| JSON / JSONL | Data and telemetry storage |
| HTML / Markdown | Security reporting |

## 4. Architecture

```text
          SYNTHETIC CLOUD LAB
                   |
                   v
            CLOUD COLLECTOR
                   |
                   v
             NEO4J GRAPH
                   |
                   v
          ATTACK-PATH ENGINE
                   |
                   v
            CAMPAIGN PLANNER
                   |
                   v
          SECURITY GUARDRAILS
                   |
                   v
          SYNTHETIC EMULATION
                   |
                   v
          DETECTION ENGINE
                   |
                   v
           SOC REPORT GENERATOR
                   |
          +--------+--------+
          |        |        |
          v        v        v
         JSON     HTML   MARKDOWN
                   |
                   v
            STREAMLIT DASHBOARD
```

## 5. Project Structure

```text
Cloud-Exposure-Validation-Lab/
│
├── app/
│   ├── main.py
│   │
│   ├── collectors/
│   ├── graph/
│   ├── agent/
│   ├── guardrails/
│   ├── emulation/
│   ├── telemetry/
│   └── reporting/
│
├── dashboard/
│   └── app.py
│
├── data/
│   └── lab_environment.json
│
├── reports/
│   ├── campaign_plan.json
│   ├── detection_validation.json
│   ├── soc_report.json
│   ├── soc_report.html
│   └── soc_report.md
│
├── tests/
│   ├── conftest.py
│   └── test_core.py
│
├── docs/
│
├── requirements.txt
├── .gitignore
└── README.md
```

## 6. Installation

### Prerequisites

- Windows 11
- Python 3.11 or newer
- Git
- Visual Studio Code
- Neo4j Desktop

The project has been developed and tested using Python 3.14.5.

### Step 1: Clone the repository

```powershell
git clone <YOUR_GITHUB_REPOSITORY_URL>
```

```powershell
cd Cloud-Exposure-Validation-Lab
```

### Step 2: Create a virtual environment

```powershell
py -3.14 -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

### Step 3: Install dependencies

```powershell
python -m pip install --upgrade pip
```

```powershell
python -m pip install -r requirements.txt
```

### Step 4: Configure Neo4j

Start your local Neo4j database.

Configure its connection in PowerShell:

```powershell
$env:NEO4J_URI = "neo4j://localhost:7687"

$env:NEO4J_USERNAME = "neo4j"

$env:NEO4J_DATABASE = "neo4j"
```

Enter your database password securely:

```powershell
$securePassword = Read-Host "Neo4j password" -AsSecureString

$env:NEO4J_PASSWORD = (
    New-Object System.Net.NetworkCredential("", $securePassword)
).Password
```

Never publish database passwords or credentials.

## 7. Running the Application

Execute the complete synthetic pipeline:

```powershell
python -m app.main
```

The application coordinates:

1. Synthetic cloud collection.
2. Neo4j graph construction.
3. Attack-path analysis.
4. Campaign planning.
5. Security guardrail validation.
6. Synthetic emulation.
7. Detection validation.
8. SOC reporting.

### Launch the dashboard

```powershell
python -m streamlit run dashboard/app.py
```

Open:

```text
http://localhost:8501
```

## 8. Automated Testing

Run the test suite:

```powershell
python -m pytest -v
```

Initial test results:

```text
13 passed in 0.28s
```

The tests cover:

- Cloud inventory validation.
- Graph relationship integrity.
- Campaign schema validation.
- Unauthorized technique rejection.
- Target restrictions.
- Account allowlisting.
- Kill switch behaviour.
- Audit tampering detection.
- Detection correlation.
- Duplicate event rejection.

## 9. Example Lab Results

The initial synthetic environment contains:

| Resource | Quantity |
|---|---:|
| Cloud assets | 6 |
| Relationships | 5 |
| IAM roles | 2 |
| Public endpoints | 1 |
| Synthetic campaign actions | 4 |
| Synthetic security events | 4 |

Illustrative attack-path prioritization:

```text
Risk Score: 100/100
Severity: CRITICAL
```

Simulated detection results:

| Metric | Result |
|---|---:|
| Detected | 2 |
| Partial | 1 |
| Missed | 1 |
| Strict coverage | 50% |
| Effective coverage | 75% |
| MTTD | 3.23 seconds |

These are results from the synthetic laboratory, not measurements from a production environment.

## 10. Security and Safety

This project is an educational security engineering prototype.

Safety boundaries:

- Synthetic cloud resources only.
- No real credential harvesting.
- No live exploitation.
- No malware execution.
- No production cloud access.
- Dry-run campaign planning.
- Restricted synthetic actions.
- Emergency kill switch.
- Auditable security decisions.

The hash-chained logs provide tamper evidence but are not independently immutable.

## 11. Current Implementation Limitations

The following capabilities are not yet implemented:

- Live AWS inventory collection through Boto3.
- Actual LLM-based campaign planning.
- Azure and GCP integrations.
- Open Policy Agent integration.
- Kubernetes-based ephemeral runners.
- OpenTelemetry instrumentation.
- Real SIEM/EDR integration.
- Production-grade immutable audit storage.
- Performance validation at 10,000+ graph nodes.

The current campaign planner is deterministic, and the detection engine is a simulated SIEM stub.

## 12. Future Enhancements

- Integrate an LLM with restricted structured-output planning.
- Implement read-only AWS asset collection.
- Add stronger external audit-log protection.
- Introduce comprehensive detection rule testing.
- Add additional synthetic ATT&CK scenarios.
- Improve dashboard analytics.
- Add large-scale graph performance testing.

## 13. Disclaimer

This project is an independent educational cybersecurity prototype.

It is not an official product of CrowdStrike or any other security vendor.

All demonstrated cloud environments, attack paths, telemetry, detection results and performance measurements are synthetic unless explicitly stated otherwise.

No production infrastructure is targeted.

---

**Project:** Cloud Exposure Validation Lab

**Category:** Cloud Security | Cybersecurity | Detection Engineering | Python

**Status:** Educational prototype