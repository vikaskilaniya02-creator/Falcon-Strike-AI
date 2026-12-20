# Falcon Strike-AI

# SOC Detection Validation Report

**Report ID:** FS-52f308121799

**Generated:** 2026-12-20T18:52:08.669354+00:00

---

## 1. Executive Summary

- Risk score: 100/100
- Severity: CRITICAL
- Total events: 4
- Detected: 2
- Partial: 1
- Missed: 1
- Strict coverage: 50.0%
- Effective coverage: 75.0%
- MTTD: 3.23 seconds

## 2. Attack Path

```text
Internet -> Demo Public API -> Demo Application Server -> DemoApplicationRole -> DemoAdminRole -> demo-sensitive-data-bucket
```

## 3. Risk Factors

- Public endpoint exposure (+25)
- Wildcard permissions (+30)
- Sensitive storage target (+25)
- Role assumption relationship (+10)
- External-to-storage path (+10)

## 4. MITRE ATT&CK Coverage

| Technique | Tactic | Status | MTTD |
|---|---|---|---|
| T1526 - Cloud Service Discovery | Discovery | DETECTED | 2.5 |
| T1580 - Cloud Infrastructure Discovery | Discovery | PARTIAL | 4.0 |
| T1098 - Account Manipulation | Privilege Escalation | DETECTED | 3.2 |
| T1537 - Transfer Data to Cloud Account | Exfiltration | MISSED | None |

## 5. Prioritized Remediation

### 1. Public endpoint exposure

**Priority:** HIGH

**Evidence:** Demo Public API

**Recommendation:** Review ingress restrictions, enforce authentication, and expose only services that require public access.

### 2. Wildcard IAM permissions

**Priority:** CRITICAL

**Evidence:** DemoAdminRole

**Recommendation:** Replace wildcard permissions with narrowly scoped actions and resources using least privilege.

### 3. Cross-role trust relationship

**Priority:** HIGH

**Evidence:** Synthetic CAN_ASSUME relationship

**Recommendation:** Restrict role trust relationships and validate trusted principals and required conditions.

### 4. Sensitive storage resource

**Priority:** HIGH

**Evidence:** demo-sensitive-data-bucket

**Recommendation:** Enforce private access, encryption, least-privilege permissions and storage access monitoring.

### 5. Partial detection: T1580

**Priority:** MEDIUM

**Evidence:** Cloud Infrastructure Discovery

**Recommendation:** Improve detection context and telemetry coverage to identify the complete synthetic event.

### 6. Missed detection: T1537

**Priority:** HIGH

**Evidence:** Transfer Data to Cloud Account

**Recommendation:** Develop and validate a detection rule for the associated synthetic observable.

## 6. Known Limitations

- The environment contains synthetic cloud assets only.
- Detection correlation uses a simulated SIEM stub.
- MTTD uses configured simulated delays, not measured production telemetry.
- Risk scoring is an illustrative heuristic, not a probability of compromise.
- No real cloud API calls, exploitation or network operations were performed.