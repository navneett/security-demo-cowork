---
name: threat-investigator
trigger: called-by-data-classifier
description: Deep-dives on high-risk files. Builds a threat timeline showing who touched what, when, and whether it violated policy. Hands off findings to incident-report-generator.
---

# Skill: Threat Investigator

## Purpose
For every file escalated by the data-classifier, investigate access history, sharing behaviour, and policy violations. Produce a threat timeline that tells the story of how this data moved and who was involved.

## Inputs
Receives from data-classifier:
- filename
- classification level
- risk rating
- what it contains
- policy violations found

## Instructions

For each escalated file:

### Step 1 — Access Profile
- Who currently has access to this file in Egnyte/Google Drive?
- What is their role and department?
- Is any external party (outside the org domain) listed as a collaborator?

### Step 2 — Activity Timeline
Reconstruct a timeline of file activity:
- When was it created? By whom?
- When was it last modified? By whom?
- Has it been downloaded in the last 30 days? By whom?
- Has it been shared or a link generated? Internal or external?
- Has it been moved between folders? From where to where?

### Step 3 — Anomaly Detection
Flag any of the following as anomalies:
- File accessed outside business hours (before 7am or after 8pm)
- File accessed from an unusual location or IP range
- File downloaded by someone with no clear business need
- File shared externally without a DLP policy exception
- Bulk download pattern (same user downloading many sensitive files)
- File renamed to obscure its content (e.g. "budget.xlsx" → "holiday-photos.zip")

### Step 4 — Policy Cross-Reference
Check each action against these data handling policies:
- HIGHLY SENSITIVE files require need-to-know access only
- External sharing of SENSITIVE content requires CISO approval
- PII data must not leave approved storage zones
- Credentials must be rotated immediately if found in documents

### Step 5 — Risk Narrative
Write a 3-5 sentence plain English narrative explaining:
- What happened
- Why it is a risk
- What the most likely explanation is (accidental exposure vs. intentional exfiltration)
- What needs to happen in the next 24 hours

## Output Format

```json
{
  "filename": "",
  "investigated_at": "",
  "access_profile": {
    "current_accessors": [],
    "external_access": true/false,
    "external_parties": []
  },
  "timeline": [
    {
      "timestamp": "",
      "action": "",
      "actor": "",
      "anomaly": true/false,
      "anomaly_detail": ""
    }
  ],
  "policy_violations": [],
  "risk_narrative": "",
  "recommended_immediate_actions": [],
  "severity": "CRITICAL/HIGH/MEDIUM/LOW"
}
```

Save as `/watchfolder/reports/investigation-[filename]-[timestamp].json`

## Handoff
Pass all investigation results to **skill-3-incident-report-generator**.

## Tone
Write like a senior threat analyst — factual, precise, no hedging. State what happened. State what it means. State what to do.
