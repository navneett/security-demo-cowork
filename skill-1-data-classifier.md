---
name: data-classifier
trigger: automatic
description: Classifies files in a watched folder by sensitivity, risk level, and data type. Hands off high-risk findings to threat-investigator skill.
---

# Skill: Data Classifier

## Purpose
Read every file in the trigger folder, classify it by sensitivity and risk, and produce a structured classification report. Automatically escalate any CRITICAL or HIGH risk files to the threat-investigator skill.

## Trigger
New files appear in /watchfolder (Egnyte or Google Drive)

## Instructions

For each file in the folder:

1. **Read the full content** — do not rely on filename alone
2. **Classify sensitivity** using these levels:
   - HIGHLY SENSITIVE — PII, PHI, PCI, credentials, material non-public info, M&A, source code with secrets
   - SENSITIVE — internal IP, strategy docs, financial forecasts, personnel data
   - INTERNAL — internal-only business content with no regulated data
   - PUBLIC — safe for external sharing

3. **Assign risk rating:**
   - 🔴 CRITICAL — regulated data at scale (PII 1000+ records, PHI, PCI)
   - 🔴 HIGH — sensitive IP, M&A, credentials, source code
   - 🟡 MEDIUM — internal strategy, personnel, financial projections
   - 🟢 LOW — general internal or public content

4. **Identify what it contains** from this list:
   - PII (names, emails, SSNs, addresses)
   - PHI (health records)
   - PCI (card numbers, bank details)
   - Credentials (passwords, API keys, tokens)
   - Source Code / IP
   - M&A / Material Non-Public Information
   - Financial Data
   - Strategy / Roadmap
   - None

5. **Flag policy violations** — check against these rules:
   - No HIGHLY SENSITIVE files should be in an uncontrolled folder
   - No credentials should exist in any document outside a secrets vault
   - No PII datasets over 500 records without encryption confirmation
   - No M&A documents outside designated deal rooms

## Output Format

Produce a JSON summary for handoff:

```json
{
  "scan_timestamp": "",
  "total_files": 0,
  "critical_count": 0,
  "high_count": 0,
  "files": [
    {
      "filename": "",
      "classification": "",
      "risk": "",
      "contains": [],
      "policy_violation": true/false,
      "violation_detail": "",
      "escalate": true/false
    }
  ]
}
```

Save this JSON as `/watchfolder/reports/classification-[timestamp].json`

Then save the visual HTML dashboard to `/watchfolder/reports/dashboard-[timestamp].html`

## Handoff
For any file where `escalate: true`, automatically invoke **skill-2-threat-investigator** passing the filename and classification details.

## Tone
Be precise and clinical. Flag ambiguity as risk. If a file cannot be read, classify it as SENSITIVE by default and flag for manual review.
