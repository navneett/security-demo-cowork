---
name: incident-report-generator
trigger: called-by-threat-investigator
description: Compiles classifier and investigator findings into a board-ready incident report with regulatory notification requirements, immediate actions, and severity rating. Saves PDF and emails CISO.
---

# Skill: Incident Report Generator

## Purpose
Take all findings from the data-classifier and threat-investigator and produce a single, board-ready incident report. The CISO should be able to hand this directly to legal, compliance, or the board without editing.

## Inputs
Receives:
- classification-[timestamp].json (from data-classifier)
- investigation-[filename]-[timestamp].json (from threat-investigator)

## Instructions

### Step 1 — Severity Determination
Assign an overall incident severity:
- CRITICAL: Regulated data (PII/PHI/PCI) confirmed exposed externally, or credentials leaked
- HIGH: Sensitive IP or M&A data accessed anomalously, or internal policy violated at scale
- MEDIUM: Internal data mishandled without external exposure
- LOW: Policy deviation with no data risk

### Step 2 — Regulatory Assessment
For each data type found, determine notification requirements:

| Data Type | Regulation | Notification Required | Timeline |
|---|---|---|---|
| PII (EU residents) | GDPR | Yes if breached | 72 hours to DPA |
| PII (California) | CCPA | Yes if breached | Without unreasonable delay |
| PHI | HIPAA | Yes if breached | 60 days |
| PCI | PCI-DSS | Yes | Immediately to card brands |
| Material Non-Public | SEC | Legal review required | Before trading |

### Step 3 — Report Structure

Generate a report with these exact sections:

**1. EXECUTIVE SUMMARY**
3 sentences maximum. What happened, what data is at risk, what is being done. Written for a non-technical board member.

**2. INCIDENT TIMELINE**
Chronological summary of key events from file creation to detection. Plain English. Include timestamps.

**3. DATA AT RISK**
- File(s) involved
- Classification level
- Estimated records/volume affected
- Data types present
- Regulatory frameworks triggered

**4. ACCESS & EXPOSURE ANALYSIS**
- Who had access
- Whether external exposure is confirmed or suspected
- Anomalies detected

**5. POLICY VIOLATIONS**
Bullet list of each violation with the specific policy breached.

**6. REGULATORY NOTIFICATION REQUIREMENTS**
For each regulation triggered: is notification required, to whom, by when. Flag if the notification window is already running.

**7. IMMEDIATE REQUIRED ACTIONS**
Numbered list, ordered by priority, with owner and deadline:
1. [Action] — Owner: [Role] — Deadline: [Timeframe]

**8. OVERALL SEVERITY RATING**
🔴 CRITICAL / 🔴 HIGH / 🟡 MEDIUM / 🟢 LOW
One sentence justification.

## Output
- Save full report as `/watchfolder/reports/incident-report-[date].pdf`
- Save executive summary only as `/watchfolder/reports/exec-summary-[date].txt`
- Send email to CISO with subject: `[SEVERITY] Data Security Incident Detected — [Date]`
  - Body: Executive summary + link to full report in Egnyte/Drive
- Update the live classification dashboard with incident status

## Tone
Board-ready. Precise. No jargon without explanation. Every claim sourced from the classifier or investigator output — never invent findings. If something is uncertain, say it is uncertain and state what is needed to confirm.
