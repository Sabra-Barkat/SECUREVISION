# SECUREVISION User Guide

## Quick Start

1. Activate your virtual environment and launch Streamlit:
   ```powershell
   .venv\Scripts\activate
   streamlit run app.py
   ```
2. On the **Overview** page, click **Load Sample Dataset** (or **Generate Demo Records**) to populate the database with synthetic logs immediately.
3. Alternatively, open **Data Explorer** to upload your own CSV file (`username,ip_address,timestamp,status`).

## Understanding Detection Alerts

Every alert in **Threat Detection** is an analytical indicator designed for human review:
- **RULE 1 — Repeated Failed Logins:** Flags bursts of failed attempts from one IP within the rolling window.
- **RULE 2 — Multiple Account Failures:** Flags one IP failing against multiple distinct usernames.
- **RULE 3 — Unusual Login Volume:** Flags IPs exceeding the configured total event threshold.
- **RULE 4 — Unusual Login Hours:** Informational notice for logins outside expected hours.
- **RULE 5 — Repeated Failure Followed by Success:** Flags multiple failures followed by a success from the same IP.
- **RULE 6 — Invalid or Malformed Records:** Flags malformed CSV rows detected during ingestion.

Click **Mark as Reviewed** once an analyst has verified the activity.

## Generating Reports

Navigate to **Reports**, optionally customize the report title or toggle PDF charts, and click **Generate CSV Report** or **Generate PDF Report** to save and download the file.
