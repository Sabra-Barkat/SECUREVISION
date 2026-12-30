<div align="center">

<img src="assets/banner.svg" alt="SECUREVISION: Python Security Log Analyzer" width="100%">

<br/>

<img src="assets/typing_subtitle.svg" alt="Animated SECUREVISION capabilities" width="92%">

<br/><br/>

![Python](https://img.shields.io/badge/Python-3.11%2B-1B2838?style=for-the-badge&logo=python&logoColor=20D6C7)
![Streamlit](https://img.shields.io/badge/Streamlit-Obsidian%20UI-1B2838?style=for-the-badge&logo=streamlit&logoColor=FF647C)
![SQLite](https://img.shields.io/badge/SQLite-SQLAlchemy%20ORM-1B2838?style=for-the-badge&logo=sqlite&logoColor=36D6A0)
![Plotly](https://img.shields.io/badge/Plotly-Interactive%20SOC-1B2838?style=for-the-badge&logo=plotly&logoColor=9B8CFF)
![Pytest](https://img.shields.io/badge/Tests-Pytest%20Verified-1B2838?style=for-the-badge&logo=pytest&logoColor=20D6C7)

<br/>

A defensive **Security Operations Center (SOC)** analytics platform that validates authentication logs,<br>
highlights unusual login behavior, tracks IP activity, and exports CSV &amp; PDF security reports.

</div>

<br/>

> [!IMPORTANT]
> **Defensive Monitoring Boundary:** Use only local, authorized, or synthetic logs. Rule-based alerts indicate patterns requiring human review — never confirmed compromise, and SECUREVISION never blocks IP addresses automatically.

<img src="assets/cyber_divider.svg" alt="" width="100%">

## ⚡ Live SOC Telemetry Preview

<div align="center">
  <img src="assets/soc_live_ui.svg" alt="Animated Obsidian Cyber SOC Dashboard & Threat Radar" width="100%">
</div>

<img src="assets/cyber_divider.svg" alt="" width="100%">

## ✨ Core Capabilities

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>🛡️ 6 Defensive Detection Rules</h3>
      <p>Detects repeated failed logins, multi-account failures, unusual login volume, off-hours activity, failure-followed-by-success patterns, and malformed log rows with clear analyst explanations.</p>
    </td>
    <td width="50%" valign="top">
      <h3>🔍 CSV Validation &amp; Profiling</h3>
      <p>Normalizes headers, checks IPv4/IPv6 syntax and timestamps, flags duplicates, and lets analysts choose between <strong>Strict Reject</strong> or <strong>Partial Import</strong> modes.</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>🌐 IP Behavior Inspector</h3>
      <p>Ranks IP addresses by failure counts, computes failure rates, maps associated usernames, and renders per-IP activity timelines.</p>
    </td>
    <td width="50%" valign="top">
      <h3>📄 CSV &amp; PDF Reporting + ML</h3>
      <p>Exports structured CSV summaries and multi-section ReportLab PDF reports with vector charts, plus an optional experimental <strong>Isolation Forest</strong> explorer.</p>
    </td>
  </tr>
</table>

<details>
<summary><strong>🔎 Inspect All 6 Defensive Rules &amp; Severity Levels</strong></summary>

<br/>

| Rule | Pattern Monitored | Default Severity |
| :--- | :--- | :--- |
| **Rule 1 — Repeated Failed Logins** | 5+ failed attempts from one IP within a 15-minute rolling window | `HIGH` / `CRITICAL` |
| **Rule 2 — Multiple Account Failures** | Failed logins against 3+ distinct usernames from one IP | `HIGH` |
| **Rule 3 — Unusual Login Volume** | Total login activity from an IP exceeds configurable threshold | `MEDIUM` / `HIGH` |
| **Rule 4 — Unusual Login Hours** | Activity outside expected hours (informational notice only) | `LOW` |
| **Rule 5 — Failure Followed by Success** | Repeated failed attempts followed by a success from the same IP | `CRITICAL` |
| **Rule 6 — Invalid / Malformed Records** | Bad IP syntax, unparseable timestamps, or unsupported statuses | `LOW` / `MEDIUM` |

</details>

<img src="assets/cyber_divider.svg" alt="" width="100%">

## 🏗 Animated Data Pipeline

<div align="center">
  <img src="assets/pipeline.svg" alt="CSV logs, validate, store, detect, visualize, report" width="100%">
</div>

<img src="assets/cyber_divider.svg" alt="" width="100%">

## 📸 Application Screenshots

*Captured from the running Obsidian Cyber dashboard using the included synthetic sample dataset.*

### Overview Dashboard
![Overview dashboard](assets/screenshots/overview.png)

<table>
  <tr>
    <td width="50%" align="center">
      <strong>Threat Detection &amp; Triage</strong><br/><br/>
      <img src="assets/screenshots/threat-detection.png" alt="Threat detection alerts" width="100%">
    </td>
    <td width="50%" align="center">
      <strong>IP Analysis Inspector</strong><br/><br/>
      <img src="assets/screenshots/ip-analysis.png" alt="IP analysis table" width="100%">
    </td>
  </tr>
</table>

<img src="assets/cyber_divider.svg" alt="" width="100%">

## 🚀 Quick Start (Windows PowerShell)

<div align="center">
  <img src="assets/terminal_quickstart.svg" alt="Animated Quick Start Terminal Commands" width="100%">
</div>

<br/>

```powershell
git clone https://github.com/Sabra-Barkat/SECUREVISION.git
cd SECUREVISION
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

Then click **Load Sample Dataset** on the **Overview** page to populate SQLite immediately.

<img src="assets/cyber_divider.svg" alt="" width="100%">

## 📄 Expected CSV Format

```csv
username,ip_address,timestamp,status
alice,192.168.1.10,2026-12-16 09:30:00,success
sara,192.168.1.11,2026-12-16 09:32:00,failed
```

## 📁 Project Structure

| Folder | Purpose |
| :--- | :--- |
| `backend/` | Parsing, cleaning, validation, analytics, detection, reports |
| `frontend/` | Streamlit Obsidian Cyber pages and reusable UI styles |
| `database/` | SQLAlchemy ORM models, initialization, and CRUD queries |
| `config/`, `utils/` | App settings, color tokens, logging, and input validators |
| `tests/` | Automated Pytest suite |
| `docs/` | [User guide](docs/user_guide.md) · [Architecture](docs/architecture.md) · [Database schema](docs/database_schema.md) |

## 🧪 Automated Tests

```powershell
pytest -v
```

## ⚠️ Limitations

- Designed for local defensive log analysis, not as a real-time SIEM or intrusion prevention system.
- Legitimate shared networks, VPN gateways, or batch scripts can trigger rule thresholds.
- Experimental Isolation Forest anomaly scores are exploratory and trained on synthetic baselines.

<br/>

<div align="center">
  <img src="assets/footer_wave.svg" alt="SECUREVISION Defensive Cybersecurity Analytics Footer" width="100%">
</div>
