# Mini SOC — Log Correlation & Incident Triage Engine

A lightweight, zero-dependency Python **Security Operations Center (Mini SOC)** project that ingests authentication and network/firewall CSV logs, correlates suspicious activity against configurable detection rules and threat-intelligence watchlists, maps findings to **MITRE ATT&CK**, and generates terminal summaries plus JSON, CSV, and interactive HTML triage dashboards.

## Project Structure

```text
project 1/
├── SOC.py                     # CLI entrypoint & optional local dashboard server
├── config/
│   └── soc_config.json        # Detection thresholds, business hours, privileged users & IP watchlist
├── logs/
│   ├── authentication.csv     # Sample authentication events
│   └── network.csv            # Sample firewall/network flow events
├── src/
│   ├── __init__.py
│   ├── models.py              # AuthEvent, NetworkEvent, Alert, AnalysisResult, Severity
│   ├── ingest.py              # CSV parsing & validation with malformed-row warnings
│   ├── analyzer.py            # Rule-based detection & correlation engine
│   └── reporter.py            # Terminal report, JSON, CSV, and HTML dashboard exporters
├── tests/
│   └── test_soc.py            # Automated unit test suite
└── reports/                   # Generated on run (alerts.json, alerts.csv, dashboard.html)
```

## Detection Rules

| Rule ID | Name | Severity | MITRE ATT&CK |
| --- | --- | --- | --- |
| `SOC-AUTH-001` | Brute-Force Login / Post-Brute-Force Compromise | `HIGH` / `CRITICAL` | `T1110.001` |
| `SOC-AUTH-002` | Password Spraying Across Multiple Accounts | `HIGH` | `T1110.003` |
| `SOC-AUTH-003` | Off-Hours Privileged Account Login | `MEDIUM` / `HIGH` | `T1078` |
| `SOC-AUTH-004` | Impossible Travel / Anomalous Geolocation | `HIGH` | `T1078` |
| `SOC-NET-001` | Network Port Scan | `HIGH` | `T1046` |
| `SOC-NET-002` | High-Risk Port or Large Outbound Transfer | `MEDIUM` / `HIGH` | `T1071` / `T1041` |
| `SOC-TI-001` | Threat Intel Watchlist IP Match | `HIGH` / `CRITICAL` | `T1071` |

## Quick Start

Run directly using the project's virtual environment Python (no PowerShell execution policy changes required):

```powershell
.\.venv\Scripts\python.exe SOC.py
```

Or activate `.venv` first (in PowerShell, if scripts are enabled, or use `.venv\Scripts\activate.bat` in `cmd.exe`):

```powershell
python SOC.py
```

### Useful CLI Options

```powershell
# Filter to HIGH and CRITICAL alerts only
.\.venv\Scripts\python.exe SOC.py --min-severity HIGH

# Analyze custom log files
.\.venv\Scripts\python.exe SOC.py --auth-log path\to\auth.csv --net-log path\to\net.csv

# Preview the generated HTML dashboard in your browser at http://127.0.0.1:8080/dashboard.html
.\.venv\Scripts\python.exe SOC.py --serve
```

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
