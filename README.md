# netcheck-cli — Network Diagnostics & Port Audit Tool

A lightweight, cross-platform Python CLI utility for frontline IT support, NOC engineers, and network troubleshooting. Using only the Python standard library (zero third-party dependencies), `netcheck.py` automates DNS resolution, ICMP reachability and latency checks, concurrent TCP port auditing, TLS/SSL certificate expiry tracking, and CSV audit report exports.

## Live Demo Output

<img src="demo_output.png" alt="netcheck-cli Terminal Output" width="800">

## Key Features

* **DNS Resolution:** Resolves target hostnames to IPv4 addresses while gracefully handling raw IP targets.
* **Cross-Platform ICMP Reachability:** Automatically detects Windows (`ping -n`) vs. Linux/macOS (`ping -c`) and parses average round-trip latency.
* **Concurrent TCP Port Scanning:** Uses `concurrent.futures.ThreadPoolExecutor` to audit common service ports (`22/SSH`, `53/DNS`, `80/HTTP`, `443/HTTPS`, `3389/RDP`, etc.) in parallel.
* **TLS/SSL Certificate Expiry Monitoring:** Connects via SNI on port `443` to report days remaining before certificate expiration—useful for proactive NOC/InfoSec maintenance.
* **Audit-Ready CSV Export:** Outputs timestamped UTC results via `--csv` for easy attachment to ServiceNow/JIRA tickets or compliance logs.

## Requirements

* **Python 3.10+** (no `pip install` required—built entirely with Python standard library modules: `argparse`, `concurrent.futures`, `csv`, `datetime`, `platform`, `re`, `socket`, `ssl`, `subprocess`).

## Usage

```bash
python netcheck.py --targets 127.0.0.1,8.8.8.8,google.com,github.com --ports 22,53,80,443,3389 --csv sample_report.csv
```

### CLI Options

| Flag | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `-t`, `--targets` | Yes | — | Comma-separated hostnames or IPv4 addresses to audit |
| `-p`, `--ports` | No | `22,53,80,443,3389` | Comma-separated TCP ports to check |
| `--timeout` | No | `1.5` | Socket/TLS timeout in seconds |
| `--csv` | No | None | Output file path for the timestamped CSV audit report |

## Repository Contents

* `netcheck.py` — Standalone Python CLI diagnostics script
* `sample_report.csv` — Example timestamped CSV output from a 4-target audit
* `demo_output.png` — Terminal screenshot demonstrating live execution on Windows 11

## Disclaimer

Intended strictly for authorized network diagnostics, home labs, and educational testing. Always obtain permission before scanning third-party infrastructure.

## Author

**Amith Shaik** — IT Support Professional & Aspiring Network Engineer (B.Tech CSE; PG Diplomas in Information Security Management & Software and Systems Testing).
