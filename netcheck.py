#!/usr/bin/env python3
"""
netcheck.py - Lightweight Network Diagnostics & Port Audit CLI Tool

Performs cross-platform host reachability checks (ICMP), DNS resolution,
concurrent TCP port scanning, TLS/SSL certificate expiry checks, and
exports structured CSV audit reports using only the Python standard library.

Author: Amith Shaik
"""

import argparse
import csv
import datetime
import platform
import re
import socket
import ssl
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

COMMON_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    8080: "HTTP-ALT",
}


def resolve_dns(target: str) -> str:
    """Resolve a hostname to an IPv4 address, or return the IP if already valid."""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return "UNRESOLVED"


def ping_host(target: str, count: int = 2, timeout_sec: int = 2) -> tuple[str, str]:
    """Run a cross-platform ICMP ping and return (status, avg_latency_ms)."""
    is_windows = platform.system().lower() == "windows"
    if is_windows:
        cmd = ["ping", "-n", str(count), "-w", str(timeout_sec * 1000), target]
    else:
        cmd = ["ping", "-c", str(count), "-W", str(timeout_sec), target]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec * count + 4,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return "DOWN", "N/A"

    output = proc.stdout
    if proc.returncode != 0:
        return "DOWN", "N/A"

    if is_windows:
        match = re.search(r"Average\s*=\s*(\d+)\s*ms", output, re.IGNORECASE)
        latency = f"{match.group(1)} ms" if match else "<1 ms"
    else:
        match = re.search(r"=\s*[\d.]+/([\d.]+)/", output)
        latency = f"{float(match.group(1)):.1f} ms" if match else "OK"

    return "UP", latency


def check_tcp_port(ip: str, port: int, timeout: float) -> tuple[int, bool]:
    """Attempt a TCP handshake on a single port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        is_open = sock.connect_ex((ip, port)) == 0
    return port, is_open


def scan_ports(ip: str, ports: list[int], timeout: float) -> list[str]:
    """Scan a list of TCP ports concurrently and return formatted open services."""
    if ip == "UNRESOLVED":
        return []

    open_ports = []
    with ThreadPoolExecutor(max_workers=min(20, max(1, len(ports)))) as executor:
        futures = [executor.submit(check_tcp_port, ip, p, timeout) for p in ports]
        for future in as_completed(futures):
            port, is_open = future.result()
            if is_open:
                service = COMMON_SERVICES.get(port, "TCP")
                open_ports.append((port, f"{port}/{service}"))

    open_ports.sort(key=lambda item: item[0])
    return [label for _, label in open_ports]


def check_ssl_expiry(hostname: str, timeout: float = 3.0) -> str:
    """Return days remaining until TLS certificate expiry on port 443."""
    # Skip raw IP addresses since SNI requires a domain hostname
    try:
        socket.inet_aton(hostname)
        return "N/A (IP target)"
    except OSError:
        pass

    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter")
                if not not_after:
                    return "Unknown"
                expiry_dt = datetime.datetime.strptime(
                    not_after, "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=datetime.timezone.utc)
                days_left = (
                    expiry_dt - datetime.datetime.now(datetime.timezone.utc)
                ).days
                return f"{days_left} days"
    except Exception:
        return "N/A"


def audit_target(target: str, ports: list[int], timeout: float) -> dict:
    """Run all diagnostic checks against a single host."""
    ip = resolve_dns(target)
    icmp_status, latency = ping_host(ip if ip != "UNRESOLVED" else target)
    open_ports = scan_ports(ip, ports, timeout)
    has_https = any(p.startswith("443/") for p in open_ports)
    ssl_expiry = check_ssl_expiry(target, timeout) if has_https else "N/A"

    return {
        "Timestamp_UTC": datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S"
        ),
        "Target": target,
        "Resolved_IP": ip,
        "ICMP_Status": icmp_status,
        "Avg_Latency": latency,
        "Open_Ports": ", ".join(open_ports) if open_ports else "None",
        "SSL_Expiry": ssl_expiry,
    }


def print_table(results: list[dict]) -> None:
    """Print results as a clean aligned terminal table."""
    headers = [
        ("Target", "Target"),
        ("Resolved_IP", "IP Address"),
        ("ICMP_Status", "Ping"),
        ("Avg_Latency", "Latency"),
        ("Open_Ports", "Open Ports"),
        ("SSL_Expiry", "SSL Expiry"),
    ]
    col_widths = {}
    for key, title in headers:
        max_val = max((len(str(row[key])) for row in results), default=0)
        col_widths[key] = max(len(title), max_val)

    header_line = "  ".join(title.ljust(col_widths[key]) for key, title in headers)
    divider = "  ".join("-" * col_widths[key] for key, _ in headers)
    print("\n" + header_line)
    print(divider)
    for row in results:
        print(
            "  ".join(str(row[key]).ljust(col_widths[key]) for key, _ in headers)
        )
    print()


def export_csv(results: list[dict], filepath: str) -> None:
    """Write audit results to a CSV file."""
    fieldnames = list(results[0].keys())
    with open(filepath, mode="w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    print(f"[+] CSV audit report saved to: {filepath}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Lightweight Network Diagnostics & Port Audit CLI Tool"
    )
    parser.add_argument(
        "-t",
        "--targets",
        required=True,
        help="Comma-separated hostnames or IPv4 addresses (e.g., 127.0.0.1,8.8.8.8,google.com)",
    )
    parser.add_argument(
        "-p",
        "--ports",
        default="22,53,80,443,3389",
        help="Comma-separated TCP ports to audit (default: 22,53,80,443,3389)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=1.5,
        help="TCP/TLS socket timeout in seconds (default: 1.5)",
    )
    parser.add_argument(
        "--csv",
        dest="csv_path",
        help="Optional output path to export results as a CSV report",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    targets = [t.strip() for t in args.targets.split(",") if t.strip()]
    try:
        ports = [int(p.strip()) for p in args.ports.split(",") if p.strip()]
    except ValueError:
        print("[!] Error: --ports must be a comma-separated list of integers.")
        return 1

    print(f"[*] Auditing {len(targets)} target(s) across {len(ports)} TCP port(s)...")
    results = [audit_target(t, ports, args.timeout) for t in targets]
    print_table(results)

    if args.csv_path and results:
        export_csv(results, args.csv_path)

    return 0


if __name__ == "__main__":
    sys.exit(main())