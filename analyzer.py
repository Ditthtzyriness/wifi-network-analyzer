#!/usr/bin/env python3
"""CLI & Web Entrypoint for Wi-Fi Network & Spectrum Analyzer."""

from __future__ import annotations

import argparse
import csv
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict

from core.auditor import WifiAuditor
from core.scanner import WifiScanner
from web.server import run_server

BASE_DIR = Path(__file__).resolve().parent


def load_config() -> Dict[str, Any]:
    cfg_path = BASE_DIR / "config.json"
    if cfg_path.is_file():
        return json.loads(cfg_path.read_text(encoding="utf-8"))
    return {"scan_timeout_sec": 8, "default_web_port": 8090}


def render_cli(report: Dict[str, Any]) -> None:
    print("\n=====================================================================")
    print("  WI-FI NETWORK, SPECTRUM & SECURITY ANALYZER")
    print("=====================================================================")
    print(f"  Telemetry Source   : {report['source']}")
    print(f"  Total AP Detected  : {report['total_ap']}")
    print(f"  Avg Security Score : {report['average_security_score']} / 100")
    print(f"  Vulnerable APs     : {report['vulnerable_ap_count']}")
    print(f"  Cleanest Channels  : 2.4 GHz -> Ch {report['recommended_24ghz_channel']} | 5 GHz -> Ch {report['recommended_5ghz_channel']}")
    print("---------------------------------------------------------------------")
    header = f"  {'SSID':<22} {'CH':<4} {'RSSI':<9} {'DIST':<7} {'SEC':<6} {'RISK':<7} {'VENDOR'}"
    print(header)
    print("---------------------------------------------------------------------")
    for ap in report["access_points"]:
        ssid = ap["ssid"][:20]
        rssi_str = f"{ap['rssi']}dBm"
        dist_str = f"{ap['est_distance_m']}m"
        print(f"  {ssid:<22} {ap['channel']:<4} {rssi_str:<9} {dist_str:<7} {ap['security']:<6} {ap['risk_level']:<7} {ap['vendor']}")
        for vuln in ap["vulnerabilities"]:
            print(f"     [!] {vuln}")
    print("=====================================================================\n")


def export_report(report: Dict[str, Any], fmt: str) -> Path:
    reports_dir = BASE_DIR / "reports"
    reports_dir.mkdir(exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    if fmt == "csv":
        out = reports_dir / f"wifi-audit-{ts}.csv"
        with out.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(["SSID", "BSSID", "Vendor", "Band", "Channel", "RSSI_dBm", "Quality_Pct", "Distance_m", "Security", "Score", "Risk", "Vulnerabilities"])
            for ap in report["access_points"]:
                writer.writerow([
                    ap["ssid"], ap["bssid"], ap["vendor"], ap["band"], ap["channel"],
                    ap["rssi"], ap["signal_quality_pct"], ap["est_distance_m"],
                    ap["security"], ap["security_score"], ap["risk_level"],
                    "; ".join(ap["vulnerabilities"]),
                ])
        return out

    out = reports_dir / f"wifi-audit-{ts}.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return out


def main() -> None:
    cfg = load_config()
    parser = argparse.ArgumentParser(description="Wi-Fi Network, Spectrum & Security Auditor")
    parser.add_argument("--web", action="store_true", help="Launch live local web telemetry dashboard")
    parser.add_argument("--port", type=int, default=int(cfg.get("default_web_port", 8090)), help="Web dashboard port")
    parser.add_argument("--export", choices=["json", "csv"], help="Export audit report to reports/ directory")
    parser.add_argument("--json", action="store_true", help="Print raw JSON output to stdout")
    args = parser.parse_args()

    scanner = WifiScanner(timeout=int(cfg.get("scan_timeout_sec", 8)))
    auditor = WifiAuditor(weights=cfg.get("security_weights"))

    def execute_scan() -> Dict[str, Any]:
        return auditor.analyze(scanner.scan())

    if args.web:
        run_server(args.port, execute_scan)
        return

    report = execute_scan()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        render_cli(report)

    if args.export:
        saved = export_report(report, args.export)
        print(f"[+] Report exported to: {saved}")


if __name__ == "__main__":
    main()
