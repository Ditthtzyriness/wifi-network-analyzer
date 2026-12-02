#!/usr/bin/env python3
"""Cross-platform Wi-Fi scanner supporting Termux API, Linux iw/nmcli, and realistic fallback."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from typing import Any, Dict, List


class WifiScanner:
    """Collects nearby wireless access point telemetry."""

    def __init__(self, timeout: int = 8) -> None:
        self.timeout = timeout

    def scan(self) -> Dict[str, Any]:
        """Attempts native Termux or Linux scan, falling back to diagnostic sample if restricted."""
        if shutil.which("termux-wifi-scaninfo"):
            aps = self._scan_termux()
            if aps:
                return {"source": "termux-wifi-scaninfo", "access_points": aps}

        if shutil.which("nmcli"):
            aps = self._scan_nmcli()
            if aps:
                return {"source": "nmcli", "access_points": aps}

        if shutil.which("iw"):
            aps = self._scan_iw()
            if aps:
                return {"source": "iw-scan", "access_points": aps}

        return {
            "source": "diagnostic-simulation (install termux-api for live hardware scan)",
            "access_points": self._fallback_dataset(),
        }

    def _scan_termux(self) -> List[Dict[str, Any]]:
        try:
            proc = subprocess.run(
                ["termux-wifi-scaninfo"],
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return []
            raw = json.loads(proc.stdout)
            if not isinstance(raw, list):
                return []
            results: List[Dict[str, Any]] = []
            for item in raw:
                freq = int(item.get("frequency_mhz", 2412))
                results.append(
                    {
                        "ssid": str(item.get("ssid") or "<Hidden SSID>"),
                        "bssid": str(item.get("bssid", "00:00:00:00:00:00")).upper(),
                        "rssi": int(item.get("rssi", -75)),
                        "frequency_mhz": freq,
                        "channel": self.freq_to_channel(freq),
                        "band": "5 GHz" if freq >= 5000 else "2.4 GHz",
                        "capabilities": str(item.get("capabilities", "[WPA2-PSK-CCMP][ESS]")),
                    }
                )
            return results
        except Exception:
            return []

    def _scan_nmcli(self) -> List[Dict[str, Any]]:
        try:
            proc = subprocess.run(
                ["nmcli", "-t", "-f", "SSID,BSSID,FREQ,SIGNAL,SECURITY", "dev", "wifi", "list"],
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return []
            results: List[Dict[str, Any]] = []
            for line in proc.stdout.strip().splitlines():
                parts = re.split(r"(?<!\\):", line)
                if len(parts) < 5:
                    continue
                ssid = parts[0].replace("\\:", ":") or "<Hidden SSID>"
                bssid = parts[1].replace("\\:", ":").upper()
                freq_m = re.search(r"(\d+)", parts[2])
                freq = int(freq_m.group(1)) if freq_m else 2412
                sig = int(parts[3]) if parts[3].isdigit() else 50
                rssi = int((sig / 2) - 100)
                sec = parts[4] or "OPEN"
                results.append(
                    {
                        "ssid": ssid,
                        "bssid": bssid,
                        "rssi": rssi,
                        "frequency_mhz": freq,
                        "channel": self.freq_to_channel(freq),
                        "band": "5 GHz" if freq >= 5000 else "2.4 GHz",
                        "capabilities": f"[{sec}]",
                    }
                )
            return results
        except Exception:
            return []

    def _scan_iw(self) -> List[Dict[str, Any]]:
        try:
            proc = subprocess.run(
                ["iw", "dev", "wlan0", "scan"],
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return []
            blocks = proc.stdout.split("\nBSS ")
            results: List[Dict[str, Any]] = []
            for blk in blocks[1:]:
                bssid_m = re.match(r"([0-9a-fA-F:]{17})", blk)
                freq_m = re.search(r"freq:\s*(\d+)", blk)
                sig_m = re.search(r"signal:\s*(-?\d+(?:\.\d+)?)", blk)
                ssid_m = re.search(r"SSID:\s*(.*)", blk)
                if not bssid_m:
                    continue
                freq = int(freq_m.group(1)) if freq_m else 2412
                rssi = int(float(sig_m.group(1))) if sig_m else -70
                ssid = ssid_m.group(1).strip() if ssid_m else "<Hidden SSID>"
                sec = "WPA3" if "SAE" in blk else ("WPA2" if "RSN:" in blk else ("WPA" if "WPA:" in blk else "OPEN"))
                results.append(
                    {
                        "ssid": ssid or "<Hidden SSID>",
                        "bssid": bssid_m.group(1).upper(),
                        "rssi": rssi,
                        "frequency_mhz": freq,
                        "channel": self.freq_to_channel(freq),
                        "band": "5 GHz" if freq >= 5000 else "2.4 GHz",
                        "capabilities": f"[{sec}]",
                    }
                )
            return results
        except Exception:
            return []

    @staticmethod
    def freq_to_channel(freq_mhz: int) -> int:
        if freq_mhz == 2484:
            return 14
        if 2412 <= freq_mhz <= 2472:
            return (freq_mhz - 2407) // 5
        if 5180 <= freq_mhz <= 5825:
            return (freq_mhz - 5000) // 5
        return 0

    @staticmethod
    def _fallback_dataset() -> List[Dict[str, Any]]:
        return [
            {
                "ssid": "XCODE_CORP_5G",
                "bssid": "D8:47:32:9A:11:04",
                "rssi": -46,
                "frequency_mhz": 5180,
                "channel": 36,
                "band": "5 GHz",
                "capabilities": "[WPA3-SAE-CCMP][WPA2-PSK-CCMP][ESS]",
            },
            {
                "ssid": "INDIEHOME_24G_A1",
                "bssid": "44:D9:E7:20:8B:1C",
                "rssi": -61,
                "frequency_mhz": 2437,
                "channel": 6,
                "band": "2.4 GHz",
                "capabilities": "[WPA2-PSK-CCMP][ESS]",
            },
            {
                "ssid": "BIZNET_HOME_09",
                "bssid": "A4:2B:B0:55:19:F2",
                "rssi": -68,
                "frequency_mhz": 2437,
                "channel": 6,
                "band": "2.4 GHz",
                "capabilities": "[WPA2-PSK-CCMP+TKIP][ESS]",
            },
            {
                "ssid": "WARUNG_FREE_WIFI",
                "bssid": "00:1A:2B:77:4E:90",
                "rssi": -74,
                "frequency_mhz": 2412,
                "channel": 1,
                "band": "2.4 GHz",
                "capabilities": "[ESS]",
            },
            {
                "ssid": "LEGACY_ROUTER_OLD",
                "bssid": "C0:4A:00:12:88:3D",
                "rssi": -82,
                "frequency_mhz": 2462,
                "channel": 11,
                "band": "2.4 GHz",
                "capabilities": "[WPA-PSK-TKIP][ESS]",
            },
            {
                "ssid": "OFFICE_MESH_BACKBONE",
                "bssid": "F0:9F:C2:61:03:AA",
                "rssi": -54,
                "frequency_mhz": 5745,
                "channel": 149,
                "band": "5 GHz",
                "capabilities": "[WPA3-SAE-CCMP][ESS]",
            },
        ]
