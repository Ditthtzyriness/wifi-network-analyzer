#!/usr/bin/env python3
"""RF Spectrum, Channel Congestion, Distance FSPL, and Security Posture Auditor."""

from __future__ import annotations

import math
from collections import Counter
from typing import Any, Dict, List


OUI_VENDORS: Dict[str, str] = {
    "D8:47:32": "TP-Link Corporation",
    "44:D9:E7": "Ubiquiti Networks",
    "F0:9F:C2": "Ubiquiti Networks",
    "A4:2B:B0": "TP-Link / Mercusys",
    "C0:4A:00": "TP-Link Legacy",
    "00:1A:2B": "Ayecom / Generic AP",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Trading",
    "24:6F:28": "Espressif (ESP32)",
    "3C:71:BF": "Espressif (ESP32)",
    "AC:67:B2": "Huawei Technologies",
    "48:8F:5A": "MikroTik RouterBOARD",
    "CC:2D:E0": "MikroTik RouterBOARD",
}


class WifiAuditor:
    """Evaluates RF health, channel interference, and cryptographic security posture."""

    def __init__(self, weights: Dict[str, int] | None = None) -> None:
        self.weights = weights or {
            "WPA3": 100,
            "WPA2": 85,
            "WPA": 45,
            "WEP": 15,
            "OPEN": 10,
        }

    def analyze(self, scan_payload: Dict[str, Any]) -> Dict[str, Any]:
        raw_aps: List[Dict[str, Any]] = scan_payload.get("access_points", [])
        enriched: List[Dict[str, Any]] = []
        ssid_counter = Counter(ap["ssid"] for ap in raw_aps if ap.get("ssid") != "<Hidden SSID>")
        channel_counter = Counter(int(ap.get("channel", 0)) for ap in raw_aps)

        for ap in raw_aps:
            rssi = int(ap.get("rssi", -80))
            freq = int(ap.get("frequency_mhz", 2412))
            ch = int(ap.get("channel", 0))
            caps = str(ap.get("capabilities", ""))
            bssid = str(ap.get("bssid", "00:00:00:00:00:00")).upper()
            ssid = str(ap.get("ssid", "<Hidden SSID>"))

            sec_proto, sec_score, vulns = self._audit_security(caps)
            if ssid != "<Hidden SSID>" and ssid_counter[ssid] > 1 and sec_proto in ("OPEN", "WPA", "WEP"):
                vulns.append("Potential Evil-Twin / Duplicate Weak SSID")
                sec_score = max(5, sec_score - 25)

            quality_pct = self._rssi_to_quality(rssi)
            distance_m = self._estimate_distance_m(rssi, freq)
            vendor = OUI_VENDORS.get(bssid[:8], "Unknown / Randomized MAC")

            enriched.append(
                {
                    "ssid": ssid,
                    "bssid": bssid,
                    "vendor": vendor,
                    "band": ap.get("band", "2.4 GHz"),
                    "channel": ch,
                    "frequency_mhz": freq,
                    "rssi": rssi,
                    "signal_quality_pct": quality_pct,
                    "est_distance_m": distance_m,
                    "security": sec_proto,
                    "security_score": sec_score,
                    "risk_level": self._risk_label(sec_score),
                    "vulnerabilities": vulns,
                    "co_channel_peers": max(0, channel_counter[ch] - 1),
                }
            )

        enriched.sort(key=lambda x: x["rssi"], reverse=True)
        channel_report = self._analyze_channels(enriched)
        avg_sec = round(sum(x["security_score"] for x in enriched) / len(enriched), 1) if enriched else 0.0

        return {
            "source": scan_payload.get("source", "unknown"),
            "total_ap": len(enriched),
            "average_security_score": avg_sec,
            "vulnerable_ap_count": sum(1 for x in enriched if x["security_score"] < 70),
            "recommended_24ghz_channel": channel_report["best_24ghz"],
            "recommended_5ghz_channel": channel_report["best_5ghz"],
            "channel_congestion": channel_report["channels"],
            "access_points": enriched,
        }

    def _audit_security(self, caps: str) -> tuple[str, int, List[str]]:
        u = caps.upper()
        vulns: List[str] = []
        if "WPA3" in u or "SAE" in u:
            proto = "WPA3"
        elif "WPA2" in u or "RSN" in u:
            proto = "WPA2"
        elif "WPA" in u:
            proto = "WPA"
            vulns.append("Legacy WPA1 protocol (vulnerable to TKIP/MIC attacks)")
        elif "WEP" in u:
            proto = "WEP"
            vulns.append("Critical: WEP encryption crackable in seconds")
        else:
            proto = "OPEN"
            vulns.append("Unencrypted Open Network (cleartext traffic exposure)")

        score = int(self.weights.get(proto, 50))
        if "TKIP" in u:
            vulns.append("TKIP cipher enabled (downgrade attack surface)")
            score = max(10, score - 15)
        if "WPS" in u:
            vulns.append("WPS enabled (susceptible to Pixie-Dust / PIN brute-force)")
            score = max(10, score - 10)
        return proto, score, vulns

    @staticmethod
    def _rssi_to_quality(rssi: int) -> int:
        if rssi <= -100:
            return 0
        if rssi >= -50:
            return 100
        return 2 * (rssi + 100)

    @staticmethod
    def _estimate_distance_m(rssi: int, freq_mhz: int) -> float:
        # Free-Space Path Loss (FSPL) approximation
        exp = (27.55 - (20 * math.log10(max(freq_mhz, 1))) + abs(rssi)) / 20.0
        return round(pow(10.0, exp), 1)

    @staticmethod
    def _risk_label(score: int) -> str:
        if score >= 85:
            return "LOW"
        if score >= 60:
            return "MEDIUM"
        return "HIGH"

    @staticmethod
    def _analyze_channels(aps: List[Dict[str, Any]]) -> Dict[str, Any]:
        usage: Dict[int, Dict[str, Any]] = {}
        for ap in aps:
            ch = int(ap["channel"])
            if ch <= 0:
                continue
            entry = usage.setdefault(ch, {"channel": ch, "band": ap["band"], "ap_count": 0, "max_rssi": -100})
            entry["ap_count"] += 1
            entry["max_rssi"] = max(entry["max_rssi"], int(ap["rssi"]))

        # Evaluate non-overlapping 2.4 GHz channels (1, 6, 11) with adjacent overlap penalty
        ch_counts = {ch: info["ap_count"] for ch, info in usage.items()}
        scores_24: Dict[int, int] = {}
        for candidate in (1, 6, 11):
            overlap_load = sum(
                count * max(0, 3 - abs(candidate - ch))
                for ch, count in ch_counts.items()
                if 1 <= ch <= 14
            )
            scores_24[candidate] = overlap_load
        best_24 = min(scores_24, key=scores_24.get)

        candidates_5 = [36, 40, 44, 48, 149, 153, 157, 161]
        best_5 = min(candidates_5, key=lambda c: ch_counts.get(c, 0))

        return {
            "best_24ghz": best_24,
            "best_5ghz": best_5,
            "channels": sorted(usage.values(), key=lambda x: (x["band"], x["channel"])),
        }
