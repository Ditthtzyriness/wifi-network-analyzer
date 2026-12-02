# Wi-Fi Network, Spectrum & Security Analyzer

A lightweight, zero-dependency **Wi-Fi Spectrum, Channel Congestion & Cryptographic Security Auditor** engineered in **Python 3** with native **Termux Android (`termux-wifi-scaninfo`)** and **Linux (`nmcli` / `iw`)** hardware support plus a built-in **Web Telemetry Dashboard**.

## Key Capabilities

- **Multi-Backend Hardware Scanner:** Automatically probes `termux-wifi-scaninfo` on Android Termux, `nmcli` / `iw` on Linux, and includes a diagnostic spectrum simulator when hardware permissions are restricted.
- **Channel Congestion & Interference Engine:** Evaluates 2.4 GHz (channels 1–14 with adjacent-channel overlap weighting) and 5 GHz (channels 36–165) to recommend the cleanest non-overlapping channels.
- **Cryptographic Security Posture Audit:** Scores Access Points (`WPA3-SAE`, `WPA2-CCMP`, `WPA-TKIP`, `WEP`, `OPEN`), detects legacy cipher downgrades, WPS attack surfaces, and duplicate weak SSIDs (Evil-Twin heuristics).
- **RF Signal & FSPL Distance Estimation:** Computes signal quality percentage (`dBm`), Free-Space Path Loss distance approximation, and MAC OUI vendor identification.
- **Dual Mode (CLI + Web UI) & Reporting:** Inspect telemetry directly in the terminal or launch the local HTTP dashboard with 1-click JSON/CSV report export.

## Project Structure

    wifi-network-analyzer/
    ├── analyzer.py          # CLI & Web dashboard entrypoint
    ├── config.json          # Scanner timeout, port & security scoring weights
    ├── core/
    │   ├── auditor.py       # RF channel congestion, FSPL & security posture engine
    │   └── scanner.py       # Termux API, nmcli, iw & fallback telemetry collector
    ├── web/
    │   └── server.py        # Zero-dependency HTTP telemetry server & live UI
    └── reports/             # Exported JSON & CSV audit logs

## Usage (Termux / Linux)

Run terminal spectrum & security audit:

    python3 analyzer.py

Launch live Web Telemetry Dashboard (`http://127.0.0.1:8090`):

    python3 analyzer.py --web

Export audit report to JSON or CSV:

    python3 analyzer.py --export json
    python3 analyzer.py --export csv

*(Tip: Install the `Termux:API` app and `pkg install termux-api` on Android to enable live hardware Wi-Fi scanning).*

## License

MIT
