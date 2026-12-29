# Wi-Fi TrustGuard – AI-Based Public Wi-Fi Risk Detection and Monitoring System

A beginner-friendly, college-level cybersecurity web application built with **Python**, **Flask**, **SQLite**, and **Scikit-learn**. It scans nearby Wi-Fi networks on Windows, analyzes security characteristics, tracks historical access point fingerprints, correlates potential Evil Twin indicators, estimates potential risk using a Random Forest classifier (trained on clearly labelled synthetic demonstration data), and presents actionable alerts and safety recommendations in a modern dark cybersecurity dashboard.

> **Authorized Use Only:** Use this tool solely on Wi-Fi networks you own or have explicit permission to assess. Wi-Fi TrustGuard highlights indicators for manual review—it cannot confirm attacks or guarantee network safety.

---

## Problem Statement

Public and shared Wi-Fi networks can expose users to open (unencrypted) connections, weak/legacy encryption protocols (`WEP`, `WPA`, `TKIP`), misconfigured access points, and impersonation scenarios such as potential Evil Twin access points sharing a familiar network name (SSID). Everyday users often lack a simple, clear view of nearby network security characteristics or whether a familiar access point's configuration has changed over time.

## Objectives

- Scan real nearby Wi-Fi networks using native Windows WLAN commands (`netsh wlan show networks mode=bssid`) without fabricating scan results.
- Identify open networks, weak/legacy encryption, duplicate SSIDs, and security/cipher mismatches without falsely treating matching mesh/dual-band SSIDs as attacks.
- Store historical access point fingerprints in SQLite to distinguish normal signal/channel fluctuations from unexpected SSID, security, or cipher changes.
- Highlight potential Evil Twin indicator patterns cautiously (never outputting definitive `"Fake Wi-Fi"` or `"Genuine Wi-Fi"` verdicts).
- Demonstrate AI-based `Low` / `Medium` / `High` potential risk classification with Scikit-learn Random Forest using clearly labelled synthetic demonstration data.
- Provide clear severity-based alerts, plain-English explanations, practical Wi-Fi safety tips, and scan history summaries.

---

## The Seven Project Modules

The dashboard displays the 7 modules in the presentation order below. Internally, the Flask backend processes scans in true data-dependency order (`M2 Scan → M4 Security Analysis → M5 SQLite Fingerprint Comparison → M3 Evil Twin Indicator Analysis → M6 AI Risk Classification → M7 Alerts & Recommendations`).

1. **Module 1 – Project Setup and Dashboard** (`app.py`, `config.py`, `templates/dashboard.html`, `static/`)
   - Flask web application with a modern dark navy/charcoal cybersecurity dashboard, electric-blue and subtle purple accents, sticky navigation sidebar, KPI summary cards, and responsive laptop/tablet/mobile layout.
2. **Module 2 – Nearby Wi-Fi Scanner** (`modules/wifi_scanner.py`)
   - Executes `netsh wlan show networks mode=bssid` on Windows to capture real SSID, BSSID, signal strength (%), authentication, encryption cipher, channel, band, and radio type. Supports hidden SSIDs, multi-BSSID networks, and clear error messages for disabled Wi-Fi or Location permissions.
3. **Module 3 – Potential Evil Twin Indicator Analysis** (`modules/evil_twin_analyzer.py`)
   - Reuses Module 4 (duplicate SSIDs & security/cipher mismatches) and Module 5 (new BSSID for known SSID & unexpected fingerprint changes) to classify potential indicators as **`Info`**, **`Caution`**, **`Suspicious`**, or **`No Indicators Noted`**. Signal strength and channel shifts alone are ignored.
4. **Module 4 – Wi-Fi Security Analysis** (`modules/security_analyzer.py`)
   - Classifies encryption tiers (`WPA3`, `WPA2`, `OWE`, `Weak / Legacy`, `Open / Unsecured`, `Unknown`). Standalone open/weak networks are marked **`caution`** (not automatically suspicious), matching duplicate SSIDs are **`info`**, and duplicate SSID security mismatches are **`suspicious`**.
5. **Module 5 – Wi-Fi Fingerprint Storage and Comparison** (`modules/fingerprint_store.py`)
   - Stores scan sessions and access point observations locally in SQLite (`data/wifi_trustguard.db`, excluded from Git). Compares new scans against previous BSSID observations—treating signal fluctuations and channel changes as normal while flagging unexpected SSID, security type, or cipher changes for review.
6. **Module 6 – AI-Based Risk Classification** (`modules/risk_classifier.py`)
   - Uses **Scikit-learn** `RandomForestClassifier`, **Pandas**, **NumPy**, and **Joblib** to classify networks into **`Low`**, **`Medium`**, or **`High`** potential risk with class probabilities, feature importances, and human-readable reasons. Trained on **clearly labelled synthetic demonstration data** (`data/synthetic_training_data.csv`).
7. **Module 7 – Alerts and Recommendations** (`modules/alerts_engine.py`)
   - Generates **`High Risk`**, **`Caution`**, and **`Info`** warnings from real Modules 4–6 outputs, explains *why* each alert appeared, offers practical safety recommendations, displays cumulative SQLite scan history, and distinguishes warnings from confirmed attacks.

---

## Technologies and Tools Used

- **Backend:** Python 3.10+ (tested on Python 3.14), Flask 3.1
- **Wi-Fi Scanning:** Windows WLAN (`netsh wlan show networks mode=bssid`) via `subprocess`
- **Database:** SQLite (`sqlite3`, Python standard library)
- **Machine Learning & Data:** Scikit-learn, Pandas, NumPy, Joblib
- **Frontend:** HTML5, CSS3 (offline-friendly glassmorphic dark UI, inline SVG icons, no external CDN), Vanilla JavaScript

---

## Project Folder Structure

```text
WIFI_TRUSTGUARD/
├── app.py                           # Main Flask app & API routes (orchestrates all 7 modules)
├── config.py                        # Basic configuration & file paths
├── requirements.txt                 # Python dependencies
├── .gitignore                       # Excludes venv, caches, SQLite DB, secrets & backups
├── README.md                        # Project documentation
├── modules/
│   ├── __init__.py
│   ├── wifi_scanner.py              # Module 2 – Windows WLAN scanner
│   ├── evil_twin_analyzer.py        # Module 3 – Potential Evil Twin indicator analysis
│   ├── security_analyzer.py         # Module 4 – Wi-Fi security analysis
│   ├── fingerprint_store.py         # Module 5 – SQLite fingerprint storage & comparison
│   ├── risk_classifier.py           # Module 6 – Random Forest risk classification
│   └── alerts_engine.py             # Module 7 – Alerts & safety recommendations
├── data/
│   ├── .gitkeep                     # Keeps data directory tracked
│   ├── synthetic_training_data.csv  # Labelled synthetic ML training data (safe to publish)
│   ├── risk_model.joblib            # Saved Random Forest model bundle (~779 KB)
│   └── wifi_trustguard.db           # Created locally on first run (gitignored)
├── templates/
│   └── dashboard.html               # Main responsive dashboard template
└── static/
    ├── css/
    │   └── style.css                # Dark cybersecurity theme, charts & responsive styles
    └── js/
        └── dashboard.js             # Live scan, charts, navigation & UI updates
```

---

## Installation Requirements

- **Operating System:** Windows 10 or Windows 11 (required for live `netsh wlan` scanning)
- **Hardware:** Active Wi-Fi adapter (Windows Location Services may need to be enabled for `netsh wlan show networks mode=bssid` on Windows 11)
- **Python:** Python 3.10 or newer (tested on Python 3.14.7)

---

## Step-by-Step Setup & Run Instructions

1. **Clone the repository**
   ```powershell
   git clone https://github.com/<your-username>/WIFI_TRUSTGUARD.git
   cd WIFI_TRUSTGUARD
   ```

2. **Create and activate a virtual environment**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
   *(If `python` points to the Microsoft Store stub on Windows, use `py -3 -m venv .venv` or your full Python executable path.)*

3. **Install dependencies**
   ```powershell
   pip install -r requirements.txt
   ```

4. **Start the Flask application**
   ```powershell
   python app.py
   ```
   On first startup, the app automatically creates an empty local SQLite database at `data/wifi_trustguard.db` (and loads `data/risk_model.joblib`, or trains it automatically if missing).

5. **Open the dashboard**
   Open your browser and go to:
   ```text
   http://127.0.0.1:5000
   ```
   Click **Scan Wi-Fi** to scan real nearby networks and populate all dashboard sections.

6. **Stop the server**
   Press `Ctrl + C` in PowerShell.

---

## API Endpoints

| Endpoint | Method | Purpose |
| :--- | :---: | :--- |
| `/` | `GET` | Renders the main Wi-Fi TrustGuard web dashboard. |
| `/api/status` | `GET` | Health check returning app name, version, active modules (`[1..7]`), and server time. |
| `/api/scan` | `GET`, `POST` | Runs a live Windows WLAN scan through the full pipeline (M2 → M4 → M5 → M3 → M6 → M7) and returns JSON results. |
| `/api/evil-twin` | `GET` | Returns Module 3 Potential Evil Twin indicator analysis for the latest scan. |
| `/api/analysis` | `GET` | Returns Module 4 Wi-Fi security breakdown and duplicate SSID comparison for the latest scan. |
| `/api/fingerprints` | `GET` | Returns Module 5 SQLite storage stats, recent scans, cumulative risk totals, and stored AP fingerprints. |
| `/api/model` | `GET` | Returns Module 6 Random Forest metadata, input features, feature importances, and synthetic-data disclaimer. |
| `/api/risk` | `GET` | Returns Module 6 `Low`/`Medium`/`High` predictions and reasons for the latest scan. |
| `/api/alerts` | `GET` | Returns Module 7 alerts, safety recommendations, general tips, and SQLite scan history summary. |

---

## Important Limitations & Disclaimers

- **Windows-only scanning:** Live scanning depends on `netsh wlan show networks mode=bssid`, which is specific to Windows. Windows may briefly cache nearby access points between rescans.
- **Synthetic ML training data:** Because no real-world labelled Wi-Fi attack dataset is bundled, the Random Forest model in Module 6 is trained on **synthetic demonstration data** (`data/synthetic_training_data.csv`). High accuracy on synthetic holdout data does **not** prove real-world attack detection performance.
- **No confirmed attack verdicts:** Duplicate SSIDs, signal fluctuations, channel changes, or a newly observed BSSID alone do **not** confirm an Evil Twin or other attack. Alerts are warnings for manual review—never definitive `"Fake Wi-Fi"` or `"Genuine Wi-Fi"` verdicts.
- **No safety guarantee:** Passing scans or `Low` risk labels cannot guarantee that a network is safe or free from threats.
- **Educational scope:** Does not include ARP spoofing detection, deep packet inspection, continuous background monitoring, or automatic Wi-Fi blocking/attack recovery.
- **Development server note:** `config.py` includes a placeholder development `SECRET_KEY` and `DEBUG = True` intended only for local college demonstration. Override these values before any non-local deployment.
- **Privacy:** Local SQLite scan history (`data/wifi_trustguard.db`) is ignored via `.gitignore` so personal nearby Wi-Fi SSIDs/BSSIDs are never uploaded to GitHub.

---

## License

Developed as an educational college mini-project. Feel free to adapt or document under your preferred license (e.g., MIT) before publishing.
