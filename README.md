# Phishing URL & Scam Link Detector (CSE101 Capstone)

A modular Python CLI application that scans URLs for common phishing red flags, calculates threat risk scores, triggers custom alerts, logs scan history to CSV, and generates visual security analytics.

## Team Members
- Mohammad Toshif Raza
- Rishabh
- Rishi
- Anushman

## Features
- **Interactive CLI Menu:** Scan URLs, view threat summaries, and run analytics from a menu-driven loop.
- **Phishing Red-Flag Detection:** Flags fake login keywords, `@` symbol tricks, free-offer scams, missing HTTPS, and abnormally long URLs.
- **OOP & Custom Alerts:** Uses `URLCheck` -> `SafeURL` / `PhishingURL` inheritance with polymorphic `risk_score()` and raises `HighRiskLinkError` when a URL crosses the user-defined threshold.
- **Data Persistence & Analytics:** Stores logs in `url_logs.csv`, cleans data with Pandas, computes NumPy risk statistics, and exports 3 Matplotlib charts plus `phishing_report.txt`.

## Project Structure
- `main.py` – Menu-driven CLI, input validation, and alert handling
- `models.py` – `URLCheck`, `SafeURL`, `PhishingURL`, and `HighRiskLinkError`
- `storage.py` – CSV read/write, frequency counts, recursive phishing counter, and lambda ranking
- `analysis.py` – Pandas cleaning, NumPy stats, 3 Matplotlib charts, and text report generation
- `generate_data.py` – Generates 103 sample URL scan records

## How to Run
```bash
pip install pandas numpy matplotlib
python generate_data.py
python main.py
