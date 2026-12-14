import csv
import random

FILE_NAME = "url_logs.csv"

SAFE_URLS = [
    "https://www.google.com/search",
    "https://github.com/python/cpython",
    "https://docs.python.org/3/tutorial",
    "https://www.wikipedia.org/wiki/Python",
    "https://krmangalam.edu.in/portal",
]

PHISHING_SAMPLES = [
    ("http://secure-login-bank-verify-account-now.xyz/update", "fake_login"),
    ("https://paypal.com@evil-stealer.ru/signin", "at_symbol"),
    ("http://free-gift-card-claim-winner-2026.top/prize", "free_offer"),
    ("http://192.168.0.55/verify-kyc-urgent-action", "no_https"),
    ("https://update-your-password-immediately-security-alert.net/auth", "long_url"),
]

rows = []

for i in range(60):
    url = f"{random.choice(SAFE_URLS)}?id={i}"
    rows.append([url, "none", len(url), 10, "SAFE"])

for i in range(40):
    base_url, flag = random.choice(PHISHING_SAMPLES)
    url = f"{base_url}?ref={i}"
    score = 90 if len(url) > 45 else 70
    rows.append([url, flag, len(url), score, "PHISHING"])

rows.append(rows[0])
rows.append(rows[61])
rows.append(["http://suspicious-link-test.xyz/login", "", 37, 70, "PHISHING"])

with open(FILE_NAME, "w", newline="") as file:
    writer = csv.writer(file)
    writer.writerow(["url", "flag", "length", "risk_score", "status"])
    writer.writerows(rows)

print(f"Generated {len(rows)} sample URL records in {FILE_NAME}!")