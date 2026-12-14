from models import SafeURL, PhishingURL, HighRiskLinkError
from storage import (
    save_record,
    load_records,
    get_phishing_records,
    count_flags,
    get_unique_phishing_urls,
    count_phishing_recursive,
    rank_flags,
)
from analysis import run_analysis


def detect_flag(url):
    lower_url = url.lower()
    if "@" in lower_url:
        return "at_symbol"
    if "login" in lower_url or "verify" in lower_url:
        return "fake_login"
    if "free" in lower_url or "prize" in lower_url:
        return "free_offer"
    if lower_url.startswith("http://"):
        return "no_https"
    if len(url) > 45:
        return "long_url"
    return "none"


def scan_new_url():
    url = input("Enter URL to scan (e.g. http://free-prize-login.xyz): ").strip()
    if not url:
        print("URL cannot be empty.")
        return

    try:
        alert_limit = int(input("Enter Alert Threshold (50 to 90): "))
        if alert_limit < 50 or alert_limit > 90:
            print("Threshold must be between 50 and 90.")
            return
    except ValueError:
        print("Invalid number! Please enter a whole number.")
        return

    flag = detect_flag(url)
    if flag == "none":
        record = SafeURL(url, len(url))
    else:
        record = PhishingURL(url, flag, len(url))

    save_record(record)
    score = record.risk_score()
    print(f"Scan Saved | Status: {record.status} | Flag: {flag} | Risk Score: {score}")

    try:
        if score >= alert_limit:
            raise HighRiskLinkError(
                f"DANGER: '{record.get_url()}' crossed threshold ({score} >= {alert_limit})!"
            )
    except HighRiskLinkError as alert:
        print(f"\n[!] {alert}")


def view_threat_summary():
    records = load_records()
    if not records:
        print("No URL logs found. Run generate_data.py or scan a URL first.")
        return

    total_phishing = count_phishing_recursive(records)
    phishing_list = get_phishing_records(records)
    flag_counts = count_flags(records)
    unique_urls = get_unique_phishing_urls(records)
    ranked = rank_flags(flag_counts)

    print("\n--- PHISHING THREAT SUMMARY ---")
    print(f"Total URLs Scanned        : {len(records)}")
    print(f"Total Phishing Detected   : {total_phishing} (recursive count)")
    print(f"Filtered Phishing Records : {len(phishing_list)}")
    print(f"Unique Phishing URLs      : {len(unique_urls)}")
    print("\nTop Phishing Red Flags:")
    for flag, count in ranked:
        print(f"  - {flag:<12} : {count} links")


def main():
    while True:
        print("\n=== PHISHING URL & SCAM LINK DETECTOR ===")
        print("1. Scan New URL")
        print("2. View Threat Summary")
        print("3. Run Data Analysis & Save 3 Charts")
        print("4. Exit")

        choice = input("Choose an option (1-4): ").strip()

        if choice == "1":
            scan_new_url()
        elif choice == "2":
            view_threat_summary()
        elif choice == "3":
            run_analysis()
        elif choice == "4":
            print("Goodbye! Stay safe online.")
            break
        else:
            print("Invalid choice. Please enter 1, 2, 3, or 4.")
            continue


if __name__ == "__main__":
    main()