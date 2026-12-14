import pandas as pd
import numpy as np
import matplotlib.pyplot as plt


def run_analysis(file_name="url_logs.csv"):
    df = pd.read_csv(file_name)
    raw_count = len(df)
    df = df.drop_duplicates()
    df["flag"] = df["flag"].fillna("unknown")
    clean_count = len(df)

    phishing_df = df[df["status"] == "PHISHING"]
    flag_counts = phishing_df.groupby("flag").size().sort_values(ascending=False)

    scores = df["risk_score"].to_numpy()
    avg_score = np.mean(scores) if len(scores) > 0 else 0
    max_score = np.max(scores) if len(scores) > 0 else 0
    std_score = np.std(scores) if len(scores) > 0 else 0

    plt.figure(figsize=(8, 5))
    flag_counts.plot(kind="bar", color="#DC2626")
    plt.title("Top Phishing Red Flags Detected")
    plt.xlabel("Red Flag Type")
    plt.ylabel("Number of URLs")
    plt.xticks(rotation=25)
    plt.tight_layout()
    plt.savefig("chart1_red_flags.png")
    plt.close()

    plt.figure(figsize=(6, 6))
    status_counts = df["status"].value_counts()
    status_counts.plot(kind="pie", autopct="%1.1f%%", colors=["#16A34A", "#DC2626"])
    plt.title("Safe vs. Phishing URLs")
    plt.ylabel("")
    plt.tight_layout()
    plt.savefig("chart2_status_pie.png")
    plt.close()

    plt.figure(figsize=(8, 5))
    df["risk_score"].reset_index(drop=True).plot(kind="line", color="#1D4ED8")
    plt.title("Threat Risk Score Across Scanned URLs")
    plt.xlabel("Scan Record Number")
    plt.ylabel("Risk Score")
    plt.grid(True)
    plt.tight_layout()
    plt.savefig("chart3_risk_trend.png")
    plt.close()

    top_flag = flag_counts.index[0] if len(flag_counts) > 0 else "None"

    summary = (
        "=== PHISHING URL DETECTOR INSIGHTS REPORT ===\n"
        f"Raw Records Loaded: {raw_count}\n"
        f"Clean Records Analyzed: {clean_count}\n"
        f"Total Phishing URLs: {len(phishing_df)}\n"
        f"Average Risk Score (NumPy): {avg_score:.2f}\n"
        f"Highest Risk Score (NumPy): {max_score}\n"
        f"Risk Score Std Dev (NumPy): {std_score:.2f}\n"
        f"Most Common Red Flag: {top_flag}\n"
    )

    with open("phishing_report.txt", "w") as f:
        f.write(summary)

    print("\n" + summary)
    print("Saved 3 charts (chart1, chart2, chart3) and phishing_report.txt!")