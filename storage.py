import csv
import os

FILE_NAME = "url_logs.csv"
HEADERS = ["url", "flag", "length", "risk_score", "status"]


def save_record(record):
    file_exists = os.path.exists(FILE_NAME)
    with open(FILE_NAME, "a", newline="") as file:
        writer = csv.writer(file)
        if not file_exists:
            writer.writerow(HEADERS)
        writer.writerow(record.to_row())


def load_records():
    records = []
    if not os.path.exists(FILE_NAME):
        return records

    with open(FILE_NAME, "r") as file:
        reader = csv.reader(file)
        next(reader, None)
        for row in reader:
            if len(row) == 5:
                records.append((row[0], row[1], int(row[2]), int(row[3]), row[4]))
    return records


def get_phishing_records(records):
    return [r for r in records if r[4] == "PHISHING"]


def count_flags(records):
    counts = {}
    for record in records:
        if record[4] == "PHISHING":
            flag = record[1]
            counts[flag] = counts.get(flag, 0) + 1
    return counts


def get_unique_phishing_urls(records):
    flagged = set()
    for record in records:
        if record[4] == "PHISHING":
            flagged.add(record[0])
    return flagged


def count_phishing_recursive(records, index=0):
    if index == len(records):
        return 0
    is_phishing = 1 if records[index][4] == "PHISHING" else 0
    return is_phishing + count_phishing_recursive(records, index + 1)


def rank_flags(flag_counts):
    return sorted(flag_counts.items(), key=lambda item: item[1], reverse=True)