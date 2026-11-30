import csv
import ipaddress
from datetime import datetime
from datetime import datetime, timedelta

def load_logs(filename):
    records = []
    seen_records = set()
    with open(filename, "r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        required_columns = {"timestamp", "username", "ip_address", "status"}
        actual_columns = set(reader.fieldnames or [])

        missing_columns = required_columns - actual_columns

        if missing_columns:
            print(f"Error: Missing CSV columns: {', '.join(sorted(missing_columns))}")
            return []
        for row_number, row in enumerate(reader, start=2):
            if not valid_username(row.get("username")):
                print("Rejected record: Missing or empty username")
            elif not valid_ip(row.get("ip_address")):
                print(f"Rejected row {row_number}: Invalid IP address")
            elif not valid_timestamp(row.get("timestamp")):
                print(f"Rejected row {row_number}: Invalid timestamp")
            elif not valid_status(row.get("status")):
                print(f"Rejected row {row_number}: Invalid login status")
            else:
                record_key = (
                    row["timestamp"],
                    row["username"],
                    row["ip_address"],
                    row["status"]
                )

                if record_key in seen_records:
                    print(f"Duplicate record detected at row {row_number}")
                else:
                    seen_records.add(record_key)

                records.append(row)

    if not records:
        print("Error: No valid login records were found.")
    return records

def valid_username(username):
    if username is None:
        return False

    if username.strip() == "":
        return False

    return True

def valid_ip(ip):
    if ip is None or ip.strip() == "":
        return False

    try:
        ipaddress.ip_address(ip.strip())
        return True
    except ValueError:
        return False

def valid_timestamp(timestamp):
    if timestamp is None or timestamp.strip() == "":
        return False

    try:
        datetime.strptime(timestamp.strip(), "%Y-%m-%d %H:%M:%S")
        return True
    except ValueError:
        return False

def valid_status(status):
    if status is None:
        return False

    return status.strip().upper() in ("SUCCESS", "FAILED")

def get_failed_logins(records):
    failed = []

    for record in records:
        if record["status"].strip().upper() == "FAILED":
            failed.append(record)

    return failed

def group_failed_logins(records):
    grouped = {}

    for record in get_failed_logins(records):
        key = (record["username"], record["ip_address"])

        if key not in grouped:
            grouped[key] = []

        grouped[key].append(record)

    return grouped

def detect_failed_logins(records):
    grouped = group_failed_logins(records)
    alerts = []

    for (username, ip_address), attempts in grouped.items():
        times = sorted(
            datetime.strptime(record["timestamp"], "%Y-%m-%d %H:%M:%S")
            for record in attempts
        )

        left = 0

        for right in range(len(times)):
            while times[right] - times[left] > timedelta(minutes=5):
                left += 1

            count = right - left + 1

            if count >= 5:
                level = "URGENT"
            elif count >= 3:
                level = "WARNING"
            else:
                continue

            alerts.append({
                "username": username,
                "ip_address": ip_address,
                "attempts": count,
                "level": level,
                "start_time": times[left],
                "end_time": times[right]
            })

    return alerts

def search_logs(records, username="", ip_address=""):
    results = []

    username = username.strip().lower()
    ip_address = ip_address.strip()

    for record in records:
        username_matches = (
            not username
            or username in record["username"].lower()
        )

        ip_matches = (
            not ip_address
            or ip_address == record["ip_address"]
        )

        if username_matches and ip_matches:
            results.append(record)

    return results

def export_alerts(alerts, filename):
    fieldnames = [
        "username",
        "ip_address",
        "attempts",
        "level",
        "start_time",
        "end_time"
    ]

    with open(filename, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)

        writer.writeheader()

        for alert in alerts:
            writer.writerow(alert)

    return len(alerts)