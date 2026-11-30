import csv
import ipaddress
from datetime import datetime
from datetime import datetime, timedelta

def load_logs(filename):

    """
    Read and validate login records from a CSV file.

    Checks that required columns exist and validates each record's
    timestamp, username, IP address and login status.

    Invalid records are rejected with their row number and reason.
    Duplicate records are reported but retained for analysis.

    Args:
        filename (str): Path to the CSV file.

    Returns:
        list: Valid login records stored as dictionaries.
    """
    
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

# Filters the imported records to return only failed login attempts.
# Successful logins are excluded from further security analysis.

def get_failed_logins(records):

    """
    Return only failed login records.

    Args:
        records (list): Validated login records.

    Returns:
        list: Records with a FAILED login status.
    """

    failed = []

    for record in records:
        if record["status"].strip().upper() == "FAILED":
            failed.append(record)

    return failed

# Groups failed login attempts by their username and IP address.
# A dictionary stores the groups, using a tuple as each key.
# This allows the analyser to examine each username/IP pair separately.

def group_failed_logins(records):

    """
    Group failed logins by username and IP address.

    Uses a dictionary with (username, IP address) tuples as keys.

    Args:
        records (list): Validated login records.

    Returns:
        dict: Failed login records grouped by username and IP.
    """

    grouped = {}

    for record in get_failed_logins(records):
        key = (record["username"], record["ip_address"])

        if key not in grouped:
            grouped[key] = []

        grouped[key].append(record)

    return grouped

# Detects repeated failed login attempts within a five-minute window.
# Records are sorted chronologically for each username/IP pair.
#
# Two pointers are used to move through the timestamps efficiently.
# Attempts outside the five-minute window are excluded.
#
# Detection thresholds:
# 3-4 failures = WARNING
# 5+ failures  = URGENT
#
# Duplicate login records are included in the failure counts.

def detect_failed_logins(records):

    """
    Detect repeated failed login attempts within five minutes.

    Uses a sliding-window algorithm to count failures for each
    username and IP address combination.

    Three or four failures generate a WARNING.
    Five or more failures generate an URGENT alert.

    Duplicate login records are included in the calculations.

    Args:
        records (list): Validated login records.

    Returns:
        list: Dictionaries describing detected security alerts.
    """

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

    """
    Search login records using optional username and IP filters.

    Username matching is case-insensitive and allows partial matches.
    IP address matching requires an exact match.

    Args:
        records (list): Validated login records.
        username (str): Optional username search text.
        ip_address (str): Optional IP address filter.

    Returns:
        list: Login records matching both supplied filters.
    """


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

    """
    Write detected security alerts to a CSV report.

    The report includes usernames, IP addresses, failure counts,
    severity levels and the beginning and end of each alert window.

    Args:
        alerts (list): Security alert dictionaries.
        filename (str): Destination CSV file path.

    Returns:
        int: Number of alerts exported.
    """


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