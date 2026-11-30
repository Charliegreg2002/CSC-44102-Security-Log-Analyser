
from log_analyser import (
    load_logs,
    search_logs,
    detect_failed_logins,
    export_alerts
)


def display_records(records):
    if not records:
        print("No records found.")
        return

    for record in records:
        print(
            f"{record['timestamp']} | "
            f"{record['username']} | "
            f"{record['ip_address']} | "
            f"{record['status']}"
        )


def display_alerts(alerts):
    if not alerts:
        print("No suspicious activity detected.")
        return

    for alert in alerts:
        print(
            f"{alert['level']} | "
            f"User: {alert['username']} | "
            f"IP: {alert['ip_address']} | "
            f"Attempts: {alert['attempts']} | "
            f"From: {alert['start_time']} | "
            f"To: {alert['end_time']}"
        )


def main():
    records = []
    alerts = []

    while True:
        print("\n=== SECURITY LOG ANALYSER ===")
        print("1. Import CSV file")
        print("2. View login records")
        print("3. Search login records")
        print("4. Detect suspicious logins")
        print("5. Export alerts to CSV")
        print("6. Exit")

        choice = input("\nChoose an option (1-6): ").strip()

        if choice == "1":
            filename = input("Enter CSV filename: ").strip()

            try:
                records = load_logs(filename)
                alerts = []
                print(f"Successfully imported {len(records)} records.")

            except (FileNotFoundError, ValueError, OSError) as error:
                print(f"Import failed: {error}")

        elif choice == "2":
            if not records:
                print("Please import a CSV file first.")
            else:
                display_records(records)

        elif choice == "3":
            if not records:
                print("Please import a CSV file first.")
            else:
                username = input("Username (blank for all): ")
                ip_address = input("IP address (blank for all): ")

                results = search_logs(
                    records,
                    username=username,
                    ip_address=ip_address
                )

                print(f"\nFound {len(results)} matching records.")
                display_records(results)

        elif choice == "4":
            if not records:
                print("Please import a CSV file first.")
            else:
                alerts = detect_failed_logins(records)
                print(f"\nDetected {len(alerts)} alerts.")
                display_alerts(alerts)

        elif choice == "5":
            if not records:
                print("Please import a CSV file first.")
            else:
                alerts = detect_failed_logins(records)
                filename = input("Export filename: ").strip()

                if not filename:
                    print("Please enter a filename.")
                    continue

                try:
                    count = export_alerts(alerts, filename)
                    print(f"Successfully exported {count} alerts.")
                except (OSError, ValueError) as error:
                    print(f"Export failed: {error}")

        elif choice == "6":
            print("Exiting Security Log Analyser.")
            break

        else:
            print("Invalid option. Please enter a number from 1 to 6.")


if __name__ == "__main__":
    main()
