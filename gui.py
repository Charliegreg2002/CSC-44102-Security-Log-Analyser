
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from log_analyser import (
    load_logs,
    search_logs,
    detect_failed_logins,
    export_alerts
)


class SecurityLogGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Security Log Analyser")
        self.root.geometry("1050x650")

        self.records = []
        self.alerts = []

        self.setup_interface()

    def setup_interface(self):
        title = ttk.Label(
            self.root,
            text="Security Log Analyser",
            font=("Arial", 20, "bold")
        )
        title.pack(pady=15)

        controls = ttk.Frame(self.root)
        controls.pack(pady=10)

        ttk.Button(
            controls,
            text="Import CSV",
            command=self.import_csv
        ).grid(row=0, column=0, padx=5)

        ttk.Button(
            controls,
            text="View All",
            command=self.view_all
        ).grid(row=0, column=1, padx=5)

        ttk.Button(
            controls,
            text="Detect Threats",
            command=self.detect_threats
        ).grid(row=0, column=2, padx=5)

        ttk.Button(
            controls,
            text="Export Alerts",
            command=self.export_results
        ).grid(row=0, column=3, padx=5)

        search_frame = ttk.Frame(self.root)
        search_frame.pack(pady=10)

        ttk.Label(search_frame, text="Username:").grid(
            row=0, column=0, padx=5
        )

        self.username_entry = ttk.Entry(search_frame)
        self.username_entry.grid(row=0, column=1, padx=5)

        ttk.Label(search_frame, text="IP Address:").grid(
            row=0, column=2, padx=5
        )

        self.ip_entry = ttk.Entry(search_frame)
        self.ip_entry.grid(row=0, column=3, padx=5)

        ttk.Button(
            search_frame,
            text="Search",
            command=self.search_records
        ).grid(row=0, column=4, padx=5)

        columns = (
            "timestamp",
            "username",
            "ip_address",
            "status"
        )

        table_frame = ttk.Frame(self.root)
        table_frame.pack(fill="both", expand=True, padx=15, pady=10)

        self.table = ttk.Treeview(
            table_frame,
            columns=columns,
            show="headings"
        )

        for column in columns:
            self.table.heading(column, text=column.upper())
            self.table.column(column, width=220)

        scrollbar = ttk.Scrollbar(
            table_frame,
            orient="vertical",
            command=self.table.yview
        )

        self.table.configure(yscrollcommand=scrollbar.set)

        self.table.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        self.status_label = ttk.Label(
            self.root,
            text="No CSV file loaded."
        )
        self.status_label.pack(pady=10)

    def show_records(self, records):
        for item in self.table.get_children():
            self.table.delete(item)

        for record in records:
            self.table.insert(
                "",
                "end",
                values=(
                    record["timestamp"],
                    record["username"],
                    record["ip_address"],
                    record["status"]
                )
            )

    def import_csv(self):
        filename = filedialog.askopenfilename(
            title="Select login CSV",
            filetypes=[("CSV files", "*.csv")]
        )

        if not filename:
            return

        try:
            loaded = load_logs(filename)
            self.records = loaded
            self.alerts = []

            self.show_records(self.records)

            self.status_label.config(
                text=f"Loaded {len(self.records)} login records."
            )

            messagebox.showinfo(
                "Import Complete",
                f"Successfully loaded {len(self.records)} records."
            )

        except (FileNotFoundError, ValueError, OSError) as error:
            messagebox.showerror("Import Error", str(error))

    def view_all(self):
        if not self.records:
            messagebox.showwarning(
                "No Data",
                "Please import a CSV file first."
            )
            return

        self.show_records(self.records)

        self.status_label.config(
            text=f"Showing {len(self.records)} login records."
        )

    def search_records(self):
        if not self.records:
            messagebox.showwarning(
                "No Data",
                "Please import a CSV file first."
            )
            return

        results = search_logs(
            self.records,
            username=self.username_entry.get(),
            ip_address=self.ip_entry.get()
        )

        self.show_records(results)

        self.status_label.config(
            text=f"Found {len(results)} matching records."
        )

    def detect_threats(self):
        if not self.records:
            messagebox.showwarning(
                "No Data",
                "Please import a CSV file first."
            )
            return

        self.alerts = detect_failed_logins(self.records)

        if not self.alerts:
            messagebox.showinfo(
                "Analysis Complete",
                "No suspicious activity detected."
            )
            return

        results_window = tk.Toplevel(self.root)
        results_window.title("Security Alerts")
        results_window.geometry("750x400")

        alert_table = ttk.Treeview(
            results_window,
            columns=("user", "ip", "count", "severity"),
            show="headings"
        )

        for column, heading in [
            ("user", "Username"),
            ("ip", "IP Address"),
            ("count", "Failed Attempts"),
            ("severity", "Severity")
        ]:
            alert_table.heading(column, text=heading)
            alert_table.column(column, width=170)

        for alert in self.alerts:
            alert_table.insert(
                "",
                "end",
                values=(
                    alert["username"],
                    alert["ip_address"],
                    alert["attempts"],
                    alert["level"]
                )
            )

        alert_table.pack(fill="both", expand=True, padx=10, pady=10)

        self.status_label.config(
            text=f"Analysis complete: {len(self.alerts)} alerts."
        )

    def export_results(self):
        if not self.records:
            messagebox.showwarning(
                "No Data",
                "Please import a CSV file first."
            )
            return

        self.alerts = detect_failed_logins(self.records)

        filename = filedialog.asksaveasfilename(
            title="Export Security Alerts",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")]
        )

        if not filename:
            return

        try:
            count = export_alerts(self.alerts, filename)

            messagebox.showinfo(
                "Export Complete",
                f"Exported {count} alerts."
            )

        except (OSError, ValueError) as error:
            messagebox.showerror("Export Error", str(error))


if __name__ == "__main__":
    root = tk.Tk()
    app = SecurityLogGUI(root)
    root.mainloop()
