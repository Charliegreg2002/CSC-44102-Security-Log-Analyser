# CSC-44102 Security Log Analyser

## 1. Project Overview

The Security Log Analyser is a Python application developed for the CSC-44102 module at Keele University.

The application analyses login records from CSV files to identify potentially suspicious login activity, including repeated failed login attempts.

It provides two interfaces:

- **Command-Line Interface (CLI)** — A text-based menu for interacting with the application.
- **Graphical User Interface (GUI)** — A desktop interface built using Python's Tkinter library.

Both interfaces use the same underlying security analysis functions.

## 2. Features

The application supports:

- Importing login records from CSV files.
- Validating usernames, IP addresses, timestamps and login statuses.
- Reporting invalid CSV rows and retaining valid records.
- Detecting duplicate login records and including them in analysis.
- Grouping failed login attempts by username and IP address.
- Detecting repeated failed attempts within a five-minute window.
- Classifying suspicious activity as WARNING or URGENT.
- Searching login records by username and IP address.
- Exporting detected security alerts to CSV files.
- Running the application through either a CLI or GUI.

## 3. CSV File Format

The application expects CSV files with the following columns:

| Column | Description |
|---|---|
| `timestamp` | Date and time of the login attempt |
| `username` | Username associated with the attempt |
| `ip_address` | IP address of the login attempt |
| `status` | Login result: SUCCESS or FAILED |

Example:

```csv
timestamp,username,ip_address,status
2026-11-11 10:01:00,admin,192.0.2.10,FAILED
2026-11-11 10:02:00,admin,192.0.2.10,FAILED
2026-11-11 10:03:00,admin,192.0.2.10,FAILED
2026-11-11 10:04:00,alice,192.0.2.11,SUCCESS
```

Invalid records are excluded from the imported dataset. Duplicate records are reported but retained.

## 4. Failed-Login Detection Algorithm

The application uses a sliding-window algorithm to identify repeated failed login attempts.

The process involves:

1. Filtering records to identify failed logins.
2. Grouping failed attempts by username and IP address.
3. Sorting login attempts chronologically.
4. Counting failed attempts within a five-minute time window.
5. Classifying suspicious activity according to predefined thresholds.

### Detection Thresholds

| Failed attempts within five minutes | Classification |
|---|---|
| 0–2 | No alert |
| 3–4 | WARNING |
| 5 or more | URGENT |

The application uses Python lists, dictionaries and tuples to organise and analyse login records.

## 5. Project Structure

```text
CSC-44102-Security-Log-Analyser/
│
├── main.py
├── gui.py
├── log_analyser.py
├── test_log_analyser.py
├── sample_logs.csv
├── empty_logs.csv
├── missing_columns.csv
├── PROJECT_NOTES.md
├── README.md
└── .gitignore
```

### Main Files

- `main.py` — Command-line interface and menu.
- `gui.py` — Tkinter graphical interface.
- `log_analyser.py` — CSV validation, searching, security detection and exporting.
- `test_log_analyser.py` — Automated unit tests.
- `sample_logs.csv` — Sample login records for testing.

## 6. Requirements

- Python 3 with Tkinter support.
- A CSV file containing login records in the required format.

The application uses Python's standard library and does not require additional third-party Python packages.

## 7. Running the Application

Clone or download the repository and open the project folder in a terminal.

### Command-Line Interface

```powershell
py main.py
```

The CLI provides a numbered menu for importing CSV files, displaying records, searching, detecting suspicious activity and exporting alerts.

### Graphical Interface

```powershell
py gui.py
```

The GUI provides buttons, search fields and tables for viewing and analysing security logs.

## 8. Automated Testing

The project uses Python's built-in `unittest` framework.

Run the tests using:

```powershell
py -m unittest -v test_log_analyser.py
```

Eight automated tests have been implemented and passed on the main branch.

The tests cover:

1. Failed-login filtering.
2. Grouping by username and IP address.
3. Warning threshold detection.
4. Urgent threshold detection.
5. No alert below the threshold.
6. Five-minute detection boundary.
7. Duplicate record counting.
8. Searching by username.

Additional manual testing has been performed using the CLI and GUI.

## 9. Current Limitations

- Only CSV input files are supported.
- Detection uses fixed five-minute windows and predefined warning thresholds.
- The application is intended for offline analysis rather than live security monitoring.
- Duplicate records are counted in detection calculations.
- The application does not automatically block suspicious IP addresses or user accounts.
- More comprehensive automated tests are needed for CSV validation, exporting and error handling.

## 10. Development and Version Control

Git and GitHub have been used throughout development.

Development activities include:

- Creating feature branches.
- Committing implementation changes.
- Documenting functions and algorithms.
- Adding automated tests.
- Reviewing and merging changes through pull requests.

The project is maintained as part of the CSC-44102 university assessment.

## 11. Academic and AI Acknowledgement

AI-assisted support was used during development for guidance on Python implementation, debugging, code documentation, testing and project organisation.

The application and its results should be reviewed and demonstrated by the student in accordance with the module's applicable AI-use requirements.