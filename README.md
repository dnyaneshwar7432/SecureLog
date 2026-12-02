# SecureLog – Security Log Analyzer

**SecureLog** is a beginner-friendly, practical web-based security log analyzer built with **Python 3**, **Flask**, **SQLite**, **HTML5**, and **CSS3**. It reads authentication log entries from a log file, detects suspicious login activity (such as repeated failed attempts from the same IP address), stores structured events in SQLite, and visualizes the results in a dark-themed cybersecurity dashboard.

---

## Key Features

- **Authentication Log Parsing**: Reads `sample_logs.txt`, extracts `timestamp`, `ip_address`, `username`, and `status`, and safely skips malformed or incomplete log entries without crashing.
- **Suspicious Activity Detection**: Tracks failed login attempts per IP address using Python dictionaries and flags any IP reaching **5 or more failed attempts**.
- **SQLite Storage**: Automatically creates `securelog.db` and stores parsed events in the `login_events` table using parameterized SQL queries.
- **Cybersecurity Web Dashboard**:
  - Summary cards for **Total Events**, **Successful Logins**, **Failed Attempts**, and **Suspicious IP Addresses**
  - Visual login outcome ratio bar and Top Failed IPs chart
  - Dedicated **Suspicious IP Addresses** alert table
  - **Search by IP address**, **Filter by status** (`SUCCESS` / `FAILED`), and **Suspicious Activity Only** toggle
  - **Refresh Dashboard** button to re-parse `sample_logs.txt` and update SQLite on demand

---

## Technology Stack

- **Backend**: Python 3, Flask
- **Database**: SQLite (`sqlite3` built-in module)
- **Frontend**: HTML5 (Jinja2 templates), CSS3 (responsive dark navy cybersecurity UI)
- **Core Concepts**: File handling, dictionaries & lists, exception handling, parameterized SQL queries

---

## Project Folder Structure

```text
SecureLog/
│
├── app.py                # Flask web server and dashboard routes
├── log_analyzer.py       # Log parser and suspicious IP detection logic
├── database.py           # SQLite schema initialization and parameterized queries
├── sample_logs.txt       # Realistic dummy authentication logs for testing
├── requirements.txt      # Python package dependencies
├── README.md             # Project documentation
│
├── templates/
│   └── index.html        # Responsive cybersecurity dashboard HTML template
│
├── static/
│   └── style.css         # Dark navy & blue cybersecurity dashboard styles
│
└── securelog.db          # SQLite database (created automatically at runtime)
```

---

## Installation & Running Locally

### 1. Clone or Open the Project Folder

```bash
cd Secure_log
```

### 2. Create and Activate a Virtual Environment

**Windows (PowerShell):**

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

**Windows (Command Prompt):**

```cmd
python -m venv venv
venv\Scripts\activate.bat
```

**macOS / Linux:**

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the Application

```bash
python app.py
```

### 5. Open the Dashboard

Open your web browser and go to:

```text
http://127.0.0.1:5000/
```

---

## Screenshots

> Add genuine screenshots of your running dashboard in `docs/screenshots/` and link them below before pushing to GitHub.

### Dashboard Overview
![SecureLog Dashboard Overview](docs/screenshots/dashboard-overview.png)
*(Placeholder: Capture the top KPI cards, outcome ratio bar, and suspicious IP table.)*

### Filtered Login Activity Table
![SecureLog Filtered Events](docs/screenshots/filtered-events.png)
*(Placeholder: Capture the search bar filtering by a suspicious IP address.)*

---

## Future Improvements

- Upload custom `.log` or `.txt` files directly from the dashboard UI
- Support standard Linux `/var/log/auth.log` and Nginx/Apache log formats
- Time-windowed brute-force detection (e.g., 5 failures within 60 seconds)
- Export filtered security reports to CSV or JSON
- Email or webhook alerting when a new suspicious IP is flagged
- User authentication and role-based access for SOC analysts
