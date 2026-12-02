"""
app.py - Flask web application for SecureLog – Security Log Analyzer.

Connects the log analyzer (log_analyzer.py) with the SQLite database layer
(database.py) and serves the cybersecurity monitoring dashboard.
"""

import os
from flask import Flask, flash, redirect, render_template, request, url_for

from database import (
    DEFAULT_DB_PATH,
    fetch_dashboard_stats,
    fetch_login_events,
    init_db,
    replace_login_events,
)
from log_analyzer import FAILED_ATTEMPT_THRESHOLD, analyze_logs

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_LOG_PATH = os.path.join(BASE_DIR, "sample_logs.txt")

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECURELOG_SECRET_KEY", "securelog-dev-key")
app.config["LOG_FILE_PATH"] = DEFAULT_LOG_PATH
app.config["DB_PATH"] = DEFAULT_DB_PATH


def sync_logs_to_database():
    """
    Read and analyze the authentication log file, then store the processed
    records into SQLite. Returns a summary dictionary for feedback messages.
    """
    log_path = app.config["LOG_FILE_PATH"]
    db_path = app.config["DB_PATH"]

    analysis = analyze_logs(log_path, threshold=FAILED_ATTEMPT_THRESHOLD)
    replace_login_events(analysis["events"], db_path=db_path)
    return analysis


@app.route("/")
def index():
    """
    Main dashboard route.
    Supports IP address search, login status filtering, and suspicious-only filter.
    """
    ip_query = request.args.get("ip", "").strip()
    status_filter = request.args.get("status", "ALL").strip().upper()
    suspicious_only = request.args.get("suspicious") == "1"

    if status_filter not in ("ALL", "SUCCESS", "FAILED"):
        status_filter = "ALL"

    db_path = app.config["DB_PATH"]
    error_message = None

    try:
        init_db(db_path)
        stats = fetch_dashboard_stats(db_path=db_path)

        # Populate database automatically on first visit if it is empty
        if stats["total_events"] == 0 and os.path.exists(app.config["LOG_FILE_PATH"]):
            sync_logs_to_database()
            stats = fetch_dashboard_stats(db_path=db_path)

        events = fetch_login_events(
            ip_query=ip_query,
            status_filter=status_filter,
            suspicious_only=suspicious_only,
            db_path=db_path,
        )
    except (FileNotFoundError, RuntimeError) as err:
        error_message = str(err)
        stats = {
            "total_events": 0,
            "success_count": 0,
            "failed_count": 0,
            "suspicious_ip_count": 0,
            "suspicious_ips": [],
            "top_failed_ips": [],
        }
        events = []

    # Calculate percentages for the simple visual breakdown bar
    total = stats["total_events"]
    if total > 0:
        success_pct = round((stats["success_count"] / total) * 100, 1)
        failed_pct = round((stats["failed_count"] / total) * 100, 1)
    else:
        success_pct = 0.0
        failed_pct = 0.0

    max_ip_failures = max(
        (item["failed_attempts"] for item in stats["top_failed_ips"]),
        default=1,
    )

    return render_template(
        "index.html",
        stats=stats,
        events=events,
        ip_query=ip_query,
        status_filter=status_filter,
        suspicious_only=suspicious_only,
        success_pct=success_pct,
        failed_pct=failed_pct,
        max_ip_failures=max_ip_failures,
        threshold=FAILED_ATTEMPT_THRESHOLD,
        error_message=error_message,
    )


@app.route("/refresh", methods=["POST"])
def refresh_dashboard():
    """
    Re-read sample_logs.txt, re-run suspicious activity detection,
    update SQLite, and redirect back to the dashboard.
    """
    try:
        analysis = sync_logs_to_database()
        valid_count = len(analysis["events"])
        skipped_count = len(analysis["skipped_lines"])
        suspicious_count = len(analysis["suspicious_ips"])

        message = (
            f"Dashboard refreshed: {valid_count} valid log events processed, "
            f"{suspicious_count} suspicious IP(s) detected."
        )
        if skipped_count > 0:
            message += f" {skipped_count} invalid log line(s) safely skipped."

        flash(message, "success")
    except (FileNotFoundError, RuntimeError) as err:
        flash(f"Refresh failed: {err}", "error")

    return redirect(url_for("index"))


if __name__ == "__main__":
    # Initialize SQLite and load initial sample logs before starting the server
    try:
        init_db(app.config["DB_PATH"])
        if os.path.exists(app.config["LOG_FILE_PATH"]):
            sync_logs_to_database()
    except Exception as startup_err:
        print(f"Startup warning: {startup_err}")

    app.run(debug=True)
