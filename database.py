"""
database.py - SQLite database layer for SecureLog.

Handles creating the database schema, storing parsed login events,
and running parameterized SQL queries for dashboard statistics and filtering.
"""

import os
import sqlite3

# Default path for the SQLite database file in the project root
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB_PATH = os.path.join(BASE_DIR, "securelog.db")


def get_db_connection(db_path=DEFAULT_DB_PATH):
    """
    Create and return a SQLite database connection.
    Uses sqlite3.Row so query results can be accessed like dictionaries.
    """
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path=DEFAULT_DB_PATH):
    """
    Initialize the SQLite database and create the login_events table
    if it does not already exist.
    """
    try:
        with get_db_connection(db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS login_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    username TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    status TEXT NOT NULL,
                    is_suspicious INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            conn.commit()
    except sqlite3.Error as err:
        raise RuntimeError(f"Failed to initialize database: {err}") from err


def replace_login_events(events, db_path=DEFAULT_DB_PATH):
    """
    Replace all stored login events with the latest analyzed events.
    Uses parameterized SQL queries inside a transaction to prevent SQL injection
    and avoid duplicate rows on dashboard refresh.
    """
    init_db(db_path)

    rows_to_insert = [
        (
            event["timestamp"],
            event["username"],
            event["ip_address"],
            event["status"],
            1 if event["is_suspicious"] else 0,
        )
        for event in events
    ]

    try:
        with get_db_connection(db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM login_events")
            cursor.executemany(
                """
                INSERT INTO login_events (timestamp, username, ip_address, status, is_suspicious)
                VALUES (?, ?, ?, ?, ?)
                """,
                rows_to_insert,
            )
            conn.commit()
    except sqlite3.Error as err:
        raise RuntimeError(f"Failed to store login events: {err}") from err


def fetch_dashboard_stats(db_path=DEFAULT_DB_PATH):
    """
    Query SQLite for summary statistics and suspicious IP details.
    Returns a dictionary with real database counts (never hardcoded).
    """
    init_db(db_path)

    stats = {
        "total_events": 0,
        "success_count": 0,
        "failed_count": 0,
        "suspicious_ip_count": 0,
        "suspicious_ips": [],
        "top_failed_ips": [],
    }

    try:
        with get_db_connection(db_path) as conn:
            summary_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_events,
                    COALESCE(SUM(CASE WHEN status = 'SUCCESS' THEN 1 ELSE 0 END), 0) AS success_count,
                    COALESCE(SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END), 0) AS failed_count
                FROM login_events
                """
            ).fetchone()

            if summary_row:
                stats["total_events"] = summary_row["total_events"]
                stats["success_count"] = summary_row["success_count"]
                stats["failed_count"] = summary_row["failed_count"]

            # Query IPs flagged as suspicious (is_suspicious = 1)
            suspicious_rows = conn.execute(
                """
                SELECT
                    ip_address,
                    SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END) AS failed_attempts,
                    COUNT(*) AS total_attempts,
                    MAX(timestamp) AS last_seen
                FROM login_events
                WHERE is_suspicious = 1
                GROUP BY ip_address
                ORDER BY failed_attempts DESC, last_seen DESC
                """
            ).fetchall()

            stats["suspicious_ips"] = [dict(row) for row in suspicious_rows]
            stats["suspicious_ip_count"] = len(stats["suspicious_ips"])

            # Query top IPs by failed attempts for the dashboard bar chart
            failed_ip_rows = conn.execute(
                """
                SELECT
                    ip_address,
                    COUNT(*) AS failed_attempts,
                    MAX(is_suspicious) AS is_suspicious
                FROM login_events
                WHERE status = 'FAILED'
                GROUP BY ip_address
                ORDER BY failed_attempts DESC, ip_address ASC
                LIMIT 5
                """
            ).fetchall()

            stats["top_failed_ips"] = [dict(row) for row in failed_ip_rows]

    except sqlite3.Error as err:
        raise RuntimeError(f"Failed to fetch dashboard statistics: {err}") from err

    return stats


def fetch_login_events(
    ip_query="", status_filter="ALL", suspicious_only=False, db_path=DEFAULT_DB_PATH
):
    """
    Fetch login events from SQLite using optional IP search, status filter,
    and suspicious-only filter. All filters use parameterized SQL placeholders.
    """
    init_db(db_path)

    query = """
        SELECT id, timestamp, username, ip_address, status, is_suspicious
        FROM login_events
        WHERE 1 = 1
    """
    params = []

    cleaned_ip = (ip_query or "").strip()
    if cleaned_ip:
        query += " AND ip_address LIKE ?"
        params.append(f"%{cleaned_ip}%")

    cleaned_status = (status_filter or "ALL").strip().upper()
    if cleaned_status in ("SUCCESS", "FAILED"):
        query += " AND status = ?"
        params.append(cleaned_status)

    if suspicious_only:
        query += " AND is_suspicious = 1"

    query += " ORDER BY timestamp DESC, id DESC"

    try:
        with get_db_connection(db_path) as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(row) for row in rows]
    except sqlite3.Error as err:
        raise RuntimeError(f"Failed to fetch login events: {err}") from err
