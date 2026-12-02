"""
log_analyzer.py - Authentication log parser and suspicious activity detector.

Reads raw authentication logs from a text file, extracts structured fields,
handles invalid or incomplete entries safely, counts failed login attempts
per IP address, and flags IPs that reach the suspicious failure threshold.
"""

from datetime import datetime
import ipaddress
import os

# Flag an IP address as suspicious once it reaches 5 or more failed login attempts
FAILED_ATTEMPT_THRESHOLD = 5
REPEATED_FAILURE_THRESHOLD = 2
VALID_STATUSES = {"SUCCESS", "FAILED"}


def parse_log_line(line, line_number):
    """
    Parse a single authentication log line into a structured dictionary.

    Expected format:
        YYYY-MM-DD HH:MM:SS | IP: <ip_address> | USER: <username> | STATUS: <SUCCESS|FAILED>

    Returns:
        tuple: (parsed_event_dict or None, error_message or None)
    """
    stripped = line.strip()

    # Ignore blank lines and comment lines silently
    if not stripped or stripped.startswith("#"):
        return None, None

    parts = [part.strip() for part in stripped.split("|")]
    if len(parts) != 4:
        return None, f"Line {line_number}: Expected 4 pipe-separated fields."

    raw_timestamp, raw_ip, raw_user, raw_status = parts

    # Validate timestamp format (YYYY-MM-DD HH:MM:SS)
    try:
        datetime.strptime(raw_timestamp, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None, f"Line {line_number}: Invalid timestamp '{raw_timestamp}'."

    # Extract key:value pairs safely
    fields = {}
    for segment in (raw_ip, raw_user, raw_status):
        if ":" not in segment:
            return None, f"Line {line_number}: Missing ':' in segment '{segment}'."
        key, value = segment.split(":", 1)
        fields[key.strip().upper()] = value.strip()

    ip_addr = fields.get("IP", "")
    username = fields.get("USER", "")
    status = fields.get("STATUS", "").upper()

    if not ip_addr or not username or not status:
        return None, f"Line {line_number}: Missing IP, USER, or STATUS value."

    # Validate IP address format
    try:
        ipaddress.ip_address(ip_addr)
    except ValueError:
        return None, f"Line {line_number}: Invalid IP address '{ip_addr}'."

    # Validate login status
    if status not in VALID_STATUSES:
        return None, f"Line {line_number}: Unsupported status '{status}'."

    event = {
        "timestamp": raw_timestamp,
        "ip_address": ip_addr,
        "username": username,
        "status": status,
        "is_suspicious": 0,
    }
    return event, None


def detect_suspicious_ips(events, threshold=FAILED_ATTEMPT_THRESHOLD):
    """
    Count failed login attempts per IP address using a Python dictionary,
    identify repeated failures, and return suspicious IPs meeting the threshold.
    """
    failed_counts = {}

    for event in events:
        if event["status"] == "FAILED":
            ip = event["ip_address"]
            failed_counts[ip] = failed_counts.get(ip, 0) + 1

    suspicious_ips = {}
    repeated_failed_ips = {}

    for ip, count in failed_counts.items():
        if count >= REPEATED_FAILURE_THRESHOLD:
            repeated_failed_ips[ip] = count
        if count >= threshold:
            suspicious_ips[ip] = count

    # Mark events associated with suspicious IP addresses
    for event in events:
        if event["ip_address"] in suspicious_ips:
            event["is_suspicious"] = 1
        else:
            event["is_suspicious"] = 0

    return failed_counts, repeated_failed_ips, suspicious_ips


def analyze_logs(log_file_path, threshold=FAILED_ATTEMPT_THRESHOLD):
    """
    Read and analyze authentication logs from the given file path.

    Handles missing files and malformed log entries safely without crashing.
    Returns a dictionary containing parsed events and detection summaries.
    """
    if not os.path.exists(log_file_path):
        raise FileNotFoundError(f"Log file not found: {log_file_path}")

    events = []
    skipped_lines = []

    try:
        with open(log_file_path, "r", encoding="utf-8") as log_file:
            for line_number, line in enumerate(log_file, start=1):
                event, error = parse_log_line(line, line_number)
                if error:
                    skipped_lines.append(error)
                elif event is not None:
                    events.append(event)
    except OSError as err:
        raise RuntimeError(f"Unable to read log file '{log_file_path}': {err}") from err

    failed_counts, repeated_failed_ips, suspicious_ips = detect_suspicious_ips(
        events, threshold=threshold
    )

    return {
        "events": events,
        "failed_counts": failed_counts,
        "repeated_failed_ips": repeated_failed_ips,
        "suspicious_ips": suspicious_ips,
        "skipped_lines": skipped_lines,
    }
