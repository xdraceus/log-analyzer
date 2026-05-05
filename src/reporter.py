import json
import os
from datetime import datetime


def generate_report(parsed_logs, detections, export_json=True, output_dir="output"):
    """
    Generate a human-readable console report and optional JSON report.

    parsed_logs:
        Output from parser.py.

    detections:
        Output from detector.py.

    export_json:
        If True, exports a machine-readable JSON report.

    output_dir:
        Directory where report artifacts should be written.
    """

    # Ensure the output directory exists before trying to write report files.
    # This prevents FileNotFoundError if the project is run on a fresh clone.
    os.makedirs(output_dir, exist_ok=True)

    print("==== Log Analysis Report ====\n")

    # Timestamp helps with auditability and makes each report traceable to a run time.
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"Generated at: {timestamp}\n")

    # Summary gives the analyst a quick snapshot before reviewing detailed findings.
    print("Summary:")
    print(f"- Total parsed events: {len(parsed_logs)}")
    print(f"- Suspicious IPs detected: {len(detections)}")
    print()

    print("Suspicious IPs:")

    if not detections:
        print("- None detected\n")
    else:
        # Detections are keyed by source IP.
        # Each value contains the evidence and severity produced by detector.py.
        for ip, data in detections.items():
            # .get() keeps reporting resilient if future detection fields are missing.
            failed = data.get("failed_attempts", 0)
            successful = data.get("successful_attempts", 0)
            total = data.get("total_attempts", 0)
            users = data.get("targeted_users", [])
            alert = data.get("alert", "No alert details")
            severity = data.get("severity", "Unknown")

            # Human-readable finding block.
            # This format is easier for portfolio review, screenshots, and analyst interpretation.
            print(f"- {ip}")
            print(f"  Severity: {severity}")
            print(f"  Alert(s): {alert}")
            print(f"  Failed Attempts: {failed}")
            print(f"  Successful Attempts: {successful}")
            print(f"  Total Attempts: {total}")
            print(f"  Targeted User(s): {', '.join(users) if users else 'N/A'}")

    print()

    print("Successful Logins:")

    # Successful logins are listed separately because they can represent normal access,
    # but they are also important context during authentication investigation.
    success_entries = [
        entry for entry in parsed_logs if entry.get("status") == "success"
    ]

    if not success_entries:
        print("- None\n")
    else:
        for entry in success_entries:
            # Defensive .get() use prevents malformed entries from breaking report generation.
            user = entry.get("user", "unknown")
            ip = entry.get("ip", "unknown")
            print(f"- {user} from {ip}")

    print()

    if export_json:
        # JSON export preserves the same report data in a machine-readable format.
        # This can support later dashboarding, automation, or SIEM-style ingestion.
        report_data = {
            "generated_at": timestamp,
            "summary": {
                "total_parsed_events": len(parsed_logs),
                "suspicious_ips_detected": len(detections),
                "successful_logins": len(success_entries)
            },
            "detections": detections,
            "successful_logins": success_entries
        }

        report_path = os.path.join(output_dir, "report.json")

        # Write the structured report to the configured output directory.
        with open(report_path, "w") as f:
            json.dump(report_data, f, indent=4)

        print(f"JSON report exported to {report_path}")


if __name__ == "__main__":
    # Standalone test mode:
    # Allows reporter.py to be run independently after main.py has generated
    # output/parsed_logs.json and output/detections.json.
    parsed_logs_path = os.path.join("output", "parsed_logs.json")
    detections_path = os.path.join("output", "detections.json")

    with open(parsed_logs_path, "r") as f:
        parsed_logs = json.load(f)

    with open(detections_path, "r") as f:
        detections = json.load(f)

    generate_report(parsed_logs, detections)