from parser import parse_ssh_log
from detector import detect_attacks
from reporter import generate_report
import json
import os


def main():
    """
    Orchestrates the full SSH log analysis pipeline:

    1. Parse raw SSH logs → structured events
    2. Run detection logic → identify suspicious IPs
    3. Generate human + machine-readable reports
    """

    log_file = "logs/sample_auth.log"
    output_dir = "output"

    # Ensure the output directory exists before writing report artifacts.
    os.makedirs(output_dir, exist_ok=True)

    # ---------------------------
    # Step 1: Parse raw logs
    # ---------------------------
    logs = parse_ssh_log(log_file)

    parsed_logs_path = os.path.join(output_dir, "parsed_logs.json")
    with open(parsed_logs_path, "w") as f:
        json.dump(logs, f, indent=4)

    # ---------------------------
    # Step 2: Run detection logic
    # ---------------------------
    threats = detect_attacks(logs)

    detections_path = os.path.join(output_dir, "detections.json")
    with open(detections_path, "w") as f:
        json.dump(threats, f, indent=4)

    # ---------------------------
    # Step 3: Generate report
    # ---------------------------
    generate_report(
        parsed_logs=logs,
        detections=threats,
        output_dir=output_dir
    )


if __name__ == "__main__":
    main()