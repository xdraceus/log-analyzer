import re
import json

# Regex patterns
# This pattern matches failed login attempts.
# It accounts for two formats:
#   1. "Failed password for admin from 1.2.3.4"
#   2. "Failed password for invalid user admin from 1.2.3.4"
# The "(invalid user )?" part is optional.
# Named capture groups (?P<user>, ?P<ip>) let us extract fields cleanly.
failed_pattern = re.compile(
    r"Failed password for (invalid user )?(?P<user>\w+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)

# This pattern matches successful authentications.
# It supports both password and public key logins:
#   "Accepted password for alice from 1.2.3.4"
#   "Accepted publickey for bob from 1.2.3.4"
success_pattern = re.compile(
    r"Accepted (password|publickey) for (?P<user>\w+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)

def parse_ssh_log(file_path):
    results = []

    # Open the log file and iterate line-by-line.
    # This is memory-efficient and works well for large log files.
    with open(file_path, "r") as f:
        for line in f:
            line = line.strip()

            # Attempt to match a failed login first.
            # Using .search() allows the pattern to match anywhere in the line.
            failed_match = failed_pattern.search(line)
            if failed_match:
                # Extract structured data using named groups.
                # group("ip") and group("user") come from (?P<...>) in the regex.
                results.append({
                    "ip": failed_match.group("ip"),
                    "status": "failed",
                    "user": failed_match.group("user")
                })
                # Continue ensures we don't double-process the same line
                # (a failed line will never also be a success).
                continue

            # Attempt to match a successful login.
            success_match = success_pattern.search(line)
            if success_match:
                results.append({
                    "ip": success_match.group("ip"),
                    "status": "success",
                    "user": success_match.group("user")
                })

    # Returns a list of dictionaries, each representing one parsed event.
    return results


# Example usage
if __name__ == "__main__":
    log_file = "ssh.log"  # save your log as this file
    parsed = parse_ssh_log(log_file)

    # Print JSON output
    for entry in parsed:
        # json.dumps converts Python dict → formatted JSON string
        print(json.dumps(entry, indent=4))