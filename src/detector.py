from collections import defaultdict

# Detection thresholds tuned for the included sample_auth.log dataset.
# These values are intentionally low enough to trigger alerts from the sample data,
# while still representing meaningful repeated authentication behavior.
BRUTE_FORCE_THRESHOLD = 3
SUSPICIOUS_ACTIVITY_THRESHOLD = 4


def detect_attacks(parsed_logs):
    """
    Detect suspicious SSH authentication behavior from parsed log entries.

    Expected parsed_logs format:
    [
        {"ip": "1.2.3.4", "status": "failed", "user": "admin"},
        {"ip": "1.2.3.4", "status": "success", "user": "alice"},
    ]

    Returns:
    {
        "1.2.3.4": {
            "failed_attempts": 3,
            "successful_attempts": 0,
            "total_attempts": 3,
            "targeted_users": ["admin", "root"],
            "alert": "Brute force suspected",
            "severity": "Medium"
        }
    }
    """

    # defaultdict avoids KeyError issues when an IP is seen for the first time.
    # Each IP address becomes the key, and the counters track authentication behavior.
    failed_counts = defaultdict(int)
    success_counts = defaultdict(int)
    total_counts = defaultdict(int)

    # A set is used here so repeated attempts against the same username are not duplicated.
    # Example: 5 attempts against "root" still counts as one targeted username.
    targeted_users = defaultdict(set)

    for entry in parsed_logs:
        # .get() prevents the detector from crashing if a malformed parsed entry is missing a field.
        ip = entry.get("ip")
        status = entry.get("status")
        user = entry.get("user", "unknown")

        # Skip incomplete entries because detection decisions require at least an IP and status.
        if not ip or not status:
            continue

        # Count every parsed authentication event for this source IP.
        total_counts[ip] += 1

        # Track which usernames each IP attempted to authenticate against.
        targeted_users[ip].add(user)

        # Separate failed and successful authentication counts allow different detection rules.
        if status == "failed":
            failed_counts[ip] += 1
        elif status == "success":
            success_counts[ip] += 1

    detections = {}

    # Evaluate each observed IP against the detection rules.
    for ip in total_counts:
        alerts = []

        # Pull aggregated values into local variables for readability.
        failed = failed_counts[ip]
        successful = success_counts[ip]
        total = total_counts[ip]
        users = sorted(targeted_users[ip])

        # Rule 1:
        # Multiple failed logins from the same IP can indicate password guessing,
        # credential stuffing, or brute-force behavior.
        if failed >= BRUTE_FORCE_THRESHOLD:
            alerts.append("Brute force suspected")

        # Rule 2:
        # High total activity may indicate scanning, automation, or repeated access attempts,
        # even if not every event is a failed login.
        if total >= SUSPICIOUS_ACTIVITY_THRESHOLD:
            alerts.append("High activity from IP")

        # Rule 3:
        # Failed attempts followed by success can be especially suspicious because it may
        # suggest an attacker eventually guessed or obtained valid credentials.
        if failed > 0 and successful > 0:
            alerts.append("Failed attempts followed by successful login")

        # Rule 4:
        # Attempting multiple usernames from the same IP may indicate account enumeration
        # or broad credential guessing against common/default usernames.
        if len(users) >= 3:
            alerts.append("Multiple usernames targeted")

        # Only include IPs that triggered at least one detection rule.
        if alerts:
            severity = classify_severity(
                failed_attempts=failed,
                total_attempts=total,
                targeted_user_count=len(users),
                alerts=alerts
            )

            # Store all relevant evidence for later reporting.
            detections[ip] = {
                "failed_attempts": failed,
                "successful_attempts": successful,
                "total_attempts": total,
                "targeted_users": users,
                "alert": ", ".join(alerts),
                "severity": severity
            }

    return detections


def classify_severity(failed_attempts, total_attempts, targeted_user_count, alerts):
    """
    Assign severity based on the number and type of suspicious indicators.
    """

    # High severity represents either heavy activity or a more dangerous pattern,
    # especially failed attempts followed by a successful login.
    if (
        failed_attempts >= 6
        or total_attempts >= 8
        or "Failed attempts followed by successful login" in alerts
    ):
        return "High"

    # Medium severity represents activity that crosses one of the core detection thresholds
    # but does not yet meet the strongest high-risk conditions.
    if (
        failed_attempts >= BRUTE_FORCE_THRESHOLD
        or total_attempts >= SUSPICIOUS_ACTIVITY_THRESHOLD
        or targeted_user_count >= 3
    ):
        return "Medium"

    # Low severity is reserved for minor suspicious behavior that triggered an alert
    # but does not meet medium or high severity conditions.
    return "Low"