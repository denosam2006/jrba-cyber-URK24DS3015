import sys
import csv
import os

from datetime import timedelta
from collections import defaultdict
from urllib.parse import unquote

from triage import (
    load_auth,
    load_access,
    compromised_logins
)


# Detection rules and MITRE ATT&CK techniques
RULES = {
    "SSH_BRUTE_FORCE": ("T1110.001", "high"),
    "SSH_PASSWORD_SPRAY": ("T1110.003", "medium"),
    "LOGIN_AFTER_BRUTE_FORCE": ("T1078", "critical"),
    "NEW_LOCAL_ACCOUNT": ("T1136.001", "high"),
    "WEB_CREDENTIAL_STUFFING": ("T1110.004", "high"),
    "WEB_ATTACK_PATTERN": ("T1190", "high"),
}


WEB_PATTERNS = [
    "../",
    "/etc/passwd",
    "' or '1'='1",
    "union select",
    "<script",
    "/.env",
    "/.git/",
    "/wp-admin",
    "/wp-login",
    "/backup/",
]


# Find the maximum number of timestamps inside a time window
def max_in_window(times, minutes):
    if not times:
        return 0

    times = sorted(times)
    left = 0
    maximum = 0
    window = timedelta(minutes=minutes)

    for right in range(len(times)):
        while times[right] - times[left] > window:
            left += 1

        maximum = max(maximum, right - left + 1)

    return maximum


# 1. SSH brute-force detection
def detect_bruteforce(events, threshold=10, minutes=5):
    grouped = defaultdict(list)

    for event in events:
        if event["event"] == "failed" and event["ip"]:
            grouped[event["ip"]].append(event["ts"])

    alerts = []

    for ip, times in grouped.items():
        if max_in_window(times, minutes) >= threshold:
            alerts.append({
                "rule": "SSH_BRUTE_FORCE",
                "technique": "T1110.001",
                "severity": "high",
                "ip": ip,
                "user": None,
                "first": min(times),
                "last": max(times),
                "count": len(times),
            })

    return sorted(alerts, key=lambda alert: alert["ip"])


# 2. SSH password-spraying detection
def detect_password_spray(events, min_users=10, minutes=60):
    grouped = defaultdict(list)

    for event in events:
        if (
            event["event"] == "failed"
            and event["ip"]
            and event["user"]
        ):
            grouped[event["ip"]].append(event)

    alerts = []

    for ip, records in grouped.items():
        records.sort(key=lambda item: item["ts"])

        for start in records:
            end_time = start["ts"] + timedelta(minutes=minutes)

            window_records = [
                item for item in records
                if start["ts"] <= item["ts"] <= end_time
            ]

            users = {item["user"] for item in window_records}

            if len(users) >= min_users:
                alerts.append({
                    "rule": "SSH_PASSWORD_SPRAY",
                    "technique": "T1110.003",
                    "severity": "medium",
                    "ip": ip,
                    "user": None,
                    "first": window_records[0]["ts"],
                    "last": window_records[-1]["ts"],
                    "count": len({item["user"] for item in records}),
                })
                break

    return sorted(alerts, key=lambda alert: alert["ip"])


# 3. Successful login after brute force
def detect_login_after_bruteforce(events, min_failures=5):
    compromised = compromised_logins(
        events,
        min_failures=min_failures
    )

    alerts = []

    for item in compromised:
        alerts.append({
            "rule": "LOGIN_AFTER_BRUTE_FORCE",
            "technique": "T1078",
            "severity": "critical",
            "ip": item["ip"],
            "user": item["user"],
            "first": item["ts"],
            "last": item["ts"],
            "count": item["failures_before"],
        })

    return alerts


# 4. New local account detection
def detect_new_account(events):
    alerts = []

    for event in events:
        if event["event"] == "new_user":
            alerts.append({
                "rule": "NEW_LOCAL_ACCOUNT",
                "technique": "T1136.001",
                "severity": "high",
                "ip": None,
                "user": event["user"],
                "first": event["ts"],
                "last": event["ts"],
                "count": 1,
            })

    return alerts


# 5. Web credential-stuffing detection
def detect_credential_stuffing(requests, threshold=10, minutes=10):
    grouped = defaultdict(list)

    for request in requests:
        if (
            request["method"] == "POST"
            and request["path"] == "/api/login"
            and request["status"] == 401
            and request["ip"]
        ):
            grouped[request["ip"]].append(request["ts"])

    alerts = []

    for ip, times in grouped.items():
        if max_in_window(times, minutes) >= threshold:
            alerts.append({
                "rule": "WEB_CREDENTIAL_STUFFING",
                "technique": "T1110.004",
                "severity": "high",
                "ip": ip,
                "user": None,
                "first": min(times),
                "last": max(times),
                "count": len(times),
            })

    return sorted(alerts, key=lambda alert: alert["ip"])


# Find successful logins from selected IP addresses
def stuffing_successes(requests, ips):
    successes = []

    for request in requests:
        if (
            request["method"] == "POST"
            and request["path"] == "/api/login"
            and request["status"] == 200
            and request["ip"] in ips
        ):
            successes.append((
                request["ts"],
                request["ip"]
            ))

    return sorted(successes)


# Check whether a web path contains an attack pattern
def is_attack_path(path):
    decoded_path = unquote(path).lower()

    return any(
        pattern in decoded_path
        for pattern in WEB_PATTERNS
    )


# 6. Web attack-pattern detection
def detect_web_attacks(requests):
    grouped = defaultdict(list)

    for request in requests:
        if request["ip"] and is_attack_path(request["path"]):
            grouped[request["ip"]].append(request["ts"])

    alerts = []

    for ip, times in grouped.items():
        alerts.append({
            "rule": "WEB_ATTACK_PATTERN",
            "technique": "T1190",
            "severity": "high",
            "ip": ip,
            "user": None,
            "first": min(times),
            "last": max(times),
            "count": len(times),
        })

    return sorted(alerts, key=lambda alert: alert["ip"])


# Run all six detection rules
def run_all(auth_events, web_requests):
    alerts = []

    alerts.extend(detect_bruteforce(auth_events))
    alerts.extend(detect_password_spray(auth_events))
    alerts.extend(detect_login_after_bruteforce(auth_events))
    alerts.extend(detect_new_account(auth_events))
    alerts.extend(detect_credential_stuffing(web_requests))
    alerts.extend(detect_web_attacks(web_requests))

    return sorted(
        alerts,
        key=lambda alert: (alert["first"], alert["rule"])
    )


# Load confirmed attacker information
def load_truth(path="data/ground_truth.csv"):
    truth = defaultdict(set)

    with open(path, "r", encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            activity = row["activity"]
            ip = row["ip"]
            truth[activity].add(ip)

    return dict(truth)


# Evaluate detection accuracy
def evaluate(alert_ips, truth_ips):
    alert_ips = set(alert_ips)
    truth_ips = set(truth_ips)

    tp = len(alert_ips & truth_ips)
    fp = len(alert_ips - truth_ips)
    fn = len(truth_ips - alert_ips)

    precision = (
        round(tp / (tp + fp), 2)
        if tp + fp else 0.0
    )

    recall = (
        round(tp / (tp + fn), 2)
        if tp + fn else 0.0
    )

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": precision,
        "recall": recall,
    }


# Compare different brute-force thresholds
def threshold_table(events, truth_ips, thresholds=(3, 5, 10, 20)):
    results = []

    for threshold in thresholds:
        alerts = detect_bruteforce(
            events,
            threshold=threshold
        )

        alert_ips = {
            alert["ip"] for alert in alerts
        }

        results.append({
            "threshold": threshold,
            **evaluate(alert_ips, truth_ips)
        })

    return results


# Save detection alerts to CSV
def write_alerts(alerts, path="out/alerts.csv"):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    columns = [
        "first",
        "last",
        "rule",
        "technique",
        "severity",
        "ip",
        "user",
        "count",
    ]

    with open(path, "w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()

        for alert in alerts:
            row = alert.copy()

            for key in ("first", "last"):
                if row[key] is not None:
                    row[key] = row[key].strftime(
                        "%Y-%m-%d %H:%M:%S"
                    )

            for key in ("ip", "user"):
                if row[key] is None:
                    row[key] = "-"

            writer.writerow(row)

    return path

def main(argv=None):
    auth_events = load_auth()
    web_requests = load_access()

    alerts = run_all(auth_events, web_requests)

    print(f"Alerts: {len(alerts)}")

    for rule_name, (technique, severity) in RULES.items():
        rule_alerts = [
            alert for alert in alerts
            if alert["rule"] == rule_name
        ]

        count = len(rule_alerts)

        if rule_name in ("LOGIN_AFTER_BRUTE_FORCE", "NEW_LOCAL_ACCOUNT"):
            values = sorted({
                alert["user"] for alert in rule_alerts
                if alert["user"]
            })
        else:
            values = sorted({
                alert["ip"] for alert in rule_alerts
                if alert["ip"]
            })

        line = f"  {rule_name} ({technique}): {count}"

        if count in (1, 2) and values:
            line += " - " + ", ".join(values)

        print(line)

    # Brute-force threshold evaluation
    truth = load_truth()
    brute_truth = truth.get("brute_force", set())

    print("Brute-force threshold (5 min): TP FP FN precision recall")

    for row in threshold_table(auth_events, brute_truth):
        print(
            f"  {row['threshold']:>2}: "
            f"{row['tp']} {row['fp']} {row['fn']} "
            f"{row['precision']:.2f} {row['recall']:.2f}"
        )

    # Credential-stuffing evaluation
    stuffing_alerts = detect_credential_stuffing(web_requests)

    stuffing_ips = {
        alert["ip"] for alert in stuffing_alerts
        if alert["ip"]
    }

    stuffing_truth = truth.get("credential_stuffing", set())
    stuffing_result = evaluate(stuffing_ips, stuffing_truth)

    successful_logins = stuffing_successes(web_requests, stuffing_ips)
    successful_ips = sorted({
        ip for timestamp, ip in successful_logins
    })

    print(
        f"Credential stuffing: {len(stuffing_ips)} IPs "
        f"(precision {stuffing_result['precision']:.2f}, "
        f"recall {stuffing_result['recall']:.2f}), "
        f"{len(successful_logins)} logins succeeded: "
        f"{', '.join(successful_ips)}"
    )

    write_alerts(alerts)

    print("Saved out/alerts.csv")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
