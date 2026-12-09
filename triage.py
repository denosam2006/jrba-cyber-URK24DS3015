# AI-assisted (ChatGPT), checked by me.
import ipaddress
from datetime import datetime
import re
import sys
from sec_utils import parse_syslog_ts
# AI-assisted (ChatGPT), checked by me.
def parse_auth_line(line, year=2026):
    line = line.rstrip("\r\n")

    pattern = r"^(\w{3}\s+\d{1,2} \d\d:\d\d:\d\d) (\S+) ([\w-]+)(?:\[(\d+)\])?: (.*)$"

    match = re.match(pattern, line)

    if not match:
        return None

    time_text, host, process, pid, message = match.groups()

    result = {
        "ts": parse_syslog_ts(time_text, year),
        "host": host,
        "process": process,
        "event": None,
        "user": None,
        "ip": None,
        "port": None,
        "method": None,
        "invalid_user": False,
        "command": None
    }

    failed = re.search(
        r"Failed password for (invalid user )?(\S+) from (\S+) port (\d+)",
        message
    )

    accepted = re.search(
        r"Accepted (password|publickey) for (\S+) from (\S+) port (\d+)",
        message
    )

    sudo = re.search(
        r"COMMAND=(.*)$",
        message
    )

    new_user = re.search(
        r"new user: name=(\S+),",
        message
    )

    if failed:
        result["event"] = "failed"
        result["invalid_user"] = bool(failed.group(1))
        result["user"] = failed.group(2)
        result["ip"] = failed.group(3)
        result["port"] = int(failed.group(4))
        result["method"] = "password"

    elif accepted:
        result["event"] = "accepted"
        result["method"] = accepted.group(1)
        result["user"] = accepted.group(2)
        result["ip"] = accepted.group(3)
        result["port"] = int(accepted.group(4))

    elif sudo:
        result["event"] = "sudo"
        result["command"] = sudo.group(1)

        user_match = re.search(r"^(\S+)\s*:", message)
        if user_match:
            result["user"] = user_match.group(1)

    elif new_user:
        result["event"] = "new_user"
        result["user"] = new_user.group(1)

    else:
        return None

    return result


# AI-assisted (ChatGPT), checked by me.
def load_auth(path="data/auth.log", year=2026):
    events = []

    with open(path, "r", encoding="utf-8") as file:
        for line in file:
            event = parse_auth_line(line, year)

            if event is not None:
                events.append(event)

    return events
    # AI-assisted (ChatGPT), checked by me.
def parse_access_line(line):
    line = line.rstrip("\r\n")

    pattern = (
        r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" '
        r'(\d{3}) (\d+|-) "([^"]*)" "([^"]*)"$'
    )

    match = re.match(pattern, line)

    if not match:
        return None

    ip, time_text, method, path, status, size, referrer, agent = match.groups()

    try:
        timestamp = datetime.strptime(
            time_text.split()[0],
            "%d/%b/%Y:%H:%M:%S"
        )
    except ValueError:
        return None

    return {
        "ts": timestamp,
        "ip": ip,
        "method": method,
        "path": path,
        "status": int(status),
        "size": 0 if size == "-" else int(size),
        "referrer": referrer,
        "agent": agent
    }


# AI-assisted (ChatGPT), checked by me.
def load_access(path="data/access.log"):
    requests = []

    with open(path, "r", encoding="utf-8") as file:
        for line in file:
            request = parse_access_line(line)

            if request is not None:
                requests.append(request)

    return requests
    # AI-assisted (ChatGPT), checked by me.
def auth_summary(events):
    failed_events = [
        event for event in events
        if event["event"] == "failed"
    ]

    accepted_events = [
        event for event in events
        if event["event"] == "accepted"
    ]

    invalid_user_events = [
        event for event in failed_events
        if event["invalid_user"]
    ]

    ip_counts = {}

    for event in failed_events:
        ip = event["ip"]

        if ip:
            ip_counts[ip] = ip_counts.get(ip, 0) + 1

    top_failed_ips = sorted(
        ip_counts.items(),
        key=lambda item: (-item[1], item[0])
    )[:5]

    return {
        "failed": len(failed_events),
        "accepted": len(accepted_events),
        "invalid_user": len(invalid_user_events),
        "failed_ips": len(ip_counts),
        "top_failed_ips": top_failed_ips
    }
    # AI-assisted (ChatGPT), checked by me.
def compromised_logins(events, min_failures=5):
    failures = {}
    compromised = []

    for event in sorted(events, key=lambda item: item["ts"]):
        ip = event["ip"]

        if not ip:
            continue

        if ipaddress.ip_address(ip) in ipaddress.ip_network("10.20.0.0/16"):
            continue

        if event["event"] == "failed":
            failures[ip] = failures.get(ip, 0) + 1

        elif (
            event["event"] == "accepted"
            and event["method"] == "password"
            and failures.get(ip, 0) >= min_failures
        ):
            compromised.append({
                "ts": event["ts"],
                "ip": ip,
                "user": event["user"],
                "failures_before": failures[ip]
            })

    return compromised
    # AI-assisted (ChatGPT), checked by me.
def web_summary(requests):
    ip_counts = {}
    status_counts = {}

    for request in requests:
        ip = request["ip"]
        status = request["status"]

        ip_counts[ip] = ip_counts.get(ip, 0) + 1
        status_counts[status] = status_counts.get(status, 0) + 1

    client_errors = sum(
        count for status, count in status_counts.items()
        if 400 <= status <= 499
    )

    server_errors = sum(
        count for status, count in status_counts.items()
        if status >= 500
    )

    not_found_ips = {}

    for request in requests:
        if request["status"] == 404:
            ip = request["ip"]
            not_found_ips[ip] = not_found_ips.get(ip, 0) + 1

    top_404_ips = sorted(
        not_found_ips.items(),
        key=lambda item: (-item[1], item[0])
    )[:3]

    return {
        "requests": len(requests),
        "unique_ips": len(ip_counts),
        "status_counts": dict(sorted(status_counts.items())),
        "client_errors": client_errors,
        "server_errors": server_errors,
        "top_404_ips": top_404_ips
    }
    # AI-assisted (ChatGPT), checked by me.
def incident_timeline(auth_events, web_requests, ips):
    rows = []

    for event in auth_events:
        if event["ip"] in ips or event["event"] in ("sudo", "new_user"):
            rows.append({
                "time": event["ts"],
                "source": "auth",
                "ip": event["ip"] or "-",
                "activity": event["event"],
                "detail": event["command"] if event["event"] == "sudo" else event["user"]
            })

    for request in web_requests:
        if request["ip"] in ips:
            rows.append({
                "time": request["ts"],
                "source": "web",
                "ip": request["ip"],
                "activity": f'{request["method"]} {request["status"]}',
                "detail": request["path"]
            })

    # Sort by time, placing authentication events before web events.
    rows.sort(
        key=lambda row: (
            row["time"],
            0 if row["source"] == "auth" else 1
        )
    )

    grouped = []

    for row in rows:
        if (
            grouped
            and grouped[-1]["source"] == row["source"]
            and grouped[-1]["ip"] == row["ip"]
            and grouped[-1]["activity"] == row["activity"]
        ):
            grouped[-1]["last"] = row["time"]
            grouped[-1]["count"] += 1
        else:
            grouped.append({
                "first": row["time"],
                "last": row["time"],
                "source": row["source"],
                "ip": row["ip"],
                "activity": row["activity"],
                "count": 1,
                "detail": row["detail"]
            })

    return grouped
    # AI-assisted (ChatGPT), checked by me.
import csv
import os


def write_timeline(rows, path="out/timeline.csv"):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    columns = [
        "first",
        "last",
        "source",
        "ip",
        "activity",
        "count",
        "detail"
    ]

    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()

        for row in rows:
            formatted_row = row.copy()

            formatted_row["first"] = row["first"].strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            formatted_row["last"] = row["last"].strftime(
                "%Y-%m-%d %H:%M:%S"
            )

            writer.writerow(formatted_row)

    return path
    # AI-assisted (ChatGPT), checked by me.
def main(argv=None):
    auth_events = load_auth()
    web_requests = load_access()

    auth = auth_summary(auth_events)
    web = web_summary(web_requests)

    compromised = compromised_logins(auth_events)

    print(
        f"Auth events: {len(auth_events)} "
        f"(failed {auth['failed']}, accepted {auth['accepted']}, "
        f"invalid-user tries {auth['invalid_user']})"
    )

    top_ips = auth["top_failed_ips"][:3]

    print(
        "Top failed IPs: " +
        ", ".join(f"{ip} ({count})" for ip, count in top_ips)
    )

    for item in compromised:
        print(
            f"Compromised: {item['user']} from {item['ip']} "
            f"at {item['ts']:%Y-%m-%d %H:%M:%S} "
            f"(after {item['failures_before']} failures)"
        )

    print(
        f"Web requests: {web['requests']} from {web['unique_ips']} IPs; "
        f"4xx {web['client_errors']}, 5xx {web['server_errors']}"
    )

    if web["top_404_ips"]:
        ip, count = web["top_404_ips"][0]
        print(f"Top 404 IP: {ip} ({count})")

    ips = ["203.0.113.45", "203.0.113.77"]

    timeline = incident_timeline(auth_events, web_requests, ips)
    path = write_timeline(timeline)

    print(f"Timeline: {len(timeline)} rows saved to {path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())