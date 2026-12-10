import csv
import sys
from pathlib import Path

import sec_utils


REQUIRED_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC_WEIGHTS = {"L": 0.77, "H": 0.44}
UI_WEIGHTS = {"N": 0.85, "R": 0.62}
CIA_WEIGHTS = {"H": 0.56, "L": 0.22, "N": 0.0}

PR_WEIGHTS = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.50}
}


def parse_vector(vector):
    if not isinstance(vector, str) or not vector.startswith("CVSS:3.1/"):
        raise ValueError("Vector must start with CVSS:3.1/")

    parts = vector.split("/")[1:]
    result = {}

    for part in parts:
        if ":" not in part:
            raise ValueError("Invalid CVSS metric")

        key, value = part.split(":", 1)

        if key in result:
            raise ValueError(f"Duplicate metric: {key}")

        result[key] = value

    if set(result) != set(REQUIRED_METRICS):
        raise ValueError("CVSS vector must contain all 8 required metrics")

    allowed = {
        "AV": AV_WEIGHTS,
        "AC": AC_WEIGHTS,
        "PR": PR_WEIGHTS["U"],
        "UI": UI_WEIGHTS,
        "S": {"U": 1, "C": 1},
        "C": CIA_WEIGHTS,
        "I": CIA_WEIGHTS,
        "A": CIA_WEIGHTS
    }

    for key, value in result.items():
        if key not in allowed or value not in allowed[key]:
            raise ValueError(f"Invalid value for {key}: {value}")

    return result


def cvss31_base_score(vector):
    metrics = parse_vector(vector)

    av = AV_WEIGHTS[metrics["AV"]]
    ac = AC_WEIGHTS[metrics["AC"]]
    ui = UI_WEIGHTS[metrics["UI"]]

    pr = PR_WEIGHTS[metrics["S"]][metrics["PR"]]

    c = CIA_WEIGHTS[metrics["C"]]
    i = CIA_WEIGHTS[metrics["I"]]
    a = CIA_WEIGHTS[metrics["A"]]

    iss = 1 - ((1 - c) * (1 - i) * (1 - a))

    if metrics["S"] == "U":
        impact = 6.42 * iss
    else:
        impact = (
            7.52 * (iss - 0.029)
            - 3.25 * ((iss - 0.02) ** 15)
        )

    if impact <= 0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui

    if metrics["S"] == "U":
        score = min(impact + exploitability, 10)
    else:
        score = min(1.08 * (impact + exploitability), 10)

    return sec_utils.roundup(score)


def parse_sshd_config(text):
    settings = {}

    for line in text.splitlines():
        line = line.strip()

        if not line or line.startswith("#"):
            continue

        parts = line.split(None, 1)

        if len(parts) != 2:
            continue

        key, value = parts

        key = key.lower()

        if key not in settings:
            settings[key] = value.strip()

    return settings


def nginx_directives(text):
    results = []

    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()

        if not line.endswith(";"):
            continue

        line = line[:-1].strip()

        parts = line.split(None, 1)

        if len(parts) == 2:
            results.append((parts[0].lower(), parts[1].strip()))

    return results


def make_finding(
    finding_id,
    asset,
    setting,
    found,
    recommended,
    vector
):
    score = cvss31_base_score("CVSS:3.1/" + vector)

    return {
        "id": finding_id,
        "asset": asset,
        "setting": setting,
        "found": found,
        "recommended": recommended,
        "vector": "CVSS:3.1/" + vector,
        "score": score,
        "severity": sec_utils.cvss_severity(score)
    }


def audit_sshd(text):
    config = parse_sshd_config(text)
    findings = []

    checks = [
        (
            "SSH-1",
            "permitrootlogin",
            "prohibit-password",
            "no",
            "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
            lambda value: value.lower() not in ("no", "prohibit-password")
        ),
        (
            "SSH-2",
            "passwordauthentication",
            "yes",
            "no (keys only)",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            lambda value: value.lower() != "no"
        ),
        (
            "SSH-3",
            "maxauthtries",
            "6",
            "4 or less",
            "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
            lambda value: int(value) > 4
        ),
        (
            "SSH-4",
            "permitemptypasswords",
            "no",
            "no",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            lambda value: value.lower() != "no"
        ),
        (
            "SSH-5",
            "x11forwarding",
            "no",
            "no",
            "AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
            lambda value: value.lower() != "no"
        ),
        (
            "SSH-6",
            "allowusers",
            "(not set)",
            "AllowUsers with the named admin accounts",
            "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
            lambda value: value == "(not set)"
        )
    ]

    for (
        finding_id,
        setting,
        default,
        recommended,
        vector,
        is_weak
    ) in checks:

        value = config.get(setting)

        if value is None:
            found = "(not set)"
            effective = default
        else:
            found = value
            effective = value

        try:
            weak = is_weak(effective)
        except (ValueError, TypeError):
            weak = True

        if weak:
            findings.append(
                make_finding(
                    finding_id,
                    "sshd",
                    setting,
                    found,
                    recommended,
                    vector
                )
            )

    return findings


def audit_nginx(text):
    directives = nginx_directives(text)
    findings = []

    def values(name):
        return [
            value for directive, value in directives
            if directive == name
        ]

    # WEB-1: Directory listing
    autoindex = values("autoindex")

    if any(value.lower() == "on" for value in autoindex):
        findings.append(
            make_finding(
                "WEB-1",
                "nginx",
                "autoindex",
                "on",
                "off (never list folders)",
                "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
            )
        )

    # WEB-2: Server version disclosure
    server_tokens = values("server_tokens")

    if not server_tokens or server_tokens[0].lower() != "off":
        found = server_tokens[0] if server_tokens else "(not set = on)"

        findings.append(
            make_finding(
                "WEB-2",
                "nginx",
                "server_tokens",
                found,
                "off",
                "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
            )
        )

    # WEB-3: Login rate limiting
    if not values("limit_req"):
        findings.append(
            make_finding(
                "WEB-3",
                "nginx",
                "limit_req",
                "(not set)",
                "limit_req on /api/login",
                "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
            )
        )

    # WEB-4: Weak TLS protocols
    protocols = values("ssl_protocols")

    weak_protocols = []

    for value in protocols:
        weak_protocols.extend(
            protocol
            for protocol in value.split()
            if protocol in ("TLSv1", "TLSv1.1")
        )

    if weak_protocols:
        findings.append(
            make_finding(
                "WEB-4",
                "nginx",
                "ssl_protocols",
                " ".join(weak_protocols),
                "TLSv1.2 TLSv1.3",
                "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
            )
        )

    # WEB-5: HSTS header
    hsts = [
        value for name, value in directives
        if name == "add_header"
        and value.lower().startswith("strict-transport-security")
    ]

    if not hsts:
        findings.append(
            make_finding(
                "WEB-5",
                "nginx",
                "add_header Strict-Transport-Security",
                "(not set)",
                "max-age=31536000",
                "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"
            )
        )

    return findings


def risk_register(sshd_text, nginx_text):
    findings = []

    findings.extend(audit_sshd(sshd_text))
    findings.extend(audit_nginx(nginx_text))

    # APP-1
    findings.append(
        make_finding(
            "APP-1",
            "shop web app",
            "/search?q=",
            "logs show <script> reflected in page (HTTP 200)",
            "Encode output; add a Content-Security-Policy",
            "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
        )
    )

    # APP-2
    findings.append(
        make_finding(
            "APP-2",
            "shop web app",
            "/product?id=",
            "SQL text in id gives HTTP 500",
            "Parameterized SQL queries; validate id as a number",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        )
    )

    findings.sort(
        key=lambda item: (-item["score"], item["id"])
    )

    return findings


def write_register(rows, path="out/risk_register.csv"):
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)

    columns = [
        "id",
        "asset",
        "setting",
        "found",
        "recommended",
        "vector",
        "score",
        "severity"
    ]

    with output.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)

    return str(output)


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]

    sshd_path = Path("config/sshd_config")
    nginx_path = Path("config/nginx.conf")

    sshd_text = sshd_path.read_text(encoding="utf-8")
    nginx_text = nginx_path.read_text(encoding="utf-8")

    findings = risk_register(sshd_text, nginx_text)

    counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    for finding in findings:
        severity = finding["severity"]

        if severity in counts:
            counts[severity] += 1

    print(
        f"Findings: {len(findings)} "
        f"(Critical {counts['Critical']}, "
        f"High {counts['High']}, "
        f"Medium {counts['Medium']}, "
        f"Low {counts['Low']})"
    )

    for finding in findings[:3]:
        print(
            f'  {finding["id"]} '
            f'{finding["setting"]} = '
            f'{finding["found"]}: '
            f'{finding["score"]:.1f} '
            f'{finding["severity"]}'
        )

    output = write_register(findings)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())