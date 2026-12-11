import pytest

import detections
import phishing
import sec_utils
import triage
import vulnreview


@pytest.fixture(scope="module")
def auth():
    return triage.load_auth()


def test_auth_log_has_failed_logins(auth):
    assert sum(e["event"] == "failed" for e in auth) == 162


def test_defang_every_dot():
    assert sec_utils.defang("http://a.b.example/x") == "hxxp://a[.]b[.]example/x"


def test_cvss_known_vector():
    assert vulnreview.cvss31_base_score(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    ) == 9.8


def test_lookalike_domain():
    assert phishing.is_lookalike("sembaruthl.example") is True


# Bug 1: parse_syslog_ts must handle a one-digit day.
def test_private_ip_ranges():
    assert sec_utils.is_private_ip("10.20.0.31") is True
    assert sec_utils.is_private_ip("172.31.5.1") is True
    assert sec_utils.is_private_ip("192.168.1.10") is True
    assert sec_utils.is_private_ip("100.64.0.1") is False
    assert sec_utils.is_private_ip("203.0.113.45") is False


def test_shannon_entropy_uses_bits():
    assert sec_utils.shannon_entropy("aaaa") == 0.0
    assert sec_utils.shannon_entropy("ab") == 1.0
    assert sec_utils.shannon_entropy("abcd") == 2.0


def test_cvss_roundup():
    assert sec_utils.roundup(4.02) == 4.1
    assert sec_utils.roundup(4.0) == 4.0
    assert sec_utils.roundup(7.51) == 7.6
    assert sec_utils.roundup(4.000000001) == 4.0


def test_cvss_severity_boundaries():
    assert sec_utils.cvss_severity(0.0) == "None"
    assert sec_utils.cvss_severity(3.9) == "Low"
    assert sec_utils.cvss_severity(4.0) == "Medium"
    assert sec_utils.cvss_severity(6.9) == "Medium"
    assert sec_utils.cvss_severity(7.0) == "High"
    assert sec_utils.cvss_severity(8.9) == "High"
    assert sec_utils.cvss_severity(9.0) == "Critical"
    assert sec_utils.cvss_severity(10.0) == "Critical"


def test_parse_syslog_padded_day():
    from datetime import datetime

    result = sec_utils.parse_syslog_ts("Nov  8 02:10:03", 2026)

    assert result == datetime(2026, 11, 8, 2, 10, 3)


# Additional tests for Task 4

def test_invalid_cvss_vector():
    with pytest.raises(ValueError):
        vulnreview.parse_vector("INVALID-VECTOR")


def test_max_in_window():
    from datetime import datetime

    times = [
        datetime(2026, 11, 18, 10, 0, 0),
        datetime(2026, 11, 18, 10, 2, 0),
        datetime(2026, 11, 18, 10, 4, 0),
        datetime(2026, 11, 18, 10, 10, 0),
    ]

    assert detections.max_in_window(times, 5) == 3


def test_phishing_verdict():
    assert phishing.verdict(0) == "clean"
    assert phishing.verdict(4) == "suspicious"
    assert phishing.verdict(6) == "phishing"


def test_parse_sshd_config():
    text = """
    PermitRootLogin yes
    PasswordAuthentication no
    """

    result = vulnreview.parse_sshd_config(text)

    assert result["permitrootlogin"] == "yes"
    assert result["passwordauthentication"] == "no"


def test_write_alerts_creates_csv(tmp_path):
    # AI-assisted (ChatGPT), checked by me.
    from datetime import datetime

    alert = {
        "first": datetime(2026, 11, 18, 10, 0, 0),
        "last": datetime(2026, 11, 18, 10, 5, 0),
        "rule": "SSH_BRUTE_FORCE",
        "technique": "T1110.001",
        "severity": "high",
        "ip": "203.0.113.45",
        "user": None,
        "count": 10,
    }

    output = tmp_path / "alerts.csv"

    result = detections.write_alerts([alert], str(output))

    assert output.exists()
    assert "SSH_BRUTE_FORCE" in output.read_text()
    assert result == str(output)

def test_attack_path_detection():
    assert detections.is_attack_path("/.env") is True
    assert detections.is_attack_path("/normal-page") is False