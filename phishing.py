import re
import sys
import csv
from pathlib import Path
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser

import sec_utils


TRUSTED = "sembaruthi.example"
BRAND = "sembaruthi"

URL_PATTERN = re.compile(r"""https?://[^\s"'<>]+""", re.IGNORECASE)

DANGEROUS_EXTENSIONS = (
    ".html", ".htm", ".exe", ".js", ".zip",
    ".iso", ".scr", ".vbs"
)

SUBJECT_KEYWORDS = [
    "urgent", "suspend", "overdue", "immediately",
    "verify", "won", "winner", "prize", "gift",
    "today", "confidential"
]

BODY_KEYWORDS = [
    "bank transfer", "wire transfer", "gift card", "upi"
]


def load_email(path):
    with open(path, "rb") as file:
        return BytesParser(policy=policy.default).parse(file)


def auth_results(msg):
    results = {
        "spf": "none",
        "dkim": "none",
        "dmarc": "none"
    }

    headers = msg.get_all("Authentication-Results", [])

    for header in headers:
        text = str(header).lower()

        for key in results:
            match = re.search(
                rf"\b{key}\s*=\s*([a-z0-9_-]+)",
                text
            )

            if match:
                results[key] = match.group(1)

    return results


def get_domain(address):
    _, parsed_address = parseaddr(str(address))

    if "@" not in parsed_address:
        return None

    return parsed_address.rsplit("@", 1)[1].lower().strip()


def sender_domains(msg):
    return {
        "from": get_domain(msg.get("From", "")),
        "return_path": get_domain(msg.get("Return-Path", "")),
        "reply_to": get_domain(msg.get("Reply-To", ""))
    }


def body_texts(msg):
    results = []

    parts = msg.walk() if msg.is_multipart() else [msg]

    for part in parts:
        if part.get_content_disposition() == "attachment":
            continue

        content_type = part.get_content_type()

        if content_type not in ("text/plain", "text/html"):
            continue

        try:
            content = part.get_content()
        except Exception:
            payload = part.get_payload(decode=True)
            if payload is None:
                continue

            charset = part.get_content_charset() or "utf-8"
            content = payload.decode(charset, errors="replace")

        results.append((content_type, str(content)))

    return results


def extract_urls(msg):
    urls = set()

    for _, text in body_texts(msg):
        for match in URL_PATTERN.findall(text):
            url = match.rstrip(".,)")

            if url:
                urls.add(url)

    return sorted(urls)


class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.current_href = None
        self.current_text = ""

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self.current_href = dict(attrs).get("href")
            self.current_text = ""

    def handle_data(self, data):
        if self.current_href is not None:
            self.current_text += data

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self.current_href is not None:
            self.links.append(
                (self.current_text.strip(), self.current_href)
            )

            self.current_href = None
            self.current_text = ""


def link_mismatches(msg):
    mismatches = []

    for content_type, text in body_texts(msg):
        if content_type != "text/html":
            continue

        parser = LinkParser()
        parser.feed(text)

        for visible_text, href in parser.links:
            if not visible_text.lower().startswith("http"):
                continue

            visible_domain = sec_utils.url_domain(visible_text)
            actual_domain = sec_utils.url_domain(href)

            if visible_domain and actual_domain:
                if visible_domain.lower() != actual_domain.lower():
                    mismatches.append((visible_text, href))

    return mismatches


def attachments(msg):
    results = []

    parts = msg.walk() if msg.is_multipart() else [msg]

    for part in parts:
        filename = part.get_filename()

        if not filename:
            continue

        data = part.get_payload(decode=True) or b""

        results.append({
            "filename": filename,
            "size": len(data),
            "sha256": sec_utils.sha256_hex(data)
        })

    return results


def originating_ip(msg):
    received_headers = msg.get_all("Received", [])

    if not received_headers:
        return None

    last_header = str(received_headers[-1])

    match = re.search(
        r"\[((?:\d{1,3}\.){3}\d{1,3})\]",
        last_header
    )

    return match.group(1) if match else None


def registered_domain(domain):
    if not domain:
        return None

    labels = domain.lower().strip(".").split(".")

    if len(labels) < 2:
        return domain.lower()

    return ".".join(labels[-2:])


def is_lookalike(domain):
    if not domain:
        return False

    registered = registered_domain(domain)

    if registered == TRUSTED:
        return False

    first_label = registered.split(".")[0]

    for part in first_label.split("-"):
        if sec_utils.levenshtein(part, BRAND) <= 2:
            return True

    return False


def score_email(msg):
    score = 0
    reasons = []

    auth = auth_results(msg)
    domains = sender_domains(msg)

    # SPF
    if auth["spf"] != "pass":
        score += 2
        reasons.append("SPF did not pass")

    # DKIM
    if auth["dkim"] != "pass":
        score += 1
        reasons.append("DKIM did not pass")

    # DMARC
    if auth["dmarc"] == "fail":
        score += 2
        reasons.append("DMARC failed")

    # Reply-To mismatch
    if domains["reply_to"] and domains["from"]:
        if domains["reply_to"] != domains["from"]:
            score += 2
            reasons.append("Reply-To domain differs from From domain")

    # Return-Path mismatch
    if domains["return_path"] and domains["from"]:
        if domains["return_path"] != domains["from"]:
            score += 1
            reasons.append("Return-Path domain differs from From domain")

    # Look-alike sender
    if is_lookalike(domains["from"]):
        score += 3
        reasons.append("Sender domain is a look-alike")

    # Link mismatch
    if link_mismatches(msg):
        score += 3
        reasons.append("Visible link and actual destination differ")

    urls = extract_urls(msg)

    # Look-alike URL domain
    if any(
        is_lookalike(sec_utils.url_domain(url))
        for url in urls
    ):
        score += 2
        reasons.append("URL uses a look-alike domain")

    # HTTP instead of HTTPS
    if any(url.lower().startswith("http://") for url in urls):
        score += 1
        reasons.append("Email contains an insecure HTTP link")

    # Dangerous attachment
    if any(
        item["filename"].lower().endswith(DANGEROUS_EXTENSIONS)
        for item in attachments(msg)
    ):
        score += 2
        reasons.append("Email contains a risky attachment")

    # Subject keywords
    subject = str(msg.get("Subject", "")).lower()

    if any(word in subject for word in SUBJECT_KEYWORDS):
        score += 1
        reasons.append("Subject contains suspicious keywords")

    # Body keywords
    body = " ".join(text for _, text in body_texts(msg)).lower()

    if any(word in body for word in BODY_KEYWORDS):
        score += 2
        reasons.append("Body requests suspicious payment")

    return score, reasons


def verdict(score):
    if score >= 6:
        return "phishing"

    if score >= 3:
        return "suspicious"

    return "clean"


def analyse(path):
    msg = load_email(path)
    score, reasons = score_email(msg)

    return {
        "file": Path(path).name,
        "from": str(msg.get("From", "")),
        "subject": str(msg.get("Subject", "")),
        "auth": auth_results(msg),
        "score": score,
        "verdict": verdict(score),
        "reasons": reasons
    }


def iocs(path):
    msg = load_email(path)
    source = Path(path).name

    rows = []

    # Originating IP
    ip = originating_ip(msg)

    if ip:
        rows.append(("ip", sec_utils.defang(ip), source))

    domains = set()
    urls = set()

    sender = sender_domains(msg)

    for domain in sender.values():
        if domain and registered_domain(domain) != TRUSTED:
            domains.add(domain.lower())

    for url in extract_urls(msg):
        domain = sec_utils.url_domain(url)

        if domain and registered_domain(domain) != TRUSTED:
            domains.add(domain.lower())
            urls.add(url)

    # Domains in alphabetical order
    for domain in sorted(domains):
        rows.append(("domain", sec_utils.defang(domain), source))

    # URLs in alphabetical order
    for url in sorted(urls):
        rows.append(("url", sec_utils.defang(url), source))

    # Attachment hashes
    for item in attachments(msg):
        rows.append(("sha256", item["sha256"], source))

    return rows


def write_iocs(rows, path="out/iocs.csv"):
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)

    with output.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["type", "value", "source"])
        writer.writerows(rows)

    return str(output)


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]

    email_dir = Path("data/emails")

    files = sorted(email_dir.glob("*.eml"))

    all_iocs = []

    for path in files:
        result = analyse(path)
        auth = result["auth"]

        print(
            f'{result["file"]}: score {result["score"]} -> '
            f'{result["verdict"]} '
            f'(spf={auth["spf"]} '
            f'dkim={auth["dkim"]} '
            f'dmarc={auth["dmarc"]})'
        )

        if result["verdict"] == "phishing":
            all_iocs.extend(iocs(path))

    output = write_iocs(all_iocs)

    print(f"IOCs: {len(all_iocs)} saved to {output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())