#!/usr/bin/env python3
"""phishing-triage-automation

Parse a suspicious .eml file, extract the useful artifacts (headers, URLs,
attachment hashes), score the message with transparent rules, and optionally
check URLs/domains/IPs against local blocklists.

    python3 phish_triage.py samples/invoice_phish.eml
    python3 phish_triage.py mail.eml --blocklist blocklist.txt --json

Standard library only. Nothing is fetched from the network and attachments are
never opened or executed: they are only hashed.
"""
import argparse
import email
import hashlib
import ipaddress
import json
import re
import sys
from email import policy
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rebrand.ly", "buff.ly"}
RISKY_EXT = {".exe", ".scr", ".js", ".vbs", ".jar", ".bat", ".cmd", ".ps1", ".iso", ".img", ".lnk", ".hta",
             ".docm", ".xlsm", ".pptm", ".html", ".htm", ".one", ".msi"}
URGENCY = re.compile(r"(urgent|immediately|within 24 hours|account (will be )?(suspended|locked|closed)|verify your|"
                     r"confirm your (password|account)|unusual (sign|log)[- ]?in|payment (failed|declined)|final notice)", re.I)


class LinkParser(HTMLParser):
    """Collect (href, visible text) pairs so we can spot link text that lies."""

    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href, self._text = dict(attrs).get("href"), []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def host_of(url):
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def get_bodies(msg):
    text, html = [], []
    for part in msg.walk():
        if part.is_multipart() or part.get_filename():
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except (LookupError, UnicodeDecodeError):
            continue
        if ctype == "text/plain":
            text.append(content)
        elif ctype == "text/html":
            html.append(content)
    return "\n".join(text), "\n".join(html)


def get_attachments(msg):
    out = []
    for part in msg.walk():
        name = part.get_filename()
        if not name:
            continue
        data = part.get_payload(decode=True) or b""
        out.append({
            "filename": name,
            "content_type": part.get_content_type(),
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "md5": hashlib.md5(data).hexdigest(),
        })
    return out


def auth_results(msg):
    """Pull spf/dkim/dmarc verdicts out of Authentication-Results headers."""
    res = {}
    for hdr in msg.get_all("Authentication-Results", []):
        for mech in ("spf", "dkim", "dmarc"):
            m = re.search(rf"\b{mech}=(\w+)", str(hdr), re.I)
            if m:
                res.setdefault(mech, m.group(1).lower())
    return res


def received_ips(msg):
    ips = []
    for hdr in msg.get_all("Received", []):
        for cand in re.findall(r"\[?((?:\d{1,3}\.){3}\d{1,3})\]?", str(hdr)):
            try:
                ip = ipaddress.ip_address(cand)
            except ValueError:
                continue
            if not (ip.is_private or ip.is_loopback):
                ips.append(cand)
    return ips


def analyze(raw_bytes, blocklist=None):
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)
    blocklist = blocklist or set()
    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    reply_to = parseaddr(str(msg.get("Reply-To", "")))[1]
    return_path = parseaddr(str(msg.get("Return-Path", "")))[1]
    from_dom = from_addr.split("@")[-1].lower() if "@" in from_addr else ""

    text, html = get_bodies(msg)
    parser = LinkParser()
    if html:
        parser.feed(html)
    urls = sorted(set(URL_RE.findall(text)) | set(URL_RE.findall(html)) | {h for h, _ in parser.links if h and h.lower().startswith("http")})
    attachments = get_attachments(msg)
    auth = auth_results(msg)

    findings = []  # (points, description)

    def add(points, desc):
        findings.append((points, desc))

    for mech in ("spf", "dkim", "dmarc"):
        if auth.get(mech) in ("fail", "softfail", "none", "permerror"):
            add(15 if mech == "dmarc" else 10, f"{mech.upper()} result: {auth[mech]}")
    if not auth:
        add(5, "No Authentication-Results header to verify SPF/DKIM/DMARC")
    if reply_to and from_dom and reply_to.split("@")[-1].lower() != from_dom:
        add(15, f"Reply-To domain ({reply_to.split('@')[-1]}) differs from From domain ({from_dom})")
    if return_path and from_dom and return_path.split("@")[-1].lower() != from_dom:
        add(10, f"Return-Path domain ({return_path.split('@')[-1]}) differs from From domain")
    if from_name and "@" in from_name and from_name.split("@")[-1].lower() != from_dom:
        add(15, "Display name contains an email address that does not match the sender")
    if URGENCY.search(str(msg.get("Subject", "")) + " " + text + " " + re.sub(r"<[^>]+>", " ", html)):
        add(10, "Urgency or account-threat wording")

    for href, label in parser.links:
        lh = host_of(label) if label.lower().startswith("http") else ""
        if lh and host_of(href) and lh != host_of(href):
            add(25, f"Link text shows {lh} but goes to {host_of(href)}")
    for url in urls:
        h = host_of(url)
        if is_ip(h):
            add(20, f"URL uses a raw IP address: {url}")
        if h in SHORTENERS:
            add(10, f"URL shortener: {h}")
        if h.startswith("xn--") or ".xn--" in h:
            add(15, f"Punycode domain (possible lookalike): {h}")
        if h and (h in blocklist or url in blocklist):
            add(40, f"URL host in blocklist: {h}")
    for att in attachments:
        ext = "." + att["filename"].rsplit(".", 1)[-1].lower() if "." in att["filename"] else ""
        if ext in RISKY_EXT:
            add(25, f"Risky attachment type: {att['filename']}")
        if att["filename"].lower().count(".") >= 2 and ext in RISKY_EXT:
            add(15, f"Double extension: {att['filename']}")
        if att["sha256"] in blocklist or att["md5"] in blocklist:
            add(50, f"Attachment hash in blocklist: {att['filename']}")
    for ip in received_ips(msg):
        if ip in blocklist:
            add(30, f"Sending IP in blocklist: {ip}")

    score = min(100, sum(p for p, _ in findings))
    verdict = "likely phishing" if score >= 60 else "suspicious" if score >= 30 else "low risk"
    return {
        "subject": str(msg.get("Subject", "")),
        "from": f"{from_name} <{from_addr}>".strip(),
        "reply_to": reply_to,
        "return_path": return_path,
        "date": str(msg.get("Date", "")),
        "authentication": auth,
        "sender_ips": received_ips(msg),
        "urls": urls,
        "attachments": attachments,
        "findings": [{"points": p, "reason": d} for p, d in findings],
        "score": score,
        "verdict": verdict,
    }


def load_blocklist(path):
    if not path:
        return set()
    with open(path, encoding="utf-8") as fh:
        return {ln.strip().lower() for ln in fh if ln.strip() and not ln.startswith("#")}


def render(r):
    lines = [
        f"Subject : {r['subject']}",
        f"From    : {r['from']}",
        f"Reply-To: {r['reply_to'] or '-'}",
        f"Auth    : {r['authentication'] or 'none found'}",
        f"Verdict : {r['verdict'].upper()}  (score {r['score']}/100)",
        "",
        "Findings:",
    ]
    lines += [f"  +{f['points']:<3} {f['reason']}" for f in r["findings"]] or ["  none"]
    if r["urls"]:
        lines += ["", "URLs:"] + [f"  {u}" for u in r["urls"]]
    if r["attachments"]:
        lines += ["", "Attachments:"] + [f"  {a['filename']} ({a['size']} B) sha256={a['sha256']}" for a in r["attachments"]]
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description="Triage a suspicious .eml file.")
    p.add_argument("eml")
    p.add_argument("--blocklist", help="file of known-bad hosts, URLs, IPs or hashes, one per line")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    with open(args.eml, "rb") as fh:
        result = analyze(fh.read(), load_blocklist(args.blocklist))
    print(json.dumps(result, indent=2) if args.json else render(result))
    return 1 if result["score"] >= 60 else 0


if __name__ == "__main__":
    sys.exit(main())
