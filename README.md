# phishing-triage-automation

A Python script that does the repetitive first pass on a reported phishing email. Give it an `.eml` file and it extracts the artifacts a SOC analyst needs, scores the message with transparent rules, and exits non-zero when the result looks like phishing.

- Standard library only (Python 3.9+).
- Safe by design: it makes **no network requests**, and attachments are only **hashed** (SHA-256 and MD5), never opened or executed.
- Every point in the score has a written reason, so the output can go straight into a ticket.

## What it extracts

- Key headers: From, Reply-To, Return-Path, Subject, Date
- SPF, DKIM and DMARC results from `Authentication-Results`
- Public IPs from `Received` headers
- All URLs from the plain and HTML bodies, plus HTML links whose visible text points somewhere else
- Attachment names, sizes, content types and hashes

## What it scores

| Check | Points |
|-------|--------|
| SPF / DKIM / DMARC fail, softfail or none | 10 / 10 / 15 |
| No authentication results at all | 5 |
| Reply-To domain differs from From domain | 15 |
| Return-Path domain differs from From domain | 10 |
| Display name contains a different email address | 15 |
| Urgency or account-threat wording | 10 |
| Link text shows one domain but the link goes to another | 25 |
| URL with a raw IP address | 20 |
| URL shortener | 10 |
| Punycode (`xn--`) lookalike domain | 15 |
| Risky attachment extension (`.exe`, `.js`, `.iso`, `.docm`, `.html`, ...) | 25 |
| Double extension (`invoice.pdf.exe`) | 15 |
| Host, URL, IP or hash found in your blocklist | 30 to 50 |

Score 60 or more is reported as **likely phishing**, 30 to 59 as **suspicious**, below 30 as **low risk**. The weights are my own starting values, not a standard. Change them to match your environment.

## Usage

```bash
python3 phish_triage.py samples/invoice_phish.eml
python3 phish_triage.py samples/invoice_phish.eml --blocklist samples/blocklist.txt
python3 phish_triage.py mail.eml --json > report.json
python3 -m unittest -v
```

The `samples/` folder has a made-up phishing message (documentation-range IPs and `.example` domains, harmless attachment text) and a benign newsletter for testing.

The blocklist is a plain text file with one host, URL, IP or hash per line. Feed it from the output of `threat-intel-aggregator` or your own list.

## How I would use it in a SOC workflow

1. User reports a message and the mail team exports it as `.eml`.
2. Run the script. If the score is 30 or more, send the extracted URLs, domains and hashes to enrichment (VirusTotal, URLScan, internal TI).
3. Search the mail gateway for other recipients of the same sender, subject or attachment hash.
4. If confirmed, purge the message, block the sender and URL, and reset credentials for anyone who clicked or entered a password.

## Limits

- Rule-based scoring finds common patterns. A well-crafted message from a compromised legitimate account can score low. Treat a low score as "no obvious red flags", not "safe".
- Authentication results depend on your own mail gateway adding the header. If it does not, the header check cannot help.
- HTML emails that load tracking pixels are not fetched or rendered.

MIT licensed.
