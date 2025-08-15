# mailspoofcheck.py

A Python 3 command-line tool to **analyze email headers** for authentication results and alignment, such as **SPF**, **DKIM**, **DMARC**, and related metadata.  
It can also optionally perform **network lookups** (PTR/rDNS, forward-confirmed rDNS, IP geolocation, SPF DNS expansion, and RDAP WHOIS queries) to help determine if the sender infrastructure matches the domain in the email's `From` field.

> **Disclaimer:** This tool does **not** analyze the *contents* of the email (e.g., links, attachments, body text).  
> It only examines **technical sending information** in the headers to help assess authenticity. Passing SPF/DKIM/DMARC checks does **not guarantee** the email is safe. Always verify suspicious emails via trusted channels.

---

## Features

- Parses common authentication headers:
  - `Authentication-Results`
  - `Received-SPF`
  - `DKIM-Signature`
  - `Received` (for tracing sending servers)
- Checks:
  - SPF result and relaxed alignment with the `From` domain
  - DKIM result and relaxed alignment with the `From` domain
  - DMARC result and policy
  - Domain matching between key header fields
- Optional network-based checks:
  - Reverse DNS (PTR) lookup
  - Forward-confirmed rDNS check
  - IP geolocation and ASN info via ipinfo.io
  - SPF record DNS expansion and IP authorization verification
  - RDAP WHOIS lookups for IP ownership
- Works with `.eml` files or piped raw email text

---

## Requirements

- **Python**: 3.6+  
- **No external dependencies** (uses Python standard library only)  
- Optional:
  - `IPINFO_TOKEN` environment variable for extended ipinfo.io results  
    (free tokens available at [https://ipinfo.io/signup](https://ipinfo.io/signup))

---

## Installation

Clone this repository:

```bash
git clone https://github.com/Zacxie/mailspoofchecker.git
cd mailspoofchecker
```
---

## Usage

```bash
python3 mailspoofcheck.py [OPTIONS] <email_file|->

OPTIONS:
    --net         Perform IP rDNS, forward-confirmed rDNS, and ipinfo.io checks
    --spf-dns     Expand the From-domain SPF via DNS-over-HTTPS and verify IP authorization
    --rdap        Perform RDAP WHOIS lookups for candidate IPs (ownership/handle/country)
    --help, -h    Show this help message and exit

EXAMPLES:
    python3 mailspoofcheck.py message.eml
    python3 mailspoofcheck.py --net message.eml
    python3 mailspoofcheck.py --spf-dns --rdap message.eml
    cat message.eml | python3 mailspoofcheck.py --net
```

---

## Example Output

```
================================================================================
EMAIL AUTHENTICITY REPORT
================================================================================
Visible From: "Example Sender" <sender@example.com> (domain: example.com)
...

================================================================================
VERDICT
================================================================================
LIKELY LEGITIMATE
Why: DMARC=pass (strong signal); SPF=pass with relaxed alignment to From domain
```

---

## Notes

- The script is designed for **header analysis only** — it won’t inspect message bodies or attachments.
- SPF/DKIM/DMARC results depend on the headers as received by **your** mail server; forwarded messages may behave differently.
- Always verify suspicious messages manually, even if this tool reports them as “likely legitimate”.
