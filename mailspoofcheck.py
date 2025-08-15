#!/usr/bin/env python3
"""
mailspoofcheck.py — quick email authenticity analyzer (headers-focused)

Usage (see --help for details):
    python mailspoofcheck.py [--net] [--spf-dns] [--rdap] <email_file|->

Notes:
    • Without flags, no network calls are made.
    • Works with Python 3.6+ (no external packages).
"""

import sys, re, os, json, socket, ipaddress
from email import policy
from email.parser import BytesParser
from typing import Optional, List, Dict, Any, Tuple
from urllib.request import urlopen, Request
from urllib.parse import urlencode

ANSI = {
    "green": "\033[92m",
    "yellow": "\033[93m",
    "red": "\033[91m",
    "blue": "\033[94m",
    "bold": "\033[1m",
    "reset": "\033[0m",
}


def color(txt, c):
    return "{}{}{}".format(ANSI.get(c, ""), txt, ANSI["reset"])


CLOUDFLARE_DOH = "https://cloudflare-dns.com/dns-query"


# ---------------------------- basic helpers -----------------------------
def read_input_bytes(path_or_stdin: Optional[str]) -> bytes:
    if path_or_stdin and path_or_stdin != "-":
        with open(path_or_stdin, "rb") as f:
            return f.read()
    else:
        return sys.stdin.buffer.read()


def get_domain(addr: Optional[str]) -> Optional[str]:
    if not addr:
        return None
    m = re.search(r"<([^>]+)>", addr)
    addr = m.group(1) if m else addr
    m = re.search(r"@([A-Za-z0-9._-]+)", addr)
    return m.group(1).lower() if m else None


def relaxed_align(child: Optional[str], parent: Optional[str]) -> bool:
    if not child or not parent:
        return False
    child, parent = child.lower(), parent.lower()
    return child == parent or child.endswith("." + parent)


# ------------------------ DNS-over-HTTPS client -------------------------
def doh(name: str, rrtype: str) -> Dict[str, Any]:
    q = "{}?{}".format(CLOUDFLARE_DOH, urlencode({"name": name, "type": rrtype}))
    req = Request(
        q, headers={"Accept": "application/dns-json", "User-Agent": "mailspoofcheck/1.4"}
    )
    with urlopen(req, timeout=7) as resp:
        return json.loads(resp.read().decode("utf-8", "ignore"))


def txt_records(name: str) -> List[str]:
    """Best-effort TXT fetch (used in non-critical paths)."""
    try:
        data = doh(name, "TXT")
        answers = data.get("Answer", []) or []
        out = []
        for a in answers:
            s = a.get("data", "").strip()
            if s.startswith('"') and s.endswith('"'):
                s = s[1:-1]
            s = s.replace('\\"', '"')  # unescape embedded quotes
            out.append(s)
        return out
    except Exception:
        return []


def fetch_spf_record(name: str) -> Tuple[Optional[str], Optional[int], Optional[str]]:
    """Fetch SPF via DoH with status/error: returns (spf_record_str, dns_status_code, error_str)."""
    try:
        data = doh(name, "TXT")
        status = data.get("Status")
        answers = data.get("Answer", []) or []
        for a in answers:
            s = a.get("data", "").strip()
            if s.startswith('"') and s.endswith('"'):
                s = s[1:-1]
            s = s.replace('\\"', '"')
            if s.lower().startswith("v=spf1"):
                return s, status, None
        return None, status, None  # no SPF found but DNS worked
    except Exception as e:
        return None, None, str(e)


def a_records(name: str) -> List[str]:
    out = []
    try:
        data = doh(name, "A")
        for a in data.get("Answer", []) or []:
            if a.get("type") == 1 and a.get("data"):
                out.append(a["data"])
    except Exception:
        pass
    try:
        data = doh(name, "AAAA")
        for a in data.get("Answer", []) or []:
            if a.get("type") == 28 and a.get("data"):
                out.append(a["data"])
    except Exception:
        pass
    return out


def mx_hosts(name: str) -> List[str]:
    try:
        data = doh(name, "MX")
        hosts = []
        for a in data.get("Answer", []) or []:
            parts = a.get("data", "").split()
            if len(parts) == 2:
                host = parts[1].rstrip(".")
                hosts.append(host)
        return hosts
    except Exception:
        return []


# ----------------------------- SPF parsing ------------------------------
class SPFResult:
    def __init__(self, authorized: bool, trail: List[str]):
        self.authorized = authorized
        self.trail = trail


def parse_spf_record(txts: List[str]) -> Optional[str]:
    for s in txts:
        if s.lower().startswith("v=spf1"):
            return s
    return None


def ip_in_cidr(ip: str, cidr: str) -> bool:
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        return ipaddress.ip_address(ip) in net
    except Exception:
        return False


def spf_permits_ip(
    domain: str, ip: str, depth: int = 0, trail: Optional[List[str]] = None
) -> SPFResult:
    if trail is None:
        trail = []
    if depth > 10:
        trail.append("depth>10 abort")
        return SPFResult(False, trail)

    txts = txt_records(domain)
    record = parse_spf_record(txts)
    if not record:
        trail.append("no SPF at {}".format(domain))
        return SPFResult(False, trail)

    tokens = record.split()
    trail.append("{} -> {}".format(domain, record))
    src_ip = ipaddress.ip_address(ip)

    redirect_domain = None

    for tok in tokens[1:]:  # skip v=spf1
        qual = "+"
        if tok[:1] in ("+", "-", "~", "?"):
            qual, body = tok[:1], tok[1:]
        else:
            body = tok

        if body == "all":
            trail.append("all (qualifier {})".format(qual))
            if qual == "+":
                return SPFResult(True, trail)
            else:
                continue

        if body.startswith("ip4:") or body.startswith("ip6:"):
            _, value = body.split(":", 1)
            cidr = (
                value
                if "/" in value
                else (value + ("/32" if ":" not in value else "/128"))
            )
            if ip_in_cidr(ip, cidr):
                trail.append("{} matches {}".format(body, cidr))
                return SPFResult(qual != "-", trail)
            else:
                continue

        if body.startswith("include:"):
            inc_dom = body.split(":", 1)[1]
            sub = spf_permits_ip(inc_dom, ip, depth + 1, trail + ["include:" + inc_dom])
            if sub.authorized:
                return SPFResult(True, sub.trail)
            else:
                trail = sub.trail

        if body.startswith("a") and (body == "a" or body.startswith("a:")):
            a_dom = body.split(":", 1)[1] if ":" in body else domain
            for addr in a_records(a_dom):
                if str(src_ip) == addr:
                    trail.append("a:{} contains {}".format(a_dom, addr))
                    return SPFResult(qual != "-", trail)

        if body.startswith("mx") and (body == "mx" or body.startswith("mx:")):
            mx_dom = body.split(":", 1)[1] if ":" in body else domain
            for host in mx_hosts(mx_dom):
                for addr in a_records(host):
                    if str(src_ip) == addr:
                        trail.append("mx:{} -> {} has {}".format(mx_dom, host, addr))
                        return SPFResult(qual != "-", trail)

        if body.startswith("redirect="):
            redirect_domain = body.split("=", 1)[1]

    if redirect_domain:
        trail.append("redirect -> {}".format(redirect_domain))
        return spf_permits_ip(redirect_domain, ip, depth + 1, trail)

    return SPFResult(False, trail)


# -------------------------- auth header parsing -------------------------
def parse_auth_results(values: Optional[List[str]]) -> Dict[str, Any]:
    out = {"spf": None, "dkim": [], "dmarc": None, "compauth": None}  # type: Dict[str, Any]
    if not values:
        return out
    for h in values:
        line = " ".join(h.strip().split())
        m = re.search(r"\bspf\s*=\s*([a-z]+)", line, re.I)
        if m:
            spf_res = m.group(1).lower()
            smtp_mailfrom = None
            ip = None
            helo = None
            m2 = re.search(r"smtp\.mailfrom=([^; ]+)", line, re.I)
            if m2:
                smtp_mailfrom = m2.group(1).strip().lower()
            m3 = re.search(r"sender IP is ([0-9a-fA-F:\.]+)", line)
            if m3:
                ip = m3.group(1)
            m4 = re.search(r"\bclient-ip=([0-9a-fA-F:\.]+)", line)
            if m4:
                ip = m4.group(1)
            m5 = re.search(r"\bhelo=([^; ]+)", line, re.I)
            if m5:
                helo = m5.group(1).strip()
            out["spf"] = {
                "result": spf_res,
                "smtp_mailfrom": smtp_mailfrom,
                "ip": ip,
                "helo": helo,
            }

        for piece in re.finditer(
            r"\bdkim\s*=\s*([a-z]+)(?:\s*\(([^)]*)\))?", line, re.I
        ):
            dkim_res = piece.group(1).lower()
            d_domain = None
            selector = None
            m2 = re.search(r"header\.d=([^; ]+)", line, re.I)
            if m2:
                d_domain = m2.group(1).strip().lower()
            m3 = re.search(r"header\.s=([^; ]+)", line, re.I)
            if m3:
                selector = m3.group(1).strip().lower()
            out["dkim"].append({"result": dkim_res, "d": d_domain, "s": selector})

        m = re.search(r"\bdmarc\s*=\s*([a-z]+)", line, re.I)
        if m:
            dmarc_res = m.group(1).lower()
            from_domain = None
            policy = None
            m2 = re.search(r"header\.from=([^; ]+)", line, re.I)
            if m2:
                from_domain = m2.group(1).strip().lower()
            m3 = re.search(r"action=([^; ]+)", line, re.I)
            if m3:
                policy = m3.group(1).strip().lower()
            out["dmarc"] = {
                "result": dmarc_res,
                "from_domain": from_domain,
                "policy": policy,
            }

        m = re.search(r"\bcompauth\s*=\s*([a-z]+)", line, re.I)
        if m:
            comp_res = m.group(1).lower()
            reason = None
            m2 = re.search(r"reason=([0-9A-Za-z_-]+)", line, re.I)
            if m2:
                reason = m2.group(1)
            out["compauth"] = {"result": comp_res, "reason": reason}

    return out


def parse_received_spf(values: Optional[List[str]]) -> Optional[Dict[str, Any]]:
    if not values:
        return None
    line = " ".join(values[0].strip().split())
    m = re.search(r"^\s*([A-Za-z]+)", line)
    result = m.group(1).lower() if m else None
    ip = None
    helo = None
    m2 = re.search(r"client-ip=([0-9a-fA-F:\.]+)", line, re.I)
    if m2:
        ip = m2.group(1)
    m3 = re.search(r"\bhelo=([^; ]+)", line, re.I)
    if m3:
        helo = m3.group(1)
    return {"result": result, "ip": ip, "helo": helo, "raw": line}


def find_earliest_sending_hop(
    received_values: Optional[List[str]],
) -> Optional[Dict[str, Any]]:
    if not received_values:
        return None
    bottom = received_values[-1]
    raw = " ".join(bottom.strip().split())
    frm = None
    by = None
    ip = None
    m = re.search(r"from\s+([^\s\(\)]+)", raw, re.I)
    if m:
        frm = m.group(1)
    m = re.search(r"by\s+([^\s\(\)]+)", raw, re.I)
    if m:
        by = m.group(1)
    m = re.search(r"\(([^\)]*?\b([0-9a-fA-F:\.]+)\b[^\)]*)\)", raw)
    if m:
        ip = m.group(2)
    return {"from": frm, "by": by, "ip": ip, "raw": raw}


def banner(title: str):
    print("\n" + "=" * 80)
    print(title)
    print("=" * 80)


def status_line(label: str, status: str, explanation: str):
    color_map = {
        "pass": "green",
        "fail": "red",
        "none": "yellow",
        "neutral": "yellow",
        "softfail": "yellow",
    }
    c = color_map.get(status.lower(), "blue")
    print("{}: {}".format(label, color(status.upper(), c)))
    print("  → {}\n".format(explanation))


# ---------------------------- network checks ----------------------------
def reverse_dns(ip: str) -> Tuple[Optional[str], Optional[str]]:
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host, None
    except Exception as e:
        return None, str(e)


def forward_confirm(hostname: str, ip: str) -> bool:
    try:
        infos = socket.getaddrinfo(hostname, None)
        addrs = set([ai[4][0] for ai in infos])
        return ip in addrs
    except Exception:
        return False


def ipinfo_lookup(ip: str) -> Dict[str, Any]:
    token = os.environ.get("IPINFO_TOKEN")
    url = "https://ipinfo.io/{}/json".format(ip)
    if token:
        url += "?" + urlencode({"token": token})
    try:
        req = Request(url, headers={"User-Agent": "mailspoofcheck/1.4"})
        with urlopen(req, timeout=6) as resp:
            return json.loads(resp.read().decode("utf-8", "ignore"))
    except Exception as e:
        return {"error": str(e)}


def rdap_lookup_ip(ip: str) -> Dict[str, Any]:
    urls = [
        "https://rdap.arin.net/registry/ip/{}".format(ip),
        "https://rdap.db.ripe.net/ip/{}".format(ip),
        "https://rdap.apnic.net/ip/{}".format(ip),
        "https://rdap.lacnic.net/rdap/ip/{}".format(ip),
        "https://rdap.afrinic.net/rdap/ip/{}".format(ip),
    ]
    for url in urls:
        try:
            req = Request(url, headers={"User-Agent": "mailspoofcheck/1.4"})
            with urlopen(req, timeout=8) as resp:
                return json.loads(resp.read().decode("utf-8", "ignore"))
        except Exception:
            continue
    return {"error": "RDAP lookup failed"}


def domain_like_match(
    hostname: Optional[str], expected: Optional[str]
) -> Optional[bool]:
    if not hostname or not expected:
        return None
    h = hostname.lower().rstrip(".")
    e = expected.lower().rstrip(".")
    return h == e or h.endswith("." + e) or e in h


# ------------------------------ main analyze ----------------------------
def analyze(
    msg_bytes: bytes, net: bool = False, spf_dns: bool = False, rdap_flag: bool = False
):
    msg = BytesParser(policy=policy.default).parsebytes(msg_bytes)
    headers = {k.lower(): msg.get_all(k) for k in msg.keys()}

    def get(name):
        return headers.get(name.lower(), [])

    from_raw = msg.get("From", "")
    from_domain = get_domain(from_raw)
    from_headers = msg.get_all("From") or []
    reply_to = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")
    message_id = msg.get("Message-Id", "") or msg.get("Message-ID", "")

    auth = parse_auth_results(get("Authentication-Results"))
    rspf = parse_received_spf(get("Received-SPF"))
    dkim_sig = msg.get_all("DKIM-Signature") or []
    received_vals = get("Received")
    earliest = find_earliest_sending_hop(received_vals)

    spf_aligned = False
    spf_domain = None
    if auth.get("spf") and auth["spf"].get("smtp_mailfrom"):
        spf_domain = (
            get_domain(auth["spf"]["smtp_mailfrom"]) or auth["spf"]["smtp_mailfrom"]
        )
        spf_aligned = relaxed_align(spf_domain, from_domain)

    dkim_any_pass = (
        any(d.get("result") == "pass" for d in auth.get("dkim", []))
        if auth.get("dkim")
        else False
    )
    dkim_aligned = False
    dkim_d = None
    if auth.get("dkim"):
        d_pass = None
        for d in auth["dkim"]:
            if d.get("result") == "pass" and d.get("d"):
                d_pass = d["d"]
                break
        dkim_d = d_pass or next((d.get("d") for d in auth["dkim"] if d.get("d")), None)
        dkim_aligned = (
            relaxed_align(dkim_d, from_domain) if dkim_d and from_domain else False
        )

    dmarc_res = auth["dmarc"]["result"] if auth.get("dmarc") else "none"

    banner("EMAIL AUTHENTICITY REPORT")
    print(
        "{}Visible From:{} {} (domain: {})".format(
            ANSI["bold"], ANSI["reset"], from_raw, from_domain or color("N/A", "yellow")
        )
    )
    if reply_to:
        print(
            "{}Reply-To:{} {} (domain: {})".format(
                ANSI["bold"], ANSI["reset"], reply_to, get_domain(reply_to) or "N/A"
            )
        )
    if return_path:
        print(
            "{}Return-Path:{} {} (domain: {})".format(
                ANSI["bold"],
                ANSI["reset"],
                return_path,
                get_domain(return_path) or "N/A",
            )
        )
    if message_id:
        mid_dom = get_domain(message_id)
        print(
            "{}Message-Id:{} {} (domain: {})".format(
                ANSI["bold"], ANSI["reset"], message_id, mid_dom or "N/A"
            )
        )

    if earliest:
        banner("SENDING SERVER (earliest 'Received' hop)")
        print("Raw: {}".format(earliest["raw"]))
        print(
            "From host: {} | IP: {} | By: {}".format(
                earliest.get("from") or "N/A",
                earliest.get("ip") or color("N/A", "yellow"),
                earliest.get("by") or "N/A",
            )
        )

    banner("AUTHENTICATION RESULTS")
    if auth.get("spf"):
        expl = "Receiving server evaluated SPF as {}".format(auth["spf"]["result"])
        if auth["spf"].get("ip"):
            expl += "; sender IP seen as {}".format(auth["spf"]["ip"])
        if spf_domain:
            expl += "; envelope from (smtp.mailfrom) domain {}".format(spf_domain)
            if from_domain:
                expl += "; alignment with From domain {}: {} (relaxed)".format(
                    from_domain, "aligned" if spf_aligned else "not aligned"
                )
        status_line("SPF", auth["spf"]["result"], expl)
    elif rspf:
        status_line(
            "SPF (from Received-SPF)",
            rspf["result"],
            "Parsed Received-SPF line; client IP {}, helo {}".format(
                rspf.get("ip") or "N/A", rspf.get("helo") or "N/A"
            ),
        )
    else:
        status_line(
            "SPF",
            "none",
            "No Authentication-Results SPF outcome found and no Received-SPF header present.",
        )

    if auth.get("dkim"):
        res = "pass" if dkim_any_pass else (auth["dkim"][0].get("result") or "none")
        domains = [d.get("d") for d in auth["dkim"] if d.get("d")]
        doms = ", ".join(sorted(set(domains))) if domains else "N/A"
        expl = "DKIM signatures observed for domains: {}".format(doms)
        if dkim_any_pass:
            expl += "; at least one signature PASSED"
        if from_domain and dkim_d:
            expl += "; best d={}; alignment with From={}: {}".format(
                dkim_d, from_domain, "aligned" if dkim_aligned else "not aligned"
            )
        status_line("DKIM", res, expl)
    else:
        if dkim_sig:
            status_line(
                "DKIM",
                "neutral",
                "DKIM-Signature header present, but no Authentication-Results indicating pass/fail.",
            )
        else:
            status_line("DKIM", "none", "No DKIM-Signature header found.")

    if auth.get("dmarc"):
        expl = "DMARC evaluated as {}".format(auth["dmarc"]["result"])
        if auth["dmarc"].get("from_domain"):
            expl += "; header.from domain {}".format(auth["dmarc"]["from_domain"])
        if auth["dmarc"].get("policy"):
            expl += "; receiver action/policy noted as {}".format(
                auth["dmarc"]["policy"]
            )
        status_line("DMARC", auth["dmarc"]["result"], expl)
    else:
        status_line("DMARC", "none", "No DMARC result found in Authentication-Results.")

    banner("DOMAIN MATCHING")

    def pm(label, lhs, rhs):
        exact = lhs is not None and rhs is not None and lhs.lower() == rhs.lower()
        relaxed = relaxed_align(lhs, rhs) if lhs and rhs else False
        print("{}:".format(label))
        print("  Left:  {}".format(lhs or "N/A"))
        print("  Right: {}".format(rhs or "N/A"))
        print(
            "  Exact: {} | Relaxed: {}".format(
                "YES" if exact else "NO", "YES" if relaxed else "NO"
            )
        )

    pm("SPF mailfrom vs From", spf_domain, from_domain)
    pm("DKIM d= vs From", dkim_d, from_domain)

    # -------------------------- Network checks ---------------------------
    ip_targets = []
    if earliest and earliest.get("ip"):
        ip_targets.append(("Earliest hop", earliest.get("ip"), earliest.get("from")))
    if auth.get("spf") and auth["spf"].get("ip"):
        ip_targets.append(("SPF client-ip", auth["spf"]["ip"], auth["spf"].get("helo")))
    if rspf and rspf.get("ip"):
        ip_targets.append(("Received-SPF client-ip", rspf["ip"], rspf.get("helo")))

    if net:
        banner("IP VERIFICATION (network lookups)")
        seen = set()
        for label, ip, expected_host in ip_targets:
            if not ip or ip in seen:
                continue
            seen.add(ip)
            print(
                "\n{} {}".format(ANSI["bold"], label)
                + "{} IP: {}".format(ANSI["reset"], ip)
            )
            rdns, err = reverse_dns(ip)
            if rdns:
                fcrdns = forward_confirm(rdns, ip)
                print(
                    "  rDNS (PTR): {}{}".format(
                        rdns, " [FCrDNS OK]" if fcrdns else " [FCrDNS FAIL]"
                    )
                )
            else:
                print("  rDNS (PTR): <none> ({})".format(err or "no PTR"))
            info = ipinfo_lookup(ip)
            if "error" in info:
                print("  ipinfo.io: error: {}".format(info["error"]))
            else:
                org = info.get("org") or "N/A"
                host_guess = info.get("hostname") or "N/A"
                asn = (
                    info.get("asn", {}).get("asn")
                    if isinstance(info.get("asn"), dict)
                    else None
                )
                print(
                    "  ipinfo: org='{}' hostname='{}'{}".format(
                        org, host_guess, " asn=" + asn if asn else ""
                    )
                )
            match = (
                domain_like_match(rdns or info.get("hostname"), expected_host)
                if expected_host
                else None
            )
            if match is None:
                print("  Hostname match vs 'from/helo': {}".format(color("N/A", "yellow")))
            else:
                print(
                    "  Hostname match vs 'from/helo': {}".format(
                        color("LIKELY", "green") if match else color("UNLIKELY", "red")
                    )
                )

    # --------------------- SPF AUTHORIZATION (DNS) -----------------------
    earliest_spf_checked = False
    earliest_spf_authorized = None  # will be True/False once checked
    from_spf_missing = False
    from_spf_dns_error = None

    if spf_dns and from_domain:
        banner("SPF AUTHORIZATION (DNS)")
        # Check whether From domain even publishes SPF; record DNS status/error for verdict notes
        spf_record_str, spf_dns_status, spf_dns_err = fetch_spf_record(from_domain)
        if spf_dns_err:
            from_spf_dns_error = spf_dns_err
            print(color(f"SPF TXT lookup error for {from_domain}: {spf_dns_err}", "red"))
        elif not spf_record_str:
            from_spf_missing = True
            status_note = f"(DNS Status={spf_dns_status})" if spf_dns_status is not None else ""
            print(color(f"No SPF record published by {from_domain} {status_note}".strip(), "yellow"))
        else:
            print(f"{from_domain} SPF: {spf_record_str}")

        spf_check_ips = []
        for label, ip, _ in ip_targets:
            if ip:
                spf_check_ips.append((label, ip))
        if not spf_check_ips:
            print("No candidate IPs found to test against SPF.")
        else:
            for label, ip in spf_check_ips:
                res = spf_permits_ip(from_domain, ip)
                if label == "Earliest hop":
                    earliest_spf_checked = True
                    earliest_spf_authorized = bool(res.authorized)
                print(
                    "\n{} IP {}: {}".format(
                        label, ip, color("AUTHORIZED", "green") if res.authorized else color("NOT authorized", "red")
                    )
                )
                for step in res.trail:
                    print("  - {}".format(step))

    # ------------------------------ Verdict -------------------------------
    banner("VERDICT")

    positive = []
    good = False

    # Positive signals
    if auth.get("dmarc") and auth["dmarc"].get("result") == "pass":
        good = True
        positive.append("DMARC=pass (strong signal)")
    if dkim_any_pass and dkim_aligned:
        good = True
        positive.append("DKIM=pass with relaxed alignment to From domain")
    if auth.get("spf") and auth["spf"].get("result") == "pass" and spf_aligned:
        good = True
        positive.append("SPF=pass with relaxed alignment to From domain")
    if auth.get("compauth") and auth["compauth"].get("result") == "pass":
        positive.append("Microsoft compauth=pass")

    # Negative signals
    negative = []

    # (1) From domain missing or malformed
    if not from_domain:
        negative.append("From domain missing or malformed")
    # (4) Multiple From headers present
    if len(from_headers) > 1:
        negative.append("Multiple From headers present")
    # (3) Missing Received chain / earliest IP
    if not received_vals:
        negative.append("No Received headers found (cannot assess sending path)")
    elif earliest and not earliest.get("ip"):
        negative.append("Earliest hop missing IP (cannot verify sender against SPF)")

    # (2) SPF-DNS requested but From-domain SPF cannot be evaluated
    if spf_dns and from_domain and from_spf_missing:
        negative.append(f"No SPF record published by From domain ({from_domain})")
    if spf_dns and from_domain and from_spf_dns_error:
        negative.append(f"SPF DNS lookup failed for From domain ({from_domain})")

    # Existing negatives
    if auth.get("dmarc") and auth["dmarc"].get("result") in ("fail", "quarantine", "reject"):
        negative.append("DMARC failed or indicated enforcement action")
    if auth.get("spf") and auth["spf"].get("result") in ("fail", "softfail", "neutral"):
        negative.append("SPF not passing")
    if auth.get("dkim") and not dkim_any_pass:
        negative.append("No passing DKIM signatures observed")
    if not (auth.get("spf") or auth.get("dkim") or auth.get("dmarc")):
        negative.append("Missing Authentication-Results; cannot verify")

    # Earliest hop NOT authorized (override to suspicious)
    if spf_dns and earliest_spf_checked and earliest_spf_authorized is False:
        print(color("🚨🚨 SUSPICIOUS OR INCONCLUSIVE 🚨🚨", "red"))
        if negative and negative[0] != "Earliest hop IP NOT authorized by From-domain SPF (via DNS)":
            negative.insert(0, "Earliest hop IP NOT authorized by From-domain SPF (via DNS)")
        print("Why: " + ("; ".join(negative) if negative else "Earliest hop not authorized by SPF."))
        print("\nAdvice: Be cautious; verify via known channels, and avoid clicking links/attachments until verified.")
    else:
        if good and not negative:
            print(color("LIKELY LEGITIMATE", "green"))
            print("Why: " + "; ".join(positive))
            print(
                color(
                    "\nNote: Authentication passing does not guarantee the content is safe. Review links/attachments and context.",
                    "yellow",
                )
            )
        else:
            print(color("🚨🚨 SUSPICIOUS OR INCONCLUSIVE 🚨🚨", "red"))
            why = "; ".join(negative) if negative else "Insufficient signals to trust the sender."
            if positive:
                why += " | Positive: " + "; ".join(positive)
            print("Why: " + why)
            print("\nAdvice: Be cautious; verify via known channels, and avoid clicking links/attachments until verified.")

    print("\nDone.\n")


# ------------------------------ CLI entry -------------------------------
def print_help_and_exit():
    help_text = """NAME
    mailspoofcheck.py - Analyze email headers for SPF/DKIM/DMARC authenticity

SYNOPSIS
    mailspoofcheck.py [OPTIONS] <email_file|->

DESCRIPTION
    Parses and analyzes email headers to determine if a message is likely
    authentic. Checks SPF, DKIM, DMARC, and domain alignment. Can optionally
    perform IP reverse DNS (PTR) checks, forward-confirmed rDNS, ipinfo lookups,
    SPF DNS expansion, and RDAP WHOIS ownership queries.

    By default, no network lookups are performed unless you supply the relevant
    flags (see OPTIONS).

OPTIONS
    --net         Perform IP rDNS, forward-confirmed rDNS, and ipinfo.io checks
    --spf-dns     Expand the From-domain SPF via DNS-over-HTTPS and verify IP
                  authorization
    --rdap        Perform RDAP WHOIS lookups for candidate IPs (ownership/handle/country)
    --help, -h    Show this help message and exit

EXAMPLES
    python3 mailspoofcheck.py message.eml
    python3 mailspoofcheck.py --net message.eml
    python3 mailspoofcheck.py --spf-dns --rdap message.eml
    cat message.eml | python3 mailspoofcheck.py --net
"""
    print(help_text)
    raise SystemExit(0)


def main():
    args = sys.argv[1:]
    if "--help" in args or "-h" in args:
        print_help_and_exit()

    net = False
    spf_dns = False
    rdap_flag = False
    rem = []
    for a in args:
        if a == "--net":
            net = True
        elif a == "--spf-dns":
            spf_dns = True
        elif a == "--rdap":
            rdap_flag = True
        else:
            rem.append(a)
    path = rem[0] if rem else None

    data = read_input_bytes(path)
    if not data.strip():
        print(
            "No input provided. Pass a file path or pipe raw email/headers via stdin.",
            file=sys.stderr,
        )
        raise SystemExit(1)
    analyze(data, net=net, spf_dns=spf_dns, rdap_flag=rdap_flag)


if __name__ == "__main__":
    main()
