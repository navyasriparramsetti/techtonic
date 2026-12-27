"""Advanced recruiter email & safe passive URL security inspection (never opens dangerous links)."""

from __future__ import annotations

import difflib
import ipaddress
import re
import socket
from urllib.parse import urlparse

from .config import (
    DISPOSABLE_EMAIL_DOMAINS,
    FREE_EMAIL_DOMAINS,
    KNOWN_BRAND_DOMAINS,
    MESSAGING_OR_FORM_DOMAINS,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
)

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


def _check_mx_records(domain: str) -> tuple[bool, str]:
    """Check MX (or A/AAAA fallback) safely using dnspython if installed, else socket DNS."""
    try:
        import dns.resolver  # type: ignore

        resolver = dns.resolver.Resolver()
        resolver.lifetime = 3.5
        answers = resolver.resolve(domain, "MX")
        hosts = [str(r.exchange).rstrip(".") for r in answers]
        if hosts:
            return True, f"MX record active ({hosts[0]})"
    except ImportError:
        pass
    except Exception:
        return False, "No valid MX mail records found"

    # Fallback: socket DNS A/AAAA resolution (no global timeout mutation)
    try:
        socket.getaddrinfo(domain, None)
        return True, "Domain resolves in DNS"
    except (socket.gaierror, OSError):
        return False, "Domain does not resolve in DNS"


def _check_spf_record(domain: str) -> bool | None:
    """Check if corporate domain publishes an SPF TXT record (requires dnspython)."""
    try:
        import dns.resolver  # type: ignore

        resolver = dns.resolver.Resolver()
        resolver.lifetime = 3.0
        answers = resolver.resolve(domain, "TXT")
        for r in answers:
            txt = "".join(part.decode("utf-8", errors="ignore") for part in r.strings)
            if txt.lower().startswith("v=spf1"):
                return True
        return False
    except Exception:
        return None


def analyze_email_security(email: str, company_name: str = "") -> dict:
    """Inspect recruiter email domain, DNS MX/SPF, disposability, and brand consistency."""
    raw = (email or "").strip()
    if not raw:
        return {
            "provided": False,
            "status": "Not Provided",
            "domain": "",
            "risk_points": 0,
            "findings": ["ℹ️ No recruiter email provided."],
            "explanation": "Provide a recruiter email address to check domain legitimacy and spoofing risk.",
        }

    if not EMAIL_REGEX.match(raw):
        return {
            "provided": True,
            "status": "Risky",
            "domain": "",
            "risk_points": 15,
            "findings": [f"❌ Invalid email format: '{raw}'"],
            "explanation": "The provided email address does not follow valid email syntax.",
        }

    domain = raw.lower().split("@")[-1]
    findings: list[str] = []
    risk_points = 0
    comp_lower = (company_name or "").lower()

    if domain in DISPOSABLE_EMAIL_DOMAINS:
        risk_points += 28
        findings.append(f"🚨 Disposable/temporary email provider (@{domain}) — strongly linked to fraud.")
    elif domain in FREE_EMAIL_DOMAINS:
        risk_points += 14
        findings.append(
            f"⚠️ Recruiter uses a free personal webmail provider (@{domain}) rather than an official corporate domain."
        )
        for brand, official in KNOWN_BRAND_DOMAINS.items():
            if brand in comp_lower:
                risk_points += 10
                findings.append(
                    f"🚨 Impersonation mismatch: '{company_name}' officially uses @{official}, not @{domain}."
                )
                break
    else:
        if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
            risk_points += 18
            findings.append(f"⚠️ Email domain '@{domain}' uses a high-risk TLD commonly seen in phishing campaigns.")

        if domain.startswith("xn--") or ".xn--" in domain:
            risk_points += 20
            findings.append(f"🚨 Punycode/IDN domain detected (@{domain}) — possible lookalike homograph attack.")

        mx_ok, mx_msg = _check_mx_records(domain)
        if mx_ok:
            findings.append(f"✅ Email domain @{domain} verified: {mx_msg}.")
            spf = _check_spf_record(domain)
            if spf is True:
                findings.append("✅ SPF email authentication record is configured.")
            elif spf is False:
                risk_points += 4
                findings.append("ℹ️ Corporate domain lacks an SPF TXT record.")
        else:
            risk_points += 22
            findings.append(f"❌ Email domain @{domain} failed DNS/MX verification ({mx_msg}).")

        # Check typosquatting against known brands
        sld = domain.split(".")[0]
        for brand, official in KNOWN_BRAND_DOMAINS.items():
            off_sld = official.split(".")[0]
            if domain != official and not domain.endswith("." + official):
                sim = difflib.SequenceMatcher(None, sld, off_sld).ratio()
                if (brand in sld or sim >= 0.80) and (brand in comp_lower or not comp_lower):
                    risk_points += 22
                    findings.append(
                        f"🚨 Potential lookalike domain: '@{domain}' closely mimics official '@{official}'."
                    )
                    break

    status = "Safe" if risk_points == 0 else ("Caution" if risk_points <= 15 else "Risky")
    explanation = (
        f"Recruiter email '@{domain}' passed corporate DNS/MX checks."
        if status == "Safe"
        else " ".join(f.lstrip("✅⚠️🚨❌ℹ️ ") for f in findings)
    )
    return {
        "provided": True,
        "status": status,
        "domain": domain,
        "risk_points": min(30, risk_points),
        "findings": findings,
        "explanation": explanation,
    }


def analyze_url_safety(url_str: str, company_name: str = "") -> dict:
    """
    Perform SAFE passive URL inspection without opening or requesting the dangerous link.
    Protects against SSRF, phishing domains, homographs, shorteners, and credential traps.
    """
    raw = (url_str or "").strip()
    if not raw:
        return {
            "provided": False,
            "status": "Not Provided",
            "domain": "",
            "risk_points": 0,
            "findings": ["ℹ️ No job posting URL provided."],
            "explanation": "Paste a job link to inspect it safely without visiting it.",
        }

    findings: list[str] = []
    risk_points = 0

    lower_raw = raw.lower()
    if lower_raw.startswith(("javascript:", "data:", "vbscript:", "file:")):
        return {
            "provided": True,
            "status": "Dangerous",
            "domain": "",
            "risk_points": 35,
            "findings": ["🚨 Dangerous non-web URI scheme detected (possible script/file injection)."],
            "explanation": "Non-HTTP schemes like javascript: or data: can execute malicious payloads.",
        }

    candidate = raw if "://" in raw else f"https://{raw}"
    try:
        parsed = urlparse(candidate)
    except Exception:
        return {
            "provided": True,
            "status": "Dangerous",
            "domain": "",
            "risk_points": 20,
            "findings": ["❌ Malformed URL syntax."],
            "explanation": "The URL could not be parsed cleanly.",
        }

    if parsed.scheme not in ("http", "https"):
        risk_points += 20
        findings.append(f"⚠️ Unusual URL scheme '{parsed.scheme}://'.")

    if parsed.scheme == "http" and raw.lower().startswith("http://"):
        risk_points += 8
        findings.append("⚠️ Uses unencrypted HTTP instead of HTTPS.")

    if "@" in (parsed.netloc or ""):
        risk_points += 22
        findings.append("🚨 Contains '@' in URL authority — classic credential/redirect deception trick.")

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return {
            "provided": True,
            "status": "Dangerous",
            "domain": "",
            "risk_points": 20,
            "findings": ["❌ Could not extract a valid hostname from URL."],
            "explanation": "URL has no valid domain.",
        }

    # SSRF / Private IP guard
    try:
        ip_obj = ipaddress.ip_address(hostname)
        risk_points += 25
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            findings.append(f"🚨 URL points to a private/internal IP address ({hostname}) — SSRF/unsafe target blocked.")
        else:
            findings.append(f"🚨 URL uses raw public IP address ({hostname}) instead of a registered company domain.")
    except ValueError:
        pass

    clean_host = hostname.lstrip("www.")
    if clean_host in URL_SHORTENERS:
        risk_points += 18
        findings.append(f"⚠️ Uses URL shortener ({clean_host}) — hides the true destination website.")

    if clean_host in MESSAGING_OR_FORM_DOMAINS:
        risk_points += 16
        findings.append(
            f"⚠️ Links to informal messaging/form service ({clean_host}) instead of an official ATS or careers portal."
        )

    if any(clean_host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        risk_points += 18
        findings.append(f"⚠️ Suspicious top-level domain detected on '{clean_host}'.")

    if clean_host.startswith("xn--") or ".xn--" in clean_host:
        risk_points += 22
        findings.append(f"🚨 Punycode/IDN homograph domain ('{clean_host}') — may mimic legitimate letters visually.")

    if clean_host.count(".") > 3:
        risk_points += 12
        findings.append(f"⚠️ Excessive subdomains ({clean_host}) — common phishing URL structure.")

    if clean_host.count("-") >= 3:
        risk_points += 10
        findings.append(f"⚠️ Many hyphens in domain ({clean_host}) — often used in lookalike job portals.")

    # Phishing path/query tokens
    path_and_query = f"{parsed.path} {parsed.query}".lower()
    phish_tokens = [
        tok for tok in ("kyc", "otp", "pay-fee", "registration-fee", "bank-verify", "login", "apk", "upi")
        if tok in path_and_query
    ]
    if phish_tokens:
        risk_points += 16
        findings.append(f"🚨 Suspicious phishing keywords in URL path/query: {', '.join(phish_tokens)}.")

    # Typosquatting / Brand impersonation check
    sld = clean_host.split(".")[0]
    comp_lower = (company_name or "").lower()
    for brand, official in KNOWN_BRAND_DOMAINS.items():
        off_sld = official.split(".")[0]
        if clean_host != official and not clean_host.endswith("." + official):
            sim = difflib.SequenceMatcher(None, sld, off_sld).ratio()
            # Also catch l33t substitutions like inf0sys, g00gle
            normalized_sld = sld.replace("0", "o").replace("1", "l").replace("3", "e")
            norm_sim = difflib.SequenceMatcher(None, normalized_sld, off_sld).ratio()
            if brand in sld or sim >= 0.80 or norm_sim >= 0.85:
                risk_points += 25
                findings.append(
                    f"🚨 Possible brand impersonation: '{clean_host}' mimics official '{official}'."
                )
                break

    # Safe DNS-only check (no HTTP GET/HEAD request sent to suspicious server!)
    try:
        infos = socket.getaddrinfo(hostname, None)
        resolved_ips = [item[4][0] for item in infos if item[4]]
        if resolved_ips and any(
            ipaddress.ip_address(ip).is_private or ipaddress.ip_address(ip).is_loopback
            for ip in resolved_ips
        ):
            risk_points += 25
            findings.append("🚨 Hostname resolves to a private/local IP address — blocked for safety.")
        else:
            findings.append(f"ℹ️ Passive DNS check passed for '{hostname}' (link was NOT opened).")
    except (socket.gaierror, OSError):
        risk_points += 12
        findings.append(f"❌ Domain '{hostname}' could not be resolved in DNS (broken or non-existent host).")

    status = "Safe" if risk_points == 0 else ("Caution" if risk_points <= 15 else "Dangerous")
    explanation = (
        f"Passive inspection of '{clean_host}' found no phishing or deceptive URL patterns (link was not opened)."
        if status == "Safe"
        else "Passive URL analysis (without opening the link) flagged: "
        + "; ".join(f.lstrip("✅⚠️🚨❌ℹ️ ") for f in findings if not f.startswith("ℹ️ Passive"))
    )

    return {
        "provided": True,
        "status": status,
        "domain": clean_host,
        "risk_points": min(35, risk_points),
        "findings": findings,
        "explanation": explanation,
    }
