"""Real company verification engine distinguishing Verified, Unverified, and Suspicious."""

from __future__ import annotations

import difflib
import ipaddress
import re
import socket
import ssl
from urllib.parse import urlparse

import requests

from .config import (
    COMPANY_LEGAL_SUFFIXES,
    FREE_EMAIL_DOMAINS,
    DISPOSABLE_EMAIL_DOMAINS,
    KNOWN_BRAND_DOMAINS,
    MESSAGING_OR_FORM_DOMAINS,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
)

GENERIC_JOB_BOARDS = {
    "linkedin.com", "www.linkedin.com", "indeed.com", "www.indeed.com",
    "naukri.com", "www.naukri.com", "glassdoor.com", "www.glassdoor.com",
    "internshala.com", "www.internshala.com", "monster.com", "www.monster.com",
    "foundit.in", "www.foundit.in", "wellfound.com",
}


def _clean_company_tokens(name: str) -> list[str]:
    words = re.findall(r"[a-z0-9]+", (name or "").lower())
    filtered = [w for w in words if w not in COMPANY_LEGAL_SUFFIXES]
    return filtered or words


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
        )
    except ValueError:
        return False


def _resolve_domain_dns(domain: str) -> tuple[bool, list[str]]:
    """Resolve DNS safely without mutating global socket timeout."""
    try:
        infos = socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
        ips = sorted({item[4][0] for item in infos if item[4]})
        public_ips = [ip for ip in ips if _is_public_ip(ip)]
        return bool(public_ips), public_ips
    except (socket.gaierror, OSError):
        return False, []


def _check_tls_certificate(domain: str, timeout: float = 4.0) -> dict:
    """Perform a safe TLS handshake (no HTTP request) to inspect certificate validity."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                subject = dict(x[0] for x in cert.get("subject", ()))
                return {
                    "valid_tls": True,
                    "common_name": subject.get("commonName", domain),
                    "expires": cert.get("notAfter", ""),
                }
    except Exception:
        return {"valid_tls": False, "common_name": "", "expires": ""}


def _query_wikipedia_company(company_name: str) -> dict:
    """Query Wikipedia public API for established company verification & official website."""
    headers = {"User-Agent": "TrustHireAI/2.0 (Job Scam Verification Portal)"}
    try:
        resp = requests.get(
            "https://en.wikipedia.org/w/api.php",
            params={
                "action": "query",
                "list": "search",
                "srsearch": f"{company_name} company",
                "srlimit": 3,
                "format": "json",
            },
            headers=headers,
            timeout=4,
        )
        if resp.status_code != 200:
            return {"found": False}
        results = resp.json().get("query", {}).get("search", [])
        if not results:
            return {"found": False}

        tokens = _clean_company_tokens(company_name)
        for item in results:
            title = item.get("title", "")
            snippet = re.sub(r"<[^>]+>", "", item.get("snippet", ""))
            title_lower = title.lower()
            if tokens and all(tok in title_lower for tok in tokens[:2]):
                # Try Wikidata P856 (official website) via pageprops
                site_url = _fetch_official_site_from_wikipedia(title, headers)
                return {
                    "found": True,
                    "title": title,
                    "snippet": snippet[:220],
                    "official_url": site_url,
                }
    except Exception:
        pass
    return {"found": False}


def _fetch_official_site_from_wikipedia(title: str, headers: dict) -> str:
    try:
        p_resp = requests.get(
            "https://en.wikipedia.org/w/api.php",
            params={
                "action": "query",
                "titles": title,
                "prop": "pageprops",
                "ppprop": "wikibase_item",
                "format": "json",
            },
            headers=headers,
            timeout=3,
        )
        pages = p_resp.json().get("query", {}).get("pages", {})
        qid = next(iter(pages.values()), {}).get("pageprops", {}).get("wikibase_item")
        if not qid:
            return ""
        wd_resp = requests.get(
            f"https://www.wikidata.org/wiki/Special:EntityData/{qid}.json",
            headers=headers,
            timeout=4,
        )
        claims = wd_resp.json().get("entities", {}).get(qid, {}).get("claims", {})
        p856 = claims.get("P856", [])
        if p856:
            return p856[0].get("mainsnak", {}).get("datavalue", {}).get("value", "")
    except Exception:
        pass
    return ""


def _domain_matches_company(company_name: str, domain: str) -> tuple[bool, str]:
    """Check whether a domain is consistent with the claimed company name."""
    domain = (domain or "").lower().lstrip("www.")
    if not domain or not company_name:
        return False, "Missing domain or company name"

    comp_lower = company_name.strip().lower()
    # Check known major brand table first
    for brand, official_domain in KNOWN_BRAND_DOMAINS.items():
        if brand in comp_lower:
            if domain == official_domain or domain.endswith("." + official_domain):
                return True, f"Matches official {brand.title()} domain ({official_domain})"
            return False, (
                f"Company claims '{company_name}' (official: {official_domain}), "
                f"but domain is '{domain}' — possible brand impersonation!"
            )

    tokens = _clean_company_tokens(company_name)
    sld = domain.split(".")[0]
    if tokens and any(len(tok) >= 3 and tok in sld for tok in tokens):
        return True, f"Domain '{domain}' is consistent with '{company_name}'"

    slug = "".join(tokens)
    sim = difflib.SequenceMatcher(None, slug, sld).ratio() if slug and sld else 0.0
    if sim >= 0.72:
        return True, f"Domain '{domain}' closely matches '{company_name}'"

    return False, f"Domain '{domain}' does not clearly match '{company_name}'"


def verify_company(
    company_name: str,
    email: str = "",
    job_url: str = "",
    official_website: str = "",
) -> dict:
    """
    Verify company identity using public sources, DNS/TLS, and domain consistency.
    Returns status strictly in: 'Verified', 'Unverified', or 'Suspicious'.
    Never labels a company fake solely because its website could not be guessed.
    """
    company_clean = (company_name or "").strip()
    checks: list[str] = []
    suspicious_reasons: list[str] = []
    matched_domain = ""
    official_url_found = ""

    if not company_clean:
        return {
            "status": "Unverified",
            "risk_points": 8,
            "official_domain": "",
            "official_url": "",
            "summary": "No company name was provided, so online verification could not run.",
            "checks": ["ℹ️ Company name not provided — skipped verification."],
            "suspicious_reasons": [],
            "wikipedia_info": None,
        }

    # 1. Inspect claimed brand vs email / job URL for immediate impersonation flags
    email_domain = email.strip().lower().split("@")[-1] if "@" in (email or "") else ""
    url_domain = ""
    if job_url and job_url.strip():
        parsed = urlparse(job_url.strip() if "://" in job_url else f"https://{job_url.strip()}")
        url_domain = (parsed.hostname or "").lower().lstrip("www.")

    # Check if claimed company is a known brand using free/disposable email or suspicious URL
    comp_lower = company_clean.lower()
    claimed_brand = next((b for b in KNOWN_BRAND_DOMAINS if b in comp_lower), None)
    if claimed_brand:
        official_brand_domain = KNOWN_BRAND_DOMAINS[claimed_brand]
        if email_domain in FREE_EMAIL_DOMAINS or email_domain in DISPOSABLE_EMAIL_DOMAINS:
            suspicious_reasons.append(
                f"Claims to represent {claimed_brand.title()} while using a free/disposable email (@{email_domain}) "
                f"instead of @{official_brand_domain}."
            )
        elif email_domain and email_domain != official_brand_domain and not email_domain.endswith("." + official_brand_domain):
            suspicious_reasons.append(
                f"Recruiter email @{email_domain} does not match {claimed_brand.title()}'s official domain @{official_brand_domain}."
            )

        if url_domain and url_domain not in GENERIC_JOB_BOARDS:
            if url_domain != official_brand_domain and not url_domain.endswith("." + official_brand_domain):
                if any(url_domain.endswith(tld) for tld in SUSPICIOUS_TLDS) or url_domain in URL_SHORTENERS or url_domain in MESSAGING_OR_FORM_DOMAINS:
                    suspicious_reasons.append(
                        f"Job URL '{url_domain}' looks like an unofficial or impersonated portal for {claimed_brand.title()}."
                    )

    # 2. Gather candidate corporate domains (user-supplied official website > corporate email > non-board URL)
    candidate_domains: list[str] = []
    if official_website and official_website.strip():
        p = urlparse(official_website.strip() if "://" in official_website else f"https://{official_website.strip()}")
        if p.hostname:
            candidate_domains.append(p.hostname.lower().lstrip("www."))

    if email_domain and email_domain not in FREE_EMAIL_DOMAINS and email_domain not in DISPOSABLE_EMAIL_DOMAINS:
        candidate_domains.append(email_domain)

    if (
        url_domain
        and url_domain not in GENERIC_JOB_BOARDS
        and url_domain not in URL_SHORTENERS
        and url_domain not in MESSAGING_OR_FORM_DOMAINS
    ):
        candidate_domains.append(url_domain)

    # Check candidate domains via DNS + TLS + company consistency
    verified_tls_domain = ""
    for dom in dict.fromkeys(candidate_domains):
        if any(dom.endswith(tld) for tld in SUSPICIOUS_TLDS):
            suspicious_reasons.append(f"Domain '{dom}' uses a high-risk TLD commonly abused in phishing.")
            continue
        resolved, _ = _resolve_domain_dns(dom)
        if resolved:
            tls = _check_tls_certificate(dom)
            consistent, msg = _domain_matches_company(company_clean, dom)
            if tls["valid_tls"] and consistent:
                verified_tls_domain = dom
                official_url_found = f"https://{dom}"
                checks.append(f"✅ Verified corporate domain '{dom}' (DNS + valid TLS certificate); {msg}.")
                break
            elif not consistent:
                suspicious_reasons.append(msg)
            else:
                checks.append(f"⚠️ Domain '{dom}' resolves in DNS, but TLS certificate check could not complete.")

    # 3. Query Wikipedia / Wikidata public source
    wiki = _query_wikipedia_company(company_clean)
    if wiki.get("found"):
        checks.append(f"✅ Public entity record found on Wikipedia: '{wiki['title']}'.")
        if wiki.get("official_url"):
            official_url_found = wiki["official_url"]
            w_host = (urlparse(official_url_found).hostname or "").lower().lstrip("www.")
            if w_host:
                matched_domain = w_host
                checks.append(f"✅ Official website listed on Wikidata: {official_url_found}")

    # 4. If still no domain verified, probe likely normalized slugs (without penalizing if missing)
    if not verified_tls_domain and not suspicious_reasons:
        tokens = _clean_company_tokens(company_clean)
        slug = "".join(tokens)
        if len(slug) >= 3:
            for tld in (".com", ".in", ".co.in", ".org", ".io", ".ai"):
                guess = f"{slug}{tld}"
                resolved, _ = _resolve_domain_dns(guess)
                if resolved:
                    tls = _check_tls_certificate(guess)
                    if tls["valid_tls"]:
                        verified_tls_domain = guess
                        official_url_found = f"https://{guess}"
                        checks.append(f"✅ Discovered active website with valid TLS at https://{guess}.")
                        break

    matched_domain = verified_tls_domain or matched_domain

    # 5. Final 3-state classification: Suspicious vs Verified vs Unverified
    if suspicious_reasons:
        return {
            "status": "Suspicious",
            "risk_points": 32,
            "official_domain": matched_domain,
            "official_url": official_url_found,
            "summary": (
                f"Suspicious inconsistencies detected for '{company_clean}': "
                + " ".join(suspicious_reasons)
            ),
            "checks": checks + [f"🚨 {r}" for r in suspicious_reasons],
            "suspicious_reasons": suspicious_reasons,
            "wikipedia_info": wiki if wiki.get("found") else None,
        }

    if verified_tls_domain or wiki.get("found"):
        return {
            "status": "Verified",
            "risk_points": 0,
            "official_domain": matched_domain,
            "official_url": official_url_found,
            "summary": (
                f"'{company_clean}' matched reliable public/domain signals"
                + (f" ({official_url_found})." if official_url_found else ".")
            ),
            "checks": checks,
            "suspicious_reasons": [],
            "wikipedia_info": wiki if wiki.get("found") else None,
        }

    # Unverified — explicitly NOT declared fake!
    return {
        "status": "Unverified",
        "risk_points": 8,
        "official_domain": "",
        "official_url": "",
        "summary": (
            f"Could not automatically verify '{company_clean}' via domain lookup or public encyclopedias. "
            "This does NOT automatically mean the company is fake (many legitimate startups and local SMBs "
            "use different domain names or are unlisted). Verify independently via MCA/company registry and LinkedIn."
        ),
        "checks": checks
        + [
            f"ℹ️ No automatic website match found for '{company_clean}'. "
            "Not marked as fake — please verify official website or registration (CIN/MCA/LinkedIn) manually."
        ],
        "suspicious_reasons": [],
        "wikipedia_info": None,
    }
