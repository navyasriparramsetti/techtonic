"""Configuration, keyword banks, trusted portals, and demo samples for TrustHire AI."""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import quote_plus

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
REPORTS_FILE = DATA_DIR / "scam_reports.json"
HISTORY_FILE = DATA_DIR / "scan_history.json"
LAST_RESULT_FILE = DATA_DIR / "last_result.json"

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB upload cap
DEFAULT_GEMINI_MODEL = "gemini-helium"


def load_local_env() -> None:
    """Safely load variables from a local .env file without overwriting existing env vars."""
    env_path = BASE_DIR / ".env"
    if not env_path.is_file():
        return
    try:
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ and val:
                os.environ[key] = val
    except OSError:
        pass


def get_gemini_api_key(session_override: str | None = None) -> str:
    """Return Gemini API key from session input or environment variables."""
    load_local_env()
    if session_override and session_override.strip():
        return session_override.strip()
    return (
        os.environ.get("GEMINI_API_KEY", "").strip()
        or os.environ.get("GOOGLE_API_KEY", "").strip()
    )


def get_gemini_model() -> str:
    """Return configured Gemini model name."""
    load_local_env()
    return os.environ.get("GEMINI_MODEL", "").strip() or DEFAULT_GEMINI_MODEL


# ─────────────────────────────────────────────
# KEYWORD BANKS (Preserved & Expanded)
# ─────────────────────────────────────────────
PAYMENT_KEYWORDS = [
    "registration fee", "payment required", "training fee", "deposit",
    "processing fee", "advance payment", "security deposit", "pay first",
    "pay to apply", "joining fee", "enrollment fee", "application fee",
    "fee required", "pay for training", "pay for kit", "pay for material",
    "pay before joining", "refundable deposit", "non refundable",
    "send money", "transfer amount", "upi payment", "pay via upi",
    "paytm fee", "laptop deposit", "document verification fee",
    "courier charges", "id card fee", "gate pass fee",
]

URGENCY_KEYWORDS = [
    "urgent hiring", "limited seats", "work from home and earn", "easy money",
    "guaranteed income", "instant approval", "no experience needed",
    "act now", "hurry", "apply immediately", "don't miss", "last chance",
    "limited time", "only few seats", "once in a lifetime",
    "immediate joining", "join today", "start today", "start immediately",
    "hiring now", "walk in", "spot offer", "direct joining",
    "offer expires today", "reply within 24 hours", "slots filling fast",
]

PERSONAL_INFO_KEYWORDS = [
    "bank account", "bank details", "credit card", "debit card", "ssn",
    "social security", "pan card", "aadhaar", "aadhar", "passport copy",
    "send your id", "send documents", "share your photo", "selfie with id",
    "otp", "cvv", "net banking", "upi pin", "share kyc", "kyc verification",
]

TOO_GOOD_KEYWORDS = [
    "earn from home", "earn daily", "earn weekly", "make money fast",
    "become rich", "earn lakhs", "earn thousands", "high income",
    "passive income", "income guarantee", "double your money",
    "no investment", "zero investment", "free laptop", "free phone",
    "work only 2 hours", "part time income", "extra income",
    "flexible hours earn", "simple task", "earn 5000 daily", "daily payout",
]

MLM_KEYWORDS = [
    "refer and earn", "referral bonus", "chain", "multi level",
    "network marketing", "downline", "build your team", "recruit people",
    "pyramid", "mlm", "join under me", "commission on referrals",
]

VAGUE_ROLE_KEYWORDS = [
    "data entry", "copy paste", "typing job", "form filling",
    "ad posting", "sms sending", "email sending", "captcha",
    "survey filling", "click and earn", "like and earn",
    "watch and earn", "simple online job", "youtube like task",
    "hotel rating task", "product review task", "prepaid task",
]

CONTACT_KEYWORDS = [
    "whatsapp", "telegram", "signal", "contact on whatsapp",
    "dm me", "inbox me", "message me personally", "ping on telegram",
    "hr whatsapp", "text on telegram",
]

PHISHING_KEYWORDS = [
    "click the link to verify", "verify your bank", "claim your offer letter",
    "update kyc", "confirm your password", "login to claim",
    "download apk", "install this app to apply", "gift card",
]

FAKE_RECRUITMENT_PHRASES = [
    "congratulations you are shortlisted", "selected without interview",
    "your resume has been selected", "direct offer letter",
    "hr department selected you", "pay refundable caution deposit",
]

QUALIFICATION_KEYWORDS = [
    "bachelor", "master", "degree", "b.tech", "b.e", "mba",
    "qualification", "graduate", "diploma", "certification",
    "b.sc", "m.sc", "b.com", "experience in", "years of experience",
    "proficient in", "knowledge of", "skills required", "responsibilities",
    "tech stack", "requirements",
]

NO_INTERVIEW_KEYWORDS = [
    "no interview", "direct selection", "selected directly",
    "no aptitude", "no test required", "guaranteed selection",
    "100% placement", "100% job guarantee",
]

COMMISSION_ONLY_KEYWORDS = [
    "commission only", "commission based", "incentive based",
    "performance based only", "no fixed salary", "target based",
]

ALL_SCAM_KEYWORDS = sorted(
    set(
        PAYMENT_KEYWORDS
        + URGENCY_KEYWORDS
        + PERSONAL_INFO_KEYWORDS
        + TOO_GOOD_KEYWORDS
        + MLM_KEYWORDS
        + VAGUE_ROLE_KEYWORDS
        + CONTACT_KEYWORDS
        + PHISHING_KEYWORDS
        + FAKE_RECRUITMENT_PHRASES
        + NO_INTERVIEW_KEYWORDS
    ),
    key=len,
    reverse=True,
)

# ─────────────────────────────────────────────
# EMAIL & DOMAIN INTELLIGENCE
# ─────────────────────────────────────────────
FREE_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
    "protonmail.com", "aol.com", "ymail.com", "rediffmail.com",
    "mail.com", "zoho.com", "icloud.com", "live.com",
    "yandex.com", "tutanota.com", "gmx.com", "proton.me",
}

DISPOSABLE_EMAIL_DOMAINS = {
    "mailinator.com", "tempmail.com", "temp-mail.org", "guerrillamail.com",
    "yopmail.com", "10minutemail.com", "throwawaymail.com", "sharklasers.com",
    "trashmail.com", "getnada.com", "dispostable.com", "maildrop.cc",
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".buzz", ".click", ".link", ".work",
    ".gq", ".ml", ".tk", ".cf", ".ga", ".icu", ".club",
    ".online", ".site", ".website", ".pw", ".bid", ".loan",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly",
}

MESSAGING_OR_FORM_DOMAINS = {
    "wa.me", "chat.whatsapp.com", "api.whatsapp.com",
    "t.me", "telegram.me", "telegram.dog",
    "forms.gle", "docs.google.com",
}

KNOWN_BRAND_DOMAINS = {
    "google": "google.com",
    "microsoft": "microsoft.com",
    "amazon": "amazon.com",
    "apple": "apple.com",
    "meta": "meta.com",
    "infosys": "infosys.com",
    "tcs": "tcs.com",
    "tata consultancy services": "tcs.com",
    "wipro": "wipro.com",
    "hcl": "hcltech.com",
    "accenture": "accenture.com",
    "cognizant": "cognizant.com",
    "capgemini": "capgemini.com",
    "deloitte": "deloitte.com",
    "flipkart": "flipkart.com",
    "swiggy": "swiggy.com",
    "zomato": "zomato.com",
    "reliance": "ril.com",
    "hdfc": "hdfcbank.com",
    "icici": "icicibank.com",
    "ibm": "ibm.com",
    "oracle": "oracle.com",
    "salesforce": "salesforce.com",
    "zoho": "zoho.com",
    "paytm": "paytm.com",
    "razorpay": "razorpay.com",
}

COMPANY_LEGAL_SUFFIXES = {
    "pvt", "ltd", "limited", "private", "inc", "incorporated",
    "llc", "llp", "corp", "corporation", "co", "company",
    "technologies", "technology", "solutions", "services", "india",
    "global", "group", "systems", "enterprises",
}

# ─────────────────────────────────────────────
# SAMPLE JOB POSTINGS FOR DEMO
# ─────────────────────────────────────────────
SAMPLE_JOBS = {
    "— Select a sample job posting —": None,
    "🚨 Registration Fee & Fake Offer Scam": {
        "company": "TCS Global Recruitment Portal",
        "email": "hr.tcs.careers2026@gmail.com",
        "url": "http://tcs-hiring-portal.xyz/apply-now",
        "text": (
            "CONGRATULATIONS! Your resume has been selected for Junior Software Associate "
            "at TCS Global! Salary: 14 LPA for freshers with NO INTERVIEW and direct joining.\n\n"
            "Work from home only 2 hours daily. To confirm your spot offer and receive your "
            "free laptop kit, pay a refundable registration fee and document verification fee "
            "of Rs. 2,499 via UPI today. Limited seats — act now and send your Aadhaar card, "
            "PAN card, and bank account details to HR WhatsApp immediately!"
        ),
    },
    "⚠️ Telegram Task / Prepaid Crypto Scam": {
        "company": "Apex Digital Tasks",
        "email": "recruiter@yopmail.com",
        "url": "https://t.me/apex_daily_earn_tasks",
        "text": (
            "URGENT HIRING!! Part time income — earn 5000 daily from home! "
            "Simple online job: like YouTube videos and submit hotel rating tasks. "
            "No experience needed, instant approval, daily payout guaranteed income. "
            "Ping on Telegram to join our team and earn referral bonus on every recruit!"
        ),
    },
    "⚠️ Phishing / KYC Credential Trap": {
        "company": "Infosys Onboarding Desk",
        "email": "onboarding@inf0sys-careers.click",
        "url": "http://inf0sys-careers.click/verify-kyc-otp",
        "text": (
            "Dear Candidate, you are shortlisted for immediate joining. "
            "Click the link to verify your bank account and update KYC with OTP "
            "within 24 hours to claim your offer letter. Failure to verify will cancel your slot."
        ),
    },
    "✅ Legitimate Software Engineer Posting": {
        "company": "Microsoft",
        "email": "talent@microsoft.com",
        "url": "https://careers.microsoft.com/us/en",
        "text": (
            "Software Engineer II – Cloud & AI Systems\n"
            "Location: Hyderabad / Bengaluru (Hybrid)\n\n"
            "Qualifications & Requirements:\n"
            "- Bachelor's or Master's degree in Computer Science or related field.\n"
            "- 3+ years of experience in Python, Go, or C#, distributed systems, and REST APIs.\n"
            "- Strong knowledge of Kubernetes, CI/CD pipelines, and automated testing.\n\n"
            "Responsibilities:\n"
            "- Design, build, and maintain scalable backend services and telemetry.\n"
            "- Collaborate with product managers and cross-functional engineering teams.\n"
            "- Participate in technical design reviews, code reviews, and on-call rotations.\n\n"
            "Interview Process: Online technical assessment followed by 3 virtual technical interviews."
        ),
    },
}


# ─────────────────────────────────────────────
# TRUSTED JOB PORTALS
# ─────────────────────────────────────────────
def generate_safe_job_links(job_text: str) -> tuple[list[dict[str, str]], str]:
    """Generate links to trusted job portals based on role keywords in the job text."""
    text_lower = (job_text or "").lower()
    common_roles = [
        "software engineer", "developer", "designer", "manager", "analyst",
        "data entry", "marketing", "sales", "accountant", "teacher",
        "nurse", "content writer", "graphic designer", "web developer",
        "full stack", "frontend", "backend", "devops", "cloud", "python",
        "java", "react", "machine learning", "ai", "data scientist",
        "project manager", "product manager", "human resources",
        "customer support", "business development", "operations", "intern",
    ]
    role_keywords = [role for role in common_roles if role in text_lower]

    if role_keywords:
        search_query = " ".join(role_keywords[:3])
    else:
        words = [w for w in (job_text or "").split()[:15] if len(w) > 3 and w.isalpha()]
        search_query = " ".join(words[:3]) if words else "software jobs"

    query_encoded = quote_plus(search_query)

    portals = [
        {
            "name": "LinkedIn Jobs",
            "icon": "💼",
            "url": f"https://www.linkedin.com/jobs/search/?keywords={query_encoded}",
            "description": "Verified company profiles and direct employer postings",
            "trust": "High Trust",
        },
        {
            "name": "Naukri.com",
            "icon": "🇮🇳",
            "url": f"https://www.naukri.com/{query_encoded.replace('+', '-')}-jobs",
            "description": "India's leading job portal with recruiter verification badges",
            "trust": "High Trust",
        },
        {
            "name": "National Career Service (Govt. of India)",
            "icon": "🏛️",
            "url": "https://www.ncs.gov.in/",
            "description": "Official Ministry of Labour & Employment portal",
            "trust": "Official Govt",
        },
        {
            "name": "Indeed",
            "icon": "🔍",
            "url": f"https://www.indeed.com/jobs?q={query_encoded}",
            "description": "Global job search engine with company reviews & scam reporting",
            "trust": "High Trust",
        },
        {
            "name": "Glassdoor",
            "icon": "🏢",
            "url": f"https://www.glassdoor.com/Job/jobs.htm?sc.keyword={query_encoded}",
            "description": "Verified salary benchmarks and authentic employee reviews",
            "trust": "High Trust",
        },
        {
            "name": "Internshala",
            "icon": "🎓",
            "url": f"https://internshala.com/jobs/{query_encoded.replace('+', '-')}-jobs",
            "description": "Trusted Indian portal for internships and fresher roles (strict no-fee policy)",
            "trust": "Fresher Safe",
        },
    ]
    return portals, search_query
