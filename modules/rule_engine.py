"""Deterministic contextual & rule-based scam detection engine with verbatim evidence extraction."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field

from .config import (
    ALL_SCAM_KEYWORDS,
    COMMISSION_ONLY_KEYWORDS,
    CONTACT_KEYWORDS,
    FAKE_RECRUITMENT_PHRASES,
    MLM_KEYWORDS,
    NO_INTERVIEW_KEYWORDS,
    PAYMENT_KEYWORDS,
    PERSONAL_INFO_KEYWORDS,
    PHISHING_KEYWORDS,
    QUALIFICATION_KEYWORDS,
    TOO_GOOD_KEYWORDS,
    URGENCY_KEYWORDS,
    VAGUE_ROLE_KEYWORDS,
)


@dataclass
class RuleIndicator:
    category: str
    severity: str  # Critical, High, Medium, Low, Positive
    title: str
    explanation: str
    evidence: list[str] = field(default_factory=list)
    points: int = 0


def _split_sentences(text: str) -> list[str]:
    """Split text into readable sentence/line chunks for evidence extraction."""
    raw_chunks = re.split(r'(?<=[.!?])\s+|\n+', text.strip())
    return [c.strip() for c in raw_chunks if c and len(c.strip()) > 3]


def _extract_evidence_snippets(text: str, keywords: list[str], max_snippets: int = 3) -> list[str]:
    """Return verbatim sentences/lines from text matching any keyword."""
    snippets: list[str] = []
    seen = set()
    for chunk in _split_sentences(text):
        chunk_lower = chunk.lower()
        if any(kw in chunk_lower for kw in keywords):
            clean = chunk[:220] + ("..." if len(chunk) > 220 else "")
            if clean not in seen:
                seen.add(clean)
                snippets.append(clean)
                if len(snippets) >= max_snippets:
                    break
    return snippets


def _find_matches(text_lower: str, keywords: list[str]) -> list[str]:
    """Find whole-phrase or substring keyword matches cleanly."""
    matches = []
    for kw in keywords:
        if " " in kw or len(kw) > 5:
            if kw in text_lower:
                matches.append(kw)
        else:
            if re.search(rf"\b{re.escape(kw)}\b", text_lower):
                matches.append(kw)
    return matches


def highlight_scam_words_safe(text: str) -> str:
    """Escape HTML in user text first (prevents XSS), then highlight scam phrases."""
    escaped = html.escape(text or "")
    for kw in ALL_SCAM_KEYWORDS:
        escaped_kw = html.escape(kw)
        if " " in kw or len(kw) > 5:
            pattern = re.compile(re.escape(escaped_kw), re.IGNORECASE)
        else:
            pattern = re.compile(rf"\b{re.escape(escaped_kw)}\b", re.IGNORECASE)
        escaped = pattern.sub(
            lambda m: f'<span class="scam-word">{m.group(0)}</span>',
            escaped,
        )
    return escaped


def run_rule_analysis(job_text: str, company: str = "") -> dict:
    """Analyze job text using 18+ contextual & heuristic rules and extract evidence."""
    text = (job_text or "").strip()
    text_lower = text.lower()
    words = text.split()
    wc = len(words)

    indicators: list[RuleIndicator] = []
    legitimacy_signals: list[str] = []
    raw_points = 0
    category_scores: dict[str, int] = {}

    def add_indicator(
        category: str,
        severity: str,
        title: str,
        explanation: str,
        points: int,
        evidence: list[str] | None = None,
    ) -> None:
        nonlocal raw_points
        raw_points += points
        category_scores[category] = category_scores.get(category, 0) + points
        indicators.append(
            RuleIndicator(
                category=category,
                severity=severity,
                title=title,
                explanation=explanation,
                evidence=evidence or [],
                points=points,
            )
        )

    # 1. Payment / Advance Fee Demands
    hits = _find_matches(text_lower, PAYMENT_KEYWORDS)
    if hits:
        add_indicator(
            "Payment / Advance Fee Scam",
            "Critical",
            f"Upfront payment or fee demand ({', '.join(hits[:4])})",
            "Legitimate employers pay you — they never ask candidates to pay registration, "
            "training, laptop deposit, or verification fees.",
            35,
            _extract_evidence_snippets(text, hits),
        )

    # 2. Sensitive Personal / Banking Info Harvesting
    hits = _find_matches(text_lower, PERSONAL_INFO_KEYWORDS)
    if hits:
        add_indicator(
            "Identity / Financial Data Harvesting",
            "Critical",
            f"Requests sensitive ID or banking details ({', '.join(hits[:4])})",
            "Asking for Aadhaar, PAN, passport, bank details, or OTPs during initial job "
            "screening is a strong identity-theft and financial-fraud signal.",
            30,
            _extract_evidence_snippets(text, hits),
        )

    # 3. Phishing / Credential Traps
    hits = _find_matches(text_lower, PHISHING_KEYWORDS)
    if hits:
        add_indicator(
            "Phishing Attempt",
            "Critical",
            f"Phishing or suspicious action prompt ({', '.join(hits[:4])})",
            "Urges clicking verification links, sharing OTPs, or installing unverified apps/APKs.",
            30,
            _extract_evidence_snippets(text, hits),
        )

    # 4. Fake Recruitment Messages
    hits = _find_matches(text_lower, FAKE_RECRUITMENT_PHRASES)
    if hits:
        add_indicator(
            "Fake Recruitment Message",
            "High",
            f"Unsolicited selection claim ({', '.join(hits[:3])})",
            "Unsolicited messages claiming you were selected or shortlisted without applying or "
            "interviewing are classic mass-recruitment scams.",
            22,
            _extract_evidence_snippets(text, hits),
        )

    # 5. Bypassing Hiring Process
    hits = _find_matches(text_lower, NO_INTERVIEW_KEYWORDS)
    if hits:
        add_indicator(
            "Fake Recruitment Message",
            "High",
            f"Bypasses standard hiring process ({', '.join(hits[:3])})",
            "Real companies evaluate candidates via interviews or technical assessments rather "
            "than offering guaranteed or direct selection.",
            18,
            _extract_evidence_snippets(text, hits),
        )

    # 6. MLM / Pyramid Scheme
    hits = _find_matches(text_lower, MLM_KEYWORDS)
    if hits:
        add_indicator(
            "MLM / Pyramid Scheme",
            "High",
            f"Referral or recruitment-chain language ({', '.join(hits[:4])})",
            "Income depends on recruiting others into a downline rather than performing real job duties.",
            25,
            _extract_evidence_snippets(text, hits),
        )

    # 7. Unrealistic Income / Too-Good-To-Be-True
    hits = _find_matches(text_lower, TOO_GOOD_KEYWORDS)
    if hits:
        add_indicator(
            "Fake Salary / Income Promise",
            "High",
            f"Unrealistic earnings claim ({', '.join(hits[:4])})",
            "Promises of easy daily payouts, free gadgets, or high income for minimal hours are "
            "hallmarks of task and advance-fee scams.",
            22,
            _extract_evidence_snippets(text, hits),
        )

    # 8. Salary Anomaly Engine (LPA & USD)
    sal_lpa = re.findall(r'(\d+(?:\.\d+)?)\s*lpa', text_lower)
    if sal_lpa and any(k in text_lower for k in ("fresher", "no experience", "0 experience", "any graduate")):
        for s in sal_lpa:
            try:
                if float(s) > 10:
                    add_indicator(
                        "Fake Salary / Income Promise",
                        "High",
                        f"Outlier salary ({s} LPA) promised for freshers/no experience",
                        "Compensation far above typical entry-level market rates without specialized "
                        "requirements is frequently used as bait.",
                        20,
                        _extract_evidence_snippets(text, ["lpa"]),
                    )
                    break
            except ValueError:
                pass

    for m in re.findall(r'\$\s*(\d[\d,]*)', text_lower):
        try:
            val = int(m.replace(",", ""))
            if val >= 3000 and any(p in text_lower for p in ("week", "daily", "day", "hour")):
                add_indicator(
                    "Fake Salary / Income Promise",
                    "High",
                    f"Suspiciously high short-term pay (${m})",
                    "Abnormally high daily or weekly USD payouts with low barriers strongly indicate fraud.",
                    20,
                    _extract_evidence_snippets(text, [f"${m}", "week", "daily"]),
                )
                break
        except ValueError:
            pass

    for m in re.findall(r'(?:rs\.?|inr|₹)\s*(\d[\d,]*)', text_lower):
        try:
            val = int(m.replace(",", ""))
            if val >= 3000 and any(p in text_lower for p in ("daily", "per day", "2 hours", "part time")):
                add_indicator(
                    "Fake Salary / Income Promise",
                    "High",
                    f"Unrealistic daily/part-time payout (Rs. {m})",
                    "Promising thousands of rupees per day for part-time simple tasks is typical of prepaid task scams.",
                    20,
                    _extract_evidence_snippets(text, [m, "daily", "per day", "part time"]),
                )
                break
        except ValueError:
            pass

    # 9. Urgency / Pressure Tactics
    hits = _find_matches(text_lower, URGENCY_KEYWORDS)
    if hits:
        add_indicator(
            "Urgency / Pressure Tactics",
            "Medium",
            f"Artificial urgency or scarcity ({', '.join(hits[:4])})",
            "Scammers rush candidates to act before they have time to verify the company.",
            15,
            _extract_evidence_snippets(text, hits),
        )

    # 10. Vague / Task-Scam Job Roles
    hits = _find_matches(text_lower, VAGUE_ROLE_KEYWORDS)
    if hits:
        add_indicator(
            "Misleading / Vague Description",
            "Medium",
            f"Vague or task-scam role keywords ({', '.join(hits[:4])})",
            "Tasks like captcha entry, video liking, hotel rating, or copy-paste jobs are rarely legitimate.",
            18,
            _extract_evidence_snippets(text, hits),
        )

    # 11. Informal Messaging Channels
    hits = _find_matches(text_lower, CONTACT_KEYWORDS)
    if hits:
        add_indicator(
            "Informal Recruitment Channel",
            "Medium",
            f"Directs candidates to informal messaging ({', '.join(hits[:3])})",
            "Conducting hiring exclusively over WhatsApp, Telegram, or personal DMs bypasses corporate audit trails.",
            14,
            _extract_evidence_snippets(text, hits),
        )

    # 12. Commission-only Pay
    hits = _find_matches(text_lower, COMMISSION_ONLY_KEYWORDS)
    if hits:
        add_indicator(
            "Misleading / Vague Description",
            "Medium",
            f"No fixed salary / commission-only ({', '.join(hits[:3])})",
            "Roles advertised as salaried jobs that later reveal zero fixed pay are misleading.",
            10,
            _extract_evidence_snippets(text, hits),
        )

    # 13. Text Quality & Structural Anomalies
    if words:
        caps_ratio = sum(1 for w in words if w.isupper() and len(w) > 2) / len(words)
        if caps_ratio > 0.25:
            add_indicator(
                "Urgency / Pressure Tactics",
                "Low",
                f"Excessive ALL-CAPS formatting ({int(caps_ratio * 100)}%)",
                "Heavy use of all-caps is uncommon in professional HR communications.",
                8,
            )
    excl_count = text.count("!")
    if excl_count >= 4:
        add_indicator(
            "Urgency / Pressure Tactics",
            "Low",
            f"Excessive exclamation marks ({excl_count} found)",
            "Promotional punctuation is typical of spam and scam messages.",
            6,
        )
    if 0 < wc < 30:
        add_indicator(
            "Misleading / Vague Description",
            "Low",
            f"Very short job description ({wc} words)",
            "Lacks concrete role responsibilities, reporting structure, or hiring process details.",
            10,
        )
    if len(re.findall(r'[\+]?[\d\-\s]{10,}', text)) >= 2:
        add_indicator(
            "Informal Recruitment Channel",
            "Low",
            "Multiple unverified phone numbers listed",
            "Scam postings frequently list rotating mobile numbers instead of an official careers portal.",
            5,
        )

    # 14. Missing Qualifications vs Legitimacy Signals
    qual_hits = [q for q in QUALIFICATION_KEYWORDS if q in text_lower]
    if qual_hits:
        legitimacy_signals.append(
            f"Lists concrete qualifications or job structure ({', '.join(qual_hits[:4])})."
        )
    elif wc > 15:
        add_indicator(
            "Misleading / Vague Description",
            "Low",
            "No educational, technical, or skill requirements stated",
            "Legitimate roles normally specify required skills, tools, or qualifications.",
            8,
        )

    if any(p in text_lower for p in ("interview", "technical assessment", "coding round", "portfolio")):
        if not _find_matches(text_lower, NO_INTERVIEW_KEYWORDS):
            legitimacy_signals.append("Describes a structured interview or assessment process.")

    if any(p in text_lower for p in ("hybrid", "onsite", "responsibilities", "collaborate")):
        legitimacy_signals.append("Includes standard workplace and role-responsibility context.")

    if not company or not company.strip():
        add_indicator(
            "Misleading / Vague Description",
            "Low",
            "No company name provided",
            "Anonymized or missing employer identity makes independent verification harder.",
            6,
        )

    # Normalize rule score to 0-100 smoothly (cap at 100)
    rule_score = min(100, raw_points)
    if legitimacy_signals and rule_score > 0:
        rule_score = max(0, rule_score - min(10, len(legitimacy_signals) * 4))

    primary_category = (
        max(category_scores.items(), key=lambda kv: kv[1])[0]
        if category_scores
        else "No Major Scam Pattern Detected"
    )

    return {
        "rule_score": rule_score,
        "primary_category": primary_category,
        "category_scores": category_scores,
        "indicators": indicators,
        "legitimacy_signals": legitimacy_signals,
        "word_count": wc,
    }
