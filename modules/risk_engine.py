"""Unified Risk Assessment Engine combining AI, rules, company verification, email & URL telemetry."""

from __future__ import annotations

from datetime import datetime

from .ai_engine import analyze_job_with_gemini
from .company_verifier import verify_company
from .i18n import t
from .rule_engine import run_rule_analysis
from .security_checks import analyze_email_security, analyze_url_safety


def assess_job_posting(
    job_text: str,
    company: str = "",
    email: str = "",
    job_url: str = "",
    official_website: str = "",
    lang_code: str = "en",
    session_api_key: str | None = None,
    visual_flags: list[str] | None = None,
    extraction_notes: list[str] | None = None,
) -> dict:
    """Run full multi-layer scam risk assessment and return a structured report dictionary."""
    text = (job_text or "").strip()

    # 1. Deterministic contextual & rule analysis
    rule_res = run_rule_analysis(text, company=company)

    # 2. Safe Email & Passive URL security checks
    email_res = analyze_email_security(email, company_name=company)
    url_res = analyze_url_safety(job_url, company_name=company)

    # 3. Reliable Company Verification (Verified / Unverified / Suspicious)
    company_res = verify_company(
        company_name=company,
        email=email,
        job_url=job_url,
        official_website=official_website,
    )

    # 4. Real Gemini AI Contextual Analysis (only if API key is configured)
    ai_res = analyze_job_with_gemini(
        job_text=text,
        company=company,
        email=email,
        url=job_url,
        lang_code=lang_code,
        session_api_key=session_api_key,
    )

    # 5. Unified Score Synthesis (0 - 100)
    # Content component (0..60): blend AI score + rule score when AI is available, else rule score
    rule_score = rule_res["rule_score"]
    if ai_res.get("available"):
        ai_score = int(ai_res["ai_risk_score"])
        content_raw = round(0.60 * ai_score + 0.40 * rule_score)
    else:
        content_raw = rule_score

    content_points = round((content_raw / 100) * 60)
    # Technical & Verification component (0..40): company + email + URL + visual document cues
    visual_points = min(10, len(visual_flags or []) * 5)
    tech_points = min(
        40,
        round(
            company_res["risk_points"] * 0.55
            + email_res["risk_points"] * 0.55
            + url_res["risk_points"] * 0.55
            + visual_points
        ),
    )

    # Escalate if critical rule or suspicious impersonation triggers strongly
    final_score = max(0, min(100, content_points + tech_points))
    if any(ind.severity == "Critical" for ind in rule_res["indicators"]) and final_score < 62:
        final_score = max(final_score, min(100, 58 + tech_points // 2))

    risk_level = "LOW" if final_score <= 30 else ("MEDIUM" if final_score <= 60 else "HIGH")

    # 6. Collect structured indicators, evidence, and recommendations
    indicators_list = [
        {
            "category": ind.category,
            "severity": ind.severity,
            "title": ind.title,
            "explanation": ind.explanation,
            "evidence": ind.evidence,
        }
        for ind in rule_res["indicators"]
    ]

    for vf in (visual_flags or []):
        indicators_list.append(
            {
                "category": "Document / Visual Anomaly",
                "severity": "Medium",
                "title": "Visual cue in uploaded document/screenshot",
                "explanation": vf,
                "evidence": [],
            }
        )

    evidence_quotes = []
    if ai_res.get("available") and ai_res.get("evidence"):
        for ev in ai_res["evidence"]:
            evidence_quotes.append({"quote": ev["quote"], "why": ev["why_suspicious"], "source": "Gemini AI"})

    # Add deterministic verbatim evidence snippets that aren't duplicates
    seen_quotes = {e["quote"].lower() for e in evidence_quotes}
    for ind in rule_res["indicators"]:
        for snippet in ind.evidence:
            if snippet.lower() not in seen_quotes:
                seen_quotes.add(snippet.lower())
                evidence_quotes.append(
                    {"quote": snippet, "why": ind.explanation, "source": ind.category}
                )

    legitimacy_signals = list(
        dict.fromkeys(
            (ai_res.get("legitimacy_signals", []) if ai_res.get("available") else [])
            + rule_res["legitimacy_signals"]
        )
    )

    scam_category = (
        ai_res.get("scam_category")
        if ai_res.get("available") and ai_res.get("scam_category")
        else rule_res["primary_category"]
    )

    if ai_res.get("available") and ai_res.get("simple_explanation"):
        explanation_summary = ai_res["simple_explanation"]
    else:
        if risk_level == "LOW":
            explanation_summary = (
                "Deterministic and technical checks found few or no common scam patterns in this posting. "
                "Still verify the role on the employer's official career portal before sharing personal records."
            )
        elif risk_level == "MEDIUM":
            explanation_summary = (
                "This posting shows moderate warning signs (such as missing verification details, informal "
                "communication, or vague job scope). Proceed cautiously and verify independently."
            )
        else:
            explanation_summary = (
                "This posting exhibits strong scam indicators commonly associated with fraudulent recruitment, "
                "advance-fee requests, phishing, or unrealistic income promises. Avoid paying money or sharing sensitive IDs."
            )

    recommendations = list(
        dict.fromkeys(
            (ai_res.get("recommendations", []) if ai_res.get("available") else [])
            + t(lang_code, "safety_tips")
        )
    )

    return {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "score": final_score,
        "risk_level": risk_level,
        "scam_category": scam_category,
        "sub_scores": {
            "content_risk": content_raw,
            "rule_score": rule_score,
            "ai_score": ai_res.get("ai_risk_score") if ai_res.get("available") else None,
            "technical_risk": tech_points,
        },
        "company": company.strip(),
        "email": email.strip(),
        "url_checked": job_url.strip(),
        "job_text": text,
        "company_verification": company_res,
        "company_status": company_res["status"],
        "email_security": email_res,
        "url_security": url_res,
        "ai_analysis": ai_res,
        "explanation_summary": explanation_summary,
        "indicators": indicators_list,
        "evidence_quotes": evidence_quotes,
        "legitimacy_signals": legitimacy_signals,
        "recommendations": recommendations,
        "extraction_notes": extraction_notes or [],
        "disclaimer": t(lang_code, "disclaimer"),
    }
