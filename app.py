"""
TrustHire AI – AI-Powered Job Scam Detection Portal
====================================================
Hybrid AI + Deterministic Threat Intelligence, Safe Email/URL Security,
Company Verification (Verified / Unverified / Suspicious), Screenshot OCR & PDF
Analysis, Real-Data Dashboard, Multi-Language Support, and PDF Export.

Run: streamlit run app.py
"""

from __future__ import annotations

import html

import altair as alt
import pandas as pd
import streamlit as st

from modules.config import (
    DEFAULT_GEMINI_MODEL,
    SAMPLE_JOBS,
    generate_safe_job_links,
    get_gemini_api_key,
    get_gemini_model,
)
from modules.document_parser import (
    TESSERACT_AVAILABLE,
    extract_text_from_pdf,
    extract_text_from_screenshot,
    validate_uploaded_file,
)
from modules.i18n import LANGUAGES, t
from modules.report_generator import generate_report_pdf, generate_report_txt
from modules.risk_engine import assess_job_posting
from modules.rule_engine import highlight_scam_words_safe
from modules.storage import (
    append_scan_history,
    delete_scan_entry,
    load_last_result,
    load_scam_reports,
    load_scan_history,
    save_last_result,
    save_scam_report,
    save_scan_history,
)
from modules.ui_styles import inject_theme_css, render_risk_gauge, render_sidebar_logo

# ─────────────────────────────────────────────
# PAGE CONFIG & THEME
# ─────────────────────────────────────────────
st.set_page_config(
    page_title="TrustHire AI – Job Scam Threat Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)
inject_theme_css()

# ─────────────────────────────────────────────
# SESSION STATE INITIALIZATION
# ─────────────────────────────────────────────
if "scan_history" not in st.session_state:
    st.session_state.scan_history = load_scan_history()
if "scam_reports" not in st.session_state:
    st.session_state.scam_reports = load_scam_reports()
if "last_result" not in st.session_state:
    st.session_state.last_result = load_last_result()
if "nav_key" not in st.session_state:
    st.session_state.nav_key = "analyze"
if "lang_label" not in st.session_state:
    st.session_state.lang_label = "English"
if "session_api_key" not in st.session_state:
    st.session_state.session_api_key = ""
if "prefill_report" not in st.session_state:
    st.session_state.prefill_report = {}

# Input field states for 1-click sample loading
for field_key in ("input_job_text", "input_company", "input_email", "input_url", "input_official_web"):
    if field_key not in st.session_state:
        st.session_state[field_key] = ""


# ─────────────────────────────────────────────
# SIDEBAR NAVIGATION & SETTINGS
# ─────────────────────────────────────────────
with st.sidebar:
    selected_lang_label = st.selectbox(
        "🌐 Language / भाषा / భాష / மொழி",
        list(LANGUAGES.keys()),
        key="lang_label",
    )
    lang_code = LANGUAGES[selected_lang_label]

    render_sidebar_logo(t(lang_code, "tagline"))
    st.markdown('<hr class="divider">', unsafe_allow_html=True)

    NAV_MAP = {
        "analyze": t(lang_code, "nav_analyze"),
        "dashboard": t(lang_code, "nav_dashboard"),
        "history": t(lang_code, "nav_history"),
        "report": t(lang_code, "nav_report"),
        "about": t(lang_code, "nav_about"),
    }
    nav_keys = list(NAV_MAP.keys())
    current_idx = nav_keys.index(st.session_state.nav_key) if st.session_state.nav_key in nav_keys else 0

    chosen_label = st.radio(
        "Navigation",
        list(NAV_MAP.values()),
        index=current_idx,
        label_visibility="collapsed",
    )
    for k, v in NAV_MAP.items():
        if v == chosen_label:
            st.session_state.nav_key = k
            break

    st.markdown('<hr class="divider">', unsafe_allow_html=True)

    # AI Key Configuration Status (never saved to disk)
    active_key = get_gemini_api_key(st.session_state.session_api_key)
    if active_key:
        st.markdown(
            f'<div class="flag-safe" style="font-size:0.80rem;">🟢 <strong>Gemini AI Ready</strong><br>'
            f'Model: <code>{html.escape(get_gemini_model())}</code></div>',
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            '<div class="flag-warn" style="font-size:0.80rem;">🟡 <strong>Rule & Telemetry Mode</strong><br>'
            'Set <code>GEMINI_API_KEY</code> env var or paste a session key below for AI analysis.</div>',
            unsafe_allow_html=True,
        )

    with st.expander("🔑 Session AI Key (Optional)"):
        st.text_input(
            "Gemini API Key (session memory only)",
            type="password",
            key="session_api_key",
            placeholder="AIza...",
            help="Stored only in browser session memory; never written to disk or source code.",
        )

    st.markdown(
        '<p style="color:#64748b; font-size:0.72rem; text-align:center; margin-top:10px;">'
        'TrustHire AI v2.0 · Cybersecurity Edition</p>',
        unsafe_allow_html=True,
    )

active_page = st.session_state.nav_key


# ─────────────────────────────────────────────
# HELPER RENDERERS
# ─────────────────────────────────────────────
def _company_banner_html(company_ver: dict, company_name: str) -> str:
    status = company_ver.get("status", "Unverified")
    safe_name = html.escape(company_name or "Unspecified Employer")
    safe_summary = html.escape(company_ver.get("summary", ""))
    official_url = company_ver.get("official_url", "")
    url_line = ""
    if official_url and official_url.startswith(("http://", "https://")):
        safe_url = html.escape(official_url)
        url_line = f'<div style="margin-top:6px;font-size:0.84rem;">Official Site: <a href="{safe_url}" target="_blank" rel="noopener noreferrer" style="color:#7dd3fc;">{safe_url}</a></div>'

    if status == "Verified":
        return (
            f'<div class="status-banner status-verified">'
            f'<div style="font-size:1.8rem;">✅</div>'
            f'<div><div style="color:#6ee7b7;font-weight:800;font-size:1.05rem;">'
            f'{html.escape(t(lang_code, "company_verified"))} — {safe_name}</div>'
            f'<div style="color:#cbd5e1;font-size:0.88rem;margin-top:3px;">{safe_summary}</div>{url_line}</div></div>'
        )
    if status == "Suspicious":
        return (
            f'<div class="status-banner status-suspicious">'
            f'<div style="font-size:1.8rem;">🚨</div>'
            f'<div><div style="color:#fca5a5;font-weight:800;font-size:1.05rem;">'
            f'{html.escape(t(lang_code, "company_suspicious"))} — {safe_name}</div>'
            f'<div style="color:#fecaca;font-size:0.88rem;margin-top:3px;">{safe_summary}</div>{url_line}</div></div>'
        )
    return (
        f'<div class="status-banner status-unverified">'
        f'<div style="font-size:1.8rem;">🔍</div>'
        f'<div><div style="color:#7dd3fc;font-weight:800;font-size:1.05rem;">'
        f'{html.escape(t(lang_code, "company_unverified"))} — {safe_name}</div>'
        f'<div style="color:#cbd5e1;font-size:0.88rem;margin-top:3px;">{safe_summary}</div></div></div>'
    )


def _render_findings_list(items: list[str]) -> None:
    for item in items:
        safe_item = html.escape(item)
        if item.startswith("✅"):
            st.markdown(f'<div class="flag-safe">{safe_item}</div>', unsafe_allow_html=True)
        elif item.startswith(("🚨", "❌")):
            st.markdown(f'<div class="flag-item">{safe_item}</div>', unsafe_allow_html=True)
        elif item.startswith("⚠️"):
            st.markdown(f'<div class="flag-warn">{safe_item}</div>', unsafe_allow_html=True)
        else:
            st.markdown(f'<div class="flag-info">{safe_item}</div>', unsafe_allow_html=True)


# ═════════════════════════════════════════════
# PAGE 1: ANALYZE JOB
# ═════════════════════════════════════════════
if active_page == "analyze":
    st.markdown(
        f"""
    <div class="hero-header">
        <div class="hero-pill">🛡️ Employment Fraud & Phishing Defense</div>
        <h1>Trust<span style="color:#3b82f6;">Hire</span> <span style="color:#38bdf8;">AI</span></h1>
        <p>{html.escape(t(lang_code, "hero_subtitle"))}</p>
    </div>
        """,
        unsafe_allow_html=True,
    )

    # Sample Job Loader
    with st.container():
        sc1, sc2 = st.columns([3, 1])
        with sc1:
            sample_choice = st.selectbox(
                "🧪 Load Sample Job Posting (for quick testing)",
                list(SAMPLE_JOBS.keys()),
                key="sample_selector",
            )
        with sc2:
            st.markdown("<div style='height:28px;'></div>", unsafe_allow_html=True)
            if st.button("Load Sample", width="stretch"):
                sample_data = SAMPLE_JOBS.get(sample_choice)
                if sample_data:
                    st.session_state.input_company = sample_data["company"]
                    st.session_state.input_email = sample_data["email"]
                    st.session_state.input_url = sample_data["url"]
                    st.session_state.input_job_text = sample_data["text"]
                    st.session_state.input_official_web = ""
                    st.rerun()

    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.markdown("#### 📋 Submit Job Opportunity for Multi-Layer Analysis")

    col_left, col_right = st.columns([1.35, 1.0], gap="large")
    with col_left:
        job_text = st.text_area(
            "Job Description / Offer Letter / Recruiter Message",
            height=210,
            key="input_job_text",
            placeholder="Paste the full job posting, WhatsApp/Telegram message, or email text here...",
        )
        up1, up2 = st.columns(2)
        with up1:
            screenshot_file = st.file_uploader(
                "📸 Screenshot (PNG / JPG / WEBP)",
                type=["png", "jpg", "jpeg", "webp"],
                help="Analyzed via Gemini Vision or local Tesseract OCR (max 10 MB).",
            )
        with up2:
            pdf_file = st.file_uploader(
                "📄 PDF Job Description / Offer Letter",
                type=["pdf"],
                help="Extracts text from PDF job postings and analyzes with the same engine (max 10 MB).",
            )

    with col_right:
        company = st.text_input(
            "🏢 Claimed Company Name",
            key="input_company",
            placeholder="e.g., Infosys, Microsoft, Acme Tech Pvt Ltd",
        )
        official_website = st.text_input(
            "🌐 Company Official Website (Optional)",
            key="input_official_web",
            placeholder="https://company.com (helps verify startups/SMBs)",
        )
        email = st.text_input(
            "📧 Recruiter Email Address",
            key="input_email",
            placeholder="recruiter@company.com",
        )
        job_url = st.text_input(
            "🔗 Job Posting / Apply URL (Inspected Safely Without Opening)",
            key="input_url",
            placeholder="https://careers.company.com/job/123",
        )

    btn_col1, btn_col2 = st.columns([3, 1])
    with btn_col1:
        analyze_clicked = st.button("🛡️ Check Scam Risk", type="primary", width="stretch")
    with btn_col2:
        if st.button("🧹 Clear Inputs", width="stretch"):
            for fk in ("input_job_text", "input_company", "input_email", "input_url", "input_official_web"):
                st.session_state[fk] = ""
            st.session_state.last_result = None
            save_last_result(None)
            st.rerun()

    st.markdown("</div>", unsafe_allow_html=True)

    # ── Execution Pipeline ──
    if analyze_clicked:
        extracted_chunks: list[str] = []
        visual_flags: list[str] = []
        extraction_notes: list[str] = []

        if screenshot_file is not None:
            with st.spinner("📸 Scanning screenshot via OCR / Vision..."):
                ocr_res = extract_text_from_screenshot(
                    screenshot_file,
                    session_api_key=st.session_state.session_api_key,
                )
                if ocr_res["text"]:
                    extracted_chunks.append(ocr_res["text"])
                    extraction_notes.append(
                        f"✅ Screenshot extracted via {ocr_res['engine']} ({len(ocr_res['text'].split())} words)."
                    )
                    visual_flags.extend(ocr_res.get("visual_flags", []))
                elif ocr_res["error"]:
                    extraction_notes.append(f"⚠️ Screenshot OCR: {ocr_res['error']}")

        if pdf_file is not None:
            with st.spinner("📄 Extracting PDF job description..."):
                pdf_res = extract_text_from_pdf(
                    pdf_file,
                    session_api_key=st.session_state.session_api_key,
                )
                if pdf_res["text"]:
                    extracted_chunks.append(pdf_res["text"])
                    extraction_notes.append(
                        f"✅ PDF extracted via {pdf_res['engine']} ({len(pdf_res['text'].split())} words)."
                    )
                    visual_flags.extend(pdf_res.get("visual_flags", []))
                elif pdf_res["error"]:
                    extraction_notes.append(f"⚠️ PDF Extraction: {pdf_res['error']}")

        combined_text = "\n\n".join(
            part for part in [job_text.strip(), *extracted_chunks] if part
        ).strip()

        if not combined_text and not (job_url.strip() or email.strip()):
            st.warning("⚠️ Please paste a job description, upload a screenshot/PDF, or provide a URL/email to analyze.")
        else:
            if not combined_text:
                combined_text = "(No job text provided — technical email/URL/company check only)"
            with st.spinner("🔍 Running AI contextual analysis, safe domain telemetry & company verification..."):
                result = assess_job_posting(
                    job_text=combined_text,
                    company=company,
                    email=email,
                    job_url=job_url,
                    official_website=official_website,
                    lang_code=lang_code,
                    session_api_key=st.session_state.session_api_key,
                    visual_flags=visual_flags,
                    extraction_notes=extraction_notes,
                )
            st.session_state.last_result = result
            save_last_result(result)
            st.session_state.scan_history = append_scan_history(result)
            st.rerun()

    # ── Results Dashboard ──
    res = st.session_state.last_result
    if res:
        st.markdown('<hr class="divider">', unsafe_allow_html=True)
        st.markdown("### 🛡️ Threat & Risk Assessment Report")

        if res.get("extraction_notes"):
            _render_findings_list(res["extraction_notes"])

        st.markdown('<div class="glass-card">', unsafe_allow_html=True)

        # Company Status Banner (Verified / Unverified / Suspicious)
        st.markdown(
            _company_banner_html(res.get("company_verification", {}), res.get("company", "")),
            unsafe_allow_html=True,
        )

        g_col, m_col = st.columns([1.0, 1.5], gap="large")
        with g_col:
            badge_key = (
                "risk_low" if res["risk_level"] == "LOW"
                else ("risk_medium" if res["risk_level"] == "MEDIUM" else "risk_high")
            )
            render_risk_gauge(res["score"], t(lang_code, badge_key))

        with m_col:
            sub = res.get("sub_scores", {})
            ai_info = res.get("ai_analysis", {})
            email_sec = res.get("email_security", {})
            url_sec = res.get("url_security", {})

            r1c1, r1c2 = st.columns(2)
            with r1c1:
                st.markdown(
                    f'<div class="kpi-card">'
                    f'<div class="kpi-label">Primary Classification</div>'
                    f'<div style="font-size:1.05rem;font-weight:700;color:#f8fafc;margin-top:6px;">'
                    f'{html.escape(res.get("scam_category", "N/A"))}</div>'
                    f'<div class="kpi-sub">Content Risk: {sub.get("content_risk", 0)}/100 · Tech Risk: {sub.get("technical_risk", 0)}/40</div>'
                    f'</div>',
                    unsafe_allow_html=True,
                )
            with r1c2:
                ai_badge = (
                    f"Gemini ({html.escape(str(ai_info.get('model') or DEFAULT_GEMINI_MODEL))})"
                    if ai_info.get("available")
                    else "Heuristic Engine (AI Key Not Set)"
                )
                st.markdown(
                    f'<div class="kpi-card">'
                    f'<div class="kpi-label">Detection Engine</div>'
                    f'<div style="font-size:1.02rem;font-weight:700;color:#7dd3fc;margin-top:6px;">{ai_badge}</div>'
                    f'<div class="kpi-sub">Rule Score: {sub.get("rule_score", 0)}/100'
                    + (f' · AI Score: {sub.get("ai_score")}/100' if sub.get("ai_score") is not None else "")
                    + '</div></div>',
                    unsafe_allow_html=True,
                )

            st.markdown("<div style='height:10px;'></div>", unsafe_allow_html=True)
            r2c1, r2c2 = st.columns(2)
            with r2c1:
                st.markdown(
                    f'<div class="kpi-card">'
                    f'<div class="kpi-label">Recruiter Email Security</div>'
                    f'<div style="font-size:1.02rem;font-weight:700;color:#f8fafc;margin-top:6px;">'
                    f'{html.escape(email_sec.get("status", "Not Provided"))}</div>'
                    f'<div class="kpi-sub">{html.escape(email_sec.get("domain") or "No email entered")}</div>'
                    f'</div>',
                    unsafe_allow_html=True,
                )
            with r2c2:
                st.markdown(
                    f'<div class="kpi-card">'
                    f'<div class="kpi-label">Passive URL Safety Check</div>'
                    f'<div style="font-size:1.02rem;font-weight:700;color:#f8fafc;margin-top:6px;">'
                    f'{html.escape(url_sec.get("status", "Not Provided"))}</div>'
                    f'<div class="kpi-sub">{html.escape(url_sec.get("domain") or "No URL entered")}</div>'
                    f'</div>',
                    unsafe_allow_html=True,
                )

        st.markdown(
            f'<div class="disclaimer-box">⚖️ {html.escape(res.get("disclaimer", t(lang_code, "disclaimer")))}</div>',
            unsafe_allow_html=True,
        )
        st.markdown("</div>", unsafe_allow_html=True)

        # ── Tabbed Deep-Dive ──
        tab_ai, tab_ev, tab_sec, tab_act = st.tabs([
            "🧠 AI & Explanation",
            "🔍 Evidence & Highlighted Text",
            "🌐 Company, Email & URL Security",
            "📥 Export, Report & Safe Portals",
        ])

        with tab_ai:
            ai_info = res.get("ai_analysis", {})
            if not ai_info.get("available") and ai_info.get("error"):
                st.info(f"ℹ️ **AI Contextual Model Inactive:** {ai_info['error']}")

            st.markdown("##### Plain-Language Assessment")
            st.markdown(
                f'<div class="ai-box">{html.escape(res.get("explanation_summary", ""))}</div>',
                unsafe_allow_html=True,
            )

            tactics = ai_info.get("tactics_detected", []) if ai_info.get("available") else []
            if tactics:
                st.markdown("##### 🎯 Tactics Identified by AI")
                st.write(" · ".join(f"`{tactic}`" for tactic in tactics))

            inds = res.get("indicators", [])
            st.markdown("##### 🚩 Individual Risk Indicators")
            if inds:
                for ind in inds:
                    sev = ind.get("severity", "Medium")
                    cls = "flag-item" if sev in ("Critical", "High") else ("flag-warn" if sev == "Medium" else "flag-info")
                    st.markdown(
                        f'<div class="{cls}"><strong>[{html.escape(sev)}] {html.escape(ind.get("title", ""))}</strong>'
                        f'<br><span style="opacity:0.9;">{html.escape(ind.get("explanation", ""))}</span></div>',
                        unsafe_allow_html=True,
                    )
            else:
                st.markdown('<div class="flag-safe">✅ No threat indicators flagged by deterministic checks.</div>', unsafe_allow_html=True)

            legit = res.get("legitimacy_signals", [])
            if legit:
                st.markdown("##### ✅ Positive / Legitimacy Signals")
                for sig in legit:
                    st.markdown(f'<div class="flag-safe">✅ {html.escape(sig)}</div>', unsafe_allow_html=True)

            st.markdown(f"##### 🛡️ {t(lang_code, 'safety_tips_title')}")
            for rec in res.get("recommendations", []):
                st.markdown(f'<div class="flag-info">• {html.escape(rec)}</div>', unsafe_allow_html=True)

        with tab_ev:
            st.markdown("##### 📌 Extracted Evidence From Actual Posting")
            evs = res.get("evidence_quotes", [])
            if evs:
                for ev in evs:
                    st.markdown(
                        f'<div class="evidence-card">'
                        f'<div class="evidence-quote">"{html.escape(ev.get("quote", ""))}"</div>'
                        f'<div class="evidence-why"><strong>Why flagged ({html.escape(ev.get("source", "Rule"))}):</strong> '
                        f'{html.escape(ev.get("why", ""))}</div></div>',
                        unsafe_allow_html=True,
                    )
            else:
                st.markdown('<div class="flag-safe">✅ No suspicious phrases extracted from the job description.</div>', unsafe_allow_html=True)

            st.markdown("##### 📝 Analyzed Job Text (Highlighted Keywords)")
            hl_html = highlight_scam_words_safe(res.get("job_text", ""))
            st.markdown(
                f'<div class="ai-box" style="white-space:pre-wrap;font-size:0.86rem;">{hl_html}</div>',
                unsafe_allow_html=True,
            )

        with tab_sec:
            c1, c2 = st.columns(2)
            with c1:
                st.markdown("##### 🏢 Company Verification")
                cv = res.get("company_verification", {})
                _render_findings_list(cv.get("checks", []))
                wiki = cv.get("wikipedia_info")
                if wiki:
                    st.markdown(
                        f'<div class="flag-info"><strong>Public Reference ({html.escape(wiki.get("title", ""))}):</strong> '
                        f'{html.escape(wiki.get("snippet", ""))}</div>',
                        unsafe_allow_html=True,
                    )

                st.markdown("##### 📧 Recruiter Email Security")
                es = res.get("email_security", {})
                _render_findings_list(es.get("findings", []))

            with c2:
                st.markdown("##### 🔗 Safe URL Security (Passive — Never Opened)")
                us = res.get("url_security", {})
                _render_findings_list(us.get("findings", []))
                st.markdown(
                    f'<div class="ai-box" style="font-size:0.85rem;margin-top:8px;">'
                    f'<strong>Security Explanation:</strong><br>{html.escape(us.get("explanation", ""))}</div>',
                    unsafe_allow_html=True,
                )

        with tab_act:
            dl1, dl2, dl3 = st.columns(3)
            with dl1:
                pdf_bytes = generate_report_pdf(res)
                st.download_button(
                    "📥 Download PDF Report",
                    data=pdf_bytes,
                    file_name=f"trusthire_report_{res['timestamp'].replace(':', '-').replace(' ', '_')}.pdf",
                    mime="application/pdf",
                    width="stretch",
                )
            with dl2:
                txt_data = generate_report_txt(res)
                st.download_button(
                    "📄 Download TXT Report",
                    data=txt_data,
                    file_name=f"trusthire_report_{res['timestamp'].replace(':', '-').replace(' ', '_')}.txt",
                    mime="text/plain",
                    width="stretch",
                )
            with dl3:
                if st.button("🚨 Report This Scam", width="stretch"):
                    st.session_state.prefill_report = {
                        "link": res.get("url_checked", ""),
                        "email": res.get("email", ""),
                        "company": res.get("company", ""),
                        "details": f"Flagged by TrustHire AI ({res['score']}/100 {res['risk_level']} - {res['scam_category']}).",
                    }
                    st.session_state.nav_key = "report"
                    st.rerun()

            st.markdown('<hr class="divider">', unsafe_allow_html=True)
            st.markdown("##### 🌟 Trusted Job Portals (Verified Alternatives)")
            portals, search_query = generate_safe_job_links(res.get("job_text", ""))
            st.caption(f"Suggested verified search query: **{search_query}**")
            p_cols = st.columns(2)
            for idx, portal in enumerate(portals):
                with p_cols[idx % 2]:
                    st.markdown(
                        f'<a href="{html.escape(portal["url"])}" target="_blank" rel="noopener noreferrer" style="text-decoration:none;">'
                        f'<div class="feature-item" style="display:flex;justify-content:space-between;align-items:center;">'
                        f'<div><strong>{portal["icon"]} {html.escape(portal["name"])}</strong><br>'
                        f'<span style="color:#94a3b8;font-size:0.80rem;">{html.escape(portal["description"])}</span></div>'
                        f'<span style="color:#7dd3fc;font-size:0.75rem;font-weight:700;">{html.escape(portal["trust"])}</span>'
                        f'</div></a>',
                        unsafe_allow_html=True,
                    )


# ═════════════════════════════════════════════
# PAGE 2: REAL-DATA DASHBOARD
# ═════════════════════════════════════════════
elif active_page == "dashboard":
    st.markdown(
        """
    <div class="hero-header">
        <div class="hero-pill">📊 Live Telemetry & Analytics</div>
        <h1>Threat Intelligence Dashboard</h1>
        <p>Real-time analytics computed strictly from your actual scans and community scam reports.</p>
    </div>
        """,
        unsafe_allow_html=True,
    )

    history = st.session_state.scan_history
    reports = st.session_state.scam_reports

    total_scans = len(history)
    high_count = sum(1 for item in history if item.get("risk_level") == "HIGH")
    med_count = sum(1 for item in history if item.get("risk_level") == "MEDIUM")
    low_count = sum(1 for item in history if item.get("risk_level") == "LOW")
    suspicious_total = high_count + med_count

    k1, k2, k3, k4, k5 = st.columns(5)
    kpis = [
        (k1, "Total Jobs Analyzed", str(total_scans), "Stored in scan history", "#f8fafc"),
        (k2, "Suspicious / High Risk", str(high_count), "Score 61–100", "#f87171"),
        (k3, "Caution / Medium Risk", str(med_count), "Score 31–60", "#fbbf24"),
        (k4, "Safe-Looking Postings", str(low_count), "Score 0–30", "#34d399"),
        (k5, "Community Reports", str(len(reports)), "Submitted scam logs", "#7dd3fc"),
    ]
    for col, label, val, sub, color in kpis:
        with col:
            st.markdown(
                f'<div class="kpi-card">'
                f'<div class="kpi-label">{label}</div>'
                f'<div class="kpi-value" style="color:{color};">{val}</div>'
                f'<div class="kpi-sub">{sub}</div></div>',
                unsafe_allow_html=True,
            )

    if total_scans == 0:
        st.markdown('<div class="glass-card" style="text-align:center;margin-top:20px;">', unsafe_allow_html=True)
        st.markdown("#### No Scans Recorded Yet")
        st.write(
            "TrustHire AI never displays fabricated metrics. Analyze a job posting (or load one of the "
            "built-in sample postings) to populate live risk charts and category telemetry."
        )
        if st.button("🧠 Go to Job Analyzer", type="primary"):
            st.session_state.nav_key = "analyze"
            st.rerun()
        st.markdown("</div>", unsafe_allow_html=True)
    else:
        st.markdown("<div style='height:14px;'></div>", unsafe_allow_html=True)
        ch1, ch2 = st.columns(2, gap="large")

        with ch1:
            st.markdown('<div class="glass-card">', unsafe_allow_html=True)
            st.markdown("##### 🎯 Risk Distribution")
            dist_df = pd.DataFrame([
                {"Risk Level": "LOW (0-30)", "Count": low_count, "Color": "#10b981"},
                {"Risk Level": "MEDIUM (31-60)", "Count": med_count, "Color": "#f59e0b"},
                {"Risk Level": "HIGH (61-100)", "Count": high_count, "Color": "#ef4444"},
            ])
            donut = (
                alt.Chart(dist_df)
                .mark_arc(innerRadius=55, outerRadius=95)
                .encode(
                    theta=alt.Theta("Count:Q"),
                    color=alt.Color(
                        "Risk Level:N",
                        scale=alt.Scale(
                            domain=["LOW (0-30)", "MEDIUM (31-60)", "HIGH (61-100)"],
                            range=["#10b981", "#f59e0b", "#ef4444"],
                        ),
                        legend=alt.Legend(labelColor="#cbd5e1", titleColor="#94a3b8"),
                    ),
                    tooltip=["Risk Level", "Count"],
                )
                .properties(height=270)
                .configure_view(strokeWidth=0)
                .configure(background="transparent")
            )
            st.altair_chart(donut, width="stretch")
            st.markdown("</div>", unsafe_allow_html=True)

        with ch2:
            st.markdown('<div class="glass-card">', unsafe_allow_html=True)
            st.markdown("##### 📂 Scam Category Analysis")
            cat_counts: dict[str, int] = {}
            for item in history:
                cat = item.get("scam_category") or "Uncategorized"
                cat_counts[cat] = cat_counts.get(cat, 0) + 1
            cat_df = pd.DataFrame(
                [{"Category": k, "Scans": v} for k, v in sorted(cat_counts.items(), key=lambda x: x[1], reverse=True)]
            )
            bar = (
                alt.Chart(cat_df)
                .mark_bar(cornerRadiusTopRight=6, cornerRadiusBottomRight=6, color="#3b82f6")
                .encode(
                    x=alt.X("Scans:Q", axis=alt.Axis(tickMinStep=1, labelColor="#94a3b8", titleColor="#94a3b8")),
                    y=alt.Y("Category:N", sort="-x", axis=alt.Axis(labelColor="#e2e8f0", title=None)),
                    tooltip=["Category", "Scans"],
                )
                .properties(height=270)
                .configure_view(strokeWidth=0)
                .configure(background="transparent")
            )
            st.altair_chart(bar, width="stretch")
            st.markdown("</div>", unsafe_allow_html=True)

        # Risk Trend Across Recent Scans
        st.markdown('<div class="glass-card">', unsafe_allow_html=True)
        st.markdown("##### 📈 Recent Scan Risk Score Trend")
        recent = history[-25:]
        trend_df = pd.DataFrame([
            {
                "Scan #": idx + 1,
                "Company": item.get("company") or "(unnamed)",
                "Risk Score": item.get("score", 0),
                "Timestamp": item.get("timestamp", ""),
            }
            for idx, item in enumerate(recent)
        ])
        line_chart = (
            alt.Chart(trend_df)
            .mark_area(
                line={"color": "#38bdf8", "strokeWidth": 2.5},
                color=alt.Gradient(
                    gradient="linear",
                    stops=[
                        alt.GradientStop(color="rgba(56,189,248,0.35)", offset=0),
                        alt.GradientStop(color="rgba(56,189,248,0.02)", offset=1),
                    ],
                    x1=1, x2=1, y1=1, y2=0,
                ),
            )
            .encode(
                x=alt.X("Scan #:O", axis=alt.Axis(labelColor="#94a3b8", titleColor="#94a3b8")),
                y=alt.Y("Risk Score:Q", scale=alt.Scale(domain=[0, 100]), axis=alt.Axis(labelColor="#94a3b8", titleColor="#94a3b8")),
                tooltip=["Scan #", "Company", "Risk Score", "Timestamp"],
            )
            .properties(height=230)
            .configure_view(strokeWidth=0)
            .configure(background="transparent")
        )
        st.altair_chart(line_chart, width="stretch")
        st.markdown("</div>", unsafe_allow_html=True)

        # Recent Scan History Table
        st.markdown('<div class="glass-card">', unsafe_allow_html=True)
        st.markdown("##### 🕒 Recent Scans")
        recent_rows = [
            {
                "Timestamp": item.get("timestamp", ""),
                "Company": item.get("company") or "(not provided)",
                "Company Status": item.get("company_status", "Unverified"),
                "Score": item.get("score", 0),
                "Risk Level": item.get("risk_level", ""),
                "Category": item.get("scam_category", ""),
            }
            for item in reversed(history[-10:])
        ]
        st.dataframe(pd.DataFrame(recent_rows), width="stretch", hide_index=True)
        st.markdown("</div>", unsafe_allow_html=True)


# ═════════════════════════════════════════════
# PAGE 3: SCAN HISTORY (Search & Filters)
# ═════════════════════════════════════════════
elif active_page == "history":
    st.markdown(
        """
    <div class="hero-header">
        <div class="hero-pill">📜 Audit Trail</div>
        <h1>Scan History</h1>
        <p>Search, filter, inspect, export, or manage previously analyzed job opportunities.</p>
    </div>
        """,
        unsafe_allow_html=True,
    )

    history = st.session_state.scan_history
    if not history:
        st.info("No scan history recorded yet. Run an analysis on the Analyze Job page first.")
    else:
        f1, f2, f3, f4 = st.columns([2, 1, 1, 1])
        with f1:
            search_term = st.text_input("🔎 Search keyword, company, email, or category", placeholder="Search scans...")
        with f2:
            risk_filter = st.selectbox("Risk Level", ["All", "HIGH", "MEDIUM", "LOW"])
        with f3:
            comp_filter = st.selectbox("Company Status", ["All", "Verified", "Unverified", "Suspicious"])
        with f4:
            st.markdown("<div style='height:28px;'></div>", unsafe_allow_html=True)
            if st.button("🗑️ Clear All", width="stretch"):
                st.session_state.scan_history = []
                save_scan_history([])
                st.rerun()

        filtered: list[tuple[int, dict]] = []
        q = search_term.strip().lower()
        for rev_idx, item in enumerate(reversed(history)):
            if risk_filter != "All" and item.get("risk_level") != risk_filter:
                continue
            if comp_filter != "All" and item.get("company_status") != comp_filter:
                continue
            if q:
                haystack = " ".join([
                    item.get("company", ""),
                    item.get("email", ""),
                    item.get("url_checked", ""),
                    item.get("scam_category", ""),
                    item.get("job_text", ""),
                ]).lower()
                if q not in haystack:
                    continue
            filtered.append((rev_idx, item))

        st.caption(f"Showing **{len(filtered)}** of **{len(history)}** scans")

        for rev_idx, item in filtered:
            score = item.get("score", 0)
            lvl = item.get("risk_level", "LOW")
            badge_icon = "🟢" if lvl == "LOW" else ("🟡" if lvl == "MEDIUM" else "🔴")
            comp_title = item.get("company") or "(Unnamed Company)"
            header = f"{badge_icon} {comp_title} · {score}/100 ({lvl}) · {item.get('scam_category', '')} · {item.get('timestamp', '')}"

            with st.expander(header):
                st.write(f"**Company Status:** `{item.get('company_status', 'Unverified')}` | **Email:** `{item.get('email') or 'N/A'}` | **URL:** `{item.get('url_checked') or 'N/A'}`")
                st.write(item.get("explanation_summary", ""))

                b1, b2, b3 = st.columns([1, 1, 1])
                with b1:
                    st.download_button(
                        "📥 Export PDF",
                        data=generate_report_pdf(item),
                        file_name=f"trusthire_{item.get('timestamp', 'scan').replace(':', '-').replace(' ', '_')}.pdf",
                        mime="application/pdf",
                        key=f"hist_pdf_{rev_idx}",
                        width="stretch",
                    )
                with b2:
                    if st.button("🔎 Open in Analyzer", key=f"hist_open_{rev_idx}", width="stretch"):
                        st.session_state.last_result = item
                        save_last_result(item)
                        st.session_state.nav_key = "analyze"
                        st.rerun()
                with b3:
                    if st.button("🗑️ Delete Entry", key=f"hist_del_{rev_idx}", width="stretch"):
                        st.session_state.scan_history = delete_scan_entry(rev_idx, st.session_state.scan_history)
                        st.rerun()


# ═════════════════════════════════════════════
# PAGE 4: REPORT SCAM
# ═════════════════════════════════════════════
elif active_page == "report":
    st.markdown(
        """
    <div class="hero-header">
        <div class="hero-pill">🚨 Community Threat Feed</div>
        <h1>Report a Job Scam</h1>
        <p>Log fraudulent job links, recruiter emails, and scam patterns to protect other job seekers.</p>
    </div>
        """,
        unsafe_allow_html=True,
    )

    prefill = st.session_state.get("prefill_report", {})

    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    with st.form("report_form", clear_on_submit=True):
        st.markdown("#### 📝 Submit Scam Report")
        r1, r2 = st.columns(2)
        with r1:
            report_company = st.text_input("🏢 Company / Impersonated Brand", value=prefill.get("company", ""), placeholder="e.g., Fake TCS Portal")
            report_link = st.text_input("🔗 Job Posting / Phishing Link", value=prefill.get("link", ""), placeholder="https://...")
        with r2:
            report_category = st.selectbox(
                "📂 Scam Type",
                [
                    "Registration / Advance Fee Scam",
                    "Fake Offer Letter / Impersonation",
                    "Phishing / Bank / KYC Theft",
                    "Telegram / Task / Crypto Scam",
                    "MLM / Pyramid Scheme",
                    "Other",
                ],
            )
            report_email = st.text_input("📧 Scammer Email", value=prefill.get("email", ""), placeholder="scammer@domain.com")

        report_phone = st.text_input("📞 Scammer Phone / WhatsApp (Optional)", placeholder="+91 ...")
        report_screenshot = st.file_uploader("📸 Evidence Screenshot (Optional, PNG/JPG/WEBP)", type=["png", "jpg", "jpeg", "webp"])
        report_details = st.text_area("📝 Describe What Happened", value=prefill.get("details", ""), placeholder="Explain how they contacted you, fees asked, etc.")
        submitted = st.form_submit_button("📤 Submit Scam Report", type="primary", width="stretch")

        if submitted:
            if not any([report_link.strip(), report_email.strip(), report_phone.strip(), report_details.strip()]):
                st.warning("⚠️ Please provide at least a job link, email, phone number, or description.")
            else:
                screenshot_ok = False
                if report_screenshot is not None:
                    _, _, f_err = validate_uploaded_file(report_screenshot, ("image",))
                    if f_err:
                        st.error(f"Screenshot validation failed: {f_err}")
                        st.stop()
                    screenshot_ok = True

                new_report = {
                    "timestamp": pd.Timestamp.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "company": report_company.strip(),
                    "category": report_category,
                    "job_link": report_link.strip(),
                    "email": report_email.strip(),
                    "phone": report_phone.strip(),
                    "details": report_details.strip(),
                    "has_screenshot": screenshot_ok,
                }
                st.session_state.scam_reports = save_scam_report(new_report)
                st.session_state.prefill_report = {}
                st.success("✅ Report saved! Thank you for helping protect job seekers.")

    st.markdown("</div>", unsafe_allow_html=True)

    # Real submitted reports list
    reports = st.session_state.scam_reports
    if reports:
        st.markdown("#### 📋 Submitted Community Reports")
        for rep in reversed(reports[-15:]):
            comp_disp = html.escape(rep.get("company") or "Unspecified")
            cat_disp = html.escape(rep.get("category") or "Scam")
            ts_disp = html.escape(rep.get("timestamp", ""))
            det_disp = html.escape(rep.get("details") or "(No description)")
            email_disp = html.escape(rep.get("email") or "N/A")
            st.markdown(
                f'<div class="flag-item"><strong>🚨 {comp_disp}</strong> · {cat_disp} · <small>{ts_disp}</small><br>'
                f'<span style="color:#e2e8f0;">{det_disp}</span><br>'
                f'<small style="color:#94a3b8;">Email: {email_disp}</small></div>',
                unsafe_allow_html=True,
            )


# ═════════════════════════════════════════════
# PAGE 5: ABOUT & SETUP
# ═════════════════════════════════════════════
elif active_page == "about":
    st.markdown(
        """
    <div class="hero-header">
        <div class="hero-pill">ℹ️ Architecture & Configuration</div>
        <h1>About TrustHire AI</h1>
        <p>Transparent, multi-layered cybersecurity defense against fraudulent job postings.</p>
    </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.markdown(
        """
### 🛡️ How TrustHire AI Works

1. **Contextual AI Analysis (`google-genai`)**: Evaluates job offers beyond keywords — catching deceptive framing, unrealistic salary promises, fake recruitment letters, phishing traps, and task scams in English, Hindi, Telugu, and Tamil.
2. **Deterministic Heuristic & Evidence Engine**: 18+ weighted threat checks extract exact verbatim sentences as evidence.
3. **3-State Company Verification**: Cross-checks domain consistency, DNS/TLS certificates, and Wikipedia/Wikidata records to classify companies fairly as **Verified**, **Unverified**, or **Suspicious** — never falsely accusing startups just because an automated domain guess missed.
4. **Safe Email & Passive URL Security**: Checks MX/SPF records, disposable providers, lookalike typosquatting, URL shorteners, and phishing parameters **without ever opening dangerous links** (with SSRF private-IP protection).
5. **Document & Screenshot Intelligence**: Supports image screenshots (Gemini Vision / Tesseract OCR with Pillow preprocessing) and PDF job descriptions (`pypdf` / Gemini Document AI).
        """
    )
    st.markdown("</div>", unsafe_allow_html=True)

    # Real runtime system status
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.markdown("#### ⚙️ Live Runtime Environment & API Configuration")

    def _has_pkg(mod_name: str) -> bool:
        try:
            __import__(mod_name)
            return True
        except ImportError:
            return False

    checks = [
        ("Gemini API Key (`GEMINI_API_KEY`)", bool(get_gemini_api_key(st.session_state.session_api_key))),
        ("Google GenAI SDK (`google-genai`)", _has_pkg("google.genai")),
        ("PDF Parser (`pypdf`)", _has_pkg("pypdf")),
        ("PDF Exporter (`fpdf2` — built-in fallback active if False)", _has_pkg("fpdf")),
        ("DNS MX/SPF (`dnspython` — socket fallback active if False)", _has_pkg("dns.resolver")),
        ("Local OCR (`pytesseract`)", TESSERACT_AVAILABLE),
    ]
    for label, ok in checks:
        icon = "✅" if ok else "⚠️"
        st.markdown(f"- {icon} **{label}**: `{'Ready' if ok else 'Not Configured / Optional Fallback'}`")

    st.markdown(
        """
#### 🔑 Configuring the Gemini API Key
Never store API keys in source code. Set `GEMINI_API_KEY` in your environment or a local `.env` file:
```bash
# PowerShell (Windows)
$env:GEMINI_API_KEY="your_api_key_here"
streamlit run app.py
```
Or copy `.env.example` to `.env` and add `GEMINI_API_KEY=your_api_key_here`.
        """
    )
    st.markdown("</div>", unsafe_allow_html=True)

    # Real usage summary (no fake stats)
    h_count = len(st.session_state.scan_history)
    r_count = len(st.session_state.scam_reports)
    flagged = sum(1 for x in st.session_state.scan_history if x.get("risk_level") in ("MEDIUM", "HIGH"))
    s1, s2, s3 = st.columns(3)
    for col, lbl, val in [
        (s1, "Your Total Scans", str(h_count)),
        (s2, "Medium/High Risk Flagged", str(flagged)),
        (s3, "Community Reports Logged", str(r_count)),
    ]:
        with col:
            st.markdown(
                f'<div class="kpi-card" style="text-align:center;">'
                f'<div class="kpi-label">{lbl}</div>'
                f'<div class="kpi-value" style="color:#38bdf8;">{val}</div></div>',
                unsafe_allow_html=True,
            )

    st.markdown(
        '<p style="text-align:center;color:#64748b;font-size:0.80rem;margin-top:24px;">'
        'Built with Python & Streamlit · 🛡️ TrustHire AI v2.0</p>',
        unsafe_allow_html=True,
    )
