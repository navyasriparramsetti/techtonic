"""Cybersecurity SaaS dark navy & electric blue UI theme, SVG assets, and safe HTML helpers."""

from __future__ import annotations

import html
import math
import streamlit as st


def inject_theme_css() -> None:
    """Inject modern dark navy & blue cybersecurity SaaS CSS."""
    st.markdown(
        """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&family=JetBrains+Mono:wght@400;600&display=swap');

html, body, [class*="st-"] {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
}
code, pre {
    font-family: 'JetBrains Mono', monospace;
}

.stApp {
    background:
        radial-gradient(ellipse at 15% 15%, rgba(37, 99, 235, 0.18) 0%, transparent 45%),
        radial-gradient(ellipse at 85% 10%, rgba(14, 165, 233, 0.14) 0%, transparent 40%),
        radial-gradient(ellipse at 50% 85%, rgba(30, 64, 175, 0.16) 0%, transparent 50%),
        linear-gradient(180deg, #040814 0%, #081024 45%, #060d1f 100%);
    background-attachment: fixed;
    color: #e2e8f0;
    min-height: 100vh;
}

#MainMenu, footer { visibility: hidden; }
header[data-testid="stHeader"] { background: transparent; }

section.main .block-container {
    position: relative;
    z-index: 1;
    padding-top: 1.5rem;
    max-width: 1180px;
}

section[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #070e20 0%, #0b1630 60%, #060c1c 100%);
    border-right: 1px solid rgba(56, 189, 248, 0.15);
    z-index: 2;
}
section[data-testid="stSidebar"] .stRadio > div { gap: 4px; }
section[data-testid="stSidebar"] .stRadio label {
    color: #cbd5e1 !important;
    font-weight: 500;
    padding: 10px 14px !important;
    border-radius: 10px;
    transition: all 0.2s ease;
}
section[data-testid="stSidebar"] .stRadio label:hover {
    background: rgba(56, 189, 248, 0.10);
    color: #f8fafc !important;
}

.glass-card {
    background: rgba(11, 20, 42, 0.78);
    border: 1px solid rgba(56, 189, 248, 0.16);
    border-radius: 18px;
    padding: 24px 26px;
    margin-bottom: 18px;
    backdrop-filter: blur(14px);
    box-shadow: 0 10px 30px rgba(2, 6, 23, 0.55);
    transition: border-color 0.25s ease, transform 0.25s ease, box-shadow 0.25s ease;
}
.glass-card:hover {
    border-color: rgba(56, 189, 248, 0.30);
    box-shadow: 0 14px 36px rgba(2, 6, 23, 0.70);
}

.kpi-card {
    background: linear-gradient(145deg, rgba(15, 27, 56, 0.9), rgba(9, 17, 36, 0.95));
    border: 1px solid rgba(59, 130, 246, 0.22);
    border-radius: 16px;
    padding: 20px 18px;
    text-align: left;
    transition: transform 0.25s ease, border-color 0.25s ease;
}
.kpi-card:hover {
    transform: translateY(-2px);
    border-color: rgba(56, 189, 248, 0.48);
}
.kpi-label {
    color: #94a3b8;
    font-size: 0.76rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.8px;
}
.kpi-value {
    font-size: 2.1rem;
    font-weight: 800;
    color: #f8fafc;
    margin-top: 6px;
    line-height: 1.1;
}
.kpi-sub {
    color: #64748b;
    font-size: 0.78rem;
    margin-top: 6px;
}

.divider {
    border: none;
    height: 1px;
    background: linear-gradient(90deg, transparent, rgba(56, 189, 248, 0.35), transparent);
    margin: 22px 0;
}

.hero-header {
    text-align: center;
    padding: 12px 0 18px;
}
.hero-pill {
    display: inline-block;
    padding: 5px 14px;
    border-radius: 999px;
    background: rgba(37, 99, 235, 0.16);
    border: 1px solid rgba(96, 165, 250, 0.35);
    color: #93c5fd;
    font-size: 0.75rem;
    font-weight: 700;
    letter-spacing: 0.9px;
    text-transform: uppercase;
    margin-bottom: 10px;
}
.hero-header h1 {
    font-size: 2.55rem;
    font-weight: 900;
    margin: 0 0 8px 0;
    letter-spacing: -0.6px;
    color: #f8fafc;
}
.hero-header p {
    color: #94a3b8;
    font-size: 1.0rem;
    max-width: 680px;
    margin: 0 auto;
    line-height: 1.6;
}

.status-banner {
    border-radius: 14px;
    padding: 18px 22px;
    margin: 10px 0 16px;
    display: flex;
    align-items: flex-start;
    gap: 14px;
}
.status-verified {
    background: rgba(16, 185, 129, 0.09);
    border: 1px solid rgba(16, 185, 129, 0.40);
}
.status-unverified {
    background: rgba(56, 189, 248, 0.08);
    border: 1px solid rgba(56, 189, 248, 0.35);
}
.status-suspicious {
    background: rgba(239, 68, 68, 0.10);
    border: 1px solid rgba(239, 68, 68, 0.45);
}

.flag-item {
    background: rgba(239, 68, 68, 0.07);
    border-left: 4px solid #ef4444;
    padding: 12px 16px;
    border-radius: 0 12px 12px 0;
    margin-bottom: 10px;
    color: #fecaca;
    font-size: 0.90rem;
}
.flag-warn {
    background: rgba(245, 158, 11, 0.08);
    border-left: 4px solid #f59e0b;
    padding: 12px 16px;
    border-radius: 0 12px 12px 0;
    margin-bottom: 10px;
    color: #fde68a;
    font-size: 0.90rem;
}
.flag-safe {
    background: rgba(16, 185, 129, 0.08);
    border-left: 4px solid #10b981;
    padding: 12px 16px;
    border-radius: 0 12px 12px 0;
    margin-bottom: 10px;
    color: #a7f3d0;
    font-size: 0.90rem;
}
.flag-info {
    background: rgba(56, 189, 248, 0.08);
    border-left: 4px solid #38bdf8;
    padding: 12px 16px;
    border-radius: 0 12px 12px 0;
    margin-bottom: 10px;
    color: #bae6fd;
    font-size: 0.90rem;
}

.evidence-card {
    background: rgba(15, 23, 42, 0.85);
    border: 1px solid rgba(248, 113, 113, 0.25);
    border-radius: 12px;
    padding: 14px 16px;
    margin-bottom: 10px;
}
.evidence-quote {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.83rem;
    color: #fca5a5;
    background: rgba(239, 68, 68, 0.10);
    padding: 8px 12px;
    border-radius: 8px;
    margin-bottom: 8px;
    word-break: break-word;
}
.evidence-why {
    color: #cbd5e1;
    font-size: 0.87rem;
}

.scam-word {
    background: rgba(239, 68, 68, 0.26);
    color: #fecaca;
    padding: 1px 6px;
    border-radius: 5px;
    font-weight: 700;
    border: 1px solid rgba(239, 68, 68, 0.35);
}

.ai-box {
    background: rgba(10, 18, 38, 0.85);
    border: 1px solid rgba(59, 130, 246, 0.25);
    border-radius: 14px;
    padding: 18px 20px;
    color: #dbeafe;
    line-height: 1.7;
    font-size: 0.92rem;
}

.feature-item {
    background: rgba(15, 27, 56, 0.6);
    border: 1px solid rgba(56, 189, 248, 0.16);
    border-radius: 12px;
    padding: 15px 18px;
    margin-bottom: 10px;
    color: #cbd5e1;
    font-size: 0.90rem;
    transition: all 0.2s ease;
}
.feature-item:hover {
    background: rgba(30, 58, 138, 0.25);
    border-color: rgba(56, 189, 248, 0.40);
    transform: translateX(3px);
}

.disclaimer-box {
    background: rgba(15, 23, 42, 0.75);
    border: 1px solid rgba(100, 116, 139, 0.3);
    border-radius: 12px;
    padding: 12px 16px;
    color: #94a3b8;
    font-size: 0.80rem;
    margin-top: 12px;
}

div.stButton > button[kind="primary"], div.stDownloadButton > button {
    background: linear-gradient(135deg, #1d4ed8 0%, #2563eb 55%, #0284c7 100%) !important;
    color: #ffffff !important;
    border: 1px solid rgba(147, 197, 253, 0.28) !important;
    border-radius: 12px !important;
    font-weight: 700 !important;
    font-size: 0.95rem !important;
    padding: 0.6rem 1.4rem !important;
    box-shadow: 0 6px 20px rgba(37, 99, 235, 0.32) !important;
    transition: all 0.2s ease !important;
}
div.stButton > button[kind="primary"]:hover, div.stDownloadButton > button:hover {
    transform: translateY(-1px) !important;
    box-shadow: 0 10px 26px rgba(37, 99, 235, 0.48) !important;
}
div.stButton > button:not([kind="primary"]) {
    background: rgba(15, 27, 56, 0.75) !important;
    border: 1px solid rgba(56, 189, 248, 0.25) !important;
    border-radius: 12px !important;
    color: #bae6fd !important;
    font-weight: 600 !important;
}
div.stButton > button:not([kind="primary"]):hover {
    background: rgba(30, 58, 138, 0.35) !important;
    border-color: rgba(56, 189, 248, 0.5) !important;
}

.stTextArea textarea, .stTextInput input, .stSelectbox > div > div {
    background: rgba(8, 15, 34, 0.88) !important;
    border: 1px solid rgba(56, 189, 248, 0.25) !important;
    border-radius: 12px !important;
    color: #f1f5f9 !important;
}
.stTextArea textarea:focus, .stTextInput input:focus {
    border-color: #38bdf8 !important;
    box-shadow: 0 0 0 2px rgba(56, 189, 248, 0.25) !important;
}
</style>
        """,
        unsafe_allow_html=True,
    )


def render_sidebar_logo(tagline: str) -> None:
    """Render the custom TrustHire AI SVG shield logo in the sidebar."""
    safe_tagline = html.escape(tagline)
    st.markdown(
        f"""
    <div style="text-align:center; padding:14px 0 8px;">
        <div style="margin-bottom:8px;">
            <svg width="68" height="68" viewBox="0 0 72 72" fill="none" xmlns="http://www.w3.org/2000/svg">
                <defs>
                    <linearGradient id="shieldOuter" x1="0" y1="0" x2="72" y2="72">
                        <stop offset="0%" stop-color="#bae6fd"/>
                        <stop offset="45%" stop-color="#3b82f6"/>
                        <stop offset="100%" stop-color="#1e3a8a"/>
                    </linearGradient>
                    <linearGradient id="shieldFill" x1="12" y1="8" x2="60" y2="64">
                        <stop offset="0%" stop-color="#0f2550"/>
                        <stop offset="100%" stop-color="#061028"/>
                    </linearGradient>
                </defs>
                <path d="M36 3 L65 16 V34 C65 52 52 62 36 68 C20 62 7 52 7 34 V16 Z" fill="url(#shieldOuter)" stroke="#93c5fd" stroke-width="1"/>
                <path d="M36 7 L61 18 V34 C61 50 50 59 36 64 C22 59 11 50 11 34 V18 Z" fill="url(#shieldFill)"/>
                <rect x="23" y="24" width="26" height="16" rx="2.5" fill="none" stroke="#93c5fd" stroke-width="2.2"/>
                <path d="M31 24 V21 C31 18.8 32.8 17.5 36 17.5 C39.2 17.5 41 18.8 41 21 V24" fill="none" stroke="#93c5fd" stroke-width="2"/>
                <path d="M25 46 L33 53 L50 37" fill="none" stroke="#38bdf8" stroke-width="3.6" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
        </div>
        <h2 style="margin:0; font-weight:900; font-size:1.55rem; letter-spacing:-0.4px;">
            <span style="color:#f8fafc;">Trust</span><span style="color:#3b82f6;">Hire</span>
            <span style="color:#38bdf8;">AI</span>
        </h2>
        <p style="color:#7dd3fc; font-size:0.72rem; margin-top:4px; letter-spacing:0.8px; text-transform:uppercase;">
            {safe_tagline}
        </p>
    </div>
        """,
        unsafe_allow_html=True,
    )


def render_risk_gauge(score: int, risk_label_text: str) -> None:
    """Render an animated semicircular risk-score gauge with needle."""
    score = max(0, min(100, int(score)))
    r = 82
    cx, cy = 120, 118
    semi_circ = math.pi * r
    filled = (score / 100) * semi_circ
    remaining = semi_circ - filled

    angle_deg = 180 - (score / 100) * 180
    angle_rad = math.radians(angle_deg)
    tip_x = cx + (r - 10) * math.cos(angle_rad)
    tip_y = cy - (r - 10) * math.sin(angle_rad)
    base_len = 6
    perp_rad = angle_rad + math.pi / 2
    base1_x = cx + base_len * math.cos(perp_rad)
    base1_y = cy - base_len * math.sin(perp_rad)
    base2_x = cx - base_len * math.cos(perp_rad)
    base2_y = cy + base_len * math.sin(perp_rad)

    if score <= 30:
        score_color, badge_bg, badge_border = "#10b981", "rgba(16,185,129,0.16)", "rgba(16,185,129,0.5)"
    elif score <= 60:
        score_color, badge_bg, badge_border = "#f59e0b", "rgba(245,158,11,0.16)", "rgba(245,158,11,0.5)"
    else:
        score_color, badge_bg, badge_border = "#ef4444", "rgba(239,68,68,0.16)", "rgba(239,68,68,0.55)"

    safe_label = html.escape(risk_label_text)
    st.markdown(
        f"""
    <div style="text-align:center; padding:8px 0 4px;">
      <svg width="240" height="156" viewBox="0 0 240 156">
        <defs>
          <linearGradient id="meterGrad" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stop-color="#10b981"/>
            <stop offset="45%" stop-color="#f59e0b"/>
            <stop offset="100%" stop-color="#ef4444"/>
          </linearGradient>
        </defs>
        <path d="M {cx - r} {cy} A {r} {r} 0 0 1 {cx + r} {cy}"
              fill="none" stroke="rgba(148,163,184,0.14)" stroke-width="18" stroke-linecap="round"/>
        <path d="M {cx - r} {cy} A {r} {r} 0 0 1 {cx + r} {cy}"
              fill="none" stroke="url(#meterGrad)" stroke-width="18" stroke-linecap="round"
              stroke-dasharray="{semi_circ:.2f}" stroke-dashoffset="{remaining:.2f}"/>
        <polygon points="{tip_x:.1f},{tip_y:.1f} {base1_x:.1f},{base1_y:.1f} {base2_x:.1f},{base2_y:.1f}"
                 fill="#f8fafc"/>
        <circle cx="{cx}" cy="{cy}" r="8" fill="#0f172a" stroke="#f8fafc" stroke-width="2.5"/>
        <circle cx="{cx}" cy="{cy}" r="3" fill="{score_color}"/>
        <text x="{cx - 6}" y="{cy - 20}" text-anchor="middle"
              fill="{score_color}" font-size="38" font-weight="900" font-family="Inter,sans-serif">{score}</text>
        <text x="{cx + 24}" y="{cy - 20}" text-anchor="start"
              fill="#64748b" font-size="16" font-weight="600" font-family="Inter,sans-serif">/100</text>
      </svg>
      <div style="margin-top:-6px;">
        <span style="display:inline-block; padding:6px 22px; border-radius:999px;
              background:{badge_bg}; border:1px solid {badge_border};
              color:{score_color}; font-weight:800; font-size:0.86rem; letter-spacing:0.8px;">
          {safe_label}
        </span>
      </div>
    </div>
        """,
        unsafe_allow_html=True,
    )
