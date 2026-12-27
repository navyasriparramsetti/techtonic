"""Downloadable TXT and professional PDF report generation with pure-Python PDF fallback."""

from __future__ import annotations

from datetime import datetime


def _ascii_safe(text: str) -> str:
    """Normalize text for standard PDF Type1 Helvetica encoding."""
    if not text:
        return ""
    replacements = {
        "—": "-",
        "–": "-",
        "•": "*",
        "’": "'",
        "‘": "'",
        "“": '"',
        "”": '"',
        "₹": "Rs.",
    }
    for k, v in replacements.items():
        text = text.replace(k, v)
    return text.encode("latin-1", errors="replace").decode("latin-1")


def generate_report_txt(res: dict) -> str:
    """Generate a structured plain-text risk report."""
    ts = res.get("timestamp") or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cv = res.get("company_verification", {})
    es = res.get("email_security", {})
    us = res.get("url_security", {})

    lines = [
        "=" * 64,
        "          TrustHire AI - Job Scam Risk Assessment Report",
        "=" * 64,
        f"Generated      : {ts}",
        f"Risk Score     : {res.get('score', 0)}/100 ({res.get('risk_level', 'UNKNOWN')})",
        f"Category       : {res.get('scam_category', 'N/A')}",
        f"Company Status : {res.get('company_status', 'Unverified')}",
        "-" * 64,
        f"Company        : {res.get('company') or '(not provided)'}",
        f"Recruiter Email: {res.get('email') or '(not provided)'} [{es.get('status', 'N/A')}]",
        f"Job URL        : {res.get('url_checked') or '(not provided)'} [{us.get('status', 'N/A')}]",
        "",
        "SUMMARY:",
        res.get("explanation_summary", ""),
        "",
        "DETECTED RISK INDICATORS:",
    ]
    indicators = res.get("indicators", [])
    if indicators:
        for ind in indicators:
            lines.append(f"  - [{ind.get('severity', 'Info')}] {ind.get('title', '')}: {ind.get('explanation', '')}")
    else:
        lines.append("  - No major threat indicators detected.")

    evidence = res.get("evidence_quotes", [])
    if evidence:
        lines += ["", "EXTRACTED EVIDENCE FROM JOB TEXT:"]
        for ev in evidence:
            lines.append(f'  * "{ev.get("quote", "")}" -> {ev.get("why", "")}')

    lines += ["", "COMPANY / EMAIL / URL CHECKS:"]
    for item in cv.get("checks", []) + es.get("findings", []) + us.get("findings", []):
        lines.append(f"  - {item}")

    lines += ["", "RECOMMENDATIONS:"]
    for rec in res.get("recommendations", []):
        lines.append(f"  - {rec}")

    lines += [
        "",
        "-" * 64,
        res.get("disclaimer", "No automated system is 100% accurate. Always verify independently."),
        "=" * 64,
    ]
    return "\n".join(lines)


def _build_minimal_pdf(lines: list[str]) -> bytes:
    """Pure-Python multi-page valid PDF-1.4 writer (used when fpdf2 is not installed)."""
    wrapped: list[str] = []
    for raw in lines:
        s = _ascii_safe(raw)
        if not s:
            wrapped.append("")
            continue
        while len(s) > 88:
            split_at = s.rfind(" ", 0, 88)
            if split_at <= 0:
                split_at = 88
            wrapped.append(s[:split_at])
            s = s[split_at:].lstrip()
        wrapped.append(s)

    lines_per_page = 48
    pages_lines = [wrapped[i : i + lines_per_page] for i in range(0, len(wrapped), lines_per_page)] or [["TrustHire AI Report"]]

    objects: list[bytes] = []

    def add_obj(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    catalog_id = add_obj(b"")  # placeholder 1
    pages_id = add_obj(b"")    # placeholder 2
    font_regular_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    font_bold_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")

    page_ids: list[int] = []
    for page_idx, plines in enumerate(pages_lines):
        cmds = [
            "0.04 0.09 0.20 rg 0 740 612 52 re f",
            "BT /F2 15 Tf 1 1 1 rg 42 762 Td (TrustHire AI - Security Risk Assessment Report) Tj ET",
            f"BT /F1 8 Tf 0.75 0.85 0.98 rg 42 748 Td (Page {page_idx + 1} of {len(pages_lines)}) Tj ET",
        ]
        y = 716
        for idx, ln in enumerate(plines):
            esc = ln.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            is_heading = ln.isupper() and len(ln) > 3 and not ln.startswith(" ")
            font = "/F2" if is_heading else "/F1"
            size = 10 if is_heading else 9
            color = "0.08 0.24 0.52 rg" if is_heading else "0.12 0.15 0.22 rg"
            cmds.append(f"BT {font} {size} Tf {color} 42 {y} Td ({esc}) Tj ET")
            y -= 14

        stream_data = "\n".join(cmds).encode("latin-1", errors="replace")
        content_id = add_obj(
            f"<< /Length {len(stream_data)} >>\nstream\n".encode("ascii") + stream_data + b"\nendstream"
        )
        page_id = add_obj(
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 {font_regular_id} 0 R /F2 {font_bold_id} 0 R >> >> "
            f"/Contents {content_id} 0 R >>".encode("ascii")
        )
        page_ids.append(page_id)

    kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[catalog_id - 1] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("ascii")
    objects[pages_id - 1] = f"<< /Type /Pages /Kids [{kids_str}] /Count {len(page_ids)} >>".encode("ascii")

    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for i, obj in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{i} 0 obj\n".encode("ascii"))
        out.extend(obj)
        out.extend(b"\nendobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def generate_report_pdf(res: dict) -> bytes:
    """Generate a professional PDF assessment report using fpdf2 if available, else built-in PDF writer."""
    try:
        from fpdf import FPDF  # type: ignore

        pdf = FPDF()
        pdf.set_auto_page_break(auto=True, margin=15)
        pdf.add_page()

        # Header banner
        pdf.set_fill_color(10, 22, 48)
        pdf.rect(0, 0, 210, 32, "F")
        pdf.set_text_color(255, 255, 255)
        pdf.set_font("Helvetica", "B", 18)
        pdf.set_xy(14, 9)
        pdf.cell(0, 8, "TrustHire AI - Job Scam Risk Report", ln=True)
        pdf.set_font("Helvetica", "", 10)
        pdf.set_xy(14, 19)
        pdf.cell(0, 6, _ascii_safe(f"Generated: {res.get('timestamp', '')}  |  Category: {res.get('scam_category', 'N/A')}"))

        pdf.set_y(40)
        pdf.set_text_color(20, 30, 50)

        # Risk summary box
        score = int(res.get("score", 0))
        level = res.get("risk_level", "UNKNOWN")
        if score <= 30:
            pdf.set_fill_color(220, 252, 231)
        elif score <= 60:
            pdf.set_fill_color(254, 243, 199)
        else:
            pdf.set_fill_color(254, 226, 226)
        pdf.set_font("Helvetica", "B", 13)
        pdf.cell(0, 11, _ascii_safe(f"Overall Risk Score: {score}/100 ({level} RISK)   |   Company Status: {res.get('company_status', 'Unverified')}"), ln=True, fill=True)
        pdf.ln(4)

        def section_title(title: str) -> None:
            pdf.set_font("Helvetica", "B", 11)
            pdf.set_text_color(29, 78, 216)
            pdf.cell(0, 8, _ascii_safe(title), ln=True)
            pdf.set_text_color(30, 41, 59)
            pdf.set_font("Helvetica", "", 10)

        section_title("Submitted Details")
        pdf.multi_cell(
            0,
            6,
            _ascii_safe(
                f"Company: {res.get('company') or '(not provided)'}\n"
                f"Recruiter Email: {res.get('email') or '(not provided)'} ({res.get('email_security', {}).get('status', 'N/A')})\n"
                f"Job URL: {res.get('url_checked') or '(not provided)'} ({res.get('url_security', {}).get('status', 'N/A')})"
            ),
        )
        pdf.ln(3)

        section_title("Analysis Summary")
        pdf.multi_cell(0, 6, _ascii_safe(res.get("explanation_summary", "")))
        pdf.ln(3)

        section_title("Detected Risk Indicators")
        inds = res.get("indicators", [])
        if inds:
            for ind in inds:
                pdf.multi_cell(0, 6, _ascii_safe(f"- [{ind.get('severity', 'Info')}] {ind.get('title', '')}: {ind.get('explanation', '')}"))
        else:
            pdf.multi_cell(0, 6, "- No major threat indicators detected.")
        pdf.ln(3)

        evs = res.get("evidence_quotes", [])
        if evs:
            section_title("Evidence From Job Description")
            for ev in evs[:8]:
                pdf.multi_cell(0, 6, _ascii_safe(f'* "{ev.get("quote", "")}" -> {ev.get("why", "")}'))
            pdf.ln(3)

        section_title("Verification & Telemetry")
        all_checks = (
            res.get("company_verification", {}).get("checks", [])
            + res.get("email_security", {}).get("findings", [])
            + res.get("url_security", {}).get("findings", [])
        )
        for chk in all_checks:
            pdf.multi_cell(0, 6, _ascii_safe(f"- {chk}"))
        pdf.ln(3)

        section_title("Safety Recommendations")
        for rec in res.get("recommendations", [])[:6]:
            pdf.multi_cell(0, 6, _ascii_safe(f"- {rec}"))
        pdf.ln(4)

        pdf.set_font("Helvetica", "I", 8)
        pdf.set_text_color(100, 116, 139)
        pdf.multi_cell(0, 5, _ascii_safe(res.get("disclaimer", "")))
        return bytes(pdf.output())
    except ImportError:
        return _build_minimal_pdf(generate_report_txt(res).splitlines())
    except Exception:
        return _build_minimal_pdf(generate_report_txt(res).splitlines())
