"""Automated unit & integration tests for TrustHire AI core modules."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from PIL import Image

from modules import storage
from modules.company_verifier import verify_company
from modules.config import SAMPLE_JOBS
from modules.document_parser import extract_text_from_pdf, validate_uploaded_file
from modules.i18n import LANGUAGES, t
from modules.report_generator import generate_report_pdf, generate_report_txt
from modules.risk_engine import assess_job_posting
from modules.rule_engine import highlight_scam_words_safe, run_rule_analysis
from modules.security_checks import analyze_email_security, analyze_url_safety


class _DummyUpload:
    def __init__(self, name: str, data: bytes):
        self.name = name
        self._data = data

    def getvalue(self) -> bytes:
        return self._data


class TestTrustHireCore(unittest.TestCase):
    def test_rule_engine_scam_vs_legit(self):
        scam = SAMPLE_JOBS["🚨 Registration Fee & Fake Offer Scam"]
        res_scam = run_rule_analysis(scam["text"], company=scam["company"])
        self.assertGreaterEqual(res_scam["rule_score"], 60)
        self.assertTrue(any(i.severity == "Critical" for i in res_scam["indicators"]))
        self.assertTrue(any(i.evidence for i in res_scam["indicators"]))

        legit = SAMPLE_JOBS["✅ Legitimate Software Engineer Posting"]
        res_legit = run_rule_analysis(legit["text"], company=legit["company"])
        self.assertLessEqual(res_legit["rule_score"], 20)
        self.assertTrue(len(res_legit["legitimacy_signals"]) >= 1)

    def test_xss_escaping_in_highlighter(self):
        payload = '<script>alert("xss")</script> Pay registration fee now!'
        highlighted = highlight_scam_words_safe(payload)
        self.assertNotIn("<script>", highlighted)
        self.assertIn("&lt;script&gt;", highlighted)
        self.assertIn('<span class="scam-word">registration fee</span>', highlighted.lower())

    def test_email_security_checks(self):
        bad_fmt = analyze_email_security("not-an-email")
        self.assertEqual(bad_fmt["status"], "Risky")

        disp = analyze_email_security("hr@yopmail.com", "Apex Digital")
        self.assertEqual(disp["status"], "Risky")
        self.assertGreaterEqual(disp["risk_points"], 20)

        impersonation = analyze_email_security("tcs.hr@gmail.com", "TCS Global")
        self.assertEqual(impersonation["status"], "Risky")

    def test_url_safety_passive_and_ssrf_guard(self):
        js_url = analyze_url_safety("javascript:alert(1)")
        self.assertEqual(js_url["status"], "Dangerous")

        ssrf_url = analyze_url_safety("http://127.0.0.1:8080/admin")
        self.assertEqual(ssrf_url["status"], "Dangerous")

        typosquat = analyze_url_safety("http://inf0sys-careers.click/verify-kyc-otp", "Infosys")
        self.assertEqual(typosquat["status"], "Dangerous")
        self.assertGreaterEqual(typosquat["risk_points"], 20)

    def test_company_verification_three_states(self):
        # Unknown local startup with no DNS/internet required shouldn't be marked Suspicious/Fake
        with patch("modules.company_verifier._query_wikipedia_company", return_value={"found": False}), \
             patch("modules.company_verifier._resolve_domain_dns", return_value=(False, [])):
            res_unverified = verify_company("Local Sunrise Crafts Pvt Ltd")
        self.assertEqual(res_unverified["status"], "Unverified")
        self.assertLessEqual(res_unverified["risk_points"], 15)

        # Known brand using gmail + suspicious URL -> Suspicious
        with patch("modules.company_verifier._query_wikipedia_company", return_value={"found": False}), \
             patch("modules.company_verifier._resolve_domain_dns", return_value=(False, [])):
            res_suspicious = verify_company(
                "TCS Recruitment",
                email="hr@gmail.com",
                job_url="http://tcs-hiring-portal.xyz/apply",
            )
        self.assertEqual(res_suspicious["status"], "Suspicious")

    def test_risk_assessment_and_pdf_export(self):
        scam = SAMPLE_JOBS["⚠️ Phishing / KYC Credential Trap"]
        with patch("modules.company_verifier._query_wikipedia_company", return_value={"found": False}), \
             patch("modules.company_verifier._resolve_domain_dns", return_value=(False, [])), \
             patch("modules.security_checks._check_mx_records", return_value=(False, "mocked")), \
             patch("modules.ai_engine.get_gemini_api_key", return_value=""):
            assessment = assess_job_posting(
                job_text=scam["text"],
                company=scam["company"],
                email=scam["email"],
                job_url=scam["url"],
                lang_code="en",
            )

        self.assertEqual(assessment["risk_level"], "HIGH")
        self.assertGreaterEqual(assessment["score"], 61)
        self.assertIn("100%", assessment["disclaimer"])
        self.assertFalse(assessment["ai_analysis"]["available"])

        txt = generate_report_txt(assessment)
        self.assertIn("TrustHire AI", txt)
        pdf_bytes = generate_report_pdf(assessment)
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        self.assertGreater(len(pdf_bytes), 400)

    def test_file_validation_and_pdf_fallback_extraction(self):
        bad_pdf = _DummyUpload("fake.pdf", b"NOT_A_PDF")
        _, _, err = validate_uploaded_file(bad_pdf, ("pdf",))
        self.assertIsNotNone(err)

        # Generate a real minimal PDF via report_generator and extract text back
        sample_pdf_bytes = generate_report_pdf({
            "timestamp": "2026-12-26 20:00:00",
            "score": 82,
            "risk_level": "HIGH",
            "scam_category": "Payment Scam",
            "company": "Acme Scam",
            "company_status": "Suspicious",
            "explanation_summary": "Registration fee requested via UPI.",
            "indicators": [],
            "evidence_quotes": [],
            "recommendations": ["Do not pay fees."],
            "disclaimer": "Not 100% accurate.",
        })
        good_pdf = _DummyUpload("offer.pdf", sample_pdf_bytes)
        pdf_res = extract_text_from_pdf(good_pdf)
        self.assertIsNone(pdf_res["error"])
        self.assertIn("TrustHire", pdf_res["text"])

        # Valid PNG upload check
        buf = io.BytesIO()
        Image.new("RGB", (40, 40), color=(10, 20, 40)).save(buf, format="PNG")
        good_png = _DummyUpload("shot.png", buf.getvalue())
        raw, mime, img_err = validate_uploaded_file(good_png, ("image",))
        self.assertIsNone(img_err)
        self.assertEqual(mime, "image/png")
        self.assertGreater(len(raw), 10)

    def test_storage_and_i18n(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            with patch.object(storage, "DATA_DIR", tmp_dir), \
                 patch.object(storage, "HISTORY_FILE", tmp_dir / "h.json"), \
                 patch.object(storage, "REPORTS_FILE", tmp_dir / "r.json"):
                hist = storage.append_scan_history({"company": "TestCo", "score": 15, "risk_level": "LOW"})
                self.assertEqual(len(hist), 1)
                hist = storage.delete_scan_entry(0, hist)
                self.assertEqual(len(hist), 0)

                reps = storage.save_scam_report({"company": "ScamCo", "details": "Asked for fee"})
                self.assertEqual(len(reps), 1)

        for code in LANGUAGES.values():
            self.assertTrue(bool(t(code, "tagline")))
            self.assertTrue(len(t(code, "safety_tips")) >= 3)


if __name__ == "__main__":
    unittest.main()
