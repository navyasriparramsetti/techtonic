"""Real AI contextual scam analysis using the Google Gemini API (google-genai SDK)."""

from __future__ import annotations

import base64
import json
from typing import List

from pydantic import BaseModel, Field

from .config import get_gemini_api_key, get_gemini_model


class EvidenceItem(BaseModel):
    quote: str = Field(description="Exact short verbatim quote from the job posting.")
    why_suspicious: str = Field(description="Simple explanation of why this quote is suspicious.")


class ScamAnalysisOutput(BaseModel):
    ai_risk_score: int = Field(ge=0, le=100, description="Contextual scam risk score from 0 to 100.")
    scam_category: str = Field(
        description=(
            "Primary category such as 'Advance Fee / Payment Scam', 'Fake Recruitment / Impersonation', "
            "'Phishing / Credential Harvesting', 'Task / Crypto / MLM Scam', 'Misleading / Vague Posting', "
            "or 'Likely Legitimate'."
        )
    )
    tactics_detected: List[str] = Field(
        default_factory=list,
        description="List of specific deceptive tactics detected (e.g., fake salary promises, payment demands).",
    )
    simple_explanation: str = Field(
        description="Clear, plain-language explanation of the assessment for a job seeker."
    )
    evidence: List[EvidenceItem] = Field(
        default_factory=list,
        description="Verbatim evidence snippets from the job description.",
    )
    legitimacy_signals: List[str] = Field(
        default_factory=list,
        description="Any positive / legitimate hiring signals observed.",
    )
    recommendations: List[str] = Field(
        default_factory=list,
        description="Practical next steps for the user.",
    )


class MultimodalExtractionOutput(BaseModel):
    extracted_text: str = Field(description="All visible job posting text extracted from the image or PDF.")
    visual_red_flags: List[str] = Field(
        default_factory=list,
        description="Visual or layout cues (e.g., WhatsApp chat screenshot, mismatched logo, edited offer letter).",
    )


LANG_INSTRUCTION = {
    "en": "Write simple_explanation, why_suspicious, legitimacy_signals, and recommendations in clear English.",
    "hi": "Write simple_explanation, why_suspicious, legitimacy_signals, and recommendations in simple Hindi (हिन्दी). Keep verbatim 'quote' in its original language.",
    "te": "Write simple_explanation, why_suspicious, legitimacy_signals, and recommendations in simple Telugu (తెలుగు). Keep verbatim 'quote' in its original language.",
    "ta": "Write simple_explanation, why_suspicious, legitimacy_signals, and recommendations in simple Tamil (தமிழ்). Keep verbatim 'quote' in its original language.",
}


def _extract_json_text(raw_text: str) -> str:
    """Strip markdown code fences if a model wraps JSON."""
    cleaned = (raw_text or "").strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.split("\n", 1)[-1]
        if cleaned.endswith("```"):
            cleaned = cleaned.rsplit("```", 1)[0]
    return cleaned.strip()


def _call_gemini_structured(
    client,
    model_name: str,
    prompt_input,
    system_instruction: str,
    schema_cls: type[BaseModel],
):
    """Call Gemini using current Interactions API with safe fallback for older 1.x SDK builds."""
    schema_dict = schema_cls.model_json_schema()

    # Primary: Current Google GenAI SDK (>= 3.8.0) Interactions API
    try:
        interaction = client.interactions.create(
            model=model_name,
            input=prompt_input,
            system_instruction=system_instruction,
            response_format={
                "type": "text",
                "mime_type": "application/json",
                "schema": schema_dict,
            },
            store=False,
        )
        out_text = getattr(interaction, "output_text", None)
        if not out_text and getattr(interaction, "outputs", None):
            out_text = getattr(interaction.outputs[-1], "text", None)
        if out_text:
            return schema_cls.model_validate_json(_extract_json_text(out_text))
    except TypeError:
        pass
    except Exception as exc:
        # If the server rejects an older SDK payload shape or model alias on interactions, try generate_content
        err_str = str(exc).lower()
        if "api_key" in err_str or "permission" in err_str or "quota" in err_str:
            raise

    # Compatibility path for google-genai 1.x local installations
    from google.genai import types

    if isinstance(prompt_input, list):
        parts = []
        for item in prompt_input:
            if item.get("type") == "text":
                parts.append(types.Part.from_text(text=item["text"]))
            elif item.get("type") in ("image", "document") and item.get("data"):
                raw_bytes = base64.b64decode(item["data"])
                parts.append(types.Part.from_bytes(data=raw_bytes, mime_type=item["mime_type"]))
        contents = parts
    else:
        contents = prompt_input

    response = client.models.generate_content(
        model=model_name,
        contents=contents,
        config=types.GenerateContentConfig(
            system_instruction=system_instruction,
            response_mime_type="application/json",
            response_schema=schema_cls,
            temperature=0.2,
        ),
    )
    return schema_cls.model_validate_json(_extract_json_text(response.text))


def analyze_job_with_gemini(
    job_text: str,
    company: str = "",
    email: str = "",
    url: str = "",
    lang_code: str = "en",
    session_api_key: str | None = None,
) -> dict:
    """Run real contextual scam detection using Gemini API. Never fakes output if key is missing."""
    api_key = get_gemini_api_key(session_api_key)
    if not api_key:
        return {
            "available": False,
            "model": None,
            "error": (
                "Gemini API key not configured. Set GEMINI_API_KEY in your environment "
                "or enter a session key in the sidebar to enable live AI contextual analysis."
            ),
        }

    try:
        from google import genai
    except ImportError:
        return {
            "available": False,
            "model": None,
            "error": "google-genai package is not installed. Run: pip install -U google-genai",
        }

    model_name = get_gemini_model()
    lang_note = LANG_INSTRUCTION.get(lang_code, LANG_INSTRUCTION["en"])

    system_instruction = (
        "You are TrustHire AI, a senior cybersecurity analyst specializing in employment fraud, "
        "recruitment phishing, advance-fee job scams, and task scams. "
        "Analyze the job posting contextually — do NOT rely only on keywords. "
        "Evaluate salary realism vs role/experience, hiring workflow legitimacy, payment or KYC demands, "
        "impersonation/phishing cues, and deceptive framing. "
        "Never claim 100% certainty. Only quote text actually present in the input. "
        + lang_note
    )

    user_prompt = (
        "Analyze the following job opportunity for scam risk:\n\n"
        f"- Claimed Company: {company or '(not provided)'}\n"
        f"- Recruiter Email: {email or '(not provided)'}\n"
        f"- Job URL: {url or '(not provided)'}\n\n"
        f"Job Description / Message:\n\"\"\"\n{(job_text or '')[:12000]}\n\"\"\""
    )

    try:
        client = genai.Client(api_key=api_key)
        parsed: ScamAnalysisOutput = _call_gemini_structured(
            client=client,
            model_name=model_name,
            prompt_input=user_prompt,
            system_instruction=system_instruction,
            schema_cls=ScamAnalysisOutput,
        )
        data = parsed.model_dump()
        data["available"] = True
        data["model"] = model_name
        data["error"] = None
        return data
    except Exception as exc:
        return {
            "available": False,
            "model": model_name,
            "error": f"Gemini AI request failed ({type(exc).__name__}): {str(exc)[:240]}",
        }


def extract_document_with_gemini(
    file_bytes: bytes,
    mime_type: str,
    session_api_key: str | None = None,
) -> dict:
    """Use Gemini multimodal vision/document understanding to extract text & visual cues."""
    api_key = get_gemini_api_key(session_api_key)
    if not api_key:
        return {"available": False, "extracted_text": "", "visual_red_flags": [], "error": "No GEMINI_API_KEY configured."}

    try:
        from google import genai
    except ImportError:
        return {"available": False, "extracted_text": "", "visual_red_flags": [], "error": "google-genai not installed."}

    model_name = get_gemini_model()
    b64_data = base64.b64encode(file_bytes).decode("utf-8")
    block_type = "document" if mime_type == "application/pdf" else "image"

    prompt_input = [
        {
            "type": "text",
            "text": (
                "Extract ALL text from this job posting screenshot or PDF accurately. "
                "Also note any visual red flags (e.g., WhatsApp/Telegram chat UI, mismatched corporate logos, "
                "QR codes asking for payment, poor formatting typical of fake offer letters)."
            ),
        },
        {
            "type": block_type,
            "data": b64_data,
            "mime_type": mime_type,
        },
    ]

    try:
        client = genai.Client(api_key=api_key)
        parsed: MultimodalExtractionOutput = _call_gemini_structured(
            client=client,
            model_name=model_name,
            prompt_input=prompt_input,
            system_instruction="Accurately transcribe job posting documents/screenshots and flag visual fraud cues.",
            schema_cls=MultimodalExtractionOutput,
        )
        return {
            "available": True,
            "extracted_text": parsed.extracted_text.strip(),
            "visual_red_flags": parsed.visual_red_flags,
            "error": None,
        }
    except Exception as exc:
        return {
            "available": False,
            "extracted_text": "",
            "visual_red_flags": [],
            "error": f"Gemini multimodal extraction failed: {str(exc)[:220]}",
        }
