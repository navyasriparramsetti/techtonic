"""Screenshot OCR (with preprocessing + Gemini Vision) and PDF document extraction with validation."""

from __future__ import annotations

import io
import re
import zlib

from .ai_engine import extract_document_with_gemini
from .config import MAX_UPLOAD_BYTES

try:
    from PIL import Image, ImageFilter, ImageOps
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False

try:
    import pytesseract
    TESSERACT_AVAILABLE = True
except ImportError:
    TESSERACT_AVAILABLE = False


IMAGE_SIGNATURES = {
    b"\x89PNG\r\n\x1a\n": "image/png",
    b"\xff\xd8\xff": "image/jpeg",
    b"RIFF": "image/webp",
}


def validate_uploaded_file(uploaded_file, allowed_kinds: tuple[str, ...]) -> tuple[bytes | None, str | None, str | None]:
    """Validate uploaded file size and magic bytes. Returns (raw_bytes, mime_type, error)."""
    if uploaded_file is None:
        return None, None, "No file uploaded."

    raw_bytes = uploaded_file.getvalue() if hasattr(uploaded_file, "getvalue") else uploaded_file.read()
    if not raw_bytes:
        return None, None, "Uploaded file is empty."
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        return None, None, f"File exceeds maximum allowed size ({MAX_UPLOAD_BYTES // (1024 * 1024)} MB)."

    name = (getattr(uploaded_file, "name", "") or "").lower()

    if "pdf" in allowed_kinds and (name.endswith(".pdf") or raw_bytes.startswith(b"%PDF-")):
        if not raw_bytes.startswith(b"%PDF-"):
            return None, None, "Invalid PDF header — file does not appear to be a valid PDF."
        return raw_bytes, "application/pdf", None

    if "image" in allowed_kinds:
        detected_mime = None
        for sig, mime in IMAGE_SIGNATURES.items():
            if raw_bytes.startswith(sig):
                if mime == "image/webp" and b"WEBP" not in raw_bytes[:16]:
                    continue
                detected_mime = mime
                break
        if not detected_mime:
            return None, None, "Unsupported or corrupted image file. Please upload PNG, JPG, or WEBP."
        return raw_bytes, detected_mime, None

    return None, None, "Unsupported file type."


def _preprocess_image_for_ocr(image: "Image.Image") -> "Image.Image":
    """Enhance screenshot readability for OCR (EXIF rotate, upscale small images, grayscale, autocontrast)."""
    img = ImageOps.exif_transpose(image)
    if img.width < 1000:
        scale = max(2, int(1200 / max(1, img.width)))
        img = img.resize((img.width * scale, img.height * scale), Image.Resampling.LANCZOS)
    gray = ImageOps.grayscale(img)
    contrast = ImageOps.autocontrast(gray, cutoff=1)
    return contrast.filter(ImageFilter.SHARPEN)


def extract_text_from_screenshot(
    uploaded_file,
    session_api_key: str | None = None,
) -> dict:
    """Extract text from an uploaded screenshot using Tesseract OCR and/or Gemini Vision."""
    raw_bytes, mime_type, err = validate_uploaded_file(uploaded_file, ("image",))
    if err:
        return {"text": "", "visual_flags": [], "engine": "none", "error": err}

    if not PIL_AVAILABLE:
        return {
            "text": "",
            "visual_flags": [],
            "engine": "none",
            "error": "Pillow is not installed. Run: pip install Pillow",
        }

    # Validate image decodes cleanly
    try:
        image = Image.open(io.BytesIO(raw_bytes))
        image.verify()
        image = Image.open(io.BytesIO(raw_bytes))
    except Exception:
        return {"text": "", "visual_flags": [], "engine": "none", "error": "Failed to decode image file."}

    # 1. Try Gemini Vision when API key is configured (highest accuracy for chat/offer screenshots)
    gemini_res = extract_document_with_gemini(raw_bytes, mime_type or "image/png", session_api_key)
    if gemini_res.get("available") and gemini_res.get("extracted_text"):
        return {
            "text": gemini_res["extracted_text"],
            "visual_flags": gemini_res.get("visual_red_flags", []),
            "engine": "Gemini Multimodal Vision",
            "error": None,
        }

    # 2. Local OCR via pytesseract + preprocessing
    if TESSERACT_AVAILABLE:
        try:
            processed = _preprocess_image_for_ocr(image)
            text = pytesseract.image_to_string(processed).strip()
            if text:
                return {
                    "text": text,
                    "visual_flags": [],
                    "engine": "Tesseract OCR (with image preprocessing)",
                    "error": None,
                }
            return {
                "text": "",
                "visual_flags": [],
                "engine": "Tesseract OCR",
                "error": "No readable text detected in the screenshot.",
            }
        except Exception as exc:
            return {
                "text": "",
                "visual_flags": [],
                "engine": "Tesseract OCR",
                "error": (
                    f"Local Tesseract OCR unavailable ({exc}). "
                    "Install Tesseract-OCR or configure GEMINI_API_KEY for AI Vision OCR."
                ),
            }

    return {
        "text": "",
        "visual_flags": [],
        "engine": "none",
        "error": (
            "Screenshot OCR requires either GEMINI_API_KEY (for AI Vision OCR) or "
            "pytesseract + Tesseract-OCR installed locally."
        ),
    }


def _fallback_extract_pdf_text(raw_bytes: bytes) -> str:
    """Lightweight pure-Python PDF text extractor fallback when pypdf is not installed."""
    chunks: list[str] = []

    def _extract_tj_strings(stream_text: str) -> list[str]:
        found = re.findall(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj", stream_text)
        tj_arrays = re.findall(r"\[(.*?)\]\s*TJ", stream_text, flags=re.DOTALL)
        for arr in tj_arrays:
            found.extend(re.findall(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)", arr))
        cleaned = []
        for s in found:
            s = s.replace(r"\(", "(").replace(r"\)", ")").replace(r"\n", "\n").replace(r"\\", "\\")
            if s.strip():
                cleaned.append(s)
        return cleaned

    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw_bytes, flags=re.DOTALL):
        stream_bytes = match.group(1)
        decoded = ""
        try:
            decoded = zlib.decompress(stream_bytes).decode("latin-1", errors="ignore")
        except Exception:
            decoded = stream_bytes.decode("latin-1", errors="ignore")
        parts = _extract_tj_strings(decoded)
        if parts:
            chunks.append(" ".join(parts))

    return "\n".join(chunks).strip()


def extract_text_from_pdf(
    uploaded_file,
    session_api_key: str | None = None,
) -> dict:
    """Extract text from an uploaded PDF job description or offer letter."""
    raw_bytes, mime_type, err = validate_uploaded_file(uploaded_file, ("pdf",))
    if err:
        return {"text": "", "visual_flags": [], "engine": "none", "pages": 0, "error": err}

    # 1. Try pypdf if available
    try:
        from pypdf import PdfReader  # type: ignore

        reader = PdfReader(io.BytesIO(raw_bytes))
        pages_text = []
        for page in reader.pages[:25]:
            txt = page.extract_text() or ""
            if txt.strip():
                pages_text.append(txt.strip())
        combined = "\n\n".join(pages_text).strip()
        if combined:
            return {
                "text": combined,
                "visual_flags": [],
                "engine": f"pypdf ({len(reader.pages)} pages)",
                "pages": len(reader.pages),
                "error": None,
            }
    except ImportError:
        pass
    except Exception:
        pass

    # 2. Try Gemini Document Understanding if API key is configured (also works for scanned PDFs!)
    gemini_res = extract_document_with_gemini(raw_bytes, mime_type or "application/pdf", session_api_key)
    if gemini_res.get("available") and gemini_res.get("extracted_text"):
        return {
            "text": gemini_res["extracted_text"],
            "visual_flags": gemini_res.get("visual_red_flags", []),
            "engine": "Gemini Document AI",
            "pages": 1,
            "error": None,
        }

    # 3. Pure-Python PDF text stream fallback
    fallback_text = _fallback_extract_pdf_text(raw_bytes)
    if fallback_text:
        return {
            "text": fallback_text,
            "visual_flags": [],
            "engine": "Built-in PDF Stream Parser",
            "pages": 1,
            "error": None,
        }

    return {
        "text": "",
        "visual_flags": [],
        "engine": "none",
        "pages": 0,
        "error": (
            "Could not extract text from this PDF (it may be scanned or compressed). "
            "Install 'pypdf' (`pip install pypdf`) or configure GEMINI_API_KEY for scanned PDFs."
        ),
    }
