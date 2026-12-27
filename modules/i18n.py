"""Internationalization (English & Indian languages) for TrustHire AI."""

from __future__ import annotations

LANGUAGES = {
    "English": "en",
    "हिन्दी (Hindi)": "hi",
    "తెలుగు (Telugu)": "te",
    "தமிழ் (Tamil)": "ta",
}

TRANSLATIONS = {
    "en": {
        "tagline": "AI-Powered Job Scam Threat Intelligence",
        "hero_subtitle": (
            "Detect fake job offers, advance-fee traps, phishing links, and impersonated recruiters "
            "using contextual AI, safe domain telemetry, and company verification."
        ),
        "nav_analyze": "🧠 Analyze Job",
        "nav_dashboard": "📊 Dashboard",
        "nav_history": "📜 Scan History",
        "nav_report": "🚨 Report Scam",
        "nav_about": "ℹ️ About & Setup",
        "risk_low": "LOW RISK",
        "risk_medium": "MEDIUM RISK",
        "risk_high": "HIGH RISK",
        "company_verified": "VERIFIED",
        "company_unverified": "UNVERIFIED",
        "company_suspicious": "SUSPICIOUS",
        "disclaimer": (
            "Notice: TrustHire AI provides probabilistic risk indicators based on contextual AI, "
            "heuristics, and public technical checks. No automated system is 100% accurate — "
            "always verify offers independently through official company career portals."
        ),
        "safety_tips_title": "Recommended Safety Actions",
        "safety_tips": [
            "Never pay registration, training, laptop deposit, or document verification fees.",
            "Do not share Aadhaar, PAN, passport, bank details, or OTPs before verified onboarding.",
            "Verify the recruiter by emailing the company's official domain listed on its website.",
            "Be cautious of interviews conducted solely on WhatsApp or Telegram.",
            "Confirm the role exists on the company's official Careers page.",
        ],
    },
    "hi": {
        "tagline": "AI-संचालित नौकरी धोखाधड़ी पहचान पोर्टल",
        "hero_subtitle": (
            "AI विश्लेषण, सुरक्षित डोमेन जांच और कंपनी सत्यापन की मदद से नकली नौकरी ऑफर, "
            "पैसे मांगने वाले घोटाले, फ़िशिंग लिंक और नकली रिक्रूटर की तुरंत पहचान करें।"
        ),
        "nav_analyze": "🧠 नौकरी जांचें",
        "nav_dashboard": "📊 डैशबोर्ड",
        "nav_history": "📜 स्कैन इतिहास",
        "nav_report": "🚨 घोटाला रिपोर्ट करें",
        "nav_about": "ℹ️ जानकारी और सेटअप",
        "risk_low": "कम जोखिम (LOW)",
        "risk_medium": "मध्यम जोखिम (MEDIUM)",
        "risk_high": "उच्च जोखिम (HIGH)",
        "company_verified": "सत्यापित (VERIFIED)",
        "company_unverified": "असत्यापित (UNVERIFIED)",
        "company_suspicious": "संदिग्ध (SUSPICIOUS)",
        "disclaimer": (
            "सूचना: TrustHire AI संभाव्य जोखिम संकेत प्रदान करता है। कोई भी स्वचालित प्रणाली "
            "100% सटीक नहीं होती — कृपया हमेशा कंपनी की आधिकारिक वेबसाइट से पुष्टि करें।"
        ),
        "safety_tips_title": "सुरक्षा सुझाव",
        "safety_tips": [
            "रजिस्ट्रेशन, ट्रेनिंग, लैपटॉप या डॉक्यूमेंट वेरिफिकेशन के नाम पर कभी पैसे न दें।",
            "नौकरी पक्की हुए बिना आधार, पैन, बैंक खाता या OTP साझा न करें।",
            "कंपनी की आधिकारिक वेबसाइट पर दिए गए ईमेल/करियर पेज से ऑफर की पुष्टि करें।",
            "केवल WhatsApp या Telegram पर होने वाले इंटरव्यू से सावधान रहें।",
            "यदि सैलरी बहुत अधिक और बिना इंटरव्यू के बताई जाए, तो सतर्क रहें।",
        ],
    },
    "te": {
        "tagline": "AI ఆధారిత ఉద్యోగ మోసాల గుర్తింపు పోర్టల్",
        "hero_subtitle": (
            "నకిలీ ఉద్యోగ ఆఫర్లు, డబ్బు వసూలు మోసాలు, ఫిషింగ్ లింకులు మరియు నకిలీ రిక్రూటర్లను "
            "AI విశ్లేషణ మరియు సురక్షిత డొమైన్ తనిఖీలతో గుర్తించండి."
        ),
        "nav_analyze": "🧠 ఉద్యోగం తనిఖీ",
        "nav_dashboard": "📊 డ్యాష్‌బోర్డ్",
        "nav_history": "📜 స్కాన్ చరిత్ర",
        "nav_report": "🚨 మోసాన్ని నివేదించండి",
        "nav_about": "ℹ️ వివరాలు & సెటప్",
        "risk_low": "తక్కువ ప్రమాదం (LOW)",
        "risk_medium": "మధ్యస్థ ప్రమాదం (MEDIUM)",
        "risk_high": "అధిక ప్రమాదం (HIGH)",
        "company_verified": "ధృవీకరించబడింది (VERIFIED)",
        "company_unverified": "ధృవీకరించబడలేదు (UNVERIFIED)",
        "company_suspicious": "అనుమానాస్పదం (SUSPICIOUS)",
        "disclaimer": (
            "గమనిక: TrustHire AI అంచనా ఆధారిత ప్రమాద సంకేతాలను అందిస్తుంది. ఏ ఆటోమేటెడ్ సిస్టమ్ "
            "100% ఖచ్చితత్వం హామీ ఇవ్వదు — దయచేసి ఎల్లప్పుడూ కంపెనీ అధికారిక వెబ్‌సైట్‌లో సరిచూసుకోండి."
        ),
        "safety_tips_title": "భద్రతా సూచనలు",
        "safety_tips": [
            "రిజిస్ట్రేషన్, ట్రైనింగ్ లేదా డాక్యుమెంట్ వెరిఫికేషన్ పేరుతో ఎప్పుడూ డబ్బు చెల్లించవద్దు.",
            "నిర్ధారణ కాకముందే ఆధార్, పాన్, బ్యాంక్ వివరాలు లేదా OTP షేర్ చేయవద్దు.",
            "కంపెనీ అధికారిక వెబ్‌సైట్‌లోని Careers పేజీలో ఉద్యోగాన్ని తనిఖీ చేయండి.",
            "కేవలం WhatsApp లేదా Telegram ద్వారా జరిగే ఇంటర్వ్యూల పట్ల జాగ్రత్తగా ఉండండి.",
            "ఇంటర్వ్యూ లేకుండానే అధిక జీతం హామీ ఇస్తే అది మోసం కావచ్చు.",
        ],
    },
    "ta": {
        "tagline": "AI அடிப்படையிலான வேலை மோசடி கண்டறிதல் தளம்",
        "hero_subtitle": (
            "போலி வேலை வாய்ப்புகள், முன்பணம் கேட்கும் மோசடிகள், ஃபிஷிங் இணைப்புகள் மற்றும் போலி "
            "நிறுவனங்களை AI பகுப்பாய்வு மற்றும் பாதுகாப்பான டொமைன் சோதனை மூலம் கண்டறியுங்கள்."
        ),
        "nav_analyze": "🧠 வேலையை சரிபார்க்க",
        "nav_dashboard": "📊 டாஷ்போர்டு",
        "nav_history": "📜 ஸ்கேன் வரலாறு",
        "nav_report": "🚨 மோசடி புகார்",
        "nav_about": "ℹ️ தகவல் & அமைப்பு",
        "risk_low": "குறைந்த ஆபத்து (LOW)",
        "risk_medium": "நடுத்தர ஆபத்து (MEDIUM)",
        "risk_high": "அதிக ஆபத்து (HIGH)",
        "company_verified": "சரிபார்க்கப்பட்டது (VERIFIED)",
        "company_unverified": "சரிபார்க்கப்படாதது (UNVERIFIED)",
        "company_suspicious": "சந்தேகத்திற்குரியது (SUSPICIOUS)",
        "disclaimer": (
            "குறிப்பு: TrustHire AI நிகழ்தகவு அடிப்படையிலான ஆபத்து குறிகாட்டிகளை மட்டுமே வழங்குகிறது. "
            "எந்த தானியங்கி அமைப்பும் 100% துல்லியமானது அல்ல — அதிகாரப்பூர்வ இணையதளத்தில் உறுதிப்படுத்தவும்."
        ),
        "safety_tips_title": "பாதுகாப்பு பரிந்துரைகள்",
        "safety_tips": [
            "பதிவு, பயிற்சி அல்லது ஆவண சரிபார்ப்புக்காக எப்போதும் பணம் செலுத்தாதீர்கள்.",
            "உறுதிப்படுத்தாமல் ஆதார், பான், வங்கி விவரங்கள் அல்லது OTP பகிர வேண்டாம்.",
            "நிறுவனத்தின் அதிகாரப்பூர்வ இணையதளத்தில் இந்த வேலை உள்ளதா என சரிபார்க்கவும்.",
            "WhatsApp அல்லது Telegram வழியாக மட்டுமே நடைபெறும் நேர்காணல்களில் எச்சரிக்கையாக இருங்கள்.",
            "நேர்காணல் இல்லாமல் அதிக சம்பளம் வழங்குவதாகக் கூறினால் கவனமாக இருங்கள்.",
        ],
    },
}


def t(lang_code: str, key: str):
    """Fetch localized string or list with English fallback."""
    lang = TRANSLATIONS.get(lang_code, TRANSLATIONS["en"])
    return lang.get(key, TRANSLATIONS["en"].get(key, key))
