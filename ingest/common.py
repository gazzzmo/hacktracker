"""Shared helpers for the Hack Tracker ingest pipeline.

Standard library only: the pipeline runs in GitHub Actions with no install step.
"""
from __future__ import annotations

import html
import json
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

UA = "HackTracker/1.0 (+https://github.com/gazzzmo/hacktracker; breach monitoring)"

# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------


def http_get(url: str, timeout: int = 30, attempts: int = 3, headers: dict | None = None) -> str:
    """GET a URL and return text. Retries on transient failures."""
    hdrs = {
        "User-Agent": UA,
        "Accept-Encoding": "identity",
        "Accept": "*/*",
    }
    if headers:
        hdrs.update(headers)
    last = None
    for attempt in range(attempts):
        try:
            req = urllib.request.Request(url, headers=hdrs)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
                charset = resp.headers.get_content_charset() or "utf-8"
                return raw.decode(charset, errors="replace")
        except Exception as exc:  # noqa: BLE001 - one retry path for all failures
            last = exc
            if attempt < attempts - 1:
                time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"GET failed {url}: {last}")


def http_json(url: str, timeout: int = 45, attempts: int = 3, headers: dict | None = None):
    return json.loads(http_get(url, timeout=timeout, attempts=attempts, headers=headers))


# --------------------------------------------------------------------------
# Text
# --------------------------------------------------------------------------

_TAG = re.compile(r"<[^>]+>")
_WS = re.compile(r"\s+")


def strip_tags(value: str) -> str:
    if not value:
        return ""
    text = _TAG.sub(" ", value)
    text = html.unescape(text)
    text = text.replace("\u00a0", " ")
    return _WS.sub(" ", text).strip()


def clamp(text: str, limit: int = 600) -> str:
    text = (text or "").strip()
    if len(text) <= limit:
        return text
    cut = text[:limit].rsplit(" ", 1)[0]
    return cut.rstrip(",;:") + "..."


def slugify(value: str) -> str:
    value = (value or "").lower()
    value = re.sub(r"[^a-z0-9]+", "-", value)
    return value.strip("-")[:80] or "unknown"


def trim_company(raw: str) -> str:
    """Tidy a company/entity name pulled out of a filing or headline."""
    name = strip_tags(raw or "")
    name = re.sub(r"\s*\((?:CIK|NASDAQ|NYSE|NYSEAM|OTC|TSX)[^)]*\)", "", name)
    name = re.sub(r"\s*\((?:CIK\s*)?\d{6,}\)", "", name)
    name = re.sub(r"\s*\((?:[A-Z]{1,6}(?:\s*,\s*[A-Z]{1,6})*)\)\s*$", "", name)
    name = re.sub(r"\s*/\s*(?:DE|MD|CA|NV|WA|TX|FL|NY|PA|IL|ON|BC)\s*/?\s*$", "", name)
    name = re.sub(r"^(?:the|The)\s+", "", name)
    name = re.sub(r"[,;]+$", "", name)
    return _WS.sub(" ", name).strip()


# --------------------------------------------------------------------------
# Data-class extraction
# --------------------------------------------------------------------------
# Canonical classes -> list of patterns. Order matters only for display.
DATA_CLASSES: dict[str, list[str]] = {
    "Email addresses": [r"\be-?mail(?: address)?s?\b", r"\bemail addresses\b"],
    "Passwords": [r"\bpasswords?\b", r"\bcredential(?:s)?\b", r"\bhashed passwords\b"],
    "Usernames": [r"\buser ?names?\b", r"\blogin (?:names?|details|credentials)\b"],
    "Names": [r"\bnames?\b(?! of (?:the )?(?:company|group))", r"\bfull names?\b"],
    "Phone numbers": [r"\bphone numbers?\b", r"\bmobile numbers?\b", r"\btelephone numbers?\b"],
    "Postal addresses": [r"\b(?:home|postal|mailing|physical|street) address(?:es)?\b", r"\baddresses\b"],
    "Dates of birth": [r"\bdates? of birth\b", r"\bDOBs?\b", r"\bbirth ?dates?\b"],
    "Government IDs": [
        r"\bsocial security numbers?\b",
        r"\bSSNs?\b",
        r"\b(?:drivers?|driver's) licen[cs]es?\b",
        r"\bpassport numbers?\b",
        r"\bnational (?:ID|insurance) numbers?\b",
        r"\bmedicare (?:numbers?|details)\b",
        r"\btax file numbers?\b",
        r"\bgovernment[- ]issued (?:ID|identification)s?\b",
    ],
    "Financial accounts": [
        r"\bbank accounts?\b",
        r"\baccount (?:numbers?|details|balances?)\b",
        r"\brouting numbers?\b",
        r"\bIBANs?\b",
        r"\bfinancial (?:account|information|data)s?\b",
        r"\bincome\b",
        r"\bcredit (?:scores?|reports?)\b",
    ],
    "Payment cards": [
        r"\bcredit cards?\b",
        r"\bdebit cards?\b",
        r"\bcard numbers?\b",
        r"\b(?:partial )?(?:card|payment) (?:data|details)\b",
    ],
    "Health records": [
        r"\bhealth (?:information|records?|data|insurance)\b",
        r"\bmedical (?:information|records?|data|history|conditions?)\b",
        r"\bpatient (?:information|data|records?)\b",
        r"\bprotected health information\b",
        r"\bPHI\b",
        r"\bdiagnos[ei]s\b",
        r"\bprescriptions?\b",
        r"\btreatment (?:information|details)\b",
        r"\bmental health\b",
    ],
    "Biometrics": [r"\bbiometric(?:s| data)?\b", r"\bfacial (?:images|recognition)\b", r"\bfingerprints?\b"],
    "Private messages": [
        r"\b(?:private|direct) messages?\b",
        r"\bchat (?:logs?|histories|history)\b",
        r"\bemails?\b(?= (?:content|correspondence))",
        r"\bcorrespondence\b",
    ],
    "Employment data": [
        r"\b(?:employment|employee|payroll|HR) (?:records?|data|information|details|files?)\b",
        r"\bjob titles?\b",
        r"\bsalar(?:y|ies)\b",
        r"\btax (?:records?|information|data|forms?)\b",
        r"\bsuperannuation\b",
        r"\bW-?2s?\b",
    ],
    "IP addresses": [r"\bIP addresses?\b"],
    "Location data": [
        r"\bgeographic(?:al)? (?:locations?|data|information)\b",
        r"\blocation (?:data|information|history)\b",
        r"\bGPS\b",
    ],
    "Images & documents": [
        r"\bphotographs?\b",
        r"\bphotos?\b",
        r"\bscans? of (?:documents|IDs?)\b",
        r"\b(?:identity|ID) documents?\b",
        r"\bcontracts?\b",
        r"\binvoices?\b",
    ],
    "Business & IP": [
        r"\bintellectual property\b",
        r"\bproprietary (?:data|information)\b",
        r"\btrade secrets?\b",
        r"\bsource code\b",
        r"\bconfidential (?:business )?(?:information|data)\b",
        r"\bcustomer lists?\b",
        r"\bR&D\b",
        r"\bresearch and development\b",
    ],
    "Browsing & activity": [
        r"\bwebsite activity\b",
        r"\bpurchas(?:e|ing) (?:history|data|details)\b",
        r"\bbrowsing (?:history|activity)\b",
        r"\bsite activity\b",
    ],
    "Other personal data": [
        r"\bgenders?\b",
        r"\bsalutations?\b",
        r"\bsocial media profiles?\b",
        r"\bsexual orientation\b",
        r"\breligio(?:n|us beliefs?)\b",
        r"\bethnicity\b",
        r"\bdevice information\b",
    ],
}

_COMPILED = {k: [re.compile(p, re.I) for p in v] for k, v in DATA_CLASSES.items()}

# HIBP's own vocabulary -> our canonical buckets.
HIBP_MAP = {
    "Email addresses": "Email addresses",
    "Passwords": "Passwords",
    "Usernames": "Usernames",
    "Names": "Names",
    "Phone numbers": "Phone numbers",
    "Physical addresses": "Postal addresses",
    "Dates of birth": "Dates of birth",
    "Government issued IDs": "Government IDs",
    "Financial transactions": "Financial accounts",
    "Partial credit card data": "Payment cards",
    "Credit cards": "Payment cards",
    "Bank account details": "Financial accounts",
    "Health records": "Health records",
    "Medical records": "Health records",
    "Health insurance information": "Health records",
    "Biometric data": "Biometrics",
    "Private messages": "Private messages",
    "Chat logs": "Private messages",
    "Job titles": "Employment data",
    "Employers": "Employment data",
    "Income levels": "Financial accounts",
    "IP addresses": "IP addresses",
    "Geographic locations": "Location data",
    "Photos": "Images & documents",
    "Purchases": "Browsing & activity",
    "Website activity": "Browsing & activity",
    "Social media profiles": "Other personal data",
    "Genders": "Other personal data",
    "Salutations": "Other personal data",
    "Sexual orientations": "Other personal data",
    "Religious beliefs": "Other personal data",
    "Ethnicities": "Other personal data",
    "Device information": "Other personal data",
    "Security questions and answers": "Passwords",
    "Spoken languages": "Other personal data",
    "Ages": "Other personal data",
    "Astronomical signs": "Other personal data",
    "Browser user agent details": "Other personal data",
}


def classify_text(text: str) -> list[str]:
    """Return canonical data classes mentioned in free text."""
    if not text:
        return []
    found = []
    for label, patterns in _COMPILED.items():
        for pattern in patterns:
            if pattern.search(text):
                found.append(label)
                break
    return found


_HIBP_EXTRA = {
    # financial
    "Account balances": "Financial accounts", "Bank account numbers": "Financial accounts",
    "Bank card numbers": "Payment cards", "Credit card CVV": "Payment cards",
    "Credit scores": "Financial accounts", "Credit status information": "Financial accounts",
    "Cryptocurrency wallet addresses": "Financial accounts", "Financial investments": "Financial accounts",
    "Loan information": "Financial accounts", "Net worths": "Financial accounts",
    "Payment histories": "Financial accounts", "Payment methods": "Financial accounts",
    "Utility bills": "Financial accounts", "Reward program balances": "Financial accounts",
    "Charitable donations": "Financial accounts", "Political donations": "Financial accounts",
    "Earnings": "Financial accounts", "Taxation records": "Employment data",
    # identity documents
    "Social security numbers": "Government IDs", "Driver's licenses": "Government IDs",
    "Passport numbers": "Government IDs", "Partial government issued IDs": "Government IDs",
    "Nationalities": "Government IDs", "Citizenship statuses": "Government IDs",
    "Places of birth": "Government IDs", "Vehicle identification numbers (VINs)": "Other personal data",
    "Licence plates": "Other personal data", "Vehicle registration plates": "Other personal data",
    # health
    "Personal health data": "Health records", "HIV statuses": "Health records",
    "Disabilities": "Health records", "Fitness levels": "Health records",
    "Appointments": "Health records", "Drug habits": "Health records",
    "Drinking habits": "Health records", "Smoking habits": "Health records",
    "Tattoo status": "Other personal data", "Beauty ratings": "Other personal data",
    # credentials
    "PINs": "Passwords", "Auth tokens": "Passwords", "Encrypted keys": "Passwords",
    "Mnemonic phrases": "Passwords", "Password hints": "Passwords",
    "Password strengths": "Passwords", "Historical passwords": "Passwords",
    "Mothers maiden names": "Passwords", "Security questions and answers": "Passwords",
    # work / education
    "Academic records": "Employment data", "School grades (class levels)": "Employment data",
    "Education levels": "Employment data", "Career levels": "Employment data",
    "Occupations": "Employment data", "Employment statuses": "Employment data",
    "Job applications": "Employment data", "Professional skills": "Employment data",
    "Years of professional experience": "Employment data", "Company names": "Employment data",
    "Income levels": "Financial accounts", "Living costs": "Financial accounts",
    # messages / social
    "Email messages": "Private messages", "SMS messages": "Private messages",
    "Instant messenger identities": "Private messages", "Comments": "Private messages",
    "Forum posts": "Private messages", "Social connections": "Private messages",
    "Address book contacts": "Private messages", "Support tickets": "Private messages",
    "Customer feedback": "Private messages", "Customer interactions": "Private messages",
    "Customer service records": "Private messages", "Survey results": "Private messages",
    "Recovery email addresses": "Email addresses",
    # media
    "Profile photos": "Images & documents", "Avatars": "Images & documents",
    "Audio recordings": "Images & documents",
    # activity / devices
    "Browsing histories": "Browsing & activity", "Login histories": "Browsing & activity",
    "Device usage tracking data": "Browsing & activity", "Apps installed on devices": "Browsing & activity",
    "Purchasing habits": "Browsing & activity", "Buying preferences": "Browsing & activity",
    "Travel habits": "Browsing & activity", "Travel plans": "Browsing & activity",
    "Flights taken": "Browsing & activity", "Booking details": "Browsing & activity",
    "Delivery instructions": "Browsing & activity", "Shipment tracking numbers": "Browsing & activity",
    "Warranty claims": "Browsing & activity", "Loyalty program details": "Browsing & activity",
    "Latitude and longitude pairs": "Location data",
    # partials
    "Partial dates of birth": "Dates of birth", "Partial phone numbers": "Phone numbers",
    "Age groups": "Dates of birth", "Ages": "Dates of birth",
    # misc personal
    "MAC addresses": "Other personal data", "IMEI numbers": "Other personal data",
    "IMSI numbers": "Other personal data", "Device serial numbers": "Other personal data",
    "Telecommunications carrier": "Other personal data", "Cellular network names": "Other personal data",
    "Vehicle details": "Other personal data", "Car ownership statuses": "Other personal data",
    "Home ownership statuses": "Other personal data", "Marital statuses": "Other personal data",
    "Relationship statuses": "Other personal data", "Family structure": "Other personal data",
    "Family members' names": "Other personal data", "Spouses names": "Other personal data",
    "Parenting plans": "Other personal data", "Sexual fetishes": "Other personal data",
    "Religions": "Other personal data", "Political views": "Other personal data",
    "Races": "Other personal data", "Castes": "Other personal data",
    "Socioeconomic levels": "Other personal data", "IQ levels": "Other personal data",
    "Astrological signs": "Other personal data", "Personal interests": "Other personal data",
    "Personal descriptions": "Other personal data", "Physical attributes": "Other personal data",
    "Clothing sizes": "Other personal data", "Nicknames": "Other personal data",
    "Display names": "Other personal data", "Bios": "Other personal data",
    "User statuses": "Other personal data", "VIP statuses": "Other personal data",
    "Deceased statuses": "Other personal data", "Deceased date": "Other personal data",
    "Language preferences": "Other personal data", "Work habits": "Other personal data",
    "Eating habits": "Other personal data", "Homepage URLs": "Other personal data",
    "User website URLs": "Other personal data", "Time zones": "Other personal data",
    "Profile statistics": "Other personal data", "AI prompts": "Other personal data",
    "Email addresses ": "Email addresses",
}


def map_hibp_classes(classes: list[str]) -> list[str]:
    """Map HIBP labels onto the canonical buckets; unknown labels fold into Other."""
    out = []
    for raw in classes or []:
        mapped = HIBP_MAP.get(raw) or _HIBP_EXTRA.get(raw) or "Other personal data"
        if mapped not in out:
            out.append(mapped)
    return out


# --------------------------------------------------------------------------
# Misc
# --------------------------------------------------------------------------

SIC_SECTORS = [
    ("Health", ("80", "283", "384", "5047", "5912", "6324", "806")),
    ("Finance & insurance", ("60", "61", "62", "63", "64", "65", "67", "602", "603", "614", "615", "631", "632")),
    ("Retail", ("52", "53", "54", "55", "56", "57", "59")),
    ("Technology", ("35", "36", "37", "73", "737", "738")),
    ("Telecoms", ("48",)),
    ("Energy & utilities", ("49", "13", "29")),
    ("Industrials", ("14", "15", "16", "17", "20", "24", "25", "26", "27", "28", "30", "32", "33", "34", "39", "40", "41", "42", "44", "45", "47")),
    ("Transport & logistics", ("40", "41", "42", "44", "45", "47")),
    ("Hospitality & travel", ("58", "70", "79")),
    ("Professional services", ("72", "81", "87", "89", "731", "732", "733", "736", "738", "871", "872", "873", "874")),
    ("Education", ("82",)),
    ("Public sector", ("91", "92", "93", "94", "95", "96", "97", "43", "lo")),
]


def sector_from_sic(sic: str | None) -> str | None:
    if not sic:
        return None
    sic = str(sic)
    for label, prefixes in SIC_SECTORS:
        for prefix in prefixes:
            if sic.startswith(prefix):
                return label
    return "Other"


def sector_from_activity(activity: str | None) -> str | None:
    if not activity:
        return None
    a = activity.lower()
    table = {
        "health": "Health",
        "medical": "Health",
        "hospital": "Health",
        "pharma": "Health",
        "financ": "Finance & insurance",
        "bank": "Finance & insurance",
        "insurance": "Finance & insurance",
        "legal": "Professional services",
        "professional services": "Professional services",
        "consult": "Professional services",
        "account": "Professional services",
        "manufactur": "Industrials",
        "industrial": "Industrials",
        "construction": "Industrials",
        "engineering": "Industrials",
        "retail": "Retail",
        "wholesale": "Retail",
        "e-commerce": "Retail",
        "technology": "Technology",
        "software": "Technology",
        "it services": "Technology",
        "telecom": "Telecoms",
        "energy": "Energy & utilities",
        "utilit": "Energy & utilities",
        "oil": "Energy & utilities",
        "transport": "Transport & logistics",
        "logistic": "Transport & logistics",
        "shipping": "Transport & logistics",
        "aviation": "Transport & logistics",
        "hospitality": "Hospitality & travel",
        "travel": "Hospitality & travel",
        "tourism": "Hospitality & travel",
        "education": "Education",
        "school": "Education",
        "university": "Education",
        "government": "Public sector",
        "public sector": "Public sector",
        "municipal": "Public sector",
        "non-profit": "Other",
        "nonprofit": "Other",
        "agricultur": "Other",
    }
    for needle, label in table.items():
        if needle in a:
            return label
    return "Other"


COUNTRY_NAMES = {
    "US": "United States", "GB": "United Kingdom", "AU": "Australia", "CA": "Canada",
    "NZ": "New Zealand", "IE": "Ireland", "DE": "Germany", "FR": "France", "IT": "Italy",
    "ES": "Spain", "NL": "Netherlands", "BE": "Belgium", "CH": "Switzerland", "AT": "Austria",
    "SE": "Sweden", "NO": "Norway", "DK": "Denmark", "FI": "Finland", "PL": "Poland",
    "PT": "Portugal", "BR": "Brazil", "MX": "Mexico", "AR": "Argentina", "CL": "Chile",
    "CO": "Colombia", "IN": "India", "CN": "China", "JP": "Japan", "KR": "South Korea",
    "SG": "Singapore", "MY": "Malaysia", "ID": "Indonesia", "TH": "Thailand", "VN": "Vietnam",
    "PH": "Philippines", "HK": "Hong Kong", "TW": "Taiwan", "AE": "United Arab Emirates",
    "SA": "Saudi Arabia", "IL": "Israel", "TR": "Turkey", "ZA": "South Africa", "EG": "Egypt",
    "NG": "Nigeria", "KE": "Kenya", "RU": "Russia", "UA": "Ukraine", "CZ": "Czechia",
    "RO": "Romania", "HU": "Hungary", "GR": "Greece", "IL ": "Israel", "PK": "Pakistan",
    "BD": "Bangladesh", "LK": "Sri Lanka", "IR": "Iran", "IQ": "Iraq", "QA": "Qatar",
    "KW": "Kuwait", "OM": "Oman", "BH": "Bahrain", "JO": "Jordan", "LB": "Lebanon",
    "CY": "Cyprus", "MT": "Malta", "IS": "Iceland", "LU": "Luxembourg", "SK": "Slovakia",
    "SI": "Slovenia", "HR": "Croatia", "RS": "Serbia", "BG": "Bulgaria", "LT": "Lithuania",
    "LV": "Latvia", "EE": "Estonia", "BY": "Belarus", "KZ": "Kazakhstan", "PE": "Peru",
    "VE": "Venezuela", "EC": "Ecuador", "UY": "Uruguay", "PY": "Paraguay", "BO": "Bolivia",
    "CR": "Costa Rica", "PA": "Panama", "GT": "Guatemala", "DO": "Dominican Republic",
    "PR": "Puerto Rico", "TT": "Trinidad and Tobago", "JM": "Jamaica", "BS": "Bahamas",
}


def country_name(code: str | None) -> str | None:
    if not code:
        return None
    return COUNTRY_NAMES.get(code.strip().upper(), code.strip().upper())


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def parse_rfc822(value: str | None) -> str | None:
    """Parse an RSS pubDate into an ISO date. Returns None on failure."""
    if not value:
        return None
    value = value.strip()
    m = re.search(r"(\d{1,2})\s+([A-Za-z]{3})\s+(\d{4})", value)
    if m:
        day, mon, year = m.groups()
        month = MONTHS.get(mon.title())
        if month:
            return f"{year}-{month:02d}-{int(day):02d}"
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", value)
    if m:
        return m.group(0)
    return None
