"""Source adapters. Each returns a list of partial incident dicts.

Every adapter is defensive: a source that fails or changes shape must not take
the whole build down. build.py catches per-source exceptions and records them.
"""
from __future__ import annotations

import json
import re
import time
import xml.etree.ElementTree as ET
from datetime import date, timedelta

from common import (
    clamp,
    classify_text,
    country_name,
    map_hibp_classes,
    parse_rfc822,
    sector_from_activity,
    sector_from_sic,
    slugify,
    strip_tags,
    trim_company,
)

# --------------------------------------------------------------------------
# 1. Have I Been Pwned - verified breach corpus
# --------------------------------------------------------------------------

def hibp() -> list[dict]:
    """HIBP publishes its entire verified breach corpus as one JSON array."""
    raw = json.loads(_get("https://haveibeenpwned.com/api/v3/breaches"))
    out = []
    for b in raw:
        name = b.get("Title") or b.get("Name")
        out.append({
            "id": "hibp:" + slugify(b.get("Name", name)),
            "company": trim_company(name),
            "domain": (b.get("Domain") or "").lower() or None,
            "date": b.get("BreachDate"),
            "disclosed": (b.get("AddedDate") or "")[:10] or None,
            "records": b.get("PwnCount") or None,
            "data": map_hibp_classes(b.get("DataClasses") or []),
            "data_detail": (b.get("DataClasses") or [])[:14],
            "summary": clamp(strip_tags(b.get("Description")), 700),
            "sector": None,
            "country": None,
            "source": "hibp",
            "source_name": "Have I Been Pwned",
            "url": "https://haveibeenpwned.com/PwnedWebsites#" + slugify(b.get("Name", "")),
            "confidence": "confirmed" if b.get("IsVerified") else "reported",
            "kind": "breach",
            "sensitive": bool(b.get("IsSensitive")),
            "logo": b.get("LogoPath") or None,
        })
    return out


# --------------------------------------------------------------------------
# 2. SEC EDGAR - Item 1.05 material cybersecurity incident disclosures
# --------------------------------------------------------------------------

EDGAR_SEARCH = (
    "https://efts.sec.gov/LATEST/search-index?q=%22Item+1.05+Material+Cybersecurity+Incidents%22"
    "&forms=8-K&dateRange=custom&startdt={start}&enddt={end}&from={frm}"
)
SEC_HEADERS = {"User-Agent": "HackTracker breach monitoring herbie@howells.io", "Accept": "application/json"}


def sec_edgar(years: int = 3, max_docs: int = 120) -> list[dict]:
    """Filings whose EDGAR item list includes 1.05 (an actually-reported incident)."""
    today = date.today()
    out: list[dict] = []
    seen: set[str] = set()
    start = date(today.year - years, 1, 1)
    windows = [(date(y, 1, 1), date(y, 12, 31)) for y in range(start.year, today.year + 1)]
    windows[-1] = (date(today.year, 1, 1), today)

    for w_start, w_end in windows:
        frm = 0
        while True:
            url = EDGAR_SEARCH.format(start=w_start.isoformat(), end=w_end.isoformat(), frm=frm)
            try:
                payload = json.loads(_get(url, headers=SEC_HEADERS))
            except Exception:  # noqa: BLE001
                break
            hits = payload.get("hits", {}).get("hits", [])
            if not hits:
                break
            for hit in hits:
                src = hit.get("_source", {})
                items = src.get("items") or []
                if "1.05" not in items:
                    continue  # boilerplate mention only, not a reported incident
                adsh = src.get("adsh") or (hit.get("_id", "").split(":")[0])
                if adsh in seen:
                    continue
                seen.add(adsh)
                record = _sec_record(src, hit.get("_id", ""))
                if record:
                    out.append(record)
                if len(out) >= max_docs:
                    return out
                time.sleep(0.12)  # SEC asks for <10 requests/second
            frm += len(hits)
            if frm >= 400:
                break
    return out


def _sec_record(src: dict, doc_id: str) -> dict | None:
    try:
        cik = str((src.get("ciks") or ["0"])[0]).lstrip("0")
        file_name = doc_id.split(":", 1)[1]
        adsh = (src.get("adsh") or "").replace("-", "")
        doc_url = f"https://www.sec.gov/Archives/edgar/data/{cik}/{adsh}/{file_name}"
    except Exception:  # noqa: BLE001
        return None

    try:
        html = _get(doc_url, headers=SEC_HEADERS)
    except Exception:  # noqa: BLE001
        return None
    text = _item_105_text(html)
    if not text or len(text) < 80:
        return None

    names = src.get("display_names") or []
    company = trim_company(names[0]) if names else None
    if not company:
        return None

    return {
        "id": "sec:" + adsh,
        "company": company,
        "domain": None,
        "date": src.get("period_ending") or src.get("file_date"),
        "disclosed": src.get("file_date"),
        "records": None,
        "data": classify_text(text),
        "summary": clamp(text, 700),
        "sector": sector_from_sic((src.get("sics") or [None])[0]),
        "country": "United States",
        "location": (src.get("biz_locations") or [None])[0],
        "source": "sec",
        "source_name": "SEC EDGAR 8-K (Item 1.05)",
        "url": doc_url,
        "confidence": "confirmed",
        "kind": "disclosure",
        "ticker": _ticker(names[0]) if names else None,
    }


def _ticker(display_name: str) -> str | None:
    m = re.search(r"\(([A-Z]{1,6}(?:,\s*[A-Z]{1,6})*)\)\s*\(CIK", display_name)
    return m.group(1).split(",")[0].strip() if m else None


_ITEM_STOP = re.compile(
    r"(Item\s+9\.01|Item\s+8\.01|Item\s+2\.0[0-9]|Item\s+5\.0[0-9]|SIGNATURES?|Pursuant to the requirements)",
    re.I,
)


def _item_105_text(html: str) -> str:
    text = strip_tags(html)
    m = re.search(r"Item\s+1\.05", text, re.I)
    if not m:
        return ""
    tail = text[m.end(): m.end() + 6000]
    stop = _ITEM_STOP.search(tail, 20)
    if stop:
        tail = tail[: stop.start()]
    tail = re.sub(r"^[\s.:—-]*Material Cybersecurity Incidents?[\s.:—-]*", "", tail, flags=re.I)
    return strip_tags(tail)


# --------------------------------------------------------------------------
# 3. Ransomware.live - leak-site extortion claims
# --------------------------------------------------------------------------

def ransomware(limit: int = 100) -> list[dict]:
    raw = json.loads(_get("https://api.ransomware.live/recentvictims"))
    out = []
    for v in raw[:limit]:
        site = (v.get("post_title") or v.get("website") or "").strip().lower()
        if not site:
            continue
        company = _company_from_domain(site)
        desc = strip_tags(v.get("description") or "")
        if desc.lower().startswith("[ai generated]"):
            desc = desc.split("]", 1)[1].strip()
        if desc.upper() == "N/A":
            desc = ""
        blob = " ".join([desc, v.get("data_size") or "", site])
        out.append({
            "id": "rw:" + slugify(v.get("group_name", "") + "-" + site),
            "company": company,
            "domain": site,
            "date": (v.get("discovered") or v.get("published") or "")[:10] or None,
            "disclosed": (v.get("published") or "")[:10] or None,
            "records": None,
            "data": classify_text(blob) or ["Unspecified"],
            "summary": clamp(desc or f"Listed on the {v.get('group_name','unknown')} extortion site as a victim. No detail of stolen data published.", 500),
            "sector": sector_from_activity(v.get("activity")),
            "country": country_name(v.get("country")),
            "source": "ransomware",
            "source_name": "ransomware.live",
            "url": v.get("post_url") or "https://ransomware.live/",
            "confidence": "claimed",
            "kind": "extortion",
            "group": v.get("group_name"),
            "data_size": (v.get("data_size") or None),
        })
    return out


def _company_from_domain(domain: str) -> str:
    stem = domain.split(".")[0] if "." in domain else domain
    stem = re.sub(r"[-_]+", " ", stem)
    stem = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", stem)
    words = [w for w in stem.split() if w]
    small = {"of", "the", "and", "for", "de", "la", "van", "der"}
    styled = []
    for i, w in enumerate(words):
        styled.append(w if (w.isupper() and len(w) <= 4) else (w.lower() if i and w.lower() in small else w[:1].upper() + w[1:]))
    return " ".join(styled) or domain


# --------------------------------------------------------------------------
# 4. Security press RSS
# --------------------------------------------------------------------------

FEEDS = [
    ("The Record", "https://therecord.media/feed", "therecord"),
    ("DataBreaches.net", "https://databreaches.net/feed/", "databreaches"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", "bleepingcomputer"),
    ("SecurityWeek", "https://www.securityweek.com/feed/", "securityweek"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/", "krebs"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", "thn"),
    ("iTnews", "https://www.itnews.com.au/RSS/rss.ashx", "itnews"),
    ("Dark Reading", "https://www.darkreading.com/rss.xml", "darkreading"),
    ("CyberScoop", "https://cyberscoop.com/feed/", "cyberscoop"),
    ("Security Affairs", "https://securityaffairs.com/feed", "securityaffairs"),
    ("Graham Cluley", "https://www.grahamcluley.com/feed/", "cluley"),
    ("CSO Online", "https://www.csoonline.com/feed/", "cso"),
]

BREACH_SIGNAL = re.compile(
    r"\b(breach(?:ed|es)?|hack(?:ed|ing|s)?|leak(?:ed|s)?|ransomware|extort(?:ion|ed)?|stolen|stole|"
    r"exfiltrat\w*|compromis\w+|data theft|cyberattack|cyber attack|intrusion|unauthori[sz]ed access)\b",
    re.I,
)
NOISE = re.compile(
    r"\b(vulnerabilit(?:y|ies)|zero[- ]day|zero[- ]click|cve-\d{4}-\d+|rce|remote code execution|"
    r"patch tuesday|patch(?:es|ed)?|plugin|chrome extension|botnet|malware|phishing kit|"
    r"ai model|open-weight|researchers (?:find|found|say|turn|show|warn)|how attackers|"
    r"what .* breaches say|guide|review|podcast|webinar|threatsday|roundup|what we missed|"
    r"exploiting|turns|weaponiz\w+|indicted|sentenced|jailed|pleads|feds|charges?|sanctions|"
    r"to ban|lawmakers|\bwho runs\b|^who |^fbi warns|warns (?:hackers|of))\b",
    re.I,
)
STRONG = re.compile(
    r"\b(data breach|breach(?:es|ed)?|ransomware attack|stolen|extort\w*|exfiltrat\w*|"
    r"credential theft|cyber ?attack|data theft|hacked|hackers? leak\w*|leaks data)\b",
    re.I,
)
GENERIC_START = {
    "the", "a", "an", "hackers", "cyberattack", "cyberattacks", "ransomware", "data", "breach",
    "new", "report", "why", "how", "what", "attack", "attacks", "group", "gang", "researchers",
    "company", "firm", "exclusive", "analysis", "update", "opinion", "these", "two", "three",
    "multiple", "some", "more", "hundreds", "thousands", "millions", "hospital", "school",
}


def rss_news(gazetteer: set[str] | None = None) -> list[dict]:
    out: list[dict] = []
    gazetteer = gazetteer or set()
    for name, url, key in FEEDS:
        try:
            xml = _get(url, headers={"Accept": "application/rss+xml, application/xml, text/xml"})
            items = _parse_feed(xml)
        except Exception:  # noqa: BLE001
            continue
        for item in items:
            title = item.get("title") or ""
            summary = item.get("summary") or ""
            blob = title + " " + summary
            if not BREACH_SIGNAL.search(blob):
                continue
            if NOISE.search(title):
                continue
            company = _extract_company(title, gazetteer)
            if not company and not STRONG.search(title):
                continue  # no victim named and no explicit breach claim in the headline
            out.append({
                "id": "news:" + slugify(key + "-" + title)[:70],
                "company": company,
                "domain": None,
                "date": item.get("date"),
                "disclosed": item.get("date"),
                "records": _extract_records(blob),
                "data": classify_text(blob),
                "summary": clamp(summary, 500),
                "sector": None,
                "country": None,
                "source": key,
                "source_name": name,
                "url": item.get("link"),
                "confidence": "reported",
                "kind": "report",
                "headline": title,
            })
    return out


def _parse_feed(xml: str) -> list[dict]:
    items = []
    try:
        root = ET.fromstring(xml.encode("utf-8", errors="replace"))
    except ET.ParseError:
        return items
    ns = {"content": "http://purl.org/rss/1.0/modules/content/", "dc": "http://purl.org/dc/elements/1.1/"}
    for node in root.iter():
        tag = node.tag.split("}")[-1]
        if tag not in ("item", "entry"):
            continue
        def pick(*names):
            for n in names:
                child = node.find(n)
                if child is not None and (child.text or "").strip():
                    return (child.text or "").strip()
                for sub in node:
                    if sub.tag.split("}")[-1] == n and (sub.text or "").strip():
                        return (sub.text or "").strip()
            return ""
        link = pick("link")
        if not link:
            for sub in node:
                if sub.tag.split("}")[-1] == "link":
                    link = sub.get("href") or ""
        items.append({
            "title": strip_tags(pick("title")),
            "summary": clamp(strip_tags(pick("description", "summary", "encoded", "content")), 600),
            "date": parse_rfc822(pick("pubDate", "published", "updated", "date")),
            "link": link,
        })
    return items


_VERB = r"(?:confirms?|confirmed|discloses?|disclosed|reveals?|revealed|admits?|admitted|suffers?|suffered|says?|said|hit|hacked|breached|investigat\w+|warns?|faces?|reports?)"
_NAME = r"[A-Z0-9][\w&.'’\-]*(?:\s+(?:[A-Z0-9][\w&.'’\-]*|of|the|and|de|la|du|van|der|&)){0,5}"
_COMPANY_PATTERNS = [
    re.compile(r"^(?P<co>" + _NAME + r")\s+" + _VERB + r"\b"),
    re.compile(r"\b(?:hackers?|attackers?|threat actors?|ransomware (?:gang|group)|cyberattack)s?\s+(?:have\s+|has\s+)?(?:hit|hacked|breached|targeted|struck|stole[^.]{0,50}?from)\s+(?P<co>" + _NAME + r")"),
    re.compile(r"(?P<co>" + _NAME + r")\s+(?:was\s+|is\s+|has been\s+)?(?:hit|struck|breached|targeted)\s+by\b"),
    re.compile(r"^(?P<co>" + _NAME + r")\s+(?:data breach|breach|cyberattack|cyber attack|data leak|data theft)\b"),
    re.compile(r"\b(?i:affected by|impacted by|affects|hits|data breach at|breach at|attack on|"
               r"hack of|leak of|hacked)\s+(?P<co>" + _NAME + r")"),
    re.compile(r"\b(?P<co>" + _NAME + r")\s+(?i:data )?(?i:breach)\b"),
    re.compile(r"\b(?i:at|against|targeting|from)\s+(?P<co>" + _NAME + r")\s+(?i:after|amid|following|over)\b"),
]


def _extract_company(title: str, gazetteer: set[str]) -> str | None:
    if not title:
        return None
    # Gazetteer hit wins: a known breached brand named in the headline.
    low = title.lower()
    best = None
    for known in gazetteer:
        if len(known) > 3 and known in low:
            idx = low.find(known)
            if (idx == 0 or not low[idx - 1].isalnum()) and (idx + len(known) >= len(low) or not low[idx + len(known)].isalnum()):
                if best is None or len(known) > len(best):
                    best = known
    if best:
        idx = low.find(best)
        return title[idx: idx + len(best)]

    for pattern in _COMPANY_PATTERNS:
        m = pattern.search(title)
        if not m:
            continue
        cand = m.group("co").strip(" ,;:.'’")
        words = cand.split()
        while words and words[0].lower() in GENERIC_START:
            words = words[1:]
        if not words or len(" ".join(words)) < 3:
            continue
        cand = _trim_tail(" ".join(words[:6]).strip(" ,;:.'’"))
        if cand.lower() in GENERIC_START or len(cand) < 3:
            continue
        if not _plausible_company(cand):
            continue
        return cand
    return None


_TAIL_WORDS = {
    "data", "breach", "breaches", "cyberattack", "cyber", "attack", "attacks", "hack", "hacks",
    "hackers", "leak", "leaks", "ransomware", "theft", "records", "customers", "systems",
    "after", "hit", "exposes", "exposed", "confirms", "suffers", "suffered", "discloses",
    "discloses", "reveals", "admits", "investigates", "warns", "says", "said", "stole",
    "led", "and", "with", "over", "from", "of", "the",
}


def _trim_tail(cand: str) -> str:
    words = cand.split()
    while len(words) > 1 and words[-1].lower() in _TAIL_WORDS:
        words.pop()
    return " ".join(words)


_COUNTRY_WORDS = {
    "iran", "iraq", "china", "chinese", "russia", "russian", "israel", "israeli", "ukraine",
    "india", "japan", "japanese", "korea", "singapore", "vietnam", "brazil", "mexico",
    "canada", "france", "french", "germany", "german", "italy", "spain", "poland", "turkey",
    "australia", "australian", "britain", "british", "america", "american", "europe", "eu",
}


def _plausible_company(cand: str) -> bool:
    words = cand.split()
    if cand.isupper() and cand.lower() in {"byod", "fbi", "cisa", "nsa", "eu", "uk", "us", "ai", "rat", "cto", "ceo"}:
        return False
    if len(words) == 1:
        low = words[0].lower()
        if low in _COUNTRY_WORDS or low.endswith("ing"):
            return False
        if low in {"hive", "qilin", "akira", "clop", "blackcat", "alphv", "lockbit", "feds", "cto"}:
            return False
    if any(w.lower() in {"ransomware", "hackers", "hacking", "breach", "attacks"} for w in words):
        return False
    return True


def _title_case_brand(value: str) -> str:
    return value[:1].upper() + value[1:] if value.islower() else value


def _extract_records(text: str) -> int | None:
    m = re.search(r"([\d,.]+)\s*(million|billion)?\s*(?:people|customers|users|patients|employees|records|accounts|individuals|clients|residents)", text, re.I)
    if not m:
        return None
    try:
        n = float(m.group(1).replace(",", ""))
    except ValueError:
        return None
    mult = {"million": 1_000_000, "billion": 1_000_000_000}.get((m.group(2) or "").lower(), 1)
    return int(n * mult)


# --------------------------------------------------------------------------

def _get(url: str, headers: dict | None = None, timeout: int = 40):
    from common import http_get
    return http_get(url, headers=headers, timeout=timeout)
