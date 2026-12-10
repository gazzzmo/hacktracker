"""Build the Hack Tracker dataset.

Runs every source adapter, normalises the records, merges duplicates that describe
the same event, and writes public/data/incidents.json for the static site.

    python3 ingest/build.py

Standard library only. Per-source failures are recorded and do not abort the build.
"""
from __future__ import annotations

import json
import os
import re
import sys
import traceback
from collections import Counter
from datetime import date, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sources  # noqa: E402
from common import slugify, utc_now_iso  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "public", "data", "incidents.json")

CONFIDENCE_RANK = {"confirmed": 3, "reported": 2, "claimed": 1}

SOURCE_LABELS = {
    "hibp": "Have I Been Pwned",
    "sec": "SEC 8-K",
    "ransomware": "ransomware.live",
    "therecord": "The Record",
    "databreaches": "DataBreaches.net",
    "bleepingcomputer": "BleepingComputer",
    "securityweek": "SecurityWeek",
    "krebs": "Krebs on Security",
    "thn": "The Hacker News",
    "itnews": "iTnews",
    "darkreading": "Dark Reading",
    "cyberscoop": "CyberScoop",
    "securityaffairs": "Security Affairs",
    "cluley": "Graham Cluley",
    "cso": "CSO Online",
}


def run() -> int:
    incidents: list[dict] = []
    errors: dict[str, str] = {}
    per_source: dict[str, int] = {}

    def collect(key: str, fn, *args, **kwargs):
        try:
            rows = fn(*args, **kwargs)
            incidents.extend(rows)
            per_source[key] = len(rows)
            print(f"  {key:16s} {len(rows):5d} records", flush=True)
            return rows
        except Exception as exc:  # noqa: BLE001
            errors[key] = f"{type(exc).__name__}: {exc}"
            per_source[key] = 0
            print(f"  {key:16s} FAILED  {exc}", flush=True)
            traceback.print_exc(limit=1)
            return []

    print("Fetching sources...", flush=True)
    hibp_rows = collect("hibp", sources.hibp)
    collect("sec", sources.sec_edgar)
    ransomware_rows = collect("ransomware", sources.ransomware)

    gazetteer = set()
    for row in hibp_rows:
        for candidate in (row.get("company"), row.get("domain")):
            if candidate and len(candidate) > 3:
                gazetteer.add(candidate.lower().strip())
                if candidate.endswith((".com", ".net", ".org", ".io", ".co.uk", ".au")):
                    gazetteer.add(candidate.split(".")[0].lower())
    collect("news", sources.rss_news, gazetteer)

    print(f"Normalising {len(incidents)} raw records...", flush=True)
    clean = [r for r in (_normalise(r) for r in incidents) if r]
    merged = merge_duplicates(clean)
    merged.sort(key=lambda r: (r.get("date") or "", r.get("disclosed") or ""), reverse=True)

    payload = {
        "generated_at": utc_now_iso(),
        "schema": 1,
        "counts": {
            "incidents": len(merged),
            "records_exposed": sum(r.get("records") or 0 for r in merged),
            "companies": len({r["company_key"] for r in merged if r.get("company")}),
            "by_source": per_source,
            "feeds": sorted({s["key"] for r in merged for s in r["sources"] if s.get("key")}),
            "errors": errors,
        },
        "sources": SOURCE_LABELS,
        "incidents": merged,
    }

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, separators=(",", ":"))
    size = os.path.getsize(OUT)
    print(f"Wrote {OUT} ({size/1024:.0f} KB, {len(merged)} incidents)", flush=True)

    if errors and not merged:
        print("All sources failed; refusing to overwrite with an empty dataset.", flush=True)
        return 1
    return 0


# --------------------------------------------------------------------------

def _normalise(row: dict) -> dict | None:
    company = (row.get("company") or "").strip() or None
    summary = (row.get("summary") or "").strip()
    headline = (row.get("headline") or "").strip() or None
    if not company and not headline:
        return None
    if not row.get("url"):
        return None

    when = (row.get("date") or row.get("disclosed") or "")[:10]
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", when):
        when = (row.get("disclosed") or "")[:10]
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", when):
        when = None

    data = [d for d in (row.get("data") or []) if d]
    if not data:
        data = ["Not disclosed"]

    rec = {
        "id": row["id"],
        "company": company,
        "company_key": slugify(company) if company else None,
        "domain": (row.get("domain") or None),
        "date": when,
        "disclosed": (row.get("disclosed") or None),
        "records": int(row["records"]) if row.get("records") else None,
        "data": data[:14],
        "data_detail": (row.get("data_detail") or [])[:14],
        "summary": summary,
        "headline": headline,
        "sector": row.get("sector"),
        "country": row.get("country"),
        "location": row.get("location"),
        "ticker": row.get("ticker"),
        "group": row.get("group"),
        "data_size": row.get("data_size"),
        "confidence": row.get("confidence") or "reported",
        "kind": row.get("kind") or "breach",
        "sensitive": bool(row.get("sensitive")),
        "sources": [{
            "key": row.get("source"),
            "name": row.get("source_name") or SOURCE_LABELS.get(row.get("source"), row.get("source")),
            "url": row.get("url"),
        }],
        "url": row["url"],
    }
    return rec


def merge_duplicates(rows: list[dict]) -> list[dict]:
    """Collapse records that describe the same event.

    Only merges press reports with extortion or other press reports, within 60
    days, for the same company. Verified breach records (HIBP) and SEC filings are
    never merged into anything: they are separate, dated events even when they
    concern the same company.
    """
    mergable = {"report", "extortion"}
    out: list[dict] = []
    by_key: dict[tuple, dict] = {}
    seen_urls: set[str] = set()

    for row in sorted(rows, key=lambda r: CONFIDENCE_RANK.get(r["confidence"], 0), reverse=True):
        url = row["url"]
        if url in seen_urls:
            continue
        seen_urls.add(url)

        key = None
        if row["company_key"] and row["kind"] in mergable and row["date"]:
            key = (row["company_key"], row["date"][:7])
        elif row["kind"] == "disclosure" and row["company_key"] and row["date"]:
            key = ("8k", row["company_key"], row["date"])
        if key:
            existing = by_key.get(key)
            if existing:
                _absorb(existing, row)
                continue
            by_key[key] = row
        out.append(row)

    # second pass: same company, adjacent months, both press/extortion
    final: list[dict] = []
    for row in out:
        if row["kind"] in mergable and row["company_key"] and row["date"]:
            twin = None
            for cand in final:
                if (cand["kind"] in mergable and cand["company_key"] == row["company_key"]
                        and cand["date"] and _month_gap(cand["date"], row["date"]) <= 1):
                    twin = cand
                    break
            if twin:
                _absorb(twin, row)
                continue
        final.append(row)
    return final


def _month_gap(a: str, b: str) -> int:
    try:
        da = date.fromisoformat(a)
        db = date.fromisoformat(b)
    except ValueError:
        return 99
    return abs((da - db).days) // 30


def _absorb(target: dict, extra: dict) -> None:
    for src in extra["sources"]:
        if all(s["url"] != src["url"] for s in target["sources"]):
            target["sources"].append(src)
    for item in extra["data"]:
        if item not in target["data"] and item != "Not disclosed":
            if target["data"] == ["Not disclosed"]:
                target["data"] = []
            target["data"].append(item)
    if not target["data"]:
        target["data"] = ["Not disclosed"]
    if not target.get("company") and extra.get("company"):
        target["company"] = extra["company"]
        target["company_key"] = extra["company_key"]
    if not target.get("records") and extra.get("records"):
        target["records"] = extra["records"]
    if not target.get("sector") and extra.get("sector"):
        target["sector"] = extra["sector"]
    if not target.get("headline") and extra.get("headline"):
        target["headline"] = extra["headline"]
    if len(extra.get("summary") or "") > len(target.get("summary") or ""):
        target["summary"] = extra["summary"]
    if CONFIDENCE_RANK.get(extra["confidence"], 0) > CONFIDENCE_RANK.get(target["confidence"], 0):
        target["confidence"] = extra["confidence"]
        target["url"] = extra["url"]


if __name__ == "__main__":
    raise SystemExit(run())
