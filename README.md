# Hack Tracker

A running, source-linked record of companies that have been breached, with the
kinds of data reported stolen. Static site plus a small Python ingest pipeline.

Live: https://gazzzmo.github.io/hacktracker/

## How it works

`ingest/build.py` pulls from public sources and writes `public/data/incidents.json`.
The site in `public/` reads that file and filters it in the browser. No server, no
database, no build step for the front end.

| Source | Contributes | Confidence |
|---|---|---|
| Have I Been Pwned (`/api/v3/breaches`) | Full verified breach corpus with dates, account counts and data classes | Verified |
| SEC EDGAR full-text search | Form 8-K filings reporting Item 1.05 material cybersecurity incidents | Disclosed |
| ransomware.live (`/recentvictims`) | Victims newly listed on extortion sites, with sector and country | Claimed |
| Security press RSS | Headlines that name a breached organisation, filtered for breach language | Reported |

Records from the press are only attributed to a company when the headline grammar
supports it. HIBP data classes are mapped onto a common vocabulary; for filings and
press the text is scanned for explicit mentions of data types. Where a source never
says what was taken, the record says `Not disclosed`.

## Run it

Standard library only, Python 3.11+:

```
python3 ingest/build.py
python3 -m http.server 8099 --bind 127.0.0.1 --directory public
```

## Automation

- `.github/workflows/ingest.yml` rebuilds the dataset daily at 05:00 UTC and commits it.
- `.github/workflows/pages.yml` publishes `public/` to GitHub Pages on every push.

A failing source is recorded under `counts.errors` in the JSON and does not abort
the build. If every source fails, the build exits non-zero without overwriting the
existing dataset.

## Licence

Code: MIT. The compiled dataset is a derived work of the sources above; check their
terms before republishing in bulk.
