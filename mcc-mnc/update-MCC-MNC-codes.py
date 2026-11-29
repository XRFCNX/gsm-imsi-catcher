#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""update_codes.py — refresh mcc_codes.json from Wikipedia, with key fixer.

Loads an existing mcc_codes.json (if -i is given), normalizes malformed
top-level keys (e.g. "\nUnited Kingdom - GB - 235\n235\n" -> "235"),
optionally scrapes the six ITU-region MNC pages on Wikipedia, merges the
two (scraped data wins), and writes a clean, sorted JSON file that
simple-imsi-catcher.py can consume.

Typical usage:
    # Fix a broken file in place
    python3 update_codes.py -i mcc_codes.json -o mcc_codes.json --no-scrape

    # Fix + refresh from Wikipedia
    python3 update_codes.py -i mcc_codes.json -o mcc_codes.json

    # Fresh scrape, no merge
    python3 update_codes.py

Requires:
    pip install beautifulsoup4 lxml
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Optional

try:
    from bs4 import BeautifulSoup
except ImportError:
    print("Need BeautifulSoup. Install with:\n"
          "    pip install beautifulsoup4 lxml",
          file=sys.stderr)
    sys.exit(1)

LOG = logging.getLogger("update-codes")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
WIKIPEDIA_URLS = [
    "https://en.wikipedia.org/wiki/Mobile_Network_Codes_in_ITU_region_2xx_(Europe)",
    "https://en.wikipedia.org/wiki/Mobile_Network_Codes_in_ITU_region_3xx_(North_America)",
    "https://en.wikipedia.org/wiki/Mobile_Network_Codes_in_ITU_region_4xx_(Asia)",
    "https://en.wikipedia.org/wiki/Mobile_Network_Codes_in_ITU_region_5xx_(Oceania)",
    "https://en.wikipedia.org/wiki/Mobile_Network_Codes_in_ITU_region_6xx_(Africa)",
    "https://en.wikipedia.org/wiki/Mobile_Network_Codes_in_ITU_region_7xx_(South_America)",
]

USER_AGENT = (
    "simple-imsi-catcher-update-codes/4.0 "
    "(https://github.com/Oros42/IMSI-catcher) urllib"
)
REQUEST_TIMEOUT = 30
INTER_REQUEST_DELAY = 1.0

# Country heading: "Country – CC" with any of -, –, — separators.
# The code may be compound ("GE-AB") or multi-region ("BL/GF/GP/MF/MQ").
COUNTRY_HEADING_RE = re.compile(
    r"^\s*(?P<country>.+?)\s+[-\u2013\u2014]\s+(?P<code>[A-Z][A-Z0-9/-]*)\s*$"
)
CLEAN_MCC_RE = re.compile(r"^\d{3}$")
BARE_MCC_RE = re.compile(r"\b\d{3}\b")
MNC_RE = re.compile(r"^(\d{1,3})\b")

OutMap = dict[str, dict[str, list[str]]]


class ScrapeError(RuntimeError):
    """Raised when a page cannot be fetched or decoded."""


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        raise ScrapeError(f"HTTP {exc.code} for {url}") from exc
    except urllib.error.URLError as exc:
        raise ScrapeError(f"Connection error for {url}: {exc.reason}") from exc
    return raw.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# HTML helpers
# ---------------------------------------------------------------------------
def make_soup(html: str) -> BeautifulSoup:
    try:
        return BeautifulSoup(html, "lxml")
    except Exception:
        return BeautifulSoup(html, "html.parser")


def clean_text(element) -> str:
    return " ".join(element.get_text(separator=" ").split())


def parse_country_heading(text: str) -> Optional[tuple[str, str]]:
    text = re.sub(r"\[\s*edit\s*\]", "", text).strip()
    m = COUNTRY_HEADING_RE.match(text)
    if not m:
        return None
    return m.group("country").strip(), m.group("code").strip()


def find_country_heading(table) -> Optional[tuple[str, str]]:
    """Try siblings first (original behavior), then any preceding heading."""
    for tag in ("h2", "h3", "h4", "h5"):
        h = table.find_previous_sibling(tag)
        if h is not None:
            info = parse_country_heading(clean_text(h))
            if info:
                return info
    h = table.find_previous(["h2", "h3", "h4", "h5"])
    if h is not None:
        return parse_country_heading(clean_text(h))
    return None


# ---------------------------------------------------------------------------
# MCC extraction (used by both the scraper and the key normalizer)
# ---------------------------------------------------------------------------
def extract_mcc(text: str) -> Optional[str]:
    """Extract a 3-digit MCC from any string.

    Handles clean "235" as well as heading-like
    "United Kingdom - GB - 235 235" — the *last* 3-digit group wins,
    matching how Wikipedia renders the country/MCC cell in some tables.
    Returns None if no 3-digit group is present.
    """
    cleaned = text.strip()
    if not cleaned:
        return None
    if CLEAN_MCC_RE.fullmatch(cleaned):
        return cleaned
    matches = BARE_MCC_RE.findall(cleaned)
    return matches[-1] if matches else None


# ---------------------------------------------------------------------------
# Table parsing
# ---------------------------------------------------------------------------
def parse_page(html: str, source_url: str, out: OutMap) -> None:
    soup = make_soup(html)
    tables = soup.find_all("table", class_="wikitable")
    LOG.info("%s: %d wikitable(s)", source_url, len(tables))

    parsed_tables = 0
    skipped_tables = 0
    for i, table in enumerate(tables, 1):
        if "MCC" not in table.get_text():
            LOG.debug("  table %d: no 'MCC' text, skip", i)
            skipped_tables += 1
            continue

        heading = find_country_heading(table)
        if heading is None:
            LOG.debug("  table %d: no country heading, skip", i)
            skipped_tables += 1
            continue
        country, code = heading
        LOG.debug("  table %d: heading=%r (%s)", i, country, code)

        last_mcc: Optional[str] = None
        rows_added = 0
        for tr in table.find_all("tr"):
            cells = tr.find_all("td")
            if len(cells) < 4:
                continue
            mcc_raw = clean_text(cells[0])
            if mcc_raw:
                mcc = extract_mcc(mcc_raw)
            else:
                # Rowspan continuation: inherit from previous row
                mcc = last_mcc
            if mcc is None:
                LOG.debug("    skip row: no MCC (%r)", mcc_raw[:60])
                continue
            last_mcc = mcc

            mnc_raw = clean_text(cells[1])
            mnc_m = MNC_RE.match(mnc_raw)
            if not mnc_m:
                LOG.debug("    skip row: bad MNC %r", mnc_raw[:30])
                continue
            mnc = mnc_m.group(1).zfill(2)
            brand = clean_text(cells[2])
            operator = clean_text(cells[3])

            bucket = out.setdefault(mcc, {})
            if mnc in bucket:
                LOG.debug("    overwrite %s/%s", mcc, mnc)
            bucket[mnc] = [brand, operator, country, code]
            rows_added += 1

        if rows_added:
            parsed_tables += 1
            LOG.info("  table %d (%s): +%d rows", i, code, rows_added)
        else:
            LOG.debug("  table %d: no data rows", i)
            skipped_tables += 1

    LOG.info("%s: %d tables parsed, %d skipped",
             source_url, parsed_tables, skipped_tables)


# ---------------------------------------------------------------------------
# Scraper
# ---------------------------------------------------------------------------
def scrape(urls: list[str]) -> OutMap:
    result: OutMap = {}
    for i, url in enumerate(urls, 1):
        LOG.info("[%d/%d] Fetching %s", i, len(urls), url)
        try:
            html = fetch(url)
        except ScrapeError as exc:
            LOG.error("%s", exc)
            continue
        try:
            parse_page(html, url, result)
        except Exception:
            LOG.exception("Failed to parse %s", url)
        if i < len(urls):
            time.sleep(INTER_REQUEST_DELAY)
    return result


# ---------------------------------------------------------------------------
# Load / normalize / merge / write
# ---------------------------------------------------------------------------
def load_and_normalize(path: Path) -> OutMap:
    """Load existing JSON, normalizing any malformed top-level MCC keys."""
    with path.open(encoding="utf-8") as fh:
        data = json.load(fh)

    result: OutMap = {}
    fixed = 0
    dropped = 0
    for key, val in data.items():
        mcc = extract_mcc(key)
        if mcc is None:
            LOG.debug("Dropping unparseable key %r", key[:80])
            dropped += 1
            continue
        if key.strip() != mcc:
            LOG.debug("Normalizing key %r -> %r", key[:80], mcc)
            fixed += 1
        bucket = result.setdefault(mcc, {})
        for mnc, entry in val.items():
            bucket[mnc] = entry

    print(f"Loaded {path}: {len(result)} MCCs "
          f"({fixed} keys normalized, {dropped} dropped)")
    return result


def merge_into(dst: OutMap, src: OutMap) -> None:
    """Merge src into dst; entries in src win on conflict."""
    for mcc, mncs in src.items():
        bucket = dst.setdefault(mcc, {})
        for mnc, entry in mncs.items():
            if mnc in bucket and bucket[mnc] != entry:
                LOG.debug("Conflict %s/%s: %r -> %r",
                          mcc, mnc, bucket[mnc], entry)
            bucket[mnc] = entry


def write_json(data: OutMap, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    sorted_data = {
        mcc: dict(sorted(mncs.items()))
        for mcc, mncs in sorted(data.items())
    }
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        json.dump(sorted_data, fh, ensure_ascii=False, indent=2)
        fh.write("\n")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main(argv: Optional[list[str]] = None) -> int:
    default_out = Path(__file__).resolve().parent / "mcc_codes.json"
    ap = argparse.ArgumentParser(
        description="Refresh mcc_codes.json from Wikipedia and/or "
                    "normalize malformed MCC keys in an existing file.")
    ap.add_argument("-i", "--input", metavar="FILE", default=None,
                    help="Existing mcc_codes.json to load and normalize")
    ap.add_argument("-o", "--output", metavar="FILE",
                    default=str(default_out),
                    help=f"Output JSON path (default: {default_out})")
    ap.add_argument("-u", "--url", action="append", default=[],
                    help="Additional URL to scrape (may be repeated)")
    ap.add_argument("--no-scrape", action="store_true",
                    help="Skip Wikipedia; only normalize the input")
    ap.add_argument("--dry-run", action="store_true",
                    help="Print the result to stdout instead of writing")
    ap.add_argument("-v", "--verbose", action="count", default=0,
                    help="-v: page-level progress; -vv: per-table debug")
    args = ap.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose > 1
        else logging.INFO if args.verbose else logging.WARNING,
        format="%(asctime)s %(levelname)-7s %(message)s",
    )

    if args.no_scrape and not args.input:
        ap.error("--no-scrape requires --input")

    merged: OutMap = {}

    # 1. Load existing file if requested
    if args.input:
        in_path = Path(args.input)
        if in_path.is_file():
            try:
                merged = load_and_normalize(in_path)
            except (json.JSONDecodeError, OSError) as exc:
                print(f"[warn] failed to load {in_path}: {exc}",
                      file=sys.stderr)
        else:
            print(f"[warn] input not found: {in_path}", file=sys.stderr)

    # 2. Scrape (unless disabled)
    if not args.no_scrape:
        scraped = scrape(WIKIPEDIA_URLS + args.url)
        if scraped:
            LOG.info("Scraped %d MCCs; merging over existing data",
                     len(scraped))
            merge_into(merged, scraped)
        else:
            LOG.warning("Scrape returned no data")

    if not merged:
        print("[error] no data to write "
              "(input missing and scrape empty)", file=sys.stderr)
        return 1

    # 3. Sanity: only clean MCC keys survive
    for bad in [k for k in merged if not CLEAN_MCC_RE.fullmatch(k)]:
        LOG.warning("Dropping invalid MCC key %r", bad)
        del merged[bad]

    n_mcc = len(merged)
    n_mnc = sum(len(v) for v in merged.values())
    print(f"Result: {n_mcc} MCCs, {n_mnc} MNCs")

    if n_mcc < 100:
        print(f"[warn] only {n_mcc} MCCs parsed — check with -vv",
              file=sys.stderr)

    # 4. Write (or print) the output
    if args.dry_run:
        sorted_data = {
            mcc: dict(sorted(mncs.items()))
            for mcc, mncs in sorted(merged.items())
        }
        json.dump(sorted_data, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
        return 0

    out_path = Path(args.output)
    write_json(merged, out_path)
    print(f"Wrote {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
