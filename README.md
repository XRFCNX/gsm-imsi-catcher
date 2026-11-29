
> **⚠ LEGAL NOTICE — READ BEFORE USE**
>
> Intercepting cellular traffic without explicit, written authorization is
> **illegal** in most jurisdictions (EU: Directive 2002/58/EC + national
> implementations; US: 18 U.S.C. § 2511; UK: Investigatory Powers Act 2016).
> Use this software **only** on networks and devices you own or have an
> explicit mandate to test, and only within a shielded / Faraday-caged lab.
> The authors accept no liability for misuse.

---

## Overview

`GSM-IMSI-Catcher` is a passive observer for GSM traffic that has been
bridged to UDP as **GSMTAP** frames. It:

- Parses GSMTAP-encapsulated GSM Layer‑3 messages (paging, SDCCH/DTAP, BCCH).
- Extracts **IMSI**, **TMSI**, **MCC/MNC**, **LAC** and **Cell ID**.
- Persists every observation to a **SQLite** database (WAL mode) so historical
  data survives restarts and grows across sessions.
- Builds a **cell registry**: serving cells, SI2/SI2bis/SI2ter neighbours,
  and BSIC cache learned from SCH bursts.
- Serves a **live HTML dashboard** over Server‑Sent Events (`/api/stream`):
  Live Data, Unique IMSIs, Statistics, Cells, Map, Suspicious IMSIs.
- Optionally flags **suspicious IMSIs**: single-appearance entries whose
  IMSI MCC disagrees with the MCC of the serving cell (a classic IMSI‑catcher
  fingerprint in this simplified heuristic).

It is **not** a decoder for the encrypted A5/1–A5/3 stream — it works only
on signals a GSMTAP source has already produced.

---

## Requirements

| Requirement | Version | Notes |
|-------------|---------|-------|
| Python | 3.9+ | Uses `dict | None` union syntax |
| `scapy` | any | Only for `-s` / `--sniff` |
| `mcc-mnc/mcc_codes.json` | — | Bundled; must sit next to the script |
| `dashboard_template.html` | — | Bundled; required by `/` |
| OS | Linux/macOS | `signal.SIGTERM` is POSIX |

The script is self-contained otherwise — no pip installs for the core
pipeline. `sqlite3`, `http.server`, `socketserver`, `ctypes` are stdlib.

---

## Installation

```bash
git clone https://example.org/gsm-imsi-catcher.git
cd gsm-imsi-catcher/

# Place these next to the script:
#   mcc-mnc/mcc_codes.json
#   dashboard_template.html

chmod +x gsm-imsi-catcher.py
