#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""GSM-IMSI-Sniffer.py — v009.4

Changes vs v009.3:
  * Fixed IndexError in _handle_paging_type_2 (len check on p[0x1e]).
  * Wrapped find_imsi() calls in try/except so a malformed GSMTAP packet
    can no longer crash the capture loop.
  * _track_one() now validates IMSI length before decoding (rejects 1-4
    byte garbage slices produced by truncated paging Type-1/Type-2).
  * -t (text dump) now honours absolute paths, matching -w behaviour.
  * DASHBOARD_BIND defaults to 127.0.0.1 (was all-interfaces) — safer.
  * CLI validation for --purge-minutes / --replay-limit / --port /
    --dashboard-port.
  * Added ASCII-art banner (v009.4), retro ANSI palette, --no-banner,
    --version, and a detailed --help epilog.

/!\ Intercepting traffic without authorization is illegal. /!\
"""

from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import http.server
import json
import logging
import os
import signal
import socket
import socketserver
import sqlite3
import sys
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

LOG = logging.getLogger("imsi-catcher")
__version__ = "v009.4"

# ---------------------------------------------------------------------------
# CLI banner & colour palette (retro 80s terminal: phosphor green + amber)
# ---------------------------------------------------------------------------
BANNER_ART = r"""
  ██████╗ ███████╗███╗   ███╗    ██╗███╗   ███╗███████╗██╗
 ██╔════╝ ██╔════╝████╗ ████║    ██║████╗ ████║██╔════╝██║
 ██║  ███╗███████╗██╔████╔██║    ██║██╔████╔██║███████╗██║
 ██║   ██║╚════██║██║╚██╔╝██║    ██║██║╚██╔╝██║╚════██║██║
 ╚██████╔╝███████║██║ ╚═╝ ██║    ██║██║ ╚═╝ ██║███████║██║
  ╚═════╝ ╚══════╝╚═╝     ╚═╝    ╚═╝╚═╝     ╚═╝╚══════╝╚═╝
       G S M   ·   I M S I   ·   C A T C H E R
"""

C_RESET = "\033[0m"
C_GREEN = "\033[1;32m"   # phosphor green
C_DIM_G = "\033[2;32m"
C_AMBER = "\033[1;33m"   # amber warning
C_CYAN  = "\033[1;36m"
C_RED   = "\033[1;31m"

HELP_EPILOG = f"""
{C_GREEN}EXAMPLES{C_RESET}
  {C_CYAN}# Listen on all interfaces on UDP/4729, persist to SQLite + dashboard{C_RESET}
  sudo python3 gsm-imsi-catcher.py -w capture.db

  {C_CYAN}# Sniff with scapy from a specific iface (requires root){C_RESET}
  sudo python3 gsm-imsi-catcher.py -s -i wlan0 -w capture.db

  {C_CYAN}# Also write every observation to a CSV-flavoured text file{C_RESET}
  python3 gsm-imsi-catcher.py -w /var/lib/imsi/capture.db -t /var/log/imsi.log

  {C_CYAN}# Track one IMSI, purge offline entries after 30 min{C_RESET}
  python3 gsm-imsi-catcher.py -m 262011234567890 --purge-minutes 30 -w capture.db

  {C_CYAN}# Restrict dashboard to localhost only (already the default){C_RESET}
  python3 gsm-imsi-catcher.py -w capture.db --dashboard-bind 127.0.0.1

{C_GREEN}GSMTAP SOURCES (examples){C_RESET}
  * gr-gsm / gsm-receiver → UDP/4729
  * OsmocomBB, srsRAN mobile → UDP/4729
  * GNU Radio flowgraph GSMTAP sink

{C_GREEN}DASHBOARD{C_RESET}
  Default URL: http://127.0.0.1:8080/
  Endpoints:
    /                      HTML UI (dashboard_template.html)
    /api/stream            SSE feed of new observations
    /api/unique_imsis      aggregated IMSI list
    /api/suspicious        single-appearance foreign-MCC IMSIs
    /api/cells             serving + neighbour registry
    /api/trace/<imsi>      per-IMSI cell history
    /api/backup            SQLite snapshot download
    /health                JSON health probe

{C_RED}LEGAL{C_RESET}
  Intercepting GSM/UMTS/LTE traffic without written authorisation is
  illegal in most jurisdictions. Use only on networks and devices you
  own or have explicit permission to test.

{C_GREEN}ENVIRONMENT{C_RESET}
  * Python 3.9+
  * Optional: scapy (only for -s / --sniff)
  * File: mcc-mnc/mcc_codes.json next to this script
"""


def print_banner(version: str = __version__) -> None:
    """Print the retro CLI banner."""
    print(C_GREEN + BANNER_ART + C_RESET)
    print(f"{C_DIM_G}   ─────────────────────────────────────────────────────────────{C_RESET}")
    print(f"{C_AMBER}   {version}  ·  {C_CYAN}GSMTAP IMSI SNIFFER{C_RESET}  "
          f"{C_DIM_G}·  Retro dashboard on :8080{C_RESET}")
    print(f"{C_RED}   ⚠  Intercepting traffic without authorization is illegal.{C_RESET}")
    print(f"{C_DIM_G}   Use only on networks/devices you own or are authorised to test.{C_RESET}\n")


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
GSMTAP_SUBTYPE_BCCH    = 0x01
# NOTE: 0x03 is RACH per libosmocore gsmtap.h. Kept for field compat with the
# original toolchain; if your feed uses true SCH, override this.
GSMTAP_SUBTYPE_SCH     = 0x03
GSMTAP_SUBTYPE_SDCCH   = 0x06
GSMTAP_SUBTYPE_SDCCH4  = 0x07
GSMTAP_SUBTYPE_SDCCH8  = 0x08

MSG_PAGING_REQ_TYPE_1  = 0x21
MSG_PAGING_REQ_TYPE_2  = 0x22
MSG_SYSINFO_TYPE_2     = 0x1A
MSG_SYSINFO_TYPE_2BIS  = 0x02
MSG_SYSINFO_TYPE_2TER  = 0x03
MSG_SYSINFO_TYPE_3     = 0x1b

OFF_MSG_TYPE   = 0x12
OFF_CELL_HI    = 0x13
OFF_CELL_LO    = 0x14
OFF_LAI        = 0x15
OFF_LAC_HI     = 0x18
OFF_LAC_LO     = 0x19

DEFAULT_MCC_DB = Path(__file__).resolve().parent / "mcc-mnc" / "mcc_codes.json"
DEFAULT_PURGE_MINUTES = 10
PURGE_INTERVAL = dt.timedelta(seconds=60)
OUTPUT_DIR = Path("output_files")
DASHBOARD_PORT = 8080
# Safer default: loopback only. Override with --dashboard-bind "" for LAN.
DASHBOARD_BIND = "127.0.0.1"
CLI_TS_FMT = "%Y-%m-%d_%H:%M:%S"
DEFAULT_REPLAY_LIMIT = 10000

SIG_HISTORY_MAX = 60
CELLS_SAVE_INTERVAL = 30.0

SIG_WARN_SAMPLES = 100
SIG_WARN_THRESHOLD_DBM = -40
SIG_WARN_MIN_BAD = 51

SUSPICIOUS_LIMIT = 500

MM_MSG_WITH_IMSI = {
    0x08,  # Location Updating Request
    0x24,  # CM Service Request
    0x25,  # CM Service Prompt
    0x27,  # Paging Response
    0x3C,  # CM Re-Establishment Request
    0x59,  # Identity Response
}

SERVER_STARTED = threading.Event()
SERVER_ERROR: Optional[str] = None


def cli_timestamp(now: dt.datetime) -> str:
    return now.astimezone().strftime(CLI_TS_FMT)


def _resolve_output_path(filename: str) -> Path:
    """Resolve -w / -t argument.

    * Absolute paths are used verbatim.
    * Relative paths are placed under OUTPUT_DIR / basename.
    """
    p = Path(filename)
    if p.is_absolute():
        return p
    return OUTPUT_DIR / p.name


# ---------------------------------------------------------------------------
# ARFCN -> downlink MHz (unchanged)
# ---------------------------------------------------------------------------
def arfcn_to_freq(arfcn: Optional[int]) -> Optional[float]:
    if arfcn is None:
        return None
    a = int(arfcn)
    if 0 <= a <= 124:            # P-GSM 900
        return 935.0 + 0.2 * a
    if 975 <= a <= 1023:         # E-GSM 900
        return 935.0 + 0.2 * (a - 1024)
    if 128 <= a <= 251:          # GSM 850
        return 869.2 + 0.2 * (a - 128)
    if 512 <= a <= 885:          # DCS 1800 / PCS 1900
        return 1805.2 + 0.2 * (a - 512)
    return None


class GsmtapHeader(ctypes.BigEndianStructure):
    _pack_ = 1
    _fields_ = [
        ("version",      ctypes.c_ubyte), ("hdr_len",      ctypes.c_ubyte),
        ("type",         ctypes.c_ubyte), ("timeslot",     ctypes.c_ubyte),
        ("arfcn",        ctypes.c_uint16),("signal_dbm",   ctypes.c_ubyte),
        ("snr_db",       ctypes.c_ubyte), ("frame_number", ctypes.c_uint32),
        ("sub_type",     ctypes.c_ubyte), ("antenna_nr",   ctypes.c_ubyte),
        ("sub_slot",     ctypes.c_ubyte), ("res",          ctypes.c_ubyte),
    ]


GSMTAP_HDR_SIZE = ctypes.sizeof(GsmtapHeader)


@dataclass(frozen=True)
class CellInfo:
    mcc: str
    mnc: str
    lac: int
    cell: int


# ---------------------------------------------------------------------------
# BCD & helpers
# ---------------------------------------------------------------------------
def decode_imsi(imsi: bytes) -> tuple[str, str, str]:
    nibbles: list[str] = []
    for byte in imsi:
        nibbles.append(f"{byte & 0x0f:x}")
        nibbles.append(f"{(byte >> 4) & 0x0f:x}")
    hex_str = "".join(nibbles).rstrip("fF")
    return hex_str, hex_str[1:4], hex_str[4:6]


def str_tmsi(tmsi: bytes | bytearray | str) -> str:
    if not tmsi:
        return ""
    if isinstance(tmsi, str):
        return tmsi
    return str(int.from_bytes(bytes(tmsi), "big", signed=False))


def to_int8(value: int) -> int:
    return value - 256 if value > 127 else value


def parse_cell_info(payload: bytes) -> Optional[CellInfo]:
    if len(payload) <= OFF_LAC_LO or payload[OFF_MSG_TYPE] != MSG_SYSINFO_TYPE_3:
        return None
    b1, b2, b3 = payload[OFF_LAI], payload[OFF_LAI + 1], payload[OFF_LAI + 2]
    mcc = f"{b1 & 0x0f}{(b1 >> 4) & 0x0f}{b2 & 0x0f}"
    mnc1 = (b2 >> 4) & 0x0f
    if mnc1 == 0x0f:
        mnc = f"{b3 & 0x0f}{(b3 >> 4) & 0x0f}"
    else:
        mnc = f"{mnc1}{b3 & 0x0f}{(b3 >> 4) & 0x0f}"
    lac  = (payload[OFF_LAC_HI] << 8) | payload[OFF_LAC_LO]
    cell = (payload[OFF_CELL_HI] << 8) | payload[OFF_CELL_LO]
    return CellInfo(mcc=mcc, mnc=mnc, lac=lac, cell=cell)


def _decode_lai_at(p: bytes, i: int) -> Optional[tuple[str, str, int]]:
    if i + 5 >= len(p):
        return None
    b0, b1, b2 = p[i + 1], p[i + 2], p[i + 3]
    mcc1, mcc2, mcc3 = b0 & 0x0F, (b0 >> 4) & 0x0F, b1 & 0x0F
    if mcc1 > 9 or mcc2 > 9 or mcc3 > 9:
        return None
    mcc = f"{mcc1}{mcc2}{mcc3}"
    mnc_third = (b1 >> 4) & 0x0F
    mnc1, mnc2 = b2 & 0x0F, (b2 >> 4) & 0x0F
    if mnc_third == 0x0F:
        if mnc1 > 9 or mnc2 > 9:
            return None
        mnc = f"{mnc1}{mnc2}"
    else:
        if mnc_third > 9 or mnc1 > 9 or mnc2 > 9:
            return None
        mnc = f"{mnc1}{mnc2}{mnc_third}"
    lac = (p[i + 4] << 8) | p[i + 5]
    return mcc, mnc, lac


def _getbit(body: bytes, bit: int) -> int:
    idx = bit >> 3
    if idx >= len(body):
        return 0
    return (body[idx] >> (7 - (bit & 7))) & 1


def _parse_chan_desc_bits(body: bytes, bit_off: int) -> tuple[list[int], int]:
    fmt = _getbit(body, bit_off)
    bit_off += 1
    if fmt == 0:
        return [i for i in range(124) if _getbit(body, bit_off + i)], bit_off + 124
    ri = (_getbit(body, bit_off) << 1) | _getbit(body, bit_off + 1)
    bit_off += 2
    width = {0b00: 9, 0b01: 10, 0b10: 8, 0b11: 7}[ri]
    origin = thresh = nbits = 0
    for _ in range(width):
        origin = (origin << 1) | _getbit(body, bit_off); bit_off += 1
    for _ in range(width):
        thresh = (thresh << 1) | _getbit(body, bit_off); bit_off += 1
    for _ in range(width):
        nbits = (nbits << 1) | _getbit(body, bit_off); bit_off += 1
    out: list[int] = []
    if thresh == 0:
        return out, bit_off + nbits
    for k in range(min(nbits, 1024)):
        if _getbit(body, bit_off + k):
            a = origin + k * thresh
            if 0 <= a <= 1023:
                out.append(a)
    return out, bit_off + nbits


def parse_si2_neighbors(body: bytes, tracker: "ImsiTracker") -> None:
    if len(body) < 3:
        return
    src = {
        MSG_SYSINFO_TYPE_2:    "SI2",
        MSG_SYSINFO_TYPE_2BIS: "SI2bis",
        MSG_SYSINFO_TYPE_2TER: "SI2ter",
    }.get(body[0])
    if src is None:
        return
    try:
        arfcns, _ = _parse_chan_desc_bits(body, 8 + 1 + 8)
    except Exception:
        return
    for a in arfcns:
        tracker.cells.add_neighbor(a, src)


def parse_sch_bsic(payload: bytes) -> Optional[tuple[int, int]]:
    if len(payload) < GSMTAP_HDR_SIZE + 4:
        return None
    word = int.from_bytes(payload[GSMTAP_HDR_SIZE:GSMTAP_HDR_SIZE + 4], "big")
    msg25 = word >> 7
    bsic = (msg25 >> 19) & 0x3F
    return (bsic >> 3) & 0x07, bsic & 0x07


# ===========================================================================
# CELL REGISTRY
# ===========================================================================
@dataclass
class NeighborEntry:
    arfcn: int
    source: str
    first_seen: dt.datetime
    last_seen: dt.datetime
    ncc: Optional[int] = None
    bcc: Optional[int] = None
    hits: int = 0


class CellRegistry:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._serving: dict[tuple, dict] = {}
        self._neighbors: dict[int, NeighborEntry] = {}
        self._bsic: dict[int, tuple[int, int]] = {}
        self._db_path: Optional[str] = None

    def attach_db(self, db_path: str) -> None:
        self._db_path = db_path
        try:
            conn = sqlite3.connect(db_path, timeout=2.0)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""CREATE TABLE IF NOT EXISTS cells (
                mcc TEXT NOT NULL, mnc TEXT NOT NULL,
                lac INTEGER NOT NULL, cell INTEGER NOT NULL,
                arfcn INTEGER,
                first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                hits INTEGER DEFAULT 1,
                sig_history TEXT,
                PRIMARY KEY (mcc, mnc, lac, cell)
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS neighbors (
                arfcn INTEGER PRIMARY KEY,
                source TEXT, first_seen TEXT, last_seen TEXT,
                hits INTEGER, ncc INTEGER, bcc INTEGER
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS bsic_cache (
                arfcn INTEGER PRIMARY KEY, ncc INTEGER, bcc INTEGER
            )""")
            conn.commit()
            conn.close()
            self._load_from_db()
        except Exception as e:
            print(f"[cells-db] attach error: {e}", file=sys.stderr)

    def _load_from_db(self) -> None:
        if not self._db_path:
            return
        try:
            conn = sqlite3.connect(self._db_path, timeout=2.0)
            for row in conn.execute(
                "SELECT mcc, mnc, lac, cell, arfcn, first_seen, last_seen, "
                "hits, sig_history FROM cells"
            ):
                mcc, mnc, lac, cell, arfcn, fs, ls, hits, sh = row
                key = (mcc, mnc, str(lac), str(cell))
                hist = json.loads(sh) if sh else []
                if len(hist) > SIG_HISTORY_MAX:
                    hist = hist[-SIG_HISTORY_MAX:]
                self._serving[key] = {
                    "mcc": mcc, "mnc": mnc, "lac": lac, "cell": cell,
                    "arfcn": arfcn,
                    "first_seen": dt.datetime.fromisoformat(fs),
                    "last_seen": dt.datetime.fromisoformat(ls),
                    "hits": hits or 0,
                    "sig_history": hist,
                }
            for row in conn.execute(
                "SELECT arfcn, source, first_seen, last_seen, hits, ncc, bcc FROM neighbors"
            ):
                arfcn, source, fs, ls, hits, ncc, bcc = row
                self._neighbors[arfcn] = NeighborEntry(
                    arfcn=arfcn, source=source or "?",
                    first_seen=dt.datetime.fromisoformat(fs),
                    last_seen=dt.datetime.fromisoformat(ls),
                    ncc=ncc, bcc=bcc, hits=hits or 0,
                )
            for row in conn.execute("SELECT arfcn, ncc, bcc FROM bsic_cache"):
                arfcn, ncc, bcc = row
                self._bsic[arfcn] = (ncc, bcc)
            conn.close()
            if self._serving or self._neighbors:
                print(f"[cells-db] loaded {len(self._serving)} cells, "
                      f"{len(self._neighbors)} neighbours")
        except Exception as e:
            print(f"[cells-db] load error: {e}", file=sys.stderr)

    def save_to_db(self) -> None:
        if not self._db_path:
            return
        with self._lock:
            try:
                conn = sqlite3.connect(self._db_path, timeout=5.0)
                conn.execute("PRAGMA journal_mode=WAL")
                for e in self._serving.values():
                    conn.execute(
                        "INSERT OR REPLACE INTO cells "
                        "(mcc, mnc, lac, cell, arfcn, first_seen, last_seen, hits, sig_history) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (e["mcc"], e["mnc"], e["lac"], e["cell"], e.get("arfcn"),
                         e["first_seen"].isoformat(), e["last_seen"].isoformat(),
                         e.get("hits", 0),
                         json.dumps(e.get("sig_history", []))),
                    )
                for arfcn, n in self._neighbors.items():
                    conn.execute(
                        "INSERT OR REPLACE INTO neighbors "
                        "(arfcn, source, first_seen, last_seen, hits, ncc, bcc) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (arfcn, n.source, n.first_seen.isoformat(),
                         n.last_seen.isoformat(), n.hits, n.ncc, n.bcc),
                    )
                for arfcn, (ncc, bcc) in self._bsic.items():
                    conn.execute(
                        "INSERT OR REPLACE INTO bsic_cache (arfcn, ncc, bcc) VALUES (?, ?, ?)",
                        (arfcn, ncc, bcc),
                    )
                conn.commit()
                conn.close()
            except Exception as e:
                print(f"[cells-db] save error: {e}", file=sys.stderr)

    def touch_serving(self, mcc: str, mnc: str, lac: int, cell: int,
                      arfcn: Optional[int] = None,
                      sig_dbm: Optional[int] = None) -> None:
        now = dt.datetime.now(dt.timezone.utc)
        key = (mcc, mnc, str(lac), str(cell))
        with self._lock:
            e = self._serving.get(key)
            if e is None:
                self._serving[key] = {
                    "mcc": mcc, "mnc": mnc, "lac": lac, "cell": cell,
                    "arfcn": arfcn, "hits": 1,
                    "first_seen": now, "last_seen": now,
                    "sig_history": [],
                }
                e = self._serving[key]
            else:
                e["last_seen"] = now
                e["hits"] += 1
                if arfcn is not None:
                    e["arfcn"] = arfcn
            if sig_dbm is not None and sig_dbm != 0:
                e["sig_history"].append(int(sig_dbm))
                if len(e["sig_history"]) > SIG_HISTORY_MAX:
                    e["sig_history"] = e["sig_history"][-SIG_HISTORY_MAX:]

    def add_neighbor(self, arfcn: int, source: str) -> None:
        now = dt.datetime.now(dt.timezone.utc)
        with self._lock:
            e = self._neighbors.get(arfcn)
            if e is None:
                self._neighbors[arfcn] = NeighborEntry(
                    arfcn=arfcn, source=source,
                    first_seen=now, last_seen=now, hits=1,
                )
            else:
                e.last_seen = now
                e.source = source
                e.hits += 1
            if arfcn in self._bsic:
                self._neighbors[arfcn].ncc, self._neighbors[arfcn].bcc = self._bsic[arfcn]

    def set_bsic(self, arfcn: int, ncc: int, bcc: int) -> None:
        with self._lock:
            self._bsic[arfcn] = (ncc, bcc)
            if arfcn in self._neighbors:
                self._neighbors[arfcn].ncc = ncc
                self._neighbors[arfcn].bcc = bcc

    def get_cell_info(self, mcc: str, mnc: str, lac: int, cell: int) -> Optional[dict]:
        key = (mcc, mnc, str(lac), str(cell))
        with self._lock:
            e = self._serving.get(key)
            if not e:
                return None
            arfcn = e.get("arfcn")
            bsic = self._bsic.get(arfcn) if arfcn is not None else None
            return {
                "arfcn": arfcn,
                "frequency_mhz": arfcn_to_freq(arfcn),
                "bsic_ncc": bsic[0] if bsic else None,
                "bsic_bcc": bsic[1] if bsic else None,
            }

    def snapshot(self) -> dict:
        with self._lock:
            bsics = dict(self._bsic)
            serving = []
            for v in self._serving.values():
                item = dict(v)
                item["first_seen"] = item["first_seen"].isoformat()
                item["last_seen"] = item["last_seen"].isoformat()
                arfcn = item.get("arfcn")
                if arfcn is not None and arfcn in bsics:
                    item["bsic_ncc"], item["bsic_bcc"] = bsics[arfcn]
                else:
                    item["bsic_ncc"] = item["bsic_bcc"] = None
                item["frequency_mhz"] = arfcn_to_freq(arfcn)
                hist = item.get("sig_history") or []
                item["sig_last"] = hist[-1] if hist else None
                serving.append(item)
            neighbors = []
            for v in self._neighbors.values():
                neighbors.append({
                    "arfcn": v.arfcn, "source": v.source,
                    "first_seen": v.first_seen.isoformat(),
                    "last_seen": v.last_seen.isoformat(),
                    "ncc": v.ncc, "bcc": v.bcc, "hits": v.hits,
                    "frequency_mhz": arfcn_to_freq(v.arfcn),
                })
        serving.sort(key=lambda x: x["last_seen"], reverse=True)
        neighbors.sort(key=lambda x: x["last_seen"], reverse=True)
        return {"serving": serving, "neighbors": neighbors}


# ===========================================================================
# DASHBOARD
# ===========================================================================
class DashboardHandler(http.server.BaseHTTPRequestHandler):
    db_path = None
    alerts = []
    stop_event = None
    cells: Optional[CellRegistry] = None
    replay_limit: int = DEFAULT_REPLAY_LIMIT
    started_at: dt.datetime = dt.datetime.now(dt.timezone.utc)

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        try:
            self._route()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            LOG.exception("handler error for %s: %s", self.path, exc)
            try:
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b"Internal server error")
            except Exception:
                pass

    def _route(self):
        parsed_path = urllib.parse.urlparse(self.path)
        path = parsed_path.path

        if path == '/':
            template_path = Path(__file__).resolve().parent / "dashboard_template.html"
            try:
                html = template_path.read_text(encoding='utf-8')
                self.send_response(200); self.send_header('Content-type', 'text/html'); self.end_headers()
                self.wfile.write(html.encode('utf-8'))
            except FileNotFoundError:
                self.send_response(500); self.end_headers()
                self.wfile.write(b"Error: dashboard_template.html not found.")
        elif path == '/health':
            uptime = (dt.datetime.now(dt.timezone.utc) - self.started_at).total_seconds()
            self.send_response(200); self.send_header('Content-type', 'application/json'); self.end_headers()
            self.wfile.write(json.dumps({
                "status": "ok",
                "version": __version__,
                "uptime_seconds": round(uptime, 1),
                "replay_limit": self.replay_limit,
                "db_path": self.db_path,
            }).encode('utf-8'))
        elif path == '/api/config':
            self.send_response(200); self.send_header('Content-type', 'application/json'); self.end_headers()
            self.wfile.write(json.dumps({"alerts": self.alerts}).encode('utf-8'))
        elif path == '/api/cells':
            self.send_response(200); self.send_header('Content-type', 'application/json'); self.end_headers()
            snap = self.cells.snapshot() if self.cells else {"serving": [], "neighbors": []}
            self.wfile.write(json.dumps(snap).encode('utf-8'))
        elif path == '/api/unique_imsis':
            query = urllib.parse.parse_qs(parsed_path.query)
            self.send_response(200); self.send_header('Content-type', 'application/json'); self.end_headers()
            self.wfile.write(json.dumps(self._build_unique_imsis(query)).encode('utf-8'))
        elif path == '/api/suspicious':
            self.send_response(200); self.send_header('Content-type', 'application/json'); self.end_headers()
            self.wfile.write(json.dumps(self._build_suspicious()).encode('utf-8'))
        elif path == '/api/backup':
            self._send_db_backup()
        elif path.startswith('/api/trace/'):
            imsi = urllib.parse.unquote(path[len('/api/trace/'):])
            self.send_response(200); self.send_header('Content-type', 'application/json'); self.end_headers()
            self.wfile.write(json.dumps(self._build_trace(imsi)).encode('utf-8'))
        elif path == '/api/stream':
            self._stream()
        else:
            self.send_response(404); self.end_headers()

    def _stream(self):
        self.send_response(200)
        self.send_header('Content-type', 'text/event-stream')
        self.send_header('Cache-Control', 'no-cache')
        self.send_header('Connection', 'keep-alive')
        self.end_headers()
        try:
            last_id = int(self.headers.get('Last-Event-ID', 0))
        except (TypeError, ValueError):
            last_id = 0
        while not self.stop_event.is_set():
            try:
                conn = sqlite3.connect(self.db_path, timeout=1.0)
                try:
                    conn.row_factory = sqlite3.Row
                    cursor = conn.cursor()
                    if last_id == 0:
                        cursor.execute(
                            "SELECT rowid, * FROM (SELECT rowid, * FROM observations "
                            "ORDER BY rowid DESC LIMIT ?) ORDER BY rowid ASC",
                            (self.replay_limit,),
                        )
                    else:
                        cursor.execute(
                            "SELECT rowid, * FROM observations "
                            "WHERE rowid > ? ORDER BY rowid ASC",
                            (last_id,),
                        )
                    rows = [dict(row) for row in cursor.fetchall()]
                finally:
                    conn.close()
                if rows:
                    last_id = rows[-1]['rowid']
                    self.wfile.write(f"id: {last_id}\ndata: {json.dumps(rows)}\n\n".encode('utf-8'))
                    self.wfile.flush()
                else:
                    self.wfile.write(b": keep-alive\n\n"); self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                break
            except Exception as exc:
                print(f"[SSE Error] {exc}", file=sys.stderr)
                break
            time.sleep(0.5)

    def _send_db_backup(self):
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as tmp:
                tmp_path = tmp.name
            src = sqlite3.connect(self.db_path, timeout=5.0)
            dst = sqlite3.connect(tmp_path)
            try:
                src.backup(dst)
            finally:
                src.close()
                dst.close()
            data = Path(tmp_path).read_bytes()
            fname = Path(self.db_path).name
            self.send_response(200)
            self.send_header('Content-type', 'application/octet-stream')
            self.send_header('Content-Disposition', f'attachment; filename="{fname}"')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except Exception as e:
            self.send_response(500); self.end_headers()
            self.wfile.write(str(e).encode())
        finally:
            if tmp_path:
                try: os.unlink(tmp_path)
                except OSError: pass

    def _build_trace(self, imsi: str) -> dict:
        result: dict = {"imsi": imsi, "trace": []}
        try:
            conn = sqlite3.connect(self.db_path, timeout=2.0)
            try:
                cursor = conn.execute(
                    "SELECT mcc, mnc, lac, cell, MIN(stamp), MAX(stamp), COUNT(*) "
                    "FROM observations WHERE imsi = ? "
                    "GROUP BY mcc, mnc, lac, cell "
                    "ORDER BY MIN(stamp) ASC",
                    (imsi,),
                )
                trace = []
                for row in cursor.fetchall():
                    mcc, mnc, lac, cell, fs, ls, n = row
                    entry = {
                        "mcc": mcc, "mnc": mnc, "lac": lac, "cell": cell,
                        "first_stamp": fs, "last_stamp": ls, "count": n,
                        "arfcn": None, "frequency_mhz": None,
                        "bsic_ncc": None, "bsic_bcc": None,
                    }
                    if self.cells:
                        info = self.cells.get_cell_info(mcc, mnc, lac, cell)
                        if info:
                            entry.update(info)
                    trace.append(entry)
            finally:
                conn.close()
            result["trace"] = trace
        except Exception as e:
            result["error"] = str(e)
        return result

    def _build_unique_imsis(self, query: dict) -> dict:
        result: dict = {
            "total_unique": 0,
            "total_unique_all": 0,
            "imsis": [],
        }
        def _first(key: str) -> str:
            vals = query.get(key) or ['']
            try:
                return (vals[0] or '').strip()
            except (IndexError, TypeError):
                return ''

        try:
            conn = sqlite3.connect(self.db_path, timeout=5.0)
            try:
                where = ["o.imsi IS NOT NULL", "o.imsi != ''"]
                params: list = []
                search = _first('search')
                if search:
                    like = f"%{search}%"
                    where.append(
                        "(o.imsi LIKE ? OR o.imsicountry LIKE ? OR "
                        "o.imsibrand LIKE ? OR o.imsioperator LIKE ? OR "
                        "o.mcc LIKE ? OR o.mnc LIKE ? OR "
                        "CAST(o.lac AS TEXT) LIKE ? OR CAST(o.cell AS TEXT) LIKE ?)"
                    )
                    params.extend([like] * 8)

                for key in ('mcc', 'mnc', 'lac', 'cell'):
                    val = _first(key)
                    if val:
                        where.append(f"o.{key} = ?")
                        params.append(val)

                where_sql = " AND ".join(where)

                count_filtered = conn.execute(
                    f"SELECT COUNT(DISTINCT o.imsi) FROM observations o WHERE {where_sql}",
                    params,
                ).fetchone()[0]
                result['total_unique'] = count_filtered or 0

                count_all = conn.execute(
                    "SELECT COUNT(DISTINCT imsi) FROM observations "
                    "WHERE imsi IS NOT NULL AND imsi != ''"
                ).fetchone()[0]
                result['total_unique_all'] = count_all or 0

                rows = conn.execute(
                    f"SELECT o.imsi, COUNT(*) AS hits, "
                    f"MIN(o.stamp) AS first_seen, MAX(o.stamp) AS last_seen, "
                    f"MIN(o.imsicountry) AS country, MIN(o.imsibrand) AS brand, "
                    f"MIN(o.imsioperator) AS operator, "
                    f"MIN(o.mcc) AS mcc, MIN(o.mnc) AS mnc "
                    f"FROM observations o "
                    f"WHERE {where_sql} "
                    f"GROUP BY o.imsi "
                    f"ORDER BY MAX(o.stamp) DESC",
                    params,
                ).fetchall()
                for row in rows:
                    imsi, hits, fs, ls, country, brand, operator, mcc, mnc = row
                    result['imsis'].append({
                        "imsi": imsi,
                        "hits": hits,
                        "first_seen": fs,
                        "last_seen": ls,
                        "imsicountry": country or "",
                        "imsibrand": brand or "",
                        "imsioperator": operator or "",
                        "mcc": mcc or "",
                        "mnc": mnc or "",
                    })
            finally:
                conn.close()
        except Exception as e:
            result["error"] = str(e)
        return result

    def _build_suspicious(self, limit: int = SUSPICIOUS_LIMIT) -> dict:
        result: dict = {"suspicious": []}
        try:
            conn = sqlite3.connect(self.db_path, timeout=2.0)
            try:
                cursor = conn.execute(
                    "SELECT o.imsi, o.mcc, o.mnc, o.lac, o.cell, o.stamp, "
                    "       o.imsicountry, o.imsioperator "
                    "FROM observations o "
                    "INNER JOIN ("
                    "    SELECT imsi FROM observations "
                    "    GROUP BY imsi HAVING COUNT(*) = 1"
                    ") single ON single.imsi = o.imsi "
                    "WHERE SUBSTR(o.imsi, 1, 3) != o.mcc "
                    "ORDER BY o.stamp DESC LIMIT ?",
                    (limit,),
                )
                for row in cursor.fetchall():
                    imsi, mcc, mnc, lac, cell, stamp, imsicountry, imsioperator = row
                    result["suspicious"].append({
                        "imsi": imsi, "mcc": mcc, "mnc": mnc,
                        "lac": lac, "cell": cell, "stamp": stamp,
                        "imsicountry": imsicountry,
                        "imsioperator": imsioperator,
                    })
            finally:
                conn.close()
        except Exception as e:
            result["error"] = str(e)
        return result


class _HttpServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    address_family = socket.AF_INET


def start_dashboard(db_path: str, alerts: list, stop_event: threading.Event,
                    cells: CellRegistry, port: int = DASHBOARD_PORT,
                    bind: str = DASHBOARD_BIND,
                    replay_limit: int = DEFAULT_REPLAY_LIMIT) -> bool:
    global SERVER_ERROR
    SERVER_ERROR = None
    SERVER_STARTED.clear()

    DashboardHandler.db_path = db_path
    DashboardHandler.alerts = alerts
    DashboardHandler.stop_event = stop_event
    DashboardHandler.cells = cells
    DashboardHandler.replay_limit = replay_limit
    DashboardHandler.started_at = dt.datetime.now(dt.timezone.utc)

    def _run():
        global SERVER_ERROR
        try:
            socketserver.TCPServer.allow_reuse_address = True
            httpd = _HttpServer((bind, port), DashboardHandler)
        except OSError as e:
            SERVER_ERROR = f"{e}"
            print(f"\n{C_RED}[dashboard error] Could not bind {bind or '*'}:{port}: {e}{C_RESET}",
                  file=sys.stderr)
            print("  → Is another instance already running? Try: pkill -f gsm-imsi-catcher",
                  file=sys.stderr)
            SERVER_STARTED.set()
            return
        except Exception as e:
            SERVER_ERROR = f"{e}"
            print(f"\n{C_RED}[dashboard error] Unexpected failure: {e}{C_RESET}",
                  file=sys.stderr)
            SERVER_STARTED.set()
            return
        try:
            actual_host, actual_port = httpd.server_address[:2]
            print(f"{C_GREEN}[dashboard] Listening on http://{actual_host or '*'}:{actual_port} "
                  f"({bind or 'all interfaces'}){C_RESET}")
            print(f"{C_GREEN}[dashboard] Open http://127.0.0.1:{actual_port}/ in your browser{C_RESET}")
            SERVER_STARTED.set()
            with httpd:
                httpd.serve_forever()
        except Exception as e:
            SERVER_ERROR = f"{e}"
            print(f"\n{C_RED}[dashboard error] Server loop failed: {e}{C_RESET}",
                  file=sys.stderr)
        finally:
            try: httpd.server_close()
            except Exception: pass
            SERVER_STARTED.set()

    t = threading.Thread(target=_run, daemon=True, name="dashboard")
    t.start()
    SERVER_STARTED.wait(timeout=3.0)
    return SERVER_ERROR is None


# ===========================================================================
# TRACKER
# ===========================================================================
OutputFn = Callable[[str, str, str, str, str, str, str, str,
                     str, str, str, str, dt.datetime, Optional[bytes]], None]


class ImsiTracker:
    _RADIO_COLUMNS = (
        ("timeslot", "integer"), ("signal_dbm", "integer"), ("snr_db", "integer"),
        ("antenna_nr", "integer"), ("sub_slot", "integer"),
    )

    def __init__(self, mcc_db: Path = DEFAULT_MCC_DB,
                 purge_minutes: int = DEFAULT_PURGE_MINUTES,
                 output_fn: Optional[OutputFn] = None) -> None:
        self.mcc_codes = self._load_mcc_codes(mcc_db)
        self.imsi_to_track: bytes = b""
        self.imsistate: dict[str, dict] = {}
        self.imsis: set[bytes] = set()
        self.tmsis: dict[str, bytes] = {}
        self.nb_imsi = 0
        self.mcc = self.mnc = self.lac = self.cell = ""
        self.country = self.brand = self.operator = ""
        self.purge_after = dt.timedelta(minutes=purge_minutes)
        self._last_purge: Optional[dt.datetime] = None
        self._imsi_info_cache: dict[bytes, tuple[str, str, str, str]] = {}
        self.show_all_tmsi = False
        self.current_hdr: Optional[GsmtapHeader] = None
        self.sqlite_con: Optional[sqlite3.Connection] = None
        self.textfile_path: Optional[Path] = None
        self.output_function: OutputFn = output_fn or self.output
        self.cells = CellRegistry()
        self._signal_samples: list[int] = []
        self._signal_warned: bool = False
        self._existing_observations: int = 0
        self._existing_unique_imsis: int = 0
        self._db_preexisting: bool = False

    @staticmethod
    def _load_mcc_codes(path: Path) -> dict:
        try:
            with open(path, "r", encoding="utf8") as fh:
                return json.load(fh)
        except FileNotFoundError:
            print(f"[error] MCC/MNC table not found at {path}", file=sys.stderr)
            sys.exit(1)

    def sample_signal(self, sig_dbm: Optional[int]) -> None:
        if self._signal_warned or sig_dbm is None or sig_dbm == 0:
            return
        if len(self._signal_samples) < SIG_WARN_SAMPLES:
            self._signal_samples.append(int(sig_dbm))
            if len(self._signal_samples) == SIG_WARN_SAMPLES:
                bad = sum(1 for s in self._signal_samples if s < SIG_WARN_THRESHOLD_DBM)
                if bad >= SIG_WARN_MIN_BAD:
                    print(
                        f"{C_AMBER}[warning] GSMTAP signal field looks uncalibrated: "
                        f"{bad}/{SIG_WARN_SAMPLES} first samples were < {SIG_WARN_THRESHOLD_DBM} dBm. "
                        f"Sparklines and the Signal column will be misleading.{C_RESET}",
                        file=sys.stderr,
                    )
                self._signal_warned = True

    # ------------------------------------------------------------------
    # Persistent store
    # ------------------------------------------------------------------
    def sqlite_file(self, filename: str) -> str:
        db_path = _resolve_output_path(filename)
        db_path.parent.mkdir(parents=True, exist_ok=True)

        existed = db_path.exists()
        size_before = db_path.stat().st_size if existed else 0

        print(f"Saving observations to SQLite database {db_path}")
        if existed:
            print(f"  → Existing database found ({size_before:,} bytes) — appending to it")
        else:
            print(f"  → Creating a new database")

        self.sqlite_con = sqlite3.connect(str(db_path))
        self.sqlite_con.text_factory = str
        self.sqlite_con.execute("PRAGMA journal_mode=WAL")
        self.sqlite_con.execute("PRAGMA synchronous=NORMAL")

        self.sqlite_con.execute(
            "CREATE TABLE IF NOT EXISTS observations("
            "stamp text, tmsi1 text, tmsi2 text, imsi text,"
            "imsicountry text, imsibrand text, imsioperator text,"
            "mcc text, mnc text, lac integer, cell integer);"
        )
        existing_cols = {r[1] for r in self.sqlite_con.execute(
            "PRAGMA table_info(observations)").fetchall()}
        for col, ctype in self._RADIO_COLUMNS:
            if col not in existing_cols:
                self.sqlite_con.execute(
                    f"ALTER TABLE observations ADD COLUMN {col} {ctype}")
        self.sqlite_con.execute(
            "CREATE INDEX IF NOT EXISTS obs_imsi ON observations(imsi);")
        self.sqlite_con.execute(
            "CREATE INDEX IF NOT EXISTS obs_stamp ON observations(stamp);")
        self.sqlite_con.commit()

        try:
            self._existing_observations = self.sqlite_con.execute(
                "SELECT COUNT(*) FROM observations").fetchone()[0] or 0
            self._existing_unique_imsis = self.sqlite_con.execute(
                "SELECT COUNT(DISTINCT imsi) FROM observations "
                "WHERE imsi IS NOT NULL AND imsi != ''"
            ).fetchone()[0] or 0
        except sqlite3.Error:
            self._existing_observations = 0
            self._existing_unique_imsis = 0
        self._db_preexisting = existed and self._existing_observations > 0

        if self._existing_observations:
            print(f"  → Loaded {self._existing_observations:,} existing observations, "
                  f"{self._existing_unique_imsis:,} unique IMSIs")

        self.cells.attach_db(str(db_path))
        return str(db_path)

    def cumulative_unique_count(self) -> int:
        if not self.sqlite_con:
            return 0
        try:
            return self.sqlite_con.execute(
                "SELECT COUNT(DISTINCT imsi) FROM observations "
                "WHERE imsi IS NOT NULL AND imsi != ''"
            ).fetchone()[0] or 0
        except sqlite3.Error:
            return 0

    def cumulative_observation_count(self) -> int:
        if not self.sqlite_con:
            return 0
        try:
            return self.sqlite_con.execute(
                "SELECT COUNT(*) FROM observations").fetchone()[0] or 0
        except sqlite3.Error:
            return 0

    def _checkpoint_and_close(self) -> None:
        if not self.sqlite_con:
            return
        try:
            self.sqlite_con.commit()
            self.sqlite_con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error:
            pass
        finally:
            try:
                self.sqlite_con.close()
            except Exception:
                pass
            self.sqlite_con = None

    # ------------------------------------------------------------------
    # Text dump
    # ------------------------------------------------------------------
    def text_file(self, filename: str) -> None:
        path = _resolve_output_path(filename)   # absolute paths preserved
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists() or path.stat().st_size == 0:
            path.write_text("stamp, tmsi1, tmsi2, imsi, imsicountry, imsibrand, "
                            "imsioperator, mcc, mnc, lac, cell\n", encoding="utf-8")
            print(f"Saving observations to text file {path} (new)")
        else:
            print(f"Saving observations to text file {path} (appending)")
        self.textfile_path = path

    # ------------------------------------------------------------------
    # Cell state
    # ------------------------------------------------------------------
    def current_cell(self, cell: CellInfo) -> None:
        self.mcc, self.mnc = cell.mcc, cell.mnc
        self.lac = str(cell.lac)
        if cell.cell != 0:
            self.cell = str(cell.cell)
        info = self.mcc_codes.get(cell.mcc, {}).get(cell.mnc)
        if info:
            self.brand, self.operator, self.country, *_ = info
        else:
            self.country = ("" if cell.mcc in self.mcc_codes
                            else f"Unknown MCC {cell.mcc}")
            self.brand = self.operator = f"Unknown MNC {cell.mnc}"
        if cell.cell != 0:
            arfcn = self.current_hdr.arfcn if self.current_hdr else None
            sig = to_int8(self.current_hdr.signal_dbm) if self.current_hdr else None
            self.cells.touch_serving(cell.mcc, cell.mnc, cell.lac, cell.cell,
                                     arfcn, sig)

    def track_this_imsi(self, imsi_hex: str) -> None:
        if not imsi_hex or not imsi_hex.isdigit():
            raise SystemExit(f"IMSI must be decimal digits, got {imsi_hex!r}")
        if len(imsi_hex) > 15 or len(imsi_hex) % 2 == 0:
            raise SystemExit(f"IMSI must be odd length (1-15 digits), got {len(imsi_hex)}")
        padded = "9" + imsi_hex
        self.imsi_to_track = bytes(int(padded[i + 1]) * 16 + int(padded[i])
                                   for i in range(0, len(padded) - 1, 2))

    def str_imsi(self, imsi: bytes, packet: Optional[bytes] = None) -> tuple[str, str, str, str]:
        cached = self._imsi_info_cache.get(imsi)
        if cached:
            return cached
        hex_str, mcc, mnc = decode_imsi(imsi)
        entry = self.mcc_codes.get(mcc)
        if entry and mnc in entry:
            brand, operator, country, *_ = entry[mnc]
            formatted = f"{mcc} {mnc} {hex_str[6:]}"
        elif entry and (mnc3 := mnc + hex_str[6:7]) in entry:
            brand, operator, country, *_ = entry[mnc3]
            formatted = f"{mcc} {mnc3} {hex_str[7:]}"
        else:
            country = ("" if mcc in self.mcc_codes else f"Unknown MCC {mcc}")
            brand = operator = f"Unknown MNC {mnc}"
            formatted = f"{mcc} {mnc} {hex_str[6:]}"
        result = (formatted, country or "", brand or "", operator or "")
        self._imsi_info_cache[imsi] = result
        return result

    def _track_one(self, arfcn: int, imsi: bytes, tmsi1: str, tmsi2: str) -> bool:
        if not imsi or len(imsi) < 5:
            return False
        hex_str, mcc, mnc = decode_imsi(imsi)
        if len(hex_str) < 6 or len(mcc) != 3 or len(mnc) < 2:
            return False
        if self.imsi_to_track and not imsi.startswith(self.imsi_to_track):
            return False
        changed = False
        if imsi not in self.imsis:
            self.imsis.add(imsi); self.nb_imsi += 1; changed = True
        self.imsi_seen(imsi, arfcn)
        for tmsi in (tmsi1, tmsi2):
            if tmsi and self.tmsis.get(tmsi) != imsi:
                self.tmsis[tmsi] = imsi; changed = True
        return changed

    def register_imsi(self, arfcn: int, imsi1: bytes = b"", imsi2: bytes = b"",
                      tmsi1: bytes | bytearray | str = b"",
                      tmsi2: bytes | bytearray | str = b"",
                      packet: Optional[bytes] = None) -> None:
        t1, t2 = str_tmsi(tmsi1), str_tmsi(tmsi2)
        do_print = False
        if imsi1: do_print |= self._track_one(arfcn, imsi1, t1, t2)
        if imsi2: do_print |= self._track_one(arfcn, imsi2, t1, t2)
        if not imsi1 and not imsi2:
            if t1 and t2 and t2 in self.tmsis:
                imsi1 = self.tmsis.pop(t2); self.tmsis[t1] = imsi1; do_print = True
            if t1 in self.tmsis and self.tmsis[t1]:
                self.imsi_seen(self.tmsis[t1], arfcn)
            if self.show_all_tmsi:
                for tmsi in (t1, t2):
                    if tmsi and tmsi not in self.tmsis:
                        self.tmsis[tmsi] = b""; do_print = True
        if do_print:
            emitted = False
            if imsi1: self._emit(self.nb_imsi, t1, t2, imsi1, packet); emitted = True
            if imsi2: self._emit(self.nb_imsi, t1, t2, imsi2, packet); emitted = True
            if not emitted and self.show_all_tmsi:
                self._emit(self.nb_imsi, t1, t2, None, packet)

    def imsi_seen(self, imsi: bytes, arfcn: int) -> None:
        now = dt.datetime.now(dt.timezone.utc)
        hex_str, _, _ = decode_imsi(imsi)
        entry = self.imsistate.get(hex_str)
        if entry is None:
            self.imsistate[hex_str] = {"firstseen": now, "lastseen": now, "arfcn": arfcn}
        else:
            entry["lastseen"] = now
        if self._last_purge is None or now - self._last_purge > PURGE_INTERVAL:
            self._purge_old(now); self._last_purge = now

    def _purge_old(self, now: dt.datetime) -> None:
        cutoff = now - self.purge_after
        stale = {k for k, v in self.imsistate.items() if v["lastseen"] < cutoff}
        for key in stale:
            del self.imsistate[key]

    def header(self) -> None:
        print(f"{'#':>7s} | {'TMSI-1':<10s} | {'TMSI-2':<10s} | {'IMSI':<17s} | "
              f"{'Country':<20s} | {'Brand':<22s} | {'Operator':<35s} | "
              f"{'MCC':>4s} | {'MNC':>5s} | {'LAC':>6s} | {'CellId':>7s} | "
              f"{'Sig':>4s} | {'Ant':>5s} | {'Slot':>7s} | Timestamp")

    def output(self, cpt: str, tmsi1: str, tmsi2: str, imsi: str,
               imsicountry: str, imsibrand: str, imsioperator: str,
               mcc: str, mnc: str, lac: str, cell: str, now: dt.datetime,
               packet: Optional[bytes] = None) -> None:
        hdr = self.current_hdr
        sig, ant, sub = (0, 0, 0) if hdr is None else (
            to_int8(hdr.signal_dbm), hdr.antenna_nr, hdr.sub_slot)
        print(f"{cpt:>7s} | {(tmsi1 or '-'):<10s} | {(tmsi2 or '-'):<10s} | "
              f"{(imsi or '-'):<17s} | {(imsicountry or '-'):<20s} | "
              f"{(imsibrand or '-'):<22s} | {(imsioperator or '-'):<35s} | "
              f"{mcc:>4s} | {mnc:>5s} | {lac:>6s} | {cell:>7s} | "
              f"{sig:>4d} | {ant:>5d} | {sub:>7d} | {cli_timestamp(now)}")

    def _emit(self, cpt: int, tmsi1: str, tmsi2: str, imsi: Optional[bytes],
              packet: Optional[bytes]) -> None:
        if imsi:
            imsi_str, country, brand, operator = self.str_imsi(imsi, packet)
        else:
            imsi_str, country, brand, operator = "", "", "", ""
        now = dt.datetime.now(dt.timezone.utc)
        self.output_function(str(cpt), tmsi1, tmsi2, imsi_str, country, brand,
                             operator, self.mcc, self.mnc, self.lac, self.cell,
                             now, packet)
        if self.textfile_path:
            with self.textfile_path.open("a", encoding="utf-8") as fh:
                fh.write(f"{now.isoformat()}, {tmsi1}, {tmsi2}, {imsi_str}, "
                         f"{country}, {brand}, {operator}, {self.mcc}, "
                         f"{self.mnc}, {self.lac}, {self.cell}\n")
        if self.sqlite_con:
            hdr = self.current_hdr
            if hdr is not None:
                self.sqlite_con.execute(
                    "INSERT INTO observations(stamp, tmsi1, tmsi2, imsi, "
                    "imsicountry, imsibrand, imsioperator, mcc, mnc, lac, cell, "
                    "timeslot, signal_dbm, snr_db, antenna_nr, sub_slot) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (now.isoformat(), tmsi1 or None, tmsi2 or None, imsi_str or None,
                     country or None, brand or None, operator or None,
                     self.mcc, self.mnc, self.lac, self.cell, hdr.timeslot,
                     to_int8(hdr.signal_dbm), hdr.snr_db,
                     hdr.antenna_nr, hdr.sub_slot),
                )
            else:
                self.sqlite_con.execute(
                    "INSERT INTO observations(stamp, tmsi1, tmsi2, imsi, "
                    "imsicountry, imsibrand, imsioperator, mcc, mnc, lac, cell) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (now.isoformat(), tmsi1 or None, tmsi2 or None, imsi_str or None,
                     country or None, brand or None, operator or None,
                     self.mcc, self.mnc, self.lac, self.cell),
                )
            self.sqlite_con.commit()


# ---------------------------------------------------------------------------
# Packet dispatch
# ---------------------------------------------------------------------------
def find_imsi(payload: bytes, tracker: ImsiTracker) -> None:
    if len(payload) < GSMTAP_HDR_SIZE:
        return
    hdr = GsmtapHeader.from_buffer_copy(payload)
    tracker.current_hdr = hdr
    tracker.sample_signal(to_int8(hdr.signal_dbm))

    if hdr.sub_type == GSMTAP_SUBTYPE_SCH:
        parsed = parse_sch_bsic(payload)
        if parsed:
            tracker.cells.set_bsic(hdr.arfcn, *parsed)
        return

    if hdr.sub_type == GSMTAP_SUBTYPE_BCCH:
        if len(payload) > OFF_MSG_TYPE and payload[OFF_MSG_TYPE] in (
            MSG_SYSINFO_TYPE_2, MSG_SYSINFO_TYPE_2BIS, MSG_SYSINFO_TYPE_2TER
        ):
            parse_si2_neighbors(payload[OFF_MSG_TYPE:], tracker)
        info = parse_cell_info(payload)
        if info is not None:
            tracker.current_cell(info)
        return

    if len(payload) <= OFF_MSG_TYPE:
        return

    if hdr.sub_type in (GSMTAP_SUBTYPE_SDCCH, GSMTAP_SUBTYPE_SDCCH4, GSMTAP_SUBTYPE_SDCCH8):
        _handle_sdcch_dtap(payload, hdr.arfcn, tracker)
        return

    msg = payload[OFF_MSG_TYPE]
    if msg == MSG_PAGING_REQ_TYPE_1:
        _handle_paging_type_1(payload, hdr.arfcn, tracker)
    elif msg == MSG_PAGING_REQ_TYPE_2:
        _handle_paging_type_2(payload, hdr.arfcn, tracker)


def _handle_sdcch_dtap(p: bytes, arfcn: int, tracker: ImsiTracker) -> None:
    if len(p) < GSMTAP_HDR_SIZE + 4:
        return
    dtap_off: Optional[int] = None
    for i in range(GSMTAP_HDR_SIZE, min(len(p) - 2, GSMTAP_HDR_SIZE + 6)):
        if (p[i] & 0x0F) == 0x05 and p[i + 1] in MM_MSG_WITH_IMSI:
            dtap_off = i
            break
    if dtap_off is None:
        return
    for i in range(dtap_off + 2, len(p) - 6):
        if p[i] == 0x05:
            decoded = _decode_lai_at(p, i)
            if decoded is not None:
                mcc, mnc, lac = decoded
                tracker.current_cell(CellInfo(mcc=mcc, mnc=mnc, lac=lac, cell=0))
                break
    for i in range(dtap_off + 2, len(p) - 9):
        if p[i] == 0x08 and p[i + 1] == 0x08:
            type_byte = p[i + 2]
            if (type_byte & 0x07) == 0x01:
                imsi_bytes = p[i + 2:i + 10]
                tracker.register_imsi(arfcn, imsi1=imsi_bytes, packet=p)
                return


def _handle_paging_type_1(p: bytes, arfcn: int, tracker: ImsiTracker) -> None:
    imsi1 = imsi2 = tmsi1 = tmsi2 = b""
    if len(p) > 0x15 and p[0x14] == 0x08 and (p[0x15] & 0x01) == 0x01:
        imsi1 = p[0x15:0x1d]
        if len(p) > 0x1f and p[0x10] == 0x59 and p[0x1e] == 0x08 and (p[0x1f] & 0x01) == 0x01:
            imsi2 = p[0x1f:0x27]        # may be short — _track_one rejects
        elif len(p) > 0x1f and p[0x10] == 0x4d and p[0x1e] == 0x05 and p[0x1f] == 0xf4:
            tmsi1 = p[0x20:0x24]
    elif len(p) > 0x1c and p[0x1b] == 0x08 and (p[0x1c] & 0x01) == 0x01:
        tmsi1 = p[0x16:0x1a]; imsi2 = p[0x1c:0x24]
    elif len(p) > 0x15 and p[0x14] == 0x05 and (p[0x15] & 0x07) == 0x04:
        tmsi1 = p[0x16:0x1a]
        if len(p) > 0x1c and p[0x1b] == 0x05 and (p[0x1c] & 0x07) == 0x04:
            tmsi2 = p[0x1d:0x21]
    if imsi1 or imsi2 or tmsi1 or tmsi2:
        tracker.register_imsi(arfcn, imsi1, imsi2, tmsi1, tmsi2, p)


def _handle_paging_type_2(p: bytes, arfcn: int, tracker: ImsiTracker) -> None:
    # FIX: guard was len(p) > 0x1d but we access p[0x1e] below.
    if len(p) > 0x1e and p[0x1d] == 0x08 and (p[0x1e] & 0x01) == 0x01:
        tracker.register_imsi(arfcn, imsi2=p[0x1e:0x26],
                              tmsi1=p[0x14:0x18], tmsi2=p[0x18:0x1c], packet=p)


def udpserver(host: str, port: int, tracker: ImsiTracker,
              stop: threading.Event) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port)); sock.settimeout(1.0)
    try:
        while not stop.is_set():
            try:
                payload, _ = sock.recvfrom(4096)
            except socket.timeout:
                continue
            # FIX: a single malformed GSMTAP frame must not crash the loop.
            try:
                find_imsi(payload, tracker)
            except Exception as exc:
                LOG.debug("packet parse error: %s", exc)
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _print_quick_help() -> None:
    print(f"{C_GREEN}USAGE{C_RESET}")
    print(f"  sudo python3 {Path(sys.argv[0]).name} -w capture.db [options]\n")
    print(f"{C_GREEN}CORE FLAGS{C_RESET}")
    print("  -w, --sqlite FILE          Persist observations to SQLite (recommended)")
    print("  -t, --txt FILE             Also append to text/CSV file")
    print("  -i, --iface IFACE          UDP iface to listen on (default: lo)")
    print("  -p, --port PORT            UDP port (default: 4729)")
    print("  -s, --sniff                Sniff via scapy (root required)")
    print("  -a, --alltmsi              Show TMSIs without known IMSI")
    print("  -m, --imsi IMSI            Only track one IMSI (digit string)\n")
    print(f"{C_GREEN}DASHBOARD{C_RESET}")
    print("  --dashboard-port PORT      HTTP port (default: 8080)")
    print("  --dashboard-bind ADDR      Bind address (default: 127.0.0.1)")
    print("  --replay-limit N           SSE replay depth on page refresh (default: 10000)\n")
    print(f"{C_GREEN}OTHER{C_RESET}")
    print("  --purge-minutes N          Forget inactive IMSIs after N min (default: 10)")
    print("  -v, --verbose              Increase logging verbosity")
    print("  --no-banner                Suppress the ASCII banner")
    print("  -h, --help                 Full help\n")
    print(f"{C_DIM_G}Full option reference: --help    Legal: intercepting GSM traffic "
          f"without authorisation is illegal.{C_RESET}")


def _validate_args(ap: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if not (1 <= args.port <= 65535):
        ap.error(f"--port must be 1..65535 (got {args.port})")
    if not (1 <= args.dashboard_port <= 65535):
        ap.error(f"--dashboard-port must be 1..65535 (got {args.dashboard_port})")
    if args.purge_minutes < 1:
        ap.error(f"--purge-minutes must be >= 1 (got {args.purge_minutes})")
    if args.replay_limit < 1:
        ap.error(f"--replay-limit must be >= 1 (got {args.replay_limit})")


def main(argv: Optional[list[str]] = None) -> int:
    real_argv = argv if argv is not None else sys.argv[1:]
    if "--no-banner" not in real_argv and "-h" not in real_argv and "--help" not in real_argv:
        print_banner()

    ap = argparse.ArgumentParser(
        description=f"GSM-IMSI-Catcher {__version__} — track IMSIs of cellphones around you (GSMTAP).",
        epilog=HELP_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("-a", "--alltmsi", action="store_true",
                    help="show TMSIs even without a known IMSI")
    ap.add_argument("-i", "--iface", default="lo",
                    help="UDP listening interface (default: lo)")
    ap.add_argument("-m", "--imsi", default="",
                    help="only track this IMSI (decimal digits)")
    ap.add_argument("-p", "--port", type=int, default=4729,
                    help="UDP port to listen on (default: 4729)")
    ap.add_argument("--bind", default="127.0.0.1",
                    help="UDP bind address (default: 127.0.0.1)")
    ap.add_argument("-s", "--sniff", action="store_true",
                    help="capture via scapy (requires root)")
    ap.add_argument("-w", "--sqlite", metavar="FILE",
                    help="persist observations to SQLite FILE")
    ap.add_argument("-t", "--txt", metavar="FILE",
                    help="append observations to text FILE")
    ap.add_argument("--purge-minutes", type=int, default=DEFAULT_PURGE_MINUTES,
                    help="drop IMSIs inactive for N minutes (default: 10)")
    ap.add_argument("--replay-limit", type=int, default=DEFAULT_REPLAY_LIMIT,
                    help="rows replayed on dashboard refresh (default: 10000)")
    ap.add_argument("--dashboard-bind", default=DASHBOARD_BIND,
                    help="dashboard bind address (default: 127.0.0.1)")
    ap.add_argument("--dashboard-port", type=int, default=DASHBOARD_PORT,
                    help="dashboard HTTP port (default: 8080)")
    ap.add_argument("--no-banner", action="store_true",
                    help="suppress the ASCII banner")
    ap.add_argument("--version", action="version",
                    version=f"%(prog)s {__version__}")
    ap.add_argument("-v", "--verbose", action="count", default=0,
                    help="increase logging verbosity (-v, -vv)")

    args = ap.parse_args(argv)
    _validate_args(ap, args)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose > 1 else
              logging.INFO  if args.verbose else logging.WARNING,
        format="%(asctime)s %(levelname)-7s %(message)s",
    )

    # If no meaningful flags were given, print quick help and exit cleanly.
    if not (args.sqlite or args.txt or args.sniff or args.imsi or args.alltmsi):
        _print_quick_help()
        return 0

    if args.sniff:
        try:
            from scapy.all import UDP, sniff
        except ImportError:
            print("[error] 'scapy' required.", file=sys.stderr)
            return 1
    else:
        UDP = sniff = None

    stop_event = threading.Event()
    tracker = ImsiTracker(purge_minutes=args.purge_minutes)
    tracker.show_all_tmsi = args.alltmsi

    if args.imsi:
        try:
            tracker.track_this_imsi(args.imsi.replace(" ", ""))
        except SystemExit as exc:
            print(f"[error] {exc}", file=sys.stderr)
            return 2

    alerts = []
    alert_file = Path("alerts.txt")
    if alert_file.exists():
        alerts = [line.strip() for line in alert_file.read_text().splitlines() if line.strip()]

    if args.sqlite:
        print(f"{C_RED}Starting dashboard on http://127.0.0.1:{args.dashboard_port}{C_RESET}")
        db_path = tracker.sqlite_file(args.sqlite)

        total_rows = tracker.cumulative_observation_count()
        total_uniq = tracker.cumulative_unique_count()
        if total_rows > args.replay_limit:
            print(f"{C_AMBER}[info] Database has {total_rows:,} observations. "
                  f"Live Data tab shows only the most recent "
                  f"{args.replay_limit:,} on a page refresh. "
                  f"Other tabs (Unique IMSIs, Cells, Suspicious, Stats) "
                  f"show the full history from the database.{C_RESET}")

        ok = start_dashboard(
            db_path, alerts, stop_event, tracker.cells,
            port=args.dashboard_port,
            bind=args.dashboard_bind,
            replay_limit=args.replay_limit,
        )
        if not ok:
            print(f"\n{C_RED}[dashboard] Server FAILED to start — see error above.{C_RESET}",
                  file=sys.stderr)

        def _periodic_saver():
            while not stop_event.is_set():
                time.sleep(CELLS_SAVE_INTERVAL)
                if stop_event.is_set():
                    break
                try:
                    tracker.cells.save_to_db()
                except Exception as e:
                    print(f"[save error] {e}", file=sys.stderr)

        threading.Thread(target=_periodic_saver, daemon=True, name="cells-saver").start()

    if args.txt:
        tracker.text_file(args.txt)

    tracker.header()
    signal.signal(signal.SIGINT, lambda *_: stop_event.set())
    signal.signal(signal.SIGTERM, lambda *_: stop_event.set())

    def _handle_pkt(pkt):
        try:
            find_imsi(bytes(pkt[UDP].payload), tracker)
        except Exception as exc:
            LOG.debug("scapy parse error: %s", exc)

    try:
        if args.sniff:
            sniff(iface=args.iface, filter=f"udp port {args.port}",
                  prn=_handle_pkt, store=0,
                  stop_filter=lambda *_: stop_event.is_set())
        else:
            udpserver(args.bind, args.port, tracker, stop_event)
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()

        try: tracker.cells.save_to_db()
        except Exception: pass

        session_unique = tracker.nb_imsi
        total_unique = tracker.cumulative_unique_count()
        total_rows = tracker.cumulative_observation_count()

        tracker._checkpoint_and_close()

        print(f"\nExiting; {session_unique:,} new unique IMSIs this session")
        if tracker._db_preexisting or total_rows > 0:
            print(f"         {total_unique:,} unique IMSIs, "
                  f"{total_rows:,} observations total in database")
        time.sleep(0.3)
    return 0


if __name__ == "__main__":
    sys.exit(main())
