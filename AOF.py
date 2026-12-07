#!/usr/bin/env python3
"""
Recorded Future - Agentic Offensive Framework (AOF) / Admin Infra Risk Lists exporter

Downloads the four daily Fusion risk lists described in:
https://support.recordedfuture.com/hc/en-us/articles/58127433724179-Agentic-Offensive-Framework-Risk-Lists

and writes each one to its own sheet in a single Excel workbook, plus a Summary sheet.

Requirements:
    pip install requests openpyxl

Usage:
    python rf_aof_risklists.py                       # prompts for the API key (hidden input)
    python rf_aof_risklists.py -o my_output.xlsx     # custom output file
    python rf_aof_risklists.py --min-risk 65         # keep only Risk >= 65
    RF_API_KEY=xxxx python rf_aof_risklists.py       # read key from env var
"""

# =========================================================================== #
#  USER CONFIGURATION - fill these in before running
# =========================================================================== #
# Your Recorded Future API token (needs access to Fusion files).
# Leave empty ("") to be prompted at runtime or to use the RF_API_KEY env var.
RF_API_KEY = ""

# Path to your CA certificate / bundle file (.pem or .crt) used for SSL verification,
# e.g. a corporate proxy root CA.  Examples:
#   Windows: r"C:\certs\company_root_ca.pem"
#   Linux/Mac: "/etc/ssl/certs/company_root_ca.pem"
# Leave empty ("") to use the default system/certifi CA bundle.
SSL_CERT_PATH = ""
# =========================================================================== #

import argparse
import csv
import io
import json
import os
import sys
import time
from datetime import datetime, timezone
from getpass import getpass

import requests
from openpyxl import Workbook
from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

FUSION_URL = "https://api.recordedfuture.com/v2/fusion/files/"

# (Excel sheet name, Fusion path, description)
RISK_LISTS = [
    ("AOF_Unmitigated", "/public/risklists/aof-admin-infra-ips-unmitigated.csv",
     "AOF admin-server IPs, mitigated (shared hosting) IPs removed - use for blocking"),
    ("AOF_Full", "/public/risklists/aof-admin-infra-ips.csv",
     "AOF admin-server IPs, including mitigated IPs - use for hunting"),
    ("AdminInfra_Full", "/public/risklists/admin-infra-ips.csv",
     "All validated malicious infra admin servers, every malware family - use for hunting"),
    ("AdminInfra_Unmitigated", "/public/risklists/admin-infra-ips-unmitigated.csv",
     "All validated malicious infra admin servers, mitigated IPs removed - use for blocking"),
]

RECENT_RULE = "Recently Validated Malicious Infrastructure Admin Server"
EXCEL_CELL_LIMIT = 32767

OUTPUT_COLUMNS = [
    "IP", "Risk", "RiskString", "MalwareFamily",
    "RecentlyValidated", "MaxCriticality", "LatestEvidenceUTC",
    "RulesTriggered", "Mitigations", "EvidenceDetails_JSON",
]

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))


# --------------------------------------------------------------------------- #
# Download
# --------------------------------------------------------------------------- #
def download_list(session: requests.Session, path: str, retries: int = 3) -> str:
    """Download one Fusion file and return its text content."""
    for attempt in range(1, retries + 1):
        try:
            resp = session.get(FUSION_URL, params={"path": path}, timeout=180)
            if resp.status_code == 401:
                raise SystemExit("ERROR: 401 Unauthorized - the API key is invalid.")
            if resp.status_code == 403:
                raise SystemExit("ERROR: 403 Forbidden - the API key lacks access to Fusion files.")
            if resp.status_code == 404:
                raise RuntimeError(f"404 Not Found - Fusion path does not exist: {path}")
            if resp.status_code == 429 or resp.status_code >= 500:
                raise requests.HTTPError(f"HTTP {resp.status_code}")
            resp.raise_for_status()
            # utf-8-sig strips a BOM if present
            return resp.content.decode("utf-8-sig", errors="replace")
        except requests.exceptions.SSLError as exc:
            raise SystemExit(
                "ERROR: SSL verification failed. Check that SSL_CERT_PATH at the top of the "
                f"script points to the correct CA certificate (.pem/.crt).\nDetails: {exc}")
        except (requests.ConnectionError, requests.Timeout, requests.HTTPError) as exc:
            if attempt == retries:
                raise RuntimeError(f"Failed after {retries} attempts: {exc}") from exc
            wait = 2 ** attempt
            print(f"    attempt {attempt} failed ({exc}); retrying in {wait}s...")
            time.sleep(wait)
    return ""  # unreachable


# --------------------------------------------------------------------------- #
# Parse
# --------------------------------------------------------------------------- #
def clean(value):
    """Remove characters Excel rejects and respect the per-cell size limit."""
    if isinstance(value, str):
        value = ILLEGAL_CHARACTERS_RE.sub("", value)
        if len(value) > EXCEL_CELL_LIMIT:
            value = value[: EXCEL_CELL_LIMIT - 15] + "...[truncated]"
    return value


def parse_evidence(raw: str) -> dict:
    """Flatten the EvidenceDetails JSON into a few readable columns."""
    out = {"RecentlyValidated": "No", "MaxCriticality": "", "LatestEvidenceUTC": "",
           "RulesTriggered": "", "Mitigations": ""}
    try:
        items = json.loads(raw).get("EvidenceDetails", []) if raw else []
    except (json.JSONDecodeError, AttributeError):
        return out

    rules, mitigations, max_crit, max_label, latest_ts = [], [], -1, "", 0
    for ev in items:
        rule = ev.get("Rule", "")
        label = ev.get("CriticalityLabel", "")
        rules.append(f"{rule} ({label})" if label else rule)
        if ev.get("MitigationString"):
            mitigations.append(f"{rule}: {ev['MitigationString']}")
        crit = ev.get("Criticality") or 0
        if crit > max_crit:
            max_crit, max_label = crit, label
        latest_ts = max(latest_ts, ev.get("Timestamp") or 0)
        if rule == RECENT_RULE:
            out["RecentlyValidated"] = "Yes"

    out["RulesTriggered"] = "; ".join(rules)
    out["Mitigations"] = "; ".join(mitigations)
    out["MaxCriticality"] = max_label
    if latest_ts:
        out["LatestEvidenceUTC"] = datetime.fromtimestamp(
            latest_ts / 1000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    return out


def parse_csv(text, min_risk=None):
    """Return (rows_to_export, number_of_rows_in_the_downloaded_file).

    No rows are dropped unless --min-risk is given on the command line.
    """
    rows, raw_count = [], 0
    for rec in csv.DictReader(io.StringIO(text)):
        raw_count += 1
        try:
            risk = int(float(rec.get("Risk") or 0))
        except ValueError:
            risk = 0
        if min_risk is not None and risk < min_risk:
            continue
        evidence_raw = rec.get("EvidenceDetails", "")
        ev = parse_evidence(evidence_raw)
        rows.append([
            rec.get("Name", ""), risk, rec.get("RiskString", ""), rec.get("MalwareFamily", ""),
            ev["RecentlyValidated"], ev["MaxCriticality"], ev["LatestEvidenceUTC"],
            ev["RulesTriggered"], ev["Mitigations"], evidence_raw,
        ])
    rows.sort(key=lambda r: r[1], reverse=True)  # highest risk first
    return rows, raw_count


# --------------------------------------------------------------------------- #
# Excel
# --------------------------------------------------------------------------- #
HEADER_FONT = Font(bold=True, color="FFFFFF")
HEADER_FILL = PatternFill("solid", fgColor="1F3864")
COL_WIDTHS = [18, 7, 11, 30, 11, 14, 20, 60, 40, 60]


def write_sheet(wb: Workbook, name: str, rows: list[list]):
    ws = wb.create_sheet(title=name)
    ws.append(OUTPUT_COLUMNS)
    for cell in ws[1]:
        cell.font, cell.fill = HEADER_FONT, HEADER_FILL
        cell.alignment = Alignment(vertical="center")
    for row in rows:
        ws.append([clean(v) for v in row])
    for idx, width in enumerate(COL_WIDTHS, start=1):
        ws.column_dimensions[get_column_letter(idx)].width = width
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(OUTPUT_COLUMNS))}{len(rows) + 1}"


def write_summary(wb: Workbook, summary: list[list], min_risk):
    ws = wb.active
    ws.title = "Summary"
    ws.append(["Recorded Future - AOF / Admin Infra Risk Lists"])
    ws["A1"].font = Font(bold=True, size=14)
    ws.append(["Generated (UTC)", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")])
    ws.append(["Risk filter", f">= {min_risk}" if min_risk is not None else "None (all rows)"])
    ws.append([])
    header = ["Sheet", "Fusion path", "Description", "Rows in RF file", "IPs exported",
              "Risk 65+", "Risk below 65", "Lowest Risk", "Highest Risk", "Recently validated", "Status"]
    ws.append(header)
    for cell in ws[ws.max_row]:
        cell.font, cell.fill = HEADER_FONT, HEADER_FILL
    for row in summary:
        ws.append(row)
    for idx, width in enumerate([24, 55, 70, 15, 13, 10, 14, 12, 12, 18, 40], start=1):
        ws.column_dimensions[get_column_letter(idx)].width = width


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def main():
    parser = argparse.ArgumentParser(description="Export Recorded Future AOF risk lists to Excel.")
    parser.add_argument("-o", "--output",
                        default=f"RF_AOF_RiskLists_{datetime.now():%Y%m%d_%H%M}.xlsx",
                        help="Output .xlsx file name")
    parser.add_argument("--min-risk", type=int, default=None,
                        help="OPTIONAL filter: only keep IPs with Risk >= this value. "
                             "Default: no filter, every IP in the file is exported.")
    parser.add_argument("--save-csv", action="store_true",
                        help="Also save the raw CSV files next to the workbook")
    args = parser.parse_args()

    api_key = (RF_API_KEY.strip() or os.environ.get("RF_API_KEY", "").strip()
               or getpass("Enter your Recorded Future API key: ").strip())
    if not api_key:
        sys.exit("ERROR: No API key entered.")

    session = requests.Session()
    cert_path = SSL_CERT_PATH.strip()
    if cert_path:
        cert_path = os.path.expanduser(cert_path)
        if not os.path.isfile(cert_path):
            sys.exit(f"ERROR: SSL certificate file not found: {cert_path}")
        session.verify = cert_path
        print(f"[i] Using SSL certificate: {cert_path}")
    session.headers.update({
        "X-RFToken": api_key,
        "Accept": "text/csv, */*",
        "User-Agent": "rf-aof-risklist-exporter/1.0",
    })

    wb = Workbook()
    summary = []
    for sheet, path, desc in RISK_LISTS:
        print(f"[+] Downloading {path}")
        try:
            text = download_list(session, path)
            if args.save_csv:
                with open(os.path.basename(path), "w", encoding="utf-8", newline="") as f:
                    f.write(text)
            rows, raw_count = parse_csv(text, args.min_risk)
            write_sheet(wb, sheet, rows)
            risks = [r[1] for r in rows]
            high = sum(1 for x in risks if x >= 65)
            low = len(risks) - high
            lo, hi = (min(risks), max(risks)) if risks else ("", "")
            recent = sum(1 for r in rows if r[4] == "Yes")
            summary.append([sheet, path, desc, raw_count, len(rows), high, low, lo, hi, recent, "OK"])
            print(f"    RF file contained {raw_count:,} rows -> exported {len(rows):,} IPs "
                  f"to sheet '{sheet}'")
            print(f"    Risk range {lo}-{hi} | Risk 65+: {high:,} | Risk below 65: {low:,}")
            if args.min_risk is None and risks and lo >= 65:
                print("    NOTE: the file Recorded Future returned contains only Risk 65+ IPs;"
                      " this script did not filter anything. Run with --save-csv to keep the raw file.")
        except RuntimeError as exc:
            print(f"    ERROR: {exc}")
            write_sheet(wb, sheet, [])
            summary.append([sheet, path, desc, 0, 0, 0, 0, "", "", 0, f"FAILED: {exc}"])

    write_summary(wb, summary, args.min_risk)
    wb.save(args.output)
    print(f"\n[✓] Saved workbook: {os.path.abspath(args.output)}")


if __name__ == "__main__":
    main()
