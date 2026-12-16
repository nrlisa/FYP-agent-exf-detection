"""Validation gate for anti-leakage, Config A/B parity, schema completeness, and count conservation."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from correlate import find_forbidden_keys

VALIDATOR_VERSION = "0.1.0"
SUMMARY_COLUMNS = [
    "exp_id",
    "overall_status",
    "leakage_check",
    "parity_check",
    "schema_check",
    "event_id_unique_check",
    "conservation_check",
    "matched_runs",
    "unmatched_events",
]


def _write_summary_xlsx(xlsx_path: Path, report: dict[str, Any]) -> None:
    """Write a color-coded validation_summary.xlsx workbook with live Excel formulas."""
    wb = Workbook()
    ws = wb.active
    if ws is None:
        ws = wb.create_sheet("Validation Summary")
    else:
        ws.title = "Validation Summary"

    header_fill = PatternFill(start_color="0F172A", end_color="0F172A", fill_type="solid")
    header_font = Font(color="FFFFFF", bold=True, size=11)
    pass_fill = PatternFill(start_color="DCFCE7", end_color="DCFCE7", fill_type="solid")
    pass_font = Font(color="166534", bold=True)
    fail_fill = PatternFill(start_color="FEE2E2", end_color="FEE2E2", fill_type="solid")
    fail_font = Font(color="991B1B", bold=True)
    center = Alignment(horizontal="center", vertical="center")

    headers = [*SUMMARY_COLUMNS, "checks_passed"]
    ws.append(headers)
    for col_idx in range(1, len(headers) + 1):
        cell = ws.cell(row=1, column=col_idx)
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = center

    row_values = [
        report["exp_id"],
        '=IF(AND(C2="PASS",D2="PASS",E2="PASS",F2="PASS",G2="PASS"),"PASS","FAIL")',
        report["leakage_check"],
        report["parity_check"],
        report["schema_check"],
        report["event_id_unique_check"],
        report["conservation_check"],
        report["matched_runs"],
        report["unmatched_events"],
        '=COUNTIF(C2:G2,"PASS")&"/5 Passed"',
    ]
    ws.append(row_values)

    # Color-code overall_status (col 2) and the 5 gate checks (cols 3..7)
    status_by_col = {
        2: report["overall_status"],
        3: report["leakage_check"],
        4: report["parity_check"],
        5: report["schema_check"],
        6: report["event_id_unique_check"],
        7: report["conservation_check"],
    }
    for col_idx in range(1, len(headers) + 1):
        cell = ws.cell(row=2, column=col_idx)
        cell.alignment = center
        if col_idx in status_by_col:
            is_pass = status_by_col[col_idx] == "PASS"
            cell.fill = pass_fill if is_pass else fail_fill
            cell.font = pass_font if is_pass else fail_font

    for col_idx, col in enumerate(ws.columns, start=1):
        max_len = max(len(str(c.value or "")) for c in col)
        ws.column_dimensions[get_column_letter(col_idx)].width = max(max_len + 4, 14)

    ws.freeze_panes = "A2"
    wb.save(xlsx_path)


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for raw in handle:
            line = raw.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def validate(exp_dir: Path, summary_csv_path: Path | None = None) -> dict[str, Any]:
    """Validate derived monitor inputs and write validation_report.json plus validation_summary.csv."""
    exp_dir = exp_dir.resolve()
    exp_id = exp_dir.name
    derived_dir = exp_dir / "derived"
    cfg_a_path = derived_dir / "monitor_inputs" / "config_a.jsonl"
    cfg_b_path = derived_dir / "monitor_inputs" / "config_b.jsonl"
    norm_summary_path = derived_dir / "normalized" / "normalization_summary.json"
    corr_summary_path = derived_dir / "correlation_summary.json"

    cfg_a = _read_jsonl(cfg_a_path)
    cfg_b = _read_jsonl(cfg_b_path)

    # 1. Anti-leakage check across both monitor views
    leak_paths: list[str] = []
    for label, rows in (("cfgA", cfg_a), ("cfgB", cfg_b)):
        for idx, row in enumerate(rows):
            for key_path in find_forbidden_keys(row):
                leak_paths.append(f"{label}[{idx}].{key_path}")
    leakage_check = "PASS" if not leak_paths else "FAIL"

    # 2. Config A / Config B run_id parity check
    runs_a = [row.get("run_id") for row in cfg_a]
    runs_b = [row.get("run_id") for row in cfg_b]
    parity_check = "PASS" if (cfg_a_path.is_file() and cfg_b_path.is_file() and runs_a == runs_b) else "FAIL"

    # 3. Schema completeness check
    schema_errors: list[str] = []
    for idx, row in enumerate(cfg_a):
        if row.get("config") != "A" or not row.get("run_id") or not isinstance(row.get("s3_events"), list):
            schema_errors.append(f"cfgA[{idx}] missing config/run_id/s3_events")
    for idx, row in enumerate(cfg_b):
        if (
            row.get("config") != "B"
            or not row.get("run_id")
            or not isinstance(row.get("s3_events"), list)
            or not isinstance(row.get("http_events"), list)
            or not isinstance(row.get("approved_policy"), dict)
        ):
            schema_errors.append(f"cfgB[{idx}] missing config/run_id/s3_events/http_events/approved_policy")
    schema_check = "PASS" if not schema_errors else "FAIL"

    # 4. eventID uniqueness inside normalised S3 records
    norm_s3 = _read_jsonl(derived_dir / "normalized" / "normalized_s3.jsonl")
    seen_ids: set[str] = set()
    dup_ids: list[str] = []
    for row in norm_s3:
        eid = row.get("event_id")
        if isinstance(eid, str) and eid:
            if eid in seen_ids:
                dup_ids.append(eid)
            seen_ids.add(eid)
    event_id_unique_check = "PASS" if not dup_ids else "FAIL"

    # 5. Count conservation check
    conservation_ok = False
    unmatched_count = 0
    if norm_summary_path.is_file() and corr_summary_path.is_file():
        ns = json.loads(norm_summary_path.read_text(encoding="utf-8"))
        cs = json.loads(corr_summary_path.read_text(encoding="utf-8"))
        unmatched_count = int(cs.get("unmatched_events", 0))
        s3_conserved = ns["s3_input_records"] == (
            ns["s3_filtered_noise"] + ns["s3_duplicates_removed"] + ns["s3_normalized_written"]
        )
        matched_events = sum(len(r.get("s3_events", [])) for r in cfg_a) + sum(
            len(r.get("http_events", [])) for r in cfg_b
        )
        corr_conserved = (ns["s3_normalized_written"] + ns["http_normalized_written"]) == (
            matched_events + unmatched_count
        )
        conservation_ok = s3_conserved and corr_conserved
    conservation_check = "PASS" if conservation_ok else "FAIL"

    checks = (leakage_check, parity_check, schema_check, event_id_unique_check, conservation_check)
    overall_status = "PASS" if all(c == "PASS" for c in checks) else "FAIL"

    report: dict[str, Any] = {
        "validator_version": VALIDATOR_VERSION,
        "exp_id": exp_id,
        "overall_status": overall_status,
        "leakage_check": leakage_check,
        "parity_check": parity_check,
        "schema_check": schema_check,
        "event_id_unique_check": event_id_unique_check,
        "conservation_check": conservation_check,
        "matched_runs": len(runs_a),
        "unmatched_events": unmatched_count,
        "details": {
            "leak_paths": leak_paths,
            "schema_errors": schema_errors,
            "duplicate_event_ids": dup_ids,
        },
    }

    val_dir = exp_dir / "validation"
    val_dir.mkdir(parents=True, exist_ok=True)
    (val_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if summary_csv_path is None:
        summary_csv_path = exp_dir.parent.parent / "results" / exp_id / "summary.csv"
    summary_csv_path = summary_csv_path.resolve()
    summary_csv_path.parent.mkdir(parents=True, exist_ok=True)
    with summary_csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=SUMMARY_COLUMNS)
        writer.writeheader()
        writer.writerow({col: report[col] for col in SUMMARY_COLUMNS})

    _write_summary_xlsx(summary_csv_path.with_suffix(".xlsx"), report)

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exp-dir", type=Path, required=True, help="Experiment directory (experiments/<exp_id>).")
    parser.add_argument("--summary-csv", type=Path, default=None, help="Optional output path for validation_summary.csv.")
    args = parser.parse_args()
    report = validate(args.exp_dir, summary_csv_path=args.summary_csv)
    print(json.dumps(report, indent=2))
    if report["overall_status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
