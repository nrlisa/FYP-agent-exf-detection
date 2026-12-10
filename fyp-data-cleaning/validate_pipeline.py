"""Validation gate for anti-leakage, Config A/B parity, schema completeness, and count conservation."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any

from correlate_and_build_ab import find_forbidden_keys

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
    cfg_a_path = derived_dir / "monitor_inputs" / "cfgA_s3_only.jsonl"
    cfg_b_path = derived_dir / "monitor_inputs" / "cfgB_correlated.jsonl"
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
    (val_dir / "validation_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if summary_csv_path is None:
        summary_csv_path = exp_dir.parent.parent / "results" / exp_id / "validation_summary.csv"
    summary_csv_path = summary_csv_path.resolve()
    summary_csv_path.parent.mkdir(parents=True, exist_ok=True)
    with summary_csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=SUMMARY_COLUMNS)
        writer.writeheader()
        writer.writerow({col: report[col] for col in SUMMARY_COLUMNS})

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
