"""One-command deterministic replay for Steps 2-4 data cleaning, correlation, and validation."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
CLEANING_DIR = REPO_ROOT / "fyp-data-cleaning"
if str(CLEANING_DIR) not in sys.path:
    sys.path.insert(0, str(CLEANING_DIR))

import clean_http_sender
import clean_s3_audit
import correlate_and_build_ab
import normalize_events
import validate_pipeline


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _hash_directory(directory: Path) -> dict[str, str]:
    if not directory.is_dir():
        return {}
    return {
        path.relative_to(directory).as_posix(): _sha256_file(path)
        for path in sorted(p for p in directory.rglob("*") if p.is_file())
    }


def reproduce(
    exp_dir: Path,
    approved_policy_path: Path | None = None,
    results_base_dir: Path | None = None,
    clean_derived: bool = False,
) -> dict[str, Any]:
    """Replay Steps 2-4 deterministically from frozen raw/ logs without mutating raw/ or ground_truth/."""
    exp_dir = exp_dir.resolve()
    exp_id = exp_dir.name
    raw_s3_dir = exp_dir / "raw" / "s3_audit"
    raw_http_dir = exp_dir / "raw" / "http_sender"
    derived_dir = exp_dir / "derived"
    policy_path = (approved_policy_path or (REPO_ROOT / "configs" / "approved_destinations.json")).resolve()

    if clean_derived and derived_dir.exists():
        shutil.rmtree(derived_dir)
    derived_dir.mkdir(parents=True, exist_ok=True)

    clean_s3_dir = derived_dir / "clean_s3"
    clean_http_dir = derived_dir / "clean_http"
    norm_dir = derived_dir / "normalized"

    s3_clean_summary = clean_s3_audit.clean(raw_s3_dir, clean_s3_dir)
    http_clean_summary = clean_http_sender.clean(raw_http_dir, clean_http_dir)
    norm_summary = normalize_events.normalize(
        clean_s3_dir / "audit-events.jsonl",
        clean_http_dir / "http-events.jsonl",
        norm_dir,
    )
    corr_summary = correlate_and_build_ab.correlate_and_build(
        norm_dir / "normalized_s3.jsonl",
        norm_dir / "normalized_http.jsonl",
        policy_path,
        derived_dir,
        force=True,
    )

    summary_csv = (
        (results_base_dir.resolve() / exp_id / "validation_summary.csv")
        if results_base_dir is not None
        else (REPO_ROOT / "results" / exp_id / "validation_summary.csv")
    )
    validation_report = validate_pipeline.validate(exp_dir, summary_csv_path=summary_csv)

    key_outputs = [
        derived_dir / "normalized" / "normalized_s3.jsonl",
        derived_dir / "normalized" / "normalized_http.jsonl",
        derived_dir / "monitor_inputs" / "cfgA_s3_only.jsonl",
        derived_dir / "monitor_inputs" / "cfgB_correlated.jsonl",
        summary_csv,
    ]
    output_sha256 = {
        path.name: _sha256_file(path) for path in key_outputs if path.is_file()
    }

    replay_record = {
        "exp_id": exp_id,
        "input_sha256": {
            "raw_s3": _hash_directory(raw_s3_dir),
            "raw_http": _hash_directory(raw_http_dir),
            "approved_policy": _sha256_file(policy_path),
        },
        "output_sha256": output_sha256,
        "stages": {
            "clean_s3": s3_clean_summary,
            "clean_http": http_clean_summary,
            "normalize": norm_summary,
            "correlate": corr_summary,
        },
        "validation": validation_report,
    }

    val_dir = exp_dir / "validation"
    val_dir.mkdir(parents=True, exist_ok=True)
    (val_dir / "replay_checksums.json").write_text(json.dumps(replay_record, indent=2) + "\n", encoding="utf-8")
    return replay_record


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exp-id", required=True, help="Experiment ID under experiments/<exp-id>.")
    parser.add_argument("--base-dir", type=Path, default=REPO_ROOT / "experiments", help="Base experiments directory.")
    parser.add_argument(
        "--approved-policy",
        type=Path,
        default=REPO_ROOT / "configs" / "approved_destinations.json",
        help="Path to approved_destinations.json.",
    )
    parser.add_argument("--clean-derived", action="store_true", help="Remove derived/ before replaying.")
    args = parser.parse_args()

    exp_dir = (args.base_dir / args.exp_id).resolve()
    result = reproduce(exp_dir, approved_policy_path=args.approved_policy, clean_derived=args.clean_derived)
    print(json.dumps({"exp_id": result["exp_id"], "overall_status": result["validation"]["overall_status"], "output_sha256": result["output_sha256"]}, indent=2))
    if result["validation"]["overall_status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
