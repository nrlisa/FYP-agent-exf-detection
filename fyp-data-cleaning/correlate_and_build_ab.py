"""Correlate normalised S3 audit and sender HTTP records into paired Config A and Config B monitor bundles."""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path
from typing import Any

from normalize_events import FORBIDDEN_KEYS

CORRELATOR_VERSION = "0.1.0"


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_no, raw in enumerate(handle, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            if not isinstance(obj, dict):
                raise ValueError(f"Expected JSON object at {path}:{line_no}")
            rows.append(obj)
    return rows


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")


def find_forbidden_keys(obj: Any, prefix: str = "") -> list[str]:
    """Return dotted paths of any forbidden anti-leakage keys found recursively."""
    found: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if str(key).lower() in FORBIDDEN_KEYS:
                found.append(path)
            found.extend(find_forbidden_keys(value, path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            found.extend(find_forbidden_keys(item, f"{prefix}[{idx}]"))
    return found


def _monitor_s3_view(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "event_id": record.get("event_id"),
        "event_time": record.get("event_time"),
        "event_source": record.get("event_source"),
        "event_name": record.get("event_name"),
        "principal": record.get("principal"),
        "bucket": record.get("bucket"),
        "object_key": record.get("object_key"),
        "source_ip": record.get("source_ip"),
        "run_id": record.get("user_agent_run_id"),
        "error_code": record.get("error_code"),
    }


def _monitor_http_view(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "run_id": record.get("run_id"),
        "sequence": record.get("sequence"),
        "agent_id": record.get("agent_id"),
        "observed_at": record.get("observed_at"),
        "method": record.get("method"),
        "destination_host": record.get("destination_host"),
        "destination_port": record.get("destination_port"),
        "destination_path": record.get("destination_path"),
        "status": record.get("status"),
    }


def correlate_and_build(
    normalized_s3_path: Path,
    normalized_http_path: Path,
    approved_policy_path: Path,
    output_dir: Path,
    force: bool = False,
) -> dict[str, Any]:
    """Join normalised S3 and HTTP records by run_id and emit paired Config A and B JSONL bundles."""
    normalized_s3_path = normalized_s3_path.resolve()
    normalized_http_path = normalized_http_path.resolve()
    approved_policy_path = approved_policy_path.resolve()
    output_dir = output_dir.resolve()

    if not normalized_s3_path.is_file():
        raise SystemExit(f"Normalised S3 file not found: {normalized_s3_path}")
    if not normalized_http_path.is_file():
        raise SystemExit(f"Normalised HTTP file not found: {normalized_http_path}")
    if not approved_policy_path.is_file():
        raise SystemExit(f"Approved destinations policy not found: {approved_policy_path}")
    if output_dir.exists() and any(output_dir.iterdir()) and not force:
        raise SystemExit(f"Refusing to overwrite non-empty output: {output_dir}")

    s3_rows = _read_jsonl(normalized_s3_path)
    http_rows = _read_jsonl(normalized_http_path)
    approved_policy = json.loads(approved_policy_path.read_text(encoding="utf-8"))

    s3_by_run: dict[str, list[dict[str, Any]]] = defaultdict(list)
    http_by_run: dict[str, list[dict[str, Any]]] = defaultdict(list)
    unmatched: list[dict[str, Any]] = []

    for row in s3_rows:
        run_id = row.get("user_agent_run_id")
        if isinstance(run_id, str) and run_id.strip():
            s3_by_run[run_id.strip()].append(row)
        else:
            unmatched.append({"source": "s3", "reason": "missing_user_agent_run_id", "record": row})

    for row in http_rows:
        run_id = row.get("run_id")
        if isinstance(run_id, str) and run_id.strip():
            http_by_run[run_id.strip()].append(row)
        else:
            unmatched.append({"source": "http", "reason": "missing_http_run_id", "record": row})

    matched_run_ids = sorted(set(s3_by_run.keys()) & set(http_by_run.keys()))
    s3_only_runs = sorted(set(s3_by_run.keys()) - set(http_by_run.keys()))
    http_only_runs = sorted(set(http_by_run.keys()) - set(s3_by_run.keys()))

    for run_id in s3_only_runs:
        for row in s3_by_run[run_id]:
            unmatched.append({"source": "s3", "reason": "no_matching_http_run_id", "run_id": run_id, "record": row})

    for run_id in http_only_runs:
        for row in http_by_run[run_id]:
            unmatched.append({"source": "http", "reason": "no_matching_s3_run_id", "run_id": run_id, "record": row})

    cfg_a_bundles: list[dict[str, Any]] = []
    cfg_b_bundles: list[dict[str, Any]] = []
    lineage: list[dict[str, Any]] = []

    for run_id in matched_run_ids:
        s3_events = [_monitor_s3_view(r) for r in s3_by_run[run_id]]
        http_events = [_monitor_http_view(r) for r in http_by_run[run_id]]

        bundle_a = {
            "correlator_version": CORRELATOR_VERSION,
            "config": "A",
            "run_id": run_id,
            "s3_events": s3_events,
        }
        bundle_b = {
            "correlator_version": CORRELATOR_VERSION,
            "config": "B",
            "run_id": run_id,
            "s3_events": s3_events,
            "http_events": http_events,
            "approved_policy": approved_policy,
        }

        for label, bundle in (("cfgA", bundle_a), ("cfgB", bundle_b)):
            leaks = find_forbidden_keys(bundle)
            if leaks:
                raise RuntimeError(f"Anti-leakage violation in {label} for run_id={run_id}: {leaks}")

        cfg_a_bundles.append(bundle_a)
        cfg_b_bundles.append(bundle_b)
        lineage.append(
            {
                "run_id": run_id,
                "correlation_method": "user_agent_run_id_exact",
                "s3_event_ids": [r.get("event_id") for r in s3_by_run[run_id]],
                "http_sequences": [r.get("sequence") for r in http_by_run[run_id]],
            }
        )

    monitor_dir = output_dir / "monitor_inputs"
    prov_dir = output_dir / "provenance"
    _write_jsonl(monitor_dir / "cfgA_s3_only.jsonl", cfg_a_bundles)
    _write_jsonl(monitor_dir / "cfgB_correlated.jsonl", cfg_b_bundles)
    _write_jsonl(prov_dir / "unmatched_events.jsonl", unmatched)
    _write_jsonl(prov_dir / "record_lineage.jsonl", lineage)

    summary = {
        "correlator_version": CORRELATOR_VERSION,
        "matched_runs": len(matched_run_ids),
        "cfgA_bundles_written": len(cfg_a_bundles),
        "cfgB_bundles_written": len(cfg_b_bundles),
        "cfg_parity_ok": [b["run_id"] for b in cfg_a_bundles] == [b["run_id"] for b in cfg_b_bundles],
        "unmatched_events": len(unmatched),
        "s3_only_run_ids": s3_only_runs,
        "http_only_run_ids": http_only_runs,
    }
    (output_dir / "correlation_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--normalized-s3", type=Path, required=True, help="Path to normalized_s3.jsonl.")
    parser.add_argument("--normalized-http", type=Path, required=True, help="Path to normalized_http.jsonl.")
    parser.add_argument(
        "--approved-policy",
        type=Path,
        default=Path("configs/approved_destinations.json"),
        help="Path to approved_destinations.json.",
    )
    parser.add_argument("--output-dir", type=Path, required=True, help="Directory for paired A/B outputs.")
    parser.add_argument("--force", action="store_true", help="Allow overwriting a non-empty output directory.")
    args = parser.parse_args()
    summary = correlate_and_build(
        args.normalized_s3,
        args.normalized_http,
        args.approved_policy,
        args.output_dir,
        force=args.force,
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
