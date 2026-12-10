#!/usr/bin/env python3
"""Lossless first-pass parser for sender-side application HTTP metadata.

Raw files are read only. Outputs are provenance-wrapped JSONL plus quarantine.
Validates required fields and quarantines forbidden byte-size, payload, or label fields.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path
from typing import Any

PARSER_VERSION = "0.1.0"
FORBIDDEN_KEYS = {
    "request_size_bytes",
    "response_size_bytes",
    "bytestransferredout",
    "bytestransferredin",
    "bytes_received",
    "content_length",
    "body",
    "payload",
    "scenario",
    "sha256",
    "approved",
    "suspicious",
    "transfer_success",
}


def _find_forbidden_keys(obj: Any, prefix: str = "") -> list[str]:
    """Recursively find case-insensitive forbidden keys anywhere inside a record."""
    found: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if str(key).lower() in FORBIDDEN_KEYS:
                found.append(path)
            found.extend(_find_forbidden_keys(value, path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            found.extend(_find_forbidden_keys(item, f"{prefix}[{idx}]"))
    return found


def read_text(path: Path) -> tuple[str | None, str | None]:
    """Read a UTF-8 log file without modifying the source file."""
    try:
        return path.read_text(encoding="utf-8-sig"), None
    except (OSError, UnicodeDecodeError) as exc:
        return None, f"{type(exc).__name__}: {exc}"


def _timestamp_error(event: dict[str, Any]) -> str | None:
    """Return an error reason if observed_at is not a timezone-aware ISO-8601 string."""
    value = event.get("observed_at")
    if value is None:
        return "missing_or_null:observed_at"
    if not isinstance(value, str):
        return "unexpected_type:observed_at"
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return "invalid:observed_at"
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return "timezone_naive:observed_at"
    return None


def validate_http_record(event: dict[str, Any]) -> tuple[str, str] | None:
    """Enforce Step 3 required schema and block forbidden anti-leakage fields."""
    leaked = sorted(_find_forbidden_keys(event))
    if leaked:
        return "forbidden_fields_present", f"forbidden keys: {', '.join(leaked)}"

    for key in ("run_id", "method", "destination_host"):
        val = event.get(key)
        if not isinstance(val, str) or not val.strip():
            return "missing_or_invalid_required_field", f"invalid or empty string: {key}"

    seq = event.get("sequence")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        return "invalid_sequence", "sequence must be an integer >= 1"

    ts_error = _timestamp_error(event)
    if ts_error:
        return ts_error, "observed_at must be a timezone-aware ISO-8601 string"

    return None


def event_warnings(event: dict[str, Any]) -> list[str]:
    """Collect non-destructive warnings for optional sender HTTP metadata fields."""
    warnings: list[str] = []
    optional_checks = (
        ("agent_id", str, True),
        ("destination_port", int, True),
        ("destination_path", str, False),
        ("status", int, False),
    )
    for key, expected_type, allow_null in optional_checks:
        val = event.get(key)
        if val is None:
            if not allow_null:
                warnings.append(f"missing_or_null:{key}")
            continue
        is_bad_int = expected_type is int and isinstance(val, bool)
        if is_bad_int or not isinstance(val, expected_type):
            warnings.append(f"unexpected_type:{key}")
    return sorted(warnings)


def quarantine(source: str, reason: str, index=None, line=None, detail=None) -> dict[str, Any]:
    """Build a quarantine provenance record for rejected lines or events."""
    item: dict[str, Any] = {"parser_version": PARSER_VERSION, "source_file": source, "reason": reason}
    if index is not None:
        item["record_index"] = index
    if line is not None:
        item["line_number"] = line
    if detail:
        item["detail"] = str(detail)[:500]
    return item


def candidates(text: str, source: str):
    """Yield parsed JSONL objects line by line alongside quarantine diagnostics."""
    for line_no, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            yield None, line_no - 1, line_no, quarantine(source, "blank_line", line=line_no)
            continue
        try:
            yield json.loads(line), line_no - 1, line_no, None
        except json.JSONDecodeError as exc:
            yield None, line_no - 1, line_no, quarantine(
                source,
                "malformed_json_line",
                line=line_no,
                detail=f"column {exc.colno}: {exc.msg}",
            )


def _write_quarantine(out_handle, counts: dict[str, int], issue: dict[str, Any]) -> None:
    out_handle.write(json.dumps(issue, ensure_ascii=False) + "\n")
    counts["quarantined"] += 1


def clean(input_dir: Path, output_dir: Path) -> dict[str, int]:
    """Parse raw sender HTTP JSONL files into validated http-events.jsonl and quarantine.jsonl."""
    input_dir, output_dir = input_dir.resolve(), output_dir.resolve()
    if not input_dir.is_dir():
        raise SystemExit(f"Input directory does not exist: {input_dir}")
    if output_dir.exists() and any(output_dir.iterdir()):
        raise SystemExit(f"Refusing to overwrite non-empty output: {output_dir}")
    files = sorted(path for path in input_dir.rglob("*") if path.is_file())
    if not files:
        raise SystemExit(f"No input files found under: {input_dir}")

    output_dir.mkdir(parents=True, exist_ok=True)
    counts = {
        "files_seen": 0,
        "files_unreadable": 0,
        "records_written": 0,
        "records_with_warnings": 0,
        "quarantined": 0,
    }
    with (output_dir / "http-events.jsonl").open("w", encoding="utf-8", newline="\n") as records_out, \
         (output_dir / "quarantine.jsonl").open("w", encoding="utf-8", newline="\n") as quarantine_out:
        for path in files:
            counts["files_seen"] += 1
            source = path.relative_to(input_dir).as_posix()
            text, error = read_text(path)
            if error:
                counts["files_unreadable"] += 1
                _write_quarantine(quarantine_out, counts, quarantine(source, "unreadable_input", detail=error))
                continue
            for item, index, line_no, issue in candidates(text or "", source):
                if issue:
                    _write_quarantine(quarantine_out, counts, issue)
                    continue
                if not isinstance(item, dict):
                    _write_quarantine(
                        quarantine_out,
                        counts,
                        quarantine(source, "unexpected_record_type", index, line_no, type(item).__name__),
                    )
                    continue
                rejection = validate_http_record(item)
                if rejection:
                    reason, detail = rejection
                    _write_quarantine(
                        quarantine_out,
                        counts,
                        quarantine(source, reason, index, line_no, detail),
                    )
                    continue
                warnings = event_warnings(item)
                envelope = {
                    "parser_version": PARSER_VERSION,
                    "source_file": source,
                    "record_index": index,
                    "line_number": line_no,
                    "warnings": warnings,
                    "event": item,
                }
                records_out.write(json.dumps(envelope, ensure_ascii=False, separators=(",", ":")) + "\n")
                counts["records_written"] += 1
                counts["records_with_warnings"] += bool(warnings)
    return counts


def main() -> None:
    """CLI entrypoint for parsing raw sender HTTP telemetry JSONL logs."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input-dir",
        type=Path,
        required=True,
        help="Directory of raw sender HTTP logs (read only).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="New directory for derived JSONL outputs.",
    )
    args = parser.parse_args()
    result = clean(args.input_dir, args.output_dir)
    print(
        json.dumps(
            {"input_dir": str(args.input_dir.resolve()), "output_dir": str(args.output_dir.resolve()), **result},
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
