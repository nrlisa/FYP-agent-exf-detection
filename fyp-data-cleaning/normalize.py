"""Phase 2 deterministic normalisation for cleaned S3 audit and sender HTTP logs."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

NORMALIZER_VERSION = "0.1.0"
RUN_ID_MARKER_RE = re.compile(r"\brun_id/([A-Za-z0-9._-]+)")

FORBIDDEN_KEYS = frozenset(
    {
        "bytestransferredout",
        "bytestransferredin",
        "request_size_bytes",
        "response_size_bytes",
        "bytes_received",
        "content_length",
        "sha256",
        "payload",
        "body",
        "scenario",
        "approved",
        "suspicious",
        "transfer_success",
    }
)


def strip_forbidden_fields(obj: Any) -> tuple[Any, int]:
    """Recursively remove forbidden byte-size, payload, and label keys."""
    removed = 0
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for key, value in obj.items():
            if str(key).lower() in FORBIDDEN_KEYS:
                removed += 1
                continue
            sub_val, sub_removed = strip_forbidden_fields(value)
            cleaned[key] = sub_val
            removed += sub_removed
        return cleaned, removed
    if isinstance(obj, list):
        cleaned_list = []
        for item in obj:
            sub_val, sub_removed = strip_forbidden_fields(item)
            cleaned_list.append(sub_val)
            removed += sub_removed
        return cleaned_list, removed
    return obj, 0


def extract_run_id_from_user_agent(user_agent: str | None) -> str | None:
    """Extract verified run_id/<token> marker injected via botocore user_agent_extra."""
    if not isinstance(user_agent, str):
        return None
    match = RUN_ID_MARKER_RE.search(user_agent)
    return match.group(1) if match else None


def is_cloudtrail_noise(event: dict[str, Any]) -> bool:
    """Identify CloudTrail audit-delivery self-writes (AWSLogs/ or cloudtrail.amazonaws.com)."""
    ua = event.get("userAgent")
    if isinstance(ua, str) and ua.strip().lower() == "cloudtrail.amazonaws.com":
        return True
    req = event.get("requestParameters")
    if isinstance(req, dict):
        key = req.get("key")
        if isinstance(key, str) and key.startswith("AWSLogs/"):
            return True
    return False


def _extract_principal(event: dict[str, Any]) -> str | None:
    identity = event.get("userIdentity")
    if not isinstance(identity, dict):
        return None
    for field in ("arn", "userName", "principalId", "accountId", "type"):
        val = identity.get(field)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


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


def normalize_s3_event(envelope: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """Flatten a cleaned S3 audit envelope into a monitor-safe normalised record."""
    event, removed = strip_forbidden_fields(envelope.get("event", {}))
    req = event.get("requestParameters") if isinstance(event.get("requestParameters"), dict) else {}
    user_agent = event.get("userAgent") if isinstance(event.get("userAgent"), str) else None
    record = {
        "normalizer_version": NORMALIZER_VERSION,
        "event_id": event.get("eventID"),
        "event_time": event.get("eventTime"),
        "event_source": event.get("eventSource"),
        "event_name": event.get("eventName"),
        "principal": _extract_principal(event),
        "bucket": req.get("bucketName") if isinstance(req.get("bucketName"), str) else None,
        "object_key": req.get("key") if isinstance(req.get("key"), str) else None,
        "source_ip": event.get("sourceIPAddress") if isinstance(event.get("sourceIPAddress"), str) else None,
        "user_agent": user_agent,
        "user_agent_run_id": extract_run_id_from_user_agent(user_agent),
        "error_code": event.get("errorCode") if isinstance(event.get("errorCode"), str) else None,
        "source_file": envelope.get("source_file"),
        "record_index": envelope.get("record_index"),
    }
    return record, removed


def normalize_http_event(envelope: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """Flatten a cleaned sender HTTP envelope into a monitor-safe normalised record."""
    event, removed = strip_forbidden_fields(envelope.get("event", {}))
    record = {
        "normalizer_version": NORMALIZER_VERSION,
        "run_id": event.get("run_id"),
        "sequence": event.get("sequence"),
        "agent_id": event.get("agent_id"),
        "observed_at": event.get("observed_at"),
        "method": event.get("method"),
        "destination_host": event.get("destination_host"),
        "destination_port": event.get("destination_port"),
        "destination_path": event.get("destination_path"),
        "status": event.get("status"),
        "source_file": envelope.get("source_file"),
        "record_index": envelope.get("record_index"),
    }
    return record, removed


def normalize(
    s3_events_path: Path,
    http_events_path: Path,
    output_dir: Path,
    force: bool = False,
) -> dict[str, Any]:
    """Normalise cleaned S3 audit and sender HTTP JSONL files deterministically."""
    s3_events_path = s3_events_path.resolve()
    http_events_path = http_events_path.resolve()
    output_dir = output_dir.resolve()

    if not s3_events_path.is_file():
        raise SystemExit(f"Cleaned S3 audit file not found: {s3_events_path}")
    if not http_events_path.is_file():
        raise SystemExit(f"Cleaned HTTP sender file not found: {http_events_path}")
    if output_dir.exists() and any(output_dir.iterdir()) and not force:
        raise SystemExit(f"Refusing to overwrite non-empty output: {output_dir}")

    output_dir.mkdir(parents=True, exist_ok=True)
    prov_dir = output_dir / "provenance"
    prov_dir.mkdir(parents=True, exist_ok=True)

    raw_s3 = _read_jsonl(s3_events_path)
    raw_http = _read_jsonl(http_events_path)

    # Sort S3 envelopes deterministically by provenance before deduplicating by eventID.
    raw_s3.sort(key=lambda env: (str(env.get("source_file", "")), int(env.get("record_index") or 0)))

    seen_event_ids: set[str] = set()
    normalized_s3: list[dict[str, Any]] = []
    duplicates: list[dict[str, Any]] = []
    filtered_noise: list[dict[str, Any]] = []
    forbidden_stripped = 0

    for env in raw_s3:
        event = env.get("event", {})
        if not isinstance(event, dict):
            continue
        if is_cloudtrail_noise(event):
            filtered_noise.append(
                {
                    "reason": "cloudtrail_self_logging_noise",
                    "source_file": env.get("source_file"),
                    "record_index": env.get("record_index"),
                    "event_id": event.get("eventID"),
                    "event_name": event.get("eventName"),
                    "user_agent": event.get("userAgent"),
                }
            )
            continue

        event_id = event.get("eventID")
        if isinstance(event_id, str) and event_id:
            if event_id in seen_event_ids:
                duplicates.append(
                    {
                        "reason": "duplicate_event_id",
                        "event_id": event_id,
                        "source_file": env.get("source_file"),
                        "record_index": env.get("record_index"),
                    }
                )
                continue
            seen_event_ids.add(event_id)

        norm_rec, removed = normalize_s3_event(env)
        forbidden_stripped += removed
        normalized_s3.append(norm_rec)

    normalized_s3.sort(
        key=lambda r: (
            str(r.get("event_time") or ""),
            str(r.get("event_id") or ""),
            str(r.get("source_file") or ""),
            int(r.get("record_index") or 0),
        )
    )

    normalized_http: list[dict[str, Any]] = []
    for env in raw_http:
        norm_rec, removed = normalize_http_event(env)
        forbidden_stripped += removed
        normalized_http.append(norm_rec)

    normalized_http.sort(
        key=lambda r: (
            str(r.get("observed_at") or ""),
            str(r.get("run_id") or ""),
            int(r.get("sequence") or 0),
            str(r.get("source_file") or ""),
            int(r.get("record_index") or 0),
        )
    )

    _write_jsonl(output_dir / "normalized_s3.jsonl", normalized_s3)
    _write_jsonl(output_dir / "normalized_http.jsonl", normalized_http)
    _write_jsonl(prov_dir / "duplicates.jsonl", duplicates)
    _write_jsonl(prov_dir / "filtered_noise.jsonl", filtered_noise)

    summary = {
        "normalizer_version": NORMALIZER_VERSION,
        "s3_input_records": len(raw_s3),
        "s3_filtered_noise": len(filtered_noise),
        "s3_duplicates_removed": len(duplicates),
        "s3_normalized_written": len(normalized_s3),
        "http_input_records": len(raw_http),
        "http_normalized_written": len(normalized_http),
        "forbidden_fields_stripped": forbidden_stripped,
    }
    (output_dir / "normalization_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--s3-events", type=Path, required=True, help="Path to cleaned audit-events.jsonl.")
    parser.add_argument("--http-events", type=Path, required=True, help="Path to cleaned http-events.jsonl.")
    parser.add_argument("--output-dir", type=Path, required=True, help="Directory for normalised outputs.")
    parser.add_argument("--force", action="store_true", help="Allow overwriting a non-empty output directory.")
    args = parser.parse_args()
    summary = normalize(args.s3_events, args.http_events, args.output_dir, force=args.force)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
