# FYP Data Cleaning

First-pass lossless parsers for the FYP telemetry pipeline. Both scripts read raw inputs without modifying them and refuse to overwrite non-empty output directories.

## Run the S3 audit parser

```powershell
python clean_s3_audit.py --input-dir "PATH_TO_RAW_AUDIT_LOGS" --output-dir "derived/s3_audit_clean"
```

Writes `audit-events.jsonl` and `quarantine.jsonl`. Does not deduplicate events, infer timezones, strip byte counts, join sources, or build monitor inputs.

## Run the sender HTTP parser

```powershell
python clean_http_sender.py --input-dir "PATH_TO_RAW_HTTP_LOGS" --output-dir "derived/http_sender_clean"
```

Validates required sender metadata (`run_id`, `sequence`, timezone-aware `observed_at`, `method`, `destination_host`), quarantines forbidden leakage keys (`request_size_bytes`, `body`, `payload`, `scenario`, `bytes_received`, `sha256`), and writes `http-events.jsonl` and `quarantine.jsonl`.
