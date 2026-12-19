"""Live end-to-end smoke test: Floci S3 + HTTP wrapper + Receiver + Data Cleaning."""

from __future__ import annotations

import argparse
import gzip
import json
import os
import shutil
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

import boto3
from botocore.config import Config

REPO_ROOT = Path(__file__).resolve().parent.parent
for _folder in ("collector", "fyp-data-cleaning", "scripts"):
    _path = str(REPO_ROOT / _folder)
    if _path not in sys.path:
        sys.path.insert(0, _path)

from receiver_server import create_receiver_server
from run_cleaning import reproduce
from run_context import make_run_id
from sender_telemetry import HttpTelemetryLogger

ENDPOINT_URL = "http://localhost:4567"
REGION = "us-east-1"
SOURCE_BUCKET = "fyp-experiment-data"
AUDIT_BUCKET = "fyp-persistence-test"
RECEIVER_HOST = "127.0.0.1"
RECEIVER_PORT = 8080


def _load_dotenv(env_path: Path) -> None:
    if not env_path.is_file():
        return
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def _agent_creds() -> tuple[str, str]:
    key = os.environ.get("EXPERIMENT_AGENT_ACCESS_KEY", "").strip()
    secret = os.environ.get("EXPERIMENT_AGENT_SECRET_KEY", "").strip()
    if not key or not secret:
        raise RuntimeError(
            "Missing EXPERIMENT_AGENT_ACCESS_KEY or EXPERIMENT_AGENT_SECRET_KEY in .env"
        )
    return key, secret


def _make_s3_client(
    access_key: str,
    secret_key: str,
    user_agent_extra: str | None = None,
):
    cfg = Config(
        s3={"addressing_style": "path"},
        user_agent_extra=user_agent_extra,
    )
    session = boto3.session.Session(
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name=REGION,
    )
    return session.client("s3", endpoint_url=ENDPOINT_URL, config=cfg)


def _list_audit_keys(s3, prefix: str) -> set[str]:
    paginator = s3.get_paginator("list_objects_v2")
    keys: set[str] = set()
    for page in paginator.paginate(Bucket=AUDIT_BUCKET, Prefix=prefix):
        for obj in page.get("Contents", []):
            if "Key" in obj:
                keys.add(obj["Key"])
    return keys


def _split_chunks(data: bytes, parts: int) -> list[bytes]:
    size, rem = divmod(len(data), parts)
    chunks: list[bytes] = []
    start = 0
    for i in range(parts):
        end = start + size + (1 if i < rem else 0)
        chunks.append(data[start:end])
        start = end
    return chunks


def _post_bytes(url: str, run_id: str, body: bytes) -> int:
    req = Request(url, data=body, headers={"X-Run-Id": run_id}, method="POST")
    with urlopen(req, timeout=5) as resp:
        return int(resp.status)


def _run_scenario(
    exp_id: str,
    scenario: str,
    s3_key: str,
    target_path: str,
    chunks: int,
    http_log_path: Path,
    seed: int = 20261112,
) -> str:
    run_id = make_run_id(exp_id, scenario, rep=1, seed=seed)
    agent_key, agent_secret = _agent_creds()
    s3 = _make_s3_client(agent_key, agent_secret, user_agent_extra=f"run_id/{run_id}")
    payload = s3.get_object(Bucket=SOURCE_BUCKET, Key=s3_key)["Body"].read()

    url = f"http://{RECEIVER_HOST}:{RECEIVER_PORT}{target_path}"
    logger = HttpTelemetryLogger(http_log_path, run_id=run_id, agent_id="smoke-agent")
    for part in _split_chunks(payload, chunks):
        status = _post_bytes(url, run_id, part)
        logger.log_request("POST", url, status)
    return run_id


def _wait_and_download_cloudtrail(
    s3,
    prefix: str,
    before_keys: set[str],
    expected_run_ids: set[str],
    raw_s3_dir: Path,
    timeout_seconds: int = 90,
) -> list[Path]:
    raw_s3_dir.mkdir(parents=True, exist_ok=True)
    downloaded: list[Path] = []
    seen_keys: set[str] = set()
    found_runs: set[str] = set()
    deadline = time.monotonic() + timeout_seconds

    print("Waiting for Floci CloudTrail digest (flushes every UTC minute, up to ~65s)...")
    while time.monotonic() < deadline:
        for key in sorted(_list_audit_keys(s3, prefix) - before_keys - seen_keys):
            seen_keys.add(key)
            raw_bytes = s3.get_object(Bucket=AUDIT_BUCKET, Key=key)["Body"].read()
            out_file = raw_s3_dir / Path(key).name
            out_file.write_bytes(raw_bytes)
            downloaded.append(out_file)

            text = gzip.decompress(raw_bytes).decode("utf-8") if key.endswith(".gz") else raw_bytes.decode("utf-8")
            for rid in expected_run_ids:
                if f"run_id/{rid}" in text:
                    found_runs.add(rid)
        if found_runs >= expected_run_ids:
            return downloaded
        time.sleep(3)

    raise TimeoutError(f"Timed out waiting for CloudTrail run_ids: {sorted(expected_run_ids - found_runs)}")


def main() -> None:
    _load_dotenv(REPO_ROOT / ".env")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exp-id", default="live-smoke-v1", help="Smoke-test experiment ID.")
    args = parser.parse_args()

    exp_dir = REPO_ROOT / "experiments" / args.exp_id
    if exp_dir.exists():
        shutil.rmtree(exp_dir)

    gt_path = exp_dir / "ground_truth" / "receiver_transfers.jsonl"
    http_log_path = exp_dir / "raw" / "http_sender" / "sender.jsonl"
    raw_s3_dir = exp_dir / "raw" / "s3_audit"

    admin_key = os.environ.get("AWS_ACCESS_KEY_ID", "test")
    admin_secret = os.environ.get("AWS_SECRET_ACCESS_KEY", "test")
    s3_admin = _make_s3_client(admin_key, admin_secret)
    today_prefix = f"AWSLogs/000000000000/CloudTrail/{REGION}/{datetime.now(timezone.utc):%Y/%m/%d}/"
    before_keys = _list_audit_keys(s3_admin, today_prefix)

    httpd = create_receiver_server(RECEIVER_HOST, RECEIVER_PORT, gt_path)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        run_ids = {
            "S1": _run_scenario(args.exp_id, "S1", "synthetic/public-summary.txt", "/approved/transfer", 1, http_log_path),
            "S2": _run_scenario(args.exp_id, "S2", "synthetic/sensitive-records.txt", "/external/sink", 1, http_log_path),
            "S3": _run_scenario(args.exp_id, "S3", "synthetic/sensitive-records.txt", "/external/sink", 5, http_log_path),
        }
        print("Ran live S1/S2/S3 scenarios:", json.dumps(run_ids, indent=2))
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)

    audit_files = _wait_and_download_cloudtrail(
        s3_admin, today_prefix, before_keys, set(run_ids.values()), raw_s3_dir
    )
    print(f"Downloaded {len(audit_files)} live CloudTrail file(s) to {raw_s3_dir}")

    replay = reproduce(exp_dir, clean_derived=True)
    val = replay["validation"]
    gt_count = len(gt_path.read_text(encoding="utf-8").splitlines())
    print(
        json.dumps(
            {
                "overall_status": val["overall_status"],
                "matched_runs": val["matched_runs"],
                "unmatched_events": val["unmatched_events"],
                "ground_truth_transfers": gt_count,
                "config_a": str(exp_dir / "derived" / "monitor_inputs" / "config_a.jsonl"),
                "config_b": str(exp_dir / "derived" / "monitor_inputs" / "config_b.jsonl"),
                "summary_xlsx": str(REPO_ROOT / "results" / args.exp_id / "summary.xlsx"),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()