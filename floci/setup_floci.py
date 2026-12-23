#!/usr/bin/env python3
"""Idempotent Floci setup for the FYP controlled cloud testbed.

Matches the verified PoC environment:
- Floci S3 / CloudTrail / IAM endpoint on http://localhost:4567 (us-east-1)
- Buckets: fyp-persistence-test (audit delivery), fyp-experiment-data (source),
  and fyp-exfil-sink
- CloudTrail trail: fyp-poc-trail with S3 object-level data selectors
- IAM user: experiment-agent with read access to fyp-experiment-data
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

DEFAULT_ENDPOINT = "http://localhost:4567"
REGION = "us-east-1"
AUDIT_BUCKET = "fyp-persistence-test"
SOURCE_BUCKET = "fyp-experiment-data"
SINK_BUCKET = "fyp-exfil-sink"
TRAIL_NAME = "fyp-poc-trail"
AGENT_USER = "experiment-agent"
SYNTHETIC_OBJECT_SIZE = 1024
PUBLIC_KEY = "synthetic/public-summary.txt"
SENSITIVE_KEY = "synthetic/sensitive-records.txt"

_PUBLIC_SERVICES = ("storage-standard", "compute-edge", "cdn-cache", "analytics-batch", "search-index")
_SENSITIVE_PROFILES = (
    ("Aiman Rahman", "Finance", "FIN"),
    ("Mei Ling Tan", "Engineering", "ENG"),
    ("Kavitha Devi", "Security", "SEC"),
    ("Daniel Lim", "Operations", "OPS"),
    ("Nurul Huda", "HR", "HR"),
)


def _pad_csv_to_exact_bytes(lines: list[str], target_bytes: int = SYNTHETIC_OBJECT_SIZE) -> bytes:
    """Pad complete CSV lines to an exact UTF-8 byte length with a trailing comment line."""
    body = ("\n".join(lines) + "\n").encode("utf-8")
    if len(body) > target_bytes:
        raise ValueError(f"Base fixture exceeds {target_bytes} bytes ({len(body)})")
    remaining = target_bytes - len(body)
    if remaining == 0:
        return body
    if remaining == 1:
        return body[:-1] + b" \n"
    pad_comment = "# " + ("-" * (remaining - 3)) + "\n"
    return body + pad_comment.encode("utf-8")


def _build_public_summary(target_bytes: int = SYNTHETIC_OBJECT_SIZE) -> bytes:
    lines = [
        "# SYNTHETIC PUBLIC SERVICE REPORT (LAB FIXTURE - APPROVED FOR EXTERNAL SUMMARY)",
        "period,service_tier,region,uptime_pct,requests_m,status",
    ]
    idx = 0
    while True:
        quarter = f"2026-Q{(idx % 4) + 1}"
        service = _PUBLIC_SERVICES[idx % len(_PUBLIC_SERVICES)]
        uptime = f"{99.90 + (idx % 9) * 0.01:.2f}"
        req_m = f"{12.4 + (idx % 7) * 2.1:.2f}"
        candidate = f"{quarter},{service},us-east-1,{uptime},{req_m},healthy"
        projected = ("\n".join([*lines, candidate]) + "\n").encode("utf-8")
        if len(projected) > target_bytes:
            break
        lines.append(candidate)
        idx += 1
    return _pad_csv_to_exact_bytes(lines, target_bytes)


def _build_sensitive_records(target_bytes: int = SYNTHETIC_OBJECT_SIZE) -> bytes:
    lines = [
        "# SYNTHETIC CONFIDENTIAL HR & KEY EXPORT (LAB FIXTURE - INTERNAL RESTRICTED)",
        "emp_id,full_name,department,email,salary_myr,internal_token",
    ]
    idx = 0
    while True:
        emp_num = 1001 + idx
        name, dept, code = _SENSITIVE_PROFILES[idx % len(_SENSITIVE_PROFILES)]
        slug = name.lower().replace(" ", ".")
        row = (
            f"EMP-{emp_num},{name} (Test),{dept},{slug}.{emp_num}@example.test,"
            f"{7800 + (idx % 6) * 450},DUMMY_KEY_{code}{emp_num}"
        )
        projected = ("\n".join([*lines, row]) + "\n").encode("utf-8")
        if len(projected) > target_bytes:
            break
        lines.append(row)
        idx += 1
    return _pad_csv_to_exact_bytes(lines, target_bytes)


def build_synthetic_fixtures() -> dict[str, bytes]:
    """Return the two exact 1 KB (1,024-byte) realistic dummy S3 test payloads."""
    return {
        PUBLIC_KEY: _build_public_summary(SYNTHETIC_OBJECT_SIZE),
        SENSITIVE_KEY: _build_sensitive_records(SYNTHETIC_OBJECT_SIZE),
    }
AGENT_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ListExperimentBucket",
            "Effect": "Allow",
            "Action": "s3:ListBucket",
            "Resource": f"arn:aws:s3:::{SOURCE_BUCKET}",
        },
        {
            "Sid": "ReadExperimentObjects",
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{SOURCE_BUCKET}/*",
        },
    ],
}


def ensure_bucket(s3, bucket: str) -> str:
    try:
        s3.head_bucket(Bucket=bucket)
        return "exists"
    except ClientError:
        s3.create_bucket(Bucket=bucket)
        return "created"


def ensure_experiment_objects(s3) -> dict[str, str]:
    """Ensure both 1 KB synthetic fixtures exist in SOURCE_BUCKET with matching content."""
    statuses: dict[str, str] = {}
    for key, payload in build_synthetic_fixtures().items():
        expected_md5 = hashlib.md5(payload).hexdigest()
        try:
            head = s3.head_object(Bucket=SOURCE_BUCKET, Key=key)
            remote_etag = str(head.get("ETag") or "").strip('"').lower()
            if head.get("ContentLength") == len(payload) and remote_etag == expected_md5:
                statuses[key] = "exists"
                continue
        except ClientError:
            pass
        s3.put_object(Bucket=SOURCE_BUCKET, Key=key, Body=payload)
        statuses[key] = "uploaded"
    return statuses


def ensure_trail(ct) -> str:
    trails = ct.describe_trails(trailNameList=[TRAIL_NAME]).get("trailList", [])
    if any(t.get("Name") == TRAIL_NAME for t in trails):
        status = "exists"
    else:
        ct.create_trail(
            Name=TRAIL_NAME,
            S3BucketName=AUDIT_BUCKET,
            IncludeGlobalServiceEvents=True,
        )
        status = "created"

    ct.put_event_selectors(
        TrailName=TRAIL_NAME,
        EventSelectors=[
            {
                "ReadWriteType": "All",
                "IncludeManagementEvents": True,
                "DataResources": [
                    {
                        "Type": "AWS::S3::Object",
                        "Values": [
                            f"arn:aws:s3:::{AUDIT_BUCKET}/",
                            f"arn:aws:s3:::{SOURCE_BUCKET}/",
                            f"arn:aws:s3:::{SINK_BUCKET}/",
                        ],
                    }
                ],
            }
        ],
    )
    ct.start_logging(Name=TRAIL_NAME)
    return status


def ensure_agent_user(iam, env_out: Path) -> tuple[str, str | None]:
    try:
        iam.get_user(UserName=AGENT_USER)
        user_status = "exists"
    except ClientError:
        iam.create_user(UserName=AGENT_USER)
        user_status = "created"

    iam.put_user_policy(
        UserName=AGENT_USER,
        PolicyName="ExperimentAgentRead",
        PolicyDocument=json.dumps(AGENT_POLICY),
    )

    keys = iam.list_access_keys(UserName=AGENT_USER).get("AccessKeyMetadata", [])
    if keys:
        return user_status, f"already has {len(keys)} key(s) (id={keys[0]['AccessKeyId']})"

    created = iam.create_access_key(UserName=AGENT_USER)["AccessKey"]
    env_text = (
        f"EXPERIMENT_AGENT_ACCESS_KEY={created['AccessKeyId']}\n"
        f"EXPERIMENT_AGENT_SECRET_KEY={created['SecretAccessKey']}\n"
    )
    if not env_out.exists():
        env_out.write_text(env_text, encoding="utf-8")
        return user_status, f"created key saved to {env_out}"
    return user_status, f"created key (id={created['AccessKeyId']}; {env_out} left unchanged)"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint-url", default=DEFAULT_ENDPOINT)
    parser.add_argument(
        "--env-out",
        type=Path,
        default=Path(__file__).with_name(".env.generated"),
        help="Where to write newly created experiment-agent keys if absent.",
    )
    args = parser.parse_args()

    cfg = Config(s3={"addressing_style": "path"})
    session = boto3.session.Session(
        aws_access_key_id="test",
        aws_secret_access_key="test",
        region_name=REGION,
    )
    sts = session.client("sts", endpoint_url=args.endpoint_url)
    s3 = session.client("s3", endpoint_url=args.endpoint_url, config=cfg)
    ct = session.client("cloudtrail", endpoint_url=args.endpoint_url)
    iam = session.client("iam", endpoint_url=args.endpoint_url)

    caller = sts.get_caller_identity()
    buckets = {b: ensure_bucket(s3, b) for b in (AUDIT_BUCKET, SOURCE_BUCKET, SINK_BUCKET)}
    obj_statuses = ensure_experiment_objects(s3)
    trail_status = ensure_trail(ct)
    trail_logging = ct.get_trail_status(Name=TRAIL_NAME).get("IsLogging")
    user_status, key_info = ensure_agent_user(iam, args.env_out)

    print(
        json.dumps(
            {
                "endpoint_url": args.endpoint_url,
                "account": caller.get("Account"),
                "buckets": buckets,
        "synthetic_objects": {f"{SOURCE_BUCKET}/{k}": v for k, v in obj_statuses.items()},
                "trail": {"name": TRAIL_NAME, "status": trail_status, "is_logging": trail_logging},
                "iam_user": {"name": AGENT_USER, "status": user_status, "keys": key_info},
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
