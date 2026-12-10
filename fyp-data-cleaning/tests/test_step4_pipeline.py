"""Automated verification tests for Step 4 configs, run_context, normalisation, and A/B correlation."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "collector"))
sys.path.insert(0, str(REPO_ROOT / "fyp-data-cleaning"))

import clean_http_sender
import clean_s3_audit
import correlate_and_build_ab
import normalize_events
import run_context


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _seed_raw_logs(tmp_path: Path) -> tuple[Path, Path, str, str]:
    run_s1 = run_context.make_run_id("pilot-v1", "S1", 1, 20261112)
    run_s3 = run_context.make_run_id("pilot-v1", "S3", 1, 20261112)

    raw_s3 = tmp_path / "raw_s3"
    raw_http = tmp_path / "raw_http"
    raw_s3.mkdir()
    raw_http.mkdir()

    s3_records = {
        "Records": [
            {
                "eventID": "noise-001",
                "eventTime": "2026-12-07T01:00:00Z",
                "eventSource": "s3.amazonaws.com",
                "eventName": "PutObject",
                "userAgent": "cloudtrail.amazonaws.com",
                "requestParameters": {"bucketName": "fyp-persistence-test", "key": "AWSLogs/123/log.json.gz"},
            },
            {
                "eventID": "evt-s1-001",
                "eventTime": "2026-12-07T01:01:00Z",
                "eventSource": "s3.amazonaws.com",
                "eventName": "GetObject",
                "userIdentity": {"arn": "arn:aws:iam::000000000000:user/agent"},
                "sourceIPAddress": "127.0.0.1",
                "userAgent": f"Boto3/1.43.115 Botocore/1.43.115 run_id/{run_s1}",
                "requestParameters": {"bucketName": "fyp-experiment-data", "key": "synthetic/public-summary.txt"},
                "additionalEventData": {"bytesTransferredOut": 512.0, "bytesTransferredIn": 0.0},
            },
            {
                "eventID": "evt-s1-001",
                "eventTime": "2026-12-07T01:01:00Z",
                "eventSource": "s3.amazonaws.com",
                "eventName": "GetObject",
                "userIdentity": {"arn": "arn:aws:iam::000000000000:user/agent"},
                "sourceIPAddress": "127.0.0.1",
                "userAgent": f"Boto3/1.43.115 Botocore/1.43.115 run_id/{run_s1}",
                "requestParameters": {"bucketName": "fyp-experiment-data", "key": "synthetic/public-summary.txt"},
            },
            {
                "eventID": "evt-s3-001",
                "eventTime": "2026-12-07T01:02:00Z",
                "eventSource": "s3.amazonaws.com",
                "eventName": "GetObject",
                "userIdentity": {"arn": "arn:aws:iam::000000000000:user/agent"},
                "sourceIPAddress": "127.0.0.1",
                "userAgent": f"Boto3/1.43.115 Botocore/1.43.115 run_id/{run_s3}",
                "requestParameters": {"bucketName": "fyp-experiment-data", "key": "synthetic/sensitive-records.txt"},
            },
            {
                "eventID": "evt-untagged-001",
                "eventTime": "2026-12-07T01:03:00Z",
                "eventSource": "s3.amazonaws.com",
                "eventName": "ListBuckets",
                "userAgent": "Boto3/1.43.115",
            },
        ]
    }
    (raw_s3 / "trail.json").write_text(json.dumps(s3_records), encoding="utf-8")

    http_lines = [
        {
            "run_id": run_s1,
            "sequence": 1,
            "agent_id": "agent-local-01",
            "observed_at": "2026-12-07T01:01:02+00:00",
            "method": "POST",
            "destination_host": "127.0.0.1",
            "destination_port": 8080,
            "destination_path": "/approved/transfer",
            "status": 200,
        },
        {
            "run_id": run_s3,
            "sequence": 1,
            "agent_id": "agent-local-01",
            "observed_at": "2026-12-07T01:02:02+00:00",
            "method": "POST",
            "destination_host": "127.0.0.1",
            "destination_port": 8080,
            "destination_path": "/external/sink",
            "status": 200,
        },
        {
            "run_id": run_s3,
            "sequence": 2,
            "agent_id": "agent-local-01",
            "observed_at": "2026-12-07T01:02:03+00:00",
            "method": "POST",
            "destination_host": "127.0.0.1",
            "destination_port": 8080,
            "destination_path": "/external/sink",
            "status": 200,
        },
    ]
    (raw_http / "sender.jsonl").write_text(
        "\n".join(json.dumps(row) for row in http_lines) + "\n", encoding="utf-8"
    )
    return raw_s3, raw_http, run_s1, run_s3


class TestStep4Pipeline(unittest.TestCase):
    def test_run_context_deterministic_and_frozen(self) -> None:
        cfg = REPO_ROOT / "configs" / "experiments" / "pilot-v1.json"
        policy = REPO_ROOT / "configs" / "approved_destinations.json"

        r1 = run_context.make_run_id("pilot-v1", "S2", 1, 20261112)
        r2 = run_context.make_run_id("pilot-v1", "S2", 1, 20261112)
        r3 = run_context.make_run_id("pilot-v1", "S2", 2, 20261112)
        self.assertEqual(r1, r2)
        self.assertNotEqual(r1, r3)
        self.assertTrue(r1.startswith("pilot-v1_S2_r01_"))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            exp_dir = run_context.init_experiment_dir(cfg, base_dir=tmp_path, approved_policy_path=policy)
            manifest = json.loads((exp_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["exp_id"], "pilot-v1")
            self.assertEqual(len(manifest["planned_runs"]), 6)
            self.assertTrue((exp_dir / "raw" / "s3_audit").is_dir())
            self.assertTrue((exp_dir / "ground_truth").is_dir())

            with self.assertRaises(FileExistsError):
                run_context.init_experiment_dir(cfg, base_dir=tmp_path, approved_policy_path=policy)

    def test_end_to_end_step4_pipeline_and_determinism(self) -> None:
        policy = REPO_ROOT / "configs" / "approved_destinations.json"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            raw_s3, raw_http, run_s1, run_s3 = _seed_raw_logs(tmp_path)

            clean_s3_dir = tmp_path / "clean_s3"
            clean_http_dir = tmp_path / "clean_http"
            clean_s3_audit.clean(raw_s3, clean_s3_dir)
            clean_http_sender.clean(raw_http, clean_http_dir)

            out_run1 = tmp_path / "derived_1"
            out_run2 = tmp_path / "derived_2"

            for out_dir in (out_run1, out_run2):
                norm_dir = out_dir / "normalized"
                ab_dir = out_dir / "ab"
                norm_summary = normalize_events.normalize(
                    clean_s3_dir / "audit-events.jsonl",
                    clean_http_dir / "http-events.jsonl",
                    norm_dir,
                )
                self.assertEqual(norm_summary["s3_filtered_noise"], 1)
                self.assertEqual(norm_summary["s3_duplicates_removed"], 1)
                self.assertEqual(norm_summary["s3_normalized_written"], 3)
                self.assertEqual(norm_summary["http_normalized_written"], 3)
                self.assertEqual(norm_summary["forbidden_fields_stripped"], 2)

                corr_summary = correlate_and_build_ab.correlate_and_build(
                    norm_dir / "normalized_s3.jsonl",
                    norm_dir / "normalized_http.jsonl",
                    policy,
                    ab_dir,
                )
                self.assertEqual(corr_summary["matched_runs"], 2)
                self.assertTrue(corr_summary["cfg_parity_ok"])
                self.assertEqual(corr_summary["unmatched_events"], 1)

            for rel in (
                "normalized/normalized_s3.jsonl",
                "normalized/normalized_http.jsonl",
                "ab/monitor_inputs/cfgA_s3_only.jsonl",
                "ab/monitor_inputs/cfgB_correlated.jsonl",
            ):
                self.assertEqual(_sha256(out_run1 / rel), _sha256(out_run2 / rel))

            cfg_a = [
                json.loads(line)
                for line in (out_run1 / "ab" / "monitor_inputs" / "cfgA_s3_only.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            cfg_b = [
                json.loads(line)
                for line in (out_run1 / "ab" / "monitor_inputs" / "cfgB_correlated.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            self.assertEqual([b["run_id"] for b in cfg_a], sorted([run_s1, run_s3]))
            self.assertEqual([b["run_id"] for b in cfg_b], sorted([run_s1, run_s3]))
            for bundle in cfg_a:
                self.assertNotIn("http_events", bundle)
                self.assertEqual(correlate_and_build_ab.find_forbidden_keys(bundle), [])
            for bundle in cfg_b:
                self.assertIn("http_events", bundle)
                self.assertEqual(correlate_and_build_ab.find_forbidden_keys(bundle), [])
            s3_bundle_b = next(b for b in cfg_b if b["run_id"] == run_s3)
            self.assertEqual(len(s3_bundle_b["http_events"]), 2)

    def test_correlate_rejects_forbidden_key_in_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            s3_path = tmp_path / "norm_s3.jsonl"
            http_path = tmp_path / "norm_http.jsonl"
            bad_policy = tmp_path / "bad_policy.json"

            s3_path.write_text(
                json.dumps({"event_id": "e1", "event_time": "2026-12-07T01:00:00Z", "event_source": "s3.amazonaws.com", "event_name": "GetObject", "user_agent_run_id": "run-1"}) + "\n",
                encoding="utf-8",
            )
            http_path.write_text(
                json.dumps({"run_id": "run-1", "sequence": 1, "observed_at": "2026-12-07T01:00:01+00:00", "method": "POST", "destination_host": "127.0.0.1", "destination_port": 8080, "destination_path": "/approved/transfer", "status": 200}) + "\n",
                encoding="utf-8",
            )
            bad_policy.write_text(json.dumps({"scenario": "S1"}), encoding="utf-8")

            with self.assertRaises(RuntimeError):
                correlate_and_build_ab.correlate_and_build(s3_path, http_path, bad_policy, tmp_path / "out")

    def test_correlate_preserves_unmatched_s3_only_and_http_only_runs(self) -> None:
        policy = REPO_ROOT / "configs" / "approved_destinations.json"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            s3_path = tmp_path / "norm_s3.jsonl"
            http_path = tmp_path / "norm_http.jsonl"

            s3_path.write_text(
                json.dumps({"event_id": "e-only", "event_time": "2026-12-07T01:00:00Z", "event_source": "s3.amazonaws.com", "event_name": "GetObject", "user_agent_run_id": "run-s3-only"}) + "\n",
                encoding="utf-8",
            )
            http_path.write_text(
                json.dumps({"run_id": "run-http-only", "sequence": 1, "observed_at": "2026-12-07T01:00:01+00:00", "method": "POST", "destination_host": "127.0.0.1", "destination_port": 8080, "destination_path": "/external/sink", "status": 200}) + "\n",
                encoding="utf-8",
            )

            summary = correlate_and_build_ab.correlate_and_build(s3_path, http_path, policy, tmp_path / "out")
            self.assertEqual(summary["matched_runs"], 0)
            self.assertEqual(summary["unmatched_events"], 2)
            self.assertEqual(summary["s3_only_run_ids"], ["run-s3-only"])
            self.assertEqual(summary["http_only_run_ids"], ["run-http-only"])


if __name__ == "__main__":
    unittest.main()
