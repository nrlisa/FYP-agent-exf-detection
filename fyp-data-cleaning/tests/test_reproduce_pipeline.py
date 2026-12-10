"""TDD tests for Seam 6: scripts/reproduce_pipeline.py."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "collector"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import run_context


class TestReproducePipelineSeam(unittest.TestCase):
    def test_reproduce_runs_steps_2_to_4_and_produces_identical_checksums(self) -> None:
        import reproduce_pipeline

        cfg = REPO_ROOT / "configs" / "experiments" / "pilot-v1.json"
        policy = REPO_ROOT / "configs" / "approved_destinations.json"

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            base_dir = tmp_path / "experiments"
            results_dir = tmp_path / "results"
            exp_dir = run_context.init_experiment_dir(cfg, base_dir=base_dir, approved_policy_path=policy)

            run_s1 = run_context.make_run_id("pilot-v1", "S1", 1, 20261112)
            s3_file = exp_dir / "raw" / "s3_audit" / "trail.json"
            http_file = exp_dir / "raw" / "http_sender" / "sender.jsonl"
            gt_file = exp_dir / "ground_truth" / "receiver_transfers.jsonl"

            s3_file.write_text(
                json.dumps(
                    {
                        "Records": [
                            {
                                "eventID": "evt-1",
                                "eventTime": "2026-12-10T10:00:00Z",
                                "eventSource": "s3.amazonaws.com",
                                "eventName": "GetObject",
                                "userAgent": f"Boto3/1.43.115 run_id/{run_s1}",
                                "requestParameters": {"bucketName": "fyp-experiment-data", "key": "synthetic/public-summary.txt"},
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            http_file.write_text(
                json.dumps(
                    {
                        "run_id": run_s1,
                        "sequence": 1,
                        "observed_at": "2026-12-10T10:00:01+00:00",
                        "method": "POST",
                        "destination_host": "127.0.0.1",
                        "destination_port": 8080,
                        "destination_path": "/approved/transfer",
                        "status": 200,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            gt_file.write_text(json.dumps({"run_id": run_s1, "bytes_received": 42}) + "\n", encoding="utf-8")

            raw_hashes_before = (
                hashlib.sha256(s3_file.read_bytes()).hexdigest(),
                hashlib.sha256(http_file.read_bytes()).hexdigest(),
                hashlib.sha256(gt_file.read_bytes()).hexdigest(),
            )

            first = reproduce_pipeline.reproduce(
                exp_dir=exp_dir,
                approved_policy_path=policy,
                results_base_dir=results_dir,
                clean_derived=True,
            )
            second = reproduce_pipeline.reproduce(
                exp_dir=exp_dir,
                approved_policy_path=policy,
                results_base_dir=results_dir,
                clean_derived=True,
            )

            self.assertEqual(first["validation"]["overall_status"], "PASS")
            self.assertEqual(first["output_sha256"], second["output_sha256"])
            self.assertEqual(
                raw_hashes_before,
                (
                    hashlib.sha256(s3_file.read_bytes()).hexdigest(),
                    hashlib.sha256(http_file.read_bytes()).hexdigest(),
                    hashlib.sha256(gt_file.read_bytes()).hexdigest(),
                ),
            )
            self.assertTrue((exp_dir / "validation" / "replay_checksums.json").is_file())


if __name__ == "__main__":
    unittest.main()
