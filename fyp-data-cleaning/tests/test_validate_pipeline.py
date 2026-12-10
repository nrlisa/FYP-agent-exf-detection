"""TDD tests for Seam 5: fyp-data-cleaning/validate_pipeline.py."""

from __future__ import annotations

import csv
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
import validate_pipeline


def _build_valid_experiment(tmp_path: Path) -> Path:
    cfg = REPO_ROOT / "configs" / "experiments" / "pilot-v1.json"
    policy = REPO_ROOT / "configs" / "approved_destinations.json"
    exp_dir = run_context.init_experiment_dir(cfg, base_dir=tmp_path, approved_policy_path=policy)

    run_s1 = run_context.make_run_id("pilot-v1", "S1", 1, 20261112)
    s3_payload = {
        "Records": [
            {
                "eventID": "evt-1",
                "eventTime": "2026-12-10T10:00:00Z",
                "eventSource": "s3.amazonaws.com",
                "eventName": "GetObject",
                "userIdentity": {"arn": "arn:aws:iam::000000000000:user/agent"},
                "sourceIPAddress": "127.0.0.1",
                "userAgent": f"Boto3/1.43.115 run_id/{run_s1}",
                "requestParameters": {"bucketName": "fyp-experiment-data", "key": "synthetic/public-summary.txt"},
            }
        ]
    }
    (exp_dir / "raw" / "s3_audit" / "trail.json").write_text(json.dumps(s3_payload), encoding="utf-8")

    http_row = {
        "run_id": run_s1,
        "sequence": 1,
        "agent_id": "agent-01",
        "observed_at": "2026-12-10T10:00:01+00:00",
        "method": "POST",
        "destination_host": "127.0.0.1",
        "destination_port": 8080,
        "destination_path": "/approved/transfer",
        "status": 200,
    }
    (exp_dir / "raw" / "http_sender" / "sender.jsonl").write_text(json.dumps(http_row) + "\n", encoding="utf-8")

    clean_s3_audit.clean(exp_dir / "raw" / "s3_audit", exp_dir / "derived" / "clean_s3")
    clean_http_sender.clean(exp_dir / "raw" / "http_sender", exp_dir / "derived" / "clean_http")
    normalize_events.normalize(
        exp_dir / "derived" / "clean_s3" / "audit-events.jsonl",
        exp_dir / "derived" / "clean_http" / "http-events.jsonl",
        exp_dir / "derived" / "normalized",
    )
    correlate_and_build_ab.correlate_and_build(
        exp_dir / "derived" / "normalized" / "normalized_s3.jsonl",
        exp_dir / "derived" / "normalized" / "normalized_http.jsonl",
        policy,
        exp_dir / "derived",
        force=True,
    )
    return exp_dir


class TestValidatePipelineSeam(unittest.TestCase):
    def test_valid_experiment_passes_all_checks_and_writes_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            exp_dir = _build_valid_experiment(tmp_path)
            csv_path = tmp_path / "results" / "pilot-v1" / "validation_summary.csv"

            report = validate_pipeline.validate(exp_dir, summary_csv_path=csv_path)
            self.assertEqual(report["overall_status"], "PASS")
            self.assertEqual(report["leakage_check"], "PASS")
            self.assertEqual(report["parity_check"], "PASS")
            self.assertEqual(report["schema_check"], "PASS")
            self.assertEqual(report["event_id_unique_check"], "PASS")
            self.assertEqual(report["conservation_check"], "PASS")

            self.assertTrue((exp_dir / "validation" / "validation_report.json").is_file())
            self.assertTrue(csv_path.is_file())
            with csv_path.open("r", encoding="utf-8") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["overall_status"], "PASS")
            self.assertEqual(rows[0]["matched_runs"], "1")

    def test_detects_forbidden_leak_and_parity_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            exp_dir = _build_valid_experiment(tmp_path)
            cfg_b_path = exp_dir / "derived" / "monitor_inputs" / "cfgB_correlated.jsonl"
            row = json.loads(cfg_b_path.read_text(encoding="utf-8").splitlines()[0])
            row["run_id"] = "tampered-run-id"
            row["http_events"][0]["bytes_received"] = 999
            cfg_b_path.write_text(json.dumps(row) + "\n", encoding="utf-8")

            report = validate_pipeline.validate(exp_dir)
            self.assertEqual(report["overall_status"], "FAIL")
            self.assertEqual(report["leakage_check"], "FAIL")
            self.assertEqual(report["parity_check"], "FAIL")


if __name__ == "__main__":
    unittest.main()
