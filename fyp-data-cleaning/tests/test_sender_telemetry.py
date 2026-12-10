"""TDD tests for Seam 1: collector/sender_telemetry.py (HttpTelemetryLogger)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "collector"))

from sender_telemetry import HttpTelemetryLogger


class TestSenderTelemetrySeam(unittest.TestCase):
    def test_log_request_increments_sequence_and_writes_contract_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "http_sender" / "sender.jsonl"
            logger = HttpTelemetryLogger(log_path, run_id="pilot-v1_S3_r01_abcd1234", agent_id="agent-01")

            r1 = logger.log_request("post", "http://127.0.0.1:8080/external/sink", 200)
            r2 = logger.log_request("POST", "http://127.0.0.1:8080/external/sink", None)

            self.assertEqual(r1["sequence"], 1)
            self.assertEqual(r2["sequence"], 2)
            self.assertEqual(r1["method"], "POST")
            self.assertEqual(r1["destination_host"], "127.0.0.1")
            self.assertEqual(r1["destination_port"], 8080)
            self.assertEqual(r1["destination_path"], "/external/sink")
            self.assertIsNone(r2["status"])

            parsed_ts = datetime.fromisoformat(r1["observed_at"])
            self.assertIsNotNone(parsed_ts.tzinfo)

            lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(lines), 2)
            forbidden = {"payload", "body", "request_size_bytes", "bytes_received", "sha256", "scenario"}
            for row in lines:
                self.assertEqual(forbidden & set(row.keys()), set())

    def test_rejects_empty_run_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                HttpTelemetryLogger(Path(tmp) / "sender.jsonl", run_id="   ")

    def test_rejects_url_without_hostname(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            logger = HttpTelemetryLogger(Path(tmp) / "sender.jsonl", run_id="pilot-v1_S1_r01_12345678")
            with self.assertRaises(ValueError):
                logger.log_request("POST", "/relative/only", 200)


if __name__ == "__main__":
    unittest.main()
