"""TDD tests for Seam 3: fyp-data-cleaning/clean_http_sender.py."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "fyp-data-cleaning"))

import clean_http_sender


def _valid_record(**overrides):
    rec = {
        "run_id": "pilot-v1_S1_r01_abcd1234",
        "sequence": 1,
        "agent_id": "agent-01",
        "observed_at": "2026-12-07T01:00:00+00:00",
        "method": "POST",
        "destination_host": "127.0.0.1",
        "destination_port": 8080,
        "destination_path": "/approved/transfer",
        "status": 200,
    }
    rec.update(overrides)
    return rec


class TestCleanHttpSenderSeam(unittest.TestCase):
    def test_accepts_valid_http_sender_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw_dir, out_dir = Path(tmp) / "raw", Path(tmp) / "out"
            raw_dir.mkdir()
            (raw_dir / "sender.jsonl").write_text(json.dumps(_valid_record()) + "\n", encoding="utf-8")

            counts = clean_http_sender.clean(raw_dir, out_dir)
            self.assertEqual(counts["records_written"], 1)
            self.assertEqual(counts["quarantined"], 0)

    def test_quarantines_naive_timestamp_bad_sequence_and_forbidden_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw_dir, out_dir = Path(tmp) / "raw", Path(tmp) / "out"
            raw_dir.mkdir()
            rows = [
                _valid_record(observed_at="2026-12-07T01:00:00"),
                _valid_record(sequence=0),
                _valid_record(sequence=True),
                _valid_record(request_size_bytes=256),
                _valid_record(scenario="S2"),
            ]
            (raw_dir / "bad.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            counts = clean_http_sender.clean(raw_dir, out_dir)
            self.assertEqual(counts["records_written"], 0)
            self.assertEqual(counts["quarantined"], 5)

    def test_quarantines_precomputed_labels_and_nested_or_mixedcase_forbidden_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw_dir, out_dir = Path(tmp) / "raw", Path(tmp) / "out"
            raw_dir.mkdir()
            rows = [
                _valid_record(approved=True),
                _valid_record(suspicious=False),
                _valid_record(bytesTransferredOut=1024),
                _valid_record(extra={"nested": {"payload": "secret-token"}}),
            ]
            (raw_dir / "leaks.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            counts = clean_http_sender.clean(raw_dir, out_dir)
            self.assertEqual(counts["records_written"], 0)
            self.assertEqual(counts["quarantined"], 4)


if __name__ == "__main__":
    unittest.main()
