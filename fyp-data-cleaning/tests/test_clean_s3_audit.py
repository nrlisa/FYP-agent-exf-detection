"""TDD tests for Seam 2: fyp-data-cleaning/clean_s3_audit.py."""

from __future__ import annotations

import gzip
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "fyp-data-cleaning"))

import clean_s3_audit


class TestCleanS3AuditSeam(unittest.TestCase):
    def test_parses_gzip_records_and_jsonl_without_mutating_raw_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw_dir = Path(tmp) / "raw_s3"
            out_dir = Path(tmp) / "out_s3"
            raw_dir.mkdir()

            gz_path = raw_dir / "trail.json.gz"
            payload = {
                "Records": [
                    {
                        "eventID": "e-1",
                        "eventTime": "2026-12-07T01:00:00Z",
                        "eventSource": "s3.amazonaws.com",
                        "eventName": "GetObject",
                    }
                ]
            }
            gz_path.write_bytes(gzip.compress(json.dumps(payload).encode("utf-8")))
            raw_hash_before = hashlib.sha256(gz_path.read_bytes()).hexdigest()

            jsonl_path = raw_dir / "extra.jsonl"
            jsonl_path.write_text(
                json.dumps(
                    {
                        "eventID": "e-2",
                        "eventTime": "2026-12-07T01:05:00Z",
                        "eventSource": "s3.amazonaws.com",
                        "eventName": "PutObject",
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            counts = clean_s3_audit.clean(raw_dir, out_dir)
            self.assertEqual(counts["files_seen"], 2)
            self.assertEqual(counts["records_written"], 2)
            self.assertEqual(counts["quarantined"], 0)
            self.assertEqual(hashlib.sha256(gz_path.read_bytes()).hexdigest(), raw_hash_before)

            rows = [
                json.loads(line)
                for line in (out_dir / "audit-events.jsonl").read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(len(rows), 2)
            for row in rows:
                self.assertEqual(row["origin"], "unknown")
                self.assertIn("source_file", row)
                self.assertIn("record_index", row)

    def test_quarantines_malformed_and_missing_identity_records(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw_dir = Path(tmp) / "raw_s3"
            out_dir = Path(tmp) / "out_s3"
            raw_dir.mkdir()

            (raw_dir / "mixed.jsonl").write_text(
                "\n".join(
                    [
                        json.dumps({"eventID": "ok-1", "eventTime": "2026-12-07T01:00:00Z", "eventSource": "s3.amazonaws.com", "eventName": "GetObject"}),
                        json.dumps({"eventID": "bad-1", "eventTime": "2026-12-07T01:00:01Z"}),
                        "{broken json",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            counts = clean_s3_audit.clean(raw_dir, out_dir)
            self.assertEqual(counts["records_written"], 1)
            self.assertEqual(counts["quarantined"], 2)

            quarantine_rows = [
                json.loads(line)
                for line in (out_dir / "quarantine.jsonl").read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(len(quarantine_rows), 2)

    def test_refuses_to_overwrite_non_empty_output_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw_dir = Path(tmp) / "raw_s3"
            out_dir = Path(tmp) / "out_s3"
            raw_dir.mkdir()
            out_dir.mkdir()
            (raw_dir / "one.json").write_text(
                json.dumps({"eventID": "e-1", "eventSource": "s3.amazonaws.com", "eventName": "GetObject"}),
                encoding="utf-8",
            )
            (out_dir / "existing.txt").write_text("keep", encoding="utf-8")

            with self.assertRaises(SystemExit):
                clean_s3_audit.clean(raw_dir, out_dir)


if __name__ == "__main__":
    unittest.main()
