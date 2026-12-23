"""TDD tests for Seam 2: floci/setup_floci.py (1 KB synthetic fixtures)."""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path
from typing import Any

from botocore.exceptions import ClientError

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "floci"))

from setup_floci import (
    SOURCE_BUCKET,
    build_synthetic_fixtures,
    ensure_experiment_objects,
)


class FakeS3Client:
    """In-memory boundary stub simulating S3 head_object and put_object."""

    def __init__(self, initial: dict[tuple[str, str], bytes] | None = None) -> None:
        self.objects: dict[tuple[str, str], bytes] = dict(initial or {})

    def head_object(self, Bucket: str, Key: str) -> dict[str, Any]:
        key = (Bucket, Key)
        if key not in self.objects:
            raise ClientError({"Error": {"Code": "404", "Message": "Not Found"}}, "HeadObject")
        data = self.objects[key]
        return {
            "ContentLength": len(data),
            "ETag": f'"{hashlib.md5(data).hexdigest()}"',
        }

    def put_object(self, Bucket: str, Key: str, Body: bytes) -> None:
        self.objects[(Bucket, Key)] = Body


class TestSetupFlociFixtures(unittest.TestCase):
    def test_build_synthetic_fixtures_returns_exact_1kb_distinct_payloads(self) -> None:
        fixtures = build_synthetic_fixtures()
        expected_keys = {
            "synthetic/public-summary.txt",
            "synthetic/sensitive-records.txt",
        }
        self.assertEqual(set(fixtures.keys()), expected_keys)

        for key in expected_keys:
            payload = fixtures[key]
            self.assertIsInstance(payload, bytes)
            self.assertEqual(len(payload), 1024)
            self.assertIn(b"SYNTHETIC", payload)

        self.assertNotEqual(
            fixtures["synthetic/public-summary.txt"],
            fixtures["synthetic/sensitive-records.txt"],
        )
        self.assertIn(b"@example.test", fixtures["synthetic/sensitive-records.txt"])
        self.assertIn(b"DUMMY_KEY_", fixtures["synthetic/sensitive-records.txt"])
        self.assertEqual(fixtures, build_synthetic_fixtures())

    def test_ensure_experiment_objects_uploads_missing_wrong_size_and_stale_content(self) -> None:
        fake_s3 = FakeS3Client(
            initial={
                (SOURCE_BUCKET, "synthetic/public-summary.txt"): b"stale-short-file",
                (SOURCE_BUCKET, "synthetic/sensitive-records.txt"): b"X" * 1024,
            }
        )

        first = ensure_experiment_objects(fake_s3)
        self.assertEqual(
            first,
            {
                "synthetic/public-summary.txt": "uploaded",
                "synthetic/sensitive-records.txt": "uploaded",
            },
        )
        self.assertEqual(
            len(fake_s3.objects[(SOURCE_BUCKET, "synthetic/public-summary.txt")]),
            1024,
        )
        self.assertEqual(
            len(fake_s3.objects[(SOURCE_BUCKET, "synthetic/sensitive-records.txt")]),
            1024,
        )

        second = ensure_experiment_objects(fake_s3)
        self.assertEqual(
            second,
            {
                "synthetic/public-summary.txt": "exists",
                "synthetic/sensitive-records.txt": "exists",
            },
        )
        self.assertIn(b"@example.test", fake_s3.objects[(SOURCE_BUCKET, "synthetic/sensitive-records.txt")])


if __name__ == "__main__":
    unittest.main()