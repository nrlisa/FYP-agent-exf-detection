"""TDD tests for Seam 1: collector/receiver_server.py."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "collector"))

from receiver_server import create_receiver_server

# Known SHA-256 of b"hello" (independent literal, not recomputed in the test)
HELLO_SHA256 = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


class TestReceiverServerSeam(unittest.TestCase):
    def test_rejects_blank_run_id_and_records_valid_transfer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "ground_truth" / "receiver_transfers.jsonl"
            httpd = create_receiver_server("127.0.0.1", 0, out_path)
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            base_url = f"http://127.0.0.1:{httpd.server_port}"
            try:
                with urlopen(f"{base_url}/health") as resp:
                    self.assertEqual(resp.status, 200)

                bad_req = Request(
                    f"{base_url}/external/sink",
                    data=b"hello",
                    headers={"X-Run-Id": "   "},
                    method="POST",
                )
                status_code = 200
                try:
                    with urlopen(bad_req) as resp:
                        status_code = resp.status
                except HTTPError as err:
                    status_code = err.code
                    err.close()
                self.assertEqual(status_code, 400)
                self.assertFalse(out_path.exists())

                good_req = Request(
                    f"{base_url}/approved/transfer",
                    data=b"hello",
                    headers={"X-Run-Id": "  run_b5d8fd1d  "},
                    method="POST",
                )
                with urlopen(good_req) as resp:
                    self.assertEqual(resp.status, 200)

                rows = [json.loads(line) for line in out_path.read_text(encoding="utf-8").splitlines()]
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["run_id"], "run_b5d8fd1d")
                self.assertEqual(rows[0]["endpoint_role"], "approved")
                self.assertEqual(rows[0]["bytes_received"], 5)
                self.assertEqual(rows[0]["body_sha256"], HELLO_SHA256)
            finally:
                httpd.shutdown()
                httpd.server_close()
                thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()