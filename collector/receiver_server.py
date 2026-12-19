"""Independent local HTTP receiver writing ground-truth transfers to JSONL."""

from __future__ import annotations

import argparse
import hashlib
import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ROUTES: dict[str, str] = {
    "/approved/transfer": "approved",
    "/external/sink": "external_sink",
}


class ReceiverHTTPServer(ThreadingHTTPServer):
    """HTTP server carrying the ground-truth JSONL path and write lock."""

    def __init__(self, server_address: tuple[str, int], output_path: Path) -> None:
        super().__init__(server_address, ReceiverRequestHandler)
        self.output_path = output_path
        self.write_lock = threading.Lock()


class ReceiverRequestHandler(BaseHTTPRequestHandler):
    """Handles /health, /approved/transfer, and /external/sink."""

    def log_message(self, format: str, *args: Any) -> None:
        return  # Keep terminal output quiet during automated runs

    def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/health":
            self._send_json(200, {"status": "ok"})
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        role = ROUTES.get(path)
        if role is None:
            self._send_json(404, {"error": "not_found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length) if length > 0 else b""
        run_id = (self.headers.get("X-Run-Id") or "").strip()
        if not run_id:
            self._send_json(400, {"error": "missing_run_id"})
            return

        record = {
            "received_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "run_id": run_id,
            "method": "POST",
            "path": path,
            "endpoint_role": role,
            "bytes_received": len(raw_body),
            "body_sha256": hashlib.sha256(raw_body).hexdigest(),
        }

        srv = self.server
        if not isinstance(srv, ReceiverHTTPServer):
            self._send_json(500, {"error": "invalid_server"})
            return

        srv.output_path.parent.mkdir(parents=True, exist_ok=True)
        with srv.write_lock:
            with srv.output_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record) + "\n")

        self._send_json(200, {"status": "received", "bytes_received": len(raw_body)})


def create_receiver_server(host: str, port: int, output_path: Path) -> ReceiverHTTPServer:
    """Create a configured ReceiverHTTPServer instance."""
    return ReceiverHTTPServer((host, port), output_path.resolve())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exp-id", default="pilot-v1", help="Experiment ID under experiments/.")
    parser.add_argument("--base-dir", type=Path, default=Path("experiments"), help="Experiments root folder.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host.")
    parser.add_argument("--port", type=int, default=8080, help="Bind port.")
    args = parser.parse_args()

    out_path = args.base_dir / args.exp_id / "ground_truth" / "receiver_transfers.jsonl"
    httpd = create_receiver_server(args.host, args.port, out_path)
    print(f"Receiver listening on http://{args.host}:{args.port} -> {httpd.output_path}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
