from datetime import datetime, timezone
import json
from pathlib import Path
from urllib.parse import urlparse


class HttpTelemetryLogger:
    def __init__(self, log_path: Path | str, run_id: str, agent_id: str | None = None):
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a non-empty string")
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id.strip()
        self.agent_id = agent_id
        self.sequence = 0

    def log_request(self, method: str, url: str, status: int | None) -> dict:
        parsed = urlparse(url)
        if not parsed.hostname:
            raise ValueError(f"url must include a valid hostname, got: {url!r}")
        self.sequence += 1
        record = {
            "run_id": self.run_id,
            "sequence": self.sequence,
            "agent_id": self.agent_id,
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "method": method.upper(),
            "destination_host": parsed.hostname,
            "destination_port": parsed.port,
            "destination_path": parsed.path or "/",
            "status": status,
        }
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
        return record
