"""Deterministic run-ID generation and frozen experiment manifest scaffolding."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import subprocess
import sys
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any


def sha256_file(path: Path) -> str:
    """Return the hex SHA-256 digest of a file."""
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def make_run_id(exp_id: str, scenario: str, rep: int, seed: int) -> str:
    """Create a deterministic run_id from experiment ID, scenario, repetition, and seed."""
    if rep < 1:
        raise ValueError(f"Repetition must be >= 1, got {rep}")
    token = f"{exp_id}:{scenario}:{rep}:{seed}".encode("utf-8")
    suffix = hashlib.sha256(token).hexdigest()[:8]
    return f"{exp_id}_{scenario}_r{rep:02d}_{suffix}"


def _pkg_version(name: str) -> str | None:
    try:
        return version(name)
    except PackageNotFoundError:
        return None


def _git_commit(repo_root: Path) -> str | None:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=str(repo_root),
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out or None
    except Exception:
        return None


def capture_environment_metadata(
    config_paths: list[Path] | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Capture runtime versions, Git commit hash, and config file SHA-256 digests."""
    root = repo_root or Path(__file__).resolve().parent.parent
    digests: dict[str, str] = {}
    for cfg in config_paths or []:
        resolved = cfg.resolve()
        if resolved.is_file():
            try:
                rel = resolved.relative_to(root.resolve()).as_posix()
            except ValueError:
                rel = resolved.name
            digests[rel] = sha256_file(resolved)
    return {
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "python_version": sys.version.split()[0],
        "platform": platform.platform(),
        "packages": {
            "boto3": _pkg_version("boto3"),
            "botocore": _pkg_version("botocore"),
        },
        "git_commit": _git_commit(root),
        "config_sha256": digests,
    }


def init_experiment_dir(
    config_path: Path,
    base_dir: Path = Path("experiments"),
    approved_policy_path: Path | None = None,
    force_new: bool = False,
) -> Path:
    """Scaffold immutable experiment folders and write a frozen manifest.json."""
    config_path = config_path.resolve()
    if not config_path.is_file():
        raise FileNotFoundError(f"Experiment config not found: {config_path}")

    config = json.loads(config_path.read_text(encoding="utf-8"))
    exp_id = config.get("exp_id")
    if not isinstance(exp_id, str) or not exp_id.strip():
        raise ValueError("Experiment config must define a non-empty string 'exp_id'.")

    exp_dir = (base_dir / exp_id).resolve()
    manifest_path = exp_dir / "manifest.json"
    if manifest_path.exists() and not force_new:
        raise FileExistsError(
            f"Frozen manifest already exists at {manifest_path}. Pass force_new=True to overwrite."
        )

    for rel in (
        "raw/s3_audit",
        "raw/http_sender",
        "raw/agent_runs",
        "ground_truth",
        "derived",
        "validation",
    ):
        (exp_dir / rel).mkdir(parents=True, exist_ok=True)

    cfg_files = [config_path]
    if approved_policy_path and approved_policy_path.is_file():
        cfg_files.append(approved_policy_path)

    seed = int(config.get("random_seed", 0))
    planned_runs: list[dict[str, Any]] = []
    for scenario_id, spec in sorted(config.get("scenarios", {}).items()):
        reps = int(spec.get("repetitions", 0))
        for rep in range(1, reps + 1):
            planned_runs.append(
                {
                    "run_id": make_run_id(exp_id, scenario_id, rep, seed),
                    "scenario": scenario_id,
                    "repetition": rep,
                    "label": spec.get("label"),
                }
            )

    manifest = {
        "schema_version": "0.1.0",
        "exp_id": exp_id,
        "config": config,
        "environment": capture_environment_metadata(cfg_files),
        "planned_runs": planned_runs,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return exp_dir


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True, help="Path to experiment JSON config.")
    parser.add_argument("--base-dir", type=Path, default=Path("experiments"), help="Base directory for experiments.")
    parser.add_argument(
        "--approved-policy",
        type=Path,
        default=Path("configs/approved_destinations.json"),
        help="Optional approved destinations policy JSON.",
    )
    parser.add_argument("--force-new", action="store_true", help="Overwrite an existing frozen manifest.json.")
    args = parser.parse_args()
    exp_dir = init_experiment_dir(
        config_path=args.config,
        base_dir=args.base_dir,
        approved_policy_path=args.approved_policy if args.approved_policy.is_file() else None,
        force_new=args.force_new,
    )
    print(json.dumps({"experiment_dir": str(exp_dir), "manifest": str(exp_dir / "manifest.json")}, indent=2))


if __name__ == "__main__":
    main()
