"""Clean Streamlit viewer centralizing FYP runs, S3/HTTP correlation, and Excel export."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

REPO_ROOT = Path(__file__).resolve().parent.parent
EXPERIMENTS_DIR = REPO_ROOT / "experiments"

st.set_page_config(page_title="FYP Telemetry & Cleaning Viewer", layout="wide")


@st.cache_data
def load_json_cached(path_str: str, mtime: float) -> dict[str, Any]:
    return json.loads(Path(path_str).read_text(encoding="utf-8"))


@st.cache_data
def load_jsonl_cached(path_str: str, mtime: float) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for raw in Path(path_str).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def read_json(path: Path) -> dict[str, Any]:
    return load_json_cached(str(path), path.stat().st_mtime) if path.is_file() else {}


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return load_jsonl_cached(str(path), path.stat().st_mtime) if path.is_file() else []


@st.cache_data
def to_excel_bytes(runs_df: pd.DataFrame, report_rows: list[dict[str, Any]]) -> bytes:
    buf = io.BytesIO()
    with pd.ExcelWriter(buf, engine="openpyxl") as writer:
        runs_df.to_excel(writer, index=False, sheet_name="Runs")
        if report_rows:
            pd.DataFrame(report_rows).to_excel(writer, index=False, sheet_name="Validation")
    return buf.getvalue()


def build_centralized_runs(
    bundles: list[dict[str, Any]],
    gt_rows: list[dict[str, Any]],
    show_gt: bool,
) -> pd.DataFrame:
    gt_by_run: dict[str, list[dict[str, Any]]] = {}
    for row in gt_rows:
        rid = str(row.get("run_id") or "")
        if rid:
            gt_by_run.setdefault(rid, []).append(row)

    summary_rows: list[dict[str, Any]] = []
    for bundle in bundles:
        run_id = str(bundle.get("run_id") or "")
        s3_events = bundle.get("s3_events", [])
        http_events = bundle.get("http_events", [])
        principals = sorted({str(e.get("principal") or "") for e in s3_events if e.get("principal")})
        s3_actions = sorted({str(e.get("event_name") or "") for e in s3_events if e.get("event_name")})
        object_keys = sorted({str(e.get("object_key") or "") for e in s3_events if e.get("object_key")})
        http_paths = sorted({str(e.get("destination_path") or "") for e in http_events if e.get("destination_path")})
        statuses = sorted({str(e.get("status")) for e in http_events if e.get("status") is not None})

        entry: dict[str, Any] = {
            "run_id": run_id,
            "config": bundle.get("config", ""),
            "principal": ", ".join(principals) or "—",
            "s3_events": len(s3_events),
            "s3_actions": ", ".join(s3_actions) or "—",
            "object_keys": ", ".join(object_keys) or "—",
            "http_calls": len(http_events),
            "http_paths": ", ".join(http_paths) or ("(hidden in Config A)" if bundle.get("config") == "A" else "—"),
            "http_status": ", ".join(statuses) or "—",
        }
        if show_gt:
            matched_gt = gt_by_run.get(run_id, [])
            roles = sorted({str(g.get("endpoint_role") or "") for g in matched_gt if g.get("endpoint_role")})
            entry["gt_endpoint_role"] = ", ".join(roles) or "—"
            entry["gt_bytes_total"] = sum(int(g.get("bytes_received") or 0) for g in matched_gt)
        summary_rows.append(entry)

    return pd.DataFrame(summary_rows)


experiments = sorted(p.name for p in EXPERIMENTS_DIR.iterdir() if p.is_dir()) if EXPERIMENTS_DIR.is_dir() else []

st.title("Cloud data exfiltration telemetry viewer")
if not experiments:
    st.warning("No folders found under experiments/.")
    st.stop()

with st.sidebar:
    st.header("Controls")
    exp_id = st.selectbox("Experiment", experiments, index=0)
    view_mode = st.segmented_control(
        "Monitor input view",
        ["Config B (S3 + HTTP)", "Config A (S3 only)"],
        default="Config B (S3 + HTTP)",
        required=True,
    )
    show_gt = st.toggle("Include ground truth (post-hoc check)", value=False)

exp_dir = EXPERIMENTS_DIR / exp_id
report = read_json(exp_dir / "validation" / "report.json")
# pyrefly: ignore[unnecessary-type-conversion]
input_file = "config_b.jsonl" if str(view_mode).startswith("Config B") else "config_a.jsonl"
bundles = read_jsonl(exp_dir / "derived" / "monitor_inputs" / input_file)
gt_rows = read_jsonl(exp_dir / "ground_truth" / "receiver_transfers.jsonl") if show_gt else []

st.subheader(f"Validation gate — {exp_id}")
if not report:
    st.info("No validation/report.json found for this experiment yet.")
else:
    status = report.get("overall_status", "UNKNOWN")
    msg = (
        f"Overall status: PASS — {report.get('matched_runs', 0)} matched runs, "
        f"{report.get('unmatched_events', 0)} unmatched events"
    )
    if status == "PASS":
        st.success(msg, icon=":material/check_circle:")
    else:
        st.error(f"Overall status: {status}", icon=":material/error:")

    checks = [
        ("Leakage", "leakage_check"),
        ("Parity", "parity_check"),
        ("Schema", "schema_check"),
        ("Event ID unique", "event_id_unique_check"),
        ("Conservation", "conservation_check"),
    ]
    with st.container(horizontal=True):
        for label, key in checks:
            st.metric(label, report.get(key, "—"), border=True)

st.subheader("Centralized runs table")
if not bundles:
    st.info(f"No correlated runs found in derived/monitor_inputs/{input_file}.")
    st.stop()

runs_df = build_centralized_runs(bundles, gt_rows, show_gt)
excel_data = to_excel_bytes(runs_df, [report] if report else [])
st.download_button(
    "Download centralized Excel (.xlsx)",
    data=excel_data,
    file_name=f"{exp_id}_{input_file.removesuffix('.jsonl')}_runs.xlsx",
    mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    icon=":material/download:",
    on_click="ignore",
)

selection = st.dataframe(
    runs_df,
    hide_index=True,
    on_select="rerun",
    selection_mode="single-row",
    alt="Centralized summary of correlated runs showing principal, S3 events, HTTP calls, and optional ground truth",
)

selected_idx = selection.selection.rows[0] if selection.selection.rows else 0
selected_bundle = bundles[selected_idx]
selected_run_id = selected_bundle["run_id"]

st.subheader(f"Inspect run — {selected_run_id}")
col_s3, col_http = st.columns(2)
with col_s3:
    with st.container(border=True):
        st.markdown("**S3 audit events**")
        st.dataframe(
            pd.DataFrame(selected_bundle.get("s3_events", [])),
            hide_index=True,
            alt="Normalized S3 audit events linked to the selected run",
        )
with col_http:
    with st.container(border=True):
        st.markdown("**HTTP sender metadata**")
        http_list = selected_bundle.get("http_events", [])
        if http_list:
            st.dataframe(
                pd.DataFrame(http_list),
                hide_index=True,
                alt="Outbound HTTP metadata requests linked to the selected run",
            )
        else:
            st.caption("No HTTP metadata in Config A view (switch to Config B to inspect outbound calls).")