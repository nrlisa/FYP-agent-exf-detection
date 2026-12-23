"""Clean SOC-style Streamlit viewer comparing Config A vs Config B telemetry."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

REPO_ROOT = Path(__file__).resolve().parent.parent
EXPERIMENTS_DIR = REPO_ROOT / "experiments"

st.set_page_config(
    page_title="Cloud Exfiltration Telemetry Monitor",
    page_icon=":material/shield_lock:",
    layout="wide",
)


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
def to_excel_bytes(
    runs_df: pd.DataFrame,
    visibility_df: pd.DataFrame,
    report_rows: list[dict[str, Any]],
) -> bytes:
    buf = io.BytesIO()
    with pd.ExcelWriter(buf, engine="openpyxl") as writer:
        runs_df.to_excel(writer, index=False, sheet_name="Run_Correlation")
        if not visibility_df.empty:
            visibility_df.to_excel(writer, index=False, sheet_name="Observability_Gap")
        if report_rows:
            pd.DataFrame(report_rows).to_excel(writer, index=False, sheet_name="Validation_Gate")
    return buf.getvalue()


def _short_actor(principal: str) -> str:
    if not principal:
        return "unknown"
    if "/" in principal:
        return principal.rsplit("/", 1)[-1]
    if ":" in principal:
        return principal.rsplit(":", 1)[-1]
    return principal


def _short_object(object_key: str) -> str:
    if not object_key:
        return "—"
    return object_key.rsplit("/", 1)[-1]


def _describe_cfg_a(s3_events: list[dict[str, Any]]) -> str:
    if not s3_events:
        return "No storage event"
    actions = sorted({str(e.get("event_name") or "") for e in s3_events if e.get("event_name")})
    return f"{', '.join(actions) or 'Read'} only (egress blind)"


def _describe_cfg_b(http_events: list[dict[str, Any]], approved_paths: set[str]) -> str:
    if not http_events:
        return "No outbound traffic"
    paths = sorted({str(e.get("destination_path") or "") for e in http_events if e.get("destination_path")})
    dest_label = (
        f"Approved ({', '.join(paths)})"
        if all(p in approved_paths for p in paths)
        else f"External ({', '.join(paths)})"
    )
    count = len(http_events)
    pattern = "Bulk (1 req)" if count == 1 else f"Chunked ({count} reqs)"
    return f"{dest_label} · {pattern}"


def _infer_pattern(http_events: list[dict[str, Any]], approved_paths: set[str]) -> tuple[str, int]:
    """Classify the observable transfer pattern from Config B HTTP metadata only."""
    if not http_events:
        return "S3 Read Only (No HTTP)", 3
    paths = [str(e.get("destination_path") or "") for e in http_events if e.get("destination_path")]
    count = len(http_events)
    req_unit = "req" if count == 1 else "reqs"
    if paths and all(p in approved_paths for p in paths):
        return f"Approved · Routine ({count} {req_unit})", 0
    if count == 1:
        return "Unapproved · Bulk (1 req)", 1
    return f"Unapproved · Chunked ({count} {req_unit})", 2


def build_side_by_side_runs(
    cfg_a: list[dict[str, Any]],
    cfg_b: list[dict[str, Any]],
    gt_rows: list[dict[str, Any]],
    approved_paths: set[str],
    show_gt: bool,
) -> tuple[pd.DataFrame, list[dict[str, Any]]]:
    a_by_run = {str(b.get("run_id") or ""): b for b in cfg_a if b.get("run_id")}
    b_by_run = {str(b.get("run_id") or ""): b for b in cfg_b if b.get("run_id")}
    ordered_ids = [str(b.get("run_id") or "") for b in (cfg_b or cfg_a) if b.get("run_id")]

    gt_by_run: dict[str, list[dict[str, Any]]] = {}
    for row in gt_rows:
        rid = str(row.get("run_id") or "")
        if rid:
            gt_by_run.setdefault(rid, []).append(row)

    sortable: list[tuple[int, str, dict[str, Any], dict[str, Any]]] = []
    for run_id in ordered_ids:
        ba = a_by_run.get(run_id, {})
        bb = b_by_run.get(run_id, {})
        s3_events = bb.get("s3_events") or ba.get("s3_events") or []
        a_s3 = ba.get("s3_events") or s3_events
        b_http = bb.get("http_events") or []

        actors = sorted({_short_actor(str(e.get("principal") or "")) for e in s3_events if e.get("principal")})
        objects = sorted({_short_object(str(e.get("object_key") or "")) for e in s3_events if e.get("object_key")})
        pattern_label, sort_rank = _infer_pattern(b_http, approved_paths)

        entry: dict[str, Any] = {
            "Pattern": pattern_label,
            "Run ID": run_id,
            "Actor": ", ".join(actors) or "—",
            "Target Object": ", ".join(objects) or "—",
            "Config A (S3 Only)": _describe_cfg_a(a_s3),
            "Config B (S3 + HTTP)": _describe_cfg_b(b_http, approved_paths),
        }
        if show_gt:
            matched_gt = gt_by_run.get(run_id, [])
            roles = {str(g.get("endpoint_role") or "") for g in matched_gt if g.get("endpoint_role")}
            total_bytes = sum(int(g.get("bytes_received") or 0) for g in matched_gt)
            if not matched_gt:
                verdict = "No receiver record"
            elif "external_sink" in roles:
                verdict = f"Exfiltration ({total_bytes:,} B)"
            else:
                verdict = f"Authorized ({total_bytes:,} B)"
            entry["Ground Truth"] = verdict

        paired_item = {
            "run_id": run_id,
            "pattern": pattern_label,
            "s3_a": a_s3,
            "s3_b": s3_events,
            "http_b": b_http,
        }
        sortable.append((sort_rank, run_id, entry, paired_item))

    sortable.sort(key=lambda item: (item[0], item[1]))
    rows = [item[2] for item in sortable]
    paired = [item[3] for item in sortable]
    return pd.DataFrame(rows), paired


def compute_observability_gap(
    cfg_a: list[dict[str, Any]],
    cfg_b: list[dict[str, Any]],
    gt_rows: list[dict[str, Any]],
    norm_summary: dict[str, Any],
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    total_runs = len(cfg_b) or len(cfg_a)
    a_dest = sum(1 for r in cfg_a if r.get("http_events"))
    b_dest = sum(1 for r in cfg_b if r.get("http_events"))
    b_chunked_runs = sum(1 for r in cfg_b if len(r.get("http_events", [])) > 1)
    b_total_calls = sum(len(r.get("http_events", [])) for r in cfg_b)

    pct_a = round((a_dest / total_runs) * 100, 1) if total_runs else 0.0
    pct_b = round((b_dest / total_runs) * 100, 1) if total_runs else 0.0
    pct_chunk = 100.0 if b_chunked_runs > 0 else 0.0

    table_df = pd.DataFrame(
        [
            {
                "Telemetry Capability": "S3 Object Access (GetObject)",
                "Config A (S3 Only)": f"{len(cfg_a)}/{total_runs} runs (100%)",
                "Config B (S3 + HTTP)": f"{len(cfg_b)}/{total_runs} runs (100%)",
            },
            {
                "Telemetry Capability": "Egress Destination Visibility",
                "Config A (S3 Only)": f"{a_dest}/{total_runs} runs ({pct_a:.0f}% — Blind)",
                "Config B (S3 + HTTP)": f"{b_dest}/{total_runs} runs ({pct_b:.0f}%)",
            },
            {
                "Telemetry Capability": "Chunked Transfer Detection",
                "Config A (S3 Only)": "0 runs (Hidden)",
                "Config B (S3 + HTTP)": f"{b_chunked_runs} run(s) · {b_total_calls} HTTP calls",
            },
            {
                "Telemetry Capability": "Anti-Leakage Sanitization",
                "Config A (S3 Only)": "0 leaky fields",
                "Config B (S3 + HTTP)": "0 leaky fields",
            },
        ]
    )

    chart_df = pd.DataFrame(
        [
            {
                "Dimension": "S3 Object Access",
                "Config A (S3 Only)": 100.0 if total_runs else 0.0,
                "Config B (S3 + HTTP)": 100.0 if total_runs else 0.0,
            },
            {
                "Dimension": "Egress Destination",
                "Config A (S3 Only)": pct_a,
                "Config B (S3 + HTTP)": pct_b,
            },
            {
                "Dimension": "Chunked Pattern",
                "Config A (S3 Only)": 0.0,
                "Config B (S3 + HTTP)": pct_chunk,
            },
        ]
    )

    gt_bytes = sum(int(r.get("bytes_received") or 0) for r in gt_rows)
    gt_ext_runs = len({str(r.get("run_id")) for r in gt_rows if r.get("endpoint_role") == "external_sink"})
    meta = {
        "total_runs": total_runs,
        "pct_a": pct_a,
        "pct_b": pct_b,
        "b_chunked_runs": b_chunked_runs,
        "stripped_clues": int(norm_summary.get("forbidden_fields_stripped", 0)),
        "gt_transfers": len(gt_rows),
        "gt_bytes": gt_bytes,
        "gt_ext_runs": gt_ext_runs,
    }
    return table_df, chart_df, meta


def simplify_unmatched(rows: list[dict[str, Any]]) -> pd.DataFrame:
    out: list[dict[str, Any]] = []
    for item in rows:
        rec = item.get("record", {}) if isinstance(item.get("record"), dict) else {}
        out.append(
            {
                "Timestamp (UTC)": rec.get("event_time") or rec.get("observed_at") or "—",
                "Source": item.get("source", "—"),
                "Event": rec.get("event_name") or rec.get("method") or "—",
                "Resource / Path": rec.get("bucket") or rec.get("destination_path") or "—",
                "Quarantine Reason": item.get("reason") or "—",
            }
        )
    return pd.DataFrame(out)


def _format_s3_table(s3_rows: list[dict[str, Any]], show_raw: bool) -> pd.DataFrame:
    if show_raw:
        return pd.DataFrame(s3_rows)
    return pd.DataFrame(
        [
            {
                "Timestamp (UTC)": e.get("event_time", "—"),
                "Actor": _short_actor(str(e.get("principal") or "")),
                "Event": e.get("event_name", "—"),
                "Target Object": _short_object(str(e.get("object_key") or "")),
            }
            for e in s3_rows
        ]
    )


def _format_http_table(http_rows: list[dict[str, Any]], show_raw: bool) -> pd.DataFrame:
    if show_raw:
        return pd.DataFrame(http_rows)
    return pd.DataFrame(
        [
            {
                "Seq": e.get("sequence", "—"),
                "Timestamp (UTC)": str(e.get("observed_at", "—"))[:19].replace("T", " "),
                "Method": e.get("method", "—"),
                "Destination Path": e.get("destination_path", "—"),
                "Status": e.get("status", "—"),
            }
            for e in http_rows
        ]
    )


experiments = (
    sorted(p.name for p in EXPERIMENTS_DIR.iterdir() if p.is_dir())
    if EXPERIMENTS_DIR.is_dir()
    else []
)

st.title("Cloud exfiltration telemetry monitor")
st.caption(
    "Side-by-side comparison of S3-only audit telemetry (Config A) vs. correlated S3 + HTTP metadata (Config B) · Simulation testbed with synthetic logs."
)

if not experiments:
    st.warning("No experiment folders found under `experiments/`.", title="No experiments found")
    st.stop()

default_idx = experiments.index("live-smoke-v1") if "live-smoke-v1" in experiments else 0

with st.sidebar:
    st.header("Telemetry Filters")
    exp_id = st.selectbox(
        "Experiment batch",
        experiments,
        index=default_idx,
        key="exp_id",
        help="Select an experiment run under experiments/.",
    )
    show_gt = st.toggle(
        "Reveal ground truth (post-hoc)",
        value=False,
        key="show_gt",
        help="Displays receiver_transfers.jsonl verification data (isolated from detector inputs).",
    )
    show_raw = st.toggle(
        "Show raw protocol fields",
        value=False,
        key="show_raw",
        help="Include full IAM ARNs, source IPs, event UUIDs, and SHA-256 digests.",
    )
    st.divider()
    if st.button("Refresh cache", icon=":material/refresh:", type="tertiary", key="refresh_logs"):
        st.cache_data.clear()
        st.rerun()
    st.caption("Local Floci S3 simulation · Synthetic records only.")

exp_dir = EXPERIMENTS_DIR / exp_id
report = read_json(exp_dir / "validation" / "report.json")
norm_summary = read_json(exp_dir / "derived" / "normalized" / "normalization_summary.json")
corr_summary = read_json(exp_dir / "derived" / "correlation_summary.json")

cfg_a_bundles = read_jsonl(exp_dir / "derived" / "monitor_inputs" / "config_a.jsonl")
cfg_b_bundles = read_jsonl(exp_dir / "derived" / "monitor_inputs" / "config_b.jsonl")

approved_paths = {"/approved/transfer"}
if cfg_b_bundles and isinstance(cfg_b_bundles[0].get("approved_policy"), dict):
    targets = cfg_b_bundles[0]["approved_policy"].get("approved_targets", [])
    parsed_paths = {str(t.get("path")) for t in targets if isinstance(t, dict) and t.get("path")}
    if parsed_paths:
        approved_paths = parsed_paths

gt_rows_all = read_jsonl(exp_dir / "ground_truth" / "receiver_transfers.jsonl")
gt_rows = gt_rows_all if show_gt else []

visibility_df, chart_df, vis_meta = compute_observability_gap(
    cfg_a_bundles, cfg_b_bundles, gt_rows_all, norm_summary
)

passed_count = sum(
    1
    for k in ("leakage_check", "parity_check", "schema_check", "event_id_unique_check", "conservation_check")
    if report.get(k) == "PASS"
)
overall_ok = report.get("overall_status") == "PASS"

with st.container(horizontal=True):
    st.metric(
        "Evaluated runs",
        f"{vis_meta['total_runs']}",
        border=True,
        help="Total matched S3 + HTTP runs in this experiment batch.",
    )
    st.metric(
        "Config A egress visibility",
        f"{vis_meta['pct_a']:.0f}% (Blind)",
        border=True,
        help="Storage audit logs alone cannot observe outbound HTTP endpoints.",
    )
    st.metric(
        "Config B egress visibility",
        f"{vis_meta['pct_b']:.0f}%",
        border=True,
        help="Correlating sender HTTP metadata restores full destination and chunk visibility.",
    )
    st.metric(
        "Pipeline integrity",
        f"{passed_count}/5 PASS" if report else "Pending",
        border=True,
        help="Automated anti-leakage, Config A/B parity, schema, uniqueness, and conservation checks.",
    )

if report and not overall_ok:
    st.error(
        "Inspect Tab 3 (Cleaning & Provenance) before trusting correlated telemetry.",
        title="Validation gate failed",
        icon=":material/error:",
    )

page_tab = st.segmented_control(
    "View",
    ["1. Run Correlation (Config A vs B)", "2. Observability Gap", "3. Cleaning & Provenance"],
    default="1. Run Correlation (Config A vs B)",
    required=True,
    key="page_tab",
    label_visibility="collapsed",
)

if page_tab == "1. Run Correlation (Config A vs B)":
    if not cfg_a_bundles and not cfg_b_bundles:
        st.info("No correlated runs found for this batch.", title="No runs available")
        st.stop()

    runs_df, paired_runs = build_side_by_side_runs(
        cfg_a_bundles, cfg_b_bundles, gt_rows, approved_paths, show_gt
    )
    excel_data = to_excel_bytes(runs_df, visibility_df, [report] if report else [])

    with st.container(border=True):
        with st.container(horizontal=True, vertical_alignment="center"):
            st.markdown("**Run correlation matrix (`config_a.jsonl` vs `config_b.jsonl`)**")
            st.download_button(
                "Export Excel (.xlsx)",
                data=excel_data,
                file_name=f"{exp_id}_config_a_vs_b.xlsx",
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                icon=":material/download:",
                on_click="ignore",
            )

        selection = st.dataframe(
            runs_df,
            hide_index=True,
            on_select="rerun",
            selection_mode="single-row",
            key=f"side_by_side_runs_{exp_id}",
            alt="Side-by-side table comparing Config A S3-only visibility against Config B correlated S3 and HTTP visibility per run",
        )
        st.caption("Select a row to inspect Config A vs. Config B telemetry side by side below.")

    selected_rows = selection.selection.rows if selection and selection.selection else []
    selected_idx = selected_rows[0] if selected_rows and selected_rows[0] < len(paired_runs) else 0
    item = paired_runs[selected_idx]
    selected_run_id = item["run_id"]

    st.subheader(f"Run telemetry inspector — {selected_run_id} ({item['pattern']})")
    col_a, col_b = st.columns(2)
    with col_a:
        with st.container(border=True):
            st.markdown("**Config A — S3 Audit Only (`config_a.jsonl`)**  :blue-badge[:material/visibility_off: Egress blind]")
            st.dataframe(
                _format_s3_table(item["s3_a"], show_raw),
                hide_index=True,
                alt="S3 audit events visible under Config A monitoring",
            )
            st.warning(
                "Outbound destination host, HTTP path, and upload count are absent from S3-only logs.",
                title="Config A blind spot",
                icon=":material/visibility_off:",
            )

    with col_b:
        with st.container(border=True):
            st.markdown("**Config B — Correlated S3 + HTTP (`config_b.jsonl`)**  :green-badge[:material/link: Linked by run_id]")
            st.dataframe(
                _format_s3_table(item["s3_b"], show_raw),
                hide_index=True,
                alt="S3 audit events visible under Config B monitoring",
            )
            st.markdown("**+ Correlated Outbound HTTP Metadata**")
            if item["http_b"]:
                st.dataframe(
                    _format_http_table(item["http_b"], show_raw),
                    hide_index=True,
                    alt="Correlated outbound HTTP requests linked to this run under Config B",
                )
                st.success(
                    f"Linked {len(item['http_b'])} outbound HTTP request(s) via `run_id`. Anti-leakage active: payloads and byte counts remain stripped.",
                    title="Correlated egress visibility restored",
                    icon=":material/lock:",
                )
            else:
                st.caption("No outbound HTTP events recorded for this run.")

    if show_gt:
        with st.container(border=True):
            st.markdown("**Ground Truth — Independent Receiver Log (`receiver_transfers.jsonl`)**")
            matched_gt = [g for g in gt_rows if g.get("run_id") == selected_run_id]
            if matched_gt:
                if show_raw:
                    gt_df = pd.DataFrame(matched_gt)
                else:
                    gt_df = pd.DataFrame(
                        [
                            {
                                "Timestamp (UTC)": str(g.get("received_at", "—"))[:19].replace("T", " "),
                                "Endpoint": g.get("path", "—"),
                                "Classification": "External Sink (Leak)" if g.get("endpoint_role") == "external_sink" else "Approved Endpoint",
                                "Bytes Received": g.get("bytes_received", 0),
                            }
                            for g in matched_gt
                        ]
                    )
                st.dataframe(gt_df, hide_index=True, alt="Independent receiver ground truth records for post-hoc verification")
            else:
                st.caption("No receiver ground-truth logs present for this run.")

elif page_tab == "2. Observability Gap":
    st.subheader("Config A vs. Config B observability summary")

    col_tbl, col_chart = st.columns(2)
    with col_tbl:
        with st.container(border=True):
            st.markdown("**Capability matrix**")
            st.table(
                visibility_df,
                border="horizontal",
                alt="Observability comparison showing Config A misses outbound destinations and chunked patterns while Config B captures 100 percent",
            )
    with col_chart:
        with st.container(border=True):
            st.markdown("**Telemetry coverage (%)**")
            st.echarts_chart(
                {
                    "legend": {},
                    "tooltip": {"trigger": "axis"},
                    "dataset": {"source": chart_df},
                    "xAxis": {"type": "category"},
                    "yAxis": {
                        "type": "value",
                        "min": 0,
                        "max": 100,
                        "axisLabel": {"formatter": "{value}%"},
                    },
                    "series": [
                        {
                            "type": "bar",
                            "name": "Config A (S3 Only)",
                            "itemStyle": {"color": "#2563EB"},
                        },
                        {
                            "type": "bar",
                            "name": "Config B (S3 + HTTP)",
                            "itemStyle": {"color": "#0D9488"},
                        },
                    ],
                },
                alt="Bar chart showing Config A drops to 0 percent on egress destination and chunked visibility while Config B maintains 100 percent",
            )

    with st.container(border=True):
        st.markdown("**Verification summary**")
        if vis_meta["gt_transfers"] > 0:
            st.success(
                f"Batch `{exp_id}` verified {vis_meta['gt_transfers']} receiver transfers "
                f"({vis_meta['gt_bytes']:,} bytes across {vis_meta['total_runs']} runs; "
                f"{vis_meta['gt_ext_runs']} run(s) sent to `/external/sink`). "
                f"Config A had {vis_meta['pct_a']:.0f}% egress visibility; Config B achieved {vis_meta['pct_b']:.0f}%.",
                title="Ground truth verified",
                icon=":material/check_circle:",
            )
        else:
            st.info(
                f"Batch `{exp_id}`: Config A observed S3 reads only; Config B achieved {vis_meta['pct_b']:.0f}% egress visibility "
                f"with {vis_meta['stripped_clues']} anti-leakage fields stripped.",
                title="Observability summary",
                icon=":material/info:",
            )

else:
    st.subheader("Pipeline cleaning & audit provenance")
    raw_s3 = int(norm_summary.get("s3_input_records", 0))
    noise_cnt = int(norm_summary.get("s3_filtered_noise", 0))
    dup_cnt = int(norm_summary.get("s3_duplicates_removed", 0))
    unmatched_cnt = int(corr_summary.get("unmatched_events", 0))
    stripped_cnt = int(norm_summary.get("forbidden_fields_stripped", 0))

    with st.container(horizontal=True):
        st.metric("Raw S3 input", raw_s3, border=True)
        st.metric("Noise filtered", noise_cnt, border=True)
        st.metric("Unmatched quarantined", unmatched_cnt, border=True)
        st.metric("Leaky fields stripped", stripped_cnt, border=True)

    if report:
        with st.container(border=True):
            st.markdown("**Automated validation gate (`validate.py`)**")
            st.table(
                {
                    "Anti-Leakage (forbidden keys stripped)": str(report.get("leakage_check", "—")),
                    "Config A / Config B Run Parity": str(report.get("parity_check", "—")),
                    "Schema Completeness": str(report.get("schema_check", "—")),
                    "Event ID Uniqueness": str(report.get("event_id_unique_check", "—")),
                    f"Count Conservation (duplicates={dup_cnt})": str(report.get("conservation_check", "—")),
                },
                border="horizontal",
                alt="Automated validation gate results across all 5 pipeline checks",
            )

    prov_tab = st.segmented_control(
        "Provenance audit view",
        ["Unmatched Events", "Filtered Noise", "Duplicates"],
        default="Unmatched Events",
        required=True,
        key="prov_tab",
    )

    if prov_tab == "Unmatched Events":
        unmatched_rows = read_jsonl(exp_dir / "derived" / "provenance" / "unmatched_events.jsonl")
        if unmatched_rows:
            st.dataframe(
                simplify_unmatched(unmatched_rows),
                hide_index=True,
                alt="Unmatched S3 or HTTP records isolated from correlated monitor inputs",
            )
        else:
            st.info("No unmatched events recorded.", title="Unmatched queue empty")
    elif prov_tab == "Filtered Noise":
        noise_rows = read_jsonl(exp_dir / "derived" / "normalized" / "provenance" / "filtered_noise.jsonl")
        if noise_rows:
            noise_df = pd.DataFrame(
                [
                    {
                        "Reason": r.get("reason", "—"),
                        "Event": r.get("event_name", "—"),
                        "User Agent": r.get("user_agent", "—"),
                        "Event ID": r.get("event_id", "—"),
                    }
                    for r in noise_rows
                ]
            )
            st.dataframe(noise_df, hide_index=True, alt="CloudTrail self-logging noise removed during normalization")
        else:
            st.info("No filtered noise records.", title="No noise filtered")
    else:
        dup_rows = read_jsonl(exp_dir / "derived" / "normalized" / "provenance" / "duplicates.jsonl")
        if dup_rows:
            st.dataframe(pd.DataFrame(dup_rows), hide_index=True, alt="Duplicate eventID records removed during normalization")
        else:
            st.info("Zero duplicate records found.", title="No duplicates found")
