from __future__ import annotations

from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import plotly.graph_objects as go
import streamlit as st


st.set_page_config(
    page_title="ClearSight IDS",
    page_icon=":material/radar:",
    layout="wide",
)


NAVY = "#08111F"
PANEL = "#101C2C"
PANEL_2 = "#14243A"
BORDER = "#23344B"
TEXT = "#E6EEF7"
MUTED = "#8FA4BD"
CYAN = "#27C6D9"
BLUE = "#4F8FF7"
GREEN = "#32D296"
RED = "#FF5D73"
AMBER = "#F4B860"


st.html(
    f"""
    <style>
      :root {{
        --navy: {NAVY};
        --panel: {PANEL};
        --panel2: {PANEL_2};
        --border: {BORDER};
        --text: {TEXT};
        --muted: {MUTED};
        --cyan: {CYAN};
      }}
      .stApp {{
        background:
          radial-gradient(circle at 82% -10%, rgba(79,143,247,.10), transparent 24rem),
          linear-gradient(180deg, #091321 0%, {NAVY} 100%);
        color: {TEXT};
      }}
      .block-container {{
        max-width: 1480px;
        padding-top: 1.35rem;
        padding-bottom: 2rem;
      }}
      [data-testid="stSidebar"] {{
        background: rgba(10, 20, 34, .96);
        border-right: 1px solid {BORDER};
      }}
      [data-testid="stSidebar"] .block-container {{
        padding: 1.15rem 1rem 1.5rem;
      }}
      [data-testid="stMetric"] {{
        background: linear-gradient(145deg, rgba(20,36,58,.94), rgba(14,27,44,.94));
        border: 1px solid {BORDER};
        border-radius: 12px;
        padding: 0.82rem 0.95rem;
        min-height: 108px;
        box-shadow: 0 8px 24px rgba(0,0,0,.12);
      }}
      [data-testid="stMetricLabel"] {{
        color: {MUTED};
        font-size: .72rem;
        font-weight: 700;
        letter-spacing: .06em;
        text-transform: uppercase;
      }}
      [data-testid="stMetricValue"] {{
        color: {TEXT};
        font-size: 1.48rem;
        font-weight: 740;
      }}
      [data-testid="stMetricDelta"] {{
        font-size: .76rem;
      }}
      [data-testid="stDataFrame"], [data-testid="stTable"] {{
        border: 1px solid {BORDER};
        border-radius: 10px;
        overflow: hidden;
      }}
      .stPlotlyChart {{
        border: 1px solid {BORDER};
        border-radius: 12px;
        background: rgba(16,28,44,.72);
        padding: .25rem;
      }}
      .stTextInput input, .stSelectbox div[data-baseweb="select"] {{
        background: {PANEL_2};
      }}
      h1, h2, h3 {{
        color: {TEXT};
        letter-spacing: -.02em;
      }}
      h1 {{ font-size: 1.75rem; margin-bottom: .15rem; }}
      h2 {{ font-size: 1.18rem; margin-bottom: .6rem; }}
      h3 {{ font-size: .95rem; margin-bottom: .45rem; }}
      hr {{ border-color: {BORDER}; }}
      .st-key-page_nav [role="radiogroup"] {{
        gap: .28rem;
      }}
      .st-key-page_nav label {{
        border: 1px solid transparent;
        border-radius: 8px;
        padding: .42rem .58rem;
        margin: 0;
        transition: .16s ease;
        color: {MUTED};
      }}
      .st-key-page_nav label:hover {{
        background: rgba(79,143,247,.08);
        border-color: rgba(79,143,247,.18);
        color: {TEXT};
      }}
      .st-key-page_nav label:has(input:checked) {{
        background: linear-gradient(90deg, rgba(79,143,247,.18), rgba(39,198,217,.08));
        border-color: rgba(79,143,247,.38);
        color: {TEXT};
      }}
      .clear-card {{
        background: linear-gradient(145deg, rgba(20,36,58,.96), rgba(14,27,44,.96));
        border: 1px solid {BORDER};
        border-radius: 12px;
        padding: 1rem;
        box-shadow: 0 10px 26px rgba(0,0,0,.12);
      }}
      .clear-card-title {{
        color: {MUTED};
        font-size: .7rem;
        font-weight: 800;
        letter-spacing: .08em;
        text-transform: uppercase;
        margin-bottom: .6rem;
      }}
      .clear-status {{
        display: flex;
        align-items: center;
        gap: .5rem;
        color: {TEXT};
        font-size: .78rem;
        font-weight: 650;
      }}
      .status-dot {{
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background: {GREEN};
        box-shadow: 0 0 10px rgba(50,210,150,.75);
      }}
    </style>
    """
)


@st.cache_data
def load_demo_data() -> pd.DataFrame:
    rng = np.random.default_rng(2026)
    row_count = 360
    protocols = np.array(["TCP", "UDP", "ICMP", "HTTP", "HTTPS"])
    labels = np.where(rng.random(row_count) < 0.18, "Suspicious", "Normal")
    start = datetime(2026, 11, 28, 8, 0)
    timestamps = [start + timedelta(minutes=int(i * 1.7)) for i in range(row_count)]

    packets = rng.integers(8, 5200, size=row_count)
    bytes_sent = rng.integers(512, 12_500_000, size=row_count)
    packets[labels == "Suspicious"] *= rng.integers(2, 8, size=int((labels == "Suspicious").sum()))

    return pd.DataFrame(
        {
            "Timestamp": [value.isoformat(sep=" ") for value in timestamps],
            "Source": [f"10.0.{rng.integers(0, 8)}.{rng.integers(2, 254)}" for _ in range(row_count)],
            "Destination": [f"192.168.{rng.integers(0, 8)}.{rng.integers(2, 254)}" for _ in range(row_count)],
            "Protocol": rng.choice(protocols, row_count),
            "Duration": np.round(rng.lognormal(mean=2.8, sigma=0.9, size=row_count), 3),
            "Packets": packets,
            "Bytes": bytes_sent,
            "Rate": np.round(rng.lognormal(mean=2.4, sigma=0.85, size=row_count), 3),
            "Traffic label": labels,
        }
    )


def read_uploaded_file(uploaded_file) -> pd.DataFrame:
    if uploaded_file is None:
        return load_demo_data()

    name = uploaded_file.name.lower()
    if name.endswith(".csv"):
        return pd.read_csv(uploaded_file)
    if name.endswith(".xlsx") or name.endswith(".xls"):
        return pd.read_excel(uploaded_file)
    raise ValueError("Unsupported file type. Upload a CSV or Excel file.")


def find_column(df: pd.DataFrame, candidates: tuple[str, ...]) -> str | None:
    normalized = {str(column).strip().lower(): str(column) for column in df.columns}
    for candidate in candidates:
        if candidate in normalized:
            return normalized[candidate]
    for column in df.columns:
        name = str(column).lower()
        if any(candidate in name for candidate in candidates):
            return str(column)
    return None


def format_display_value(value) -> str:
    if value is None or pd.isna(value):
        return "N/A"
    try:
        numeric = float(value)
        if not np.isfinite(numeric):
            return "N/A"
        if float(numeric).is_integer():
            return f"{numeric:,.0f}"
        return f"{numeric:,.3f}".rstrip("0").rstrip(".")
    except (TypeError, ValueError):
        text = str(value).strip()
        return text if text else "N/A"


def classify_suspicious(df: pd.DataFrame, label_col: str | None) -> tuple[pd.Series, str | None]:
    if label_col is None:
        return pd.Series(False, index=df.index), None

    values = df[label_col]
    text = values.astype("string").str.strip().str.lower()
    suspicious = text.isin(
        {
            "1",
            "true",
            "yes",
            "attack",
            "anomaly",
            "anomalous",
            "malicious",
            "suspicious",
            "intrusion",
        }
    )
    suspicious |= text.str.contains(r"attack|anomal|malicious|suspicious|intrusion", regex=True, na=False)
    return suspicious.fillna(False), label_col


def plot_layout(fig: go.Figure, height: int = 280, title: str | None = None) -> go.Figure:
    fig.update_layout(
        template="plotly_dark",
        height=height,
        title=title,
        title_font=dict(size=13, color=TEXT),
        paper_bgcolor="rgba(16,28,44,0)",
        plot_bgcolor="rgba(16,28,44,0)",
        font=dict(family="Inter, sans-serif", size=11, color=MUTED),
        margin=dict(l=38, r=18, t=42 if title else 18, b=34),
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.02,
            xanchor="right",
            x=1,
            font=dict(size=10),
        ),
        hoverlabel=dict(bgcolor=PANEL_2, bordercolor=BORDER, font=dict(color=TEXT)),
    )
    fig.update_xaxes(gridcolor="rgba(143,164,189,.10)", zeroline=False, linecolor=BORDER)
    fig.update_yaxes(gridcolor="rgba(143,164,189,.10)", zeroline=False, linecolor=BORDER)
    return fig


def card_metric(label: str, value: str, detail: str, accent: str = CYAN) -> None:
    st.metric(label=label, value=value, delta=detail, border=True)
    st.html(
        f"""
        <style>
          .st-key-card-placeholder {{ display: none; }}
        </style>
        """
    )


def placeholder_chart(title: str, message: str, height: int = 260) -> go.Figure:
    fig = go.Figure()
    fig.update_layout(
        title=title,
        height=height,
        template="plotly_dark",
        paper_bgcolor="rgba(16,28,44,0)",
        plot_bgcolor="rgba(16,28,44,0)",
        font=dict(family="Inter, sans-serif", size=11, color=MUTED),
        margin=dict(l=44, r=18, t=42, b=38),
        xaxis=dict(showgrid=True, gridcolor="rgba(143,164,189,.10)", linecolor=BORDER),
        yaxis=dict(showgrid=True, gridcolor="rgba(143,164,189,.10)", linecolor=BORDER),
        annotations=[
            dict(
                text=message,
                xref="paper",
                yref="paper",
                x=0.5,
                y=0.5,
                showarrow=False,
                font=dict(size=12, color=MUTED),
            )
        ],
    )
    return fig


st.sidebar.html(
    """
    <div style="padding:.15rem .15rem .8rem;">
      <div style="display:flex; align-items:center; gap:.72rem;">
        <div style="width:38px;height:38px;border-radius:10px;display:grid;place-items:center;
                    background:linear-gradient(145deg,#4F8FF7,#27C6D9);box-shadow:0 8px 20px rgba(79,143,247,.22);">
          <span style="font-family:sans-serif;font-size:20px;font-weight:800;color:white;">CS</span>
        </div>
        <div>
          <div style="font-size:.92rem;font-weight:800;letter-spacing:.02em;color:#E6EEF7;">ClearSight IDS</div>
          <div style="font-size:.66rem;color:#8FA4BD;letter-spacing:.05em;text-transform:uppercase;">Security operations</div>
        </div>
      </div>
    </div>
    """
)

uploaded_file = st.sidebar.file_uploader(
    "Upload traffic data",
    type=["csv", "xlsx", "xls"],
    help="CSV or Excel. No file is uploaded; demo traffic is used until a dataset is selected.",
)

try:
    df = read_uploaded_file(uploaded_file)
except (ValueError, pd.errors.ParserError) as error:
    st.sidebar.error(str(error))
    df = load_demo_data()
except Exception as error:
    st.sidebar.error(f"Unable to read dataset: {error}")
    df = load_demo_data()

if df.empty:
    st.error("The selected dataset is empty.")
    st.stop()

df = df.copy()
df.columns = [str(column) for column in df.columns]

source_col = find_column(df, ("source", "src_ip", "src"))
dest_col = find_column(df, ("destination", "dest", "dst_ip", "dst"))
protocol_col = find_column(df, ("protocol", "proto"))
label_col = find_column(df, ("traffic label", "label", "class", "category", "attack", "target"))
timestamp_col = find_column(df, ("timestamp", "time", "date", "datetime"))

nums = list(df.select_dtypes(include="number").columns)
cats = [column for column in df.columns if column not in nums]
suspicious, active_label_col = classify_suspicious(df, label_col)
normal = ~suspicious

st.sidebar.markdown('<div style="height:.35rem"></div>', unsafe_allow_html=True)
page = st.sidebar.radio(
    "Navigation",
    ["Overview", "Traffic Analysis", "Investigation", "Explainability", "Model Performance"],
    index=0,
    key="page_nav",
    label_visibility="collapsed",
)

st.sidebar.markdown('<div style="height:.65rem"></div>', unsafe_allow_html=True)
with st.sidebar.container(border=True):
    st.markdown(
        '<div class="clear-status"><span class="status-dot"></span>System ready</div>',
        unsafe_allow_html=True,
    )
    st.caption("Demo or uploaded dataset" if uploaded_file is None else "Uploaded dataset connected")
    st.caption(f"{len(df):,} records · {len(df.columns)} features")


# ---------- PAGE HEADER ----------
page_description = {
    "Overview": "Operational network security overview",
    "Traffic Analysis": "Dataset quality and traffic profiling",
    "Investigation": "Record-level network investigation",
    "Explainability": "Descriptive feature context and future attribution",
    "Model Performance": "Evaluation status and integration placeholders",
}
header_left, header_right = st.columns([4, 1.25], vertical_alignment="bottom")
with header_left:
    st.markdown(
        f"""
        <div style="margin-bottom:.55rem;">
          <div style="font-size:.68rem;font-weight:800;letter-spacing:.13em;color:{CYAN};text-transform:uppercase;">
            ClearSight IDS
          </div>
          <h1 style="margin:.12rem 0 0;">{page}</h1>
          <div style="color:{MUTED};font-size:.82rem;">{page_description[page]}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
with header_right:
    data_source = "DEMO DATA" if uploaded_file is None else "UPLOADED DATA"
    st.markdown(
        f"""
        <div style="text-align:right;padding-bottom:.55rem;">
          <span style="font-size:.68rem;color:{MUTED};">DATA SOURCE</span><br>
          <span style="font-size:.76rem;font-weight:800;color:{CYAN};letter-spacing:.08em;">{data_source}</span>
        </div>
        """,
        unsafe_allow_html=True,
    )


# ---------- OVERVIEW ----------
if page == "Overview":
    suspicious_count = int(suspicious.sum())
    normal_count = int(normal.sum())
    anomaly_rate = (100 * suspicious_count / len(df)) if len(df) else 0.0

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total traffic analysed", f"{len(df):,}", "Dataset records", border=True)
    c2.metric("Suspicious traffic", f"{suspicious_count:,}", "Dataset label match" if active_label_col else "No label available", border=True)
    c3.metric("Normal traffic", f"{normal_count:,}", "Dataset label match" if active_label_col else "No label available", border=True)
    c4.metric("Anomaly rate", f"{anomaly_rate:.1f}%", "From dataset labels", border=True)

    left, right = st.columns([1.65, 1], gap="medium")

    with left:
        st.markdown("### Traffic activity")
        if timestamp_col:
            activity = pd.to_datetime(df[timestamp_col], errors="coerce")
            activity_df = pd.DataFrame({"Timestamp": activity, "Suspicious": suspicious.values, "Normal": normal.values})
            activity_df = activity_df.dropna(subset=["Timestamp"])
            if not activity_df.empty:
                activity_df["Bucket"] = activity_df["Timestamp"].dt.floor("30min")
                activity_df = activity_df.groupby("Bucket")[["Suspicious", "Normal"]].sum().reset_index()
                fig = go.Figure()
                fig.add_trace(go.Scatter(
                    x=activity_df["Bucket"], y=activity_df["Normal"], mode="lines",
                    name="Normal", line=dict(color=GREEN, width=2),
                    fill="tozeroy", fillcolor="rgba(50,210,150,.08)",
                ))
                fig.add_trace(go.Scatter(
                    x=activity_df["Bucket"], y=activity_df["Suspicious"], mode="lines",
                    name="Suspicious", line=dict(color=RED, width=2),
                    fill="tozeroy", fillcolor="rgba(255,93,115,.07)",
                ))
                fig = plot_layout(fig, 260)
                st.plotly_chart(fig, alt="Traffic activity over time, grouped into 30-minute buckets")
            else:
                st.info("No valid timestamps are available for activity analysis.")
        else:
            activity_df = pd.DataFrame(
                {
                    "Record bucket": np.arange(len(df)) // max(1, len(df) // 20),
                    "Suspicious": suspicious.values,
                    "Normal": normal.values,
                }
            )
            activity_df = activity_df.groupby("Record bucket")[["Suspicious", "Normal"]].sum().reset_index()
            fig = go.Figure()
            fig.add_trace(go.Bar(
                x=activity_df["Record bucket"], y=activity_df["Normal"],
                name="Normal", marker_color=GREEN,
            ))
            fig.add_trace(go.Bar(
                x=activity_df["Record bucket"], y=activity_df["Suspicious"],
                name="Suspicious", marker_color=RED,
            ))
            fig.update_layout(barmode="stack")
            fig = plot_layout(fig, 260)
            st.plotly_chart(fig, alt="Traffic activity grouped by dataset record position")

    with right:
        st.markdown("### Classification")
        if active_label_col:
            counts = df[active_label_col].fillna("Missing").astype(str).value_counts()
            fig = go.Figure(go.Pie(
                labels=counts.index,
                values=counts.values,
                hole=.68,
                marker=dict(colors=[GREEN, RED, AMBER, BLUE, CYAN]),
                textinfo="percent",
                hovertemplate="%{label}: %{value}<extra></extra>",
            ))
            fig = plot_layout(fig, 260)
            fig.update_traces(textfont=dict(color=TEXT, size=10))
            st.plotly_chart(fig, alt="Traffic classification distribution from dataset labels")
        else:
            fig = go.Figure(go.Pie(
                labels=["Labels unavailable"],
                values=[1],
                hole=.68,
                marker=dict(colors=[BORDER]),
                textinfo="none",
            ))
            fig = plot_layout(fig, 260)
            fig.add_annotation(
                text="No label<br>column",
                x=.5, y=.5,
                showarrow=False,
                font=dict(size=12, color=MUTED),
            )
            st.plotly_chart(fig, alt="Traffic classification unavailable because no dataset label column was found")

    chart_left, chart_right = st.columns(2)
    with chart_left:
        st.markdown("### Protocol distribution")
        if protocol_col:
            protocol_counts = df[protocol_col].fillna("Missing").astype(str).value_counts().head(12)
            fig = go.Figure(go.Bar(
                x=protocol_counts.index,
                y=protocol_counts.values,
                marker=dict(
                    color=protocol_counts.values,
                    colorscale=[[0, "#2A557F"], [1, CYAN]],
                    showscale=False,
                ),
                hovertemplate="%{x}: %{y}<extra></extra>",
            ))
            fig = plot_layout(fig, 230)
            st.plotly_chart(fig, alt="Protocol distribution across the dataset")
        else:
            st.info("No protocol column detected.")

    with chart_right:
        st.markdown("### Dataset traffic status")
        status_counts = pd.Series({"Normal": normal_count, "Suspicious": suspicious_count})
        fig = go.Figure(go.Bar(
            x=status_counts.index,
            y=status_counts.values,
            marker=dict(color=[GREEN, RED]),
            text=status_counts.values,
            textposition="outside",
            hovertemplate="%{x}: %{y}<extra></extra>",
        ))
        fig = plot_layout(fig, 230)
        st.plotly_chart(fig, alt="Normal and suspicious traffic counts based on dataset labels")

    st.markdown("### Recent traffic records")
    recent = df.copy()
    if timestamp_col:
        parsed_times = pd.to_datetime(recent[timestamp_col], errors="coerce")
        recent = recent.assign(_parsed_time=parsed_times).sort_values("_parsed_time", ascending=False).drop(columns="_parsed_time")
    elif len(recent):
        recent = recent.iloc[::-1]

    preview_cols = [column for column in [timestamp_col, source_col, dest_col, protocol_col, label_col] if column]
    preview_cols = list(dict.fromkeys(preview_cols + nums[:3]))
    preview_cols = [column for column in preview_cols if column in recent.columns][:8]
    recent_preview = recent.dropna(how="all", subset=preview_cols).head(10)[preview_cols]
    st.dataframe(recent_preview, hide_index=True, alt="Most recent traffic records")
    if active_label_col:
        st.caption("Traffic status reflects dataset labels, not model predictions.")


# ---------- TRAFFIC ANALYSIS ----------
elif page == "Traffic Analysis":
    duplicate_count = int(df.duplicated().sum())
    missing_count = int(df.isna().sum().sum())

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Records", f"{len(df):,}", "Rows", border=True)
    c2.metric("Features", f"{len(df.columns):,}", "Columns", border=True)
    c3.metric("Numerical", f"{len(nums):,}", "Features", border=True)
    c4.metric("Missing values", f"{missing_count:,}", "Cells", border=True)
    c5.metric("Duplicate rows", f"{duplicate_count:,}", "Exact matches", border=True)

    left, right = st.columns([1.55, 1], gap="medium")
    with left:
        st.markdown("### Dataset preview")
        dataset_preview = df.dropna(how="all").head(100)
        st.dataframe(dataset_preview, hide_index=True, height=300, alt="Preview of the uploaded or demo dataset")
    with right:
        st.markdown("### Dataset information")
        memory_mb = df.memory_usage(deep=True).sum() / 1024 / 1024
        info_rows = [
            ("Source", "Demo dataset" if uploaded_file is None else uploaded_file.name),
            ("Shape", f"{df.shape[0]:,} × {df.shape[1]:,}"),
            ("Memory", f"{memory_mb:.2f} MB"),
            ("Numeric fields", str(len(nums))),
            ("Text/categorical fields", str(len(cats))),
            ("Missing cells", f"{missing_count:,}"),
            ("Duplicate rows", f"{duplicate_count:,}"),
        ]
        info_df = pd.DataFrame(info_rows, columns=["Property", "Value"])
        st.dataframe(info_df, hide_index=True, height=300, alt="Dataset summary information")

    chart_left, chart_right = st.columns(2)
    with chart_left:
        st.markdown("### Missing values")
        missing = df.isna().sum()
        missing = missing[missing > 0].sort_values(ascending=True)
        if missing.empty:
            st.success("No missing values detected.")
        else:
            fig = go.Figure(go.Bar(
                x=missing.values,
                y=missing.index,
                orientation="h",
                marker_color=AMBER,
                hovertemplate="%{y}: %{x}<extra></extra>",
            ))
            fig = plot_layout(fig, 250)
            st.plotly_chart(fig, alt="Missing value count by feature")

    with chart_right:
        st.markdown("### Protocol distribution")
        if protocol_col:
            counts = df[protocol_col].fillna("Missing").astype(str).value_counts().head(12)
            fig = go.Figure(go.Bar(
                x=counts.values,
                y=counts.index,
                orientation="h",
                marker=dict(
                    color=counts.values,
                    colorscale=[[0, "#2A557F"], [1, CYAN]],
                ),
                hovertemplate="%{y}: %{x}<extra></extra>",
            ))
            fig = plot_layout(fig, 250)
            st.plotly_chart(fig, alt="Protocol distribution for the selected dataset")
        else:
            st.info("No protocol column detected.")

    label_left, label_right = st.columns(2)
    with label_left:
        st.markdown("### Traffic label distribution")
        if label_col:
            counts = df[label_col].fillna("Missing").astype(str).value_counts()
            fig = go.Figure(go.Bar(
                x=counts.index,
                y=counts.values,
                marker_color=[RED if "anomaly" in str(v).lower() or "suspicious" in str(v).lower() or "attack" in str(v).lower() else BLUE for v in counts.index],
                text=counts.values,
                textposition="outside",
                hovertemplate="%{x}: %{y}<extra></extra>",
            ))
            fig = plot_layout(fig, 250)
            st.plotly_chart(fig, alt="Dataset traffic label distribution")
            st.caption("Labels represent supplied or demo dataset classes, not live model predictions.")
        else:
            st.info("No traffic label column was detected.")

    with label_right:
        st.markdown("### Numerical statistics")
        if nums:
            stats = df[nums].apply(pd.to_numeric, errors="coerce").describe().T
            stats = stats[["count", "mean", "std", "min", "50%", "max"]].round(3)
            stats = stats.rename(columns={"50%": "Median"}).rename_axis("Feature").reset_index()
            stats = stats[stats["count"] > 0].copy()
            for column in ["count", "mean", "std", "min", "Median", "max"]:
                stats[column] = stats[column].map(format_display_value)
            st.dataframe(stats, hide_index=True, height=250, alt="Descriptive numerical statistics")
        else:
            st.info("No numerical features were detected.")

    st.markdown("### Feature exploration")
    if nums:
        feature = st.selectbox("Numerical feature", nums, key="traffic_feature")
        values = pd.to_numeric(df[feature], errors="coerce").dropna()
        if values.empty:
            st.info("The selected feature has no numeric values.")
        else:
            histogram, box = st.columns([1.45, 1], gap="medium")
            with histogram:
                fig = go.Figure(go.Histogram(
                    x=values,
                    nbinsx=35,
                    marker=dict(color=BLUE, line=dict(color=CYAN, width=.5)),
                    opacity=.86,
                    hovertemplate="Range: %{x}<br>Count: %{y}<extra></extra>",
                ))
                fig = plot_layout(fig, 280)
                st.plotly_chart(fig, alt=f"Distribution of {feature}")
            with box:
                fig = go.Figure(go.Box(
                    x=values,
                    name=feature,
                    boxpoints="outliers",
                    marker=dict(color=CYAN),
                    line=dict(color=CYAN),
                ))
                fig = plot_layout(fig, 280)
                st.plotly_chart(fig, alt=f"Box plot of {feature}")
    else:
        st.info("Upload a dataset containing numerical features to enable feature exploration.")

    st.download_button(
        "Download dataset",
        data=df.to_csv(index=False).encode("utf-8"),
        file_name="clearsight_dataset.csv",
        mime="text/csv",
        width="content",
    )


# ---------- INVESTIGATION ----------
elif page == "Investigation":
    row_index = st.selectbox(
        "Traffic record",
        list(range(len(df))),
        format_func=lambda i: f"Record {i + 1}",
        key="investigation_row",
    )
    row = df.iloc[row_index]

    identity, status = st.columns([3, 1], gap="medium")
    with identity:
        st.markdown("### Record identity")
        source_value = str(row[source_col]) if source_col else "Not provided"
        dest_value = str(row[dest_col]) if dest_col else "Not provided"
        protocol_value = str(row[protocol_col]) if protocol_col else "Not provided"
        timestamp_value = str(row[timestamp_col]) if timestamp_col else "Not provided"
        detail_rows = [
            ("Source", source_value),
            ("Destination", dest_value),
            ("Protocol", protocol_value),
            ("Timestamp", timestamp_value),
        ]
        detail_rows = [(field, value) for field, value in detail_rows if value not in ("", "nan", "NaN", "Not provided")]
        detail_df = pd.DataFrame(detail_rows, columns=["Field", "Value"])
        st.dataframe(detail_df, hide_index=True, height=164, alt="Source, destination, protocol and timestamp for the selected record")
    with status:
        st.markdown("### Dataset status")
        if active_label_col:
            label_value = str(row[active_label_col])
            is_suspicious = bool(suspicious.iloc[row_index])
            status_color = RED if is_suspicious else GREEN
            status_name = "Suspicious" if is_suspicious else "Normal"
            st.markdown(
                f"""
                <div class="clear-card" style="border-color:{status_color}55;">
                  <div class="clear-card-title">Dataset traffic label</div>
                  <div style="font-size:1.15rem;font-weight:800;color:{status_color};">{status_name}</div>
                  <div style="margin-top:.55rem;color:{MUTED};font-size:.76rem;">Dataset-provided label: {label_value}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                f"""
                <div class="clear-card">
                  <div class="clear-card-title">Dataset traffic label</div>
                  <div style="font-size:1.05rem;font-weight:800;color:{AMBER};">Label unavailable</div>
                  <div style="margin-top:.55rem;color:{MUTED};font-size:.76rem;">No traffic label column detected.</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    numerical, categorical = st.columns([1.45, 1], gap="medium")
    with numerical:
        st.markdown("### Numerical features")
        numeric_rows = [
            (column, format_display_value(row[column]))
            for column in nums
            if pd.notna(row[column])
        ]
        record_numeric = pd.DataFrame(numeric_rows, columns=["Feature", "Value"])
        if record_numeric.empty:
            st.info("No numerical features are available.")
        else:
            st.dataframe(record_numeric, hide_index=True, height=300, alt=f"Numerical features for record {row_index + 1}")

    with categorical:
        st.markdown("### Dataset fields")
        categorical_rows = [
            (column, str(row[column]))
            for column in cats
            if pd.notna(row[column]) and str(row[column]).strip()
        ]
        record_categorical = pd.DataFrame(categorical_rows, columns=["Field", "Value"])
        if record_categorical.empty:
            st.info("No populated dataset fields are available.")
        else:
            st.dataframe(record_categorical, hide_index=True, height=300, alt=f"Categorical fields for record {row_index + 1}")

    st.download_button(
        "Download selected record",
        data=row.to_frame().T.to_csv(index=False).encode("utf-8"),
        file_name=f"clearsight_record_{row_index + 1}.csv",
        mime="text/csv",
        width="content",
    )


# ---------- EXPLAINABILITY ----------
elif page == "Explainability":
    st.info(
        "Descriptive explanation only: this view compares selected values with dataset medians. "
        "No model, SHAP engine or attribution values are connected.",
        title="Explainability scope",
    )

    if not nums:
        st.warning("No numerical features are available for descriptive comparison.")
    else:
        row_index = st.selectbox(
            "Selected traffic record",
            list(range(len(df))),
            format_func=lambda i: f"Record {i + 1}",
            key="explain_row",
        )
        row = df.iloc[row_index]

        medians = df[nums].apply(pd.to_numeric, errors="coerce").median(numeric_only=True)
        record_values = pd.to_numeric(row[nums], errors="coerce")
        differences = record_values - medians

        comparison = pd.DataFrame(
            {
                "Feature": nums,
                "Record value": record_values.values,
                "Dataset median": [medians[column] for column in nums],
                "Difference": differences.values,
                "Absolute difference": differences.abs().values,
            }
        )
        comparison = comparison.dropna(subset=["Record value", "Dataset median"], how="all")
        display_comparison = comparison.copy()
        for column in ["Record value", "Dataset median", "Difference", "Absolute difference"]:
            display_comparison[column] = display_comparison[column].map(format_display_value)

        table_col, chart_col = st.columns([1.35, 1], gap="medium")
        with table_col:
            st.markdown("### Descriptive feature comparison")
            st.dataframe(display_comparison, hide_index=True, height=330, alt=f"Record {row_index + 1} feature values compared with dataset medians")
        with chart_col:
            st.markdown("### Largest absolute median differences")
            deviation = comparison.nlargest(10, "Absolute difference")
            fig = go.Figure(go.Bar(
                x=deviation["Absolute difference"],
                y=deviation["Feature"],
                orientation="h",
                marker=dict(
                    color=deviation["Difference"].apply(lambda value: RED if value > 0 else BLUE),
                ),
                hovertemplate="%{y}: %{x:.3f}<extra></extra>",
            ))
            fig = plot_layout(fig, 330)
            st.plotly_chart(fig, alt="Absolute deviations from dataset medians")

        feature = st.selectbox("Feature to compare", nums, key="explain_feature")
        value = pd.to_numeric(row[feature], errors="coerce")
        median_value = medians[feature]

        compare_left, compare_right = st.columns([1.4, 1], gap="medium")
        with compare_left:
            fig = go.Figure()
            fig.add_trace(go.Bar(
                x=["Selected record"],
                y=[value],
                name="Selected record",
                marker_color=CYAN,
                width=.42,
                hovertemplate="Selected record: %{y:.3f}<extra></extra>",
            ))
            fig.add_trace(go.Bar(
                x=["Dataset median"],
                y=[median_value],
                name="Dataset median",
                marker_color=BLUE,
                width=.42,
                hovertemplate="Dataset median: %{y:.3f}<extra></extra>",
            ))
            fig = plot_layout(fig, 245)
            st.plotly_chart(fig, alt=f"{feature}: selected record and dataset median")
        with compare_right:
            if pd.notna(value) and pd.notna(median_value):
                if value > median_value:
                    relation = "Above median"
                    relation_color = AMBER
                elif value < median_value:
                    relation = "Below median"
                    relation_color = BLUE
                else:
                    relation = "Equal to median"
                    relation_color = GREEN
            else:
                relation = "Comparison unavailable"
                relation_color = MUTED

            st.markdown(
                f"""
                <div class="clear-card" style="height:245px;">
                  <div class="clear-card-title">Selected feature</div>
                  <div style="font-size:.78rem;color:{MUTED};">{feature}</div>
                  <div style="font-size:1.45rem;font-weight:800;margin:.28rem 0;">{format_display_value(value)}</div>
                  <div style="font-size:.78rem;color:{MUTED};">Dataset median: <b style="color:{TEXT};">{format_display_value(median_value)}</b></div>
                  <hr style="margin:.75rem 0;border-color:{BORDER};">
                  <div style="color:{relation_color};font-size:.82rem;font-weight:800;">{relation}</div>
                  <div style="color:{MUTED};font-size:.72rem;margin-top:.35rem;">
                    Median position is descriptive context, not anomaly evidence.
                  </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    st.markdown("### Feature importance")
    importance_left, importance_right = st.columns([1.4, 1], gap="medium")
    with importance_left:
        fig = placeholder_chart(
            "Model feature importance",
            "Awaiting trained model attribution",
            height=250,
        )
        st.plotly_chart(fig, alt="Feature importance placeholder awaiting model integration")
    with importance_right:
        st.markdown(
            f"""
            <div class="clear-card" style="height:250px;">
              <div class="clear-card-title">Future SHAP integration</div>
              <div style="font-size:.82rem;color:{TEXT};font-weight:700;">Attribution will show:</div>
              <div style="margin-top:.55rem;color:{MUTED};font-size:.76rem;line-height:1.8;">
                • Per-record feature contributions<br>
                • Positive and negative risk effects<br>
                • Base-value and model-output context<br>
                • Local and global explanations
              </div>
              <div style="margin-top:.6rem;color:{AMBER};font-size:.72rem;font-weight:700;">
                No SHAP values are currently fabricated.
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )


# ---------- MODEL PERFORMANCE ----------
elif page == "Model Performance":
    st.warning(
        "No trained model or evaluation results are connected. Metrics and charts on this page are placeholders.",
        title="Model integration pending",
    )

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Accuracy", "N/A", 0, delta_description="Awaiting evaluation", delta_color="off", delta_arrow="off", border=True)
    c2.metric("Precision", "N/A", 0, delta_description="Awaiting evaluation", delta_color="off", delta_arrow="off", border=True)
    c3.metric("Recall", "N/A", 0, delta_description="Awaiting evaluation", delta_color="off", delta_arrow="off", border=True)
    c4.metric("F1-score", "N/A", 0, delta_description="Awaiting evaluation", delta_color="off", delta_arrow="off", border=True)
    c5.metric("ROC-AUC", "N/A", 0, delta_description="Awaiting evaluation", delta_color="off", delta_arrow="off", border=True)

    st.markdown("### Evaluation pipeline")
    pipeline = [
        ("Dataset", "Available", "Available" if not df.empty else "Unavailable", GREEN),
        ("Model training", "Pending", "Pending", AMBER),
        ("Prediction generation", "Pending", "Pending", AMBER),
        ("Evaluation", "Pending", "Pending", AMBER),
    ]
    pipeline_cols = st.columns(4)
    dataset_detail = "Uploaded dataset" if uploaded_file is not None else "Demo dataset"
    for index, (title, status, _status_label, color) in enumerate(pipeline):
        with pipeline_cols[index]:
            detail = dataset_detail if title == "Dataset" else "Not started"
            st.markdown(
                f"""
                <div class="clear-card" style="min-height:92px;padding:.82rem;">
                  <div style="display:flex;align-items:center;justify-content:space-between;gap:.5rem;">
                    <div style="font-size:.76rem;font-weight:800;color:{TEXT};">{title}</div>
                    <span style="width:7px;height:7px;border-radius:50%;background:{color};
                                 box-shadow:0 0 9px {color}66;"></span>
                  </div>
                  <div style="margin-top:.55rem;font-size:.76rem;font-weight:800;color:{color};">{status}</div>
                  <div style="margin-top:.28rem;font-size:.68rem;color:{MUTED};">{detail}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    confusion_col, roc_col = st.columns(2, gap="medium")
    with confusion_col:
        st.markdown("### Confusion matrix")
        fig = go.Figure(go.Heatmap(
            z=[[None, None], [None, None]],
            x=["Predicted Normal", "Predicted Anomaly"],
            y=["Actual Normal", "Actual Anomaly"],
            colorscale=[[0, "#13243A"], [1, "#13243A"]],
            showscale=False,
            zmin=0,
            zmax=1,
            xgap=5,
            ygap=5,
        ))
        fig = plot_layout(fig, 270)
        fig.update_traces(
            hovertemplate="%{y}<br>%{x}<extra></extra>",
            text=[["--", "--"], ["--", "--"]],
            texttemplate="%{text}",
            textfont=dict(size=16, color=MUTED),
        )
        fig.update_layout(
            margin=dict(l=100, r=20, t=28, b=46),
            xaxis=dict(side="bottom", showgrid=False, linecolor=BORDER),
            yaxis=dict(showgrid=False, autorange="reversed", linecolor=BORDER),
        )
        st.plotly_chart(fig, alt="Confusion matrix placeholder awaiting test-set results")
        st.caption("Awaiting model evaluation")

    with roc_col:
        st.markdown("### ROC curve")
        fig = placeholder_chart(
            "Receiver operating characteristic",
            "Requires model prediction scores",
            height=270,
        )
        fig.update_xaxes(title="False positive rate", range=[0, 1])
        fig.update_yaxes(title="True positive rate", range=[0, 1])
        st.plotly_chart(fig, alt="ROC curve placeholder awaiting model predictions")

    pr_col, report_col = st.columns(2, gap="medium")
    with pr_col:
        st.markdown("### Precision-recall curve")
        fig = placeholder_chart(
            "Precision-recall",
            "Awaiting model predictions",
            height=270,
        )
        fig.update_xaxes(title="Recall", range=[0, 1])
        fig.update_yaxes(title="Precision", range=[0, 1])
        st.plotly_chart(fig, alt="Precision-recall curve placeholder awaiting model predictions")

    with report_col:
        st.markdown("### Classification report")
        report = pd.DataFrame(
            {
                "Class": ["Normal", "Suspicious", "Macro average", "Weighted average"],
                "Precision": ["N/A"] * 4,
                "Recall": ["N/A"] * 4,
                "F1-score": ["N/A"] * 4,
                "Support": ["Pending"] * 4,
            }
        )
        st.dataframe(report, hide_index=True, height=270, alt="Classification report placeholder")
