import streamlit as st
import pandas as pd
import time
import os
import re
import json
from openai import OpenAI
from pathlib import Path
from datetime import datetime, timedelta, timezone
from io import StringIO
from streamlit_d3_network import st_d3_network, Node, Link, Zone
from streamlit_elements import elements, dashboard, mui, html
import httpx

client = OpenAI(
    base_url=os.getenv("VLLM_BASE_URL", "http://host.docker.internal:8000/v1"),
    api_key=os.getenv("VLLM_API_KEY", "not-needed")
)
MODEL = os.getenv("MODEL", "nvidia/NVIDIA-Nemotron-3.5-Super-VL-120B-A12B-NVFP4")
ZEEK_DIR = Path("/zeek/logs")
DATA_DIR = Path("/app/data")
DATA_DIR.mkdir(parents=True, exist_ok=True)
SUMMARIES_FILE = DATA_DIR / "summaries.jsonl"
LAYOUT_FILE = DATA_DIR / "dashboard_layout.json"
REFRESH = int(os.getenv("REFRESH_SECONDS", "300"))
WINDOW_MIN = int(os.getenv("LOG_WINDOW_MINUTES", "15"))
MEMPALACE_URL = os.getenv("MEMPALACE_URL", "").rstrip("/")
MEMPALACE_TOKEN = os.getenv("MEMPALACE_TOKEN", "").strip()

PREFER_MAP = {
    "weird": ["ts", "name", "id.orig_h", "id.resp_h", "notice", "peer"],
    "http": ["ts", "id.orig_h", "id.resp_h", "method", "host", "uri", "status_code", "user_agent"],
    "dns": ["ts", "id.orig_h", "id.resp_h", "query", "qtype_name", "rcode_name", "answers"],
    "files": ["ts", "source", "id.orig_h", "id.resp_h", "mime_type", "filename", "total_bytes"],
    "ssl": ["ts", "id.orig_h", "id.resp_h", "server_name", "version", "cipher", "validation_status"],
    "smtp": ["ts", "id.orig_h", "id.resp_h", "mailfrom", "rcptto", "subject"],
    "ssh": ["ts", "id.orig_h", "id.resp_h", "version", "auth_success", "client"],
    "ftp": ["ts", "id.orig_h", "id.resp_h", "user", "command", "arg", "reply_msg"],
    "dhcp": ["ts", "mac", "assigned_ip", "hostname", "domain"],
    "ntp": ["ts", "id.orig_h", "id.resp_h", "mode", "stratum"],
}

def utcnow():
    return datetime.now(timezone.utc)

def naive_utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)

st.set_page_config(page_title="Zeek Summary", layout="wide")
st.title("Zeek Near-Real-Time Summary")
st.caption("Powered by NemoClaw / OpenShell + vLLM + MemPalace  ·  Drag and resize cards ·  Layout is saved")

def mempalace_available():
    return bool(MEMPALACE_URL)

def mempalace_call(tool: str, arguments: dict):
    if not mempalace_available():
        return None
    try:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments}
        }
        headers = {"Content-Type": "application/json"}
        if MEMPALACE_TOKEN:
            headers["Authorization"] = f"Bearer {MEMPALACE_TOKEN}"
        with httpx.Client(timeout=15.0) as c:
            r = c.post(MEMPALACE_URL, json=payload, headers=headers)
            r.raise_for_status()
            return r.json().get("result")
    except Exception as e:
        st.sidebar.warning(f"MemPalace call failed: {e}")
        return None

def store_in_mempalace(summary: str, top_talkers: str = ""):
    if not mempalace_available():
        return None
    content = f"Timestamp: {utcnow().isoformat()}Z\nTop talkers: {top_talkers}\n\n{summary}"
    result = mempalace_call("mempalace_add_drawer", {
        "wing": "zeek",
        "room": "summaries",
        "content": content,
        "source_file": "zeek-summarizer"
    })
    print(f"[MemPalace] add_drawer result: {result}", flush=True)
    return result

def extract_text_from_result(result) -> str:
    if not result:
        return ""
    texts = []
    def walk(obj):
        if isinstance(obj, str):
            texts.append(obj)
        elif isinstance(obj, dict):
            if "text" in obj and isinstance(obj["text"], str):
                texts.append(obj["text"])
            if "content" in obj:
                walk(obj["content"])
            for v in obj.values():
                if v is not obj:
                    walk(v)
        elif isinstance(obj, list):
            for item in obj:
                walk(item)
    walk(result)
    seen = set()
    unique = []
    for t in texts:
        t = t.strip()
        if t and t not in seen and len(t) > 10:
            seen.add(t)
            unique.append(t)
    return "\n---\n".join(unique)[:4000]

def retrieve_context(hosts: list[str]) -> str:
    if not mempalace_available() or not hosts:
        return ""
    query = " ".join(hosts[:5])
    result = mempalace_call("mempalace_search", {"query": query, "wing": "zeek", "limit": 5})
    return extract_text_from_result(result)

def discover_logs():
    if not ZEEK_DIR.exists():
        return []
    return sorted(p.stem for p in ZEEK_DIR.glob("*.log") if p.is_file() and p.stat().st_size > 0)

def load_log(name):
    p = ZEEK_DIR / f"{name}.log"
    if not p.exists():
        return pd.DataFrame(), "empty", f"{name}.log not found"
    try:
        text = p.read_text(errors="replace")
        fields = None
        data_lines = []
        for line in text.splitlines():
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
            elif line.startswith("#"):
                continue
            elif line.strip():
                data_lines.append(line)
        if not data_lines:
            return pd.DataFrame(), "empty", f"{name}.log has no data rows"
        df = pd.read_csv(
            StringIO("\n".join(data_lines)),
            sep="\t",
            names=fields,
            header=None,
            low_memory=False,
            on_bad_lines="skip",
        )
        if df.empty:
            return df, "empty", f"{name}.log parsed empty"
        if "ts" in df.columns:
            df["ts"] = pd.to_datetime(df["ts"], unit="s", errors="coerce")
            cutoff = naive_utcnow() - timedelta(minutes=WINDOW_MIN)
            recent = df[df["ts"] >= cutoff]
            if not recent.empty:
                return recent, "fresh", None
            return df.tail(200), "stale", f"No rows in last {WINDOW_MIN} min; showing last 200"
        return df, "stale", None
    except Exception as e:
        return pd.DataFrame(), "empty", f"Parse error on {name}.log: {e}"

def status_icon(status: str) -> str:
    return {"fresh": "🟢", "stale": "🟡", "empty": "🔴"}.get(status, "⚪")

def ip_zone(ip: str) -> str:
    ip = str(ip)
    if ":" in ip:
        return "ipv6"
    if ip.startswith(("192.168.", "10.", "172.")):
        return "internal"
    return "external"

def build_d3_graph(df, max_edges=150, zone_filter=None):
    if df.empty or "id.orig_h" not in df.columns or "id.resp_h" not in df.columns:
        return [], [], []
    edge_df = (
        df.groupby(["id.orig_h", "id.resp_h"])
        .agg(count=("id.orig_h", "size"))
        .reset_index()
        .sort_values("count", ascending=False)
        .head(max_edges * 2)
    )
    nodes_dict = {}
    links = []
    for _, row in edge_df.iterrows():
        src, dst = str(row["id.orig_h"]), str(row["id.resp_h"])
        count = int(row["count"])
        src_zone = ip_zone(src)
        dst_zone = ip_zone(dst)
        if zone_filter is not None:
            if src_zone not in zone_filter or dst_zone not in zone_filter:
                continue
        for ip, zone in ((src, src_zone), (dst, dst_zone)):
            if ip not in nodes_dict:
                nodes_dict[ip] = Node(
                    id=ip,
                    label=ip,
                    zone=zone,
                    status="ok",
                    tooltip=[f"Zone: {zone}", f"Connections: {count}"],
                )
        links.append(
            Link(source=src, target=dst, label=str(count), width=max(1, min(6, count // 3)))
        )
        if len(links) >= max_edges:
            break
    all_zones = [
        Zone(name="internal", label="Internal (IPv4)", color="#4da6ff"),
        Zone(name="external", label="External (IPv4)", color="#ff8a65"),
        Zone(name="ipv6", label="IPv6", color="#b388ff"),
    ]
    zones = [z for z in all_zones if zone_filter is None or z.name in zone_filter]
    return list(nodes_dict.values()), links, zones

def strip_reasoning(text: str) -> str:
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL | re.IGNORECASE)
    lines = text.splitlines()
    cleaned = []
    skip_prefixes = (
        "output only", "no reasoning", "no preamble", "return only",
        "use historical", "let's analyze", "analysis:",
    )
    for line in lines:
        lower = line.strip().lower()
        if any(lower.startswith(p) for p in skip_prefixes):
            continue
        cleaned.append(line)
    return "\n".join(cleaned).strip()

def summarize(text, historical_context=""):
    if not text.strip():
        return "No recent data."
    hist = f"\n\nHistorical context from MemPalace:\n{historical_context}" if historical_context else ""
    prompt = f"""Summarize these Zeek logs for a security analyst.
Return ONLY a short bullet list of findings. No preamble.
Cover all available log types.
Compare against historical context when available.

{text[:16000]}{hist}"""
    try:
        r = client.chat.completions.create(
            model=MODEL,
            messages=[
                {"role": "system", "content": "Output only a concise bullet list of security findings. No reasoning, no instructions, no preamble."},
                {"role": "user", "content": prompt}
            ],
            temperature=0.1,
            max_tokens=2000
        )
        raw = r.choices[0].message.content or ""
        cleaned = strip_reasoning(raw)
        return cleaned if cleaned else raw
    except Exception as e:
        return f"LLM error: {e}"

def save_summary(summary: str):
    entry = {
        "timestamp": utcnow().isoformat().replace("+00:00", "Z"),
        "summary": summary,
        "model": MODEL,
        "window_min": WINDOW_MIN,
    }
    with open(SUMMARIES_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")

def load_summaries(max_entries=200):
    if not SUMMARIES_FILE.exists():
        return []
    entries = []
    try:
        with open(SUMMARIES_FILE) as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        entries.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
    except Exception:
        return []
    entries = entries[-max_entries:]
    entries.reverse()
    return entries

def load_layout():
    if LAYOUT_FILE.exists():
        try:
            return json.loads(LAYOUT_FILE.read_text())
        except Exception:
            pass
    return None

def save_layout(layout):
    try:
        LAYOUT_FILE.write_text(json.dumps(layout))
    except Exception as e:
        print(f"Failed to save layout: {e}")

# Sidebar controls
with st.sidebar:
    st.header("Graph Controls")
    graph_layout = st.selectbox("Layout", ["force", "radial", "hierarchical", "grid", "community"], index=0)
    max_edges = st.slider("Max edges", 20, 300, 120, 10)
    zone_options = ["internal", "external", "ipv6"]
    zone_filter = st.multiselect(
        "Show zones",
        zone_options,
        default=zone_options,
        help="internal = private IPv4, external = public IPv4, ipv6 = IPv6",
    )
    show_hulls = st.checkbox("Show zone hulls", value=True)
    show_particles = st.checkbox("Animate edge particles", value=True)
    show_search = st.checkbox("Show search", value=True)
    highlight_ip = st.text_input("Highlight IP (exact)", "")

    st.header("Timeline")
    past = load_summaries()
    if past:
        labels = [f"{e['timestamp'][:19].replace('T', ' ')} UTC" for e in past]
        selected_idx = st.selectbox(
            "View past summary",
            range(len(past)),
            format_func=lambda i: labels[i],
            index=0,
        )
        st.caption(f"{len(past)} stored summaries")
    else:
        selected_idx = None
        st.caption("No past summaries yet")

    if mempalace_available():
        if MEMPALACE_TOKEN:
            st.success(f"MemPalace memory enabled (token length: {len(MEMPALACE_TOKEN)})")
        else:
            st.warning("MemPalace enabled but no token set")
    else:
        st.info("MemPalace disabled (set MEMPALACE_URL)")

    if st.button("Reset dashboard layout"):
        if LAYOUT_FILE.exists():
            LAYOUT_FILE.unlink()
        st.rerun()

# Default layout
DEFAULT_LAYOUT = [
    dashboard.Item("graph", 0, 0, 8, 4, isDraggable=True, isResizable=True),
    dashboard.Item("connections", 0, 4, 6, 3, isDraggable=True, isResizable=True),
    dashboard.Item("notices", 6, 4, 6, 3, isDraggable=True, isResizable=True),
    dashboard.Item("topsources", 0, 7, 4, 3, isDraggable=True, isResizable=True),
    dashboard.Item("additional", 4, 7, 8, 4, isDraggable=True, isResizable=True),
    dashboard.Item("summary", 0, 11, 12, 4, isDraggable=True, isResizable=True),
]

saved = load_layout()
if saved:
    # Convert saved dicts back to dashboard.Item if needed
    try:
        current_layout = [dashboard.Item(**item) if isinstance(item, dict) else item for item in saved]
    except Exception:
        current_layout = DEFAULT_LAYOUT
else:
    current_layout = DEFAULT_LAYOUT

placeholder = st.empty()
while True:
    with placeholder.container():
        all_logs = discover_logs()
        conn, conn_status, conn_msg = load_log("conn") if "conn" in all_logs else (pd.DataFrame(), "empty", "conn.log not found")
        notice, notice_status, notice_msg = load_log("notice") if "notice" in all_logs else (pd.DataFrame(), "empty", "notice.log not found")
        extra_names = [n for n in all_logs if n not in ("conn", "notice")]
        extras = {name: load_log(name) for name in extra_names}

        def on_layout_change(layout):
            save_layout(layout)

        with elements("zeek_dashboard"):
            with dashboard.Grid(current_layout, onLayoutChange=on_layout_change):
                # Graph card
                with mui.Paper(key="graph", elevation=3, sx={"p": 2, "height": "100%", "overflow": "auto"}):
                    mui.Typography("Network Graph", variant="h6")
                    html.div("Drag nodes to pin · Search with / · Zones: blue=internal IPv4, orange=external IPv4, purple=IPv6")
                    if not conn.empty:
                        active_zones = set(zone_filter) if zone_filter else set()
                        nodes, links, zones = build_d3_graph(
                            conn,
                            max_edges=max_edges,
                            zone_filter=active_zones if active_zones else None,
                        )
                        if nodes and links:
                            highlight = [highlight_ip] if highlight_ip else None
                            st_d3_network(
                                nodes=nodes,
                                links=links,
                                zones=zones,
                                layout=graph_layout,
                                show_hulls=show_hulls,
                                show_particles=show_particles,
                                show_search=show_search,
                                highlight=highlight,
                                height=480,
                            )
                        else:
                            st.info("No connections match the selected zones")
                    else:
                        st.info("No connection data for graph")

                # Connections card
                with mui.Paper(key="connections", elevation=3, sx={"p": 2, "height": "100%", "overflow": "auto"}):
                    mui.Typography(f"{status_icon(conn_status)} Recent Connections", variant="h6")
                    if conn_msg:
                        st.caption(conn_msg)
                    if not conn.empty:
                        prefer = ["ts", "id.orig_h", "id.resp_h", "id.resp_p", "proto", "service", "orig_bytes", "resp_bytes", "conn_state"]
                        cols = [c for c in prefer if c in conn.columns] or list(conn.columns)[:8]
                        st.dataframe(conn[cols].head(30), height=300)
                    else:
                        st.info("No data")

                # Notices card
                with mui.Paper(key="notices", elevation=3, sx={"p": 2, "height": "100%", "overflow": "auto"}):
                    mui.Typography(f"{status_icon(notice_status)} Notices", variant="h6")
                    if notice_msg:
                        st.caption(notice_msg)
                    if not notice.empty:
                        prefer = ["ts", "note", "msg", "src", "dst", "p"]
                        cols = [c for c in prefer if c in notice.columns] or list(notice.columns)[:6]
                        st.dataframe(notice[cols].head(20), height=300)
                    else:
                        st.info("No data")

                # Top sources card
                with mui.Paper(key="topsources", elevation=3, sx={"p": 2, "height": "100%", "overflow": "auto"}):
                    mui.Typography("Top Sources", variant="h6")
                    if not conn.empty and "id.orig_h" in conn.columns:
                        top = (
                            conn.groupby("id.orig_h")
                            .size()
                            .nlargest(10)
                            .reset_index(name="connections")
                            .rename(columns={"id.orig_h": "source"})
                        )
                        st.dataframe(top, hide_index=True, height=280)
                    else:
                        st.info("No data")

                # Additional logs card
                with mui.Paper(key="additional", elevation=3, sx={"p": 2, "height": "100%", "overflow": "auto"}):
                    mui.Typography("Additional Logs", variant="h6")
                    st.caption(f"Discovered {len(extra_names)} log(s)  ·  🟢 last {WINDOW_MIN} min  ·  🟡 older  ·  🔴 empty")
                    for name in extra_names:
                        df, status, msg = extras[name]
                        with st.expander(f"{status_icon(status)} {name.upper()}"):
                            if msg:
                                st.caption(msg)
                            if not df.empty:
                                prefer = PREFER_MAP.get(name, [])
                                cols = [c for c in prefer if c in df.columns] or list(df.columns)[:8]
                                st.dataframe(df[cols].head(20), height=200)
                            else:
                                st.info("No data")

                # LLM Summary card
                with mui.Paper(key="summary", elevation=3, sx={"p": 2, "height": "100%", "overflow": "auto"}):
                    mui.Typography("LLM Summary", variant="h6")
                    blob = ""
                    if not conn.empty:
                        blob += "CONN:\n" + conn.head(25).to_string() + "\n\n"
                    if not notice.empty:
                        blob += "NOTICES:\n" + notice.head(10).to_string() + "\n\n"
                    for name in extra_names:
                        df, _, _ = extras[name]
                        if not df.empty:
                            blob += f"{name.upper()}:\n" + df.head(12).to_string() + "\n\n"

                    top_hosts = []
                    if not conn.empty and "id.orig_h" in conn.columns:
                        top_hosts = conn["id.orig_h"].value_counts().head(5).index.tolist()

                    historical = retrieve_context(top_hosts)

                    if selected_idx is not None and selected_idx > 0:
                        hist = past[selected_idx]
                        st.info(f"Historical summary from {hist['timestamp'][:19].replace('T', ' ')} UTC")
                        st.markdown(hist["summary"])
                    else:
                        with st.spinner("Summarizing..."):
                            summary = summarize(blob, historical)
                            st.markdown(summary)
                            if summary and not summary.startswith("LLM error") and summary != "No recent data.":
                                save_summary(summary)
                                top_str = ", ".join(top_hosts[:3]) if top_hosts else ""
                                write_result = store_in_mempalace(summary, top_str)
                                if write_result:
                                    st.caption(f"MemPalace write: {str(write_result)[:200]}")

                    if historical:
                        with st.expander("MemPalace historical context used"):
                            st.code(historical[:3000])
                    else:
                        with st.expander("MemPalace (no context retrieved)"):
                            st.caption(f"Queried hosts: {', '.join(top_hosts[:5]) if top_hosts else 'none'}")

        st.caption(
            f"Updated {datetime.now().strftime('%H:%M:%S')}  |  "
            f"Window: last {WINDOW_MIN} min  |  "
            f"Refresh every {REFRESH // 60} min  |  "
            f"Model: {MODEL}"
        )

    time.sleep(REFRESH)
