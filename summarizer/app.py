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
REFRESH = int(os.getenv("REFRESH_SECONDS", "300"))  # 5 minutes default
WINDOW_MIN = int(os.getenv("LOG_WINDOW_MINUTES", "15"))
MEMPALACE_URL = os.getenv("MEMPALACE_URL", "").rstrip("/")
MEMPALACE_TOKEN = os.getenv("MEMPALACE_TOKEN", "").strip()
VLLM_BASE = os.getenv("VLLM_BASE_URL", "http://host.docker.internal:8000/v1").rstrip("/")

def utcnow():
    return datetime.now(timezone.utc)

def naive_utcnow():
    """Naive UTC datetime for comparison with timezone-naive pandas columns."""
    return datetime.now(timezone.utc).replace(tzinfo=None)

st.set_page_config(page_title="Zeek Summary", layout="wide")
st.title("Zeek Near-Real-Time Summary")
st.caption("Powered by NemoClaw / OpenShell + vLLM + MemPalace")

def mempalace_available():
    return bool(MEMPALACE_URL)

def mempalace_call(tool: str, arguments: dict):
    """Simple MCP tool call over HTTP (Streamable HTTP / JSON-RPC style)."""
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
            data = r.json()
            return data.get("result")
    except httpx.HTTPStatusError as e:
        st.sidebar.warning(f"MemPalace HTTP {e.response.status_code}: {e.response.text[:200]}")
        return None
    except Exception as e:
        st.sidebar.warning(f"MemPalace call failed: {e}")
        return None

def store_in_mempalace(summary: str, top_talkers: str = ""):
    """Store a summary drawer in the Zeek wing."""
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
    """Best-effort extraction of text from various MCP result shapes."""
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
    """Pull relevant historical context for the current hosts."""
    if not mempalace_available() or not hosts:
        return ""
    query = " ".join(hosts[:5])
    result = mempalace_call("mempalace_search", {
        "query": query,
        "wing": "zeek",
        "limit": 5
    })
    return extract_text_from_result(result)

def check_vllm() -> tuple[bool, str]:
    """Return (healthy, detail)."""
    try:
        with httpx.Client(timeout=5.0) as c:
            r = c.get(f"{VLLM_BASE}/models")
            if r.status_code == 200:
                data = r.json()
                models = [m.get("id", "?") for m in data.get("data", [])]
                return True, f"OK — {', '.join(models[:2]) or 'no models listed'}"
            return False, f"HTTP {r.status_code}"
    except Exception as e:
        return False, str(e)[:80]

def check_mempalace() -> tuple[bool, str]:
    if not mempalace_available():
        return False, "disabled"
    result = mempalace_call("mempalace_status", {})
    if result is not None:
        return True, "MCP reachable"
    try:
        base = MEMPALACE_URL.replace("/mcp", "")
        with httpx.Client(timeout=4.0) as c:
            r = c.get(f"{base}/healthz")
            if r.status_code == 200:
                return True, "healthz OK"
    except Exception:
        pass
    return False, "unreachable"

def check_zeek_logs() -> tuple[bool, str]:
    conn = ZEEK_DIR / "conn.log"
    if not ZEEK_DIR.exists():
        return False, "log dir missing"
    if not conn.exists():
        return False, "conn.log missing"
    try:
        mtime = datetime.fromtimestamp(conn.stat().st_mtime, tz=timezone.utc)
        age = (utcnow() - mtime).total_seconds()
        if age < 300:
            return True, f"fresh ({int(age)}s)"
        return True, f"stale ({int(age/60)}m)"
    except Exception as e:
        return False, str(e)[:60]

def check_summaries() -> tuple[bool, str]:
    if not SUMMARIES_FILE.exists():
        return False, "none yet"
    try:
        lines = sum(1 for _ in open(SUMMARIES_FILE))
        return True, f"{lines} stored"
    except Exception:
        return False, "unreadable"

def render_system_status():
    """Sidebar status panel for the whole deployment."""
    st.sidebar.header("System Status")
    checks = [
        ("vLLM", check_vllm),
        ("MemPalace", check_mempalace),
        ("Zeek logs", check_zeek_logs),
        ("Timeline", check_summaries),
    ]
    for name, fn in checks:
        ok, detail = fn()
        icon = "✅" if ok else "❌"
        color = "green" if ok else "red"
        st.sidebar.markdown(f"{icon} **{name}**  —  <span style='color:{color}'>{detail}</span>", unsafe_allow_html=True)
    if mempalace_available() and MEMPALACE_TOKEN:
        st.sidebar.caption(f"MemPalace token length: {len(MEMPALACE_TOKEN)}")

def load_log(name):
    """Load a Zeek log using the #fields header for column names."""
    p = ZEEK_DIR / f"{name}.log"
    if not p.exists():
        return pd.DataFrame(), f"{name}.log not found"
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
            return pd.DataFrame(), f"{name}.log has no data rows"

        df = pd.read_csv(
            StringIO("\n".join(data_lines)),
            sep="\t",
            names=fields,
            header=None,
            low_memory=False,
            on_bad_lines="skip",
        )

        if df.empty:
            return df, f"{name}.log parsed empty"

        if "ts" in df.columns:
            df["ts"] = pd.to_datetime(df["ts"], unit="s", errors="coerce")
            cutoff = naive_utcnow() - timedelta(minutes=WINDOW_MIN)
            recent = df[df["ts"] >= cutoff]
            if recent.empty:
                return df.tail(200), f"No rows in last {WINDOW_MIN} min; showing last 200"
            return recent, None
        return df, None
    except Exception as e:
        return pd.DataFrame(), f"Parse error on {name}.log: {e}"

def ip_zone(ip: str) -> str:
    ip = str(ip)
    if ip.startswith(("192.168.", "10.", "172.")):
        return "internal"
    if ":" in ip:
        return "ipv6"
    return "external"

def build_d3_graph(df, max_edges=150):
    """Build nodes/links with zones for streamlit-d3-network."""
    if df.empty or "id.orig_h" not in df.columns or "id.resp_h" not in df.columns:
        return [], [], []

    edge_df = (
        df.groupby(["id.orig_h", "id.resp_h"])
        .agg(count=("id.orig_h", "size"))
        .reset_index()
        .sort_values("count", ascending=False)
        .head(max_edges)
    )

    nodes_dict = {}
    links = []

    for _, row in edge_df.iterrows():
        src, dst = str(row["id.orig_h"]), str(row["id.resp_h"])
        count = int(row["count"])

        for ip in (src, dst):
            if ip not in nodes_dict:
                zone = ip_zone(ip)
                nodes_dict[ip] = Node(
                    id=ip,
                    label=ip,
                    zone=zone,
                    status="ok",
                    tooltip=[f"Zone: {zone}", f"Connections: {count}"],
                )

        links.append(
            Link(
                source=src,
                target=dst,
                label=str(count),
                width=max(1, min(6, count // 3)),
            )
        )

    zones = [
        Zone(name="internal", label="Internal", color="#4da6ff"),
        Zone(name="external", label="External", color="#ff8a65"),
        Zone(name="ipv6", label="IPv6", color="#b388ff"),
    ]

    return list(nodes_dict.values()), links, zones

def strip_reasoning(text: str) -> str:
    """Extract the final structured answer."""
    if not text:
        return ""
    if "</think>" in text.lower():
        parts = re.split(r"</think>", text, flags=re.IGNORECASE)
        text = parts[-1].strip()
    for marker in ("## Findings", "##Findings", "Findings:", "## Historical Context", "Historical Context:"):
        if marker in text:
            idx = text.rfind(marker)
            text = text[idx:].strip()
            break
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<reasoning>.*?</reasoning>", "", text, flags=re.DOTALL | re.IGNORECASE)

    lines = text.splitlines()
    cleaned = []
    pure_reasoning = (
        "the user wants",
        "let me analyze",
        "let's analyze",
        "i need to",
        "first i",
        "looking at the",
        "output only",
        "no reasoning",
        "no preamble",
        "return only a",
        "use historical context to",
        "keep it concise",
        "structure:",
        "or combine",
        "make sure it's",
        "do not stop early",
        "let me parse",
    )
    for line in lines:
        stripped = line.strip()
        lower = stripped.lower()
        if any(lower.startswith(s) for s in pure_reasoning):
            continue
        cleaned.append(line)

    result = "\n".join(cleaned).strip()
    return result if result else text.strip()

def _llm_call(prompt: str, system: str) -> str:
    r = client.chat.completions.create(
        model=MODEL,
        messages=[
            {"role": "system", "content": system},
            {"role": "user", "content": prompt}
        ],
        temperature=0.1,
        max_tokens=1200
    )
    raw = r.choices[0].message.content or ""
    return strip_reasoning(raw)

def summarize(text, historical_context=""):
    if not text.strip():
        return "No recent data."
    try:
        findings_prompt = f"""List the key security findings from these Zeek logs as a short bullet list.
No preamble. Start with ## Findings.

{text[:10000]}"""
        findings = _llm_call(
            findings_prompt,
            "Output only a concise bullet list of security findings. Start with ## Findings. No reasoning."
        )

        hist_prompt = f"""Compare the current Zeek activity against this historical context.
Start with ## Historical Context.
Bullet points only.

Current logs:
{text[:6000]}

Historical context:
{historical_context[:3000]}"""
        historical = _llm_call(
            hist_prompt,
            "Output only a concise bullet list comparing current activity to the baseline. Start with ## Historical Context. No reasoning."
        ) if historical_context else "## Historical Context\n- No historical context available yet."

        return f"{findings}\n\n{historical}"
    except Exception as e:
        return f"LLM error: {e}"

def save_summary(summary: str):
    """Append a timestamped summary to the JSONL store."""
    entry = {
        "timestamp": utcnow().isoformat().replace("+00:00", "Z"),
        "summary": summary,
        "model": MODEL,
        "window_min": WINDOW_MIN,
    }
    with open(SUMMARIES_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")

def load_summaries(max_entries=200):
    """Load recent summaries, newest first."""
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

# Sidebar controls
with st.sidebar:
    render_system_status()
    st.divider()

    st.header("Graph Controls")
    layout = st.selectbox("Layout", ["force", "radial", "hierarchical", "grid", "community"], index=0)
    max_edges = st.slider("Max edges", 20, 300, 120, 10)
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

placeholder = st.empty()
while True:
    with placeholder.container():
        conn, conn_err = load_log("conn")
        notice, notice_err = load_log("notice")

        st.subheader("Network Graph")
        st.caption("Drag nodes to pin · Search with / · Zones: blue=internal, orange=external, purple=IPv6")

        if not conn.empty:
            nodes, links, zones = build_d3_graph(conn, max_edges=max_edges)
            if nodes and links:
                highlight = [highlight_ip] if highlight_ip else None
                result = st_d3_network(
                    nodes=nodes,
                    links=links,
                    zones=zones,
                    layout=layout,
                    show_hulls=show_hulls,
                    show_particles=show_particles,
                    show_search=show_search,
                    highlight=highlight,
                    height=560,
                )
                if result and result.get("selected_node"):
                    st.info(f"Selected: {result['selected_node'].get('label', '')}")
            else:
                st.info("Not enough connection data for a graph")
        else:
            st.info("No connection data for graph")

        c1, c2 = st.columns(2)
        with c1:
            st.subheader("Recent Connections")
            if conn_err:
                st.warning(conn_err)
            if not conn.empty:
                prefer = ["ts", "id.orig_h", "id.resp_h", "id.resp_p", "proto", "service", "orig_bytes", "resp_bytes", "conn_state"]
                cols = [c for c in prefer if c in conn.columns]
                if not cols:
                    cols = list(conn.columns)[:8]
                st.dataframe(conn[cols].head(40), height=280)
                if "id.orig_h" in conn.columns:
                    top = conn.groupby("id.orig_h").size().nlargest(8)
                    st.write("Top sources:", top.to_dict())
            else:
                st.info("No connection data")

        with c2:
            st.subheader("Notices")
            if notice_err:
                st.warning(notice_err)
            if not notice.empty:
                prefer = ["ts", "note", "msg", "src", "dst", "p"]
                cols = [c for c in prefer if c in notice.columns]
                if not cols:
                    cols = list(notice.columns)[:6]
                st.dataframe(notice[cols].head(20), height=280)
            else:
                st.info("No notice data")

        blob = ""
        if not conn.empty:
            blob += "CONN:\n" + conn.head(40).to_string() + "\n"
        if not notice.empty:
            blob += "NOTICES:\n" + notice.head(10).to_string() + "\n"

        # Extract top hosts for memory retrieval
        top_hosts = []
        if not conn.empty and "id.orig_h" in conn.columns:
            top_hosts = conn["id.orig_h"].value_counts().head(5).index.tolist()

        historical = retrieve_context(top_hosts)

        st.subheader("LLM Summary")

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
                    store_in_mempalace(summary, top_str)

        if historical:
            with st.expander("MemPalace historical context used"):
                st.code(historical[:3000])
        else:
            with st.expander("MemPalace (no context retrieved)"):
                st.caption(f"Queried hosts: {', '.join(top_hosts[:5]) if top_hosts else 'none'}")
                raw = mempalace_call("mempalace_search", {"query": " ".join(top_hosts[:3]) or "zeek", "wing": "zeek", "limit": 3}) if mempalace_available() else None
                st.code(str(raw)[:1000] if raw else "(empty result)")

        st.caption(
            f"Updated {datetime.now().strftime('%H:%M:%S')}  |  "
            f"Window: last {WINDOW_MIN} min  |  "
            f"Refresh every {REFRESH // 60} min  |  "
            f"Model: {MODEL}"
        )

    time.sleep(REFRESH)
