import streamlit as st
from scapy.all import rdpcap, IP, IPv6, TCP, UDP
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
from ipwhois import IPWhois
import httpx
from functools import lru_cache
import plotly.graph_objects as go

client = OpenAI(
    base_url=os.getenv("VLLM_BASE_URL", "http://host.docker.internal:8000/v1"),
    api_key=os.getenv("VLLM_API_KEY", "not-needed")
)
MODEL = os.getenv("MODEL", "nvidia/NVIDIA-Nemotron-3.5-Super-VL-120B-A12B-NVFP4")
ZEEK_DIR = Path("/zeek/logs")
DATA_DIR = Path("/app/data")
DATA_DIR.mkdir(parents=True, exist_ok=True)
SUMMARIES_FILE = DATA_DIR / "summaries.jsonl"
FULL_MD = DATA_DIR / "latest_full.md"
FULL_DIR = DATA_DIR / "full_summaries"
FULL_DIR.mkdir(parents=True, exist_ok=True)
REFRESH = int(os.getenv("REFRESH_SECONDS", "300"))  # 5 minutes default
WINDOW_MIN = int(os.getenv("LOG_WINDOW_MINUTES", "15"))
MEMPALACE_URL = os.getenv("MEMPALACE_URL", "").rstrip("/")
MEMPALACE_TOKEN = os.getenv("MEMPALACE_TOKEN", "").strip()

VLLM_METRICS_URL = os.getenv("VLLM_BASE_URL", "http://host.docker.internal:8000/v1").replace("/v1", "") + "/metrics"

def fetch_vllm_metrics():
    """Pull key Prometheus metrics from vLLM /metrics."""
    try:
        r = httpx.get(VLLM_METRICS_URL, timeout=3.0)
        r.raise_for_status()
        text = r.text
    except Exception as e:
        return {"error": str(e)}

    def grab(name):
        # Match gauge or counter value (first numeric after the metric name)
        m = re.search(rf"^{re.escape(name)}(?:\{{[^}}]*\}})?\s+([0-9.eE+-]+)", text, re.MULTILINE)
        return float(m.group(1)) if m else None

    prompt = grab("vllm:prompt_tokens_total") or grab("vllm:prompt_tokens")
    gen = grab("vllm:generation_tokens_total") or grab("vllm:generation_tokens")
    kv = grab("vllm:kv_cache_usage_perc") or grab("vllm:gpu_cache_usage_perc")
    hits = grab("vllm:prefix_cache_hits_total") or grab("vllm:prefix_cache_hits")
    queries = grab("vllm:prefix_cache_queries_total") or grab("vllm:prefix_cache_queries")
    running = grab("vllm:num_requests_running")
    waiting = grab("vllm:num_requests_waiting")
    preemptions = grab("vllm:num_preemptions_total") or grab("vllm:num_preemptions")

    hit_rate = None
    if hits is not None and queries and queries > 0:
        hit_rate = hits / queries

    return {
        "prompt_tokens": prompt,
        "generation_tokens": gen,
        "kv_cache_perc": kv,
        "prefix_hit_rate": hit_rate,
        "requests_running": running,
        "requests_waiting": waiting,
        "preemptions": preemptions,
    }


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
st.caption("Powered by NemoClaw / OpenShell + vLLM + MemPalace")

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

import socket

@lru_cache(maxsize=512)
def lookup_whois(ip: str, timeout: float = 2.0) -> str:
    """Return a short WHOIS organization / network name for an IP (with timeout)."""
    try:
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout)
        obj = IPWhois(ip)
        result = obj.lookup_rdap(depth=1)
        socket.setdefaulttimeout(old_timeout)
        network = result.get("network") or {}
        name = network.get("name") or network.get("handle") or ""
        org = ""
        for obj_item in (result.get("objects") or {}).values():
            contact = obj_item.get("contact") or {}
            if contact.get("name"):
                org = contact["name"]
                break
        if name and org and name.lower() != org.lower():
            return f"{name} ({org})"
        return name or org or "Unknown"
    except Exception:
        return "Lookup failed"

def build_sankey(conn: pd.DataFrame, max_flows: int = 40, do_whois: bool = True, whois_limit: int = 10):
    """Build a Plotly Sankey of source → external destination (optional WHOIS on top N)."""
    if conn.empty or "id.orig_h" not in conn.columns or "id.resp_h" not in conn.columns:
        return None

    # Only external destinations
    mask = conn["id.resp_h"].astype(str).apply(lambda ip: ip_zone(ip) in ("external", "ipv6"))
    flows = conn[mask]
    if flows.empty:
        return None

    # Aggregate top flows
    agg = (
        flows.groupby(["id.orig_h", "id.resp_h"])
        .size()
        .reset_index(name="count")
        .sort_values("count", ascending=False)
        .head(max_flows)
    )
    if agg.empty:
        return None

    # Unique nodes: sources first, then destinations
    sources = agg["id.orig_h"].unique().tolist()
    destinations = agg["id.resp_h"].unique().tolist()

    # Labels: sources plain, destinations with optional WHOIS (top N only)
    labels = sources[:]
    dest_labels = []
    whois_count = 0
    for dst in destinations:
        if do_whois and whois_count < whois_limit:
            whois = lookup_whois(dst, timeout=2.0)
            whois_count += 1
            short = whois if len(whois) < 40 else whois[:37] + "..."
            dest_labels.append(f"{dst}<br>{short}")
        else:
            dest_labels.append(dst)
    labels.extend(dest_labels)

    src_index = {ip: i for i, ip in enumerate(sources)}
    dst_index = {ip: len(sources) + i for i, ip in enumerate(destinations)}

    source_idx = [src_index[s] for s in agg["id.orig_h"]]
    target_idx = [dst_index[d] for d in agg["id.resp_h"]]
    values = agg["count"].tolist()

    fig = go.Figure(data=[go.Sankey(
        node=dict(
            pad=15,
            thickness=18,
            line=dict(color="black", width=0.4),
            label=labels,
            color=["#4da6ff"] * len(sources) + ["#ff8a65"] * len(destinations),
        ),
        link=dict(
            source=source_idx,
            target=target_idx,
            value=values,
            color="rgba(150,150,150,0.35)",
        )
    )])
    fig.update_layout(
        title="Source → External Destination Flows",
        font_size=11,
        height=520,
        margin=dict(l=10, r=10, t=40, b=10),
    )
    return fig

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

def linkify_attack(text: str) -> str:
    """Turn MITRE ATT&CK technique IDs into clickable links."""
    def repl(m):
        full = m.group(0)
        # Already linked?
        if text[max(0, m.start()-1):m.start()] == "[":
            return full
        tid = m.group(1)
        sub = m.group(2)
        if sub:
            url = f"https://attack.mitre.org/techniques/{tid}/{sub}/"
            label = f"{tid}.{sub}"
        else:
            url = f"https://attack.mitre.org/techniques/{tid}/"
            label = tid
        return f"[{label}]({url})"
    # Match T followed by 4 digits, optional .3 digits
    return re.sub(r"\b(T\d{4})(?:\.(\d{3}))?\b", repl, text)

def strip_reasoning(text: str) -> str:
    """Aggressively remove chain-of-thought; keep only the final structured section."""
    if not text:
        return ""
    # Remove complete <think>...</think> blocks
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL | re.IGNORECASE)
    # Remove anything before a closing </think> (handles unclosed or partial thinking)
    text = re.sub(r".*?</think>", "", text, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"```thinking.*?```", "", text, flags=re.DOTALL | re.IGNORECASE)

    # Keep only from the LAST occurrence of a real section header
    matches = list(re.finditer(r"(?im)^##\s*(Findings|MITRE ATT&CK Mapping|MITRE|Summary)", text))
    if matches:
        text = text[matches[-1].start():]

    lines = text.splitlines()
    cleaned = []
    skip_prefixes = (
        "here's a thinking", "here is a thinking", "thinking process:",
        "analyze user request", "examine provided", "synthesize findings",
        "now map to", "let's draft", "let me ", "i need to", "i'll ",
        "output only", "no reasoning", "no preamble", "return only",
        "use historical", "let's analyze", "analysis:",
        "requirements:", "user wants", "given the", "however,", "but then",
        "the user ", "the prompt ", "re-reading", "let me ", "i should ",
        "check if", "double-check", "to be safe", "one thing:",
    )
    for line in lines:
        lower = line.strip().lower()
        if any(lower.startswith(p) for p in skip_prefixes):
            continue
        if lower.startswith(("1.", "2.", "3.", "4.", "5.", "6.")) and any(
            w in lower for w in ("analyze", "examine", "map", "draft", "structure", "identify", "compare")
        ):
            continue
        cleaned.append(line)

    return "\n".join(cleaned).strip()

def summarize(text, historical_context=""):
    if not text.strip():
        return "No recent data."
    hist = f"\n\nHistorical context from MemPalace:\n{historical_context}" if historical_context else ""
    log_blob = text[:12000]

    # --- Call 1: Findings ---
    findings_prompt = f"""Analyze these Zeek logs and produce ONLY a ## Findings section.

Requirements:
- Start directly with ## Findings
- Bullet list of notable security observations covering all log types (conn, notice, weird, http, dns, files, ssl, etc.)
- Call out unusual ports, one-way flows (S0), high volume, rare destinations, protocol anomalies
- Compare against historical context when available and highlight deviations
- No thinking process, no preamble, no MITRE section

Logs:
{log_blob}{hist}"""

    # --- Call 2: MITRE (uses the findings) ---
    mitre_prompt_template = """Based on the Findings below, produce ONLY a ## MITRE ATT&CK Mapping section.

Requirements:
- Start directly with ## MITRE ATT&CK Mapping
- For each significant finding, list potential MITRE ATT&CK techniques (tactic + technique ID + name)
- Note known associations for external IPs/domains (CDN, cloud, known C2 patterns) when relevant
- No thinking process, no preamble, no Findings section

Findings:
{findings}
"""

    try:
        # Findings call
        r1 = client.chat.completions.create(
            model=MODEL,
            messages=[
                {"role": "system", "content": "You are a cybersecurity analyst. Output ONLY the ## Findings section. Start your response with ## Findings. Do not include any thinking, analysis steps, or preamble."},
                {"role": "user", "content": findings_prompt}
            ],
            temperature=0.1,
            max_tokens=16000
        )
        findings_raw = r1.choices[0].message.content or ""
        findings = strip_reasoning(findings_raw) or findings_raw

        # MITRE call
        r2 = client.chat.completions.create(
            model=MODEL,
            messages=[
                {"role": "system", "content": "You are a cybersecurity analyst. Output ONLY the ## MITRE ATT&CK Mapping section. Start your response with ## MITRE ATT&CK Mapping. Do not include any thinking, analysis steps, or preamble."},
                {"role": "user", "content": mitre_prompt_template.format(findings=findings)}
            ],
            temperature=0.1,
            max_tokens=16000
        )
        mitre_raw = r2.choices[0].message.content or ""
        mitre = strip_reasoning(mitre_raw) or mitre_raw

        # Force clean section headers
        if not findings.strip().startswith("## Findings"):
            findings = "## Findings\n" + findings.strip()
        if not mitre.strip().startswith("## MITRE"):
            mitre = "## MITRE ATT&CK Mapping\n" + mitre.strip()

        final = f"{findings}\n\n{mitre}".strip()
        raw_combined = f"=== FINDINGS RAW ===\n{findings_raw}\n\n=== MITRE RAW ===\n{mitre_raw}"

        # Persist full output
        try:
            ts = utcnow().strftime("%Y%m%dT%H%M%SZ")
            md = f"# Zeek Summary — {ts}\n\n## Cleaned (shown in UI)\n\n{final}\n\n## Full model output\n\n{raw_combined}\n"
            FULL_MD.write_text(md)
            (FULL_DIR / f"summary_{ts}.md").write_text(md)
        except Exception:
            pass
        return final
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

def render_log_table(title: str, df: pd.DataFrame, status: str, msg: str | None, prefer_cols: list[str], height=220, expanded=False):
    icon = status_icon(status)
    label = f"{icon} {title}"
    with st.expander(label, expanded=expanded):
        if msg:
            st.caption(msg)
        if not df.empty:
            cols = [c for c in prefer_cols if c in df.columns]
            if not cols:
                cols = list(df.columns)[:8]
            st.dataframe(df[cols].head(30), height=height)
        else:
            st.info("No data")

# Sidebar controls (collapsible)
with st.sidebar:
    with st.expander("Graph Controls", expanded=True):
        layout = st.selectbox("Layout", ["force", "radial", "hierarchical", "grid", "community"], index=0)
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
        do_whois = st.checkbox("WHOIS on Sankey (top 10, 2s timeout)", value=False)

    with st.expander("Timeline", expanded=False):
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

    with st.expander("vLLM Metrics", expanded=True):
        m = fetch_vllm_metrics()
        if "error" in m:
            st.warning(f"vLLM metrics unavailable: {m['error']}")
        else:
            c1, c2 = st.columns(2)
            c1.metric("Prompt tokens", f"{int(m['prompt_tokens'] or 0):,}")
            c2.metric("Gen tokens", f"{int(m['generation_tokens'] or 0):,}")
            if m.get("kv_cache_perc") is not None:
                st.metric("KV cache", f"{m['kv_cache_perc']*100:.1f}%")
            if m.get("prefix_hit_rate") is not None:
                st.metric("Prefix cache hit", f"{m['prefix_hit_rate']*100:.1f}%")
            st.caption(
                f"Running: {int(m.get('requests_running') or 0)}  ·  "
                f"Waiting: {int(m.get('requests_waiting') or 0)}  ·  "
                f"Preemptions: {int(m.get('preemptions') or 0)}"
            )

    with st.expander("Memory / Status", expanded=False):
        if mempalace_available():
            if MEMPALACE_TOKEN:
                st.success(f"MemPalace enabled (token len: {len(MEMPALACE_TOKEN)})")
            else:
                st.warning("MemPalace enabled but no token")
        else:
            st.info("MemPalace disabled")


def pcap_to_conn_df(pcap_bytes: bytes) -> pd.DataFrame:
    """Parse PCAP into a connection-like DataFrame (no artificial limits)."""
    import tempfile, os
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
        f.write(pcap_bytes)
        tmp = f.name
    try:
        packets = rdpcap(tmp)
    except Exception as e:
        return pd.DataFrame({"error": [str(e)]})
    finally:
        try:
            os.unlink(tmp)
        except Exception:
            pass

    rows = []
    for pkt in packets:
        if IP in pkt:
            ip = pkt[IP]
            proto = "tcp" if TCP in pkt else ("udp" if UDP in pkt else "ip")
            sport = int(pkt[TCP].sport) if TCP in pkt else (int(pkt[UDP].sport) if UDP in pkt else 0)
            dport = int(pkt[TCP].dport) if TCP in pkt else (int(pkt[UDP].dport) if UDP in pkt else 0)
            rows.append({
                "id.orig_h": ip.src,
                "id.resp_h": ip.dst,
                "id.orig_p": sport,
                "id.resp_p": dport,
                "proto": proto,
                "orig_bytes": len(pkt),
                "resp_bytes": 0,
                "conn_state": "S0",
                "service": "",
                "ts": pd.Timestamp.utcnow(),
            })
        elif IPv6 in pkt:
            ip = pkt[IPv6]
            proto = "tcp" if TCP in pkt else ("udp" if UDP in pkt else "ipv6")
            sport = int(pkt[TCP].sport) if TCP in pkt else (int(pkt[UDP].sport) if UDP in pkt else 0)
            dport = int(pkt[TCP].dport) if TCP in pkt else (int(pkt[UDP].dport) if UDP in pkt else 0)
            rows.append({
                "id.orig_h": ip.src,
                "id.resp_h": ip.dst,
                "id.orig_p": sport,
                "id.resp_p": dport,
                "proto": proto,
                "orig_bytes": len(pkt),
                "resp_bytes": 0,
                "conn_state": "S0",
                "service": "",
                "ts": pd.Timestamp.utcnow(),
            })
    if not rows:
        return pd.DataFrame()
    return pd.DataFrame(rows)

tab_live, tab_static = st.tabs(["Live Traffic", "Static Analysis (PCAP)"])

with tab_static:
    st.subheader("Upload a PCAP for one-shot analysis")
    st.caption("Ephemeral — results are not written to MemPalace or the timeline. Max 500 MB.")
    uploaded = st.file_uploader("PCAP file", type=["pcap", "pcapng", "cap"], key="pcap_uploader")
    if uploaded is not None:
        with st.spinner("Parsing PCAP..."):
            conn = pcap_to_conn_df(uploaded.getvalue())
            if "error" in conn.columns:
                st.error(conn["error"].iloc[0])
            elif conn.empty:
                st.info("No IP traffic found in PCAP.")
            else:
                st.caption(f"Parsed {len(conn):,} packets / connections")

                # Force-directed graph
                st.subheader("Network Graph")
                nodes, links, zones = build_d3_graph(conn, max_edges=300)
                if nodes and links:
                    st_d3_network(
                        nodes=nodes,
                        links=links,
                        zones=zones,
                        layout="force",
                        show_hulls=True,
                        show_particles=True,
                        show_search=True,
                        height=520,
                    )
                else:
                    st.info("No edges for graph")

                # Sankey
                st.subheader("Source → Destination Flows")
                sankey_fig = build_sankey(conn, max_flows=60, do_whois=False)
                if sankey_fig:
                    st.plotly_chart(sankey_fig, use_container_width=True)
                else:
                    st.info("No external flows for Sankey")

                # Connection table
                render_log_table(
                    "Connections from PCAP",
                    conn,
                    "ok",
                    None,
                    ["id.orig_h", "id.resp_h", "id.resp_p", "proto", "orig_bytes", "conn_state"],
                    height=320,
                    expanded=True,
                )

                # LLM summary (capped text for prompt size)
                with st.spinner("Summarizing..."):
                    sample = conn.head(2000)
                    blob = sample.to_string(index=False)
                    summary = summarize(blob, historical_context="")
                    st.subheader("LLM Summary")
                    st.markdown(linkify_attack(summary))

placeholder = st.empty()
while True:
    with placeholder.container():
        with tab_live:
            all_logs = discover_logs()
            conn, conn_status, conn_msg = load_log("conn") if "conn" in all_logs else (pd.DataFrame(), "empty", "conn.log not found")
            notice, notice_status, notice_msg = load_log("notice") if "notice" in all_logs else (pd.DataFrame(), "empty", "notice.log not found")
            extra_names = [n for n in all_logs if n not in ("conn", "notice")]
            extras = {name: load_log(name) for name in extra_names}

            st.subheader("Network Graph")
            st.caption("Drag nodes to pin · Search with / · Zones: blue=internal IPv4, orange=external IPv4, purple=IPv6")

            if not conn.empty:
                active_zones = set(zone_filter) if zone_filter else set()
                nodes, links, zones = build_d3_graph(
                    conn,
                    max_edges=max_edges,
                    zone_filter=active_zones if active_zones else None,
                )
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
                    st.info("No connections match the selected zones")
            else:
                st.info("No connection data for graph")

            c1, c2 = st.columns(2)
            with c1:
                render_log_table(
                    "Recent Connections",
                    conn,
                    conn_status,
                    conn_msg,
                    ["ts", "id.orig_h", "id.resp_h", "id.resp_p", "proto", "service", "orig_bytes", "resp_bytes", "conn_state"],
                    height=280,
                    expanded=True,
                )

            with c2:
                render_log_table(
                    "Notices",
                    notice,
                    notice_status,
                    notice_msg,
                    ["ts", "note", "msg", "src", "dst", "p"],
                    height=280,
                    expanded=True,
                )

            # Sankey: source → external destination (with WHOIS)
            st.subheader("Traffic Flows (Sankey)")
            st.caption("Left = source IPs · Right = external destinations (labeled with WHOIS/network name) · Width = connection count")
            sankey_fig = build_sankey(conn, do_whois=do_whois)
            if sankey_fig is not None:
                st.plotly_chart(sankey_fig, use_container_width=True)
            else:
                st.info("No external destination flows in the current window")

            if extra_names:
                st.subheader("Additional Logs")
                st.caption(f"Discovered {len(extra_names)} log(s) in {ZEEK_DIR}  ·  🟢 data in last {WINDOW_MIN} min  ·  🟡 older data only  ·  🔴 empty")
                for name in extra_names:
                    df, status, msg = extras[name]
                    prefer = PREFER_MAP.get(name, [])
                    render_log_table(name.upper(), df, status, msg, prefer, height=260, expanded=False)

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

            st.subheader("LLM Summary")

            if selected_idx is not None and selected_idx > 0:
                hist = past[selected_idx]
                st.info(f"Historical summary from {hist['timestamp'][:19].replace('T', ' ')} UTC")
                st.markdown(linkify_attack(hist["summary"]))
            else:
                with st.spinner("Summarizing..."):
                    summary = summarize(blob, historical)
                    st.markdown(linkify_attack(summary))
                    # Full model output (reasoning + details) in a dropdown
                    if FULL_MD.exists():
                        with st.expander("Full model output (reasoning + details)", expanded=False):
                            st.markdown(FULL_MD.read_text())
                            st.download_button(
                                "Download full summary (.md)",
                                FULL_MD.read_text(),
                                file_name=FULL_MD.name,
                                mime="text/markdown",
                                key=f"download_latest_full_{utcnow().strftime('%H%M%S%f')}",
                            )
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
                    raw = mempalace_call("mempalace_search", {"query": " ".join(top_hosts[:3]) or "zeek", "wing": "zeek", "limit": 3}) if mempalace_available() else None
                    st.code(str(raw)[:1000] if raw else "(empty result)")

            st.caption(
                f"Updated {datetime.now().strftime('%H:%M:%S')}  |  "
                f"Window: last {WINDOW_MIN} min  |  "
                f"Refresh every {REFRESH // 60} min  |  "
                f"Model: {MODEL}"
            )

        time.sleep(REFRESH)

