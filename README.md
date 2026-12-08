<div align="center">

# Zeek Agent

**Multi-node vLLM (Ray) + MemPalace long-term memory + interactive Streamlit UI**

Near-real-time Zeek log summarization, network graphing, and temporal anomaly detection on a clustered DGX Spark (GB10) pair.

</div>

> **Single-node branch**  
> This branch adds a single-GB10 path for when the second node is unavailable.  
> Default model: `nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-NVFP4` (efficient on one GB10).  
> Use `./deploy-single.sh` (or the compose file below) instead of the multi-node `deploy.sh`.

## System Architecture

![Zeek Agent Architecture](images/zeek-agent-architecture.jpg)

The system continuously ingests network traffic via Zeek, analyzes recent windows with a large language model, stores every summary in long-term memory (MemPalace), and presents an interactive Streamlit UI with a live network graph, connection tables, notices, and a timeline of past analyses.

### Components

| Layer | Component | Role |
|-------|-----------|------|
| **Capture** | Zeek (host network) | Packet capture on the chosen interface; writes `conn.log`, `notice.log`, and other logs to a shared volume |
| **Analysis UI** | Streamlit summarizer | Parses the last N minutes of logs, renders an interactive D3 network graph (internal / external / IPv6 zones), calls the LLM for Findings + MITRE ATT&CK mappings, and displays a timeline of stored summaries |
| **Inference** | vLLM | Serves an OpenAI-compatible endpoint (multi-node: 120B Super on Ray TP=2; single-node: Lightning 30B-A3B) |
| **Long-term memory** | MemPalace MCP server | Stores every LLM summary as a drawer; retrieves historical context for the current top talkers so the model can compare against baseline |
| **Orchestration** | `deploy.sh` / `deploy-single.sh` + compose files | Brings up vLLM (and optionally NemoClaw/OpenShell), then starts the analysis stack |

### Data Flow

1. Zeek captures traffic and writes logs.
2. The summarizer loads the recent window, extracts top hosts, and queries MemPalace for prior context.
3. The current log snippet + historical context is sent to the vLLM endpoint.
4. The model returns a structured security summary with Findings and MITRE ATT&CK technique mappings.
5. The summary is stored locally (`summaries.jsonl`) and written into MemPalace for future retrieval.
6. The Streamlit UI refreshes every 5 minutes (configurable) and lets the operator scrub the timeline.

### Analysis Output

Each LLM summary is structured for operational use:

- **Findings** — concise bullets covering connection patterns, notices, protocol anomalies, unusual ports, one-way (S0) flows, and other notable activity across all available Zeek logs.
- **MITRE ATT&CK Mapping** — for significant findings, the model maps observed behavior to relevant ATT&CK tactics and techniques (ID + name), using its knowledge of the framework and common external indicators. Historical context from MemPalace is used to highlight deviations from baseline.

## Quick Start

### Prerequisites

- Docker + NVIDIA Container Toolkit
- Hugging Face token with access to the Nemotron model
- Zeek logs directory on the host (or an NFS mount)

### 1. Configure

```bash
cp .env.example .env
# Edit .env — set HF_TOKEN, ZEEK_IFACE, MEMPALACE_TOKEN, etc.
# VLLM_MODEL defaults to the Lightning 30B on this branch.
```

### 2. Deploy (single-node)

```bash
git checkout single-node
chmod +x deploy-single.sh
./deploy-single.sh
# or skip NemoClaw onboard:
# ./deploy-single.sh --skip-onboard
```

This uses `docker-compose.vllm-single.yml` (tensor-parallel-size=1, no Ray) with the Lightning 30B model.

### 3. Access the UI

- **Streamlit UI**: `http://<node-ip>:8501`
- **vLLM API**: `http://<node-ip>:8000/v1`
- **MemPalace MCP**: `http://<node-ip>:8080/mcp` (bearer token required)

## Single-Node Operation

When only one GB10 is available:

```bash
./deploy-single.sh
```

**Model:** `nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-NVFP4`  
Optimized for single GB10 (NVFP4, ~30B total / ~3B active). Much lower memory pressure and higher throughput than the 120B Super.

When the second node returns, switch back to `main` and use the normal multi-node `deploy.sh` flow with the 120B model if desired.

## Configuration Reference

Key environment variables (see `.env.example`):

| Variable | Default (this branch) | Description |
|----------|------------------------|-------------|
| `VLLM_MODEL` | Nemotron 3.5 Lightning 30B-A3B NVFP4 | Model served by vLLM |
| `VLLM_PORT` | `8000` | vLLM listen port |
| `ZEEK_IFACE` | `eth0` | Interface Zeek captures on |
| `ZEEK_LOG_DIR` | `/opt/zeek/logs` | Host path mounted into both Zeek and the summarizer |
| `REFRESH_SECONDS` | `300` | UI / summary refresh interval |
| `LOG_WINDOW_MINUTES` | `15` | How far back to look in the logs |
| `MEMPALACE_TOKEN` | `change-me-please` | Bearer token for the MemPalace MCP endpoint |
| `MEMPALACE_URL` | `http://mempalace:8080/mcp` | Internal MCP endpoint used by the summarizer |

## MemPalace Long-Term Memory

MemPalace gives the agent persistent memory of network activity:

- Every successful summary is filed as a drawer in the `zeek` wing / `summaries` room.
- Before generating a new summary the agent retrieves the most relevant prior drawers for the current top talkers.
- The historical context is injected into the prompt so the model can highlight deviations from baseline (new external IPs, unusual ports, volume changes, etc.).

Data persists in the `mempalace-data` volume. The init script (`mempalace-init.sh`) ensures the palace path and Chroma collection exist on every start.

## Project Layout

```
.
├── deploy.sh                      # Full cluster bring-up (main branch)
├── deploy-single.sh               # Single-GB10 bring-up (this branch)
├── start-vllm.sh                  # Launches vLLM inside the Ray head (multi-node)
├── docker-compose.vllm.yml         # Ray head + worker profiles
├── docker-compose.vllm-single.yml  # Single-node vLLM (Lightning 30B default)
├── docker-compose.analysis.yml     # Zeek + MemPalace + Streamlit
├── mempalace-init.sh              # Ensures palace + collection on start
├── Dockerfile.vllm-ray             # Custom image with Ray pre-installed
├── .env.example
└── summarizer/
    ├── Dockerfile
    └── app.py                      # Streamlit app (graph, timeline, MemPalace, LLM)
```

## Related

- Original Zeek agent (without MemPalace): [Scribbs/zeek-agent](https://github.com/Scribbs/zeek-agent)
- [NemoClaw](https://docs.nvidia.com/nemoclaw/latest/)
- [OpenShell](https://docs.nvidia.com/openshell/)
- [Ray](https://docs.ray.io/)
- [MemPalace](https://github.com/MemPalace/mempalace)

---

*Built for practical, on-premises network defense acceleration using NVIDIA DGX Spark, vLLM, and long-term agent memory.*
