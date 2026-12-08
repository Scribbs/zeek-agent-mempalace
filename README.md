<div align="center">

# Zeek Agent

**Multi-node vLLM (Ray) + MemPalace long-term memory + interactive Streamlit UI**

Near-real-time Zeek log summarization, network graphing, and temporal anomaly detection on a clustered DGX Spark (GB10) pair.

</div>

> **Single-node branch**  
> This branch adds a single-GB10 path for when the second node is unavailable.  
> Use `./deploy-single.sh` (or the compose file below) instead of the multi-node `deploy.sh`.

## System Architecture

![Zeek Agent Architecture](images/zeek-agent-architecture.jpg)

The system continuously ingests network traffic via Zeek, analyzes recent windows with a large language model running across two DGX Spark nodes, stores every summary in long-term memory (MemPalace), and presents an interactive Streamlit UI with a live network graph, connection tables, notices, and a timeline of past analyses.

### Components

| Layer | Component | Role |
|-------|-----------|------|
| **Capture** | Zeek (host network) | Packet capture on the chosen interface; writes `conn.log`, `notice.log`, and other logs to a shared volume |
| **Analysis UI** | Streamlit summarizer | Parses the last N minutes of logs, renders an interactive D3 network graph (internal / external / IPv6 zones), calls the LLM, and displays a timeline of stored summaries |
| **Inference** | vLLM + Ray (2× GB10) | Serves `nvidia/NVIDIA-Nemotron-3.5-Super-VL-120B-A12B-NVFP4` with tensor-parallel-size=2 via an OpenAI-compatible API |
| **Long-term memory** | MemPalace MCP server | Stores every LLM summary as a drawer; retrieves historical context for the current top talkers so the model can compare against baseline |
| **Orchestration** | `deploy.sh` + compose files | Brings up the Ray cluster, starts vLLM, optionally onboards NemoClaw/OpenShell, then starts the analysis stack |

### Data Flow

1. Zeek captures traffic and writes logs.
2. The summarizer loads the recent window, extracts top hosts, and queries MemPalace for prior context.
3. The current log snippet + historical context is sent to the vLLM endpoint.
4. The model returns a concise bullet-list security summary.
5. The summary is stored locally (`summaries.jsonl`) and written into MemPalace for future retrieval.
6. The Streamlit UI refreshes every 5 minutes (configurable) and lets the operator scrub the timeline.

## Quick Start

### Prerequisites

- Two DGX Spark (GB10) nodes on the same fabric (RoCE/Ethernet)
- Docker + NVIDIA Container Toolkit on both
- Hugging Face token with access to the Nemotron model
- Zeek logs directory on the head node (or an NFS mount shared across nodes)

### 1. Configure

```bash
cp .env.example .env
# Edit .env — set HEAD_IP, NCCL_IF, HF_TOKEN, ZEEK_IFACE, MEMPALACE_TOKEN, etc.
```

### 2. Deploy the full stack (head node)

```bash
chmod +x deploy.sh start-vllm.sh mempalace-init.sh
./deploy.sh
```

On the worker node (after the head is up):

```bash
./deploy.sh --worker-only
```

The script:

1. Starts the Ray head
2. Waits for the second GPU to join
3. Launches vLLM inside the head container (`tensor-parallel-size=2`, Ray executor)
4. Optionally onboards NemoClaw/OpenShell against the vLLM endpoint
5. Starts the Zeek + MemPalace + Streamlit analysis stack

### 3. Access the UI

- **Streamlit UI**: `http://<head-ip>:8501`
- **vLLM API**: `http://<head-ip>:8000/v1`
- **MemPalace MCP**: `http://<head-ip>:8080/mcp` (bearer token required)

## Single-Node Operation (this branch)

When only one GB10 is available:

```bash
git checkout single-node
chmod +x deploy-single.sh
./deploy-single.sh
# or
./deploy-single.sh --skip-onboard
```

This uses `docker-compose.vllm-single.yml` (tensor-parallel-size=1, no Ray).

**Memory note:** The 120B NVFP4 model is large. If it fails to load on one GB10, lower `--max-model-len` (and/or `--gpu-memory-utilization`) in `docker-compose.vllm-single.yml`.

When the second node returns, switch back to `main` and use the normal `deploy.sh` flow.

## Configuration Reference

Key environment variables (see `.env.example`):

| Variable | Default | Description |
|----------|---------|-------------|
| `HEAD_IP` | auto | Fabric IP of the Ray head |
| `NCCL_IF` | `eth0` | Interface for NCCL/GLOO |
| `VLLM_MODEL` | Nemotron 3.5 Super VL 120B NVFP4 | Model served by vLLM |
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
├── deploy.sh                      # Full cluster bring-up
├── deploy-single.sh               # Single-GB10 bring-up (this branch)
├── start-vllm.sh                  # Launches vLLM inside the Ray head
├── docker-compose.vllm.yml         # Ray head + worker profiles
├── docker-compose.vllm-single.yml  # Single-node vLLM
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
