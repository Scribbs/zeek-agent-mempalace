# Zeek Agent with MemPalace Long-Term Memory

Fork of [Scribbs/zeek-agent](https://github.com/Scribbs/zeek-agent) with **MemPalace** integration for persistent memory of network activity. This enables the agent to baseline normal traffic and surface true anomalies over time.

## Key Addition: MemPalace

[MemPalace](https://github.com/MemPalace/mempalace) provides local-first, verbatim long-term memory (wings / rooms / drawers + knowledge graph + semantic search). In this deployment:

- Each LLM summary is stored in MemPalace.
- Before generating a new summary, the agent retrieves relevant historical context (same hosts, similar patterns, recent baselines).
- The prompt includes that context so the model can compare the current window vs. history.

## Quick Start (same as original + MemPalace)

1. Copy `.env.example` to `.env` and set your cluster IPs, HF_TOKEN, etc.
2. Start the vLLM/Ray cluster as usual (`docker-compose.vllm.yml` + `start-vllm.sh`).
3. Start the analysis stack (now includes MemPalace):

```bash
docker compose -f docker-compose.analysis.yml up -d --build
```

MemPalace data persists in the `mempalace-data` volume. The MCP endpoint is available inside the network at `http://mempalace:8080/mcp`.

## How Memory Improves Anomaly Detection

- Stores past summaries and key observations.
- Retrieves context for top talkers / unusual ports before summarizing.
- Allows the model to say “this is 3× normal volume for this host” or “first time this external IP has been seen”.

See the original repo for full deployment details of the Ray + vLLM + NemoClaw/OpenShell stack.

## Files Changed

- `docker-compose.analysis.yml` — adds MemPalace service
- `summarizer/app.py` — queries and writes to MemPalace
- `summarizer/Dockerfile` — adds `httpx` for MCP/HTTP calls
- `.env.example` — new `MEMPALACE_URL` variable
