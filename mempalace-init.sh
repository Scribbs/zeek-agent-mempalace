#!/bin/sh
set -e

PALACE=${MEMPALACE_PALACE_PATH:-/data/palace}
mkdir -p "$PALACE"

# Ensure the Chroma collection exists so search doesn't return "No palace found"
python3 - <<'PY'
import os
import chromadb
path = os.environ.get("MEMPALACE_PALACE_PATH", "/data/palace")
client = chromadb.PersistentClient(path=path)
client.get_or_create_collection("mempalace_drawers")
print(f"MemPalace collection ready at {path}")
PY

# Start the server
exec mempalace serve --host 0.0.0.0 --port 8080
