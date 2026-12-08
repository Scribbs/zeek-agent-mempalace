#!/bin/bash
set -euo pipefail

IFACE="${ZEEK_IFACE:-wlP9s9}"
N="${ZEEK_WORKERS:-8}"

echo "Starting ${N} AF_PACKET workers on ${IFACE} (512MB buffers, ignore checksums)"

for i in $(seq 1 "$N"); do
  echo "Launching worker ${i}/${N}"
  zeek -C -i "af_packet::${IFACE}" local \
    -e "redef AF_Packet::buffer_size = 512*1024*1024; redef AF_Packet::enable_fanout = T;" &
done

# Keep container alive and reap children
wait
