#!/bin/bash
set -euo pipefail

IFACE="${ZEEK_IFACE:-wlP9s9}"
N="${ZEEK_WORKERS:-1}"
# BPF: IPv4 only (drops IPv6 to reduce volume/drops on Wi-Fi)
BPF="${ZEEK_BPF:-ip}"

echo "Starting ${N} AF_PACKET worker(s) on ${IFACE} (512MB buffer, -C, BPF='${BPF}')"

for i in $(seq 1 "$N"); do
  echo "Launching worker ${i}/${N}"
  zeek -C -i "af_packet::${IFACE}" local \
    -f "${BPF}" \
    -e "redef AF_Packet::buffer_size = 512*1024*1024; redef AF_Packet::enable_fanout = T;" &
done

wait
