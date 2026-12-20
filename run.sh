#!/usr/bin/env bash
# Uso: ./run.sh <pasta-do-caso> [comando]      ex.: ./run.sh ~/lab/LAB-BRUTEFORCE-001
#   Rede: por padrão --network host (o contêiner enxerga a rede host-only do VirtualBox,
#   como se fosse o próprio Kali). Isso só funciona com Docker rodando em Linux.
set -euo pipefail
IMG="${LAB_IMAGE:-bruteforce-lab:1}"
PASTA="${1:?uso: ./run.sh <pasta-do-caso> [comando]}"; shift || true
mkdir -p "$PASTA"; PASTA="$(cd "$PASTA" && pwd)"
args=(--rm -it --network host
      -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" -e TZ="${TZ:-America/Sao_Paulo}"
      -v "$PASTA":/case -v bruteforce-lab-home:/root)
exec docker run "${args[@]}" "$IMG" "$@"
