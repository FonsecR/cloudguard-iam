#!/usr/bin/env bash
set -euo pipefail

echo "[*] Subindo LocalStack (IAM + STS)..."
docker compose up -d

echo "[*] Aguardando LocalStack ficar saudável..."
until curl -sf http://localhost:4566/_localstack/health >/dev/null; do
  sleep 2
done

python3 lab/setup_lab.py
