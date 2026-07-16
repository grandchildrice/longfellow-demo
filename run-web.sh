#!/usr/bin/env bash
# Web デモを起動する。ブラウザで http://localhost:8080 を開く（回路生成に数秒）。
set -euo pipefail
PORT="${1:-8080}"
echo "起動中…  ブラウザで http://localhost:${PORT} を開いてください"
docker run --rm -p "${PORT}:8080" longfellow-zk-demo python3 /web/server.py
