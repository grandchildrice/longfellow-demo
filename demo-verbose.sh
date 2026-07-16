#!/usr/bin/env bash
# 同上 + ライブラリ内部の ZK パイプラインのログも表示。
set -euo pipefail
docker run --rm longfellow-zk-demo ./mdoc_demo -v
