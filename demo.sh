#!/usr/bin/env bash
# 実データの mDL に対して age_over_18 を ZK 証明→検証する (要点表示)。
set -euo pipefail
docker run --rm longfellow-zk-demo ./mdoc_demo
