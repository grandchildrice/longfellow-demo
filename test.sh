#!/usr/bin/env bash
# 公式テスト一式 (多数の実 mDL で prove/verify、bad_proofs の拒否も検証)。
set -euo pipefail
docker run --rm longfellow-zk-demo ./mdoc_zk_test
