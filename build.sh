#!/usr/bin/env bash
# Docker イメージをビルドする (初回のみ数分)。
set -euo pipefail
cd "$(dirname "$0")"
COMMIT="$(cat .longfellow-commit)"
docker build --build-arg LONGFELLOW_COMMIT="$COMMIT" -t longfellow-zk-demo .
echo
echo "done. 次で実行:  ./demo.sh"
