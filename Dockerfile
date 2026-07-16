# Longfellow ZK — mDL 属性のゼロ知識証明デモ (CLI + Web、reproducible build)
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential clang cmake git ca-certificates python3 \
      libssl-dev libzstd-dev libgtest-dev libbenchmark-dev zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*

# 上流を固定コミットで取得 (再現性のため build.sh が .longfellow-commit を渡す)
ARG LONGFELLOW_COMMIT=90bb3c9ff4da4344161125553dac2fea58d55f40
WORKDIR /src
RUN git init longfellow-zk \
 && cd longfellow-zk \
 && git remote add origin https://github.com/google/longfellow-zk.git \
 && git fetch --depth 1 origin "${LONGFELLOW_COMMIT}" \
 && git checkout FETCH_HEAD

# デモ本体 (CLI と Web 用 JSON) を注入し、CMake ターゲットを追加
COPY demo/mdoc_demo.cc /src/longfellow-zk/lib/circuits/mdoc/mdoc_demo.cc
COPY demo/mdoc_json.cc /src/longfellow-zk/lib/circuits/mdoc/mdoc_json.cc
RUN { \
      printf '\nadd_executable(mdoc_demo mdoc_demo.cc)\ntarget_link_libraries(mdoc_demo mdoc_static crypto zstd)\n'; \
      printf 'add_executable(mdoc_json mdoc_json.cc)\ntarget_link_libraries(mdoc_json mdoc_static crypto zstd)\n'; \
    } >> /src/longfellow-zk/lib/circuits/mdoc/CMakeLists.txt

# Release ビルド (CLI デモ + Web 用 JSON + 公式テスト一式)
RUN cd /src/longfellow-zk \
 && CXX=clang++ cmake -D CMAKE_BUILD_TYPE=Release -S lib -B build --install-prefix /src/longfellow-zk/install \
 && cmake --build build --target mdoc_demo mdoc_json mdoc_zk_test -j "$(nproc)"

# Web フロント/バックエンド
COPY web /web

EXPOSE 8080
WORKDIR /src/longfellow-zk/build/circuits/mdoc
CMD ["./mdoc_demo"]
