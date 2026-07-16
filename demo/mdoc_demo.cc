// Longfellow ZK — mDL 属性のゼロ知識証明デモ (standalone).
//
// 実データの mDL (ISO 18013-5, 発行者署名 = ECDSA-P256 + SHA-256) に対して、
// 「age_over_18 = true」だけを、生年月日など他の情報を一切明かさずに ZK 証明し、
// 検証者がそれを受理するまでを 1 回だけ実行して所要時間・証明サイズを表示する。
//
//   mdoc_demo        通常 (要点のみ表示)
//   mdoc_demo -v     詳細 (ライブラリ内部の ZK パイプラインのログも表示)

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "circuits/mdoc/mdoc_zk.h"
#include "circuits/mdoc/mdoc_examples.h"
#include "circuits/mdoc/mdoc_test_attributes.h"
#include "util/log.h"

namespace proofs {
namespace {

using Clock = std::chrono::steady_clock;

double ms_since(Clock::time_point t0) {
  return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
}

int demo(bool verbose) {
  set_log_level(verbose ? INFO : WARNING);

  // 実データ: 最初の ISO 18013-5 mDL サンプル (age_over_18 を含む)。
  const MdocTests& m = mdoc_tests[0];
  const RequestedAttribute attr = test::age_over_18;
  const ZkSpecStruct& zk = kZkSpecs[0];

  printf("\n=== Longfellow ZK — mDL 属性のゼロ知識証明デモ ===\n");
  printf("対象         : ISO 18013-5 mDL (発行者署名 = ECDSA-P256 + SHA-256)\n");
  printf("証明する主張 : age_over_18 = true  (生年月日は開示しない)\n");
  printf("発行者は変更不要 (既存の署名済み mDL をそのまま ZK 化)\n\n");

  // 1) 回路生成 (検証者と証明者で 1 回だけ共有すればよい)
  uint8_t* circuit = nullptr;
  size_t circuit_len = 0;
  auto t = Clock::now();
  if (generate_circuit(&zk, &circuit, &circuit_len) !=
      CIRCUIT_GENERATION_SUCCESS) {
    fprintf(stderr, "ERROR: 回路生成に失敗しました\n");
    return 1;
  }
  printf("[1/3] 回路生成   : %8.0f ms  (%zu bytes, 1 回だけ)\n",
         ms_since(t), circuit_len);

  // 2) 証明生成 (証明者 = mDL 保持者の端末で実行する処理)
  uint8_t* proof = nullptr;
  size_t proof_len = 0;
  t = Clock::now();
  MdocProverErrorCode pr = run_mdoc_prover(
      circuit, circuit_len, m.mdoc, m.mdoc_size, m.pkx.as_pointer,
      m.pky.as_pointer, m.transcript, m.transcript_size, &attr, 1,
      (const char*)m.now, &proof, &proof_len, &zk);
  if (pr != MDOC_PROVER_SUCCESS) {
    fprintf(stderr, "ERROR: 証明生成に失敗しました (code=%d)\n", pr);
    free(circuit);
    return 1;
  }
  printf("[2/3] 証明生成   : %8.0f ms  (証明サイズ %zu bytes)\n",
         ms_since(t), proof_len);

  // 3) 検証 (検証者 = 提示先。証明と公開情報だけで判定できる)
  t = Clock::now();
  MdocVerifierErrorCode vr = run_mdoc_verifier(
      circuit, circuit_len, m.pkx.as_pointer, m.pky.as_pointer, m.transcript,
      m.transcript_size, &attr, 1, (const char*)m.now, proof, proof_len,
      m.doc_type, &zk);
  printf("[3/3] 検証       : %8.0f ms  ->  %s\n", ms_since(t),
         vr == MDOC_VERIFIER_SUCCESS ? "OK (受理)" : "NG (拒否)");

  printf("\n結果: %s\n",
         vr == MDOC_VERIFIER_SUCCESS
             ? "生年月日を明かさずに『18 歳以上』を証明し、検証者が受理した。"
             : "検証に失敗しました。");

  free(circuit);
  free(proof);
  return vr == MDOC_VERIFIER_SUCCESS ? 0 : 1;
}

}  // namespace
}  // namespace proofs

int main(int argc, char** argv) {
  bool verbose = (argc > 1 && std::strcmp(argv[1], "-v") == 0);
  return proofs::demo(verbose);
}
