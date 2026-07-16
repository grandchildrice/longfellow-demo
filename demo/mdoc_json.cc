// Longfellow ZK — Web デモ用のバックエンド CLI (JSON 出力).
//
//   mdoc_json gencircuit <out>      回路を生成してファイルに保存 (起動時 1 回)
//   mdoc_json run <circuit> <scen>  シナリオを prove/verify して JSON を stdout に出力
//
// scen: honest (正直に 18+ を証明) / lie (未成年が 18+ と偽証) / tamper (証明を改ざん)
// ライブラリのログは stderr に出るため stdout は純粋な JSON になる。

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

bool write_file(const char* path, const uint8_t* buf, size_t n) {
  FILE* f = fopen(path, "wb");
  if (!f) return false;
  bool ok = fwrite(buf, 1, n, f) == n;
  fclose(f);
  return ok;
}

uint8_t* read_file(const char* path, size_t* n) {
  FILE* f = fopen(path, "rb");
  if (!f) return nullptr;
  fseek(f, 0, SEEK_END);
  long sz = ftell(f);
  fseek(f, 0, SEEK_SET);
  uint8_t* buf = (uint8_t*)malloc(sz);
  if (fread(buf, 1, sz, f) != (size_t)sz) {
    fclose(f);
    free(buf);
    return nullptr;
  }
  fclose(f);
  *n = (size_t)sz;
  return buf;
}

int gencircuit(const char* out) {
  set_log_level(ERROR);
  uint8_t* circuit = nullptr;
  size_t clen = 0;
  auto t = Clock::now();
  if (generate_circuit(&kZkSpecs[0], &circuit, &clen) !=
      CIRCUIT_GENERATION_SUCCESS) {
    printf("{\"ok\":false,\"error\":\"generate_circuit failed\"}\n");
    return 1;
  }
  double gen_ms = ms_since(t);
  bool ok = write_file(out, circuit, clen);
  free(circuit);
  printf("{\"ok\":%s,\"circuit_bytes\":%zu,\"gen_ms\":%.0f}\n",
         ok ? "true" : "false", clen, gen_ms);
  return ok ? 0 : 1;
}

int run(const char* circuit_path, const char* scenario) {
  set_log_level(ERROR);

  // シナリオごとに (mdoc, 主張する属性) を選ぶ。
  const MdocTests* m = &mdoc_tests[0];        // 実在フォーマットの mDL (18 歳以上)
  RequestedAttribute attr = test::age_over_18;
  bool tamper = false;
  const char* claim = "age_over_18";
  if (std::strcmp(scenario, "lie") == 0) {
    m = &mdoc_tests[6];                        // 実際には 18 歳未満の mDL
    attr = test::age_over_18;                  // それでも「18 歳以上」と偽証する
  } else if (std::strcmp(scenario, "tamper") == 0) {
    tamper = true;
  }

  size_t clen = 0;
  uint8_t* circuit = read_file(circuit_path, &clen);
  if (!circuit) {
    printf("{\"error\":\"circuit not found\"}\n");
    return 1;
  }

  uint8_t* proof = nullptr;
  size_t proof_len = 0;
  auto t = Clock::now();
  MdocProverErrorCode pr = run_mdoc_prover(
      circuit, clen, m->mdoc, m->mdoc_size, m->pkx.as_pointer, m->pky.as_pointer,
      m->transcript, m->transcript_size, &attr, 1, (const char*)m->now, &proof,
      &proof_len, &kZkSpecs[0]);
  double prove_ms = ms_since(t);
  bool prover_ok = (pr == MDOC_PROVER_SUCCESS);

  bool verifier_ok = false;
  double verify_ms = 0.0;

  if (prover_ok) {
    if (tamper && proof_len > 32) {
      // 証明の中央付近を数バイト壊す。
      for (size_t i = proof_len / 2; i < proof_len / 2 + 8; ++i) proof[i] ^= 0xff;
    }
    auto tv = Clock::now();
    MdocVerifierErrorCode vr = run_mdoc_verifier(
        circuit, clen, m->pkx.as_pointer, m->pky.as_pointer, m->transcript,
        m->transcript_size, &attr, 1, (const char*)m->now, proof, proof_len,
        m->doc_type, &kZkSpecs[0]);
    verify_ms = ms_since(tv);
    verifier_ok = (vr == MDOC_VERIFIER_SUCCESS);
  }

  const char* msg =
      !prover_ok
          ? "属性が署名と矛盾するため、証明を作れませんでした（偽証は不可）。"
          : (verifier_ok
                 ? "生年月日を明かさずに『18 歳以上』を証明し、検証者が受理しました。"
                 : "証明が改ざんされているため、検証者が拒否しました。");

  printf(
      "{\"scenario\":\"%s\",\"claim\":\"%s\",\"prover_ok\":%s,"
      "\"verifier_ok\":%s,\"prove_ms\":%.0f,\"verify_ms\":%.0f,"
      "\"proof_bytes\":%zu,\"circuit_bytes\":%zu,\"tampered\":%s,"
      "\"message\":\"%s\"}\n",
      scenario, claim, prover_ok ? "true" : "false",
      verifier_ok ? "true" : "false", prove_ms, verify_ms, proof_len, clen,
      tamper ? "true" : "false", msg);

  free(circuit);
  if (proof) free(proof);
  return 0;
}

}  // namespace
}  // namespace proofs

int main(int argc, char** argv) {
  if (argc == 3 && std::strcmp(argv[1], "gencircuit") == 0) {
    return proofs::gencircuit(argv[2]);
  }
  if (argc == 4 && std::strcmp(argv[1], "run") == 0) {
    return proofs::run(argv[2], argv[3]);
  }
  fprintf(stderr,
          "usage:\n  mdoc_json gencircuit <out>\n  mdoc_json run <circuit> "
          "<honest|lie|tamper>\n");
  return 2;
}
