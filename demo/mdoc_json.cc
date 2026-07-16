// Longfellow ZK — Web デモ用のバックエンド CLI (JSON 出力).
//
//   mdoc_json gencircuit <out>      回路を生成してファイルに保存 (起動時 1 回)
//   mdoc_json inspect <scen>        シナリオで使う mDL の実データをパースして JSON 出力
//   mdoc_json run <circuit> <scen>  Witness生成→証明→(改ざん)→検証 を実測して JSON 出力
//
// scen: honest (正直に 18+ を証明) / lie (未成年 mDL で 18+ と偽証) / tamper (証明を改ざん)
// ライブラリのログは stderr に出るため stdout は純粋な JSON になる。

#include <openssl/sha.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include "circuits/mdoc/mdoc_examples.h"
#include "circuits/mdoc/mdoc_test_attributes.h"
#include "circuits/mdoc/mdoc_witness.h"
#include "circuits/mdoc/mdoc_zk.h"
#include "ec/p256.h"
#include "gf2k/gf2_128.h"
#include "util/log.h"

namespace proofs {
namespace {

using f_128 = GF2_128<>;
using Clock = std::chrono::steady_clock;

double ms_since(Clock::time_point t0) {
  return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
}

// ---------------------------------------------------------------- helpers

std::string hex(const uint8_t* p, size_t n) {
  static const char* d = "0123456789abcdef";
  std::string s;
  s.reserve(n * 2);
  for (size_t i = 0; i < n; ++i) {
    s += d[p[i] >> 4];
    s += d[p[i] & 0xf];
  }
  return s;
}

std::string json_escape(const std::string& in) {
  std::string s;
  for (unsigned char c : in) {
    if (c == '"' || c == '\\') {
      s += '\\';
      s += (char)c;
    } else if (c < 0x20) {
      char buf[8];
      snprintf(buf, sizeof(buf), "\\u%04x", c);
      s += buf;
    } else {
      s += (char)c;
    }
  }
  return s;
}

// CBOR アイテム 1 個のバイト長 (表示対象の単純型のみ対応)。
size_t cbor_item_len(const uint8_t* p, size_t avail) {
  if (avail == 0) return 0;
  uint8_t h = p[0];
  if (h == 0xf4 || h == 0xf5 || h == 0xf6 || h < 0x18) return 1;
  if (h == 0x18) return avail >= 2 ? 2 : avail;
  if (h == 0x19) return avail >= 3 ? 3 : avail;
  if (h >= 0x60 && h <= 0x77) return 1 + (size_t)(h - 0x60);
  if (h == 0x78 && avail >= 2) return 2 + (size_t)p[1];
  if (h == 0xd9 && avail >= 4) return 3 + cbor_item_len(p + 3, avail - 3);
  if (h == 0xc0 && avail >= 2) return 1 + cbor_item_len(p + 1, avail - 1);
  return avail > 8 ? 8 : avail;  // 未対応型は先頭だけ
}

// FullAttribute から属性値アイテムの位置と長さを得る。
// val_ind は "elementValue" キー文字列の内容位置を指すため、
// 値アイテムはその 12 バイト ("elementValue") 後から始まる。
void attr_value(const MdocTests* m, const FullAttribute& a, const uint8_t** vp,
                size_t* vn) {
  size_t start = a.val_ind + 12;
  size_t avail = m->mdoc_size > start ? m->mdoc_size - start : 0;
  *vp = m->mdoc + start;
  *vn = cbor_item_len(*vp, avail);
}

// mDL の属性値 (CBOR) を人間向け文字列に変換する。表示専用の簡易デコーダ。
std::string decode_cbor_value(const uint8_t* p, size_t n) {
  if (n == 0) return "";
  uint8_t h = p[0];
  auto tstr = [&](const uint8_t* q, size_t avail) -> std::string {
    if (avail == 0) return "";
    size_t len, off;
    if (q[0] >= 0x60 && q[0] <= 0x77) {
      len = q[0] - 0x60;
      off = 1;
    } else if (q[0] == 0x78 && avail >= 2) {
      len = q[1];
      off = 2;
    } else {
      return "";
    }
    if (off + len > avail) len = avail - off;
    return std::string((const char*)q + off, len);
  };
  if (h == 0xf5) return "true";
  if (h == 0xf4) return "false";
  if (h == 0xf6) return "null";
  if (h < 0x18) return std::to_string(h);
  if (h == 0x18 && n >= 2) return std::to_string(p[1]);
  if (h == 0x19 && n >= 3) return std::to_string(p[1] * 256 + p[2]);
  if (h >= 0x60 && h <= 0x78) return tstr(p, n);
  if (h == 0xd9 && n >= 4 && p[1] == 0x03 && p[2] == 0xec)  // tag 1004 full-date
    return tstr(p + 3, n - 3);
  if (h == 0xc0 && n >= 2)  // tag 0 tdate
    return tstr(p + 1, n - 1);
  return "(binary)";
}

// ---------------------------------------------------------------- scenarios

struct Scenario {
  const char* name;
  int mdoc_index;              // mdoc_tests[] の添字
  const MdocTests* m;
  RequestedAttribute claim;    // 検証者に主張する属性
  bool tamper;
  const char* mdoc_label;      // UI 表示用のカード名
};

// honest/tamper: 実属性 (氏名・生年月日・身長など) 入りの SPRIND Funke テスト mDL。
// lie: age_over_18 = false が署名済みの Canonical Playground テスト mDL。
bool pick_scenario(const char* name, Scenario* s) {
  if (std::strcmp(name, "honest") == 0) {
    *s = {"honest", 3, &mdoc_tests[3], test::age_over_18, false,
          "SPRIND Funke テスト mDL (Erika Mustermann)"};
    return true;
  }
  if (std::strcmp(name, "lie") == 0) {
    *s = {"lie", 6, &mdoc_tests[6], test::age_over_18, false,
          "Canonical Playground テスト mDL (18 歳未満)"};
    return true;
  }
  if (std::strcmp(name, "tamper") == 0) {
    *s = {"tamper", 3, &mdoc_tests[3], test::age_over_18, true,
          "SPRIND Funke テスト mDL (Erika Mustermann)"};
    return true;
  }
  return false;
}

// mDL をパースして JSON オブジェクト (文字列) を作る。
// 属性・発行者署名・MSO など、すべて実バイト列から取り出した実データ。
std::string mdoc_json_obj(const Scenario& s) {
  const MdocTests* m = s.m;
  ParsedMdoc pm;
  std::string out = "{";
  out += "\"index\":" + std::to_string(s.mdoc_index);
  out += ",\"label\":\"" + json_escape(s.mdoc_label) + "\"";
  out += ",\"bytes\":" + std::to_string(m->mdoc_size);
  out += ",\"doc_type\":\"" + json_escape(m->doc_type) + "\"";
  out += ",\"now\":\"" + json_escape((const char*)m->now) + "\"";
  out += ",\"issuer_pkx\":\"" + std::string(m->pkx.as_pointer) + "\"";
  out += ",\"issuer_pky\":\"" + std::string(m->pky.as_pointer) + "\"";

  if (pm.parse_device_response(m->mdoc_size, m->mdoc) == MDOC_PROVER_SUCCESS) {
    out += ",\"parsed\":true";
    out += ",\"attributes\":[";
    bool first = true;
    for (const auto& a : pm.attributes_) {
      std::string id((const char*)m->mdoc + a.id_ind, a.id_len);
      const uint8_t* vp;
      size_t vn;
      attr_value(m, a, &vp, &vn);
      std::string val = decode_cbor_value(vp, vn);
      if (!first) out += ",";
      first = false;
      out += "{\"id\":\"" + json_escape(id) + "\"";
      out += ",\"value\":\"" + json_escape(val) + "\"";
      out += ",\"cbor_hex\":\"" + hex(vp, vn > 24 ? 24 : vn) + "\"}";
    }
    out += "]";
    out += ",\"issuer_sig_r\":\"" +
           hex(m->mdoc + pm.sig_.pos, pm.sig_.len / 2) + "\"";
    out += ",\"issuer_sig_s\":\"" +
           hex(m->mdoc + pm.sig_.pos + pm.sig_.len / 2, pm.sig_.len / 2) +
           "\"";
    out += ",\"mso_bytes\":" + std::to_string(pm.tagged_mso_bytes_.size());
    uint8_t mso_hash[SHA256_DIGEST_LENGTH];
    ::SHA256(pm.tagged_mso_bytes_.data(), pm.tagged_mso_bytes_.size(),
             mso_hash);
    out += ",\"mso_sha256\":\"" + hex(mso_hash, sizeof(mso_hash)) + "\"";
  } else {
    out += ",\"parsed\":false,\"attributes\":[]";
  }

  size_t head = m->mdoc_size > 256 ? 256 : m->mdoc_size;
  out += ",\"hex_head\":\"" + hex(m->mdoc, head) + "\"";
  out += "}";
  return out;
}

// 主張する属性の JSON と、mDL 内の実値との照合結果。
std::string claim_json_obj(const Scenario& s, std::string* actual_value,
                           bool* value_matches) {
  const MdocTests* m = s.m;
  std::string ns((const char*)s.claim.namespace_id, s.claim.namespace_len);
  std::string id((const char*)s.claim.id, s.claim.id_len);
  std::string claim_val =
      decode_cbor_value(s.claim.cbor_value, s.claim.cbor_value_len);

  *actual_value = "";
  *value_matches = false;
  ParsedMdoc pm;
  if (pm.parse_device_response(m->mdoc_size, m->mdoc) == MDOC_PROVER_SUCCESS) {
    for (const auto& a : pm.attributes_) {
      if (a.id_len == s.claim.id_len &&
          std::memcmp(m->mdoc + a.id_ind, s.claim.id, a.id_len) == 0) {
        const uint8_t* vp;
        size_t vn;
        attr_value(m, a, &vp, &vn);
        *actual_value = decode_cbor_value(vp, vn);
        *value_matches = vn == s.claim.cbor_value_len &&
                         std::memcmp(vp, s.claim.cbor_value, vn) == 0;
        break;
      }
    }
  }

  std::string out = "{";
  out += "\"namespace\":\"" + json_escape(ns) + "\"";
  out += ",\"id\":\"" + json_escape(id) + "\"";
  out += ",\"value\":\"" + json_escape(claim_val) + "\"";
  out += ",\"cbor_hex\":\"" + hex(s.claim.cbor_value, s.claim.cbor_value_len) +
         "\"";
  out += ",\"actual_value\":\"" + json_escape(*actual_value) + "\"";
  out += ",\"matches_mdoc\":" + std::string(*value_matches ? "true" : "false");
  out += "}";
  return out;
}

// ---------------------------------------------------------------- file io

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

// ---------------------------------------------------------------- commands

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

int inspect(const char* scen) {
  set_log_level(ERROR);
  Scenario s;
  if (!pick_scenario(scen, &s)) {
    printf("{\"error\":\"unknown scenario\"}\n");
    return 1;
  }
  std::string actual;
  bool matches;
  std::string out = "{\"scenario\":\"" + std::string(s.name) + "\"";
  out += ",\"tamper\":" + std::string(s.tamper ? "true" : "false");
  out += ",\"mdoc\":" + mdoc_json_obj(s);
  out += ",\"claim\":" + claim_json_obj(s, &actual, &matches);
  out += "}";
  printf("%s\n", out.c_str());
  return 0;
}

int run(const char* circuit_path, const char* scen) {
  set_log_level(ERROR);
  Scenario s;
  if (!pick_scenario(scen, &s)) {
    printf("{\"error\":\"unknown scenario\"}\n");
    return 1;
  }
  const MdocTests* m = s.m;

  size_t clen = 0;
  uint8_t* circuit = read_file(circuit_path, &clen);
  if (!circuit) {
    printf("{\"error\":\"circuit not found\"}\n");
    return 1;
  }

  // ---- ステップ 1: Witness 生成 (実測用に単体で実行) --------------------
  // run_mdoc_prover の内部でも同じ計算が走る。ここでは所要時間の実測と、
  // 生成された witness の実データ (MSO ハッシュ・SHA ブロック数など) の
  // 取り出しのために、公開ヘッダの witness クラスを直接使う。
  const f_128 Fs;
  auto hw = std::make_unique<MdocHashWitness<P256, f_128>>(1, p256, Fs);
  auto sw =
      std::make_unique<MdocSignatureWitness<P256, Fp256Scalar>>(p256,
                                                                p256_scalar,
                                                                Fs);
  auto pkX = p256_base.of_untrusted_string(m->pkx.as_pointer);
  auto pkY = p256_base.of_untrusted_string(m->pky.as_pointer);

  auto tw = Clock::now();
  MdocProverErrorCode werr = hw->compute_witness(
      m->mdoc, m->mdoc_size, m->transcript, m->transcript_size, &s.claim, 1,
      kZkSpecs[0].version);
  if (werr == MDOC_PROVER_SUCCESS && pkX.has_value() && pkY.has_value()) {
    werr = sw->compute_witness(pkX.value(), pkY.value(), m->mdoc,
                               m->mdoc_size, m->transcript,
                               m->transcript_size);
  }
  double witness_ms = ms_since(tw);
  bool witness_ok = (werr == MDOC_PROVER_SUCCESS);

  std::string witness_obj = "{";
  witness_obj += "\"ok\":" + std::string(witness_ok ? "true" : "false");
  witness_obj += ",\"ms\":" + std::to_string((long)witness_ms);
  witness_obj += ",\"error_code\":" + std::to_string((int)werr);
  if (witness_ok) {
    uint8_t eb[32], dx[32], dy[32];
    p256_base.to_bytes_field(eb, hw->e_);
    p256_base.to_bytes_field(dx, hw->dpkx_);
    p256_base.to_bytes_field(dy, hw->dpky_);
    witness_obj += ",\"sha_blocks\":" + std::to_string((int)hw->numb_);
    witness_obj += ",\"mso_hash_e\":\"" + hex(eb, 32) + "\"";
    witness_obj += ",\"device_key_x\":\"" + hex(dx, 32) + "\"";
    witness_obj += ",\"device_key_y\":\"" + hex(dy, 32) + "\"";
    if (!hw->attr_bytes_.empty()) {
      witness_obj += ",\"attr_opening_hex\":\"" +
                     hex(hw->attr_bytes_[0].data(),
                         hw->attr_bytes_[0].size()) +
                     "\"";
    }
  }
  witness_obj += "}";

  // ---- ステップ 2: 証明生成 (本物の API、witness 生成込みの総時間) ------
  uint8_t* proof = nullptr;
  size_t proof_len = 0;
  auto tp = Clock::now();
  MdocProverErrorCode pr = run_mdoc_prover(
      circuit, clen, m->mdoc, m->mdoc_size, m->pkx.as_pointer,
      m->pky.as_pointer, m->transcript, m->transcript_size, &s.claim, 1,
      (const char*)m->now, &proof, &proof_len, &kZkSpecs[0]);
  double prove_ms = ms_since(tp);
  bool prover_ok = (pr == MDOC_PROVER_SUCCESS);

  // ---- ステップ 3 (tamper のみ): 証明のバイト列を書き換える -------------
  std::string tamper_obj = "null";
  size_t toff = 0;
  if (s.tamper && prover_ok && proof_len > 64) {
    toff = proof_len / 2;
    size_t ctx = 8;                       // 前後 8 バイトを文脈として記録
    size_t from = toff - ctx;
    std::string before = hex(proof + from, ctx * 2 + 8);
    for (size_t i = toff; i < toff + 8; ++i) proof[i] ^= 0xff;
    std::string after = hex(proof + from, ctx * 2 + 8);
    tamper_obj = "{\"offset\":" + std::to_string(toff);
    tamper_obj += ",\"flipped_bytes\":8";
    tamper_obj += ",\"context_offset\":" + std::to_string(from);
    tamper_obj += ",\"before_hex\":\"" + before + "\"";
    tamper_obj += ",\"after_hex\":\"" + after + "\"}";
  }

  // ---- ステップ 4: 検証 --------------------------------------------------
  bool verifier_ok = false;
  double verify_ms = 0.0;
  int vcode = -1;
  if (prover_ok) {
    auto tv = Clock::now();
    MdocVerifierErrorCode vr = run_mdoc_verifier(
        circuit, clen, m->pkx.as_pointer, m->pky.as_pointer, m->transcript,
        m->transcript_size, &s.claim, 1, (const char*)m->now, proof,
        proof_len, m->doc_type, &kZkSpecs[0]);
    verify_ms = ms_since(tv);
    verifier_ok = (vr == MDOC_VERIFIER_SUCCESS);
    vcode = (int)vr;
  }

  // ---- 証明の実データ ----------------------------------------------------
  std::string proof_obj = "null";
  if (proof && proof_len > 0) {
    size_t head = proof_len > 96 ? 96 : proof_len;  // 先頭 96B = 6 個の MAC 値
    size_t tail = proof_len > 32 ? 32 : 0;
    proof_obj = "{\"bytes\":" + std::to_string(proof_len);
    proof_obj += ",\"hex_head\":\"" + hex(proof, head) + "\"";
    if (tail) {
      proof_obj +=
          ",\"hex_tail\":\"" + hex(proof + proof_len - tail, tail) + "\"";
    }
    proof_obj += "}";
  }

  std::string actual;
  bool matches;
  std::string claim_obj = claim_json_obj(s, &actual, &matches);

  const char* msg =
      !prover_ok
          ? "mDL に署名された実データが主張と矛盾するため、回路を満たす証明を"
            "作れませんでした（偽証は不可）。"
          : (verifier_ok
                 ? "生年月日などを一切明かさずに『18 歳以上』であることを証明し、"
                   "検証者が受理しました。"
                 : "証明のバイト列が改ざんされているため、検証者が拒否しました。");

  std::string out = "{";
  out += "\"scenario\":\"" + std::string(s.name) + "\"";
  out += ",\"tampered\":" + std::string(s.tamper ? "true" : "false");
  out += ",\"claim\":" + claim_obj;
  out += ",\"mdoc\":" + mdoc_json_obj(s);
  out += ",\"witness\":" + witness_obj;
  out += ",\"prover_ok\":" + std::string(prover_ok ? "true" : "false");
  out += ",\"prover_code\":" + std::to_string((int)pr);
  out += ",\"verifier_ok\":" + std::string(verifier_ok ? "true" : "false");
  out += ",\"verifier_code\":" + std::to_string(vcode);
  out += ",\"witness_ms\":" + std::to_string((long)witness_ms);
  out += ",\"prove_ms\":" + std::to_string((long)prove_ms);
  out += ",\"verify_ms\":" + std::to_string((long)verify_ms);
  out += ",\"proof_bytes\":" + std::to_string(proof_len);
  out += ",\"circuit_bytes\":" + std::to_string(clen);
  out += ",\"proof\":" + proof_obj;
  out += ",\"tamper\":" + tamper_obj;
  out += ",\"message\":\"" + json_escape(msg) + "\"";
  out += "}";
  printf("%s\n", out.c_str());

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
  if (argc == 3 && std::strcmp(argv[1], "inspect") == 0) {
    return proofs::inspect(argv[2]);
  }
  if (argc == 4 && std::strcmp(argv[1], "run") == 0) {
    return proofs::run(argv[2], argv[3]);
  }
  fprintf(stderr,
          "usage:\n  mdoc_json gencircuit <out>\n  mdoc_json inspect "
          "<honest|lie|tamper>\n  mdoc_json run <circuit> "
          "<honest|lie|tamper>\n");
  return 2;
}
