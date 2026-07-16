# Longfellow ZK — mDL 属性のゼロ知識証明デモ

Google の OSS [`longfellow-zk`](https://github.com/google/longfellow-zk) を使い、
**実データの mDL（モバイル運転免許証, ISO 18013-5）に対して「18 歳以上」だけを、
生年月日など他の情報を一切明かさずに ZK 証明し、検証者が受理するまで**を実機で
動かすデモ環境です。講義 Week 1 の Longfellow ライブデモ用。

発行者（免許センター等）は何も変更しません。既存の署名済み mDL
（発行者署名 = ECDSA-P256 + SHA-256）をそのまま ZK 化できるのが Longfellow の要点です。

## これは何を見せるか

`./demo.sh` を実行すると、次の 3 ステップが実際に走ります。

```
[1/3] 回路生成   :     9444 ms  (299152 bytes, 1 回だけ)
[2/3] 証明生成   :      556 ms  (証明サイズ 361012 bytes)
[3/3] 検証       :      297 ms  ->  OK (受理)

結果: 生年月日を明かさずに『18 歳以上』を証明し、検証者が受理した。
```

- **回路生成** は証明者・検証者で 1 回共有すればよい前処理（毎回は不要）。
- **証明生成 / 検証** はどちらも数百 ms。論文（[eprint 2024/2010](https://eprint.iacr.org/2024/2010)）の
  「スマホ実測で mDL 提示証明は数百 ms」という主張と整合します。
- 使う mDL は `longfellow-zk` の実テストベクタ（Google IDPass / EUAV / Sparkasse /
  Aadhaar / AAMVA など実発行者フォーマット）です。

> 「実機（スマホ）」で動く製品版が Google Wallet のデジタル ID 提示です。本デモは
> その中核である OSS ライブラリを手元で動かし、prove→verify が実際に成立する様子を
> 見せます。

## 前提

- Docker のみ（ビルドツールやライブラリはコンテナ内で完結）。

## 使い方（Web デモ・推奨）

ブラウザで prove / verify をボタンで試せる二画面デモです。

```bash
git clone https://github.com/grandchildrice/longfellow-demo.git
cd longfellow-demo
./build.sh          # イメージをビルド（初回のみ数分・上流を固定コミットから取得してビルド）
./run-web.sh        # サーバ起動 → ブラウザで http://localhost:8080 を開く
```

左＝あなたのスマホ（mDL を全項目表示）、右＝提示先（検証者）。シナリオを選んで
「証明を作って提示する」を押すと**裏で本物の longfellow が prove→verify** し、
検証者側には「✓ 18 歳以上（検証済み）」**だけ**が渡り、他項目は黒塗りになります。

- **✅ 正直に証明する** … 実属性入りの mDL（SPRIND Funke テストベクタ:
  Mustermann / 生年月日 1971-09-01 / 身長 175 など）→ ✓ 受理（他情報は渡らない）
- **🙅 偽証してみる** … `age_over_18 = false` が署名済みの**別の（18 歳未満の）mDL**
  に切り替わる → 主張と署名済み実データが矛盾し **証明を作れない**（✗）
- **✂️ 証明を改ざんしてみる** … 生成した証明の中央 8 バイトを反転 → **検証者が拒否**（✗）

画面下部では処理の実体も見せます:

- **パイプライン表示** … ① Witness 生成 → ② 証明生成 → ③ 提示 → ④ 検証 を
  ステップごとに実測 ms 付きで表示。どこで失敗したかが一目で分かります。
  起動時の「回路生成」はセットアップ（検証ルールのコンパイル・全員共通・1 回だけ）で
  あり、証明のたびに走る Witness 生成とは別物であることも UI 上で説明します。
- **実データパネル** … 🪪 License（mDL の CBOR を実パースした属性・発行者署名 r,s・
  MSO の SHA-256・生バイト列）、🔑 Witness（生成時間・SHA ブロック数・MSO ハッシュ e・
  デバイス鍵・属性開示用 witness 128 バイト。偽証時は「主張 ≠ 署名済み実データ」の
  対比を表示）、📦 Proof（サイズ・構造・先頭/末尾の hex。改ざん時は書き換えた
  8 バイトを赤ハイライトで前後比較）。

見せ場は「左に全部あるのに、右へ渡るのは 1 ビットだけ」という対比と、偽証・改ざんが
必ず弾かれる（soundness）ところです。表示される mDL・Witness・Proof・所要時間は
すべて実データ・実測値です。

> スクリーンキャスト用に `http://localhost:8080/?auto=honest`（`lie` / `tamper` も可）で
> 開くと、準備完了後にそのシナリオを自動実行します。

## 使い方（CLI）

```bash
./demo.sh           # 証明→検証を 1 回実行（要点のみ表示）
./demo-verbose.sh   # 同上 + ライブラリ内部の ZK パイプラインのログも表示（録画向き）
./test.sh           # 公式テスト一式（多数の実 mDL で prove/verify、不正証明の拒否も検証）
```

`demo-verbose.sh` は commitment → sumcheck → signature proof → verify done といった
内部処理を時刻付きで表示するので、「ソースコードが動いている」様子を見せる録画に
向いています。

## 出力の読み方

| 項目 | 意味 |
|---|---|
| 回路生成 ms / bytes | 論理式（回路）を作る一度きりの前処理。証明者・検証者で共有 |
| 証明生成 ms | mDL 保持者の端末側で走る処理（実運用では端末で実行） |
| 証明サイズ bytes | 生成された ZK 証明のサイズ（約 360 KB） |
| 検証 ms → OK/NG | 提示先が証明と公開情報だけで判定。OK = 受理 |

## 実現方法の選定理由

- 上流は **CMake ビルド**（依存: openssl, zstd, googletest, googlebenchmark, clang）。
- この環境は Nix ベースで apt / pkg-config が無く、ネイティブビルドは依存解決が煩雑。
  一方 **Docker が使えるため、上流の devcontainer と同じ ubuntu-24.04 + apt 依存**で
  ビルドするのが最も再現性が高いと判断しました。
- デモ本体は上流の公開 C API（`generate_circuit` / `run_mdoc_prover` /
  `run_mdoc_verifier`）を直接呼ぶ小さな standalone（`demo/mdoc_demo.cc`）です。
  上流テスト `mdoc_zk_test`（実 mDL で prove/verify する)と同じ経路を、1 回・
  クリーン出力で走らせています。

## ディレクトリ構成

```
longfellow-demo/
  Dockerfile            上流を固定コミットで取得 → デモ注入 → Release ビルド
  build.sh              イメージをビルド
  run-web.sh            Web デモを起動 (http://localhost:8080)
  demo.sh               CLI: 証明→検証（要点）
  demo-verbose.sh       CLI: 証明→検証（内部ログ付き）
  test.sh               公式テスト一式
  demo/mdoc_demo.cc     CLI デモ本体（公開 API を直接呼ぶ standalone）
  demo/mdoc_json.cc     Web 用バックエンド CLI（JSON 出力・inspect/run・honest/lie/tamper）
  web/server.py         バックエンド（標準ライブラリのみ・C++ を exec）
  web/static/index.html 二画面フロントエンド
  longfellow-zk/        上流ソース (submodule・固定コミット。閲覧/改造用、ビルドには不要)
  .longfellow-commit    固定した上流コミット SHA
  LICENSE / NOTICE      Apache-2.0 とクレジット
```

> 上流 `longfellow-zk`（Google, Apache-2.0）は **submodule** として固定コミットで
> 参照しています（ソース本体はこのリポジトリには含めません）。中身も取得したい場合は
> `git clone --recursive`、または後から `git submodule update --init` を実行します。
> **ビルドに submodule は不要**です（`build.sh` が Docker 内で `.longfellow-commit` の
> 同じ固定コミットを取得してビルドします）。

## 参照

- 上流: https://github.com/google/longfellow-zk （固定コミット: `.longfellow-commit`）
- 論文: [Anonymous credentials from ECDSA](https://eprint.iacr.org/2024/2010) ｜ [libzk (IETF draft)](https://datatracker.ietf.org/doc/draft-google-cfrg-libzk/)
- 公開 API: [`lib/circuits/mdoc/mdoc_zk.h`](https://github.com/google/longfellow-zk/blob/main/lib/circuits/mdoc/mdoc_zk.h)
- 実 mDL テストベクタ: [`lib/circuits/mdoc/mdoc_examples.h`](https://github.com/google/longfellow-zk/blob/main/lib/circuits/mdoc/mdoc_examples.h)

## ライセンス・クレジット

- 中核ライブラリ [`google/longfellow-zk`](https://github.com/google/longfellow-zk) は
  **Apache License 2.0**（© Google LLC）。本リポジトリはそれを**改変せず**、公開 API を
  呼び出すデモ用のラッパー（`demo/`・`web/`）と Docker 定義のみを含みます。
- 本リポジトリのラッパーコードも **Apache License 2.0**（[`LICENSE`](LICENSE)）で提供します。
- 教育・デモ目的。mDL テストベクタは上流に含まれる各発行者フォーマットのサンプルです。
