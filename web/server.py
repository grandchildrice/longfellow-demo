#!/usr/bin/env python3
"""Longfellow ZK Web デモのバックエンド (標準ライブラリのみ)。

- 起動時に回路を 1 回だけ生成 (mdoc_json gencircuit)。
- /api/run?scenario=honest|lie|tamper で本物の C++ バイナリを exec し、
  その JSON をそのままブラウザへ返す。
"""

import json
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BIN = os.environ.get(
    "MDOC_JSON_BIN",
    "/src/longfellow-zk/build/circuits/mdoc/mdoc_json",
)
CIRCUIT = os.environ.get("MDOC_CIRCUIT", "/tmp/circuit.bin")
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
PORT = int(os.environ.get("PORT", "8080"))
SCENARIOS = ("honest", "lie", "tamper")

STATE = {"ready": False, "gen_ms": None, "circuit_bytes": None, "error": None,
         "mdocs": {}}


def load_mdocs():
    """各シナリオで使う mDL の実データを起動時にパースしてキャッシュする。"""
    for scen in SCENARIOS:
        try:
            out = subprocess.run(
                [BIN, "inspect", scen],
                capture_output=True, text=True, timeout=30,
            )
            STATE["mdocs"][scen] = json.loads(out.stdout.strip())
        except Exception as exc:  # noqa: BLE001
            STATE["mdocs"][scen] = {"error": str(exc)}


def generate_circuit():
    try:
        out = subprocess.run(
            [BIN, "gencircuit", CIRCUIT],
            capture_output=True, text=True, timeout=120,
        )
        info = json.loads(out.stdout.strip() or "{}")
        if info.get("ok"):
            STATE.update(ready=True, gen_ms=info.get("gen_ms"),
                         circuit_bytes=info.get("circuit_bytes"))
        else:
            STATE["error"] = out.stderr or "circuit generation failed"
    except Exception as exc:  # noqa: BLE001
        STATE["error"] = str(exc)


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _file(self, path, ctype):
        try:
            with open(path, "rb") as f:
                self._send(200, f.read(), ctype)
        except FileNotFoundError:
            self._send(404, "not found", "text/plain; charset=utf-8")

    def do_GET(self):
        u = urlparse(self.path)
        if u.path in ("/", "/index.html"):
            return self._file(os.path.join(STATIC, "index.html"),
                              "text/html; charset=utf-8")
        if u.path == "/api/status":
            return self._send(200, json.dumps(STATE))
        if u.path == "/api/run":
            if not STATE["ready"]:
                return self._send(503, json.dumps(
                    {"error": "回路（検証ルール）を準備中です。数秒後にもう一度お試しください。"}))
            scenario = (parse_qs(u.query).get("scenario", ["honest"])[0])
            if scenario not in SCENARIOS:
                return self._send(400, json.dumps({"error": "unknown scenario"}))
            try:
                out = subprocess.run(
                    [BIN, "run", CIRCUIT, scenario],
                    capture_output=True, text=True, timeout=60,
                )
                json.loads(out.stdout.strip())  # validate
                return self._send(200, out.stdout.strip())
            except Exception as exc:  # noqa: BLE001
                return self._send(500, json.dumps({"error": str(exc)}))
        return self._send(404, "not found", "text/plain; charset=utf-8")

    def log_message(self, format, *args):  # quiet
        return


def main():
    load_mdocs()
    threading.Thread(target=generate_circuit, daemon=True).start()
    print(f"Longfellow ZK demo on http://localhost:{PORT}  (回路生成を開始…)")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
