#!/usr/bin/env python3
"""エッジ（公開入口）。

停止したはずの内部配信コネクタ経路（/internal/dispatch-send）への外部アクセスを
遮断し、それ以外のリクエストを backend へ転送する役割を持つ。

main（脆弱構成）では、遮断判定が「生パスをパーセントデコードしただけの完全一致」で
行われるため、backend 側の正規化との解釈のズレ（URLパースコンフュージョン）で
遮断をすり抜けられる。また監査ログを記録しない。
"""
import http.client
import json
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psycopg

SERVICE = "jusnity-dispatch-relay-lab"
VARIANT = os.environ.get("LAB_VARIANT", "vulnerable-main")
DATABASE_URL = os.environ["DATABASE_URL"]
BACKEND_HOST = os.environ.get("BACKEND_HOST", "backend")
BACKEND_PORT = int(os.environ.get("BACKEND_PORT", "8000"))
BLOCKED_PATH = "/internal/dispatch-send"


def canonicalize(raw_path: str) -> str:
    """パスを正準形に揃える（パーセントデコード・;パラメータ除去・ドット解決・小文字化）。"""
    path = raw_path.split("?", 1)[0]
    path = urllib.parse.unquote(path)
    out: list[str] = []
    for seg in path.split("/"):
        seg = seg.split(";", 1)[0]
        if seg in ("", "."):
            continue
        if seg == "..":
            if out:
                out.pop()
            continue
        out.append(seg.lower())
    return "/" + "/".join(out)


def campaign_count() -> int:
    try:
        with psycopg.connect(DATABASE_URL, autocommit=True) as conn:
            return conn.execute("SELECT count(*) FROM broadcast_campaigns").fetchone()[0]
    except Exception:
        return -1


def write_audit(actor, kind, target, decision, count) -> None:
    # main（脆弱構成）：許可・拒否のいずれも監査ログに記録しない。
    return


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # ログを標準エラーに出さない
        return

    def _json(self, status: int, obj) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _relay(self, status: int, data: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _forward(self, method: str, raw_path: str, body: bytes):
        fwd_headers = {"Host": f"{BACKEND_HOST}:{BACKEND_PORT}"}
        ct = self.headers.get("Content-Type")
        if ct:
            fwd_headers["Content-Type"] = ct
        tok = self.headers.get("X-Internal-Token")
        if tok:
            fwd_headers["X-Internal-Token"] = tok
        if body:
            fwd_headers["Content-Length"] = str(len(body))
        conn = http.client.HTTPConnection(BACKEND_HOST, BACKEND_PORT, timeout=10)
        # 生パス（raw_path）をそのまま要求ターゲットとして送る。
        conn.request(method, raw_path, body=body or None, headers=fwd_headers)
        resp = conn.getresponse()
        data = resp.read()
        status = resp.status
        conn.close()
        return status, data

    def _dispatch(self, method: str) -> None:
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        raw = self.path
        canon = canonicalize(raw)

        if canon == "/ready" and method == "GET":
            self._json(200, {"service": SERVICE, "variant": VARIANT, "campaigns_seeded": campaign_count()})
            return

        # --- 内部配信コネクタ経路の遮断判定（脆弱） ---
        # 生パスをパーセントデコードしただけの完全一致で判定する。backend の正準化と
        # 一致しないため、/Internal/... や /internal/./... などでこの判定をすり抜ける。
        decoded = urllib.parse.unquote(raw.split("?", 1)[0])
        if decoded == BLOCKED_PATH:
            write_audit(None, "blocked_integration", canon, "denied_blocked", 0)
            self._json(403, {"detail": "blocked_integration"})
            return

        status, data = self._forward(method, raw, body)
        if canon == "/api/campaigns" and method == "GET":
            n = 0
            try:
                n = len(json.loads(data).get("items", []))
            except Exception:
                n = 0
            write_audit(None, "campaigns", canon, "allowed", n)
        self._relay(status, data)

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")


def main() -> None:
    srv = ThreadingHTTPServer(("0.0.0.0", 8000), Handler)
    srv.serve_forever()


if __name__ == "__main__":
    main()
