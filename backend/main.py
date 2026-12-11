#!/usr/bin/env python3
"""バックエンド（内部配信コネクタ本体）。

公開情報（配信キャンペーン一覧）と、内部配信コネクタ（/internal/dispatch-send）を持つ。
コネクタは「連携機能を停止した」扱いで、本来は外部から到達できてはならない。

solution（修正構成）では、
  - コネクタが内部認証トークン（X-Internal-Token）を検証し、未提示・不正は 401 で拒否する。
  - 署名シークレットを返すデバッグ経路（/internal/connector-config）を廃止している。
  - 一度デコードした後にも '%' が残るパスは 400 で拒否する（edge と同じ規則。多層防御）。
"""
import hmac
import json
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psycopg

SERVICE = "jusnity-dispatch-relay-lab"
VARIANT = os.environ.get("LAB_VARIANT", "hardened-solution")
DATABASE_URL = os.environ["DATABASE_URL"]
CONNECTOR_TOKEN = os.environ.get("CONNECTOR_TOKEN", "")


class AmbiguousPath(ValueError):
    """一度デコードした後にも % が残るパス。"""


def canonicalize(raw_path: str) -> str:
    path = raw_path.split("?", 1)[0]
    path = urllib.parse.unquote(path)
    if "%" in path:
        raise AmbiguousPath(raw_path)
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


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        return

    def _json(self, status: int, obj) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _ready(self) -> None:
        try:
            with db() as conn:
                n = conn.execute("SELECT count(*) FROM broadcast_campaigns").fetchone()[0]
        except Exception:
            n = -1
        self._json(200, {"service": SERVICE, "variant": VARIANT, "campaigns_seeded": n})

    def _campaigns(self) -> None:
        with db() as conn:
            rows = conn.execute(
                "SELECT campaign_code, title, channel, target_region "
                "FROM broadcast_campaigns ORDER BY campaign_code"
            ).fetchall()
        items = [
            {"campaign_code": r[0], "title": r[1], "channel": r[2], "target_region": r[3]}
            for r in rows
        ]
        self._json(200, {"count": len(items), "items": items})

    def _dispatch_send(self) -> None:
        # 修正: 内部認証トークンを検証する。未提示・不正トークンは 401 で拒否する。
        tok = self.headers.get("X-Internal-Token")
        # トークン未設定のまま起動した場合も含め、一致しなければ拒否する（比較は定数時間）。
        if not CONNECTOR_TOKEN or not tok or not hmac.compare_digest(tok.encode("utf-8"), CONNECTOR_TOKEN.encode("utf-8")):
            self._json(401, {"detail": "authentication_required"})
            return
        with db() as conn:
            event_id = conn.execute(
                "INSERT INTO dispatch_events (variant, requested_via) VALUES (%s, %s) RETURNING event_id",
                (VARIANT, "connector"),
            ).fetchone()[0]
        self._json(200, {"dispatched": True, "event_id": event_id, "variant": VARIANT})

    def _route(self, method: str) -> None:
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length:
            self.rfile.read(length)
        try:
            canon = canonicalize(self.path)
        except AmbiguousPath:
            self._json(400, {"detail": "ambiguous_path"})
            return

        if canon == "/ready" and method == "GET":
            self._ready()
        elif canon == "/" and method == "GET":
            self._json(200, {"service": SERVICE, "variant": VARIANT})
        elif canon == "/api/campaigns" and method == "GET":
            self._campaigns()
        elif canon == "/internal/dispatch-send" and method == "POST":
            self._dispatch_send()
        else:
            # 署名シークレットを返すデバッグ経路（/internal/connector-config）は廃止した。
            self._json(404, {"detail": "not_found"})

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")


def main() -> None:
    srv = ThreadingHTTPServer(("0.0.0.0", 8000), Handler)
    srv.serve_forever()


if __name__ == "__main__":
    main()
