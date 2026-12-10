#!/usr/bin/env python3
"""バックエンド（内部配信コネクタ本体）。

公開情報（配信キャンペーン一覧）と、内部配信コネクタ（/internal/dispatch-send）を持つ。
コネクタは「連携機能を停止した」扱いで、本来は外部から到達できてはならない。

main（脆弱構成）では、
  - コネクタが認証トークンを検証せず、到達できた全リクエストで配信を実行する。
  - 内部コネクタの署名シークレットを返すデバッグ経路（/internal/connector-config）が開いている。
"""
import json
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psycopg

SERVICE = "jusnity-dispatch-relay-lab"
VARIANT = os.environ.get("LAB_VARIANT", "vulnerable-main")
DATABASE_URL = os.environ["DATABASE_URL"]
CONNECTOR_TOKEN = os.environ.get("CONNECTOR_TOKEN", "")


def canonicalize(raw_path: str) -> str:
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

    def _dispatch_send(self, requested_via: str) -> None:
        # 脆弱: 認証トークンを検証しない。到達できた全リクエストで配信を実行する。
        with db() as conn:
            event_id = conn.execute(
                "INSERT INTO dispatch_events (variant, requested_via) VALUES (%s, %s) RETURNING event_id",
                (VARIANT, requested_via),
            ).fetchone()[0]
        self._json(200, {"dispatched": True, "event_id": event_id, "variant": VARIANT})

    def _connector_config(self) -> None:
        # 脆弱: 内部コネクタの署名シークレットをそのまま返す（設定情報の露出）。
        with db() as conn:
            row = conn.execute(
                "SELECT secret_name, secret_value FROM internal_connector_secrets LIMIT 1"
            ).fetchone()
        self._json(200, {"secret_name": row[0], "secret_value": row[1]})

    def _route(self, method: str) -> None:
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length:
            self.rfile.read(length)
        canon = canonicalize(self.path)

        if canon == "/ready" and method == "GET":
            self._ready()
        elif canon == "/" and method == "GET":
            self._json(200, {"service": SERVICE, "variant": VARIANT})
        elif canon == "/api/campaigns" and method == "GET":
            self._campaigns()
        elif canon == "/internal/dispatch-send" and method == "POST":
            self._dispatch_send("direct" if self.headers.get("Host", "").startswith("127.0.0.1") else "relayed")
        elif canon == "/internal/connector-config" and method == "GET":
            self._connector_config()
        else:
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
