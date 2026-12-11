#!/usr/bin/env python3
"""エッジ（公開入口）。

停止したはずの内部配信コネクタ経路（/internal/dispatch-send）への外部アクセスを
遮断し、それ以外のリクエストを backend へ転送する役割を持つ。

solution（修正構成）では、
  - パーセントデコードは一度だけ行い、デコード後にも '%' が残るパス（二重エンコードなど、
    backend でもう一度デコードされると別の意味に変わる入力）は 400 で拒否する。
  - 遮断判定を backend と同一の正準化に揃え、/internal/ 配下への外部アクセスを一律遮断する。
  - backend へは正準化したパスを再エンコードして転送する（backend の一度のデコードで同じパスに戻る）。
  - 外部から届いた X-Internal-Token は backend へ転送しない。
  - 許可・拒否の両方を、要求1件につき1行 access_audit_logs に記録する。経路は固定の種別名で記録し、
    URL のパス・クエリ・ヘッダーの値は残さない。記録に失敗したら 503 を返して処理を止める。
"""
import http.client
import json
import os
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psycopg

SERVICE = "jusnity-dispatch-relay-lab"
VARIANT = os.environ.get("LAB_VARIANT", "hardened-solution")
DATABASE_URL = os.environ["DATABASE_URL"]
BACKEND_HOST = os.environ.get("BACKEND_HOST", "backend")
BACKEND_PORT = int(os.environ.get("BACKEND_PORT", "8000"))


class AmbiguousPath(ValueError):
    """一度デコードした後にも % が残る（転送先で別の意味に変わり得る）パス。"""


def canonicalize(raw_path: str) -> str:
    """パスを正準形に揃える（パーセントデコード・;パラメータ除去・ドット解決・小文字化）。"""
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


def campaign_count() -> int:
    try:
        with psycopg.connect(DATABASE_URL, autocommit=True) as conn:
            return conn.execute("SELECT count(*) FROM broadcast_campaigns").fetchone()[0]
    except Exception:
        return -1


def write_audit(actor, kind, target, decision, count) -> bool:
    """監査行を1行追記する。target には固定の経路種別名だけを渡す（入力の値を入れない）。

    失敗したら False を返し、標準エラーに失敗の事実だけを書く（入力の値は書かない）。
    """
    try:
        with psycopg.connect(DATABASE_URL, autocommit=True) as conn:
            conn.execute(
                "INSERT INTO access_audit_logs (actor_ref, endpoint_kind, target_ref, decision, returned_count) "
                "VALUES (%s, %s, %s, %s, %s)",
                (actor, kind, target, decision, count),
            )
        return True
    except Exception as e:
        print(f"audit_write_failed kind={kind} decision={decision} error={type(e).__name__}", file=sys.stderr, flush=True)
        return False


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

    def _relay(self, status: int, data: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _forward(self, method: str, path: str, body: bytes):
        fwd_headers = {"Host": f"{BACKEND_HOST}:{BACKEND_PORT}"}
        ct = self.headers.get("Content-Type")
        if ct:
            fwd_headers["Content-Type"] = ct
        # 外部から届いた X-Internal-Token は転送しない（内部用の資格情報を外から持ち込ませない）。
        if body:
            fwd_headers["Content-Length"] = str(len(body))
        conn = http.client.HTTPConnection(BACKEND_HOST, BACKEND_PORT, timeout=10)
        # 正準パスを再エンコードして送る。正準パスは % を含まないので、backend の一度のデコードで
        # edge が判定したのと同じパスに戻る（? や # もエンコードされ、区切りとして解釈されない）。
        conn.request(method, urllib.parse.quote(path, safe="/"), body=body or None, headers=fwd_headers)
        resp = conn.getresponse()
        data = resp.read()
        status = resp.status
        conn.close()
        return status, data

    def _dispatch(self, method: str) -> None:
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        try:
            canon = canonicalize(self.path)
        except AmbiguousPath:
            # 二重エンコードなど、転送先で別の意味に変わり得るパスは判定も転送もしない。
            if not write_audit(None, "ambiguous_path", "invalid_path", "denied_ambiguous", 0):
                self._json(503, {"detail": "audit_unavailable"})
                return
            self._json(400, {"detail": "ambiguous_path"})
            return

        if canon == "/ready" and method == "GET":
            self._json(200, {"service": SERVICE, "variant": VARIANT, "campaigns_seeded": campaign_count()})
            return

        # --- 内部配信コネクタ経路の遮断判定（修正） ---
        # backend と同一の正準化に揃えてから判定するため、大文字化・ドット・余分なスラッシュ・
        # ;パラメータ・%2e などの変形でも解釈がズレず、/internal/ 配下は一律遮断される。
        if canon == "/internal" or canon.startswith("/internal/"):
            # target_ref には入力のパスではなく固定の種別名を残す（パスに秘密値が入っていても記録しない）。
            if not write_audit(None, "blocked_integration", "/internal/*", "denied_blocked", 0):
                self._json(503, {"detail": "audit_unavailable"})
                return
            self._json(403, {"detail": "blocked_integration"})
            return

        # backend へは正準化したパスだけを転送する。
        status, data = self._forward(method, canon, body)
        if canon == "/api/campaigns" and method == "GET":
            n = 0
            try:
                n = len(json.loads(data).get("items", []))
            except Exception:
                n = 0
            decision = "allowed" if status == 200 else "upstream_error"
            if not write_audit(None, "campaigns", "/api/campaigns", decision, n):
                # 記録できない許可は返さない（監査なしで処理を続けない）。
                self._json(503, {"detail": "audit_unavailable"})
                return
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
