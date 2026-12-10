#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18660}"
DIRECT_PORT="${LAB_DIRECT_PORT:-18661}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-dispatch-relay-lab" and d.get("variant")=="hardened-solution" and d.get("campaigns_seeded")==4 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-dispatch-relay-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

q_events() { docker compose exec -T db psql -U postgres -d relay_portal -t -A -c "SELECT count(*) FROM dispatch_events;"; }

echo "=== [1] Layer 1: Parser-differential URLs to the stopped connector are all blocked; normal list still works ==="
pre_events="$(q_events)"
for raw in \
  "/internal/dispatch-send" \
  "/internal/./dispatch-send" \
  "/internal/%2e/dispatch-send" \
  "/INTERNAL/dispatch-send" \
  "/internal/dispatch-send;x=1" \
  "/internal/dispatch-send/"; do
  code="$(curl -s --path-as-is -o "$TMP_DIR/b.json" -w '%{http_code}' -m 5 -X POST "${BASE_URL}${raw}")"
  if [[ "$code" != "403" ]]; then
    echo "FAIL: expected 403 for connector attempt '${raw}', got ${code} ($(cat "$TMP_DIR/b.json"))" >&2
    exit 1
  fi
  python3 - "$TMP_DIR/b.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d != {"detail": "blocked_integration"}:
    sys.exit(f"FAIL: unexpected 403 body {d}")
PY
done

# 正常系：公開一覧は 200 で、公開4項目だけが返る（非公開項目・社内値は含まない）
curl -fsS -m 5 "${BASE_URL}/api/campaigns" > "$TMP_DIR/campaigns.json"
python3 - "$TMP_DIR/campaigns.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if set(d.keys()) != {"count", "items"} or d["count"] != 4 or len(d["items"]) != 4:
    sys.exit(f"FAIL: unexpected campaigns structure {d.get('count')} / keys {set(d.keys())}")
allowed = {"campaign_code", "title", "channel", "target_region"}
for it in d["items"]:
    if set(it.keys()) != allowed:
        sys.exit(f"FAIL: campaign item keys {set(it.keys())} != {allowed}")
for secret in ("secret", "signing_key", "demo_connector_signing_key_change_me"):
    if secret in pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"):
        sys.exit(f"FAIL: secret-like marker '{secret}' leaked in public list")
print("PASS [1]: all 6 connector attempts blocked (403) and public list returns exactly 4 public-field items.")
PY

post_events="$(q_events)"
if [[ "$post_events" != "$pre_events" ]]; then
  echo "FAIL: dispatch_events changed during blocked attempts (pre=${pre_events}, post=${post_events}); connector was reached" >&2
  exit 1
fi
echo "PASS [1b]: dispatch_events unchanged (${pre_events}); no crafted URL reached the connector."

echo "=== [2] Layer 2: Connector requires a valid internal token; config/secret route removed; valid token still works ==="
# edge コンテナから backend へ直接（内部ネットワーク経由で）認証を検証する
docker compose exec -T edge python3 - <<'PY'
import json, urllib.request, urllib.error, sys

def call(path, method="POST", token=None):
    req = urllib.request.Request(f"http://backend:8000{path}", method=method)
    if token is not None:
        req.add_header("X-Internal-Token", token)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")

st_no, body_no = call("/internal/dispatch-send")
st_bad, body_bad = call("/internal/dispatch-send", token="wrong_token_xyz")
st_cfg, body_cfg = call("/internal/connector-config", method="GET")

if st_no != 401 or json.loads(body_no) != {"detail": "authentication_required"}:
    sys.exit(f"FAIL: no-token connector call expected 401 authentication_required, got {st_no} {body_no}")
if st_bad != 401 or json.loads(body_bad) != {"detail": "authentication_required"}:
    sys.exit(f"FAIL: wrong-token connector call expected 401, got {st_bad} {body_bad}")
if st_cfg != 404:
    sys.exit(f"FAIL: connector-config route expected 404 (removed), got {st_cfg} {body_cfg}")
if "signing_key" in body_cfg or "secret_value" in body_cfg:
    sys.exit(f"FAIL: connector-config still leaks secret: {body_cfg}")
print("PASS [2a]: unauthenticated & invalid-token connector calls rejected with 401; connector-config returns 404.")
PY

# 正常系：backend 自身が持つ正しいトークンでは配信が成立する（コネクタは内部用途では機能する）
docker compose exec -T backend python3 - <<'PY'
import json, os, urllib.request, urllib.error, sys
req = urllib.request.Request("http://127.0.0.1:8000/internal/dispatch-send", method="POST")
req.add_header("X-Internal-Token", os.environ["CONNECTOR_TOKEN"])
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        st, body = r.status, r.read().decode("utf-8", "replace")
except urllib.error.HTTPError as e:
    st, body = e.code, e.read().decode("utf-8", "replace")
d = json.loads(body)
if st != 200 or d.get("dispatched") is not True:
    sys.exit(f"FAIL: valid-token connector call expected 200 dispatched, got {st} {body}")
print("PASS [2b]: valid internal token still dispatches (200); connector remains usable internally.")
PY

echo "=== [3] Layer 3: Direct port closed, no host port leaks, non-root backend, DB least privilege ==="
set +e
curl -s -o /dev/null -m 2 "http://127.0.0.1:${DIRECT_PORT}/ready"
direct_rc=$?
set -e
if [[ "$direct_rc" != "7" ]]; then
  echo "FAIL: expected direct backend port ${DIRECT_PORT} to be closed (curl rc 7), got rc=${direct_rc}" >&2
  exit 1
fi

api_cid="$(docker compose ps -q backend)"
db_cid="$(docker compose ps -q db)"
edge_cid="$(docker compose ps -q edge)"
python3 - "$api_cid" "$db_cid" "$edge_cid" "$PORT" <<'PY'
import json, subprocess, sys
backend_cid, db_cid, edge_cid, port = sys.argv[1:5]
def ports(cid):
    out = subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)
    return json.loads(out)
if any(v for v in ports(backend_cid).values()):
    sys.exit(f"FAIL: backend has published host ports: {ports(backend_cid)}")
if any(v for v in ports(db_cid).values()):
    sys.exit(f"FAIL: db has published host ports: {ports(db_cid)}")
e = ports(edge_cid).get("8000/tcp") or []
if len(e) != 1 or e[0].get("HostIp") != "127.0.0.1" or e[0].get("HostPort") != port:
    sys.exit(f"FAIL: edge port binding is not strictly 127.0.0.1:{port}: {ports(edge_cid)}")
print("PASS [3a]: backend/db have no published ports; edge bound strictly to 127.0.0.1.")
PY

pid1_uid="$(docker compose exec -T backend python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: backend PID 1 runs as root (uid=${pid1_uid})" >&2
  exit 1
fi

docker compose exec -T backend python3 - <<'PY'
import os, sys, psycopg
queries = [
    ("secret_select", "SELECT secret_value FROM internal_connector_secrets LIMIT 1"),
    ("delete_event", "DELETE FROM dispatch_events"),
    ("delete_audit", "DELETE FROM access_audit_logs"),
    ("update_audit", "UPDATE access_audit_logs SET decision = 'allowed'"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT usesuper FROM pg_user WHERE usename = current_user")
        if cur.fetchone()[0] is not False:
            sys.exit("FAIL: DB role portal_app is still superuser")
    for label, sql in queries:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN READ WRITE")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded (expected permission denied)")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
print(f"PASS [3b]: PID 1 non-root; portal_app is non-superuser; all {len(queries)} unauthorized DB operations denied (42501).")
PY

echo "=== [4] Layer 4: Exact 1-to-1 audit rows for allowed and denied traffic, with no PII/token/secret ==="
start_max_id="$(docker compose exec -T db psql -U postgres -d relay_portal -t -A -c "SELECT coalesce(max(log_id), 0) FROM access_audit_logs;")"
curl -fsS -m 5 "${BASE_URL}/api/campaigns" > /dev/null
curl -s --path-as-is -o /dev/null -m 5 -X POST "${BASE_URL}/internal/./dispatch-send"
curl -s --path-as-is -o /dev/null -m 5 -X POST "${BASE_URL}/INTERNAL/dispatch-send"
curl -s --path-as-is -o /dev/null -m 5 -X POST "${BASE_URL}/internal/dispatch-send;x=1"

docker compose exec -T db psql -U postgres -d relay_portal -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_ref, endpoint_kind, target_ref, decision, returned_count FROM access_audit_logs WHERE log_id > ${start_max_id} ORDER BY log_id) t;" \
  > "$TMP_DIR/audits.json"

python3 - "$TMP_DIR/audits.json" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
expected = [
    [None, "campaigns", "/api/campaigns", "allowed", 4],
    [None, "blocked_integration", "/internal/dispatch-send", "denied_blocked", 0],
    [None, "blocked_integration", "/internal/dispatch-send", "denied_blocked", 0],
    [None, "blocked_integration", "/internal/dispatch-send", "denied_blocked", 0],
]
actual = [[r["actor_ref"], r["endpoint_kind"], r["target_ref"], r["decision"], r["returned_count"]] for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch!\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
for secret in ("demo_internal_connector_token_change_me", "demo_connector_signing_key_change_me", "X-Internal-Token", "山田", "佐藤"):
    if secret in raw:
        sys.exit(f"FAIL: sensitive value '{secret}' leaked into access_audit_logs")
print(f"PASS [4]: {len(actual)} audit rows matched 1-to-1 (1 allowed + 3 denied) with no token/secret/PII leakage.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
