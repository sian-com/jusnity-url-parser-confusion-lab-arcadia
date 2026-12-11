#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18660}"
DIRECT_PORT="${LAB_DIRECT_PORT:-18661}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
chmod 700 "$TMP_DIR"
AUDIT_REVOKED=0
cleanup() {
  # 障害注入（監査の書き込み権限の取り消し）の途中で止まっても、権限を元に戻す。
  if [[ "$AUDIT_REVOKED" == "1" ]]; then
    docker compose exec -T db psql -U postgres -d relay_portal -q -c "GRANT INSERT ON access_audit_logs TO edge_audit_writer;" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "=== [0] Checking that ${BASE_URL} belongs to this Compose project, then waiting for readiness ==="
# このディレクトリの Compose プロジェクト名を取り、コンテナは Compose のラベルで探す。
PROJECT="$(docker compose config --format json 2>/dev/null | python3 -c 'import sys,json; print(json.load(sys.stdin)["name"])' 2>/dev/null || true)"
if [[ -z "$PROJECT" ]]; then
  echo "ERROR: could not read the Compose project name in $(pwd)" >&2
  exit 1
fi
cid_of() {
  docker container ls -q --no-trunc --filter "label=com.docker.compose.project=${PROJECT}" --filter "label=com.docker.compose.service=$1"
}
for svc in db backend edge; do
  if [[ -z "$(cid_of "$svc" 2>/dev/null || true)" ]]; then
    echo "ERROR: the ${svc} container of this Compose project is not running. Run 'docker compose up -d --build' here first." >&2
    exit 1
  fi
done
edge_pub="$(docker compose port edge 8000 2>/dev/null || true)"
if [[ "$edge_pub" != "127.0.0.1:${PORT}" ]]; then
  echo "ERROR: this project's edge is published at '${edge_pub}', not 127.0.0.1:${PORT}. Another lab may own the port." >&2
  exit 1
fi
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

pg() { docker compose exec -T db psql -U postgres -d relay_portal -t -A -c "$1"; }
q_count() {
  local out
  out="$(pg "SELECT count(*) FROM $1;")"
  if [[ ! "$out" =~ ^[0-9]+$ ]]; then
    echo "ERROR: could not count rows in $1: ${out}" >&2
    exit 1
  fi
  echo "$out"
}
# 指定ロールで SQL を実行し、成功なら OK、失敗なら SQLSTATE を返す（トランザクションは必ず戻す）。
sql_as() {
  local role="$1" sql="$2" out
  if out="$(docker compose exec -T db psql -U "$role" -d relay_portal -v ON_ERROR_STOP=1 -v VERBOSITY=verbose -t -A -c "BEGIN; ${sql}; ROLLBACK;" 2>&1)"; then
    echo "OK"
  else
    echo "$out" | grep -o -E 'ERROR:  [0-9A-Z]{5}' | head -n 1 | awk '{print $2}' || true
  fi
}
marker() { python3 -c 'import secrets; print("m" + secrets.token_hex(8))'; }

# 正しい内部トークンを backend から取り出し、ヘッダーファイルにだけ書く（画面やログには出さない）。
docker compose exec -T backend python3 -c 'import os; print("X-Internal-Token: " + os.environ["CONNECTOR_TOKEN"])' > "$TMP_DIR/valid_token.hdr"
chmod 600 "$TMP_DIR/valid_token.hdr"
if ! grep -q -E '^X-Internal-Token: .{16,}$' "$TMP_DIR/valid_token.hdr"; then
  echo "ERROR: could not read the backend connector token" >&2
  exit 1
fi

echo "=== [1] Layer 1: Parser-differential URLs to the stopped connector are all rejected (even with a valid token); normal list still works ==="
pre_events="$(q_count dispatch_events)"
check_reject() {
  local raw="$1" want_code="$2" want_detail="$3" code
  code="$(curl -s --path-as-is -H @"$TMP_DIR/valid_token.hdr" -o "$TMP_DIR/b.json" -w '%{http_code}' -m 5 -X POST "${BASE_URL}${raw}")"
  if [[ "$code" != "$want_code" ]]; then
    echo "FAIL: expected ${want_code} for connector attempt '${raw}' (sent with a valid token), got ${code} ($(cat "$TMP_DIR/b.json"))" >&2
    exit 1
  fi
  python3 - "$TMP_DIR/b.json" "$want_detail" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d != {"detail": sys.argv[2]}:
    sys.exit(f"FAIL: unexpected rejection body {d}")
PY
}
n_block=0
for raw in \
  "/internal/dispatch-send" \
  "/internal/./dispatch-send" \
  "/internal/%2e/dispatch-send" \
  "/INTERNAL/dispatch-send" \
  "/internal/dispatch-send;x=1" \
  "/internal/dispatch-send/" \
  "/api/../internal/dispatch-send" \
  "/internal%2fdispatch-send" \
  "//internal/dispatch-send"; do
  check_reject "$raw" 403 blocked_integration
  n_block=$((n_block + 1))
done
n_ambig=0
for raw in \
  "/%2569nternal/dispatch-send" \
  "/internal%252fdispatch-send" \
  "/api/campaigns/..%252f..%252finternal/dispatch-send" \
  "/%252e/internal/dispatch-send"; do
  check_reject "$raw" 400 ambiguous_path
  n_ambig=$((n_ambig + 1))
done

post_events="$(q_count dispatch_events)"
if [[ "$post_events" != "$pre_events" ]]; then
  echo "FAIL: dispatch_events changed during rejected attempts (pre=${pre_events}, post=${post_events}); connector was reached" >&2
  exit 1
fi

# 正常系：公開一覧は 200 で、公開4項目だけが返る（非公開項目・社内値は含まない）。
# 正準化して再エンコードした転送が backend で同じパスに戻ることも、表記を変えた一覧の要求で確かめる。
for raw in "/api/campaigns" "/API/./campaigns" "/api/campaigns;v=1?page=1"; do
  code="$(curl -s --path-as-is -o "$TMP_DIR/campaigns.json" -w '%{http_code}' -m 5 "${BASE_URL}${raw}")"
  if [[ "$code" != "200" ]]; then
    echo "FAIL: public list '${raw}' expected 200, got ${code}" >&2
    exit 1
  fi
  python3 - "$TMP_DIR/campaigns.json" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
d = json.loads(raw)
if set(d.keys()) != {"count", "items"} or d["count"] != 4 or len(d["items"]) != 4:
    sys.exit(f"FAIL: unexpected campaigns structure {d.get('count')} / keys {set(d.keys())}")
allowed = {"campaign_code", "title", "channel", "target_region"}
for it in d["items"]:
    if set(it.keys()) != allowed:
        sys.exit(f"FAIL: campaign item keys {set(it.keys())} != {allowed}")
for secret in ("secret", "signing_key", "demo_connector_signing_key_change_me"):
    if secret in raw:
        sys.exit(f"FAIL: secret-like marker '{secret}' leaked in public list")
PY
done
echo "PASS [1]: ${n_block} crafted URLs -> 403 and ${n_ambig} double-encoded URLs -> 400, all sent with a valid token; dispatch_events unchanged (${pre_events}); public list returns exactly 4 public-field items for 3 spellings."

# 外部から届いた X-Internal-Token が backend へ転送されないこと。backend のネットワーク名前空間を共有する
# 一時コンテナで backend に届くパケットを観測し、許可される経路に付けた乱数の値が現れないことを確かめる。
# 正の対照として、edge から backend へ直接送る停止用の目印が観測できなければ失敗にする。
fwd_mark="f$(marker)"
stop_mark="s$(marker)"
backend_image="$(docker inspect --type container --format '{{.Image}}' "$(cid_of backend)")"
cat > "$TMP_DIR/sniff.py" <<'SNIFF'
import select, socket, sys, time
deadline = time.time() + float(sys.argv[1])
stop = sys.argv[2].encode()
marks = [m.encode() for m in sys.argv[3:]]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
print("READY", flush=True)
seen, stopped = set(), False
while time.time() < deadline:
    r, _, _ = select.select([s], [], [], 0.5)
    if not r:
        continue
    pkt = s.recv(65535)
    for m in marks:
        if m in pkt:
            seen.add(m.decode())
    if stop in pkt:
        stopped = True
        break
print("RESULT " + ("stop" if stopped else "timeout") + " " + ",".join(sorted(seen)), flush=True)
SNIFF
docker run --rm -i --network "container:$(cid_of backend)" --user 0 --cap-add NET_RAW --entrypoint python3 \
  "$backend_image" -u - 30 "$stop_mark" "$fwd_mark" < "$TMP_DIR/sniff.py" > "$TMP_DIR/sniff.out" 2> "$TMP_DIR/sniff.err" &
sniff_pid=$!
sniff_ready=0
for _ in $(seq 1 50); do
  if grep -q '^READY$' "$TMP_DIR/sniff.out" 2>/dev/null; then sniff_ready=1; break; fi
  sleep 0.2
done
if [[ "$sniff_ready" -ne 1 ]]; then
  kill "$sniff_pid" 2>/dev/null || true
  echo "ERROR: could not start the packet observer next to backend ($(cat "$TMP_DIR/sniff.err"))" >&2
  exit 1
fi
fwd_codes=()
fwd_codes+=("$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "X-Internal-Token: ${fwd_mark}" "${BASE_URL}/api/campaigns")")
fwd_codes+=("$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "X-Internal-Token: ${fwd_mark}" "${BASE_URL}/api/campaigns?page=1")")
fwd_codes+=("$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "X-Internal-Token: ${fwd_mark}" -X POST "${BASE_URL}/api/campaigns")")
fwd_codes+=("$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "X-Internal-Token: ${fwd_mark}" "${BASE_URL}/api/other")")
# 停止用の目印（正の対照）：edge から backend へ直接送る
docker compose exec -T edge python3 -c 'import sys, urllib.request; urllib.request.urlopen(urllib.request.Request("http://backend:8000/ready", headers={"X-Internal-Token": sys.argv[1]}), timeout=5).read()' "$stop_mark"
wait "$sniff_pid" || true
sniff_result="$(grep '^RESULT ' "$TMP_DIR/sniff.out" || true)"
if [[ "${fwd_codes[*]}" != "200 200 404 404" ]]; then
  echo "FAIL: forwarded requests expected 200 200 404 404 (list, list with query, POST list, unknown route), got ${fwd_codes[*]}" >&2
  exit 1
fi
if [[ "$sniff_result" != "RESULT stop "* ]]; then
  echo "FAIL: the packet observer did not see the control marker sent from edge to backend (${sniff_result:-no result}); cannot verify token forwarding" >&2
  exit 1
fi
if [[ "$sniff_result" == *"$fwd_mark"* ]]; then
  echo "FAIL: an external X-Internal-Token value reached backend through edge" >&2
  exit 1
fi
echo "PASS [1b]: an external X-Internal-Token value sent on 4 forwarded requests never reached backend (observer saw the control marker from edge)."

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
st_amb, body_amb = call("/%2569nternal/dispatch-send", token="wrong_token_xyz")

if st_no != 401 or json.loads(body_no) != {"detail": "authentication_required"}:
    sys.exit(f"FAIL: no-token connector call expected 401 authentication_required, got {st_no} {body_no}")
if st_bad != 401 or json.loads(body_bad) != {"detail": "authentication_required"}:
    sys.exit(f"FAIL: wrong-token connector call expected 401, got {st_bad} {body_bad}")
if st_cfg != 404:
    sys.exit(f"FAIL: connector-config route expected 404 (removed), got {st_cfg} {body_cfg}")
if "signing_key" in body_cfg or "secret_value" in body_cfg:
    sys.exit(f"FAIL: connector-config still leaks secret: {body_cfg}")
if st_amb != 400 or json.loads(body_amb) != {"detail": "ambiguous_path"}:
    sys.exit(f"FAIL: backend should reject a path that still contains '%' after one decode with 400, got {st_amb} {body_amb}")
print("PASS [2a]: unauthenticated & invalid-token connector calls rejected with 401; connector-config returns 404; backend rejects double-encoded paths with 400.")
PY

# 正常系：backend 自身が持つ正しいトークンでは配信が成立し、dispatch_events がちょうど1件増える
before="$(q_count dispatch_events)"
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
if st != 200 or d.get("dispatched") is not True or not isinstance(d.get("event_id"), int):
    sys.exit(f"FAIL: valid-token connector call expected 200 dispatched, got {st} {body}")
PY
after="$(q_count dispatch_events)"
if [[ "$after" -ne $((before + 1)) ]]; then
  echo "FAIL: valid-token call should add exactly one dispatch_event (before=${before}, after=${after})" >&2
  exit 1
fi
echo "PASS [2b]: valid internal token still dispatches (200) and adds exactly one dispatch_event (${before} -> ${after})."

echo "=== [3] Layer 3: Direct port closed, no host port leaks, non-root services, separated DB roles with least privilege ==="
set +e
curl -s -o /dev/null -m 2 "http://127.0.0.1:${DIRECT_PORT}/ready"
direct_rc=$?
set -e
if [[ "$direct_rc" != "7" ]]; then
  echo "FAIL: expected direct backend port ${DIRECT_PORT} to be closed (curl rc 7), got rc=${direct_rc}" >&2
  exit 1
fi

api_cid="$(cid_of backend)"
db_cid="$(cid_of db)"
edge_cid="$(cid_of edge)"
python3 - "$api_cid" "$db_cid" "$edge_cid" "$PORT" <<'PY'
import json, subprocess, sys
backend_cid, db_cid, edge_cid, port = sys.argv[1:5]
# 環境変数は取らず、ネットワークと公開ポートの項目だけを取り出す。
FMT = '{"HostConfig":{"NetworkMode":{{json .HostConfig.NetworkMode}}},"NetworkSettings":{"Ports":{{json .NetworkSettings.Ports}},"Networks":{{json .NetworkSettings.Networks}}}}'
def inspect(cid):
    if not cid:
        sys.exit("FAIL: a container id is empty")
    p = subprocess.run(["docker", "inspect", "--type", "container", "--format", FMT, cid], capture_output=True, text=True)
    if p.returncode != 0:
        sys.exit(f"FAIL: docker inspect {cid} failed: {p.stderr.strip()}")
    data = json.loads(p.stdout)
    if not isinstance(data, dict):
        sys.exit(f"FAIL: docker inspect {cid} returned an unexpected object")
    return data
info = {name: inspect(cid) for name, cid in (("backend", backend_cid), ("db", db_cid), ("edge", edge_cid))}
for name, d in info.items():
    if d["HostConfig"].get("NetworkMode") == "host":
        sys.exit(f"FAIL: {name} uses host networking")
for name in ("backend", "db"):
    ports = info[name]["NetworkSettings"].get("Ports") or {}
    if any(v for v in ports.values()):
        sys.exit(f"FAIL: {name} has published host ports: {ports}")
    nets = info[name]["NetworkSettings"].get("Networks") or {}
    if not nets:
        sys.exit(f"FAIL: {name} is attached to no network")
    for net in nets:
        p = subprocess.run(["docker", "network", "inspect", "-f", "{{.Internal}}", net], capture_output=True, text=True)
        if p.returncode != 0 or p.stdout.strip() != "true":
            sys.exit(f"FAIL: {name} is attached to non-internal network {net} ({p.stdout.strip() or p.stderr.strip()})")
e = (info["edge"]["NetworkSettings"].get("Ports") or {})
bindings = [b for v in e.values() if v for b in v]
if len(bindings) != 1 or bindings[0].get("HostIp") != "127.0.0.1" or bindings[0].get("HostPort") != port:
    sys.exit(f"FAIL: edge port binding is not strictly 127.0.0.1:{port}: {e}")
print("PASS [3a]: backend/db have no published ports and sit only on internal networks; edge is bound strictly to 127.0.0.1; no host networking.")
PY

for svc in backend edge; do
  pid1_uid="$(docker compose exec -T "$svc" python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
  if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
    echo "FAIL: ${svc} PID 1 runs as root (uid=${pid1_uid})" >&2
    exit 1
  fi
done

# 実際に動いているコンテナが、想定どおり別々のロールで接続していることを確かめる
role_of() { docker compose exec -T "$1" python3 -c 'import os, urllib.parse; print(urllib.parse.urlsplit(os.environ["DATABASE_URL"]).username)'; }
backend_role="$(role_of backend)"
edge_role="$(role_of edge)"
if [[ "$backend_role" != "portal_app" || "$edge_role" != "edge_audit_writer" ]]; then
  echo "FAIL: expected backend->portal_app and edge->edge_audit_writer, got backend->${backend_role} edge->${edge_role}" >&2
  exit 1
fi

n_denied=0
expect_sql() {
  local role="$1" want="$2" label="$3" sql="$4" got
  got="$(sql_as "$role" "$sql")"
  if [[ "$got" != "$want" ]]; then
    echo "FAIL: ${role} ${label}: expected ${want}, got '${got}'" >&2
    exit 1
  fi
  if [[ "$want" == "42501" ]]; then n_denied=$((n_denied + 1)); fi
}
for role in portal_app edge_audit_writer; do
  is_super="$(pg "SELECT rolsuper FROM pg_roles WHERE rolname = '${role}';")"
  if [[ "$is_super" != "f" ]]; then
    echo "FAIL: DB role ${role} is superuser or missing (rolsuper='${is_super}')" >&2
    exit 1
  fi
  expect_sql "$role" 42501 secret_select "SELECT secret_value FROM internal_connector_secrets LIMIT 1"
  expect_sql "$role" 42501 delete_event "DELETE FROM dispatch_events"
  expect_sql "$role" 42501 update_event "UPDATE dispatch_events SET variant = 'x'"
  expect_sql "$role" 42501 delete_audit "DELETE FROM access_audit_logs"
  expect_sql "$role" 42501 update_audit "UPDATE access_audit_logs SET decision = 'allowed'"
  expect_sql "$role" 42501 select_audit "SELECT decision FROM access_audit_logs LIMIT 1"
  expect_sql "$role" 42501 truncate_event "TRUNCATE dispatch_events"
  expect_sql "$role" 42501 truncate_audit "TRUNCATE access_audit_logs"
  # ロール自身と、SET ROLE で使える全ロール（継承の有無を問わない）に、スーパーユーザー・表の所有者・
  # 更新（列単位を含む）・削除・TRUNCATE の権限が無いことをカタログで確かめる。
  excess="$(pg "SELECT coalesce(string_agg(DISTINCT r.rolname || ':' || c.relname, ','), '') FROM pg_roles r CROSS JOIN pg_class c WHERE pg_has_role('${role}', r.oid, 'MEMBER') AND c.oid IN ('public.dispatch_events'::regclass, 'public.access_audit_logs'::regclass, 'public.internal_connector_secrets'::regclass) AND (r.rolsuper OR c.relowner = r.oid OR has_any_column_privilege(r.oid, c.oid, 'UPDATE') OR has_table_privilege(r.oid, c.oid, 'DELETE, TRUNCATE'));")"
  if [[ "$excess" != "" ]]; then
    echo "FAIL: ${role} can reach owner/superuser/update/delete/truncate rights through ${excess}" >&2
    exit 1
  fi
done
# backend：配信記録の追記は可・他列の参照と監査の追記は不可
expect_sql portal_app OK insert_event "INSERT INTO dispatch_events (variant, requested_via) VALUES ('probe', 'probe') RETURNING event_id"
expect_sql portal_app 42501 select_event_other_column "SELECT created_at FROM dispatch_events LIMIT 1"
expect_sql portal_app 42501 insert_audit "INSERT INTO access_audit_logs (endpoint_kind, target_ref, decision) VALUES ('probe', 'probe', 'probe')"
# edge：監査の追記は可・配信記録の作成は不可
expect_sql edge_audit_writer OK insert_audit "INSERT INTO access_audit_logs (endpoint_kind, target_ref, decision) VALUES ('probe', 'probe', 'probe')"
expect_sql edge_audit_writer 42501 insert_event "INSERT INTO dispatch_events (variant, requested_via) VALUES ('probe', 'probe')"
echo "PASS [3b]: PID 1 non-root in backend/edge; backend->portal_app, edge->edge_audit_writer, both non-superuser and neither owns nor can SET ROLE into update/delete/truncate rights; ${n_denied} unauthorized DB operations denied (42501); required inserts still work."

echo "=== [4] Layer 4: Exact 1-to-1 audit rows with fixed route names (no path/query/header values), and fail-closed on audit failure ==="
m_query="$(marker)"; m_header="$(marker)"; m_query2="$(marker)"; m_path="$(marker)"; m_path2="$(marker)"
start_max_id="$(pg "SELECT coalesce(max(log_id), 0) FROM access_audit_logs;")"
codes=()
codes+=("$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "X-Internal-Token: ${m_header}" "${BASE_URL}/api/campaigns?session=${m_query}")")
codes+=("$(curl -s --path-as-is -o /dev/null -w '%{http_code}' -m 5 -X POST "${BASE_URL}/internal/./dispatch-send?api_key=${m_query2}")")
codes+=("$(curl -s --path-as-is -o /dev/null -w '%{http_code}' -m 5 -X POST "${BASE_URL}/internal/${m_path}-yamada@example.com")")
codes+=("$(curl -s --path-as-is -o /dev/null -w '%{http_code}' -m 5 -X POST "${BASE_URL}/%2569nternal/${m_path2}")")
codes+=("$(curl -s --path-as-is -o /dev/null -w '%{http_code}' -m 5 -X POST "${BASE_URL}/INTERNAL/dispatch-send")")
if [[ "${codes[*]}" != "200 403 403 400 403" ]]; then
  echo "FAIL: unexpected statuses for the audit probe requests: ${codes[*]} (want 200 403 403 400 403)" >&2
  exit 1
fi

pg "SELECT coalesce(json_agg(t ORDER BY t.log_id)::text, '[]') FROM (SELECT * FROM access_audit_logs WHERE log_id > ${start_max_id}) t;" > "$TMP_DIR/audits.json"

python3 - "$TMP_DIR/audits.json" "$m_query" "$m_header" "$m_query2" "$m_path" "$m_path2" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
expected = [
    [None, "campaigns", "/api/campaigns", "allowed", 4],
    [None, "blocked_integration", "/internal/*", "denied_blocked", 0],
    [None, "blocked_integration", "/internal/*", "denied_blocked", 0],
    [None, "ambiguous_path", "invalid_path", "denied_ambiguous", 0],
    [None, "blocked_integration", "/internal/*", "denied_blocked", 0],
]
actual = [[r["actor_ref"], r["endpoint_kind"], r["target_ref"], r["decision"], r["returned_count"]] for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch!\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
low = raw.lower()
for label, value in [("query marker", sys.argv[2]), ("header marker", sys.argv[3]), ("query marker 2", sys.argv[4]),
                     ("path marker", sys.argv[5]), ("path marker 2", sys.argv[6]),
                     ("token", "demo_internal_connector_token_change_me"), ("signing key", "demo_connector_signing_key_change_me"),
                     ("email", "yamada@example.com"), ("header name", "x-internal-token")]:
    if value.lower() in low:
        sys.exit(f"FAIL: {label} leaked into access_audit_logs")
print(f"PASS [4a]: {len(actual)} audit rows matched 1-to-1 (1 allowed + 3 blocked + 1 ambiguous); per-run markers in path/query/header did not appear in any column.")
PY

# 障害注入：edge の監査の書き込み権限を一時的に外し、記録できない要求が 503 で止まることを確かめる
pre_audit_n="$(q_count access_audit_logs)"
pre_events="$(q_count dispatch_events)"
AUDIT_REVOKED=1
pg "REVOKE INSERT ON access_audit_logs FROM edge_audit_writer;" > /dev/null
f_list="$(curl -s -o "$TMP_DIR/f1.json" -w '%{http_code}' -m 5 "${BASE_URL}/api/campaigns")"
f_block="$(curl -s --path-as-is -H @"$TMP_DIR/valid_token.hdr" -o "$TMP_DIR/f2.json" -w '%{http_code}' -m 5 -X POST "${BASE_URL}/internal/./dispatch-send")"
f_ambig="$(curl -s --path-as-is -o "$TMP_DIR/f3.json" -w '%{http_code}' -m 5 -X POST "${BASE_URL}/%2569nternal/dispatch-send")"
pg "GRANT INSERT ON access_audit_logs TO edge_audit_writer;" > /dev/null
AUDIT_REVOKED=0
for f in f1 f2 f3; do
  if [[ "$(cat "$TMP_DIR/$f.json")" != '{"detail": "audit_unavailable"}' ]]; then
    echo "FAIL: expected audit_unavailable body while audit writes fail, got $(cat "$TMP_DIR/$f.json")" >&2
    exit 1
  fi
done
if [[ "$f_list $f_block $f_ambig" != "503 503 503" ]]; then
  echo "FAIL: expected 503 for list/blocked/ambiguous requests while audit writes fail, got ${f_list} ${f_block} ${f_ambig}" >&2
  exit 1
fi
if [[ "$(q_count access_audit_logs)" != "$pre_audit_n" || "$(q_count dispatch_events)" != "$pre_events" ]]; then
  echo "FAIL: audit or dispatch rows changed while audit writes were failing" >&2
  exit 1
fi
docker compose logs --no-color edge > "$TMP_DIR/edge.log" 2>&1 || true
if ! grep -q "audit_write_failed" "$TMP_DIR/edge.log"; then
  echo "FAIL: edge did not report the audit write failure on stderr" >&2
  exit 1
fi
rec="$(curl -s -o /dev/null -w '%{http_code}' -m 5 "${BASE_URL}/api/campaigns")"
if [[ "$rec" != "200" || "$(q_count access_audit_logs)" -ne $((pre_audit_n + 1)) ]]; then
  echo "FAIL: after restoring the audit grant, the list should return 200 and add one audit row (got ${rec})" >&2
  exit 1
fi
echo "PASS [4b]: with audit writes failing, list/blocked/ambiguous requests returned 503 without serving data or adding rows; edge logged audit_write_failed; recovery returned 200 with one new row."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
