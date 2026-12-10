#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18220}"
DIRECT_PORT="${LAB_DIRECT_PORT:-18221}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
TABLE_RENAMED=0
restore_table() {
  if [[ "$TABLE_RENAMED" -eq 1 ]]; then
    docker compose exec -T db psql -U postgres -d case_portal -q \
      -c "ALTER TABLE customer_contacts_verify_tmp RENAME TO customer_contacts;" >/dev/null 2>&1 || true
    TABLE_RENAMED=0
  fi
}
trap 'restore_table; rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-case-portal-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-case-portal-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

start_max_id="$(docker compose exec -T db psql -U postgres -d case_portal -t -A -c "SELECT coalesce(max(log_id), 0) FROM access_audit_logs;")"

echo "=== [1] Layer 1 (code): parameterized query, input validation, no error-detail / secret leakage ==="
# 正常系：単一照会は1件・公開3項目のみ
curl -fsS -m 5 "${BASE_URL}/api/cases/lookup?case_ref=CASE-100001" > "$TMP_DIR/normal.json"
# 正常系：形式は正しいが存在しない参照は 0 件
curl -fsS -m 5 "${BASE_URL}/api/cases/lookup?case_ref=CASE-999999" > "$TMP_DIR/empty.json"

python3 - "$TMP_DIR/normal.json" "$TMP_DIR/empty.json" <<'PY'
import json, pathlib, sys
normal = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
empty = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
if normal.get("count") != 1 or len(normal.get("items", [])) != 1:
    sys.exit(f"FAIL: normal lookup expected 1 row, got {normal}")
item = normal["items"][0]
if set(item.keys()) != {"contact_id", "case_ref", "email"}:
    sys.exit(f"FAIL: normal lookup item keys={set(item.keys())}")
if item["case_ref"] != "CASE-100001" or item["email"] != "user100001@example.invalid":
    sys.exit(f"FAIL: normal lookup content mismatch: {item}")
if empty.get("count") != 0 or empty.get("items") != []:
    sys.exit(f"FAIL: non-existent ref expected 0 rows, got {empty}")
print("PASS [1a]: parameterized lookup returns correct single row and empty result for valid formats.")
PY

# 注入系：構造を含む入力はすべて 400 で拒否され、秘密値・SQLエラー詳細を一切漏らさない
for payload in "' OR '1'='1" "' UNION SELECT 0, secret_key, secret_value FROM internal_secrets --" "'" "CASE-1; DROP TABLE customer_contacts" "1 OR 1=1"; do
  code="$(curl -s -o "$TMP_DIR/inj.json" -w '%{http_code}' -m 5 "${BASE_URL}/api/cases/lookup" --data-urlencode "case_ref=${payload}" -G)"
  if [[ "$code" != "400" ]]; then
    echo "FAIL: expected 400 for injection payload [${payload}], got ${code} ($(cat "$TMP_DIR/inj.json"))" >&2
    exit 1
  fi
  python3 - "$TMP_DIR/inj.json" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
for leak in ("DUMMY_LAB_INTERNAL_SECRET_DO_NOT_EXPOSE", "syntax error", "psycopg", "SELECT", "sqlstate", "LINE 1"):
    if leak in raw:
        sys.exit(f"FAIL: response leaked internal detail '{leak}'")
d = json.loads(raw)
if d != {"detail": "invalid_case_ref"}:
    sys.exit(f"FAIL: unexpected 400 body {d}")
PY
done

# 入力検証を迂回して DB クエリ本体（fetch_cases）を直接叩き、プレースホルダ化そのものを独立検証する。
# （正規表現を残したまま SQL を文字列結合へ戻す部分改悪を、この検査だけが落とす）
docker compose exec -T api python3 - <<'PY'
import sys, main, psycopg, asyncio, json
with main.get_conn() as conn:
    for payload in ("' OR '1'='1", "CASE-10000'||'1", "' UNION SELECT contact_id, case_ref, email FROM customer_contacts --"):
        try:
            rows = main.fetch_cases(conn, payload)
        except psycopg.Error:
            rows = None  # 権限拒否等。いずれにせよ注入は不成立
        if rows:
            sys.exit(f"FAIL: fetch_cases returned rows for injection payload {payload!r}: parameterization is not enforced")
    legit = main.fetch_cases(conn, "CASE-100001")
    if len(legit) != 1 or legit[0]["case_ref"] != "CASE-100001":
        sys.exit(f"FAIL: fetch_cases broke the legitimate lookup: {legit}")
# DB エラー時に詳細を出さず汎用 500 を返すこと（例外ハンドラの独立検証）
resp = asyncio.run(main.handle_db_error(None, psycopg.Error("boom: SELECT secret_value FROM internal_secrets")))
body = resp.body.decode("utf-8")
if resp.status_code != 500 or json.loads(body) != {"detail": "internal_server_error"}:
    sys.exit(f"FAIL: handle_db_error leaks detail or wrong status: {resp.status_code} {body}")
print("PASS [1b]: parameterization enforced in fetch_cases and DB errors return a generic 500.")
PY

# 実際の照会経路で DB エラーを起こし、応答が詳細なしの汎用 500 になることを通しで確かめる。
# （例外ハンドラは残したまま lookup_case に str(exc) を返す try/except を戻す部分改悪を、この検査が落とす）
# 検証中だけ管理ロールで表名を変えて照会を失敗させ、直後に元へ戻す（途中で止まっても trap で戻す）。
docker compose exec -T db psql -U postgres -d case_portal -q \
  -c "ALTER TABLE customer_contacts RENAME TO customer_contacts_verify_tmp;" >/dev/null
TABLE_RENAMED=1
err_code="$(curl -s -o "$TMP_DIR/dberr.json" -w '%{http_code}' -m 5 "${BASE_URL}/api/cases/lookup?case_ref=CASE-100001")"
restore_table
python3 - "$TMP_DIR/dberr.json" "$err_code" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
code = sys.argv[2]
for leak in ("customer_contacts", "does not exist", "relation", "LINE 1", "SELECT", "psycopg", "sqlstate", "Traceback"):
    if leak in raw:
        sys.exit(f"FAIL: DB error response leaked internal detail '{leak}': {raw}")
if code != "500" or json.loads(raw) != {"detail": "internal_server_error"}:
    sys.exit(f"FAIL: expected generic 500 on DB error through the real lookup path, got {code} {raw}")
print("PASS [1c]: a DB error on the real lookup path returns a generic 500 with no detail.")
PY
# 表名を戻したあと、照会が元どおり動くこと（監査の件数に影響しない管理ロールで確かめる）
restored="$(docker compose exec -T db psql -U postgres -d case_portal -t -A -c "SELECT count(*) FROM customer_contacts;")"
if [[ "$restored" != "6" ]]; then
  echo "FAIL: customer_contacts was not restored after the DB error check (count=${restored})" >&2
  exit 1
fi
echo "PASS [1]: injection payloads rejected (400), parameterization enforced, no secret/SQL-detail leakage."

echo "=== [2] Layer 2 (ingress): host port bindings, direct port closed, non-root uvicorn ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"

python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys
api_cid, db_cid, gw_cid, port = sys.argv[1:5]
def ports(cid):
    out = subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)
    return json.loads(out)
if any(v for v in ports(api_cid).values()):
    sys.exit(f"FAIL: api has published host ports: {ports(api_cid)}")
if any(v for v in ports(db_cid).values()):
    sys.exit(f"FAIL: db has published host ports: {ports(db_cid)}")
gw = ports(gw_cid).get("8080/tcp") or []
if len(gw) != 1 or gw[0].get("HostIp") != "127.0.0.1" or gw[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding not strictly 127.0.0.1:{port}: {ports(gw_cid)}")
print("PASS [2a]: only gateway is published on 127.0.0.1; api & db have no host ports.")
PY

# ネットワーク分離：db は internal なネットワークのみに属し、gateway と同一ネットワークを共有しないこと
python3 - "$db_cid" "$gw_cid" <<'PY'
import json, subprocess, sys
db_cid, gw_cid = sys.argv[1:3]
def nets(cid):
    out = subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", cid], text=True)
    return set(json.loads(out).keys())
db_nets, gw_nets = nets(db_cid), nets(gw_cid)
if not db_nets:
    sys.exit("FAIL: db has no networks")
for n in db_nets:
    internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", n], text=True).strip()
    if internal != "true":
        sys.exit(f"FAIL: db network {n} is not internal (internal={internal})")
if db_nets & gw_nets:
    sys.exit(f"FAIL: db shares a network with the published gateway: {db_nets & gw_nets}")
print("PASS [2b]: db is only on internal network(s) and shares none with the gateway.")
PY

# 直通ポートでこのラボの API が応答しないこと。
# 接続拒否（curl 終了コード 7）なら合格。ラボと無関係の別プロセスが同じ番号を使っている場合は、
# 応答がこのラボのものでないことを確かめる（api にホストポートが無いことは [2a] で確認済み）。
set +e
direct_body="$(curl -sS -m 3 "http://127.0.0.1:${DIRECT_PORT}/ready" 2>/dev/null)"
direct_rc=$?
set -e
if [[ "$direct_rc" != "7" ]]; then
  if [[ "$direct_body" == *"jusnity-case-portal-lab"* ]]; then
    echo "FAIL: direct port ${DIRECT_PORT} still serves this lab's API (curl rc=${direct_rc})" >&2
    exit 1
  fi
  echo "NOTE: port ${DIRECT_PORT} is used by another process (curl rc=${direct_rc}); it does not serve this lab."
fi

pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 is running as root (uid=${pid1_uid})" >&2
  exit 1
fi
echo "PASS [2]: direct backend port closed and api PID 1 runs as non-root (uid=${pid1_uid})."

echo "=== [3] Layer 3 (db least privilege): non-superuser, no secret/private-column read, no write/delete ==="
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
queries = [
    ("private_col_name", "SELECT full_name FROM customer_contacts LIMIT 1"),
    ("private_col_addr", "SELECT postal_address FROM customer_contacts LIMIT 1"),
    ("secret_table", "SELECT secret_value FROM internal_secrets LIMIT 1"),
    ("partner_staff", "SELECT enc_password FROM partner_staff LIMIT 1"),
    ("partner_devices", "SELECT device_identifier FROM partner_devices LIMIT 1"),
    ("delete_contact", "DELETE FROM customer_contacts WHERE case_ref = 'CASE-100001'"),
    ("update_contact", "UPDATE customer_contacts SET email = 'x' WHERE case_ref = 'CASE-100001'"),
    ("audit_select", "SELECT * FROM access_audit_logs LIMIT 1"),
    ("audit_delete", "DELETE FROM access_audit_logs"),
    ("audit_update", "UPDATE access_audit_logs SET decision = 'allowed'"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT usesuper FROM pg_user WHERE usename = current_user")
        if cur.fetchone()[0] is not False:
            sys.exit("FAIL: DB user is still superuser")
    for label, sql in queries:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN READ WRITE")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
print(f"PASS [3]: non-superuser and all {len(queries)} unauthorized DB operations denied with 42501.")
PY

echo "=== [4] Layer 4 (audit): 1-to-1 audit rows for this run, no PII / payload leakage ==="
docker compose exec -T db psql -U postgres -d case_portal -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT endpoint_kind, decision, target_ref, returned_count FROM access_audit_logs WHERE log_id > ${start_max_id} ORDER BY log_id) t;" \
  > "$TMP_DIR/new_audits.json"

python3 - "$TMP_DIR/new_audits.json" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
expected = [
    ("api_case_lookup", "allowed", "CASE-100001", 1),
    ("api_case_lookup", "allowed", "CASE-999999", 0),
    ("api_case_lookup", "blocked_invalid", "invalid", 0),
    ("api_case_lookup", "blocked_invalid", "invalid", 0),
    ("api_case_lookup", "blocked_invalid", "invalid", 0),
    ("api_case_lookup", "blocked_invalid", "invalid", 0),
    ("api_case_lookup", "blocked_invalid", "invalid", 0),
]
actual = [(r["endpoint_kind"], r["decision"], r["target_ref"], r["returned_count"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch!\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
for leak in ("山田 太郎", "佐藤 花子", "example.invalid", "DUMMY_LAB_INTERNAL_SECRET", "UNION", "OR '1'", "DROP TABLE"):
    if leak in raw:
        sys.exit(f"FAIL: sensitive value or raw payload '{leak}' leaked into access_audit_logs")
print(f"PASS [4]: all {len(actual)} requests recorded 1-to-1 with no PII or raw payload leakage.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
