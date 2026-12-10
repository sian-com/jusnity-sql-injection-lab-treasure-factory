import os

import psycopg
from fastapi import FastAPI, Query
from fastapi.responses import JSONResponse

app = FastAPI(title="Case Lookup Demo API (Vulnerable Lab)")

DB_DSN = os.environ.get(
    "DATABASE_URL",
    "postgresql://app_rw:app_rw_demo_pass@db:5432/case_portal",
)


@app.get("/health")
def health():
    return {"status": "ok", "mode": "vulnerable"}


@app.get("/ready")
def ready():
    try:
        with psycopg.connect(DB_DSN) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM customer_contacts")
                seeded = cur.fetchone()[0]
        return {
            "status": "ready",
            "service": "jusnity-case-portal-lab",
            "variant": "vulnerable-main",
            "contacts_seeded": seeded,
        }
    except Exception:
        return JSONResponse(status_code=503, content={"status": "not_ready"})


@app.get("/api/cases/lookup")
def lookup_case(case_ref: str = Query(..., description="案件参照コード")):
    """
    教材用に創作した架空の照会 API（実在システムの機能・実装の推定ではない）。
    アンチパターン：
      1) 外部から受け取る入力値を文字列結合して SQL 文を組み立てている（SQLインジェクション）
      2) 入力値の形式検証をしていない
      3) DB エラーの詳細をレスポンスにそのまま返している
    """
    sql = (
        "SELECT contact_id, case_ref, email "
        f"FROM customer_contacts WHERE case_ref = '{case_ref}'"
    )
    try:
        with psycopg.connect(DB_DSN) as conn:
            with conn.cursor() as cur:
                cur.execute(sql)
                rows = cur.fetchall()
        items = [{"contact_id": r[0], "case_ref": r[1], "email": r[2]} for r in rows]
        return {"count": len(items), "items": items}
    except Exception as exc:
        # アンチパターン：エラーメッセージと SQL 文の手がかりを外部に返す
        return JSONResponse(
            status_code=500,
            content={"error": "sql_error", "detail": str(exc)},
        )
