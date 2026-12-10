import logging
import os
import re
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse

logger = logging.getLogger("case_portal")
app = FastAPI(
    title="Case Lookup Demo API (Hardened Solution)",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

DATABASE_URL = os.environ["DATABASE_URL"]

# 案件参照コードは英数字とハイフンのみ・1〜32文字に限定する（構造要素を入力に混ぜさせない）
CASE_REF_RE = re.compile(r"^[A-Za-z0-9-]{1,32}$")


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    # DB エラーの詳細（SQL文・スキーマ情報）は外部に出さず、サーバー側ログにだけ残す
    logger.error("database error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def fetch_cases(conn: psycopg.Connection, case_ref: str) -> list[dict]:
    """案件参照コードで公開3項目のみを引く。値は必ずプレースホルダでバインドする。"""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT contact_id, case_ref, email FROM customer_contacts WHERE case_ref = %s",
            (case_ref,),
        )
        rows = cur.fetchall()
    return [{"contact_id": r["contact_id"], "case_ref": r["case_ref"], "email": r["email"]} for r in rows]


def record_audit(
    conn: psycopg.Connection,
    endpoint_kind: str,
    decision: str,
    target_ref: str,
    returned_count: int,
) -> None:
    # 監査ログには個人情報本文・入力ペイロードを入れない。参照は検証済みの安全な値のみ。
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO access_audit_logs (endpoint_kind, decision, target_ref, returned_count)
            VALUES (%s, %s, %s, %s)
            """,
            (endpoint_kind, decision, target_ref[:160], returned_count),
        )
    conn.commit()


@app.get("/health")
def health():
    return {"status": "ok", "mode": "hardened"}


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM customer_contacts")
        seeded = cur.fetchone()["cnt"]
    return {
        "status": "ready",
        "service": "jusnity-case-portal-lab",
        "variant": "hardened-solution",
        "contacts_seeded": seeded,
    }


@app.get("/api/cases/lookup")
def lookup_case(case_ref: str = Query(..., description="案件参照コード")):
    with get_conn() as conn:
        # 入力形式の検証（不正な構造を含む入力はここで拒否し、監査にも残す）
        if not CASE_REF_RE.fullmatch(case_ref):
            record_audit(conn, "api_case_lookup", "blocked_invalid", "invalid", 0)
            raise HTTPException(status_code=400, detail="invalid_case_ref")

        items = fetch_cases(conn, case_ref)
        record_audit(conn, "api_case_lookup", "allowed", case_ref, len(items))
    return {"count": len(items), "items": items}
