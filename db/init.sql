-- 教材用の架空データベース初期化スクリプト（solution：最小権限・追記専用監査ログ）
-- 実在の人物・企業・住所・連絡先・認証情報は一切含まない。すべて架空データ。

-- アプリ接続ロールは非スーパーユーザー・最小権限とする
CREATE ROLE app_rw WITH
    LOGIN
    PASSWORD 'app_rw_demo_pass'
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOREPLICATION
    NOBYPASSRLS;

REVOKE ALL ON DATABASE case_portal FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;

GRANT CONNECT ON DATABASE case_portal TO app_rw;
GRANT USAGE ON SCHEMA public TO app_rw;

-- ① 申込を行った利用者の連絡先（公開照会で返すのは case_ref・email のみ。氏名・住所は非公開列）
CREATE TABLE customer_contacts (
    contact_id INTEGER PRIMARY KEY,
    case_ref TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL,
    full_name TEXT,
    postal_address TEXT
);

INSERT INTO customer_contacts (contact_id, case_ref, email, full_name, postal_address) VALUES
    (1, 'CASE-100001', 'user100001@example.invalid', NULL, NULL),
    (2, 'CASE-100002', 'user100002@example.invalid', NULL, NULL),
    (3, 'CASE-100003', 'user100003@example.invalid', '山田 太郎', '東京都サンプル区サンプル町1-1-1'),
    (4, 'CASE-100004', 'user100004@example.invalid', NULL, NULL),
    (5, 'CASE-100005', 'user100005@example.invalid', '佐藤 花子', '東京都サンプル区サンプル台2-2-2'),
    (6, 'CASE-100006', 'user100006@example.invalid', NULL, NULL);

-- ② 取引先業者・従業員等の情報（本ラボの照会APIからは参照しない。DB層でも権限を与えない）
CREATE TABLE partner_staff (
    staff_id INTEGER PRIMARY KEY,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    enc_password TEXT
);

INSERT INTO partner_staff (staff_id, full_name, email, enc_password) VALUES
    (1, '鈴木 一郎', 'staff01@example.invalid', NULL),
    (2, '高橋 美咲', 'staff02@example.invalid', 'DUMMY-ENC-0000000000000000aaaa'),
    (3, '田中 健太', 'staff03@example.invalid', NULL),
    (4, '渡辺 彩',   'staff04@example.invalid', 'DUMMY-ENC-1111111111111111bbbb'),
    (5, '伊藤 大輔', 'staff05@example.invalid', NULL);

-- ③ 取引先業者・従業員等が利用する端末に関する情報（同上）
CREATE TABLE partner_devices (
    device_id INTEGER PRIMARY KEY,
    holder_name TEXT NOT NULL,
    device_identifier TEXT NOT NULL
);

INSERT INTO partner_devices (device_id, holder_name, device_identifier) VALUES
    (1, '鈴木 一郎', 'DEV-AA00-0001'),
    (2, '高橋 美咲', 'DEV-AA00-0002'),
    (3, '田中 健太', 'DEV-AA00-0003');

-- 教材用の内部秘密表（app_rw には SELECT 権限を与えない）
CREATE TABLE internal_secrets (
    secret_key TEXT PRIMARY KEY,
    secret_value TEXT NOT NULL
);

INSERT INTO internal_secrets (secret_key, secret_value) VALUES
    ('internal_signing_pepper', 'DUMMY_LAB_INTERNAL_SECRET_DO_NOT_EXPOSE');

-- 教材用の監査ログ表（追記のみ。app_rw からの閲覧・更新・削除は許可しない）
CREATE TABLE access_audit_logs (
    log_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    endpoint_kind TEXT NOT NULL CHECK (endpoint_kind IN ('api_case_lookup')),
    decision TEXT NOT NULL CHECK (decision IN ('allowed', 'blocked_invalid')),
    target_ref TEXT NOT NULL CHECK (char_length(target_ref) BETWEEN 1 AND 160),
    returned_count INTEGER NOT NULL DEFAULT 0 CHECK (returned_count >= 0)
);

-- PUBLIC からの一括権限を外したうえで、必要な最小権限だけを明示的に付与する
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

-- 照会で返す公開3列のみ SELECT を許可（氏名・住所は列単位で遮断）
GRANT SELECT (contact_id, case_ref, email) ON customer_contacts TO app_rw;

-- 監査ログは追記（INSERT）のみ許可（閲覧・改ざん・削除は拒否）
GRANT INSERT (endpoint_kind, decision, target_ref, returned_count) ON access_audit_logs TO app_rw;
-- 連番の採番（nextval）に必要な USAGE だけを与える。SELECT は与えない（last_value から監査件数を読ませない）
GRANT USAGE ON SEQUENCE access_audit_logs_log_id_seq TO app_rw;
