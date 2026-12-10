-- 教材用の架空データベース初期化スクリプト（main：脆弱構成）
-- 実在の人物・企業・住所・連絡先・認証情報は一切含まない。すべて架空データ。

-- アンチパターン再現：アプリ接続ロールに SUPERUSER を与え、権限分離をしていない
CREATE ROLE app_rw WITH SUPERUSER LOGIN PASSWORD 'app_rw_demo_pass';

-- ① 申込を行った利用者の連絡先に対応する架空データ（公表の区分①＝メールアドレス中心、一部に氏名・住所。件数は再現しない）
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

-- ② 取引先業者・従業員等の情報に対応する架空データ（公表の区分②＝氏名・メール、一部に暗号化パスワード相当のダミー。保存方式は未公表のため方式を示さない固定文字列。件数は再現しない）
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

-- ③ 取引先業者・従業員等が利用する端末に関する情報に対応する架空データ（公表の区分③＝氏名・端末識別情報。件数は再現しない）
CREATE TABLE partner_devices (
    device_id INTEGER PRIMARY KEY,
    holder_name TEXT NOT NULL,
    device_identifier TEXT NOT NULL
);

INSERT INTO partner_devices (device_id, holder_name, device_identifier) VALUES
    (1, '鈴木 一郎', 'DEV-AA00-0001'),
    (2, '高橋 美咲', 'DEV-AA00-0002'),
    (3, '田中 健太', 'DEV-AA00-0003');

-- 教材用の内部秘密表（最小権限演習のターゲット。実在の秘密ではない固定ダミー値）
CREATE TABLE internal_secrets (
    secret_key TEXT PRIMARY KEY,
    secret_value TEXT NOT NULL
);

INSERT INTO internal_secrets (secret_key, secret_value) VALUES
    ('internal_signing_pepper', 'DUMMY_LAB_INTERNAL_SECRET_DO_NOT_EXPOSE');

-- 教材用の監査ログ表（main では一切記録しない状態＝運用・監視層の欠落を再現）
CREATE TABLE access_audit_logs (
    log_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    endpoint_kind TEXT NOT NULL,
    decision TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    returned_count INTEGER NOT NULL DEFAULT 0
);
