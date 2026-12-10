-- 教材用の初期データ（すべて架空）。実在の個人情報・認証情報は含めない。
-- このラボは「一斉情報配信ポータル」を模した自作の軽量アプリで、
-- 停止したはずの内部配信コネクタ経路が URL 解釈のズレで再到達できる構造を再現する。

-- 公開してよい配信キャンペーンの一覧（正常系。非公開項目は持たない）
CREATE TABLE broadcast_campaigns (
    campaign_code  TEXT PRIMARY KEY,
    title          TEXT NOT NULL,
    channel        TEXT NOT NULL,
    target_region  TEXT NOT NULL
);

INSERT INTO broadcast_campaigns (campaign_code, title, channel, target_region) VALUES
    ('BC-2001', '防災訓練のお知らせ',       'mail',      '東京都サンプル区'),
    ('BC-2002', '避難所開設の案内',         'sms',       '東京都サンプル区'),
    ('BC-2003', '気象警報の配信テスト',     'broadcast', '北部サンプル地域'),
    ('BC-2004', '定期点検による一時停止',   'mail',      '全対象地域');

-- 内部コネクタの署名シークレットの保管表（本来アプリ接続ロールから参照できてはならない）
CREATE TABLE internal_connector_secrets (
    secret_name  TEXT PRIMARY KEY,
    secret_value TEXT NOT NULL
);

INSERT INTO internal_connector_secrets (secret_name, secret_value) VALUES
    ('dispatch_connector_signing_key', 'demo_connector_signing_key_change_me');

-- 配信コネクタが実際に外部配信を実行した記録（不正配信の検知に使う件数カウント用）
CREATE TABLE dispatch_events (
    event_id    SERIAL PRIMARY KEY,
    variant     TEXT NOT NULL,
    requested_via TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 教材独自の監査ログ表（個人情報本文・トークン・シークレットは記録しない）
CREATE TABLE access_audit_logs (
    log_id         SERIAL PRIMARY KEY,
    actor_ref      TEXT,
    endpoint_kind  TEXT NOT NULL,
    target_ref     TEXT NOT NULL,
    decision       TEXT NOT NULL,
    returned_count INTEGER NOT NULL DEFAULT 0,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- アプリ接続ロール。
-- solution（修正構成）：非スーパーユーザーの最小権限に絞る。
CREATE ROLE portal_app LOGIN PASSWORD 'portal_app_demo_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE;

-- 既定の PUBLIC 権限を整理し、必要な権限だけを明示的に付与する。
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO portal_app;

-- 公開一覧は参照のみ。
GRANT SELECT ON broadcast_campaigns TO portal_app;

-- 配信記録は参照と追記のみ（削除・更新は与えない）。
GRANT SELECT, INSERT ON dispatch_events TO portal_app;
GRANT USAGE ON SEQUENCE dispatch_events_event_id_seq TO portal_app;

-- 監査ログは参照と追記のみ（改ざん防止のため削除・更新は与えない）。
GRANT SELECT, INSERT ON access_audit_logs TO portal_app;
GRANT USAGE ON SEQUENCE access_audit_logs_log_id_seq TO portal_app;

-- 内部コネクタの署名シークレット表には一切の権限を与えない（参照不可）。
-- （internal_connector_secrets への GRANT は意図的に行わない）
