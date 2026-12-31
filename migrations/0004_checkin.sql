-- 来店チェックイン(設計は kintauros-plugins の docs/MYPAGE-CHECKIN-DESIGN-2026-12.md。C1)。
--   店舗の QR をメンバー本人が読み、保管庫が会員レコードの来店回数を +1 して、来店ログのアプリに 1 件追加する。
--   sites.checkin_token_*: 来店ログのアプリの「レコード追加」だけの API トークン(サイト DEK で暗号化。API 応答に返さない)。
--                          登録時と毎日、追加だけであること(閲覧・編集・削除・アプリ管理ができないこと)を検証する。
--                          checkin_token_app は検証したアプリの ID(設定のアプリを変えたらトークンを捨てる)
--   checkin_holds: 再チェックインの制限(同じ会員・同じ店舗で x 時間)と、書き込み中の印。
--                  会員は「会員アプリのページとレコード番号の HMAC」でしか持たない(アドレス・LINE の ID・レコード番号そのものは入れない)。
--                  位置の座標は入れない。持つのは判定(geo: 'ok' | 'none')と店舗からの距離(10m 単位)だけで、来店ログに書く値と同じ。
--                  制限の時間(最長 168 時間)を過ぎた行は日次の掃除で消す
ALTER TABLE sites ADD COLUMN checkin_token_enc TEXT;
ALTER TABLE sites ADD COLUMN checkin_token_last4 TEXT;
ALTER TABLE sites ADD COLUMN checkin_token_verified_at TEXT;
ALTER TABLE sites ADD COLUMN checkin_token_error TEXT;
ALTER TABLE sites ADD COLUMN checkin_token_app TEXT;

CREATE TABLE checkin_holds (
  site_id TEXT NOT NULL,
  member_hash TEXT NOT NULL,   -- 会員アプリのページとレコード番号の HMAC
  store TEXT NOT NULL,         -- 店舗の ID(設定の stores[].id。QR を作り直しても変わらない)
  at TEXT NOT NULL,            -- チェックインの時刻(分まで。会員レコードの最終来店日時に書く値と同じ)
  state TEXT NOT NULL,         -- 'pending'(書き込み中、または結果が分からない)| 'done'(記録済み)
  claimed_at TEXT NOT NULL,    -- 確保(または引き継ぎ)した時刻。書き込み中の印の古さを見る
  geo TEXT NOT NULL,           -- 位置の判定: 'ok'(店舗にいる)| 'none'(位置なしで記録)
  distance INTEGER,            -- 店舗からの距離(m。10m 単位。geo = 'ok' のときだけ)
  PRIMARY KEY (site_id, member_hash, store)
);
CREATE INDEX idx_checkin_holds_at ON checkin_holds(at);
