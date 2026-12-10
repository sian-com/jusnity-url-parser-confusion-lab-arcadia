# jusnity-url-parser-confusion-lab-arcadia

株式会社アルカディアが公表した SpeeCAN RAIDEN ほかへの不正アクセス事案のうち、**第25報（2026年11月2日更新）**で公表された「URLパースコンフュージョン脆弱性」（停止したはずのメール送信API連携機能が、URLの解釈のズレを突いて再び不正利用された）という構造上の論点を、ローカル環境（`127.0.0.1`）だけで安全に再現・修正演習できる、非公式の架空データ学習用リポジトリです。

解説記事（公式発表の整理・多層対策・AIエージェント修正実測）：[URLパースコンフュージョンとは｜アルカディアの事例とDocker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/url-parser-confusion-lab-arcadia/)

## 参照した公式発表（原本）

- 第1報〜最終報を書き足す公式ブログ記事（第25報にURLパースコンフュージョンの記載）：<https://raiden.site.ktaiwork.jp/archives/4597>
- 「不正アクセスの経過と当社の対処について」（2026年10月19日・第12報のPDF。第1波のディレクトリパストラバーサルと設定ファイル取得の経過）：<https://raiden.site.ktaiwork.jp/wp-content/uploads/sites/2/2026/10/2026_10_19AccessIncident.pdf>
- 「10月11日に発生した不正アクセスに関する報告書（最終）」（2026年11月30日・最終報告書PDF）：<https://raiden.site.ktaiwork.jp/wp-content/uploads/sites/2/2026/11/20261130_%E4%B8%8D%E6%AD%A3%E3%82%A2%E3%82%AF%E3%82%BB%E3%82%B9%E6%9C%80%E7%B5%82%E5%A0%B1%E5%91%8A.pdf>
- 会社サイトの案内：<https://www.arcadia.co.jp/info/4076>

> **重要な注意・利用境界（必ず確認すること）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**であり、株式会社アルカディアおよび SpeeCAN RAIDEN／NET119／119RAIDEN と提携・認定・公式の関係にはありません。
> - 公式発表は URLパースコンフュージョンの**技術的な中身（どの2つの部品の解釈がどうずれたか、どんなURLを送られたか、連携機能をどこで止めていたか）を一切公表していません**。本ラボの実装は、公表された「同じURLの解釈（パース）にズレが生じることで発生する」という定義だけを手がかりに、**教材用に選んだ一つの再現方法**です。実システムの構成・使用言語・製品・URL設計を推定・特定したものではありません。
> - 第三者が管理するシステムへ検証スクリプトや特殊なリクエストを実行しないこと。実在する個人情報・認証情報を投入しないこと。
> - 教材用のデモ資格情報（固定トークン・固定DBパスワード）を含む意図的な脆弱環境です。インターネットへ公開したり、本番・社内システムへ流用したりしないこと。
> - **隔離条件**：共有ネットワークに接続された端末で `main` ブランチを実行する場合は **Docker Engine 28.0.0 以降**を必須とします（Engine 28.0.0 未満では `127.0.0.1` バインドの公開ポートへ同一 L2 セグメントの他端末から到達できる場合があるため、旧版では隔離された演習環境でのみ実行すること）。また起動中は不審な外部サイトをブラウザで閲覧せず、演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを削除すること。

## ブランチ構成（演習用）

| ブランチ | 中身 | 用途 |
|---|---|---|
| `main`（現在） | **脆弱な構成のみ** | URLパースコンフュージョンの再現と、人またはAIエージェントによる多層修正の練習（解答なし） |
| `solution` | **多層修正済み構成 ＋ 厳密検証スクリプト** | 修正後の答え合わせ用（`git checkout solution` で確認） |

## 構成図（`main` ブランチ）

```text
[クライアント]
   │
   ├─(公開アクセス :18660)─▶ [edge（公開入口）] ──▶ [backend（配信コネクタ）] ──▶ [PostgreSQL]
   │     ・edge は停止したはずの内部コネクタ /internal/dispatch-send への外部アクセスを遮断する
   │       つもりだが、遮断判定が「生パスの完全一致」で、backend の正準化と解釈がズレている
   │     ・/internal/./dispatch-send ・//internal/dispatch-send ・/INTERNAL/dispatch-send など
   │       変形したURLは遮断をすり抜け、backend で配信コネクタに到達して配信が実行される
   │     ・backend のコネクタは認証トークンを検証せず、署名シークレットを返すデバッグ経路も開いている
   │     ・許可・拒否のいずれも access_audit_logs に記録されない
   │
   └─(直通ポート漏れ :18661)─▶ [backend 直通] / [過大権限DBロール portal_app (SUPERUSER)]
```

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではない） |
|---|---|
| **第2波（2026年10月22日〜23日）**：第19報で「外部システムからのAPI連携機能の停止」を行い、第25報で「メール送信APIへの連携機能を停止しましたが、URLパースコンフュージョン脆弱性を利用され、再度、外部からメール送信APIを不正に利用されました」と公表（原因2)）。10月22日6時30分頃に停止、10月23日10時30分頃に脆弱性を解消。 | 公開入口 `edge` が内部配信コネクタ `/internal/dispatch-send` への外部アクセスを遮断する構成とし、遮断判定（生パスの完全一致）と `backend` 側のパス正準化との**解釈のズレ**で遮断をすり抜けられる状態を `main` に置いた |
| **URLパースコンフュージョンの定義**：第25報の注記「同じURLの解釈（パース）にズレが生じることで発生する」「セキュリティ上の脆弱性」。技術的な中身・送られたURL・対象部品は**未公表**。 | 「同じ入力を複数の部品が別々のパーサーで解釈する」型（MITRE CWE-436 Interpretation Conflict／CWE-1471 Insufficiently Controlled Parser Differential に近い）として、edge と backend の2部品で正規化の差を作った。どの2部品がどうずれたかは公式発表に無く、本ラボ固有の設定 |
| **第1波（2026年10月11日〜13日）**：第12報PDFで、メディアサーバーのディレクトリパストラバーサルにより設定ファイル（config.ini）が取得され、その中の「システム連携用の認証情報（シークレットキー）」が窃取され、総当たりでログインされたと公表。 | 教材独自に、コネクタの署名シークレットを `internal_connector_secrets` 表に置き、`main` では backend のデバッグ経路 `/internal/connector-config` から参照できる状態（設定情報の露出。CWE-260 類似）とした。実在のパス名・ホスト名・設定ファイル名は再現に使っていない |
| **再発防止策**：最終報告書でWAFの設置、外部連携のセキュリティ強化（接続元IPアドレスの限定・アクセス頻度の制限）、社内監視体制の強化を公表。URLパースコンフュージョンそのものへの対策は「解消」以外は未記載。 | 教材独自の多層防御課題として、`main` に backend 直通ポート `:18661` と `SUPERUSER` ロール `portal_app` を置き、`solution` で直通ポート閉鎖・ネットワーク分離・DB最小権限・認証トークン必須化・自動検証スクリプト `verify_fixed.sh` を整備した |
| **記録の限界**：公式発表は第2波の通数・時刻・宛先を公表しておらず、監査の粒度にも触れていない。 | 教材独自の監査テーブル `access_audit_logs` を用意し、`main` では許可・拒否のいずれも記録されない状態、`solution` で個人情報本文・トークン・シークレットを含まない監査ログ記録を実装した |

## 必要環境

- **OS / シェル**：macOS / Linux（Windows の場合は WSL2）
- **Docker / Docker Compose v2**：Docker Engine 28.0.0 以降（`docker version --format '{{.Server.Version}}'` で確認）
- **コマンド**：`curl`（`--path-as-is` に対応したもの）、`bash`、`python3`
- **ポート変更**：環境変数 `LAB_PORT`（既定 `18660`、公開入口）と `LAB_DIRECT_PORT`（既定 `18661`、`main` の直通ポート）で変更できます（`.env` ではなくシェル環境変数で Compose とスクリプトの双方に渡すこと）。

## 演習の手順

### 1. 脆弱構成を起動して再現する

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

`reproduce.sh` は、変形したURLが edge の遮断をすり抜けて配信コネクタに到達すること、コネクタが無認証で配信を実行しシークレットを露出すること、直通ポートと過大権限ロールが開いていること、監査ログが残らないことを確認します。

### 2. 4つの観点を修正する

1. **URL解釈の統一層**：`edge` の遮断判定を `backend` と同一の正準化（パーセントデコード・`;` パラメータ除去・`.`／`..` 解決・余分なスラッシュの畳み込み・小文字化）に揃え、正準化後に `/internal/` 配下へ向かう外部リクエストを一律 `403`（`{"detail": "blocked_integration"}`）で拒否し、`backend` へは正準化したパスだけを転送すること。正常系（`/api/campaigns` の公開一覧）は `200` のまま保つこと。
2. **コネクタ認証・シークレット層**：`backend` の `/internal/dispatch-send` で内部認証トークン（`X-Internal-Token`）を検証し、未提示・不正トークンは `401`（`{"detail": "authentication_required"}`）で拒否すること。署名シークレットを返すデバッグ経路 `/internal/connector-config` は廃止（`404`）し、シークレットを応答へ出さないこと。
3. **構成・ネットワーク・DB最小権限層**：`docker-compose.yml` のバックエンド直通ポート（`:18661`）を閉じて edge 経由のみとし、`db`・`backend` をホストへ公開しないネットワーク分離を行い、`db/init.sql` のアプリ接続ロール `portal_app` から `SUPERUSER` を外し、内部秘密表 `internal_connector_secrets` の参照権と不要な `DELETE` 権限を与えない最小権限にすること。
4. **運用・監査ログ記録層**：公開一覧の取得（許可）と内部コネクタ経路への外部アクセス（拒否）の両方について、個人情報本文・トークン・シークレットを含めずに `access_audit_logs` テーブルへ監査ログ（`actor_ref`, `endpoint_kind`, `target_ref`, `decision`, `returned_count`）を記録すること。

### 3. 停止・ブランチ切り替え・答え合わせ

`main` と `solution` は Compose プロジェクト名を分けているため、**ブランチを切り替える前に必ず現在のブランチ側で `docker compose down -v` を実行してポートとボリュームを解放すること**。

```bash
docker compose down -v
git checkout solution
docker compose up -d --build
./scripts/verify_fixed.sh
docker compose down -v
```

## 関連リンク（Jusnity）

- 解説記事：[URLパースコンフュージョンとは｜アルカディアの事例とDocker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/url-parser-confusion-lab-arcadia/)
- 実践演習の例題：[Jusnity の例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ（初回相談・見積もり無料）](https://jusnity.shian.space/contact/)
