# dns-root-diff

DNS root zone / root anchors / TLD リストの変更通知ツール。

https://www.internic.net/domain/root.zone ・ root anchors ・ IANA TLD リストを 2時間に一度取得し、前回との差分を検出して、Slack、X (Twitter)、または BlueSky に通知する。差分履歴は Web UI でも閲覧できる。

## コミュニケーション

- 日本語で会話する。

## 実装

- 言語: Go
- バージョン: 1.26.5
- ツールチェーン: `mise.toml` で Go 1.26.5 / golangci-lint 2.12.2 / gitleaks 8.30.1 を固定 (CI のバージョンと揃える)。フロントエンド用の Node.js も同ファイルで固定し、CI と `frontend-artifacts` が参照する。`mise install` で導入する
- リモートリポジトリ: GitHub (https://github.com/yuuturn/dns-root-zone-diff)
- Go module: `github.com/yfujii/dns-root-diff` (リポジトリ名 `dns-root-zone-diff` と異なるので注意)
- デプロイ先: VPS (vps1.osk.skr.yfujii.net, Ubuntu 24.04 LTS, x86_64, systemd 255)
- デプロイ方式: macOS arm64 で GOOS=linux GOARCH=amd64 クロスコンパイル → scp → systemd
- 開発手法: TDD (テスト駆動開発)
- フォーマッター / Linter / 型チェック: golangci-lint v2, go vet, gofmt
- シークレットスキャン: gitleaks v8 (`.gitleaks.toml`)
- pre-commit: gitleaks, gofmt, go vet, go test, golangci-lint をフックで実行
- CI: GitHub Actions (gitleaks + テスト + lint)

## アーキテクチャ

- `cmd/dns-root-diff/main.go`: エントリーポイント、定期実行ループ (zone + root anchors + TLD リストの3系統)
- `internal/fetcher`: HTTP で root zone / root anchors / TLD リスト取得
- `internal/zone`: zone ファイルパーサー
- `internal/anchor`: root anchors (https://data.iana.org/root-anchors/root-anchors.xml) XML パーサー。各 KeyDigest を擬似 DS レコード (Name=キーID, RData=keytag alg digesttype digest [退役日]) に写像し、既存 diff エンジンで差分検出する
- `internal/tld`: IANA TLD リスト (https://data.iana.org/TLD/tlds-alpha-by-domain.txt) パーサー。各行を擬似 TLD レコード (Name=<tld>., Type=TLD) に写像し、既存 diff エンジンで追加・削除を検出する。Version ヘッダを serial 相当として使う
- `internal/whois`: IANA WHOIS (whois.iana.org:43) クライアント。TLD の domain / status / remarks / created / changed / source を取得する (TLD 追加・削除通知へのリプライ用)
- `internal/diff`: 新旧レコード差分検出 + カテゴリ分類 (TLD 擬似 type を含む)
- `internal/dnssec`: DNSKEY RDATA の表示用情報 (key tag = RFC 4034 Appendix B、ロール = SEP ビット、鍵長 = RFC 3110 / ECDSA / EdDSA) の算出。通知 (`internal/notify`) と履歴 (`internal/store` 経由で Web API) の双方が使う
- `internal/store`: ローカルディスクへのスナップショット保存 (root.zone / root-anchors.xml / tlds-alpha-by-domain.txt) + diff 履歴の JSON 永続化 (`data_dir/diffs/` = zone、`data_dir/anchor-diffs/` = root anchors、`data_dir/tld-diffs/` = TLD リスト)
- `internal/tldhistory`: root zone の diff 履歴を TLD 単位に集約する読み取り専用インデックス。`data_dir/diffs/` を初回にバックフィルし、`data_dir/tld-history/index.json` にキャッシュ。以降は追加 diff のみ取り込む。TLD 配下 (glue 含む) の変更を対象とし、RRSIG の再署名は除外する
- `internal/notify`: Notifier インターフェース (Notify=zone / NotifyAnchors=root anchors / NotifyTLDs=TLD リスト)、Slack Webhook、X API v2 (OAuth 2.0 ユーザートークン)、BlueSky (AT Protocol)。TLD 通知では X / BlueSky が WHOIS 情報をリプライとして追記する (Slack は対象外)
- `internal/config`: YAML 設定 + 環境変数オーバーライド (`anchor_url` / `tld_url` は空なら該当監視を無効化)。サンプルはリポジトリ直下の `config.yaml.example`
- `internal/telemetry`: OpenTelemetry トレース (OTEL_EXPORTER_OTLP_ENDPOINT 未設定なら no-op)
- `internal/web`: diff 履歴閲覧の HTTP API (`/api/diffs` = zone、`/api/anchors/diffs` = root anchors、`/api/tlds/diffs` = TLD リスト、`/api/tld-history` = TLD 別履歴) + 静的配信 (フロントエンドを go:embed)
- `web/worker/`: Cloudflare Workers 予備系。既存フロントエンドを Static Assets として配信し、R2 にミラーされたデータから `/api/*` 互換レスポンスを返す
- `web/frontend/`: Web UI (Vite + React + @cloudflare/kumo)。Root Zone / Root Anchors / TLDs / TLD History のタブで履歴を分離表示。TLD History は検索と TLD ごとの検知イベントタイムラインを持つ。ビルド成果物は `internal/web/static/` にコミットする
- `deploy/`: systemd unit、デプロイシェル、nginx リバースプロキシ設定例
- `deploy/r2-backup.sh` / `deploy/r2-restore.sh`: Cloudflare R2 へのバックアップとリストア用スクリプト (systemd timer は `deploy/dns-root-diff-backup.timer`)

## 実行方法

```bash
# 単発実行
./bin/dns-root-diff -config config.yaml -once

# 定期実行
./bin/dns-root-diff -config config.yaml
```

## フロントエンド開発フロー

- `web/frontend/` を変更したら `make frontend-build` を実行し、出力された `internal/web/static/` を**変更と同じコミットに含める**。
- CI はフロントエンドを再ビルドし、`git status --porcelain internal/web/static` で成果物の一致を検証するため、ビルド忘れがあると CI が落ちる。
- dependabot (`.github/dependabot.yml`) が切ったブランチ (`dependabot/**`) の PR では、`frontend-artifacts` ワークフローがビルド成果物を自動コミット・push して CI を再実行するため、手動での成果物更新は不要 (Actions シークレット `FRONTEND_ARTIFACTS_PAT` が必要)。
- 通常の Go ビルド・デプロイには Node.js は不要 (成果物コミット済みのため)。
- kumo の standalone CSS には任意の Tailwind ユーティリティが含まれない。レイアウト用クラスは `web/frontend/src/app.css` に定義する。

## デプロイ

```bash
make deploy
```

`make deploy` は `vps-deploy` と `worker-deploy` を実行する。
`make vps-deploy` は `deploy/deploy.sh` を呼ぶ (Makefile 内に重複ロジックを持たない)。
`make worker-deploy` は Cloudflare Workers 予備系をデプロイする (`npx wrangler deploy --config web/worker/wrangler.toml`)。

BCP 用の追加ターゲット:

- `make backup-deploy`: R2 バックアップ用スクリプトと systemd unit を VPS に配置する (`deploy/backup-deploy.sh`、既存の `backup.env` / `rclone.conf` は上書きしない)

VPS では事前に `/etc/dns-root-diff/config.yaml` を配置し、`dns-root-diff` ユーザーが読み取り・書き込みできる必要がある (OAuth トークンの書き戻しに使う)。

X 通知は OAuth 2.0 ユーザートークン方式で、アクセストークンは 2時間で失効する。refresh_token による自動更新を行い、更新後のトークンを `/etc/dns-root-diff/config.yaml` へ永続化するため、systemd unit には当該ディレクトリへの書き込み許可 (`ReadWritePaths`) が必要。

## ブランチ戦略

- `main` への直接 commit は禁止
- 変更種別ごとに `<type>/<説明>` のブランチを切る。type は `feat` / `fix` / `docs` / `refactor` / `style` / `test` / `chore` を使う (例: `feat/root-anchors`, `fix/oauth-refresh`, `docs/readme-update`)
- commit メッセージも conventional commits 形式 (`feat:`, `fix:`, `docs:`, `refactor:`, `style:`, `test:`, `chore:`) を使う
- PR を作成し、GitHub Actions CI (`ci`) が PASS することを必須とする
- CI 通過後、merge はエージェントが行わず、ユーザーが PR をレビューして手動で merge する
- main ブランチは branch protection rule で直接 push を防止

```bash
# 作業例 (feat)
git checkout -b feat/update-notifier
# ... 変更 ...
git commit -m "feat: update notifier"
git push -u origin feat/update-notifier
# GitHub で PR 作成、CI 通過後にユーザーがレビューして手動で merge

# 他 type の例: docs 修正は docs/、バグ修正は fix/、リファクタは refactor/ でブランチを切る
git checkout -b docs/readme-update
git commit -m "docs: update README"
```

## 注意事項

- 設定ファイルは秘密情報を含む可能性があるため、パーミッションを適切に管理する。
- トークンや Webhook URL をリポジトリに commit しない。`config.yaml` は gitignore 済み。
- コミット前に gitleaks が秘密情報を検出する。ローカル確認は `make secrets`。
- VPS では SELinux が有効な場合があるため、バイナリと systemd unit ファイルのラベルを `restorecon` で修正する。
- Web UI を nginx で公開する場合、SELinux では `setsebool -P httpd_can_network_connect 1` が必要 (`deploy/nginx.conf.example` 参照)。
- main への直接 push を防ぐため、GitHub の branch protection rule で "Require a pull request before merging" を有効化する。
- 機能追加の PR では README.md / README-ja.md を同じ PR で更新する (更新漏れはレビューで指摘される)。
- GitHub Releases のタイトル・ノートは英語で作成する。
- 外部連携 (Slack / X / BlueSky などの notifier) の修正は、単体テストが通るだけでなく実サービスへの投稿で動作確認する。
