![DNS Root Zone Diff](assets/logo@1024.png)

# DNS Root Zone Diff

DNS root zone の変更を機械的に検知して通知するツール。

## 機能

- https://www.internic.net/domain/root.zone から 2時間に一度ゾーン取得
- DNSSEC トラストアンカー (root anchors) を https://data.iana.org/root-anchors/root-anchors.xml から同じ間隔で取得
- IANA の TLD リスト (https://data.iana.org/TLD/tlds-alpha-by-domain.txt) を同じ間隔で取得
- 前回との差分を検出
- 変更をカテゴリ別に整理（delegation / DNSSEC / glue / signature / zone / TLD / other）
- 再署名ノイズを除いた実質的な変更をサマリーにして Slack Webhook へ通知
- 同じサマリーを X (Twitter) API v2 へ 280文字ごとに分割して連投
- 同じサマリーを BlueSky (AT Protocol) へ 300文字ごとに分割して投稿
- diff 履歴を Web UI で閲覧 (Cloudflare [kumo](https://github.com/cloudflare/kumo) 製、Root Zone / Root Anchors / TLDs / TLD History のタブで分離)。TLD History では root zone の diff を TLD ごとの時系列で追える。ヘッダーに dark / light 切替スイッチと GitHub リポジトリへのリンク

## 運用中

- X (Twitter): [@dnsrootzonediff](https://x.com/dnsrootzonediff) — 実際の変更通知
- BlueSky: [@dnsrootzonediff.bsky.social](https://bsky.app/profile/dnsrootzonediff.bsky.social) — 実際の変更通知
- diff まとめページ (Web UI): <https://dns-root-zone-diff.yfujii.net/>

## 開発に必要なもの

| ツール | 用途 | 導入方法 |
|---|---|---|
| [mise](https://mise.jdx.dev/) | Go / golangci-lint / gitleaks のバージョン管理 | `curl https://mise.run \| sh` (macOS は `brew install mise`) |
| Go 1.26.5 | ビルド・テスト | `mise install` ([`mise.toml`](mise.toml) で固定) |
| golangci-lint 2.12.2 / gitleaks 8.30.1 | lint / シークレットスキャン | `mise install` (同上) |
| C コンパイラ | `go test -race` (CGO) に必要 | macOS: `xcode-select --install` / Ubuntu: `sudo apt install build-essential` |
| [pre-commit](https://pre-commit.com/) | コミット時のフック (gofmt / go vet / go test / golangci-lint / gitleaks) | macOS: `brew install pre-commit` / Ubuntu: `pipx install pre-commit` など |
| Node.js + npm | `web/frontend/` を変更するときのみ | mise などで任意のバージョンを導入 (CI は Node 22) |
| [gh](https://cli.github.com/) (任意) | PR の作成 | `brew install gh` など |

セットアップ:

```bash
mise install        # Go / golangci-lint / gitleaks / Node.js (フロントエンド用) を導入
pre-commit install  # コミットフックを有効化
# リポジトリ外でも go を使う場合
mise use -g go@1.26.5
```

`pre-commit` は Python 製で mise の管理対象外のため、OS ごとの方法で別途導入する。

`make test` は `go test -race -cover ./...` を実行するため、CGO が有効な C コンパイラが
必要になる (macOS は Xcode Command Line Tools、Ubuntu は build-essential)。

フロントエンドを変更する場合は、CI と同じく [`mise.toml`](mise.toml) で固定したバージョンの Node.js を使い、以下を実行する:

```bash
make frontend-install  # 初回のみ
make frontend-build    # internal/web/static に出力される
```

CI と同じチェックをまとめて実行する場合は `make ci` (gitleaks / vet / lint / test / build)。

## 設定

[`config.yaml.example`](config.yaml.example) を `config.yaml` にコピーして秘密情報を埋める。
設定例:

```yaml
zone_url: "https://www.internic.net/domain/root.zone"
# root anchors (DNSSEC トラストアンカー) の取得元。空にすると root anchors 監視を無効化 (省略時は IANA)
anchor_url: "https://data.iana.org/root-anchors/root-anchors.xml"
# IANA の TLD リストの取得元。空にすると TLD リスト監視を無効化 (省略時は IANA)
tld_url: "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
fetch_interval: "2h"
# VPS 用のデータディレクトリ。ローカル実行では "./data" にする。
data_dir: "/var/lib/dns-root-diff"
slack:
  enabled: false
  webhook_url: ""
twitter:
  enabled: false
  # OAuth 1.0a (レガシー)。本番は OAuth 2.0 を推奨。
  api_key: ""
  api_secret: ""
  access_token: ""
  access_secret: ""
  # OAuth 2.0 ユーザートークン (推奨)。アクセストークンは約2時間で失効し、
  # refresh_token で自動更新され、更新後のトークンはこのファイルへ書き戻される。
  oauth2_access_token: ""
  oauth2_refresh_token: ""
  oauth2_client_id: ""
  oauth2_client_secret: ""
  # 1回の検知で連投する最大ツイート数 (省略時 6)
  max_posts: 6
web:
  enabled: false
  listen: "127.0.0.1:8080"
bluesky:
  enabled: false
  handle: ""
  app_password: ""
  api_url: "https://bsky.social/xrpc"
  max_post_chars: 300
```

Twitter / BlueSky は `config.yaml` (または環境変数) の認証情報があると、`enabled: false` でも自動有効化される。Slack が自動有効化されるのは `SLACK_WEBHOOK_URL` 環境変数を設定した場合だけで、`config.yaml` の webhook を使う場合は `slack.enabled: true` が必要。無効にする場合は認証情報を空にする。

環境変数で OAuth 2.0 トークンを渡した場合、リロードのたびに環境変数の値が再適用されるため、サービスが refresh したトークンを永続化できない。自動更新を使う場合は `oauth2_access_token` / `oauth2_refresh_token` を `config.yaml` に書く。

環境変数で上書き可能:

- `DNS_ROOT_DIFF_ZONE_URL`
- `DNS_ROOT_DIFF_ANCHOR_URL`
- `DNS_ROOT_DIFF_TLD_URL`
- `DNS_ROOT_DIFF_INTERVAL`
- `DNS_ROOT_DIFF_DATA_DIR`
- `SLACK_WEBHOOK_URL`
- `TWITTER_API_KEY`
- `TWITTER_API_SECRET`
- `TWITTER_ACCESS_TOKEN`
- `TWITTER_ACCESS_SECRET`
- `TWITTER_OAUTH2_ACCESS_TOKEN`
- `TWITTER_OAUTH2_REFRESH_TOKEN`
- `TWITTER_OAUTH2_CLIENT_ID`
- `TWITTER_OAUTH2_CLIENT_SECRET`
- `TWITTER_MAX_POSTS`
- `DNS_ROOT_DIFF_WEB_ENABLED`
- `DNS_ROOT_DIFF_WEB_LISTEN`
- `BLUESKY_HANDLE`
- `BLUESKY_APP_PASSWORD`
- `BLUESKY_API_URL`
- `BLUESKY_MAX_POST_CHARS`

`BLUESKY_ENABLED` も読み込まれるが実質的な効果はない。認証情報があれば自動有効化され、認証情報が無ければ notifier は作られないため。無効化は `handle` / `app_password` を空にする。

認証情報 (OAuth トークンを含む)、`zone_url` / `anchor_url` / `tld_url`、`data_dir` は毎 tick 再読み込みされ、取得元 URL の変更は次回取得から反映される。再起動が必要なのは `fetch_interval` (ticker を起動時に生成) と `web.enabled` / `web.listen` (listener を起動時に bind)。`data_dir` の変更は新しいスナップショット/履歴には効くが、Web UI は起動時に掴んだ履歴ディレクトリを使い続ける。

## 変更のカテゴリと通知の内容

検知した変更は RR type でカテゴリ分けする。

| カテゴリ | 対象 RR type |
| --- | --- |
| `delegation` | NS |
| `DNSSEC` | DS, DNSKEY, NSEC, NSEC3, NSEC3PARAM, CDS, CDNSKEY |
| `glue` | A, AAAA |
| `signature` | RRSIG |
| `zone` | SOA, ZONEMD |
| `TLD` | TLD (TLD リスト監視の擬似 RR type) |
| `other` | 上記以外 |

root zone は12時間ごとに再署名され、その際 RRSIG 約2,800レコードが入れ替わって
SOA serial と ZONEMD の serial/digest も更新される。この**機械的な変更**
(対応付けできた RRSIG / SOA / ZONEMD の更新のみで、実質的な差分が無い回) だけの
場合は **Slack / X / BlueSky へ通知しない**。Web UI には全件が履歴として残る。

初回実行 (前回スナップショットなし) はベースラインとしてスナップショット保存のみ
行い、通知・履歴記録はしない (全レコードが added として通知されるのを防ぐため)。

機械的な変更かどうかは RR type ではなく**旧新の対応付け**で判定する。RRset が複数
レコードを持つ場合、差分は modified に畳まれず removed + added に分解されるため、
再署名では変わらないフィールドと TTL でレコードの組を作り、組になったものだけを
機械的な変更として扱う。

| RR type | 組を作るフィールド | 更新されてよいフィールド |
| --- | --- | --- |
| RRSIG | type covered, algorithm, labels, original TTL, signer | expiration, inception, key tag, signature |
| SOA | MNAME, RNAME, refresh, retry, expire, minimum | serial |
| ZONEMD | scheme, hash algorithm | serial, digest |

したがって以下は実質的な変更として通知する。

- TTL の変更 (RRSIG / SOA / ZONEMD いずれも)
- 組にならなかった追加・削除 (署名の欠落、digest algorithm のロールオーバーなど)
- SOA の MNAME/RNAME/refresh/retry/expire/minimum の変更
- ZONEMD の scheme/hash algorithm の変更
- RRSIG の algorithm・signer の変更

key tag は組を作るフィールドに含めない。ZSK ロールオーバーでは全 RRSIG の key tag が
一斉に変わるが、鍵の交代自体は apex の DNSKEY 変更として通知されるため。
逆に署名アルゴリズムのロールオーバーは全 RRSIG が組にならず大量の変更として通知される
(数十年に一度の事象なので意図的にそのままにしている)。

実質的な変更があった回は次の形式で通知する。X は280文字 (重み付き)、Slack は3,500文字、
BlueSky は `max_post_chars` (既定 300) ごとに分割し、2通以上になる場合はタイトル行に
`(1/3)` のような番号を付ける。以下の Slack の例では `re-signing` 行を含むが、
X と BlueSky は同じ簡潔な書式を使い、この行を省く。

タイトル行には「どのシリアル値からどのシリアル値への差分か」を載せるため、1通目だけで
どの回の差分かが分かる (同じ遷移を本文の serial 行で繰り返さない)。差分に SOA の変更が
含まれない場合 (root anchors / TLD リスト通知など) は `DNS Root Zone changes` /
`DNS Root Anchors changes` / `DNS TLD List changes` にフォールバックする。

```
2026072501 -> 2026072502 changes (1/2)
delegation 2 / DNSSEC 1 / glue 2
re-signing: 5600 RRSIG (omitted)

[delegation]
  - gone. NS ns1.dns.nic.gone.
  + newgtld. NS ns1.dns.nic.newgtld.
[DNSSEC]
  + newgtld. DS 12345 8 2 A1B2C3D4E5F60718293A4B5C6D7E8F...
```

`re-signing` の件数は RRSIG の変更件数 (removed + added) で、入れ替わったレコード数の
約2倍になる。明細はまずレコード単位 (RDATA は40文字まで。切り詰め時は末尾に `...`) で載せる。
上限 (`max_posts`) に収まらない場合は RDATA を先頭フィールドだけに短縮したレコード単位へ切り替える。
DS 系は DNSKEY を特定できる key tag / algorithm / digest type まで残す
(`  + newgtld. DS 12345 8 2 ...`)。それでも収まらない場合は TLD ごとの集約
(`  example. NS +1 -1`) に切り替え、最後まで収まらない場合は末尾に
`... +N more changes` として落とした件数を明記する。Slack は最大3通、X は最大
`max_posts` 通で、BlueSky は通数上限がなく `max_post_chars` のみ。

DNSKEY / CDNSKEY の明細には、鍵を識別できるよう key tag / ロール / 鍵長の注記を
付ける。注記はフル RDATA (40文字)・短縮 RDATA のどちらでも、切り詰めた RDATA の
後ろに付く。key tag は RFC 4034 Appendix B、鍵長は RFC 3110 (RSA) の公開鍵から
算出し、ロールは SEP ビットの有無で KSK / ZSK を判定する。鍵長は RSA なら
`2048b`、ECDSA / EdDSA なら `p256` / `ed25519` のように表示し、算出できない
場合は size を省く:

```
[DNSSEC]
  - . DNSKEY 256 3 8 AwEAAcorNxNc9t0ue1ZenPjVMRujlQ2Y... (key tag = 8763 (zsk), size = 2048b)
  + . DNSKEY 257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexT... (key tag = 20326 (ksk), size = 2048b)
```

以下は X と BlueSky の簡潔な書式の例。文字数や通数の上限によって、
明細の分割位置や短縮のされ方は異なる場合がある:

```
2026072501 -> 2026072502 changes (1/2)
delegation 2 / DNSSEC 1 / glue 2

[delegation]
  - gone. NS ns1.dns.nic.gone.
  + newgtld. NS ns1.dns.nic.newgtld.
[DNSSEC]
  + newgtld. DS 12345 8 2 A1B2C3D4E5F60718293A4B5C6D7E8F...
```

## 失敗時の扱い

スナップショットは通知・履歴より先に保存する。スナップショット保存後、通知前にプロセスが
停止すると、その変更は次回以降再検知されず通知されず、履歴にも残らない
(次回は差分ゼロになる)。スナップショット保存に失敗した場合は通知前に中断し、
次 tick で同じ差分を再試行する。通知の失敗はログのみで再試行しない。履歴は通知後に
書き込むため、通知が失敗しても履歴は残る (履歴の書き込み自体が失敗した場合はログのみ)。

## Root Anchors (DNSSEC トラストアンカー) の監視

root zone と同様に、IANA の root anchors ファイル
(https://data.iana.org/root-anchors/root-anchors.xml) を同じ間隔 (`fetch_interval`)
で取得し、前回スナップショットとの差分を検出する。

- 各 `<KeyDigest>` は DS レコード相当として扱い、**キーの追加** (`+`)・**削除** (`-`)・
  **退役** (`~`、`validUntil` 属性の付与) を検出する。退役日は明細の RData 末尾に
  `YYYY-MM-DD` として表示される
- 初回実行はベースラインとしてスナップショット保存のみ行い、通知・履歴記録はしない
- 差分履歴は zone とは別に `data_dir/anchor-diffs/` へ保存され、Web UI の
  Root Anchors タブで閲覧できる
- 通知タイトルは `DNS Root Anchors changes` で、DS ダイジェスト (64文字) が切れないよう
  明細行の RDATA 上限を広げている

```text
DNS Root Anchors changes
DNSSEC 2

[DNSSEC]
  + Kmyv6jo DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16
  ~ Kjqmt7v DS 19036 8 2 49AAC11D7B6F6446702E54A1607371607A1A41855200FD2CE1CDDE32F24E8FB5
    -> 19036 8 2 49AAC11D7B6F6446702E54A1607371607A1A41855200FD2CE1CDDE32F24E8FB5 2019-01-11
```

## TLD リストの監視

root zone / root anchors と同様に、IANA の TLD リスト
(https://data.iana.org/TLD/tlds-alpha-by-domain.txt) を同じ間隔 (`fetch_interval`)
で取得し、前回スナップショットとの差分を検出する。

- ファイル先頭の `# Version ...` 行からバージョン番号を取得し、履歴の serial 相当
  として使う。バージョンだけが進み TLD 集合が同じ回は差分なしとして扱う
- 各 TLD は擬似 RR type `TLD` の1レコードとして扱い、**TLD の追加** (`+`)・
  **削除** (`-`) を検出する。大文字小文字は区別せず小文字に正規化する
- 初回実行はベースラインとしてスナップショット保存のみ行い、通知・履歴記録はしない
- 差分履歴は zone / root anchors とは別に `data_dir/tld-diffs/` へ保存され、
  Web UI の TLDs タブで閲覧できる
- 通知タイトルは `DNS TLD List changes`
- X / BlueSky では、通知本体の後に、追加・削除された各 TLD の IANA WHOIS
  (whois.iana.org) から取得した最小情報をリプライとして投稿する
  (domain / status / remarks / created / changed / source)。Slack は対象外。
  WHOIS の取得に失敗した TLD はリプライを省略する

```text
DNS TLD List changes
TLD 2

[TLD]
  + newgtld. TLD
  - oldgtld. TLD
```

X / BlueSky のリプライ例:

```text
% whois helsinki.
...
domain:       HELSINKI
status:       FORMER
remarks:      Registration information:
created:      2015-12-10
changed:      2026-10-28
source:       IANA
```

## TLD 別履歴 (TLD History)

root zone の diff 履歴を TLD 単位に集約し、Web UI の **TLD History** タブで
TLD ごとの変更を時系列で閲覧できる。IANA TLD リストの監視 (TLDs タブ) とは別の機能。

- 変更履歴を持つ TLD を、最終変更が新しい順に一覧表示する。検索ボックスから
  履歴の有無にかかわらず任意の TLD を開ける
- 各 TLD の履歴には、TLD 直下のレコード (`example.` の NS / DS / DNSKEY など) と、
  配下の glue (`ns1.example.` の A / AAAA など) を含める
- RRSIG の再署名 (category=signature) は TLD の実質的な変更ではないため除外する
- 初回は既存の `data_dir/diffs/` を走査してバックフィルし、結果を
  `data_dir/tld-history/index.json` にキャッシュする。以降は追加された diff だけを
  取り込むため、履歴が増えても表示は高速
- 履歴の各イベントから、対応する root zone の diff 詳細 (`/diffs/<id>`) へ移動できる

## 実行

```bash
# 単発実行
make build
./bin/dns-root-diff -config config.yaml -once

# 定期実行
./bin/dns-root-diff -config config.yaml
```

## Web UI

`web.enabled: true` にすると定期実行モード時に diff 履歴を閲覧できる Web サーバーが起動する
(`-once` では起動しない)。履歴は変更検知のたびに JSON として保存される
(zone は `data_dir/diffs/`、root anchors は `data_dir/anchor-diffs/`、TLD リストは
`data_dir/tld-diffs/`)。TLD History は `data_dir/diffs/` から遅延構築され、
`data_dir/tld-history/index.json` にキャッシュされる。

- `GET /` : 一覧・詳細画面 (React + [@cloudflare/kumo](https://github.com/cloudflare/kumo))。Root Zone / Root Anchors / TLDs / TLD History のタブで切り替え。ヘッダーの月/太陽スイッチで dark / light を切り替えられ、選択は localStorage に保存される (未選択時は OS の設定に追従)。ヘッダーの "View on GitHub" はリポジトリへのリンク。カテゴリタブは URL のフラグメントでパーマリンク化されており、`/diffs/<id>#DNSSEC` で DNSSEC の絞り込みを直接開ける。狭い画面では diff テーブルを横スクロールして列の切れを防ぐ
- `GET /api/diffs?page=1&per_page=20` : root zone の diff 履歴一覧
- `GET /api/diffs/{id}` : root zone の diff 詳細。オプションで `category=<名前>` でカテゴリ絞り込み、`page` / `per_page` (既定 100、上限 100) で changes をページングできる。ページング時は応答に `changes_total` / `total_pages` が追加される。DNSKEY / CDNSKEY の変更には `old_key` / `new_key` (`tag` / `role` / `size`) が付き、画面では通知と同じ注記として表示される
- `GET /api/anchors/diffs?page=1&per_page=20` : root anchors の diff 履歴一覧
- `GET /api/anchors/diffs/{id}` : root anchors の diff 詳細 (上記と同じオプション付き)
- `GET /api/tlds/diffs?page=1&per_page=20` : TLD リストの diff 履歴一覧
- `GET /api/tlds/diffs/{id}` : TLD リストの diff 詳細 (上記と同じオプション付き)
- `GET /api/tld-history?page=1&per_page=20` : TLD 別履歴の一覧 (変更履歴を持つ TLD を最終変更が新しい順で返す)
- `GET /api/tld-history/{tld}?page=1&per_page=20` : 特定 TLD の履歴。検知イベントを新しい順に返し、各イベントにその TLD に関係する changes を含む。`stats` はページに関係なく全イベント分の集計。RRSIG の再署名は含まない。履歴が無い TLD は空の `events` を返す
- `GET /api/health` : 死活監視

一覧・詳細 API は `ETag` を返し、一致する `If-None-Match` 付きリクエストには `304 Not Modified` で応答する。

### `index.html` の head (テーマと favicon)

`web/frontend/index.html` はソース内にコメントを置かず、head の意図はこの節にまとめる。

- テーマ: React のマウント前に `data-mode` を適用してちらつきを防ぐインラインスクリプトを置いている。localStorage のキーは `theme` で、判定ロジックは `src/theme.ts` (`THEME_STORAGE_KEY` / `resolveMode`) と揃えること。未選択時は `prefers-color-scheme` に追従する
- favicon: `/favicon.svg` はヘッダーの `GlobeHemisphereWestIcon` (@phosphor-icons) と同じ図形で、SVG 内の `prefers-color-scheme` により light (`#18181b`) / dark (`#f5f5f5`) を切り替える
- ラスタフォールバック: SVG favicon 非対応ブラウザ (Safari 26 未満など) 向けに 32x32 / 16x16 の PNG を置く。light 版を先に、dark 版は `media="(prefers-color-scheme: dark)"` 付きで後ろに並べることで、`media` 属性を見ないブラウザは light 版を使う。`/favicon.ico` は icon 宣言が無い場合の自動取得にも使われる

フロントエンドのビルド成果物は `internal/web/static/` にコミットされ、go:embed で
バイナリに埋め込まれるため、通常のビルド・デプロイに Node.js は不要。
フロントエンド (`web/frontend/`) を変更した場合は再ビルドして成果物ごとコミットする:

```bash
make frontend-install  # 初回のみ
make frontend-build    # internal/web/static に出力される
```

インターネットへ公開する場合は nginx で TLS 終端するリバースプロキシを推奨。
設定例は [deploy/nginx.conf.example](deploy/nginx.conf.example) を参照。SELinux / firewalld の
記述は RHEL 系向けで、Ubuntu は AppArmor / ufw を使う。Ubuntu 24.04 の nginx 1.24 でも動くよう
`listen ... http2` 形式にしてあり、nginx 1.25.1 以降では `http2 on;` に切り替える
(ファイル内のコメント参照)。

## トレース (OpenTelemetry)

OpenTelemetry (OTLP) でトレースを送信できる。**既定では無効**で、`OTEL_EXPORTER_OTLP_ENDPOINT`
または `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` を設定したときだけ有効になる (未設定時は no-op)。

計装されるスパン:

| スパン | 内容 |
|---|---|
| `GET /api/diffs` など | Web UI / API のリクエスト (`GET /api/diffs/{id}` のようにルート単位の低カーディナリティ名) |
| `run` / `zone.run` / `anchor.run` / `tld.run` | 定期実行 (および `-once`) の 1 回分。`zone.records` / `zone.changes` / `anchor.digests` / `tld.count` / `tld.changes` 属性付き |
| `HTTP GET` | root zone / root anchors / TLD リストの取得 (`zone.run` / `anchor.run` / `tld.run` の子スパン。トレースコンテキストは HTTP ヘッダーで伝播) |

有効化は環境変数で行う:

```bash
export OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector.example.com:4317
export OTEL_EXPORTER_OTLP_INSECURE=true   # TLS なしの OTLP/gRPC を使う場合
export OTEL_SERVICE_NAME=dns-root-diff    # 既定値と同じなら不要
export OTEL_RESOURCE_ATTRIBUTES=deployment.environment=production
./bin/dns-root-diff -config config.yaml
```

systemd で運用する場合は drop-in で環境変数を渡す:

```ini
# /etc/systemd/system/dns-root-diff.service.d/telemetry.conf
[Service]
Environment=OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector.example.com:4317
Environment=OTEL_EXPORTER_OTLP_INSECURE=true
Environment=OTEL_SERVICE_NAME=dns-root-diff
Environment=OTEL_RESOURCE_ATTRIBUTES=deployment.environment=production
```

```bash
sudo systemctl daemon-reload
sudo systemctl restart dns-root-diff
```

エクスポーターは OTLP/gRPC。ヘッダー / TLS / 圧縮 / タイムアウトなどの設定は
OpenTelemetry の標準環境変数 (`OTEL_EXPORTER_OTLP_*`) に従う。
`OTEL_EXPORTER_OTLP_PROTOCOL` は使われない (HTTP/protobuf は非対応)。OTLP に対応した
バックエンド (Zabbix 8.0 の APM、Grafana Tempo、Jaeger など) へそのまま送信できる。

## テスト

```bash
make test
make lint
```

## VPS へのデプロイ

初回デプロイ前に VPS 側で次を用意する:

1. `dns-root-diff` ユーザー/グループを作成し、[`deploy/dns-root-diff.service`](deploy/dns-root-diff.service) を `/etc/systemd/system/` に配置する。
2. `config.yaml` を `/etc/dns-root-diff/config.yaml` に置く (当該ユーザーが読み書き可能であること。OAuth 2.0 トークン更新はこのファイルへ書き戻す)。
3. `data_dir: "/var/lib/dns-root-diff"` とし、systemd の `StateDirectory=dns-root-diff` と揃える。
4. 必要なら [`deploy/nginx.conf.example`](deploy/nginx.conf.example) を参考に nginx を設定する。

開発マシン (macOS arm64 → linux/amd64 クロスコンパイル) から:

```bash
cp deploy/deploy.env.example deploy/deploy.env
# deploy/deploy.env の DEPLOY_HOST を編集する (このファイルは gitignore 済み)
# VPS の Go バイナリと Cloudflare Workers 予備系をまとめてデプロイする
make deploy
```

接続先などのデプロイ設定 (`DEPLOY_HOST` / `BINARY` / `REMOTE_BIN` / `SERVICE`) はスクリプト外で管理する。[`deploy/deploy.sh`](deploy/deploy.sh) は `deploy/deploy.env` があれば読み込み、同名の環境変数が設定されていればそちらを優先する (例: `DEPLOY_HOST=other-host make vps-deploy`)。`DEPLOY_HOST` は必須で、未設定ならエラー終了する。`make deploy` は `vps-deploy` と `worker-deploy` を実行する。`make vps-deploy` は [`deploy/deploy.sh`](deploy/deploy.sh) を実行して VPS の Go バイナリのみを更新し (クロスコンパイル、scp、利用可能なら `restorecon`、`daemon-reload`、再起動、status 確認)、`make worker-deploy` は Cloudflare Workers 予備系を更新する。

## BCP (バックアップと災害復旧)

VPS のデータロストに備え、VPS 上の `/var/lib/dns-root-diff` を Cloudflare R2 へ片方向ミラーする。
既存の VPS 構成 (systemd + nginx + Go バイナリ) は維持したまま、以下の2段構えで復旧経路を確保する。

- **データバックアップ**: `rclone` + systemd timer で 30 分ごとに R2 へコピー
- **Web 予備系**: 同じ R2 バケットを読む Cloudflare Workers を待機させ、VPS 障害時は DNS 切替だけで Web UI を継続
- **別 VPS での再開**: R2 からデータを復元し、`config.yaml` は Google Drive / ローカル PC の控えから戻して起動

### 1. R2 バケットと rclone 設定 (初回のみ)

1. Cloudflare R2 にバケット (例: `dns-root-zone-diff`) を作成する。
2. 対象バケット限定の API トークン (Object Read & Write) を作成する。
3. VPS に `rclone` をインストールし、`/etc/dns-root-diff/rclone.conf` を配置する。
   雛形は [`deploy/rclone.conf.example`](deploy/rclone.conf.example)。
   パーミッションは `640`、所有者は `root:dns-root-diff` にする。
   R2 は S3 ACL 非対応のため `acl` は設定しないこと。

### 2. VPS へのバックアップ導入手順

```bash
# VPS 上 (要 sudo)
sudo install -o root -g root -m 755 deploy/r2-backup.sh /usr/local/bin/dns-root-diff-r2-backup
sudo install -o root -g root -m 755 deploy/r2-restore.sh /usr/local/bin/dns-root-diff-r2-restore
sudo install -o root -g root -m 644 deploy/dns-root-diff-backup.service /etc/systemd/system/
sudo install -o root -g root -m 644 deploy/dns-root-diff-backup.timer /etc/systemd/system/
sudo install -o root -g dns-root-diff -m 640 deploy/r2-backup.env.example /etc/dns-root-diff/backup.env
# /etc/dns-root-diff/backup.env の R2_REMOTE 等を実環境に合わせて編集する

sudo systemctl daemon-reload
sudo systemctl enable --now dns-root-diff-backup.timer
sudo systemctl start dns-root-diff-backup.service
sudo systemctl status dns-root-diff-backup.service --no-pager
```

`backup.env` の `R2_REMOTE` は `rclone.conf` のセクション名とバケット名を合わせて指定する
(例: `r2:dns-root-zone-diff`)。バックアップは `rclone copy` のため、VPS 側でファイルが削除されても
R2 側のバックアップは消えない。書き込み途中の `.tmp-*` は除外される。

初回セットアップ後、`deploy/r2-*.sh` やバックアップ用 systemd unit を更新した場合は、
ローカル PC から `make backup-deploy` で VPS に再配置できる。既存の `/etc/dns-root-diff/backup.env` と
`/etc/dns-root-diff/rclone.conf` は上書きしない。

### 3. `config.yaml` の退避 (秘密情報)

`config.yaml` には Slack / X / BlueSky の認証情報と、更新後の X OAuth 2.0 トークンが書き戻される。
R2 には置かず、**Google Drive やローカル PC などアクセス制限された場所へ定期的に退避する**
(可能なら暗号化した状態で保管し、リポジトリには絶対にコミットしない)。
VPS ロスト時は最新の `refresh_token` を含む控えが必要。

### 4. 別 VPS での復元手順

1. 旧 VPS の `dns-root-diff` を停止する (監視・通知の二重実行と OAuth トークン競合を防ぐ)。
2. 新 VPS にバイナリと systemd unit を配置し、`config.yaml` を安全な控えから `/etc/dns-root-diff/config.yaml` に置く (所有者 `dns-root-diff`、モード `600`)。
3. R2 からデータを復元する:

```bash
sudo /usr/local/bin/dns-root-diff-r2-restore
```

4. データの所有者・内容を確認してから起動する:

```bash
sudo chown -R dns-root-diff:dns-root-diff /var/lib/dns-root-diff
sudo systemctl enable --now dns-root-diff
sudo systemctl status dns-root-diff --no-pager
```

`r2-restore.sh` は `/etc/dns-root-diff/backup.env` と `/etc/dns-root-diff/rclone.conf` を読み込む。
復元後は `root.zone` / `root-anchors.xml` / `tlds-alpha-by-domain.txt` のベースラインも戻るため、
停止中に発生した変更も再開後の初回実行で検出・通知される。

### 5. Cloudflare Workers 予備系 (Web UI の即時継続)

`web/worker/` に、既存フロントエンドを Static Assets として配信し、`/api/*` を R2 から返す
Workers 実装を置いている。VPS が落ちた場合は Cloudflare の DNS を Worker に向けるだけで
Web UI を継続できる。

```bash
# 事前に wrangler へログインしておく (npx wrangler login --device など)
make worker-deploy
```

`web/worker/wrangler.toml` の `bucket_name` を実際の R2 バケット名に合わせ、必要なら
`routes` のコメントを外してカスタムドメインを設定する。Worker の `/api/*` は VPS の
[`internal/web/server.go`](internal/web/server.go) と同じ JSON 形状・ページング・ETag を返す。
フロントエンド (`web/frontend/`) や `web/worker/` を変更した場合は `make worker-deploy` で Worker も更新する。
`make vps-deploy` は VPS の Go バイナリのみを更新する。`make deploy` は `vps-deploy` と `worker-deploy` をまとめて実行する。

注意: Cloudflare Workers Free プランは CPU 時間上限が 10ms のため、3MB を超える
root zone diff 詳細 (`/api/diffs/{id}`) の JSON パースが上限に達する場合がある。
その場合は Workers Paid プラン ($5/月) を使うか、実質的変更のみに圧縮した軽量 JSON を
別途 R2 に配置する。
