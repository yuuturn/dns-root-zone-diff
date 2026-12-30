#!/usr/bin/env bash
set -euo pipefail

# dns-root-diff のデータディレクトリを Cloudflare R2 へ片方向コピーする。
# 実行環境:
#   - /etc/dns-root-diff/backup.env に設定を置く (雛形: deploy/r2-backup.env.example)
#   - rclone の設定 (/etc/dns-root-diff/rclone.conf) は事前に用意する
#   - 通常は systemd timer (dns-root-diff-backup.timer) から実行する
#
# 方針:
#   - rclone copy を使い、VPS 側で削除されたファイルを R2 側からも消さない
#     (誤操作で VPS のデータディレクトリが空になっても R2 のバックアップを守る)
#   - 書き込み途中の一時ファイル (.tmp-*) は同期対象から除外する

ENV_FILE="${BACKUP_ENV_FILE:-/etc/dns-root-diff/backup.env}"
if [[ -f "${ENV_FILE}" ]]; then
  # shellcheck source=/dev/null
  . "${ENV_FILE}"
fi

DATA_DIR="${DATA_DIR:-/var/lib/dns-root-diff}"
R2_REMOTE="${R2_REMOTE:-}"
RCLONE_CONFIG="${RCLONE_CONFIG:-/etc/dns-root-diff/rclone.conf}"
REFRESH_TLD_HISTORY_URL="${REFRESH_TLD_HISTORY_URL:-http://127.0.0.1:8080/api/tld-history?per_page=1}"

if [[ -z "${R2_REMOTE}" ]]; then
  echo "error: R2_REMOTE is not set. Configure ${ENV_FILE} (see deploy/r2-backup.env.example)." >&2
  exit 1
fi
if [[ ! -d "${DATA_DIR}" ]]; then
  echo "error: DATA_DIR does not exist: ${DATA_DIR}" >&2
  exit 1
fi
if [[ ! -f "${RCLONE_CONFIG}" ]]; then
  echo "error: RCLONE_CONFIG does not exist: ${RCLONE_CONFIG}" >&2
  exit 1
fi
if ! command -v rclone >/dev/null 2>&1; then
  echo "error: rclone is not installed." >&2
  exit 1
fi

# TLD History の永続インデックスは Web API 呼び出し時に更新される。
# バックアップ直前に一度 API を叩いて index.json を最新化しておく (ベストエフォート)。
if [[ -n "${REFRESH_TLD_HISTORY_URL}" ]] && command -v curl >/dev/null 2>&1; then
  curl -fsS --max-time 10 "${REFRESH_TLD_HISTORY_URL}" >/dev/null 2>&1 || true
fi

args=(
  --config "${RCLONE_CONFIG}"
  --transfers 8
  --checkers 8
  --exclude ".tmp-*"
  --exclude ".tmp-index-*"
)

if [[ -n "${RCLONE_EXTRA_ARGS:-}" ]]; then
  # 空白区切りで追加フラグを渡せる (例: RCLONE_EXTRA_ARGS="--dry-run --verbose")
  # shellcheck disable=SC2206
  extra=(${RCLONE_EXTRA_ARGS})
  args+=("${extra[@]}")
fi

exec rclone copy "${DATA_DIR}" "${R2_REMOTE%/}/data" "${args[@]}"
