#!/usr/bin/env bash
set -euo pipefail

# dns-root-diff の R2 バックアップ用スクリプトと systemd unit を VPS に配置する。
# 初回セットアップや deploy/ 配下のバックアップ関連ファイルを変更したときに実行する。
# 接続先は deploy/deploy.env または環境変数 DEPLOY_HOST で指定する。
#
# 既存の /etc/dns-root-diff/backup.env と rclone.conf は上書きしない。
# backup.env が無い場合のみ雛形を配置し、timer の有効化は手動に委ねる。

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${DEPLOY_ENV_FILE:-${SCRIPT_DIR}/deploy.env}"

_DEPLOY_HOST_ENV="${DEPLOY_HOST-}"

if [[ -f "${ENV_FILE}" ]]; then
  # shellcheck source=/dev/null
  . "${ENV_FILE}"
fi

DEPLOY_HOST="${_DEPLOY_HOST_ENV:-${DEPLOY_HOST:-}}"

if [[ -z "${DEPLOY_HOST}" ]]; then
  echo "error: DEPLOY_HOST is not set." >&2
  echo "       Put it in ${ENV_FILE} (see deploy/deploy.env.example)," >&2
  echo "       or pass it via the environment: DEPLOY_HOST=<host> $0" >&2
  exit 1
fi

echo "==> Uploading backup files to ${DEPLOY_HOST}..."
scp \
  "${SCRIPT_DIR}/r2-backup.sh" \
  "${SCRIPT_DIR}/r2-restore.sh" \
  "${SCRIPT_DIR}/dns-root-diff-backup.service" \
  "${SCRIPT_DIR}/dns-root-diff-backup.timer" \
  "${SCRIPT_DIR}/r2-backup.env.example" \
  "${DEPLOY_HOST}:/tmp/"

echo "==> Installing backup scripts and systemd units..."
ssh "${DEPLOY_HOST}" '
  set -euo pipefail
  sudo install -o root -g root -m 755 /tmp/r2-backup.sh /usr/local/bin/dns-root-diff-r2-backup
  sudo install -o root -g root -m 755 /tmp/r2-restore.sh /usr/local/bin/dns-root-diff-r2-restore
  sudo install -o root -g root -m 644 /tmp/dns-root-diff-backup.service /etc/systemd/system/
  sudo install -o root -g root -m 644 /tmp/dns-root-diff-backup.timer /etc/systemd/system/
  rm -f /tmp/r2-backup.sh /tmp/r2-restore.sh /tmp/dns-root-diff-backup.service /tmp/dns-root-diff-backup.timer
  sudo systemctl daemon-reload

  if [ ! -f /etc/dns-root-diff/backup.env ]; then
    sudo install -o root -g dns-root-diff -m 640 /tmp/r2-backup.env.example /etc/dns-root-diff/backup.env
    rm -f /tmp/r2-backup.env.example
    echo "Created /etc/dns-root-diff/backup.env from the example."
    echo "Edit R2_REMOTE and rclone.conf, then enable the timer:"
    echo "  sudo systemctl enable --now dns-root-diff-backup.timer"
    exit 0
  fi

  rm -f /tmp/r2-backup.env.example
  if [ ! -f /etc/dns-root-diff/rclone.conf ]; then
    echo "warning: /etc/dns-root-diff/rclone.conf is missing." >&2
    echo "         The backup timer will be enabled but fail until rclone.conf is configured." >&2
  fi
  sudo systemctl enable dns-root-diff-backup.timer
  sudo systemctl restart dns-root-diff-backup.timer
'

echo "==> Backup deploy complete."
