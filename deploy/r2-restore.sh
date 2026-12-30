#!/usr/bin/env bash
set -euo pipefail

# Cloudflare R2 のバックアップから dns-root-diff のデータディレクトリを復元する。
# 新しい VPS でのリストア用。config.yaml は秘密情報を含むため R2 には置かず、
# Google Drive やローカル PC 等の安全な場所から別途配置する。
#
# 注意: 監視・通知の二重実行を避けるため、旧 VPS の dns-root-diff を停止してから
# 新 VPS でサービスを起動すること。

ENV_FILE="${BACKUP_ENV_FILE:-/etc/dns-root-diff/backup.env}"
if [[ -f "${ENV_FILE}" ]]; then
  # shellcheck source=/dev/null
  . "${ENV_FILE}"
fi

DATA_DIR="${DATA_DIR:-/var/lib/dns-root-diff}"
R2_REMOTE="${R2_REMOTE:-}"
RCLONE_CONFIG="${RCLONE_CONFIG:-/etc/dns-root-diff/rclone.conf}"

if [[ -z "${R2_REMOTE}" ]]; then
  echo "error: R2_REMOTE is not set. Configure ${ENV_FILE} (see deploy/r2-backup.env.example)." >&2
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

mkdir -p "${DATA_DIR}"
rclone copy "${R2_REMOTE%/}/data" "${DATA_DIR}" \
  --config "${RCLONE_CONFIG}" \
  --transfers 8 \
  --checkers 8 \
  --exclude ".tmp-*" \
  --exclude ".tmp-index-*"

# dns-root-diff ユーザーが存在し root で実行している場合は所有権を揃える。
if [[ "$(id -u)" -eq 0 ]] && id dns-root-diff >/dev/null 2>&1; then
  chown -R dns-root-diff:dns-root-diff "${DATA_DIR}"
  chmod 750 "${DATA_DIR}"
fi

if [[ ! -f "${DATA_DIR}/root.zone" ]]; then
  echo "warning: ${DATA_DIR}/root.zone was not found in the restored data." >&2
  echo "         Check R2_REMOTE and whether the backup has completed at least once." >&2
fi

echo "Restore complete: ${DATA_DIR}"
echo "Next steps:"
echo "  1. Place /etc/dns-root-diff/config.yaml from your secure backup (Google Drive / local PC)."
echo "  2. Ensure the dns-root-diff binary and systemd unit are installed."
echo "  3. Stop the old VPS service if it is still running, then start dns-root-diff on this VPS."
