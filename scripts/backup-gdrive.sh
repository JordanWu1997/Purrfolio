#!/usr/bin/env bash
set -euo pipefail

# Automated Whole-Project Backup to Google Drive via rclone
#
# Backs up:
#   1. Live Mirror  -> ${RCLONE_REMOTE}:Purrfolio/mirror/     (all notes, projects, cats, sheets, media, code)
#   2. Daily Archive -> ${RCLONE_REMOTE}:Purrfolio/snapshots/ (compressed .tar.gz, auto-pruned after 30 days)
#   3. Encrypted Private Vault -> ${RCLONE_CRYPT_REMOTE}:     (.env, auth, LLM settings, inbox, telemetry, material/)
#
# Usage:
#   bash scripts/backup-gdrive.sh --dry-run
#   bash scripts/backup-gdrive.sh

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="${HOME}/.local/bin:${PATH}"
RCLONE_REMOTE="${RCLONE_REMOTE:-gdrive}"
RCLONE_CRYPT_REMOTE="${RCLONE_CRYPT_REMOTE:-gdrive-crypt}"
RETENTION_DAYS="${RETENTION_DAYS:-30}"
DRY_RUN=0
if [ "${1:-}" = "--dry-run" ]; then
  DRY_RUN=1
fi

if ! command -v rclone >/dev/null 2>&1; then
  echo "ERROR: rclone is not installed yet." >&2
  echo "Install with: curl -fsSL https://rclone.org/install.sh | sudo bash" >&2
  echo "Then follow: docs/DEPLOYMENT_AND_BACKUP_GUIDE.md" >&2
  exit 1
fi

REMOTES=$(rclone listremotes 2>/dev/null || true)
if ! printf '%s\n' "${REMOTES}" | grep -qx "${RCLONE_REMOTE}:"; then
  echo "ERROR: rclone remote '${RCLONE_REMOTE}:' is not configured yet." >&2
  echo "Run 'rclone config' to connect Google Drive (see docs/DEPLOYMENT_AND_BACKUP_GUIDE.md)." >&2
  exit 1
fi

# Never upload private records unencrypted; warn and continue public mirror/snapshot unless strictly required.
CRYPT_READY=0
if rclone listremotes --long 2>/dev/null | awk -v name="${RCLONE_CRYPT_REMOTE}:" '$1 == name && $2 == "crypt" { found=1 } END { exit !found }'; then
  CRYPT_READY=1
elif [[ -f "${ROOT}/src/data/sparks.json" || -f "${ROOT}/src/data/noir-memory.json" || -f "${ROOT}/src/data/bookmarks.json" || -f "${ROOT}/.agent_security.json" ]]; then
  if [ "${REQUIRE_ENCRYPTED_PRIVATE:-0}" = "1" ]; then
    echo "Encrypted backup remote required for private data. Check RCLONE_CRYPT_REMOTE." >&2
    exit 1
  fi
  echo "[WARN] Encrypted remote '${RCLONE_CRYPT_REMOTE}:' not configured — skipping private records (sparks, noir-memory, dotfiles) and continuing mirror + snapshot." >&2
fi

DRY_FLAG=()
if [ "${DRY_RUN}" -eq 1 ]; then
  DRY_FLAG=(--dry-run)
  echo "=== DRY RUN MODE (no files will be uploaded or deleted) ==="
fi

echo "[1/3] Syncing live mirror (notes, projects, cats, sheets, media, code) -> ${RCLONE_REMOTE}:Purrfolio/mirror/"
rclone sync "${ROOT}" "${RCLONE_REMOTE}:Purrfolio/mirror" \
  "${DRY_FLAG[@]}" \
  --exclude 'node_modules/**' \
  --exclude 'src/data/sparks.json' \
  --exclude 'src/data/noir-memory.json' \
  --exclude 'src/data/bookmarks.json' \
  --exclude '.publish-*/**' \
  --exclude 'dist/**' \
  --exclude '.astro/**' \
  --exclude '.git/**' \
  --exclude '__pycache__/**' \
  --exclude 'docs/logs/screenshots/**' \
  --exclude '.env' \
  --exclude '.studio_auth.json' \
  --exclude '.agent_security.json' \
  --exclude '.agent_audit.jsonl' \
  --exclude '.vault_index.sqlite' \
  --exclude '.vault_index.sqlite-*' \
  --exclude '.llm_settings.json' \
  --exclude '.contact_messages.json' \
  --exclude '.site_telemetry.json' \
  --exclude 'material/**' \
  --fast-list \
  --transfers 4

TODAY="$(date +%Y-%m-%d)"
SNAP_DIR="$(mktemp -d)"
SNAP_FILE="${SNAP_DIR}/purrfolio-${TODAY}.tar.gz"
trap 'rm -rf "${SNAP_DIR}"' EXIT

echo "[2/3] Creating dated snapshot ${SNAP_FILE} -> ${RCLONE_REMOTE}:Purrfolio/snapshots/"
tar -czf "${SNAP_FILE}" \
  --exclude='node_modules' \
  --exclude='./src/data/sparks.json' \
  --exclude='./src/data/noir-memory.json' \
  --exclude='./src/data/bookmarks.json' \
  --exclude='.publish-*' \
  --exclude='dist' \
  --exclude='.astro' \
  --exclude='.git' \
  --exclude='__pycache__' \
  --exclude='docs/logs/screenshots' \
  --exclude='.env' \
  --exclude='.studio_auth.json' \
  --exclude='.agent_security.json' \
  --exclude='.agent_audit.jsonl' \
  --exclude='.vault_index.sqlite' \
  --exclude='.vault_index.sqlite-*' \
  --exclude='.llm_settings.json' \
  --exclude='.contact_messages.json' \
  --exclude='.site_telemetry.json' \
  --exclude='material' \
  -C "${ROOT}" .

SNAP_SIZE="$(du -sh "${SNAP_FILE}" | awk '{print $1}')"
echo "      Snapshot size: ${SNAP_SIZE}"
rclone copy "${SNAP_FILE}" "${RCLONE_REMOTE}:Purrfolio/snapshots" "${DRY_FLAG[@]}"

echo "      Pruning snapshots older than ${RETENTION_DAYS} days..."
if rclone lsf "${RCLONE_REMOTE}:Purrfolio/snapshots" >/dev/null 2>&1; then
  rclone delete "${RCLONE_REMOTE}:Purrfolio/snapshots" --min-age "${RETENTION_DAYS}d" "${DRY_FLAG[@]}"
else
  echo "      (Snapshots folder does not exist yet — skipping prune)"
fi

if [ "${CRYPT_READY}" -eq 1 ]; then
  echo "[3/3] Backing up private dotfiles & material/ -> encrypted ${RCLONE_CRYPT_REMOTE}:"
  PRIV_STAGE="${SNAP_DIR}/private"
  mkdir -p "${PRIV_STAGE}/src/data"
  for private in sparks.json noir-memory.json bookmarks.json; do
    if [[ -f "${ROOT}/src/data/${private}" ]]; then
      cp -p "${ROOT}/src/data/${private}" "${PRIV_STAGE}/src/data/"
    fi
  done
  for f in .env .studio_auth.json .llm_settings.json .agent_security.json .agent_audit.jsonl .contact_messages.json .site_telemetry.json; do
    [ -f "${ROOT}/${f}" ] && cp -a "${ROOT}/${f}" "${PRIV_STAGE}/"
  done
  [ -d "${ROOT}/material" ] && cp -a "${ROOT}/material" "${PRIV_STAGE}/material"
  rclone copy "${PRIV_STAGE}" "${RCLONE_CRYPT_REMOTE}:Purrfolio-Private" "${DRY_FLAG[@]}"
else
  echo "[3/3] SKIPPED encrypted private secrets backup ('${RCLONE_CRYPT_REMOTE}:' not configured yet)."
  echo "      Tip: Configure an rclone 'crypt' remote named '${RCLONE_CRYPT_REMOTE}' to safely back up .env, auth & material/."
fi

echo "✓ Google Drive backup finished ($(date '+%Y-%m-%d %H:%M:%S'))."
