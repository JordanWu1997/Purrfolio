#!/usr/bin/env bash
set -euo pipefail

# Leak-proof Public GitHub Sync for Purrfolio
#
# Exports a CLEAN public copy of the codebase + Work/Resume/Engineering showcase
# while STRICTLY stripping all personal notes, cat albums, music sheets, personal uploads,
# sparks, Noir memory, secrets, and private history.
#
# Usage:
#   bash scripts/sync-public-github.sh --dry-run      # Export to /tmp & verify zero personal files
#   bash scripts/sync-public-github.sh --push-code    # Push clean code to JordanWu1997/Purrfolio
#   bash scripts/sync-public-github.sh --push-pages   # Push clean showcase to JordanWu1997/JordanWu1997.github.io
#   bash scripts/sync-public-github.sh --push-all     # Push to BOTH Purrfolio and JordanWu1997.github.io

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
EXPORT_DIR="/tmp/purrfolio-public-export"
CACHE_GIT="${HOME}/.cache/purrfolio-public-git"
CODE_REMOTE="${GITHUB_CODE_REMOTE:-git@github.com:JordanWu1997/Purrfolio.git}"
PAGES_REMOTE="${GITHUB_PAGES_REMOTE:-git@github.com:JordanWu1997/JordanWu1997.github.io.git}"

MODE="${1:---dry-run}"

rm -rf "${EXPORT_DIR}"
mkdir -p "${EXPORT_DIR}"

# Export the public code + static showcase from an explicit allowlist (zero personal content or secrets).
rsync -a --delete \
  --exclude='__pycache__/' \
  --include='/.github/' --include='/.github/workflows/' --include='/.github/workflows/deploy-pages.yml' \
  --include='/package.json' --include='/package-lock.json' --include='/astro.config.mjs' \
  --include='/tsconfig.json' --include='/.gitignore' --include='/README.md' \
  --include='/DESIGN.md' --include='/KITTY_AGENT.md' --include='/AGENT_COWORK.md' \
  --include='/server.py' --include='/agent_policy.py' --include='/vault_index.py' --include='/memory_palace.py' \
  --include='/server_http_security.py' --include='/server_media.py' --include='/server_post_routes.py' --include='/server_read_routes.py' \
  --include='/docs/' --include='/docs/ARCHITECTURE.md' --include='/docs/DEPLOYMENT_AND_BACKUP_GUIDE.md' \
  --include='/docs/agent-platform-review.md' --include='/docs/agent-workflow-roadmap.md' \
  --include='/docs/assets/***' --include='/docs/adr/***' --include='/docs/sop/***' --include='/docs/specs/***' \
  --include='/scripts/' --include='/scripts/*.sh' --include='/scripts/*.mjs' --include='/scripts/*.service' --include='/scripts/*.timer' \
  --include='/tests/' --include='/tests/*.py' --include='/tests/README.md' \
  --include='/src/' --include='/src/content/' --include='/src/content/projects/' \
  --include='/src/content/projects/*.md' --exclude='/src/content/**' \
  --include='/src/data/' --include='/src/data/site.ts' --include='/src/data/profile.ts' --include='/src/data/site-copy.json' \
  --include='/src/data/slideshow.json' --exclude='/src/data/**' \
  --include='/src/components/***' --include='/src/pages/***' --include='/src/lib/***' \
  --include='/src/layouts/***' --include='/src/styles/***' --include='/src/vendor/***' --include='/src/*.ts' \
  --include='/public/' --include='/public/icons/***' --include='/public/images/' --include='/public/images/*.jpg' \
  --include='/public/images/*.svg' --include='/public/images/*.png' \
  --include='/public/images/httyc/***' --include='/public/sounds/***' \
  --include='/public/favicon.svg' --include='/public/manifest.webmanifest' \
  --include='/public/robots.txt' --include='/public/sw.js' \
  --exclude='*' \
  "${ROOT}/" "${EXPORT_DIR}/"

# Strip any draft project markdown so unpublished drafts never enter the public export.
python3 - "${EXPORT_DIR}/src/content/projects" <<'PY'
import re, sys
from pathlib import Path
pdir = Path(sys.argv[1])
if pdir.is_dir():
    for md in pdir.glob('*.md'):
        text = md.read_text(encoding='utf-8', errors='replace')
        m = re.match(r'^---\s*\n([\s\S]*?)\n---', text)
        if m and re.search(r'^draft\s*:\s*true\b', m.group(1), re.MULTILINE | re.IGNORECASE):
            md.unlink()
PY

# Keep empty collection directories & clean empty sparks.json so public repo clones build out of the box
mkdir -p "${EXPORT_DIR}/src/content/notes" "${EXPORT_DIR}/src/content/cats" "${EXPORT_DIR}/src/content/sheets"
mkdir -p "${EXPORT_DIR}/public/images/cats" "${EXPORT_DIR}/public/images/sheets" "${EXPORT_DIR}/public/images/uploads"
touch "${EXPORT_DIR}/src/content/notes/.gitkeep" \
      "${EXPORT_DIR}/src/content/cats/.gitkeep" \
      "${EXPORT_DIR}/src/content/sheets/.gitkeep" \
      "${EXPORT_DIR}/public/images/cats/.gitkeep" \
      "${EXPORT_DIR}/public/images/sheets/.gitkeep" \
      "${EXPORT_DIR}/public/images/uploads/.gitkeep"
printf '[]\n' > "${EXPORT_DIR}/src/data/sparks.json"
printf '[]\n' > "${EXPORT_DIR}/src/data/bookmarks.json"

# Export ONLY public-wing Memory Palace rooms so private room metadata never leaks.
python3 - "${ROOT}/src/data/palace-rooms.json" "${EXPORT_DIR}/src/data/palace-rooms.json" <<'PY'
import json, sys
from pathlib import Path
src, dst = Path(sys.argv[1]), Path(sys.argv[2])
rooms = json.loads(src.read_text(encoding='utf-8')) if src.is_file() else []
public_rooms = [r for r in rooms if isinstance(r, dict) and r.get('wing') == 'public']
dst.parent.mkdir(parents=True, exist_ok=True)
dst.write_text(json.dumps(public_rooms, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
PY

# Hard safety assertions — abort immediately if ANY personal file or secret slipped through!
LEAKED=0
for check in ".env" ".studio_auth.json" ".llm_settings.json" ".agent_security.json" ".agent_audit.jsonl" ".vault_index.sqlite" ".contact_messages.json" ".site_telemetry.json" "material" "src/data/noir-memory.json"; do
  if [ -e "${EXPORT_DIR}/${check}" ]; then
    echo "ERROR: Private path leaked into export: ${check}" >&2
    LEAKED=1
  fi
done
for req in "memory_palace.py" "server_http_security.py" "server_media.py" "server_post_routes.py" "server_read_routes.py" "src/data/palace-rooms.json" "src/data/bookmarks.json"; do
  if [ ! -f "${EXPORT_DIR}/${req}" ]; then
    echo "ERROR: Required public export file missing: ${req}" >&2
    LEAKED=1
  fi
done
if [ "$(tr -d '[:space:]' < "${EXPORT_DIR}/src/data/bookmarks.json")" != "[]" ]; then
  echo "ERROR: Private bookmarks leaked into export!" >&2
  LEAKED=1
fi
NOTE_CNT=$(find "${EXPORT_DIR}/src/content/notes" -name '*.md' | wc -l)
CAT_CNT=$(find "${EXPORT_DIR}/src/content/cats" -name '*.md' | wc -l)
SHEET_CNT=$(find "${EXPORT_DIR}/src/content/sheets" -name '*.md' | wc -l)
if [ "${NOTE_CNT}" -ne 0 ] || [ "${CAT_CNT}" -ne 0 ] || [ "${SHEET_CNT}" -ne 0 ]; then
  echo "ERROR: Personal collection markdown files leaked (notes=${NOTE_CNT}, cats=${CAT_CNT}, sheets=${SHEET_CNT})" >&2
  LEAKED=1
fi
if [ "${LEAKED}" -ne 0 ]; then
  exit 1
fi

SIZE=$(du -sh "${EXPORT_DIR}" | awk '{print $1}')
PROJ_CNT=$(find "${EXPORT_DIR}/src/content/projects" -name '*.md' | wc -l)
echo "✓ Clean public export ready at ${EXPORT_DIR} (${SIZE})"
echo "  Projects: ${PROJ_CNT} | Notes: 0 | Cats: 0 | Sheets: 0 | Secrets: 0"

if [ "${MODE}" = "--dry-run" ]; then
  echo "Dry run complete (nothing pushed). Use --push-code, --push-pages, or --push-all when ready."
  exit 0
fi

# Maintain a clean dedicated public git working tree (never exposes local private commit history!)
mkdir -p "${CACHE_GIT}"
if [ ! -d "${CACHE_GIT}/.git" ]; then
  git -C "${CACHE_GIT}" init -b main
  git -C "${CACHE_GIT}" config user.name "Kuan-Hsien Wu"
  git -C "${CACHE_GIT}" config user.email "jordankhwu@gmail.com"
fi

rsync -a --delete --exclude='.git/' "${EXPORT_DIR}/" "${CACHE_GIT}/"
git -C "${CACHE_GIT}" add -A
if ! git -C "${CACHE_GIT}" diff --cached --quiet; then
  COMMIT_MSG="sync: update Purrfolio public showcase ($(date -u +%Y-%m-%d\ %H:%M\ UTC))"
  git -C "${CACHE_GIT}" commit -m "${COMMIT_MSG}"
else
  echo "No file changes since last public sync."
fi

push_target() {
  local name="$1"
  local url="$2"
  if git -C "${CACHE_GIT}" remote get-url "${name}" >/dev/null 2>&1; then
    git -C "${CACHE_GIT}" remote set-url "${name}" "${url}"
  else
    git -C "${CACHE_GIT}" remote add "${name}" "${url}"
  fi
  echo "→ Pushing clean public snapshot to ${name} (${url})..."
  git -C "${CACHE_GIT}" push -u "${name}" main
}

case "${MODE}" in
  --push-code)
    push_target code "${CODE_REMOTE}"
    ;;
  --push-pages)
    push_target pages "${PAGES_REMOTE}"
    ;;
  --push-all)
    push_target code "${CODE_REMOTE}"
    push_target pages "${PAGES_REMOTE}"
    ;;
  *)
    echo "Unknown option: ${MODE}. Use --dry-run, --push-code, --push-pages, or --push-all." >&2
    exit 1
    ;;
esac

echo "✓ Public GitHub sync complete!"
