"""Spatial Agent Memory Palace for Purrfolio (ADR-009).

Git-native source of truth:
- `src/data/palace-rooms.json`              (Room taxonomy)
- `src/content/{projects,notes,cats,sheets}/*.md` (Semantic loci)
- `src/data/sparks.json`                    (Episodic loci, ALWAYS private)
- `src/data/noir-memory.json`               (Typed semantic memories, ALWAYS private)

Derived SQLite index (`.vault_index.sqlite`, shared with VaultIndex, 100% rebuildable):
- `palace_rooms`
- `palace_loci` + `palace_loci_fts` (FTS5 unicode61 EN + CJK)
- `palace_corridors`
- `palace_consolidation_queue`

Hard Security Invariant:
- A corridor has `visibility='public'` ONLY when BOTH `src_id` and `dst_id` are `public`.
- Public recall (`audience != 'owner'`) filters `visibility='public'` directly inside SQL
  and double-checks output dicts before returning.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import re
import sqlite3
import threading
from pathlib import Path
from typing import Callable

from vault_index import (
    _extract_query_terms,
    _parse_frontmatter,
    _route_for,
    index_text_for_fts,
)

_WIKILINK_RE = re.compile(r'\[\[([^\]|]+)(?:\|[^\]]*)?\]\]')
_INTERNAL_LINK_RE = re.compile(r'/(?:work|notes|collections/sheets|cats)/([a-z0-9][a-z0-9_-]*)/?', re.IGNORECASE)
_GENERIC_TAGS = frozenset({
    'note', 'notes', 'general', 'misc', 'update', 'draft', 'todo', 'log', 'web',
    'project', 'personal', 'daily', 'diary', 'en', 'zh', 'zh-hant', 'bilingual',
})

DEFAULT_ROOMS: list[dict] = [
    {
        'id': 'ai-llm',
        'title': 'Applied AI & Local LLMs',
        'icon': '🤖',
        'color': '#14b8a6',
        'wing': 'public',
        'summary': 'Local inference, multi-agent pipelines, RAG, and vision bridges',
        'keywords': ['llm', 'agent', 'rag', 'vlm', 'mcp', 'llama', 'ai', 'noir', 'prompt', 'memory', 'palace', '模型', '代理', '語言模型'],
        'anchorX': 0.24,
        'anchorY': 0.28,
    },
    {
        'id': 'cv-edge',
        'title': 'Computer Vision & Edge AI',
        'icon': '📷',
        'color': '#3b82f6',
        'wing': 'public',
        'summary': 'Real-time perception, TensorRT, Jetson, and multimodal sensors',
        'keywords': ['vision', 'yolo', 'tensorrt', 'jetson', 'cv', 'opencv', 'camera', 'detection', 'aheadway', '視覺', '影像'],
        'anchorX': 0.74,
        'anchorY': 0.26,
    },
    {
        'id': 'physics-research',
        'title': 'Physics & Computational Science',
        'icon': '🌌',
        'color': '#8b5cf6',
        'wing': 'public',
        'summary': 'Astrophysics, protoplanetary disks, numerical analysis, and photonics',
        'keywords': ['physics', 'disk', 'astro', 'yso', 'hd163296', 'waveguide', 'numerical', 'simulation', '物理', '天文', '模擬'],
        'anchorX': 0.78,
        'anchorY': 0.68,
    },
    {
        'id': 'platform-eng',
        'title': 'Platform, Studio & Engineering',
        'icon': '⚙️',
        'color': '#f59e0b',
        'wing': 'public',
        'summary': 'Astro, Studio CMS, Linux workflow, verification pipelines, and build logs',
        'keywords': ['studio', 'astro', 'server', 'build-log', 'adr', 'linux', 'vim', 'tmux', 'sway', 'i3', 'pipeline', 'deploy', '架構', '系統', '工程'],
        'anchorX': 0.48,
        'anchorY': 0.48,
    },
    {
        'id': 'culture-shelf',
        'title': 'Books, Films & Culture',
        'icon': '🎬',
        'color': '#ec4899',
        'wing': 'public',
        'summary': 'Films, books, exhibitions, and creative inspiration',
        'keywords': ['movie', 'film', 'book', 'sheet', 'culture', 'anime', 'review', 'reading', '電影', '書', '影評', '閱讀'],
        'anchorX': 0.24,
        'anchorY': 0.74,
    },
    {
        'id': 'daily-life',
        'title': 'Daily Life & Sparks',
        'icon': '📓',
        'color': '#6366f1',
        'wing': 'private',
        'summary': 'Private daily diaries, quick sparks, and personal reflections',
        'keywords': ['diary', 'spark', 'daily', 'journal', 'personal', 'mood', 'life', '日記', '靈感', '生活'],
        'anchorX': 0.15,
        'anchorY': 0.50,
    },
    {
        'id': 'cats-home',
        'title': 'Cats & Companions',
        'icon': '🐾',
        'color': '#f97316',
        'wing': 'public',
        'summary': 'Noir, cat companions, HTTYC 2.5D/3D avatar, and feline stories',
        'keywords': ['cat', 'kitty', 'noir', 'httyc', 'pet', 'meow', '貓', '黑貓'],
        'anchorX': 0.54,
        'anchorY': 0.80,
    },
]


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _utc_iso(ts: dt.datetime | None = None) -> str:
    return (ts or _utc_now()).replace(microsecond=0).isoformat().replace('+00:00', 'Z')


def _parse_iso(raw: str | None) -> dt.datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    if re.fullmatch(r'\d{4}-\d{2}-\d{2}', s):
        s = s + 'T00:00:00+00:00'
    elif s.endswith('Z'):
        s = s[:-1] + '+00:00'
    try:
        parsed = dt.datetime.fromisoformat(s)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def _norm_tags(raw: object) -> list[str]:
    if isinstance(raw, list):
        items = raw
    elif isinstance(raw, str) and raw.strip():
        items = [x.strip() for x in raw.split(',')]
    else:
        items = []
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        s = str(item or '').strip().lower()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out[:16]


def _sanitize_shelf(raw: dict) -> dict | None:
    if not isinstance(raw, dict):
        return None
    sid = re.sub(r'[^a-z0-9-]+', '-', str(raw.get('id') or '').strip().lower()).strip('-')
    title = str(raw.get('title') or '').strip()[:60]
    if not sid or not title:
        return None
    return {
        'id': sid,
        'title': title,
        'keywords': _norm_tags(raw.get('keywords') or []),
    }


def _sanitize_room(raw: dict) -> dict | None:
    if not isinstance(raw, dict):
        return None
    rid = re.sub(r'[^a-z0-9-]+', '-', str(raw.get('id') or '').strip().lower()).strip('-')
    if not rid or len(rid) > 48:
        return None
    title = str(raw.get('title') or '').strip()[:80]
    if not title:
        return None
    wing = 'private' if str(raw.get('wing') or 'public').strip().lower() == 'private' else 'public'
    icon = str(raw.get('icon') or '🏛').strip()[:8] or '🏛'
    color = str(raw.get('color') or '#14b8a6').strip()
    if not re.fullmatch(r'#[0-9a-fA-F]{3,8}', color):
        color = '#14b8a6'
    summary = str(raw.get('summary') or '').strip()[:240]
    keywords = _norm_tags(raw.get('keywords') or [])
    shelves_out: list[dict] = []
    seen_sh: set[str] = set()
    for sh_raw in (raw.get('shelves') or []):
        sh = _sanitize_shelf(sh_raw)
        if sh and sh['id'] not in seen_sh:
            seen_sh.add(sh['id'])
            shelves_out.append(sh)
    try:
        ax = min(0.92, max(0.08, float(raw.get('anchorX', 0.5))))
    except (TypeError, ValueError):
        ax = 0.5
    try:
        ay = min(0.90, max(0.10, float(raw.get('anchorY', 0.5))))
    except (TypeError, ValueError):
        ay = 0.5
    return {
        'id': rid,
        'title': title,
        'icon': icon,
        'color': color,
        'wing': wing,
        'summary': summary,
        'keywords': keywords,
        'shelves': shelves_out,
        'anchorX': round(ax, 3),
        'anchorY': round(ay, 3),
    }


def _keyword_score(haystack_low: str, kw: str) -> int:
    if not kw or not haystack_low:
        return 0
    k = kw.lower()
    if re.search(r'[\u3400-\u9fff]', k):
        return 2 if k in haystack_low else 0
    if re.search(rf'(?<![a-z0-9]){re.escape(k)}(?![a-z0-9])', haystack_low):
        return 2
    return 1 if len(k) >= 4 and k in haystack_low else 0


def classify_room(
    rooms: list[dict],
    *,
    collection: str = '',
    kind: str = '',
    frontmatter: dict | None = None,
    title: str = '',
    tags: list[str] | None = None,
    body: str = '',
    visibility: str = 'public',
) -> str:
    """Deterministic Room classifier (frontmatter > structural > EN+CJK overlap > fallback)."""
    fm = frontmatter or {}
    room_ids = {r['id'] for r in rooms}
    explicit = str(fm.get('room') or '').strip().lower()
    if explicit and explicit in room_ids:
        return explicit

    entry_type = str(fm.get('type') or '').strip().lower()
    col = collection.strip().lower()
    knd = kind.strip().lower()

    if col == 'cats' and 'cats-home' in room_ids:
        return 'cats-home'
    if (col == 'sheets' or entry_type in ('movie', 'book', 'sheet', 'culture')) and 'culture-shelf' in room_ids:
        return 'culture-shelf'
    if entry_type == 'build-log' and 'platform-eng' in room_ids:
        return 'platform-eng'

    tag_list = tags or _norm_tags(fm.get('tags'))
    title_low = (title or '').lower()
    tags_low = ' '.join(tag_list)
    body_low = (body or '')[:1200].lower()

    best_room = ''
    best_score = 0
    for room in rooms:
        rid = room['id']
        score = 0
        for kw in room.get('keywords') or []:
            score += _keyword_score(title_low, kw) * 3
            score += _keyword_score(tags_low, kw) * 3
            score += _keyword_score(body_low, kw)
        if score > best_score:
            best_score = score
            best_room = rid

    if best_score >= 3 and best_room:
        return best_room

    if (entry_type in ('diary', 'journal') or knd == 'spark') and 'daily-life' in room_ids:
        return 'daily-life'
    if visibility == 'private' and 'daily-life' in room_ids:
        return 'daily-life'
    if col == 'projects' and 'ai-llm' in room_ids:
        return 'ai-llm'
    if 'platform-eng' in room_ids:
        return 'platform-eng'
    return rooms[0]['id'] if rooms else 'platform-eng'


def classify_shelf(
    room: dict | None,
    *,
    collection: str = '',
    kind: str = '',
    frontmatter: dict | None = None,
    title: str = '',
    tags: list[str] | None = None,
    body: str = '',
) -> str:
    """Deterministic 3rd-layer Shelf classifier inside a Room."""
    if not room:
        return ''
    shelves = room.get('shelves') or []
    if not shelves:
        return ''
    shelf_ids = {s['id'] for s in shelves}
    fm = frontmatter or {}
    explicit = str(fm.get('shelf') or '').strip().lower()
    if explicit and explicit in shelf_ids:
        return explicit

    entry_type = str(fm.get('type') or '').strip().lower()
    col = collection.strip().lower()
    knd = kind.strip().lower()
    if entry_type == 'build-log' and 'build-logs' in shelf_ids:
        return 'build-logs'
    if col == 'sheets' and 'music-sheets' in shelf_ids:
        return 'music-sheets'
    if knd == 'spark' and 'sparks-inbox' in shelf_ids:
        return 'sparks-inbox'
    if knd == 'memory' and 'diaries-memories' in shelf_ids:
        return 'diaries-memories'

    title_low = (title or '').lower()
    tags_low = ' '.join(tags or _norm_tags(fm.get('tags')))
    body_low = (body or '')[:800].lower()
    best_id = ''
    best_score = 0
    for sh in shelves:
        sc = 0
        for kw in sh.get('keywords') or []:
            sc += _keyword_score(title_low, kw) * 3
            sc += _keyword_score(tags_low, kw) * 3
            sc += _keyword_score(body_low, kw)
        if sc > best_score:
            best_score = sc
            best_id = sh['id']
    return best_id if (best_score > 0 and best_id) else shelves[0]['id']


def _locus_graph_id(locus_id: str, kind: str, source_path: str, route: str = '') -> str:
    """Map a SQLite palace locus ID to its frontend /api/graph.json node ID."""
    if locus_id.startswith('spark:') or locus_id.startswith('mem:'):
        return locus_id
    slug = Path(source_path).stem if source_path else locus_id
    if kind == 'project':
        return f'work:{slug}'
    if kind == 'note':
        return f'note:{slug}'
    if kind == 'sheet':
        return f'sheet:{slug}'
    if kind == 'cat':
        return f'cat:{slug}'
    return locus_id


def _effective_salience(
    salience: float,
    pinned: bool,
    tier: str,
    created_at: str,
    last_accessed_at: str,
    expires_at: str,
    now: dt.datetime,
) -> float:
    if pinned:
        return max(1.0, salience)
    ref = _parse_iso(last_accessed_at) or _parse_iso(created_at) or now
    age_days = max(0.0, (now - ref).total_seconds() / 86400.0)
    half_life = 21.0 if tier == 'episodic' else 90.0
    decayed = salience * math.exp(-math.log(2.0) * age_days / half_life)
    exp_dt = _parse_iso(expires_at)
    if exp_dt is not None and now >= exp_dt:
        decayed *= 0.25
    return max(0.05, decayed)


def _fts_or_query(terms: list[str]) -> str:
    safe = [re.sub(r'[^a-z0-9\u3400-\u9fff]+', '', t.lower()) for t in terms]
    safe = [t for t in safe if t]
    return ' OR '.join(f'"{t}"' for t in safe[:16])


class MemoryPalace:
    """Thread-safe spatial Memory Palace built on SQLite + FTS5 alongside VaultIndex."""

    def __init__(
        self,
        root: Path,
        db_path: Path,
        rooms_file: Path | None = None,
        sparks_file: Path | None = None,
        memory_file: Path | None = None,
    ) -> None:
        self.root = Path(root)
        self.db_path = Path(db_path)
        self.rooms_file = Path(rooms_file) if rooms_file else (self.root / 'src' / 'data' / 'palace-rooms.json')
        self.sparks_file = Path(sparks_file) if sparks_file else (self.root / 'src' / 'data' / 'sparks.json')
        self.memory_file = Path(memory_file) if memory_file else (self.root / 'src' / 'data' / 'noir-memory.json')
        self._lock = threading.RLock()
        self._last_sig: tuple | None = None
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('PRAGMA synchronous=NORMAL')
        conn.execute('PRAGMA busy_timeout=10000')
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS palace_rooms (
                        id TEXT PRIMARY KEY,
                        title TEXT NOT NULL,
                        icon TEXT NOT NULL,
                        color TEXT NOT NULL,
                        wing TEXT NOT NULL,
                        summary TEXT NOT NULL,
                        keywords_json TEXT NOT NULL,
                        shelves_json TEXT NOT NULL DEFAULT '[]',
                        anchor_x REAL NOT NULL,
                        anchor_y REAL NOT NULL,
                        updated_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS palace_loci (
                        id TEXT PRIMARY KEY,
                        room_id TEXT NOT NULL,
                        shelf_id TEXT NOT NULL DEFAULT '',
                        kind TEXT NOT NULL,
                        tier TEXT NOT NULL,
                        visibility TEXT NOT NULL,
                        title TEXT NOT NULL,
                        summary TEXT NOT NULL,
                        body TEXT NOT NULL,
                        source_path TEXT NOT NULL,
                        route TEXT NOT NULL,
                        tags_json TEXT NOT NULL,
                        pinned INTEGER NOT NULL DEFAULT 0,
                        salience REAL NOT NULL DEFAULT 1.0,
                        access_count INTEGER NOT NULL DEFAULT 0,
                        last_accessed_at TEXT NOT NULL DEFAULT '',
                        expires_at TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL DEFAULT '',
                        updated_at TEXT NOT NULL DEFAULT ''
                    );

                    CREATE INDEX IF NOT EXISTS idx_palace_loci_room ON palace_loci(room_id, visibility);
                    CREATE INDEX IF NOT EXISTS idx_palace_loci_vis ON palace_loci(visibility);

                    CREATE VIRTUAL TABLE IF NOT EXISTS palace_loci_fts USING fts5(
                        locus_id UNINDEXED,
                        room_id UNINDEXED,
                        visibility UNINDEXED,
                        title,
                        summary,
                        body,
                        tags,
                        tokenize='unicode61'
                    );

                    CREATE TABLE IF NOT EXISTS palace_corridors (
                        src_id TEXT NOT NULL,
                        dst_id TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        weight REAL NOT NULL DEFAULT 1.0,
                        visibility TEXT NOT NULL DEFAULT 'private',
                        rationale TEXT NOT NULL DEFAULT '',
                        PRIMARY KEY (src_id, dst_id, kind)
                    );

                    CREATE INDEX IF NOT EXISTS idx_palace_corridors_src ON palace_corridors(src_id, visibility);
                    CREATE INDEX IF NOT EXISTS idx_palace_corridors_dst ON palace_corridors(dst_id, visibility);

                    CREATE TABLE IF NOT EXISTS palace_embeddings (
                        locus_id TEXT PRIMARY KEY,
                        model TEXT NOT NULL,
                        dims INTEGER NOT NULL,
                        vector_json TEXT NOT NULL,
                        content_hash TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS palace_consolidation_queue (
                        id TEXT PRIMARY KEY,
                        kind TEXT NOT NULL,
                        target_room_id TEXT NOT NULL,
                        title TEXT NOT NULL,
                        summary TEXT NOT NULL,
                        draft_markdown TEXT NOT NULL DEFAULT '',
                        source_ids_json TEXT NOT NULL DEFAULT '[]',
                        rationale TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL DEFAULT 'pending',
                        created_at TEXT NOT NULL,
                        reviewed_at TEXT NOT NULL DEFAULT ''
                    );
                    """
                )
                # Lightweight migration guards for pre-v6.3 SQLite files
                rm_cols = {row['name'] for row in conn.execute('PRAGMA table_info(palace_rooms)').fetchall()}
                if 'shelves_json' not in rm_cols:
                    conn.execute("ALTER TABLE palace_rooms ADD COLUMN shelves_json TEXT NOT NULL DEFAULT '[]'")
                loc_cols = {row['name'] for row in conn.execute('PRAGMA table_info(palace_loci)').fetchall()}
                if 'shelf_id' not in loc_cols:
                    conn.execute("ALTER TABLE palace_loci ADD COLUMN shelf_id TEXT NOT NULL DEFAULT ''")
                conn.commit()
            finally:
                conn.close()

    def _source_signature(self) -> tuple:
        parts: list[tuple[str, int, int]] = []
        for f in (self.rooms_file, self.sparks_file, self.memory_file):
            try:
                st = f.stat()
                parts.append((str(f), st.st_mtime_ns, st.st_size))
            except OSError:
                parts.append((str(f), 0, 0))
        content_root = self.root / 'src' / 'content'
        for col in ('projects', 'notes', 'cats', 'sheets'):
            cdir = content_root / col
            if not cdir.is_dir():
                continue
            for p in sorted(cdir.glob('*.md')):
                try:
                    st = p.stat()
                    parts.append((f'{col}/{p.name}', st.st_mtime_ns, st.st_size))
                except OSError:
                    continue
        return tuple(parts)

    def load_rooms(self) -> list[dict]:
        raw_list: list = []
        if self.rooms_file.is_file():
            try:
                loaded = json.loads(self.rooms_file.read_text(encoding='utf-8'))
                if isinstance(loaded, list):
                    raw_list = loaded
            except Exception:
                raw_list = []
        rooms: list[dict] = []
        seen: set[str] = set()
        for item in raw_list:
            clean = _sanitize_room(item)
            if clean and clean['id'] not in seen:
                seen.add(clean['id'])
                rooms.append(clean)
        if not rooms:
            rooms = [dict(r) for r in DEFAULT_ROOMS]
        return rooms

    def sync(self, force: bool = False) -> dict:
        """Rebuild derived palace tables from Git-native files when changed."""
        with self._lock:
            self._init_db()
            sig = self._source_signature()
            if not force and self._last_sig == sig:
                conn = self._connect()
                try:
                    count = conn.execute('SELECT COUNT(*) FROM palace_loci').fetchone()[0]
                    if count > 0 or len(sig) <= 3:
                        return {'synced': False, 'loci': count}
                finally:
                    conn.close()

            now_iso = _utc_iso()
            rooms = self.load_rooms()
            room_ids = {r['id'] for r in rooms}
            rooms_lookup = {r['id']: r for r in rooms}

            loci: list[dict] = []
            slug_to_id: dict[str, str] = {}
            title_to_id: dict[str, str] = {}
            path_to_id: dict[str, str] = {}
            route_to_id: dict[str, str] = {}
            doc_links: list[tuple[str, str, str, float, str]] = []

            # 1. Markdown content entries
            content_root = self.root / 'src' / 'content'
            for col in ('projects', 'notes', 'cats', 'sheets'):
                cdir = content_root / col
                if not cdir.is_dir():
                    continue
                for md_path in sorted(cdir.glob('*.md')):
                    try:
                        raw = md_path.read_text(encoding='utf-8')
                    except OSError:
                        continue
                    fm, body = _parse_frontmatter(raw)
                    slug = md_path.stem
                    rel_path = f'src/content/{col}/{md_path.name}'
                    lid = f'doc:{rel_path}'
                    title = str(fm.get('title') or slug).strip()
                    summary = str(fm.get('summary') or fm.get('caption') or '').strip()
                    if not summary and body.strip():
                        first_para = next(
                            (ln.strip() for ln in body.splitlines() if ln.strip() and not ln.strip().startswith('#')),
                            '',
                        )
                        summary = first_para[:240]
                    tags = _norm_tags(fm.get('tags'))
                    is_private = (
                        bool(fm.get('draft', False))
                        or bool(fm.get('private', False))
                        or str(fm.get('visibility') or '').strip().lower() == 'private'
                    )
                    visibility = 'private' if is_private else 'public'
                    pinned = 1 if (bool(fm.get('featured', False)) or bool(fm.get('pinned', False))) else 0
                    room_id = classify_room(
                        rooms,
                        collection=col,
                        kind=col.rstrip('s'),
                        frontmatter=fm,
                        title=title,
                        tags=tags,
                        body=body,
                        visibility=visibility,
                    )
                    if room_id not in room_ids:
                        room_id = rooms[0]['id']
                    shelf_id = classify_shelf(
                        rooms_lookup.get(room_id),
                        collection=col,
                        kind=col.rstrip('s'),
                        frontmatter=fm,
                        title=title,
                        tags=tags,
                        body=body,
                    )
                    route = _route_for(col, slug)
                    created_at = str(fm.get('date') or fm.get('dateAdded') or '')
                    try:
                        updated_at = dt.datetime.fromtimestamp(
                            md_path.stat().st_mtime, tz=dt.timezone.utc
                        ).replace(microsecond=0).isoformat().replace('+00:00', 'Z')
                    except OSError:
                        updated_at = now_iso

                    loci.append({
                        'id': lid,
                        'room_id': room_id,
                        'shelf_id': shelf_id,
                        'kind': col.rstrip('s'),
                        'tier': 'semantic',
                        'visibility': visibility,
                        'title': title,
                        'summary': summary,
                        'body': body[:12000],
                        'source_path': rel_path,
                        'route': route,
                        'tags': tags,
                        'pinned': pinned,
                        'salience': 1.2 if pinned else 1.0,
                        'expires_at': '',
                        'created_at': created_at or updated_at,
                        'updated_at': updated_at,
                    })
                    slug_to_id[slug.lower()] = lid
                    title_to_id[title.lower()] = lid
                    path_to_id[rel_path] = lid
                    route_to_id[route.rstrip('/')] = lid

                    for m in _WIKILINK_RE.finditer(body):
                        target = m.group(1).strip().lower()
                        if target:
                            doc_links.append((lid, f'wl:{target}', 'wikilink', 1.0, f'Wikilink [[{m.group(1).strip()}]]'))
                    for m in _INTERNAL_LINK_RE.finditer(body):
                        tslug = m.group(1).strip().lower()
                        if tslug:
                            doc_links.append((lid, f'slug:{tslug}', 'link', 0.95, f'Links to {m.group(0)}'))

            # 2. Sparks (episodic, ALWAYS private)
            if self.sparks_file.is_file():
                try:
                    sparks_data = json.loads(self.sparks_file.read_text(encoding='utf-8'))
                except Exception:
                    sparks_data = []
                if isinstance(sparks_data, list):
                    for sp in sparks_data:
                        if not isinstance(sp, dict):
                            continue
                        sid = str(sp.get('id') or '').strip()
                        text = str(sp.get('text') or '').strip()
                        if not sid or not text:
                            continue
                        lid = f'spark:{sid}'
                        status = str(sp.get('status') or 'inbox').strip().lower()
                        tags = _norm_tags(sp.get('tags'))
                        title = text.splitlines()[0].strip()[:80] or f'Spark {sid[:8]}'
                        room_id = classify_room(
                            rooms,
                            collection='sparks',
                            kind='spark',
                            title=title,
                            tags=tags,
                            body=text,
                            visibility='private',
                        )
                        created_at = str(sp.get('createdAt') or now_iso)
                        shelf_id = classify_shelf(
                            rooms_lookup.get(room_id),
                            collection='sparks',
                            kind='spark',
                            title=title,
                            tags=tags,
                            body=text,
                        )
                        loci.append({
                            'id': lid,
                            'room_id': room_id,
                            'shelf_id': shelf_id,
                            'kind': 'spark',
                            'tier': 'episodic',
                            'visibility': 'private',
                            'title': title,
                            'summary': text[:240],
                            'body': text[:4000],
                            'source_path': 'src/data/sparks.json',
                            'route': '/studio/?view=sparks',
                            'tags': tags,
                            'pinned': 0,
                            'salience': 1.1 if status == 'inbox' else 0.65,
                            'expires_at': '',
                            'created_at': created_at,
                            'updated_at': created_at,
                        })
                        grouped_into = str(sp.get('groupedInto') or '').strip()
                        if grouped_into:
                            doc_links.append((lid, f'path:{grouped_into}', 'origin', 0.9, 'Grouped into note'))
                        page_path = str(sp.get('pagePath') or '').strip().rstrip('/')
                        if page_path:
                            doc_links.append((lid, f'route:{page_path}', 'origin', 0.75, 'Captured on page'))

            # 3. Typed Noir memories (semantic, ALWAYS private)
            if self.memory_file.is_file():
                try:
                    mem_data = json.loads(self.memory_file.read_text(encoding='utf-8'))
                except Exception:
                    mem_data = []
                mem_items = mem_data.get('items', []) if isinstance(mem_data, dict) else (mem_data if isinstance(mem_data, list) else [])
                for mem in mem_items:
                    if not isinstance(mem, dict):
                        continue
                    mid = str(mem.get('id') or '').strip()
                    text = str(mem.get('text') or mem.get('content') or mem.get('fact') or '').strip()
                    if not mid or not text:
                        continue
                    lid = f'mem:{mid}'
                    cat = str(mem.get('category') or 'fact').strip().lower()
                    pinned = 1 if bool(mem.get('pinned', False)) else 0
                    tags = _norm_tags([cat, *(mem.get('tags') or [])])
                    title = str(mem.get('title') or text.splitlines()[0][:72]).strip()
                    room_id = str(mem.get('roomId') or mem.get('room') or '').strip().lower()
                    if room_id not in room_ids:
                        room_id = classify_room(
                            rooms,
                            collection='memory',
                            kind='memory',
                            title=title,
                            tags=tags,
                            body=text,
                            visibility='private',
                        )
                    created_at = str(mem.get('createdAt') or now_iso)
                    created_dt = _parse_iso(created_at) or _utc_now()
                    expires_at = ''
                    if cat == 'goal' and not pinned:
                        expires_at = _utc_iso(created_dt + dt.timedelta(days=30))
                    loci.append({
                        'id': lid,
                        'room_id': room_id,
                        'shelf_id': classify_shelf(
                            rooms_lookup.get(room_id),
                            collection='memory',
                            kind='memory',
                            title=title,
                            tags=tags,
                            body=text,
                        ),
                        'kind': 'memory',
                        'tier': 'semantic',
                        'visibility': 'private',
                        'title': title,
                        'summary': text[:240],
                        'body': text[:4000],
                        'source_path': 'src/data/noir-memory.json',
                        'route': '/studio/?view=memory',
                        'tags': tags,
                        'pinned': pinned,
                        'salience': 1.35 if pinned else 1.0,
                        'expires_at': expires_at,
                        'created_at': created_at,
                        'updated_at': str(mem.get('updatedAt') or created_at),
                    })
                    src_path = str(mem.get('sourcePath') or '').strip()
                    if src_path:
                        doc_links.append((lid, f'path:{src_path}', 'origin', 0.9, 'Distilled from entry'))

            locus_map = {loc['id']: loc for loc in loci}

            # 4. Build corridors with STRICT visibility invariant
            corridors_map: dict[tuple[str, str, str], dict] = {}

            def add_corridor(src: str, dst: str, kind: str, weight: float, rationale: str) -> None:
                if not src or not dst or src == dst:
                    return
                src_loc = locus_map.get(src)
                dst_loc = locus_map.get(dst)
                if not src_loc or not dst_loc:
                    return
                vis = 'public' if (src_loc['visibility'] == 'public' and dst_loc['visibility'] == 'public') else 'private'
                key = (src, dst, kind)
                prev = corridors_map.get(key)
                if not prev or weight > prev['weight']:
                    corridors_map[key] = {
                        'src_id': src,
                        'dst_id': dst,
                        'kind': kind,
                        'weight': round(float(weight), 3),
                        'visibility': vis,
                        'rationale': rationale[:160],
                    }

            for src, token, kind, weight, rationale in doc_links:
                dst = None
                if token.startswith('wl:'):
                    key = token[3:]
                    dst = slug_to_id.get(key) or title_to_id.get(key)
                elif token.startswith('slug:'):
                    dst = slug_to_id.get(token[5:])
                elif token.startswith('path:'):
                    dst = path_to_id.get(token[5:])
                elif token.startswith('route:'):
                    dst = route_to_id.get(token[6:])
                if dst:
                    add_corridor(src, dst, kind, weight, rationale)

            # Shared rare tags / >=2 shared tags between docs
            tag_index: dict[str, list[str]] = {}
            for loc in loci:
                if loc['kind'] == 'spark':
                    continue
                for tag in loc['tags']:
                    if tag in _GENERIC_TAGS or len(tag) < 2:
                        continue
                    tag_index.setdefault(tag, []).append(loc['id'])

            pair_shared: dict[tuple[str, str], list[str]] = {}
            rare_tags = {t for t, ids in tag_index.items() if 2 <= len(ids) <= 4}
            for tag, ids in tag_index.items():
                if len(ids) < 2 or len(ids) > 10:
                    continue
                uniq = sorted(set(ids))
                for i in range(len(uniq)):
                    for j in range(i + 1, len(uniq)):
                        pair_shared.setdefault((uniq[i], uniq[j]), []).append(tag)

            for (a, b), shared in pair_shared.items():
                has_rare = any(t in rare_tags for t in shared)
                if len(shared) >= 2 or has_rare:
                    weight = min(0.85, 0.50 + 0.1 * len(shared))
                    rationale = 'Shared tags: ' + ', '.join(sorted(shared)[:4])
                    add_corridor(a, b, 'tag_cluster', weight, rationale)

            conn = self._connect()
            try:
                prev_stats = {
                    row['id']: (int(row['access_count']), str(row['last_accessed_at']))
                    for row in conn.execute('SELECT id, access_count, last_accessed_at FROM palace_loci')
                }

                conn.execute('BEGIN')
                conn.execute('DELETE FROM palace_rooms')
                for r in rooms:
                    conn.execute(
                        """INSERT INTO palace_rooms
                           (id, title, icon, color, wing, summary, keywords_json, shelves_json, anchor_x, anchor_y, updated_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            r['id'], r['title'], r['icon'], r['color'], r['wing'],
                            r['summary'], json.dumps(r['keywords'], ensure_ascii=False),
                            json.dumps(r.get('shelves') or [], ensure_ascii=False),
                            r['anchorX'], r['anchorY'], now_iso,
                        ),
                    )

                conn.execute('DELETE FROM palace_loci')
                conn.execute('DELETE FROM palace_loci_fts')
                for loc in loci:
                    acc_cnt, last_acc = prev_stats.get(loc['id'], (0, ''))
                    tags_json = json.dumps(loc['tags'], ensure_ascii=False)
                    conn.execute(
                        """INSERT INTO palace_loci
                           (id, room_id, shelf_id, kind, tier, visibility, title, summary, body, source_path, route,
                            tags_json, pinned, salience, access_count, last_accessed_at, expires_at, created_at, updated_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            loc['id'], loc['room_id'], loc.get('shelf_id', ''), loc['kind'], loc['tier'], loc['visibility'],
                            loc['title'], loc['summary'], loc['body'], loc['source_path'], loc['route'],
                            tags_json, loc['pinned'], loc['salience'], acc_cnt, last_acc,
                            loc['expires_at'], loc['created_at'], loc['updated_at'],
                        ),
                    )
                    conn.execute(
                        """INSERT INTO palace_loci_fts
                           (locus_id, room_id, visibility, title, summary, body, tags)
                           VALUES (?, ?, ?, ?, ?, ?, ?)""",
                        (
                            loc['id'], loc['room_id'], loc['visibility'],
                            index_text_for_fts(loc['title']),
                            index_text_for_fts(loc['summary']),
                            index_text_for_fts(loc['body']),
                            index_text_for_fts(' '.join(loc['tags'])),
                        ),
                    )

                conn.execute('DELETE FROM palace_corridors')
                for c in corridors_map.values():
                    conn.execute(
                        """INSERT INTO palace_corridors
                           (src_id, dst_id, kind, weight, visibility, rationale)
                           VALUES (?, ?, ?, ?, ?, ?)""",
                        (c['src_id'], c['dst_id'], c['kind'], c['weight'], c['visibility'], c['rationale']),
                    )
                conn.commit()
                self._last_sig = sig
                return {
                    'synced': True,
                    'rooms': len(rooms),
                    'loci': len(loci),
                    'corridors': len(corridors_map),
                }
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    @staticmethod
    def _cosine_sim(a: list[float], b: list[float]) -> float:
        if not a or not b or len(a) != len(b):
            return 0.0
        dot = sum(x * y for x, y in zip(a, b))
        na = math.sqrt(sum(x * x for x in a))
        nb = math.sqrt(sum(y * y for y in b))
        if na == 0.0 or nb == 0.0:
            return 0.0
        return dot / (na * nb)

    def sync_embeddings(
        self,
        embedder: Callable[[list[str]], dict],
        *,
        audience: str = 'owner',
        max_items: int = 120,
    ) -> dict:
        """Compute and cache derived dense embeddings inside rebuildable SQLite table."""
        self.sync()
        is_owner = audience == 'owner'
        vis_clause = '1=1' if is_owner else "visibility = 'public'"
        now_iso = _utc_iso(_utc_now())
        indexed = 0
        skipped = 0
        model_used = ''
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    f'SELECT id, title, summary, body FROM palace_loci WHERE {vis_clause} ORDER BY updated_at DESC LIMIT ?',
                    (max(1, min(300, int(max_items))),),
                ).fetchall()
                existing = {
                    r['locus_id']: (r['content_hash'], r['model'])
                    for r in conn.execute('SELECT locus_id, content_hash, model FROM palace_embeddings').fetchall()
                }
                to_embed: list[tuple[str, str, str]] = []
                for row in rows:
                    txt = f"{row['title']}\n{row['summary']}\n{str(row['body'] or '')[:600]}".strip()
                    ch = hashlib.sha256(txt.encode('utf-8')).hexdigest()[:16]
                    if row['id'] in existing and existing[row['id']][0] == ch:
                        skipped += 1
                        continue
                    to_embed.append((row['id'], ch, txt))

                batch_size = 16
                for i in range(0, len(to_embed), batch_size):
                    batch = to_embed[i:i + batch_size]
                    res = embedder([t[2] for t in batch])
                    if not isinstance(res, dict) or not res.get('ok'):
                        raise RuntimeError(str((res or {}).get('error') or 'Embedding call failed'))
                    vectors = res.get('vectors') or []
                    model_used = str(res.get('model') or model_used or 'embed')
                    if len(vectors) != len(batch):
                        raise RuntimeError('Embedding count mismatch')
                    for (lid, ch, _), vec in zip(batch, vectors):
                        clean_vec = [round(float(v), 6) for v in vec]
                        conn.execute(
                            """INSERT INTO palace_embeddings (locus_id, model, dims, vector_json, content_hash, updated_at)
                               VALUES (?, ?, ?, ?, ?, ?)
                               ON CONFLICT(locus_id) DO UPDATE SET
                                 model=excluded.model, dims=excluded.dims, vector_json=excluded.vector_json,
                                 content_hash=excluded.content_hash, updated_at=excluded.updated_at""",
                            (lid, model_used, len(clean_vec), json.dumps(clean_vec), ch, now_iso),
                        )
                        indexed += 1
                conn.commit()
                total = conn.execute('SELECT COUNT(*) FROM palace_embeddings').fetchone()[0]
                return {'ok': True, 'indexed': indexed, 'skipped': skipped, 'total': total, 'model': model_used}
            finally:
                conn.close()

    def _dense_search(
        self,
        conn: sqlite3.Connection,
        query_vec: list[float],
        *,
        is_owner: bool,
        limit: int = 12,
    ) -> list[tuple[str, float, sqlite3.Row]]:
        vis_clause = '1=1' if is_owner else "l.visibility = 'public'"
        rows = conn.execute(
            f"""SELECT l.*, e.vector_json, 0.0 AS rank_score
                FROM palace_embeddings e
                JOIN palace_loci l ON l.id = e.locus_id
                WHERE {vis_clause}""",
        ).fetchall()
        scored: list[tuple[float, sqlite3.Row]] = []
        for row in rows:
            try:
                vec = json.loads(row['vector_json'] or '[]')
            except Exception:
                continue
            sim = self._cosine_sim(query_vec, vec)
            if sim > 0.15:
                scored.append((sim, row))
        scored.sort(key=lambda pair: -pair[0])
        return [(row['id'], round(sim, 4), row) for sim, row in scored[:limit]]

    def recall(
        self,
        query: str,
        *,
        audience: str = 'public',
        current_path: str = '',
        room_id: str = '',
        limit: int = 6,
        vault_index=None,
        explain: bool = False,
        reranker: Callable[[str, list[str], int], dict] | None = None,
        embedder: Callable[[list[str]], dict] | None = None,
    ) -> dict:
        """4-Stage Palace-RAG retrieval with hard SQL visibility isolation."""
        is_owner = (audience == 'owner')
        eff_audience = 'owner' if is_owner else 'public'
        vis_clause = '1=1' if is_owner else "l.visibility = 'public'"
        fts_vis_clause = '1=1' if is_owner else "f.visibility = 'public'"
        cor_vis_clause = '1=1' if is_owner else "c.visibility = 'public'"
        limit = max(1, min(20, int(limit or 6)))
        now = _utc_now()

        self.sync()
        terms = _extract_query_terms(query)
        fts_q = _fts_or_query(terms)

        with self._lock:
            conn = self._connect()
            try:
                room_rows = conn.execute('SELECT * FROM palace_rooms').fetchall()
                rooms_by_id: dict[str, dict] = {}
                shelf_title_map: dict[tuple[str, str], str] = {}
                for r in room_rows:
                    if not is_owner and r['wing'] != 'public':
                        continue
                    sh_list = json.loads(r['shelves_json'] or '[]') if 'shelves_json' in r.keys() else []
                    for sh in sh_list:
                        shelf_title_map[(r['id'], sh.get('id', ''))] = sh.get('title', sh.get('id', ''))
                    rooms_by_id[r['id']] = {
                        'id': r['id'],
                        'title': r['title'],
                        'icon': r['icon'],
                        'color': r['color'],
                        'wing': r['wing'],
                        'summary': r['summary'],
                        'keywords': json.loads(r['keywords_json'] or '[]'),
                        'shelves': sh_list,
                        'anchorX': float(r['anchor_x']),
                        'anchorY': float(r['anchor_y']),
                    }

                # Determine current_path Room prior
                prior_room = ''
                if room_id and room_id in rooms_by_id:
                    prior_room = room_id
                elif current_path:
                    cp = current_path.split('?', 1)[0].rstrip('/')
                    if cp:
                        row = conn.execute(
                            f"SELECT room_id FROM palace_loci l WHERE rtrim(l.route, '/') = ? AND {vis_clause} LIMIT 1",
                            (cp,),
                        ).fetchone()
                        if row and row['room_id'] in rooms_by_id:
                            prior_room = row['room_id']

                # Stage A: Room Router (record full score breakdown for explain=True)
                room_scores: dict[str, float] = {rid: 0.0 for rid in rooms_by_id}
                room_breakdown: dict[str, dict] = {}
                q_low = (query or '').lower()
                for rid, rm in rooms_by_id.items():
                    text = (rm['title'] + ' ' + rm['summary']).lower()
                    kw_sc = 0.0
                    for t in terms:
                        if t in text:
                            kw_sc += 1.2
                    for kw in rm['keywords']:
                        kw_sc += _keyword_score(q_low, kw) * 1.5
                    prior_sc = 0.8 if rid == prior_room else 0.0
                    room_scores[rid] = kw_sc + prior_sc
                    room_breakdown[rid] = {
                        'id': rid,
                        'title': rm['title'],
                        'icon': rm['icon'],
                        'color': rm['color'],
                        'keywordScore': round(kw_sc, 2),
                        'ftsBoost': 0.0,
                        'pathPrior': round(prior_sc, 2),
                    }

                # Boost rooms with FTS hits
                global_fts_rows: list[sqlite3.Row] = []
                if fts_q:
                    try:
                        global_fts_rows = conn.execute(
                            f"""SELECT l.*, bm25(palace_loci_fts, 0, 0, 0, 6.0, 3.0, 1.0, 4.0) AS rank_score
                                FROM palace_loci_fts f
                                JOIN palace_loci l ON l.id = f.locus_id
                                WHERE palace_loci_fts MATCH ? AND {fts_vis_clause} AND {vis_clause}
                                ORDER BY rank_score ASC
                                LIMIT 24""",
                            (fts_q,),
                        ).fetchall()
                    except sqlite3.OperationalError:
                        global_fts_rows = []
                    for row in global_fts_rows:
                        rid = row['room_id']
                        if rid in room_scores:
                            room_scores[rid] += 0.7
                            room_breakdown[rid]['ftsBoost'] = round(room_breakdown[rid]['ftsBoost'] + 0.7, 2)

                ranked_rooms = [
                    rid for rid, sc in sorted(room_scores.items(), key=lambda kv: (-kv[1], kv[0]))
                    if sc > 0
                ][:2]
                if not ranked_rooms and prior_room:
                    ranked_rooms = [prior_room]

                # Stage B: Room-scoped scoring + salience decay + Shelves
                scored_room_loci: list[tuple[float, sqlite3.Row]] = []
                stage_b_details: list[dict] = []
                shelf_counts: dict[tuple[str, str], int] = {}
                if ranked_rooms and fts_q:
                    ph = ','.join('?' for _ in ranked_rooms)
                    try:
                        rows = conn.execute(
                            f"""SELECT l.*, bm25(palace_loci_fts, 0, 0, 0, 6.0, 3.0, 1.0, 4.0) AS rank_score
                                FROM palace_loci_fts f
                                JOIN palace_loci l ON l.id = f.locus_id
                                WHERE palace_loci_fts MATCH ? AND l.room_id IN ({ph})
                                  AND {fts_vis_clause} AND {vis_clause}
                                ORDER BY rank_score ASC
                                LIMIT 18""",
                            (fts_q, *ranked_rooms),
                        ).fetchall()
                    except sqlite3.OperationalError:
                        rows = []
                    for row in rows:
                        bm25_mag = max(0.05, -float(row['rank_score'] or 0.0))
                        eff_sal = _effective_salience(
                            float(row['salience']),
                            bool(row['pinned']),
                            row['tier'],
                            row['created_at'],
                            row['last_accessed_at'],
                            row['expires_at'],
                            now,
                        )
                        ref_dt = _parse_iso(row['updated_at'] or row['created_at']) or now
                        age_days = max(0.0, (now - ref_dt).total_seconds() / 86400.0)
                        recency = math.exp(-age_days / 45.0)
                        multiplier = 1.0 + 0.35 * int(row['pinned']) + 0.25 * eff_sal + 0.15 * recency
                        score = bm25_mag * multiplier
                        scored_room_loci.append((score, row))
                        sh_id = str(row['shelf_id'] or '') if 'shelf_id' in row.keys() else ''
                        shelf_counts[(row['room_id'], sh_id)] = shelf_counts.get((row['room_id'], sh_id), 0) + 1
                        if explain:
                            stage_b_details.append({
                                'id': row['id'],
                                'graphId': _locus_graph_id(row['id'], row['kind'], row['source_path'], row['route']),
                                'roomId': row['room_id'],
                                'shelfId': sh_id,
                                'shelfTitle': shelf_title_map.get((row['room_id'], sh_id), sh_id),
                                'title': row['title'],
                                'kind': row['kind'],
                                'tier': row['tier'],
                                'route': row['route'],
                                'pinned': bool(row['pinned']),
                                'bm25': round(bm25_mag, 3),
                                'effSalience': round(eff_sal, 3),
                                'recencyBoost': round(recency, 3),
                                'multiplier': round(multiplier, 3),
                                'stageBScore': round(score, 3),
                                'ageDays': round(age_days, 1),
                                'halfLifeDays': 21 if row['tier'] == 'episodic' else 90,
                            })
                    scored_room_loci.sort(key=lambda pair: -pair[0])
                    stage_b_details.sort(key=lambda d: -d['stageBScore'])
                elif ranked_rooms and not fts_q:
                    ph = ','.join('?' for _ in ranked_rooms)
                    rows = conn.execute(
                        f"""SELECT l.*, 0.0 AS rank_score FROM palace_loci l
                            WHERE l.room_id IN ({ph}) AND {vis_clause}
                            ORDER BY l.pinned DESC, l.salience DESC, l.updated_at DESC
                            LIMIT ?""",
                        (*ranked_rooms, limit),
                    ).fetchall()
                    for idx, row in enumerate(rows):
                        scored_room_loci.append((1.0 / (idx + 1), row))

                # Stage C: RRF (k=60) fusion with global FTS fallback (and optional VaultIndex)
                rrf_scores: dict[str, float] = {}
                locus_rows: dict[str, sqlite3.Row] = {}
                spatial_ranks: dict[str, int] = {}
                global_ranks: dict[str, int] = {}
                K = 60.0

                for rank, (_, row) in enumerate(scored_room_loci, start=1):
                    lid = row['id']
                    locus_rows[lid] = row
                    spatial_ranks[lid] = rank
                    rrf_scores[lid] = rrf_scores.get(lid, 0.0) + 1.0 / (K + rank)

                for rank, row in enumerate(global_fts_rows, start=1):
                    lid = row['id']
                    locus_rows[lid] = row
                    global_ranks[lid] = rank
                    rrf_scores[lid] = rrf_scores.get(lid, 0.0) + 0.85 / (K + rank)

                if vault_index is not None and query.strip():
                    try:
                        vi_vis = 'all' if is_owner else 'public'
                        vi_hits = vault_index.search(query, visibility=vi_vis, limit=8)
                        for rank, hit in enumerate(vi_hits, start=1):
                            rel = str(hit.get('path') or hit.get('sourcePath') or '').strip()
                            if not rel:
                                continue
                            lid = f'doc:{rel}'
                            if lid not in locus_rows:
                                row = conn.execute(
                                    f'SELECT l.*, 0.0 AS rank_score FROM palace_loci l WHERE l.id = ? AND {vis_clause}',
                                    (lid,),
                                ).fetchone()
                                if row:
                                    locus_rows[lid] = row
                            if lid in locus_rows:
                                rrf_scores[lid] = rrf_scores.get(lid, 0.0) + 0.6 / (K + rank)
                    except Exception:
                        pass

                # Optional Stage C0: Dense vector search (disabled by default in Studio)
                dense_ranks: dict[str, int] = {}
                dense_scores: dict[str, float] = {}
                dense_meta: dict = {
                    'enabled': embedder is not None,
                    'applied': False,
                    'model': '',
                    'hits': 0,
                    'latencyMs': 0,
                    'reason': 'Disabled in Studio → LLM Settings' if embedder is None else '',
                }
                if embedder is not None and query.strip():
                    try:
                        emb_res = embedder([query])
                        vecs = emb_res.get('vectors') if isinstance(emb_res, dict) else None
                        if isinstance(emb_res, dict) and emb_res.get('ok') and vecs and len(vecs) >= 1:
                            dhits = self._dense_search(conn, vecs[0], is_owner=is_owner, limit=max(limit * 2, 10))
                            for rank, (lid, sim, row) in enumerate(dhits, start=1):
                                locus_rows.setdefault(lid, row)
                                dense_ranks[lid] = rank
                                dense_scores[lid] = sim
                                rrf_scores[lid] = rrf_scores.get(lid, 0.0) + 0.9 / (K + rank)
                            dense_meta = {
                                'enabled': True,
                                'applied': bool(dhits),
                                'model': str(emb_res.get('model') or ''),
                                'hits': len(dhits),
                                'latencyMs': int(emb_res.get('latencyMs') or 0),
                                'reason': '' if dhits else 'No vectors synced yet (click Sync Palace Vectors)',
                            }
                        else:
                            dense_meta['reason'] = str((emb_res or {}).get('error') or 'Embedding call returned no vectors')[:160]
                    except Exception as exc:
                        dense_meta['reason'] = str(exc)[:160]

                cand_ids = [
                    lid for lid, _ in sorted(rrf_scores.items(), key=lambda kv: (-kv[1], kv[0]))
                ][:max(limit * 2, 10)]

                # Optional Stage C2: Cross-Encoder Reranker API (disabled by default in Studio)
                before_ranks = {lid: i + 1 for i, lid in enumerate(cand_ids)}
                rerank_scores: dict[str, float] = {}
                rerank_meta: dict = {
                    'enabled': reranker is not None,
                    'applied': False,
                    'model': '',
                    'latencyMs': 0,
                    'reason': 'Disabled in Studio → LLM Settings' if reranker is None else '',
                }
                if reranker is not None and cand_ids:
                    cand_docs = [
                        f"{locus_rows[lid]['title']} — {str(locus_rows[lid]['summary'] or '')[:280]}"
                        for lid in cand_ids
                    ]
                    try:
                        rr_res = reranker(query, cand_docs, limit)
                        if isinstance(rr_res, dict) and rr_res.get('ok') and isinstance(rr_res.get('results'), list):
                            reordered: list[str] = []
                            seen_rr: set[str] = set()
                            for item in rr_res['results']:
                                idx = item.get('index')
                                if isinstance(idx, int) and 0 <= idx < len(cand_ids):
                                    lid = cand_ids[idx]
                                    if lid not in seen_rr:
                                        seen_rr.add(lid)
                                        reordered.append(lid)
                                        rerank_scores[lid] = round(float(item.get('score', 0.0)), 4)
                            for lid in cand_ids:
                                if lid not in seen_rr:
                                    reordered.append(lid)
                            cand_ids = reordered
                            rerank_meta = {
                                'enabled': True,
                                'applied': bool(reordered and rerank_scores),
                                'model': str(rr_res.get('model') or ''),
                                'latencyMs': int(rr_res.get('latencyMs') or 0),
                                'reason': '',
                            }
                        else:
                            rerank_meta['reason'] = str((rr_res or {}).get('error') or 'Reranker returned no results')[:160]
                    except Exception as exc:
                        rerank_meta['reason'] = str(exc)[:160]

                top_ids = cand_ids[:limit]

                # 1-hop Corridor expansion (strict SQL visibility on BOTH corridor AND neighbor)
                corridors_out: list[dict] = []
                corridor_neighbors: list[sqlite3.Row] = []
                seen_cor: set[tuple[str, str, str]] = set()
                if top_ids:
                    ph = ','.join('?' for _ in top_ids)
                    cor_rows = conn.execute(
                        f"""SELECT c.src_id, c.dst_id, c.kind, c.weight, c.visibility, c.rationale
                            FROM palace_corridors c
                            WHERE c.weight >= 0.5 AND {cor_vis_clause}
                              AND (c.src_id IN ({ph}) OR c.dst_id IN ({ph}))
                            ORDER BY c.weight DESC
                            LIMIT 16""",
                        (*top_ids, *top_ids),
                    ).fetchall()
                    top_set = set(top_ids)
                    neighbor_ids: list[str] = []
                    for c in cor_rows:
                        ckey = (c['src_id'], c['dst_id'], c['kind'])
                        if ckey in seen_cor:
                            continue
                        other = c['dst_id'] if c['src_id'] in top_set else c['src_id']
                        n_row = conn.execute(
                            f'SELECT l.* FROM palace_loci l WHERE l.id = ? AND {vis_clause}',
                            (other,),
                        ).fetchone()
                        if not n_row:
                            continue
                        src_row = locus_rows.get(c['src_id']) or conn.execute(f'SELECT l.* FROM palace_loci l WHERE l.id = ? AND {vis_clause}', (c['src_id'],)).fetchone()
                        dst_row = locus_rows.get(c['dst_id']) or conn.execute(f'SELECT l.* FROM palace_loci l WHERE l.id = ? AND {vis_clause}', (c['dst_id'],)).fetchone()
                        if not src_row or not dst_row:
                            continue
                        seen_cor.add(ckey)
                        corridors_out.append({
                            'srcId': c['src_id'],
                            'srcGraphId': _locus_graph_id(c['src_id'], src_row['kind'], src_row['source_path'], src_row['route']),
                            'srcRoomId': src_row['room_id'],
                            'dstId': c['dst_id'],
                            'dstGraphId': _locus_graph_id(c['dst_id'], dst_row['kind'], dst_row['source_path'], dst_row['route']),
                            'dstRoomId': dst_row['room_id'],
                            'kind': c['kind'],
                            'weight': float(c['weight']),
                            'visibility': c['visibility'],
                            'rationale': c['rationale'],
                        })
                        if other not in top_set and other not in neighbor_ids and len(neighbor_ids) < 3:
                            neighbor_ids.append(other)
                            corridor_neighbors.append(n_row)

                # Update access stats for recalled loci
                now_iso = _utc_iso(now)
                if top_ids:
                    for lid in top_ids:
                        conn.execute(
                            'UPDATE palace_loci SET access_count = access_count + 1, last_accessed_at = ? WHERE id = ?',
                            (now_iso, lid),
                        )
                    conn.commit()

                # Stage D: Build audience-filtered response & trace
                def fmt_locus(row: sqlite3.Row, via_corridor: bool = False) -> dict | None:
                    if not is_owner and row['visibility'] != 'public':
                        return None
                    rm = rooms_by_id.get(row['room_id'])
                    if not is_owner and rm is None:
                        return None
                    sh_id = str(row['shelf_id'] or '') if 'shelf_id' in row.keys() else ''
                    return {
                        'id': row['id'],
                        'graphId': _locus_graph_id(row['id'], row['kind'], row['source_path'], row['route']),
                        'roomId': row['room_id'],
                        'roomTitle': rm['title'] if rm else row['room_id'],
                        'shelfId': sh_id,
                        'shelfTitle': shelf_title_map.get((row['room_id'], sh_id), sh_id),
                        'kind': row['kind'],
                        'tier': row['tier'],
                        'visibility': row['visibility'],
                        'title': row['title'],
                        'summary': row['summary'],
                        'route': row['route'],
                        'sourcePath': row['source_path'],
                        'tags': json.loads(row['tags_json'] or '[]'),
                        'pinned': bool(row['pinned']),
                        'viaCorridor': via_corridor,
                        'score': round(rrf_scores.get(row['id'], 0.0), 5),
                    }

                loci_out: list[dict] = []
                for lid in top_ids:
                    item = fmt_locus(locus_rows[lid], via_corridor=False)
                    if item:
                        loci_out.append(item)
                for n_row in corridor_neighbors:
                    item = fmt_locus(n_row, via_corridor=True)
                    if item:
                        loci_out.append(item)

                if not is_owner:
                    loci_out = [x for x in loci_out if x['visibility'] == 'public']
                    corridors_out = [c for c in corridors_out if c['visibility'] == 'public']

                room_hits: dict[str, int] = {}
                for item in loci_out:
                    rid = item['roomId']
                    room_hits[rid] = room_hits.get(rid, 0) + 1

                visited_rooms: list[dict] = []
                ordered_rids = list(dict.fromkeys([*room_hits.keys(), *ranked_rooms]))
                for rid in ordered_rids:
                    rm = rooms_by_id.get(rid)
                    if not rm:
                        continue
                    visited_rooms.append({
                        'id': rm['id'],
                        'title': rm['title'],
                        'icon': rm['icon'],
                        'color': rm['color'],
                        'wing': rm['wing'],
                        'hits': room_hits.get(rid, 0),
                    })

                lines: list[str] = []
                for item in loci_out[:limit + 2]:
                    prefix = '[linked] ' if item['viaCorridor'] else ''
                    vis_tag = '[private] ' if (is_owner and item['visibility'] == 'private') else ''
                    shelf_lbl = f" / {item['shelfTitle']}" if item.get('shelfTitle') else ''
                    lines.append(
                        f"- {vis_tag}{prefix}({item['roomTitle']}{shelf_lbl} · {item['kind']}) {item['title']} — {item['summary'][:180]}"
                        + (f" [{item['route']}]" if item['route'] else '')
                    )
                context_text = '\n'.join(lines)

                out: dict = {
                    'rooms': visited_rooms,
                    'loci': loci_out,
                    'corridors': corridors_out,
                    'contextText': context_text,
                    'trace': {
                        'rooms': [
                            {
                                'id': r['id'],
                                'title': r['title'],
                                'icon': r['icon'],
                                'color': r['color'],
                                'hits': r['hits'],
                            }
                            for r in visited_rooms[:4]
                        ],
                        'lociCount': len(loci_out),
                        'corridorHops': len(corridors_out),
                        'audience': eff_audience,
                        'reranked': bool(rerank_meta.get('applied')),
                        'dense': bool(dense_meta.get('applied')),
                    },
                }

                if explain:
                    cand_rooms = []
                    for rid, sc in sorted(room_scores.items(), key=lambda kv: (-kv[1], kv[0])):
                        bd = dict(room_breakdown[rid])
                        bd['score'] = round(sc, 2)
                        bd['selected'] = rid in ranked_rooms
                        cand_rooms.append(bd)
                    shelf_hits_out = [
                        {
                            'roomId': rid,
                            'shelfId': sh_id,
                            'shelfTitle': shelf_title_map.get((rid, sh_id), sh_id),
                            'count': cnt,
                        }
                        for (rid, sh_id), cnt in sorted(shelf_counts.items(), key=lambda kv: -kv[1])
                        if sh_id
                    ]
                    rrf_fused_out = []
                    for item in loci_out:
                        lid = item['id']
                        sp_r = spatial_ranks.get(lid)
                        gl_r = global_ranks.get(lid)
                        rrf_fused_out.append({
                            'id': lid,
                            'graphId': item['graphId'],
                            'roomId': item['roomId'],
                            'shelfId': item['shelfId'],
                            'shelfTitle': item['shelfTitle'],
                            'title': item['title'],
                            'kind': item['kind'],
                            'route': item['route'],
                            'spatialRank': sp_r,
                            'globalRank': gl_r,
                            'denseRank': dense_ranks.get(lid),
                            'denseScore': dense_scores.get(lid),
                            'rrfScore': item['score'],
                            'rescuedByFallback': bool(sp_r is None and not item['viaCorridor'] and (gl_r is not None or dense_ranks.get(lid) is not None)),
                            'viaCorridor': bool(item['viaCorridor']),
                            'beforeRank': before_ranks.get(lid),
                            'rerankScore': rerank_scores.get(lid),
                        })
                    flat_baseline = []
                    for rank, row in enumerate(global_fts_rows[:limit], start=1):
                        if not is_owner and row['visibility'] != 'public':
                            continue
                        sh_id = str(row['shelf_id'] or '') if 'shelf_id' in row.keys() else ''
                        bm25_mag = round(max(0.05, -float(row['rank_score'] or 0.0)), 3)
                        flat_baseline.append({
                            'id': row['id'],
                            'graphId': _locus_graph_id(row['id'], row['kind'], row['source_path'], row['route']),
                            'roomId': row['room_id'],
                            'shelfId': sh_id,
                            'title': row['title'],
                            'kind': row['kind'],
                            'route': row['route'],
                            'bm25': bm25_mag,
                            'rank': rank,
                        })
                    out['explanation'] = {
                        'query': query,
                        'queryTerms': terms,
                        'flatBaseline': flat_baseline,
                        'stageA': {
                            'candidateRooms': cand_rooms,
                            'routedRoomIds': list(ranked_rooms),
                            'priorRoomId': prior_room,
                        },
                        'stageB': {
                            'routedRoomIds': list(ranked_rooms),
                            'shelfHits': shelf_hits_out,
                            'scoredLoci': stage_b_details[:10],
                        },
                        'stageC': {
                            'corridors': corridors_out,
                            'rrfFused': rrf_fused_out,
                            'rrfK': int(K),
                            'rerank': rerank_meta,
                            'dense': dense_meta,
                        },
                        'stageD': {
                            'audience': eff_audience,
                            'sqlFilter': "visibility = 'all' (owner session)" if is_owner else "WHERE visibility = 'public'",
                            'locusCount': len(loci_out),
                            'corridorCount': len(corridors_out),
                            'tokenEstimate': max(0, len(context_text) // 4),
                            'contextText': context_text,
                        },
                    }

                return out
            finally:
                conn.close()

    def propose_locus(
        self,
        *,
        kind: str,
        target_room_id: str,
        title: str,
        summary: str,
        draft_markdown: str = '',
        source_ids: list[str] | None = None,
        rationale: str = '',
        proposal_id: str | None = None,
    ) -> dict:
        """Queue a proposal in palace_consolidation_queue (status='pending'). Never mutates content."""
        clean_kind = kind if kind in ('spark_cluster', 'stale_goal', 'corridor_link', 'memory', 'note') else 'memory'
        clean_title = str(title or '').strip()[:120]
        clean_summary = str(summary or '').strip()[:600]
        if not clean_title or not clean_summary:
            raise ValueError('title and summary are required')
        sources = [str(s) for s in (source_ids or []) if s][:20]
        now_iso = _utc_iso()
        if not proposal_id:
            digest = hashlib.sha1(f'{clean_kind}|{target_room_id}|{clean_title}|{",".join(sorted(sources))}'.encode('utf-8')).hexdigest()[:12]
            proposal_id = f'prop-{digest}'

        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """INSERT OR REPLACE INTO palace_consolidation_queue
                       (id, kind, target_room_id, title, summary, draft_markdown, source_ids_json, rationale, status, created_at, reviewed_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, '')""",
                    (
                        proposal_id,
                        clean_kind,
                        str(target_room_id or 'platform-eng'),
                        clean_title,
                        clean_summary,
                        str(draft_markdown or '')[:12000],
                        json.dumps(sources, ensure_ascii=False),
                        str(rationale or '')[:400],
                        now_iso,
                    ),
                )
                conn.commit()
                return self._row_to_proposal(
                    conn.execute('SELECT * FROM palace_consolidation_queue WHERE id = ?', (proposal_id,)).fetchone()
                )
            finally:
                conn.close()

    def _row_to_proposal(self, row: sqlite3.Row) -> dict:
        return {
            'id': row['id'],
            'kind': row['kind'],
            'targetRoomId': row['target_room_id'],
            'title': row['title'],
            'summary': row['summary'],
            'draftMarkdown': row['draft_markdown'],
            'sourceIds': json.loads(row['source_ids_json'] or '[]'),
            'rationale': row['rationale'],
            'status': row['status'],
            'createdAt': row['created_at'],
            'reviewedAt': row['reviewed_at'],
        }

    def list_proposals(self, status: str = 'pending') -> list[dict]:
        with self._lock:
            conn = self._connect()
            try:
                if status == 'all':
                    rows = conn.execute('SELECT * FROM palace_consolidation_queue ORDER BY created_at DESC LIMIT 60').fetchall()
                else:
                    rows = conn.execute(
                        'SELECT * FROM palace_consolidation_queue WHERE status = ? ORDER BY created_at DESC LIMIT 60',
                        (status,),
                    ).fetchall()
                return [self._row_to_proposal(r) for r in rows]
            finally:
                conn.close()

    def get_proposal(self, proposal_id: str) -> dict | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute('SELECT * FROM palace_consolidation_queue WHERE id = ?', (proposal_id,)).fetchone()
                return self._row_to_proposal(row) if row else None
            finally:
                conn.close()

    def review_proposal(self, proposal_id: str, status: str) -> dict | None:
        if status not in ('approved', 'dismissed', 'pending'):
            raise ValueError('Invalid proposal status')
        now_iso = _utc_iso()
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute('SELECT * FROM palace_consolidation_queue WHERE id = ?', (proposal_id,)).fetchone()
                if not row:
                    return None
                conn.execute(
                    'UPDATE palace_consolidation_queue SET status = ?, reviewed_at = ? WHERE id = ?',
                    (status, '' if status == 'pending' else now_iso, proposal_id),
                )
                conn.commit()
                updated = conn.execute('SELECT * FROM palace_consolidation_queue WHERE id = ?', (proposal_id,)).fetchone()
                return self._row_to_proposal(updated)
            finally:
                conn.close()

    def build_consolidation_proposals(
        self,
        llm_summarizer: Callable[[dict], dict | None] | None = None,
    ) -> dict:
        """Scan inbox sparks, stale goals, and unlinked note pairs; queue pending proposals only."""
        self.sync()
        now = _utc_now()
        created: list[dict] = []

        existing_pending = self.list_proposals(status='pending')
        existing_source_sigs = {
            tuple(sorted(p['sourceIds']))
            for p in existing_pending
            if p['sourceIds']
        }

        with self._lock:
            conn = self._connect()
            try:
                rooms_map = {r['id']: dict(r) for r in conn.execute('SELECT * FROM palace_rooms').fetchall()}
                all_loci = {r['id']: dict(r) for r in conn.execute('SELECT * FROM palace_loci').fetchall()}
                corridors = conn.execute("SELECT src_id, dst_id, kind FROM palace_corridors").fetchall()
            finally:
                conn.close()

        # 1. Group inbox sparks by Room
        inbox_by_room: dict[str, list[dict]] = {}
        if self.sparks_file.is_file():
            try:
                sparks_raw = json.loads(self.sparks_file.read_text(encoding='utf-8'))
            except Exception:
                sparks_raw = []
            if isinstance(sparks_raw, list):
                for sp in sparks_raw:
                    if not isinstance(sp, dict):
                        continue
                    if str(sp.get('status') or 'inbox').strip().lower() != 'inbox':
                        continue
                    sid = str(sp.get('id') or '').strip()
                    lid = f'spark:{sid}'
                    loc = all_loci.get(lid)
                    rid = loc['room_id'] if loc else 'daily-life'
                    inbox_by_room.setdefault(rid, []).append(sp)

        for rid, group in inbox_by_room.items():
            oldest_days = 0.0
            for sp in group:
                cdt = _parse_iso(str(sp.get('createdAt') or ''))
                if cdt:
                    oldest_days = max(oldest_days, (now - cdt).total_seconds() / 86400.0)
            if len(group) < 2 and oldest_days < 7.0:
                continue
            src_ids = sorted(f"spark:{sp['id']}" for sp in group if sp.get('id'))
            if tuple(src_ids) in existing_source_sigs:
                continue
            rm_title = rooms_map.get(rid, {}).get('title', rid)
            bullets = '\n'.join(f"- {str(sp.get('text') or '').strip()[:200]}" for sp in group[:10])
            title = f"{rm_title}: {len(group)} sparks to distill"
            summary = f"Cluster of {len(group)} ungrouped inbox sparks in {rm_title}."
            draft_md = f"## Distilled from {len(group)} Sparks\n\n{bullets}\n"
            if llm_summarizer is not None:
                try:
                    enriched = llm_summarizer({
                        'kind': 'spark_cluster',
                        'room': rm_title,
                        'sparks': [str(sp.get('text') or '') for sp in group[:8]],
                    })
                    if isinstance(enriched, dict):
                        title = str(enriched.get('title') or title).strip()[:120]
                        summary = str(enriched.get('summary') or summary).strip()[:500]
                        if enriched.get('draftMarkdown'):
                            draft_md = str(enriched['draftMarkdown'])[:10000]
                except Exception:
                    pass
            pid = 'sparkcluster-' + hashlib.sha1('|'.join(src_ids).encode('utf-8')).hexdigest()[:10]
            prop = self.propose_locus(
                proposal_id=pid,
                kind='spark_cluster',
                target_room_id=rid,
                title=title,
                summary=summary,
                draft_markdown=draft_md,
                source_ids=src_ids,
                rationale=f'{len(group)} inbox sparks grouped in {rm_title}' + (f' (oldest {int(oldest_days)}d)' if oldest_days >= 1 else ''),
            )
            created.append(prop)
            existing_source_sigs.add(tuple(src_ids))

        # 2. Stale/expired unpinned goal memories (>= 30d)
        for lid, loc in all_loci.items():
            if loc['kind'] != 'memory' or loc['pinned']:
                continue
            exp_dt = _parse_iso(loc['expires_at'])
            if exp_dt is None or now < exp_dt:
                continue
            if (lid,) in existing_source_sigs:
                continue
            pid = 'stalegoal-' + hashlib.sha1(lid.encode('utf-8')).hexdigest()[:10]
            prop = self.propose_locus(
                proposal_id=pid,
                kind='stale_goal',
                target_room_id=loc['room_id'],
                title=f"Archive stale goal: {loc['title'][:64]}",
                summary=f"This unpinned goal memory has passed its 30-day window. Dismiss to keep or approve to archive.",
                source_ids=[lid],
                rationale='Goal exceeded 30-day TTL without being pinned.',
            )
            created.append(prop)
            existing_source_sigs.add((lid,))

        # 3. Missing wikilink corridor suggestions (up to 2)
        explicit_pairs = {
            tuple(sorted((c['src_id'], c['dst_id'])))
            for c in corridors
            if c['kind'] in ('wikilink', 'link')
        }
        docs = [loc for loc in all_loci.values() if loc['kind'] in ('note', 'project')]
        link_candidates: list[tuple[int, dict, dict, list[str]]] = []
        for i in range(len(docs)):
            ta = set(json.loads(docs[i]['tags_json'] or '[]')) - _GENERIC_TAGS
            if not ta:
                continue
            for j in range(i + 1, len(docs)):
                pair = tuple(sorted((docs[i]['id'], docs[j]['id'])))
                if pair in explicit_pairs or pair in existing_source_sigs:
                    continue
                tb = set(json.loads(docs[j]['tags_json'] or '[]')) - _GENERIC_TAGS
                shared = sorted(ta & tb)
                if len(shared) >= 2:
                    link_candidates.append((len(shared), docs[i], docs[j], shared))
        link_candidates.sort(key=lambda x: -x[0])
        for _, a, b, shared in link_candidates[:2]:
            src_ids = sorted([a['id'], b['id']])
            pid = 'corridor-' + hashlib.sha1('|'.join(src_ids).encode('utf-8')).hexdigest()[:10]
            prop = self.propose_locus(
                proposal_id=pid,
                kind='corridor_link',
                target_room_id=a['room_id'],
                title=f"Link: {a['title'][:36]} ↔ {b['title'][:36]}",
                summary=f"Strong topic overlap ({', '.join(shared[:4])}) with no direct wikilink corridor yet.",
                source_ids=src_ids,
                rationale=f'Shared tags: {", ".join(shared[:4])}',
            )
            created.append(prop)
            existing_source_sigs.add(tuple(src_ids))

        return {'created': len(created), 'proposals': self.list_proposals(status='pending')}

    def get_overview(self, include_private: bool = True) -> dict:
        """Return rooms, counts, pending proposals, and optional private graph overlay."""
        self.sync()
        with self._lock:
            conn = self._connect()
            try:
                room_rows = conn.execute('SELECT * FROM palace_rooms ORDER BY rowid ASC').fetchall()
                loci_rows = conn.execute(
                    'SELECT * FROM palace_loci' + ('' if include_private else " WHERE visibility = 'public'")
                ).fetchall()
                cor_rows = conn.execute(
                    'SELECT * FROM palace_corridors' + ('' if include_private else " WHERE visibility = 'public'")
                ).fetchall()
            finally:
                conn.close()

        room_stats: dict[str, dict] = {}
        rooms_out: list[dict] = []
        for r in room_rows:
            if not include_private and r['wing'] != 'public':
                continue
            stat = {
                'id': r['id'],
                'title': r['title'],
                'icon': r['icon'],
                'color': r['color'],
                'wing': r['wing'],
                'summary': r['summary'],
                'keywords': json.loads(r['keywords_json'] or '[]'),
                'shelves': json.loads(r['shelves_json'] or '[]') if 'shelves_json' in r.keys() else [],
                'anchorX': float(r['anchor_x']),
                'anchorY': float(r['anchor_y']),
                'publicCount': 0,
                'privateCount': 0,
                'episodicCount': 0,
                'semanticCount': 0,
                'totalCount': 0,
            }
            room_stats[r['id']] = stat
            rooms_out.append(stat)

        public_total = 0
        private_total = 0
        inbox_spark_count = 0
        private_nodes: list[dict] = []
        for loc in loci_rows:
            st = room_stats.get(loc['room_id'])
            if loc['visibility'] == 'public':
                public_total += 1
                if st:
                    st['publicCount'] += 1
            else:
                private_total += 1
                if st:
                    st['privateCount'] += 1
            if st:
                st['totalCount'] += 1
                if loc['tier'] == 'episodic':
                    st['episodicCount'] += 1
                else:
                    st['semanticCount'] += 1
            if include_private and loc['visibility'] == 'private':
                private_nodes.append({
                    'id': loc['id'],
                    'title': loc['title'],
                    'kind': loc['kind'],
                    'tier': loc['tier'],
                    'roomId': loc['room_id'],
                    'shelfId': str(loc['shelf_id'] or '') if 'shelf_id' in loc.keys() else '',
                    'route': loc['route'],
                    'sourcePath': loc['source_path'],
                    'tags': json.loads(loc['tags_json'] or '[]'),
                    'summary': loc['summary'][:160],
                    'private': True,
                    'pinned': bool(loc['pinned']),
                })

        if include_private and self.sparks_file.is_file():
            try:
                sparks_raw = json.loads(self.sparks_file.read_text(encoding='utf-8'))
                if isinstance(sparks_raw, list):
                    inbox_spark_count = sum(
                        1 for s in sparks_raw
                        if isinstance(s, dict) and str(s.get('status') or 'inbox').lower() == 'inbox'
                    )
            except Exception:
                inbox_spark_count = 0

        private_edges: list[dict] = []
        if include_private:
            for c in cor_rows:
                if c['visibility'] == 'private':
                    private_edges.append({
                        'source': c['src_id'],
                        'target': c['dst_id'],
                        'kind': c['kind'],
                        'weight': float(c['weight']),
                        'private': True,
                    })

        proposals = self.list_proposals(status='pending') if include_private else []
        return {
            'rooms': rooms_out,
            'stats': {
                'rooms': len(rooms_out),
                'publicLoci': public_total,
                'privateLoci': private_total if include_private else 0,
                'pendingProposals': len(proposals),
                'inboxSparkCount': inbox_spark_count,
                'shouldConsolidate': inbox_spark_count >= 5,
            },
            'proposals': proposals,
            'privateOverlay': {
                'nodes': private_nodes,
                'edges': private_edges,
            } if include_private else {'nodes': [], 'edges': []},
        }
