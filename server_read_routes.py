"""GET, PATCH, and DELETE route handlers and dispatch tables extracted from server.py."""

from __future__ import annotations

import difflib
import json
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


def _srv():
    """Resolve server module dynamically so unittest.mock patches on server apply."""
    import server
    return server


GET_ROUTES: dict[str, str] = {
    '/api/health': '_get_api_health',
    '/v1/models': '_get_v1_models',
    '/api/agent/tools.json': '_get_api_agent_tools_json',
    '/api/mcp': '_get_api_mcp',
    '/api/agent/evals': '_get_api_agent_evals',
    '/api/auth/status': '_get_api_auth_status',
    '/api/edit/files': '_get_api_edit_files',
    '/api/edit/media': '_get_api_edit_media',
    '/api/edit/slideshow': '_get_api_edit_slideshow',
    '/api/edit/sparks': '_get_api_edit_sparks',
    '/api/edit/rag-search': '_get_api_edit_rag_search',
    '/api/edit/gardener': '_get_api_edit_gardener',
    '/api/edit/memory': '_get_api_edit_memory',
    '/api/edit/palace': '_get_api_edit_palace',
    '/api/edit/pending': '_get_api_edit_pending',
    '/api/edit/audit': '_get_api_edit_audit',
    '/api/edit/resurface': '_get_api_edit_resurface',
    '/api/edit/suggest-links': '_get_api_edit_suggest_links',
    '/api/edit/agent-security': '_get_api_edit_agent_security',
    '/api/edit/llm-settings': '_get_api_edit_llm_settings',
    '/api/edit/llm-rate-stats': '_get_api_edit_llm_rate_stats',
    '/api/edit/messages': '_get_api_edit_messages',
    '/api/edit/telemetry': '_get_api_edit_telemetry',
    '/api/edit/weekly-digest': '_get_api_edit_weekly_digest',
    '/api/edit/export-backup': '_get_api_edit_export_backup',
    '/api/edit/export-vault': '_get_api_edit_export_vault',
    '/api/edit/bookmarks': '_get_api_edit_bookmarks',
    '/api/github/stats': '_get_api_github_stats',
    '/api/edit/file': '_get_api_edit_file',
    '/api/edit/history': '_get_api_edit_history',
    '/api/edit/history-diff': '_get_api_edit_history_diff',
}

PATCH_ROUTES: dict[str, str] = {
    '/api/edit/bookmarks': '_patch_api_edit_bookmarks',
}

DELETE_ROUTES: dict[str, str] = {
    '/api/edit/bookmarks': '_delete_api_edit_bookmarks',
    '/api/edit/memory': '_delete_api_edit_memory',
    '/api/edit/messages': '_delete_api_edit_messages',
    '/api/edit/sparks': '_delete_api_edit_sparks',
    '/api/edit/media': '_delete_api_edit_media',
    '/api/edit/file': '_delete_api_edit_file',
}


class PortfolioReadRoutesMixin:
    """Mixin providing table-dispatched do_GET, do_PATCH, and do_DELETE routing."""

    def do_GET(self):
        parsed = urlsplit(self.path)
        path = parsed.path
        handler_name = GET_ROUTES.get(path)
        if handler_name is not None:
            getattr(PortfolioReadRoutesMixin, handler_name)(self, parsed)
            return

        if path.startswith('/api/') and not path.startswith('/api/agent/') and path != '/api/graph.json':
            self._send_json(404, {'error': 'Not found'})
            return

        if any(seg.startswith('.') and seg != '.well-known' for seg in path.split('/')):
            self._serve_404()
            return

        target = Path(self.translate_path(self.path))
        if target.is_dir():
            if not (target / 'index.html').is_file():
                self._serve_404()
                return
        elif not target.exists():
            self._serve_404()
            return

        super().do_GET()

    def do_PATCH(self):
        parsed = urlsplit(self.path)
        handler_name = PATCH_ROUTES.get(parsed.path)
        if handler_name is None:
            self._send_json(404, {'error': 'Not found'})
            return
        getattr(PortfolioReadRoutesMixin, handler_name)(self, parsed)

    def do_DELETE(self):
        parsed = urlsplit(self.path)
        handler_name = DELETE_ROUTES.get(parsed.path)
        if handler_name is None:
            self._send_json(404, {'error': 'Not found'})
            return
        getattr(PortfolioReadRoutesMixin, handler_name)(self, parsed)

    # ---- GET handlers ----

    def _get_api_health(self, parsed=None) -> None:
        srv = _srv()
        cfg = srv.load_llm_settings(self.llm_base)
        llm_enabled = bool(cfg.get('llmEnabled', True))
        vision_enabled = bool(llm_enabled and cfg.get('enableVision', True) and cfg.get('visionMode', 'auto') != 'off')
        model = srv.detect_model(self.llm_base, timeout=2.0, verify_reachable=True) if llm_enabled else None
        self._send_json(200, {
            'ok': True,
            'llm_enabled': llm_enabled,
            'vision_enabled': vision_enabled,
            'vision_image_max_dim': int(cfg.get('vlmImageMaxDim', 1024)),
            'tts_enabled': bool(cfg.get('ttsEnabled', False)),
            'tts_auto_speak': bool(cfg.get('ttsAutoSpeak', False)),
            'llm_online': bool(llm_enabled and model),
            'model': model,
        })

    def _get_v1_models(self, parsed=None) -> None:
        self._handle_v1_models()

    def _get_api_agent_tools_json(self, parsed=None) -> None:
        srv = _srv()
        spec = json.loads((self.dist_dir / 'api/agent/tools.json').read_text(encoding='utf-8'))
        available = {tool['name'] for tool in srv.public_mcp_tools()}
        spec['tools'] = [tool for tool in spec['tools'] if tool['name'] in available]
        self._send_json(200, spec)

    def _get_api_mcp(self, parsed=None) -> None:
        srv = _srv()
        self._send_json(200, {
            'name': 'kuan-hsien-wu-portfolio',
            'protocol': 'MCP JSON-RPC 2.0 (Read-Only)',
            'protocolVersion': '2024-11-05',
            'endpoint': '/api/mcp',
            'methods': ['initialize', 'tools/list', 'tools/call'],
            'tools': [t['name'] for t in srv.public_mcp_tools()],
        })

    def _get_api_agent_evals(self, parsed=None) -> None:
        srv = _srv()
        cached = None
        if srv.EVAL_CACHE_FILE.is_file():
            try:
                cached = json.loads(srv.EVAL_CACHE_FILE.read_text(encoding='utf-8'))
            except Exception:
                cached = None
        self._send_json(200, {
            'ok': True,
            'cases': srv.EVAL_CASES,
            'latest': cached,
        })

    def _get_api_auth_status(self, parsed=None) -> None:
        srv = _srv()
        cfg = srv.load_auth_config()
        cf_cfg = srv.load_cf_access_config()
        authed, auth_method, user_email = self._auth_identity()
        self._send_json(200, {
            'configured': (cfg is not None) or (cf_cfg is not None),
            'totp_configured': cfg is not None,
            'cf_access_enabled': cf_cfg is not None,
            'authenticated': authed,
            'auth_method': auth_method,
            'user_email': user_email if authed else '',
            'device_trusted': self._device_trusted(),
        })

    def _get_api_edit_files(self, parsed=None) -> None:
        if not self._require_auth():
            return
        self._send_json(200, {'collections': _srv().list_content_files()})

    def _get_api_edit_media(self, parsed=None) -> None:
        if not self._require_auth():
            return
        self._send_json(200, {'media': _srv().list_media_files()})

    def _get_api_edit_slideshow(self, parsed=None) -> None:
        if not self._require_auth():
            return
        srv = _srv()
        try:
            slides = json.loads(srv.SLIDESHOW_FILE.read_text(encoding='utf-8')) if srv.SLIDESHOW_FILE.is_file() else []
        except Exception:
            slides = []
        self._send_json(200, {'slides': slides})

    def _get_api_edit_sparks(self, parsed=None) -> None:
        if not self._require_auth():
            return
        self._send_json(200, {'sparks': _srv().load_sparks()})

    def _get_api_edit_rag_search(self, parsed) -> None:
        if not self._require_auth():
            return
        qs = parse_qs(parsed.query)
        q = (qs.get('q') or [''])[0].strip()
        try:
            lim = int((qs.get('limit') or ['8'])[0])
        except Exception:
            lim = 8
        hits = _srv().search_private_vault(q, limit=lim, include_drafts=True) if q else []
        self._send_json(200, {'ok': True, 'query': q, 'count': len(hits), 'hits': hits})

    def _get_api_edit_gardener(self, parsed=None) -> None:
        if not self._require_auth():
            return
        self._send_json(200, _srv().audit_site_gardener())

    def _get_api_edit_memory(self, parsed=None) -> None:
        if not self._require_auth():
            return
        self._send_json(200, {'ok': True, 'memories': _srv().load_noir_memory()})

    def _get_api_edit_palace(self, parsed=None) -> None:
        if not self._require_auth():
            return
        try:
            palace = _srv()._get_memory_palace()
            overview = palace.get_overview(include_private=True)
            self._send_json(200, {'ok': True, **overview})
        except Exception as exc:
            self._send_json(500, {'ok': False, 'error': str(exc)[:240]})

    def _get_api_edit_pending(self, parsed=None) -> None:
        if not self._require_auth():
            return
        items = _srv().get_pending_publish_items()
        self._send_json(200, {'ok': True, 'count': len(items), 'items': items})

    def _get_api_edit_audit(self, parsed) -> None:
        if not self._require_auth():
            return
        qs = parse_qs(parsed.query)
        try:
            lim = max(1, min(150, int((qs.get('limit') or ['40'])[0])))
        except Exception:
            lim = 40
        self._send_json(200, {'ok': True, 'entries': _srv().load_agent_audit(lim)})

    def _get_api_edit_resurface(self, parsed=None) -> None:
        if not self._require_auth():
            return
        srv = _srv()
        data = srv.resurface_items(srv.CONTENT_ROOT, srv.SPARKS_FILE, srv.load_noir_memory())
        self._send_json(200, {'ok': True, **data})

    def _get_api_edit_suggest_links(self, parsed) -> None:
        if not self._require_auth():
            return
        srv = _srv()
        qs = parse_qs(parsed.query)
        q_txt = (qs.get('q') or [''])[0]
        exclude = (qs.get('exclude') or [''])[0]
        try:
            lim = max(1, min(10, int((qs.get('limit') or ['5'])[0])))
        except Exception:
            lim = 5
        idx = srv._get_vault_index()
        idx.sync(srv.CONTENT_ROOT, srv.SPARKS_FILE)
        links = idx.suggest_wikilinks(q_txt, exclude_slug=exclude, limit=lim)
        self._send_json(200, {'ok': True, 'links': links})

    def _get_api_edit_agent_security(self, parsed=None) -> None:
        if not self._require_auth():
            return
        self._send_json(200, _srv().security_overview(self.llm_base))

    def _get_api_edit_llm_settings(self, parsed=None) -> None:
        if not self._require_auth():
            return
        srv = _srv()
        cfg = srv.load_llm_settings(self.llm_base)
        active_model = srv.detect_model(cfg['baseUrl'], timeout=2.0, verify_reachable=True)
        self._send_json(200, {
            'ok': True,
            'settings': srv.mask_llm_settings(cfg),
            'online': bool(active_model),
            'detectedModel': active_model,
            'rateStats': srv.get_rate_limit_stats(self.llm_base),
        })

    def _get_api_edit_llm_rate_stats(self, parsed=None) -> None:
        if not self._require_auth():
            return
        self._send_json(200, {'ok': True, 'rateStats': _srv().get_rate_limit_stats(self.llm_base)})

    def _get_api_edit_messages(self, parsed=None) -> None:
        if not self._require_auth():
            return
        msgs = _srv().load_contact_messages()
        unread = sum(1 for m in msgs if not m.get('read'))
        self._send_json(200, {'ok': True, 'unreadCount': unread, 'messages': msgs})

    def _get_api_edit_telemetry(self, parsed=None) -> None:
        if not self._require_auth():
            return
        t = _srv().load_telemetry()
        top_pages = sorted((t.get('topPages') or {}).items(), key=lambda kv: kv[1], reverse=True)[:12]
        daily = sorted((t.get('dailyViews') or {}).items(), key=lambda kv: kv[0])[-14:]
        self._send_json(200, {
            'ok': True,
            'totalViews': t.get('totalViews', 0),
            'resumePrints': t.get('resumePrints', 0),
            'noirQuestions': t.get('noirQuestions', 0),
            'ragProbes': t.get('ragProbes', 0),
            'topPages': [{'path': k, 'views': v} for k, v in top_pages],
            'dailyViews': [{'day': k, 'views': v} for k, v in daily],
            'resumeLenses': t.get('resumeLenses') or {},
            'recentQuestions': t.get('recentQuestions') or [],
        })

    def _get_api_edit_weekly_digest(self, parsed=None) -> None:
        if not self._require_auth():
            return
        if not self._require_llm_enabled():
            return
        self._send_json(200, _srv().build_weekly_digest_payload())

    def _get_api_edit_export_backup(self, parsed=None) -> None:
        if not self._require_auth():
            return
        try:
            zip_bytes = _srv().build_vault_backup_zip()
            fname = f'khw-vault-backup-{time.strftime("%Y-%m-%d")}.zip'
            self.send_response(200)
            self.send_header('Content-Type', 'application/zip')
            self.send_header('Content-Disposition', f'attachment; filename="{fname}"')
            self.send_header('Content-Length', str(len(zip_bytes)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(zip_bytes)
        except Exception as exc:
            self._send_json(500, {'ok': False, 'error': str(exc)})

    def _get_api_edit_export_vault(self, parsed=None) -> None:
        if not self._require_auth():
            return
        try:
            zip_bytes = _srv().build_vault_markdown_zip()
            fname = f'khw-vault-md-{time.strftime("%Y-%m-%d")}.zip'
            self.send_response(200)
            self.send_header('Content-Type', 'application/zip')
            self.send_header('Content-Disposition', f'attachment; filename="{fname}"')
            self.send_header('Content-Length', str(len(zip_bytes)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(zip_bytes)
        except Exception as exc:
            self._send_json(500, {'ok': False, 'error': str(exc)})

    def _get_api_edit_bookmarks(self, parsed=None) -> None:
        if not self._require_auth():
            return
        self._send_json(200, {'ok': True, 'bookmarks': _srv().load_bookmarks()})

    def _get_api_github_stats(self, parsed=None) -> None:
        self._send_json(200, _srv().fetch_github_stats('JordanWu1997'))

    def _get_api_edit_file(self, parsed) -> None:
        if not self._require_auth():
            return
        qs = parse_qs(parsed.query)
        rel = (qs.get('path') or [''])[0]
        try:
            file_path = _srv().validate_content_path(rel)
        except ValueError as exc:
            self._send_json(400, {'error': str(exc)})
            return
        if not file_path.is_file():
            self._send_json(404, {'error': 'File not found.'})
            return
        content = file_path.read_text(encoding='utf-8')
        self._send_json(200, {'path': rel.lstrip('/'), 'content': content})

    def _get_api_edit_history(self, parsed) -> None:
        if not self._require_auth():
            return
        srv = _srv()
        qs = parse_qs(parsed.query)
        rel = (qs.get('path') or [''])[0]
        try:
            srv.validate_content_path(rel)
            limit = int((qs.get('limit') or ['25'])[0])
        except ValueError as exc:
            self._send_json(400, {'error': str(exc)})
            return
        commits = srv.git_file_history(rel.lstrip('/'), limit=limit)
        self._send_json(200, {'ok': True, 'path': rel.lstrip('/'), 'commits': commits})

    def _get_api_edit_history_diff(self, parsed) -> None:
        if not self._require_auth():
            return
        srv = _srv()
        qs = parse_qs(parsed.query)
        rel = (qs.get('path') or [''])[0]
        sha = (qs.get('hash') or [''])[0].strip().lower()
        try:
            file_path = srv.validate_content_path(rel)
            old_content = srv.git_show_file_at(rel.lstrip('/'), sha)
        except FileNotFoundError as exc:
            self._send_json(404, {'error': str(exc)})
            return
        except ValueError as exc:
            self._send_json(400, {'error': str(exc)})
            return
        cur_content = file_path.read_text(encoding='utf-8', errors='replace') if file_path.is_file() else ''
        diff_lines = list(difflib.unified_diff(
            cur_content.splitlines(),
            old_content.splitlines(),
            fromfile='current',
            tofile=f'{sha[:7]}',
            lineterm='',
            n=3,
        ))
        self._send_json(200, {
            'ok': True,
            'path': rel.lstrip('/'),
            'hash': sha,
            'shortHash': sha[:7],
            'content': old_content,
            'diff': '\n'.join(diff_lines[:240]),
            'changed': cur_content != old_content,
        })

    # ---- PATCH handlers ----

    def _patch_api_edit_bookmarks(self, parsed=None) -> None:
        if not self._require_auth():
            return
        srv = _srv()
        try:
            body = self._read_json(16 * 1024)
            bm_id = str(body.get('id') or '').strip()
            if not bm_id:
                self._send_json(400, {'ok': False, 'error': 'Missing bookmark id.'})
                return
            with srv._bookmarks_lock:
                items = srv.load_bookmarks()
                target_idx = next((i for i, x in enumerate(items) if x.get('id') == bm_id), -1)
                if target_idx < 0:
                    self._send_json(404, {'ok': False, 'error': 'Bookmark not found.'})
                    return
                merged = {
                    **items[target_idx],
                    **{k: body[k] for k in ('url', 'title', 'note', 'tags', 'status', 'visibility') if k in body},
                    'id': bm_id,
                }
                clean = srv._sanitize_bookmark(merged)
                items[target_idx] = clean
                srv.save_bookmarks(items)
            srv.record_agent_audit('bookmark_update', bm_id, f"Status={clean['status']} {clean['title']}", 'ok')
            self._send_json(200, {'ok': True, 'bookmark': clean, 'bookmarks': items})
        except ValueError as exc:
            self._send_json(400, {'ok': False, 'error': str(exc)})
        except Exception as exc:
            self._send_json(500, {'ok': False, 'error': str(exc)[:240]})

    # ---- DELETE handlers ----

    def _delete_api_edit_bookmarks(self, parsed) -> None:
        if not self._require_auth():
            return
        srv = _srv()
        qs = parse_qs(parsed.query)
        bm_id = (qs.get('id') or [''])[0].strip()
        if not bm_id:
            self._send_json(400, {'ok': False, 'error': 'Missing bookmark id.'})
            return
        with srv._bookmarks_lock:
            items = srv.load_bookmarks()
            new_items = [b for b in items if b.get('id') != bm_id]
            if len(new_items) == len(items):
                self._send_json(404, {'ok': False, 'error': 'Bookmark not found.'})
                return
            srv.save_bookmarks(new_items)
        srv.record_agent_audit('bookmark_delete', bm_id, 'Deleted bookmark', 'ok')
        self._send_json(200, {'ok': True, 'deleted': bm_id, 'bookmarks': new_items})

    def _delete_api_edit_memory(self, parsed) -> None:
        if not self._require_auth():
            return
        srv = _srv()
        qs = parse_qs(parsed.query)
        mem_id = (qs.get('id') or [''])[0].strip()
        if not mem_id:
            self._send_json(400, {'error': 'Missing memory id.'})
            return
        with srv._memory_lock:
            items = srv.load_noir_memory()
            new_items = [m for m in items if m.get('id') != mem_id]
            if len(new_items) == len(items):
                self._send_json(404, {'error': 'Memory not found.'})
                return
            srv.save_noir_memory(new_items)
        self._send_json(200, {'ok': True, 'deleted': mem_id})

    def _delete_api_edit_messages(self, parsed) -> None:
        if not self._require_auth():
            return
        srv = _srv()
        qs = parse_qs(parsed.query)
        msg_id = (qs.get('id') or [''])[0].strip()
        if not msg_id:
            self._send_json(400, {'error': 'Missing message id.'})
            return
        with srv._contact_lock:
            items = srv.load_contact_messages()
            new_items = [m for m in items if m.get('id') != msg_id]
            if len(new_items) == len(items):
                self._send_json(404, {'error': 'Message not found.'})
                return
            srv.save_contact_messages(new_items)
        self._send_json(200, {'ok': True, 'deleted': msg_id})

    def _delete_api_edit_sparks(self, parsed) -> None:
        if not self._require_auth():
            return
        srv = _srv()
        qs = parse_qs(parsed.query)
        spark_id = (qs.get('id') or [''])[0].strip()
        if not spark_id:
            self._send_json(400, {'error': 'Missing spark id.'})
            return
        with srv._sparks_lock:
            items = srv.load_sparks()
            new_items = [s for s in items if s.get('id') != spark_id]
            if len(new_items) == len(items):
                self._send_json(404, {'error': 'Spark not found.'})
                return
            srv.save_sparks(new_items)
        self._send_json(200, {'ok': True, 'deleted': spark_id})

    def _delete_api_edit_media(self, parsed) -> None:
        if not self._require_auth():
            return
        srv = _srv()
        qs = parse_qs(parsed.query)
        url = (qs.get('url') or [''])[0].strip()
        if not url.startswith('/images/'):
            self._send_json(400, {'error': 'Invalid media URL.'})
            return
        rel = url[len('/images/'):]
        parts = rel.split('/')
        if len(parts) != 2 or parts[0] not in srv.ALLOWED_IMAGE_FOLDERS:
            self._send_json(400, {'error': 'Can only delete uploaded images in cats/, sheets/, or uploads/.'})
            return
        target = (srv.IMAGES_ROOT / rel).resolve()
        if not target.is_relative_to(srv.IMAGES_ROOT) or not target.is_file():
            self._send_json(404, {'error': 'Image not found.'})
            return
        target.unlink()
        dist_target = (self.dist_dir / 'images' / rel).resolve()
        if dist_target.is_relative_to(self.dist_dir.resolve()) and dist_target.is_file():
            dist_target.unlink()
        self._send_json(200, {'ok': True, 'deleted': url})

    def _delete_api_edit_file(self, parsed) -> None:
        if not self._require_auth():
            return
        srv = _srv()
        qs = parse_qs(parsed.query)
        rel = (qs.get('path') or [''])[0]
        rebuild = (qs.get('rebuild') or ['1'])[0].strip().lower() not in ('0', 'false', 'no')
        try:
            file_path = srv.validate_content_path(rel)
        except ValueError as exc:
            self._send_json(400, {'error': str(exc)})
            return
        if not file_path.is_file():
            self._send_json(404, {'error': 'File not found.'})
            return
        norm_rel = rel.lstrip('/')
        file_path.unlink()
        srv.git_auto_commit([norm_rel], f'studio: delete {norm_rel}')
        if rebuild:
            rebuilt, build_output = srv.run_site_build()
        else:
            rebuilt, build_output = False, ''
        self._send_json(200, {
            'ok': True,
            'deleted': norm_rel,
            'rebuilt': rebuilt,
            'buildOutput': build_output,
        })
