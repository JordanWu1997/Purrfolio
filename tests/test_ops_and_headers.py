"""Regression tests for HTTP hardening headers, upload optimization, backup & public sync."""

from __future__ import annotations

import shutil
import subprocess
import unittest
from pathlib import Path

import server_http_security
import server_media
import server_post_routes
import server_read_routes

ROOT = Path(__file__).resolve().parent.parent


class _HeaderRecorder:
    def __init__(self, path: str, preset_headers: dict[str, str] | None = None):
        self.path = path
        self._headers_buffer: list[bytes] = []
        self.sent: list[tuple[str, str]] = []
        if preset_headers:
            for k, v in preset_headers.items():
                self.send_header(k, v)

    def send_header(self, name: str, value: str) -> None:
        self.sent.append((name, value))
        self._headers_buffer.append(f'{name}: {value}\r\n'.encode('latin-1'))

    def header_map(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for k, v in self.sent:
            out.setdefault(k.lower(), []).append(v)
        return out


class OpsAndHeadersTests(unittest.TestCase):
    def test_security_and_cache_headers_for_html_and_astro_assets(self):
        html_h = _HeaderRecorder('/notes/')
        server_http_security.apply_security_and_cache_headers(html_h)
        hm = html_h.header_map()
        self.assertEqual(hm['x-content-type-options'], ['nosniff'])
        self.assertEqual(hm['referrer-policy'], ['strict-origin-when-cross-origin'])
        self.assertEqual(hm['x-frame-options'], ['SAMEORIGIN'])
        self.assertIn('camera=()', hm['permissions-policy'][0])
        self.assertNotIn('microphone=()', hm['permissions-policy'][0])
        self.assertEqual(hm['cache-control'], ['no-cache'])

        asset_h = _HeaderRecorder('/_astro/app.abc123.js')
        server_http_security.apply_security_and_cache_headers(asset_h)
        self.assertEqual(
            asset_h.header_map()['cache-control'],
            ['public, max-age=31536000, immutable'],
        )

    def test_does_not_duplicate_existing_cache_control(self):
        h = _HeaderRecorder('/api/edit/files', {'Cache-Control': 'no-store'})
        server_http_security.apply_security_and_cache_headers(h)
        self.assertEqual(h.header_map()['cache-control'], ['no-store'])

    def test_post_route_table_covers_core_routes(self):
        for route in (
            '/api/auth/login',
            '/api/edit/upload',
            '/api/edit/agent-cowork',
            '/api/edit/agent-approve',
            '/api/mcp',
            '/api/chat',
            '/api/palace/trace',
            '/api/text-assist',
        ):
            self.assertIn(route, server_post_routes.POST_ROUTES)
            mname = server_post_routes.POST_ROUTES[route]
            self.assertTrue(callable(getattr(server_post_routes.PortfolioPostRoutesMixin, mname)))

    def test_read_route_tables_cover_core_routes(self):
        for route in (
            '/api/health',
            '/api/auth/status',
            '/api/mcp',
            '/api/edit/files',
            '/api/edit/export-vault',
            '/api/edit/bookmarks',
            '/api/edit/palace',
        ):
            self.assertIn(route, server_read_routes.GET_ROUTES)
            mname = server_read_routes.GET_ROUTES[route]
            self.assertTrue(callable(getattr(server_read_routes.PortfolioReadRoutesMixin, mname)))
        self.assertIn('/api/edit/bookmarks', server_read_routes.PATCH_ROUTES)
        self.assertTrue(callable(getattr(server_read_routes.PortfolioReadRoutesMixin, server_read_routes.PATCH_ROUTES['/api/edit/bookmarks'])))
        for route in ('/api/edit/bookmarks', '/api/edit/memory', '/api/edit/messages', '/api/edit/sparks', '/api/edit/media', '/api/edit/file'):
            self.assertIn(route, server_read_routes.DELETE_ROUTES)
            self.assertTrue(callable(getattr(server_read_routes.PortfolioReadRoutesMixin, server_read_routes.DELETE_ROUTES[route])))

    def test_media_optimizer_skips_svg_gif_and_small_files(self):
        svg = b'<svg xmlns="http://www.w3.org/2000/svg"></svg>' * 20_000
        self.assertIs(server_media.optimize_uploaded_image(svg, 'diagram.svg'), svg)

        gif = b'GIF89a' + b'\x00' * 500_000
        self.assertIs(server_media.optimize_uploaded_image(gif, 'anim.gif'), gif)

        small_jpg = b'\xff\xd8\xff\xe0' + b'\x00' * 1024
        self.assertIs(server_media.optimize_uploaded_image(small_jpg, 'tiny.jpg'), small_jpg)

        corrupt_big = b'not-an-image' * 40_000
        self.assertIs(server_media.optimize_uploaded_image(corrupt_big, 'broken.jpg'), corrupt_big)

    def test_backup_script_guards_crypt_remote_and_excludes_bookmarks(self):
        script = (ROOT / 'scripts' / 'backup-gdrive.sh').read_text(encoding='utf-8')
        self.assertIn('if [ "${CRYPT_READY}" -eq 1 ]; then', script)
        self.assertIn("--exclude 'src/data/bookmarks.json'", script)
        self.assertIn("--exclude='./src/data/bookmarks.json'", script)
        self.assertIn('for private in sparks.json noir-memory.json bookmarks.json; do', script)

    def test_sync_public_github_dry_run_clean_and_complete(self):
        if not shutil.which('rsync'):
            self.skipTest('rsync not installed')
        proc = subprocess.run(
            ['bash', str(ROOT / 'scripts' / 'sync-public-github.sh'), '--dry-run'],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
        export_dir = Path('/tmp/purrfolio-public-export')
        for req in (
            'memory_palace.py',
            'server_http_security.py',
            'server_media.py',
            'server_post_routes.py',
            'server_read_routes.py',
            'src/data/palace-rooms.json',
            'src/data/bookmarks.json',
            'public/icons/icon-192.png',
            'public/icons/icon-512.png',
            'public/images/og-notes-default.png',
        ):
            self.assertTrue((export_dir / req).is_file(), f'Missing exported file: {req}')
        self.assertEqual((export_dir / 'src/data/bookmarks.json').read_text(encoding='utf-8').strip(), '[]')
        rooms_text = (export_dir / 'src/data/palace-rooms.json').read_text(encoding='utf-8')
        self.assertNotIn('"wing": "private"', rooms_text)


if __name__ == '__main__':
    unittest.main()
