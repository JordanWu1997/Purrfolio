"""Centralized HTTP security and Cache-Control headers for PortfolioHandler."""

from __future__ import annotations

from urllib.parse import urlsplit

SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ('X-Content-Type-Options', 'nosniff'),
    ('Referrer-Policy', 'strict-origin-when-cross-origin'),
    ('X-Frame-Options', 'SAMEORIGIN'),
    # Allow microphone so Voice Ask & Call Mode keep working.
    ('Permissions-Policy', 'camera=(), geolocation=(), payment=()'),
)


def has_buffered_header(handler: object, header_name: str) -> bool:
    """Return True if header_name is already queued in handler._headers_buffer."""
    prefix = f'{header_name.lower()}:'
    buf = getattr(handler, '_headers_buffer', None) or []
    for entry in buf:
        if isinstance(entry, bytes):
            line = entry.decode('latin-1', errors='ignore')
        else:
            line = str(entry)
        if line.lstrip().lower().startswith(prefix):
            return True
    return False


def apply_security_and_cache_headers(handler: object) -> None:
    """Attach baseline hardening and path-appropriate Cache-Control headers."""
    send_header = getattr(handler, 'send_header', None)
    if send_header is None:
        return

    for name, value in SECURITY_HEADERS:
        if not has_buffered_header(handler, name):
            send_header(name, value)

    if not has_buffered_header(handler, 'Cache-Control'):
        raw_path = getattr(handler, 'path', '') or ''
        p = urlsplit(raw_path).path
        if p.startswith('/_astro/'):
            send_header('Cache-Control', 'public, max-age=31536000, immutable')
        elif p.endswith('/') or p.endswith('.html'):
            send_header('Cache-Control', 'no-cache')
