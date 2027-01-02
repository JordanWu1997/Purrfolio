"""Uploaded image optimization helpers (uses ffmpeg when available)."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

_SKIP_EXTENSIONS = frozenset({'.svg', '.gif'})


def optimize_uploaded_image(
    raw: bytes,
    filename: str,
    *,
    max_dim: int = 1600,
    max_bytes_skip: int = 350_000,
    timeout: int = 20,
) -> bytes:
    """Downscale and recompress large raster uploads; safely falls back to raw bytes."""
    if not raw or len(raw) <= max_bytes_skip:
        return raw
    ext = Path(filename).suffix.lower()
    if ext in _SKIP_EXTENSIONS or ext not in {'.jpg', '.jpeg', '.png', '.webp'}:
        return raw
    ffmpeg = shutil.which('ffmpeg')
    if not ffmpeg:
        return raw

    scale_expr = f"scale='min({int(max_dim)},iw)':'min({int(max_dim)},ih)':force_original_aspect_ratio=decrease"
    with tempfile.TemporaryDirectory(prefix='purrfolio-img-') as tmp:
        src = Path(tmp) / f'in{ext}'
        dst = Path(tmp) / f'out{ext}'
        src.write_bytes(raw)
        cmd = [ffmpeg, '-y', '-loglevel', 'error', '-i', str(src), '-vf', scale_expr]
        if ext in {'.jpg', '.jpeg'}:
            cmd += ['-q:v', '4']
        elif ext == '.png':
            cmd += ['-compression_level', '6']
        elif ext == '.webp':
            cmd += ['-quality', '82']
        cmd.append(str(dst))
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=timeout)
            if proc.returncode == 0 and dst.is_file():
                optimized = dst.read_bytes()
                if 0 < len(optimized) < len(raw):
                    return optimized
        except Exception:
            pass
    return raw
