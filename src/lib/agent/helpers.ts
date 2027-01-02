export function escapeHtml(s: string): string {
  return String(s || '').replace(
    /[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] || c),
  );
}

export function formatAssistantMarkdown(raw: string): string {
  const cleaned = String(raw || '').replace(/\[\[NAVIGATE:[^\]]+\]\]/g, '').trim();
  const safe = escapeHtml(cleaned);
  return safe
    .replace(
      /`([^`]+)`/g,
      '<code class="font-mono text-[0.86em] bg-[var(--card)] border border-[var(--line)] px-1 py-0.5 rounded">$1</code>',
    )
    .replace(/\*\*([^*]+)\*\*/g, '<strong class="font-semibold text-[var(--ink)]">$1</strong>')
    .replace(
      /(^|\s)(\/(?:work|notes|resume|about|contact|graph|studio|collections)(?:\/[a-zA-Z0-9_-]*)*\/?)/g,
      '$1<a href="$2" class="underline text-[var(--accent)] hover:text-[var(--accent-hover)] font-mono text-[0.9em]">$2</a>',
    );
}

export function normalizeRoute(p: string): string {
  const clean = (p || '/').split('?')[0].split('#')[0];
  if (clean === '/') return '/';
  return clean.endsWith('/') ? clean : `${clean}/`;
}

export function renderDiffHtml(diffText: string): string {
  if (!diffText) return '';
  const rows = diffText.split('\n').map((line) => {
    const esc = escapeHtml(line);
    if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('@@')) {
      return `<div class="px-2 py-0.5 text-[var(--muted)] bg-[var(--surface)]/70">${esc}</div>`;
    }
    if (line.startsWith('+')) {
      return `<div class="px-2 py-0.5 bg-[var(--ok-tint)] text-[var(--ok)]">${esc}</div>`;
    }
    if (line.startsWith('-')) {
      return `<div class="px-2 py-0.5 bg-red-500/15 text-red-600 dark:text-red-400">${esc}</div>`;
    }
    return `<div class="px-2 py-0.5 text-[var(--text)]">${esc}</div>`;
  });
  return `<div class="rounded-lg border border-[var(--line)] bg-[var(--card)] font-mono text-[10.5px] leading-snug max-h-48 overflow-auto">${rows.join('')}</div>`;
}
