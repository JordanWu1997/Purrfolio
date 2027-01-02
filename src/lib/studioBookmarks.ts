export interface StudioBookmarksOptions {
  modal: HTMLElement | null;
  listEl: HTMLElement | null;
  openBtn: HTMLElement | null;
  closeBtn: HTMLElement | null;
  quickUrlInput: HTMLInputElement | null;
  quickTitleEl: HTMLElement | null;
  quickNoteEl: HTMLTextAreaElement | null;
  quickDraftEl: HTMLInputElement | null;
  quickStatusEl: HTMLElement | null;
  quickSaveBtn: HTMLElement | null;
  escapeHtml: (raw: unknown) => string;
  onBeforeOpen?: () => void;
  onToast?: (msg: string) => void;
}

export function initStudioBookmarks(opts: StudioBookmarksOptions) {
  const {
    modal,
    listEl,
    openBtn,
    closeBtn,
    quickUrlInput,
    quickTitleEl,
    quickNoteEl,
    quickDraftEl,
    quickStatusEl,
    quickSaveBtn,
    escapeHtml,
    onBeforeOpen,
    onToast,
  } = opts;

  const nextStatus = (s: string) =>
    s === 'unread' ? 'read' : s === 'read' ? 'distilled' : 'unread';

  function render(items: any[]) {
    if (!listEl) return;
    if (!items.length) {
      listEl.innerHTML =
        '<p class="rounded-xl border border-dashed border-[var(--line)] p-5 text-center text-[var(--muted)]">No bookmarks yet. Use Quick Capture → Clip URL → 🔖 Bookmark to save a link.</p>';
      return;
    }
    listEl.innerHTML = items
      .map(
        (b) => `
      <div class="rounded-xl border border-[var(--line)] bg-[var(--surface)]/70 p-2.5 flex items-start justify-between gap-2">
        <div class="min-w-0">
          <div class="flex flex-wrap items-center gap-1.5">
            <span class="font-mono text-[10px] text-[var(--muted)]">${escapeHtml(b.domain || '')}</span>
            <button type="button" data-bm-cycle="${escapeHtml(b.id)}" data-bm-cur="${escapeHtml(b.status || 'unread')}" class="rounded-full border border-[var(--line-strong)] bg-[var(--card)] px-2 py-0.5 text-[9.5px] font-mono uppercase cursor-pointer hover:border-[var(--accent)]">${escapeHtml(b.status || 'unread')} ↻</button>
          </div>
          <a href="${escapeHtml(b.url || '#')}" target="_blank" rel="noopener" class="block font-semibold text-[var(--ink)] hover:text-[var(--accent)] truncate mt-0.5">${escapeHtml(b.title || b.url)} ↗</a>
          ${b.note ? `<p class="text-[11px] text-[var(--muted)] mt-0.5 line-clamp-2">${escapeHtml(b.note)}</p>` : ''}
        </div>
        <button type="button" data-bm-del="${escapeHtml(b.id)}" class="btn btn-ghost min-h-[2rem] px-2 text-xs text-[var(--muted)] hover:text-red-500 shrink-0" aria-label="Delete bookmark">✕</button>
      </div>`
      )
      .join('');

    listEl.querySelectorAll<HTMLButtonElement>('[data-bm-cycle]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.bmCycle || '';
        const status = nextStatus(btn.dataset.bmCur || 'unread');
        const r = await fetch('/api/edit/bookmarks', {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ id, status }),
        });
        const d = await r.json().catch(() => ({}));
        if (r.ok && d.ok) render(d.bookmarks || []);
      });
    });
    listEl.querySelectorAll<HTMLButtonElement>('[data-bm-del]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.bmDel || '';
        const r = await fetch(`/api/edit/bookmarks?id=${encodeURIComponent(id)}`, { method: 'DELETE' });
        const d = await r.json().catch(() => ({}));
        if (r.ok && d.ok) render(d.bookmarks || []);
      });
    });
  }

  async function open() {
    onBeforeOpen?.();
    modal?.classList.remove('hidden');
    modal?.classList.add('flex');
    if (listEl) listEl.innerHTML = '<p class="text-[var(--muted)]">Loading bookmarks…</p>';
    const r = await fetch('/api/edit/bookmarks');
    const d = await r.json().catch(() => ({}));
    if (r.ok && d.ok) render(d.bookmarks || []);
    else if (listEl) listEl.innerHTML = '<p class="text-red-500">Could not load bookmarks.</p>';
  }

  openBtn?.addEventListener('click', open);
  closeBtn?.addEventListener('click', () => {
    modal?.classList.add('hidden');
    modal?.classList.remove('flex');
  });
  modal?.addEventListener('click', (e) => {
    if (e.target === modal) {
      modal.classList.add('hidden');
      modal.classList.remove('flex');
    }
  });

  quickSaveBtn?.addEventListener('click', async () => {
    const url = (quickUrlInput?.value || '').trim();
    if (!url) {
      if (quickStatusEl) {
        quickStatusEl.textContent = 'Enter a valid http(s) URL first.';
        quickStatusEl.classList.remove('hidden');
      }
      return;
    }
    const title = (quickTitleEl?.textContent || '').trim() || url;
    const note = (quickNoteEl?.value || '').trim();
    const visibility = quickDraftEl?.checked ? 'private' : 'public';
    const r = await fetch('/api/edit/bookmarks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, title, note, status: 'unread', visibility }),
    });
    const d = await r.json().catch(() => ({}));
    if (quickStatusEl) {
      quickStatusEl.textContent = r.ok && d.ok
        ? '🔖 Saved to Bookmarks Queue!'
        : d.error || 'Could not save bookmark.';
      quickStatusEl.classList.remove('hidden');
    }
    if (r.ok && d.ok) onToast?.('Saved to Bookmarks Queue');
  });

  return { open, render };
}
