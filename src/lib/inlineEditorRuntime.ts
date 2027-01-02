import { renderStudioMarkdown, splitBodyIntoCells } from './markdownPreview';
import { attachVoiceController } from './voiceInput';
import { CELL_AI_OPTIONS, runInlineCellDiff, openWritingSheetModal, type CellAiAction } from './cellAiHelper';
import { openBtwPanel } from './btwPanel';
import { openImageWriteModal } from './imageWriteModal';
import { registerMobileKeyboardTarget, openMobileKbAiTray } from './mobileKeyboardBar';
import { ChangeHistory, openChangesReviewModal, type ReviewDiffItem } from './changeTracker';
import { getAuthStatus } from './authStatus';

let mounted = false;
export function mountInlineEditor(options?: { toggleImmediately?: boolean }): void {
  if (mounted) {
    if (options?.toggleImmediately) window.dispatchEvent(new CustomEvent('inline-edit:toggle'));
    return;
  }
  mounted = true;

  if (!window.location.pathname.startsWith('/studio')) {
    const headerEditSlot = document.getElementById('header-edit-slot');
    const headerEditBtn = document.getElementById('header-edit-btn') as HTMLButtonElement | null;
    const mobileEditBtn = document.getElementById('mobile-edit-btn') as HTMLButtonElement | null;
    const mobileNav = document.getElementById('mobile-nav');
    const mobileMenuToggle = document.getElementById('mobile-menu-toggle');
    const banner = document.getElementById('inline-edit-banner');
    const blockCountEl = document.getElementById('ie-block-count');
    const bannerStudioLink = document.getElementById('ie-banner-studio') as HTMLAnchorElement | null;
    const bannerSaveBtn = document.getElementById('ie-banner-save') as HTMLButtonElement | null;
    const bannerDoneBtn = document.getElementById('ie-banner-done');
    const bannerHelpBtn = document.getElementById('ie-banner-help');
    const guideCard = document.getElementById('ie-guide-card');
    const guideCloseBtn = document.getElementById('ie-guide-close');
    const guideDismissBtn = document.getElementById('ie-guide-dismiss');
    const bannerStatusEl = document.getElementById('ie-banner-status');
    const ieUnsavedPill = document.getElementById('ie-unsaved-pill');
    const ieUnsavedLabel = document.getElementById('ie-unsaved-label');
    const ieBannerUndoBtn = document.getElementById('ie-banner-undo') as HTMLButtonElement | null;
    const EDIT_GUIDE_KEY = 'onboard_edit_v1';

    const origCopy = new Map<string, string>();
    const origFm = new Map<string, Record<string, string>>();
    const dirtyCopy = new Map<string, string>();
    const dirtyFm = new Map<string, Record<string, string>>();
    let mdArticlePath = '';
    let mdArticleFm = '';
    let mdCells: { text: string; editing: boolean; collapsed?: boolean }[] = [];
    let origMdCells: string[] = [];
    let mdBodyDirty = false;
    let mdInlineContainer: HTMLElement | null = null;
    let mdOriginalBody: HTMLElement | null = null;

    type PageSnap = {
      copy: Record<string, string>;
      fm: Record<string, Record<string, string>>;
      md: string[];
    };
    const ieHistory = new ChangeHistory<PageSnap>(30);
    let ieApplyingUndo = false;

    let editOn = false;
    let authenticated = false;

    function capturePageSnap(): PageSnap {
      const copy: Record<string, string> = {};
      document.querySelectorAll<HTMLElement>('[data-copy-path]').forEach((el) => {
        const p = el.dataset.copyPath;
        if (p) copy[p] = (el.textContent || '').trim();
      });
      const fm: Record<string, Record<string, string>> = {};
      document.querySelectorAll<HTMLElement>('[data-md-file]').forEach((el) => {
        const f = el.dataset.mdFile;
        const k = el.dataset.mdField;
        if (f && k) {
          fm[f] ||= {};
          fm[f][k] = (el.textContent || '').trim();
        }
      });
      return { copy, fm, md: mdCells.map((c) => c.text) };
    }

    function pushIeHistory(label = 'Edit', coalesceMs = 900) {
      if (ieApplyingUndo || !editOn) return;
      ieHistory.push(capturePageSnap(), label, coalesceMs);
      refreshDirtyUI();
    }

    function applyPageSnap(snap: PageSnap) {
      ieApplyingUndo = true;
      dirtyCopy.clear();
      dirtyFm.clear();
      document.querySelectorAll<HTMLElement>('[data-copy-path]').forEach((el) => {
        const p = el.dataset.copyPath;
        if (!p || !(p in snap.copy)) return;
        const val = snap.copy[p];
        el.textContent = val;
        const isChanged = val !== (origCopy.get(p) ?? val);
        el.classList.toggle('is-unsaved-dirty', isChanged);
        if (isChanged) dirtyCopy.set(p, val);
      });
      document.querySelectorAll<HTMLElement>('[data-md-file]').forEach((el) => {
        const f = el.dataset.mdFile;
        const k = el.dataset.mdField;
        if (!f || !k || !snap.fm[f] || !(k in snap.fm[f])) return;
        const val = snap.fm[f][k];
        el.textContent = val;
        const origVal = origFm.get(f)?.[k] ?? val;
        const isChanged = val !== origVal;
        el.classList.toggle('is-unsaved-dirty', isChanged);
        if (isChanged) {
          const cur = dirtyFm.get(f) || {};
          cur[k] = val;
          dirtyFm.set(f, cur);
        }
      });
      if (mdInlineContainer && origMdCells.length) {
        mdCells = snap.md.map((t, i) => ({ text: t, editing: Boolean(mdCells[i]?.editing), collapsed: Boolean(mdCells[i]?.collapsed) }));
        mdBodyDirty = JSON.stringify(snap.md.map((s) => s.trim())) !== JSON.stringify(origMdCells.map((s) => s.trim()));
        paintInlineMdCells();
      }
      ieApplyingUndo = false;
      refreshDirtyUI();
    }

    function setStatus(msg: string) {
      if (bannerStatusEl) bannerStatusEl.textContent = msg;
    }

    function totalDirty() {
      let fmCount = 0;
      dirtyFm.forEach((fields) => (fmCount += Object.keys(fields).length));
      const mdChanged = mdBodyDirty
        ? Math.max(1, mdCells.filter((c, i) => c.text.trim() !== (origMdCells[i] || '').trim()).length)
        : 0;
      return dirtyCopy.size + fmCount + mdChanged;
    }

    function refreshDirtyUI() {
      const n = totalDirty();
      bannerSaveBtn?.classList.toggle('hidden', n === 0);
      document.getElementById('ie-copy-save')?.classList.toggle('hidden', n === 0);
      ieUnsavedPill?.classList.toggle('hidden', n === 0);
      if (ieUnsavedLabel && n > 0) {
        ieUnsavedLabel.textContent = window.innerWidth < 640 ? `${n} edited` : `${n} unsaved · ± Diff`;
      }
      if (ieBannerUndoBtn) {
        const uCount = ieHistory.undoCount();
        ieBannerUndoBtn.classList.toggle('hidden', uCount === 0);
        const uLbl = document.getElementById('ie-banner-undo-label');
        if (uLbl) uLbl.textContent = uCount > 1 ? `Undo (${uCount})` : 'Undo';
        ieBannerUndoBtn.title = uCount > 1 ? `Undo last edit (${uCount} steps · Ctrl/Cmd+Z)` : 'Undo last edit (Ctrl/Cmd+Z)';
      }
      if (n === 0) setStatus('');
    }

    function guessStudioUrl() {
      const p = window.location.pathname;
      const noteMatch = p.match(/^\/notes\/([^/]+)\/?$/);
      if (noteMatch) return `/studio/?file=${encodeURIComponent(`src/content/notes/${noteMatch[1]}.md`)}`;
      const workMatch = p.match(/^\/work\/([^/]+)\/?$/);
      if (workMatch) return `/studio/?file=${encodeURIComponent(`src/content/projects/${workMatch[1]}.md`)}`;
      const sheetMatch = p.match(/^\/collections\/sheets\/([^/]+)\/?$/);
      if (sheetMatch) return `/studio/?file=${encodeURIComponent(`src/content/sheets/${sheetMatch[1]}.md`)}`;
      if (p.startsWith('/collections/cats')) return '/studio/?view=media';
      return '/studio/';
    }

    function renderMdLite(md: string) {
      return renderStudioMarkdown(md);
    }

    function paintInlineMdCells() {
      if (!mdInlineContainer) return;
      mdInlineContainer.innerHTML = '';

      const topBar = document.createElement('div');
      topBar.className = 'flex items-center justify-between gap-2 mb-2.5 text-xs';
      const allCollapsed = mdCells.length > 0 && mdCells.every((c) => c.collapsed);
      topBar.innerHTML = `<span class="font-mono text-[11px] text-[var(--muted)]">${mdCells.length} Markdown block${mdCells.length === 1 ? '' : 's'}</span>`;
      const foldAllBtn = document.createElement('button');
      foldAllBtn.type = 'button';
      foldAllBtn.className = 'btn btn-ghost min-h-[1.9rem] py-0.5 px-2 text-xs';
      foldAllBtn.textContent = allCollapsed ? '⊞ Expand All Blocks' : '⊟ Collapse All Blocks';
      foldAllBtn.addEventListener('click', () => {
        mdCells.forEach((c) => { c.collapsed = !allCollapsed; });
        paintInlineMdCells();
      });
      topBar.append(foldAllBtn);

      const ICONS = {
        edit: '<svg class="h-3.5 w-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 1 1 3 3L7 19l-4 1 1-4 12.5-12.5z"/></svg>',
        done: '<svg class="h-3.5 w-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>',
        ai: '<svg class="h-3.5 w-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l1.9 5.3L19 10l-5.1 1.7L12 17l-1.9-5.3L5 10l5.1-1.7L12 3z"/></svg>',
        plus: '<svg class="h-3.5 w-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>',
        trash: '<svg class="h-3.5 w-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/></svg>',
        foldOpen: '<svg class="h-3.5 w-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>',
        foldClosed: '<svg class="h-3.5 w-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"/></svg>',
      };

      const list = document.createElement('div');
      list.className = 'space-y-3';
      mdCells.forEach((cell, idx) => {
        const isCollapsed = Boolean(cell.collapsed);
        const blockIsDirty = cell.text.trim() !== (origMdCells[idx] || '').trim();
        const firstLine = (cell.text || '').split('\n').find((l) => l.trim())?.trim().replace(/^#+\s*/, '') || 'Empty block';
        const card = document.createElement('div');
        card.className =
          'card overflow-hidden ' +
          (blockIsDirty ? 'is-unsaved-dirty ' : '') +
          (cell.editing && !isCollapsed ? 'border-[var(--accent)] ring-1 ring-[var(--accent)]/35' : 'border-dashed border-[var(--accent-soft)]');
        const head = document.createElement('div');
        head.className =
          'flex items-center justify-between gap-2 px-2.5 py-1 sm:px-3 sm:py-1.5 bg-[var(--surface)] text-[11px] font-mono text-[var(--muted)] ' +
          (isCollapsed ? 'cursor-pointer hover:bg-[var(--surface-elevated)]' : 'border-b border-[var(--line)]');

        // Left: Clean block identity + unified ● Edited indicator when modified!
        const editedBadge = blockIsDirty
          ? ' <span class="inline-flex items-center rounded-full bg-[var(--accent-tint)] border border-[var(--accent-soft)] px-1.5 py-0.5 text-[9.5px] font-sans font-semibold text-[var(--accent)] ml-1">● Edited</span>'
          : '';
        const lblSpan = document.createElement('span');
        lblSpan.className = 'truncate min-w-0 flex-1';
        lblSpan.innerHTML = `<span class="text-[var(--accent)] font-semibold">#${idx + 1}</span>${editedBadge} · <span class="font-sans ${isCollapsed ? 'text-[var(--ink)] font-medium' : 'text-[var(--muted)]'}">${firstLine.slice(0, 56).replace(/</g, '&lt;')}</span>`;
        if (isCollapsed) {
          head.addEventListener('click', () => {
            cell.collapsed = false;
            paintInlineMdCells();
          });
        }

        // Right: ALL block actions right-aligned as crisp SVG icons (40px Phone / 28px PC), ending with Collapse/Expand
        const ctrls = document.createElement('div');
        ctrls.className = 'flex items-center gap-1 sm:gap-0.5 shrink-0';
        const mk = (svg: string, title: string, fn: () => void, extra = '') => {
          const b = document.createElement('button');
          b.type = 'button';
          b.innerHTML = svg;
          b.title = title;
          b.setAttribute('aria-label', title);
          b.className = `h-8 w-8 sm:h-7 sm:w-7 rounded-lg sm:rounded-md grid place-items-center text-[var(--muted)] hover:bg-[var(--card)] hover:text-[var(--ink)] cursor-pointer transition-colors ${extra}`;
          b.addEventListener('click', (e) => { e.stopPropagation(); fn(); });
          return b;
        };
        ctrls.append(
          mk(cell.editing && !isCollapsed ? ICONS.done : ICONS.edit, cell.editing && !isCollapsed ? 'Render block' : 'Edit block', () => {
            if (cell.collapsed) { cell.collapsed = false; cell.editing = true; }
            else cell.editing = !cell.editing;
            paintInlineMdCells();
          }, cell.editing && !isCollapsed ? 'text-[var(--accent)]' : ''),
          ...(!cell.editing || isCollapsed
            ? [
                mk(ICONS.ai, 'Open in-block Voice & AI diff tools for this block', () => {
                  cell.collapsed = false;
                  cell.editing = true;
                  paintInlineMdCells();
                  if (window.innerWidth < 768) {
                    setTimeout(() => {
                      const nextTa = mdInlineContainer?.querySelectorAll('textarea')[idx] as HTMLTextAreaElement | undefined;
                      if (nextTa) openMobileKbAiTray(nextTa);
                    }, 30);
                  }
                }, 'hidden sm:grid hover:text-[var(--accent)]'),
              ]
            : []),
          mk(ICONS.plus, 'Add block below', () => { mdCells.splice(idx + 1, 0, { text: '', editing: true, collapsed: false }); mdBodyDirty = true; refreshDirtyUI(); paintInlineMdCells(); }),
          mk(ICONS.trash, 'Delete block', () => { if (mdCells.length > 1) { mdCells.splice(idx, 1); mdBodyDirty = true; refreshDirtyUI(); paintInlineMdCells(); } }, 'hover:text-red-500'),
          mk(isCollapsed ? ICONS.foldClosed : ICONS.foldOpen, isCollapsed ? 'Expand block' : 'Collapse block', () => {
            cell.collapsed = !cell.collapsed;
            paintInlineMdCells();
          }, 'ml-0.5 text-[var(--ink)] border-l border-[var(--line)] pl-1 rounded-l-none')
        );
        head.append(lblSpan, ctrls);
        card.append(head);

        if (isCollapsed) {
          list.append(card);
          return;
        }

        if (cell.editing) {
          const ta = document.createElement('textarea');
          ta.value = cell.text;
          ta.rows = Math.max(4, Math.min(18, cell.text.split('\n').length + 1));
          ta.className = 'w-full font-mono text-base sm:text-sm p-4 bg-[var(--card)] text-[var(--ink)] focus:outline-none resize-y';
          ta.addEventListener('input', () => {
            cell.text = ta.value;
            mdBodyDirty = true;
            refreshDirtyUI();
          });
          ta.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' && e.shiftKey) {
              e.preventDefault();
              cell.editing = false;
              paintInlineMdCells();
            }
          });

          // Desktop inline toolbar; on Phone (< 768px) the unified Keyboard Accessory Bar owns all editing tools!
          const aiBar = document.createElement('div');
          aiBar.className = 'hidden sm:flex studio-cell-qbar flex-wrap items-center gap-1.5 px-3 py-1.5 border-b border-[var(--line)] bg-[var(--bg)] text-xs sm:text-[11px]';
          const micBtn = document.createElement('button');
          micBtn.type = 'button';
          micBtn.textContent = '🎤 Speak';
          micBtn.title = 'Tap: quick voice · Hold 0.5s: continuous voice recording';
          micBtn.className = 'min-h-[2.6rem] sm:min-h-[1.65rem] px-3 sm:px-2.5 py-1 sm:py-0.5 rounded-full border border-[var(--line-strong)] bg-[var(--card)] text-[var(--ink)] hover:border-[var(--accent)] font-medium cursor-pointer transition-colors';
          const ieVoiceCtrl = attachVoiceController({
            micBtn,
            input: ta,
            storageKey: 'floating_agent_voice_lang',
            onStatus: (m) => setStatus(m),
            onTranscriptUpdate: () => {
              cell.text = ta.value;
              mdBodyDirty = true;
              pushIeHistory(`Voice Block #${idx + 1}`, 900);
            },
          });
          aiBar.append(micBtn);

          const getSel = () => {
            const s = ta.selectionStart ?? 0;
            const e = ta.selectionEnd ?? 0;
            if (e > s && ta.value.slice(s, e).trim()) return { start: s, end: e, text: ta.value.slice(s, e) };
            return null;
          };
          const applyReplace = (nextTxt: string, label: string, sel: ReturnType<typeof getSel>) => {
            if (sel) cell.text = cell.text.slice(0, sel.start) + nextTxt + cell.text.slice(sel.end);
            else cell.text = nextTxt;
            ta.value = cell.text;
            mdBodyDirty = true;
            pushIeHistory(`${label} #${idx + 1}`, 0);
            paintInlineMdCells();
            setStatus(`✓ Replaced with ${label}`);
          };
          const applyAppend = (nextTxt: string, label: string, sel: ReturnType<typeof getSel>) => {
            if (sel) cell.text = cell.text.slice(0, sel.end) + '\n\n' + nextTxt + cell.text.slice(sel.end);
            else cell.text = cell.text.trim() ? `${cell.text.trim()}\n\n${nextTxt}` : nextTxt;
            ta.value = cell.text;
            mdBodyDirty = true;
            pushIeHistory(`Append ${label} #${idx + 1}`, 0);
            paintInlineMdCells();
            setStatus(`✓ Appended ${label}`);
          };
          const applyNewCell = (nextTxt: string, label: string) => {
            mdCells.splice(idx + 1, 0, { text: nextTxt, editing: false, collapsed: false });
            mdBodyDirty = true;
            pushIeHistory(`New Block ${label}`, 0);
            paintInlineMdCells();
            setStatus(`✓ Inserted ${label} as new block`);
          };
          const runCellAction = (act: CellAiAction, label: string, instruction = '') => {
            const sel = getSel();
            runInlineCellDiff({
              hostEl: card,
              action: act,
              actionLabel: label,
              beforeText: cell.text,
              currentPath: mdArticlePath,
              currentContent: mdCells.map((c) => c.text).join('\n\n'),
              selectedText: sel?.text || '',
              instruction,
              onReplace: (t) => applyReplace(t, label, sel),
              onAppend: (t) => applyAppend(t, label, sel),
              onInsertCellBelow: (t) => applyNewCell(t, label),
            });
          };
          const openCellBtw = () => {
            const sel = getSel();
            openBtwPanel({
              label: `Block #${idx + 1}`,
              currentPath: mdArticlePath,
              currentContent: mdCells.map((c) => c.text).join('\n\n'),
              selectedCell: cell.text,
              selectedText: sel?.text || '',
              onReplace: (t) => applyReplace(t, '/btw', sel),
              onAppend: (t) => applyAppend(t, '/btw', sel),
              onInsertCellBelow: (t) => applyNewCell(t, '/btw'),
              onStatus: (m) => setStatus(m),
            });
          };
          const readFileAsDataUrlLocal = (file: File): Promise<string> =>
            new Promise((resolve, reject) => {
              const r = new FileReader();
              r.onload = () => resolve(String(r.result || ''));
              r.onerror = () => reject(new Error('Could not read image'));
              r.readAsDataURL(file);
            });
          const uploadInlineImage = async (file: File): Promise<string> => {
            const dataUrl = await readFileAsDataUrlLocal(file);
            const folder = mdArticlePath.includes('/cats/') ? 'cats' : mdArticlePath.includes('/sheets/') ? 'sheets' : 'uploads';
            const r = await fetch('/api/edit/upload', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ folder, filename: file.name || 'image.png', dataUrl }),
            });
            const d = await r.json().catch(() => ({}));
            if (!r.ok || !d?.url) throw new Error(d?.error || 'Upload failed');
            return String(d.url);
          };
          const triggerInlinePhotoUpload = () => {
            const picker = document.createElement('input');
            picker.type = 'file';
            picker.accept = 'image/*';
            picker.multiple = true;
            picker.addEventListener('change', async () => {
              const files = Array.from(picker.files || []);
              if (!files.length) return;
              try {
                const lines: string[] = [];
                for (let i = 0; i < files.length; i++) {
                  setStatus(`Uploading photo ${i + 1} / ${files.length}…`);
                  const url = await uploadInlineImage(files[i]);
                  const alt = (files[i].name || 'photo').replace(/\.[^.]+$/, '').replace(/[-_]+/g, ' ');
                  lines.push(`![${alt}](${url})`);
                }
                applyAppend(lines.join('\n\n'), `${files.length} photo${files.length === 1 ? '' : 's'}`, getSel());
              } catch (err: any) {
                setStatus(err?.message || 'Photo upload failed');
              }
            });
            picker.click();
          };
          const openCellImage = () => {
            const sel = getSel();
            openImageWriteModal({
              currentPath: mdArticlePath,
              currentContent: mdCells.map((c) => c.text).join('\n\n'),
              onUploadFile: uploadInlineImage,
              onAppend: (md) => applyAppend(md, 'Image AI', sel),
              onInsertCellBelow: (md) => applyNewCell(md, 'Image AI'),
              onReplace: (md) => applyReplace(md, 'Image AI', sel),
              onStatus: (m) => setStatus(m),
            });
          };

          const pillCls = 'min-h-[2.6rem] sm:min-h-[1.65rem] px-3 sm:px-2.5 py-1 sm:py-0.5 rounded-full border border-[var(--line-strong)] bg-[var(--card)] text-[var(--ink)] hover:border-[var(--accent)] font-medium cursor-pointer transition-colors';
          const fixBtn = document.createElement('button');
          fixBtn.type = 'button';
          fixBtn.textContent = '✓ Fix';
          fixBtn.className = 'min-h-[2.6rem] sm:min-h-[1.65rem] px-3 sm:px-2.5 py-1 sm:py-0.5 rounded-full border border-[var(--accent-soft)] bg-[var(--accent-tint)]/75 text-[var(--ink)] hover:border-[var(--accent)] font-medium cursor-pointer transition-colors';
          fixBtn.addEventListener('click', () => runCellAction('fix_typos', '✓ Fix Typos'));

          const btwBtn = document.createElement('button');
          btwBtn.type = 'button';
          btwBtn.textContent = '💬 BTW';
          btwBtn.className = pillCls;
          btwBtn.addEventListener('click', openCellBtw);

          const photoBtn = document.createElement('button');
          photoBtn.type = 'button';
          photoBtn.textContent = '📷 + Photo';
          photoBtn.title = 'Upload photo(s) directly into this block';
          photoBtn.className = pillCls;
          photoBtn.addEventListener('click', triggerInlinePhotoUpload);

          const imgBtn = document.createElement('button');
          imgBtn.type = 'button';
          imgBtn.textContent = '📷 Image AI';
          imgBtn.className = pillCls;
          imgBtn.addEventListener('click', openCellImage);

          const moreBtn = document.createElement('button');
          moreBtn.type = 'button';
          moreBtn.textContent = '✦ AI…';
          moreBtn.className = 'min-h-[2.6rem] sm:min-h-[1.65rem] px-3 sm:px-2.5 py-1 sm:py-0.5 rounded-full border border-[var(--line-strong)] bg-[var(--card)] text-[var(--accent)] hover:border-[var(--accent)] font-semibold cursor-pointer transition-colors';
          moreBtn.addEventListener('click', () => {
            const sel = getSel();
            openWritingSheetModal({
              title: `Block #${idx + 1} Writing Assistant`,
              selectionLabel: sel ? `✂ Selection (${sel.text.length} chars)` : undefined,
              onAction: (act, lbl, inst) => runCellAction(act, lbl, inst),
              onOpenBtw: openCellBtw,
              onOpenImage: openCellImage,
              onSpeakHere: () => {
                ta.focus();
                if (ieVoiceCtrl.isListening()) ieVoiceCtrl.stop();
                else ieVoiceCtrl.start(false);
              },
            });
          });

          aiBar.append(fixBtn, btwBtn, photoBtn, imgBtn, moreBtn);

          registerMobileKeyboardTarget(ta, {
            onFix: () => runCellAction('fix_typos', '✓ Fix Typos'),
            onBtw: openCellBtw,
            onImage: openCellImage,
            onInsertMedia: triggerInlinePhotoUpload,
            onRunAiAction: (act, lbl, inst) => runCellAction(act, lbl, inst),
            onUndo: () => {
              const prev = ieHistory.undo();
              if (prev) {
                applyPageSnap(prev.state);
                setStatus(`↩ Undid (${prev.label})`);
              }
            },
            onSave: () => {
              saveAndPublishAll();
            },
            onVoiceToggle: () => {
              if (ieVoiceCtrl.isListening()) ieVoiceCtrl.stop();
              else ieVoiceCtrl.start(false);
            },
            onInsertSnippet: (snip) => {
              const pos = ta.selectionStart ?? ta.value.length;
              const prefix = ta.value && !ta.value.slice(0, pos).endsWith('\n') && snip.startsWith('#') ? '\n' : '';
              ta.value = ta.value.slice(0, pos) + prefix + snip + ta.value.slice(pos);
              cell.text = ta.value;
              mdBodyDirty = true;
              pushIeHistory(`Format #${idx + 1}`, 400);
              const nextCaret = pos + prefix.length + snip.length;
              ta.setSelectionRange(nextCaret, nextCaret);
            },
          });

          card.append(aiBar, ta);
          setTimeout(() => ta.focus(), 10);
        } else {
          const body = document.createElement('div');
          body.className = 'prose-editorial max-w-none p-4 text-sm text-[var(--text)] cursor-text hover:bg-[var(--surface)]/40';
          body.innerHTML = renderMdLite(cell.text);
          body.addEventListener('click', () => { cell.editing = true; paintInlineMdCells(); });
          card.append(body);
        }
        list.append(card);
      });

      const addBtn = document.createElement('button');
      addBtn.type = 'button';
      addBtn.textContent = '+ Add Markdown Block';
      addBtn.className = 'mt-3 btn btn-secondary min-h-[2.1rem] py-1 px-3 text-xs';
      addBtn.addEventListener('click', () => {
        mdCells.push({ text: '', editing: true, collapsed: false });
        mdBodyDirty = true;
        refreshDirtyUI();
        paintInlineMdCells();
      });

      mdInlineContainer.append(topBar, list, addBtn);
    }

    async function mountArticleBodyEditor(initialIdx?: number) {
      const article = document.querySelector<HTMLElement>('[data-notion-md-file]');
      const bodyEl = document.querySelector<HTMLElement>('[data-notion-md-body]');
      if (!article || !bodyEl) return;
      mdArticlePath = article.dataset.notionMdFile || '';
      mdOriginalBody = bodyEl;
      if (!mdArticlePath) return;

      const res = await fetch(`/api/edit/file?path=${encodeURIComponent(mdArticlePath)}`);
      if (!res.ok) return;
      const raw: string = (await res.json()).content || '';
      const end = raw.startsWith('---') ? raw.indexOf('\n---', 3) : -1;
      mdArticleFm = end !== -1 ? raw.slice(3, end).trim() : '';
      const body = end !== -1 ? raw.slice(end + 4).trim() : raw.trim();
      const parts = splitBodyIntoCells(body);
      const listParts = parts.length ? parts : [''];
      const autoIdx =
        typeof initialIdx === 'number' && initialIdx >= 0 && initialIdx < listParts.length
          ? initialIdx
          : window.innerWidth < 768 && listParts.length === 1
            ? 0
            : -1;
      mdCells = listParts.map((text, i) => ({ text, editing: i === autoIdx }));
      origMdCells = mdCells.map((c) => c.text);

      if (!mdInlineContainer) {
        mdInlineContainer = document.createElement('div');
        mdInlineContainer.className = 'mt-8';
        bodyEl.insertAdjacentElement('afterend', mdInlineContainer);
      }
      bodyEl.classList.add('hidden');
      mdInlineContainer.classList.remove('hidden');
      paintInlineMdCells();
    }

    function unmountArticleBodyEditor() {
      mdOriginalBody?.classList.remove('hidden');
      mdInlineContainer?.classList.add('hidden');
    }

    // Intercept anchor clicks inside editable elements when Notion Edit Mode is active
    document.addEventListener(
      'click',
      (e) => {
        if (!editOn) return;
        const target = e.target as HTMLElement | null;
        if (!target) return;
        if (target.closest('#inline-edit-banner, #floating-agent-root, header.site-header')) return;
        const editable = target.closest('[data-copy-path], [data-md-file]');
        if (editable && editable.closest('a')) {
          e.preventDefault();
          e.stopPropagation();
        }
      },
      true
    );

    async function applyEditMode(on: boolean) {
      const copyEls = Array.from(document.querySelectorAll<HTMLElement>('[data-copy-path]'));
      const fmEls = Array.from(document.querySelectorAll<HTMLElement>('[data-md-file]'));
      const hasMdArticle = Boolean(document.querySelector('[data-notion-md-file]'));

      if (on && !copyEls.length && !fmEls.length && !hasMdArticle) {
        window.location.href = guessStudioUrl();
        return;
      }

      editOn = on;
      document.body.classList.toggle('notion-edit-on', on);
      banner?.classList.toggle('hidden', !on);

      if (headerEditBtn) {
        headerEditBtn.setAttribute('aria-pressed', String(on));
        headerEditBtn.title = on ? 'Exit Notion inline edit mode (Esc)' : 'Toggle Notion inline page edit mode (Ctrl+Shift+E)';
        headerEditBtn.classList.toggle('border-[var(--accent)]', on);
        headerEditBtn.classList.toggle('text-[var(--accent)]', on);
        headerEditBtn.classList.toggle('bg-[var(--accent-tint)]', on);
      }

      if (mobileEditBtn) {
        mobileEditBtn.textContent = on ? '✎ Exit Edit' : '✎ Edit Page';
        mobileEditBtn.setAttribute('aria-pressed', String(on));
      }

      if (on) {
        mobileNav?.classList.add('hidden');
        mobileMenuToggle?.setAttribute('aria-expanded', 'false');
        if (window.innerWidth >= 640 && localStorage.getItem(EDIT_GUIDE_KEY) !== '1') {
          guideCard?.classList.remove('hidden');
        }
      } else {
        guideCard?.classList.add('hidden');
      }

      const allEditable = [...copyEls, ...fmEls];
      allEditable.forEach((el) => {
        el.contentEditable = on ? 'true' : 'false';
        if (!on) el.classList.remove('is-unsaved-dirty');
      });

      if (on) {
        origCopy.clear();
        origFm.clear();
        copyEls.forEach((el) => {
          const p = el.dataset.copyPath;
          if (p) origCopy.set(p, (el.textContent || '').trim());
        });
        fmEls.forEach((el) => {
          const f = el.dataset.mdFile;
          const k = el.dataset.mdField;
          if (f && k) {
            const cur = origFm.get(f) || {};
            cur[k] = (el.textContent || '').trim();
            origFm.set(f, cur);
          }
        });
      }

      if (on && hasMdArticle) {
        await mountArticleBodyEditor();
      } else {
        unmountArticleBodyEditor();
      }

      if (on) {
        ieHistory.reset(capturePageSnap(), 'Start Edit');
        refreshDirtyUI();
      }

      if (blockCountEl) {
        blockCountEl.textContent = String(allEditable.length + (on && hasMdArticle ? mdCells.length : 0));
      }
      if (!on) hideCopyAiBar();
    }

    // Floating Voice + AI Cleanup Bar for Focused contentEditable Page Copy & Frontmatter
    const copyAiBar = document.getElementById('ie-copy-ai-bar');
    const copyMicBtn = document.getElementById('ie-copy-mic') as HTMLButtonElement | null;
    const copyRetryBtn = document.getElementById('ie-copy-retry') as HTMLButtonElement | null;
    const copyUndoBtn = document.getElementById('ie-copy-undo') as HTMLButtonElement | null;
    const copyAiMsg = document.getElementById('ie-copy-ai-msg');
    const copyAiBtns = document.querySelectorAll<HTMLButtonElement>('[data-ie-copy-ai]');
    let activeCopyEl: HTMLElement | null = null;
    let activeCopyPrev: string | null = null;
    let copyLastFailedAct: CellAiAction | null = null;

    const voiceBridgeInput = document.createElement('textarea');
    const copyVoiceCtrl = attachVoiceController({
      micBtn: copyMicBtn,
      input: voiceBridgeInput,
      storageKey: 'floating_agent_voice_lang',
      onStatus: (m) => { if (copyAiMsg) copyAiMsg.textContent = m; },
      onTranscriptUpdate: () => {
        if (!activeCopyEl) return;
        activeCopyEl.textContent = voiceBridgeInput.value;
        activeCopyEl.dispatchEvent(new Event('input', { bubbles: true }));
      },
    });

    function showCopyAiBar(el: HTMLElement) {
      if (!editOn || !copyAiBar) return;
      activeCopyEl = el;
      activeCopyPrev = null;
      copyLastFailedAct = null;
      voiceBridgeInput.value = (el.textContent || '').trim();
      copyUndoBtn?.classList.add('hidden');
      copyRetryBtn?.classList.add('hidden');
      if (copyAiMsg) copyAiMsg.textContent = '';
      copyAiBar.classList.remove('hidden');
      copyAiBar.classList.add('flex');
    }

    function cleanupCopyDiffHosts() {
      document.querySelectorAll('.ie-copy-diff-host').forEach((n) => n.remove());
    }

    function mountCopyDiffHost(el: HTMLElement): HTMLElement {
      cleanupCopyDiffHosts();
      const host = document.createElement('div');
      host.className = 'ie-copy-diff-host my-2.5 no-print';
      const anchor = el.closest('p, h1, h2, h3, h4, li, div, blockquote') || el;
      anchor.insertAdjacentElement('afterend', host);
      return host;
    }

    function hideCopyAiBar() {
      if (copyVoiceCtrl.isListening()) copyVoiceCtrl.stop();
      cleanupCopyDiffHosts();
      activeCopyEl = null;
      activeCopyPrev = null;
      copyLastFailedAct = null;
      copyAiBar?.classList.add('hidden');
      copyAiBar?.classList.remove('flex');
    }

    function runCopyAiAction(act: CellAiAction, label?: string, instruction = '') {
      if (!activeCopyEl) return;
      if (copyVoiceCtrl.isListening()) copyVoiceCtrl.stop();
      const el = activeCopyEl;
      const before = (el.textContent || '').trim();
      if (!before && act !== 'draft' && act !== 'chat' && act !== 'continue') return;
      const opt = CELL_AI_OPTIONS.find((o) => o.action === act);
      const niceLabel = label || (opt ? `${opt.icon} ${opt.label}` : act);
      const host = mountCopyDiffHost(el);
      copyRetryBtn?.classList.add('hidden');
      if (copyAiMsg) copyAiMsg.textContent = 'Review below ↓';

      runInlineCellDiff({
        hostEl: host,
        action: act,
        actionLabel: niceLabel,
        beforeText: before,
        currentPath: mdArticlePath || window.location.pathname,
        currentContent: before,
        instruction,
        onReplace: (nextTxt) => {
          activeCopyPrev = before;
          el.textContent = nextTxt;
          voiceBridgeInput.value = nextTxt;
          el.dispatchEvent(new Event('input', { bubbles: true }));
          copyUndoBtn?.classList.remove('hidden');
          if (copyAiMsg) copyAiMsg.textContent = '✓ Replaced';
        },
        onAppend: (nextTxt) => {
          activeCopyPrev = before;
          const sep = before.includes('\n') || nextTxt.includes('\n') ? '\n\n' : ' ';
          const combined = before ? `${before}${sep}${nextTxt}` : nextTxt;
          el.textContent = combined;
          voiceBridgeInput.value = combined;
          el.dispatchEvent(new Event('input', { bubbles: true }));
          copyUndoBtn?.classList.remove('hidden');
          if (copyAiMsg) copyAiMsg.textContent = '✓ Appended';
        },
        onClose: () => {
          host.remove();
        },
      });
    }

    copyAiBtns.forEach((btn) => {
      btn.addEventListener('pointerdown', (e) => e.preventDefault());
      btn.addEventListener('mousedown', (e) => e.preventDefault());
      btn.addEventListener('click', () => runCopyAiAction((btn.dataset.ieCopyAi || 'fix_typos') as CellAiAction));
    });
    const copyMoreAiBtn = document.getElementById('ie-copy-more-ai');
    copyMoreAiBtn?.addEventListener('pointerdown', (e) => e.preventDefault());
    copyMoreAiBtn?.addEventListener('mousedown', (e) => e.preventDefault());
    copyMoreAiBtn?.addEventListener('click', () => {
      if (!activeCopyEl) return;
      const el = activeCopyEl;
      const lbl = el.dataset.copyPath || el.dataset.mdField || 'Page Copy';
      openWritingSheetModal({
        title: lbl,
        isEmpty: !(el.textContent || '').trim(),
        onAction: (act, actionLabel, inst) => runCopyAiAction(act, actionLabel, inst),
        onOpenBtw: () => {
          document.getElementById('ie-copy-btw')?.click();
        },
        onOpenImage: () => {
          document.getElementById('ie-copy-image')?.click();
        },
        onSpeakHere: () => {
          el.focus();
          if (copyVoiceCtrl.isListening()) copyVoiceCtrl.stop();
          else copyVoiceCtrl.start(false);
        },
      });
    });
    const copyImageBtn = document.getElementById('ie-copy-image');
    copyImageBtn?.addEventListener('pointerdown', (e) => e.preventDefault());
    copyImageBtn?.addEventListener('mousedown', (e) => e.preventDefault());
    copyImageBtn?.addEventListener('click', () => {
      if (!activeCopyEl) return;
      const el = activeCopyEl;
      const uploadCopyImage = async (file: File): Promise<string> => {
        const dataUrl = await new Promise<string>((resolve, reject) => {
          const r = new FileReader();
          r.onload = () => resolve(String(r.result || ''));
          r.onerror = () => reject(new Error('Could not read image'));
          r.readAsDataURL(file);
        });
        const folder = mdArticlePath.includes('/cats/') ? 'cats' : mdArticlePath.includes('/sheets/') ? 'sheets' : 'uploads';
        const r = await fetch('/api/edit/upload', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ folder, filename: file.name || 'image.png', dataUrl }),
        });
        const d = await r.json().catch(() => ({}));
        if (!r.ok || !d?.url) throw new Error(d?.error || 'Upload failed');
        return String(d.url);
      };
      openImageWriteModal({
        currentPath: mdArticlePath || window.location.pathname,
        currentContent: (el.textContent || '').trim(),
        onUploadFile: uploadCopyImage,
        onReplace: (md) => {
          activeCopyPrev = (el.textContent || '').trim();
          el.textContent = md;
          voiceBridgeInput.value = md;
          el.dispatchEvent(new Event('input', { bubbles: true }));
          copyUndoBtn?.classList.remove('hidden');
          if (copyAiMsg) copyAiMsg.textContent = '✓ Replaced from Image';
        },
        onAppend: (md) => {
          const cur = (el.textContent || '').trim();
          activeCopyPrev = cur;
          const next = cur ? `${cur}\n\n${md}` : md;
          el.textContent = next;
          voiceBridgeInput.value = next;
          el.dispatchEvent(new Event('input', { bubbles: true }));
          copyUndoBtn?.classList.remove('hidden');
          if (copyAiMsg) copyAiMsg.textContent = '✓ Appended from Image';
        },
        onStatus: (m) => { if (copyAiMsg) copyAiMsg.textContent = m; },
      });
    });
    document.getElementById('ie-copy-kb-dismiss')?.addEventListener('click', () => {
      activeCopyEl?.blur();
      hideCopyAiBar();
    });
    const copySaveBtn = document.getElementById('ie-copy-save');
    copySaveBtn?.addEventListener('pointerdown', (e) => e.preventDefault());
    copySaveBtn?.addEventListener('mousedown', (e) => e.preventDefault());
    copySaveBtn?.addEventListener('click', () => saveAndPublishAll());

    // Owner-only double-tap shortcut: double-tap any editable block or article body to start editing immediately!
    document.addEventListener('dblclick', (e) => {
      if (!authenticated || editOn) return;
      const target = e.target as HTMLElement | null;
      if (!target || target.closest('a, button, input, textarea, #floating-agent-root, header.site-header')) return;
      const directEl = target.closest<HTMLElement>('[data-copy-path], [data-md-file]');
      const mdBody = target.closest<HTMLElement>('[data-notion-md-body]');
      if (!directEl && !mdBody) return;
      e.preventDefault();
      applyEditMode(true).then(() => {
        if (directEl) {
          directEl.focus();
        } else if (mdBody && mdCells.length) {
          mdCells[0].editing = true;
          paintInlineMdCells();
        }
      });
    });
    copyRetryBtn?.addEventListener('click', () => {
      if (copyLastFailedAct) runCopyAiAction(copyLastFailedAct);
    });
    document.getElementById('ie-copy-btw')?.addEventListener('click', () => {
      if (!activeCopyEl) return;
      const el = activeCopyEl;
      const label = el.dataset.copyPath || el.dataset.mdField || 'Page Copy';
      openBtwPanel({
        label,
        currentPath: mdArticlePath || window.location.pathname,
        currentContent: (el.textContent || '').trim(),
        selectedCell: (el.textContent || '').trim(),
        onReplace: (txt) => {
          el.textContent = txt;
          voiceBridgeInput.value = txt;
          el.dispatchEvent(new Event('input', { bubbles: true }));
        },
        onAppend: (txt) => {
          const cur = (el.textContent || '').trim();
          const next = cur ? `${cur} ${txt}` : txt;
          el.textContent = next;
          voiceBridgeInput.value = next;
          el.dispatchEvent(new Event('input', { bubbles: true }));
        },
        onStatus: (m) => { if (copyAiMsg) copyAiMsg.textContent = m; },
      });
    });

    copyUndoBtn?.addEventListener('click', () => {
      if (activeCopyEl && activeCopyPrev !== null) {
        activeCopyEl.textContent = activeCopyPrev;
        voiceBridgeInput.value = activeCopyPrev;
        activeCopyEl.dispatchEvent(new Event('input', { bubbles: true }));
        activeCopyPrev = null;
        copyUndoBtn.classList.add('hidden');
        if (copyAiMsg) copyAiMsg.textContent = 'Restored';
      }
    });

    // Unified Banner Undo & Unsaved Changes Diff Review Modal (identical logic to Studio!)
    ieBannerUndoBtn?.addEventListener('click', () => {
      const prev = ieHistory.undo();
      if (prev) {
        applyPageSnap(prev.state);
        setStatus(`↩ Undid (${prev.label})`);
      }
    });

    ieUnsavedPill?.addEventListener('click', () => {
      const items: ReviewDiffItem[] = [];
      dirtyCopy.forEach((after, p) => {
        const before = origCopy.get(p) ?? '';
        items.push({
          label: `Page Copy · ${p}`,
          before,
          after,
          onRevert: () => {
            const el = document.querySelector<HTMLElement>(`[data-copy-path="${p}"]`);
            if (el) {
              el.textContent = before;
              el.classList.remove('is-unsaved-dirty');
            }
            dirtyCopy.delete(p);
            pushIeHistory(`Revert ${p}`, 0);
          },
        });
      });
      dirtyFm.forEach((fields, f) => {
        Object.entries(fields).forEach(([k, after]) => {
          const before = origFm.get(f)?.[k] ?? '';
          items.push({
            label: `${f} · ${k}`,
            before,
            after,
            onRevert: () => {
              const el = document.querySelector<HTMLElement>(`[data-md-file="${f}"][data-md-field="${k}"]`);
              if (el) {
                el.textContent = before;
                el.classList.remove('is-unsaved-dirty');
              }
              const cur = dirtyFm.get(f);
              if (cur) {
                delete cur[k];
                if (!Object.keys(cur).length) dirtyFm.delete(f);
              }
              pushIeHistory(`Revert ${k}`, 0);
            },
          });
        });
      });
      if (mdBodyDirty) {
        const maxLen = Math.max(origMdCells.length, mdCells.length);
        for (let i = 0; i < maxLen; i++) {
          const before = (origMdCells[i] || '').trim();
          const after = (mdCells[i]?.text || '').trim();
          if (before !== after) {
            const idxCopy = i;
            items.push({
              label: `Markdown Block #${i + 1}`,
              before,
              after,
              onRevert: () => {
                if (idxCopy < origMdCells.length && mdCells[idxCopy]) {
                  mdCells[idxCopy].text = origMdCells[idxCopy];
                }
                mdBodyDirty = JSON.stringify(mdCells.map((c) => c.text.trim())) !== JSON.stringify(origMdCells.map((s) => s.trim()));
                paintInlineMdCells();
                pushIeHistory(`Revert Block #${idxCopy + 1}`, 0);
              },
            });
          }
        }
      }
      openChangesReviewModal({
        title: document.title.split('|')[0].trim() || 'Inline Page Edits',
        subtitle: window.location.pathname,
        items,
        onDiscardAll: () => {
          const baseCopy: Record<string, string> = {};
          origCopy.forEach((v, k) => (baseCopy[k] = v));
          const baseFm: Record<string, Record<string, string>> = {};
          origFm.forEach((v, k) => (baseFm[k] = { ...v }));
          applyPageSnap({ copy: baseCopy, fm: baseFm, md: [...origMdCells] });
          pushIeHistory('Revert All', 0);
          setStatus('Reverted all unsaved edits');
        },
      });
    });

    // Attach input & focus listeners once
    document.querySelectorAll<HTMLElement>('[data-copy-path]').forEach((el) => {
      el.addEventListener('focus', () => showCopyAiBar(el));
      el.addEventListener('input', () => {
        const p = el.dataset.copyPath;
        if (!p) return;
        const val = (el.textContent || '').trim();
        voiceBridgeInput.value = val;
        const changed = val !== (origCopy.get(p) ?? val);
        el.classList.toggle('is-unsaved-dirty', changed);
        if (changed) dirtyCopy.set(p, val);
        else dirtyCopy.delete(p);
        pushIeHistory(`Edit ${p}`, 900);
      });
    });

    document.querySelectorAll<HTMLElement>('[data-md-file]').forEach((el) => {
      el.addEventListener('focus', () => showCopyAiBar(el));
      el.addEventListener('input', () => {
        const f = el.dataset.mdFile;
        const k = el.dataset.mdField;
        if (!f || !k) return;
        const val = (el.textContent || '').trim();
        voiceBridgeInput.value = val;
        const changed = val !== (origFm.get(f)?.[k] ?? val);
        el.classList.toggle('is-unsaved-dirty', changed);
        if (changed) {
          const cur = dirtyFm.get(f) || {};
          cur[k] = val;
          dirtyFm.set(f, cur);
        } else {
          const cur = dirtyFm.get(f);
          if (cur) {
            delete cur[k];
            if (!Object.keys(cur).length) dirtyFm.delete(f);
          }
        }
        pushIeHistory(`Edit ${k}`, 900);
      });
    });

    async function saveAndPublishAll() {
      if (totalDirty() === 0) return;
      setStatus('Saving edits…');

      if (dirtyCopy.size > 0) {
        const updates = Array.from(dirtyCopy.entries()).map(([path, value]) => ({ path, value }));
        const r = await fetch('/api/edit/site-copy-batch', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ updates }),
        });
        if (!r.ok) { setStatus('Failed saving page copy'); return; }
      }

      if (mdBodyDirty && mdArticlePath) {
        // Also merge any inline title/summary edits for this same article into its frontmatter!
        let fm = mdArticleFm;
        const sameFm = dirtyFm.get(mdArticlePath);
        if (sameFm) {
          for (const [k, v] of Object.entries(sameFm)) {
            const esc = v.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
            const re = new RegExp(`^${k}:.*$`, 'm');
            fm = re.test(fm) ? fm.replace(re, `${k}: "${esc}"`) : `${fm}\n${k}: "${esc}"`;
          }
          dirtyFm.delete(mdArticlePath);
        }
        const body = mdCells.map((c) => c.text.trim()).filter(Boolean).join('\n\n');
        const full = fm ? `---\n${fm}\n---\n\n${body}\n` : `${body}\n`;
        const r = await fetch('/api/edit/file', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ path: mdArticlePath, content: full }),
        });
        if (!r.ok) { setStatus('Failed saving Markdown'); return; }
      }

      if (dirtyFm.size > 0) {
        const updates = Array.from(dirtyFm.entries()).map(([file, fields]) => ({ file, fields }));
        const r = await fetch('/api/edit/frontmatter-batch', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ updates }),
        });
        if (!r.ok) { setStatus('Failed saving entry metadata'); return; }
      }

      setStatus('Rebuilding site…');
      const b = await fetch('/api/edit/build', { method: 'POST' });
      if (b.ok) {
        dirtyCopy.clear();
        dirtyFm.clear();
        mdBodyDirty = false;
        bannerSaveBtn?.classList.add('hidden');
        setStatus('Published live ✓');
        window.dispatchEvent(new CustomEvent('noir:event', { detail: { type: 'publish_success' } }));
        await applyEditMode(false);
      } else {
        setStatus('Build failed');
        window.dispatchEvent(new CustomEvent('noir:event', { detail: { type: 'build_error' } }));
      }
    }

    headerEditBtn?.addEventListener('click', () => applyEditMode(!editOn));
    mobileEditBtn?.addEventListener('click', () => applyEditMode(!editOn));
    window.addEventListener('inline-edit:toggle', () => {
      if (authenticated) applyEditMode(!editOn);
      else window.location.href = guessStudioUrl();
    });
    bannerDoneBtn?.addEventListener('click', () => applyEditMode(false));
    bannerSaveBtn?.addEventListener('click', saveAndPublishAll);
    bannerHelpBtn?.addEventListener('click', () => guideCard?.classList.toggle('hidden'));
    guideCloseBtn?.addEventListener('click', () => guideCard?.classList.add('hidden'));
    guideDismissBtn?.addEventListener('click', () => {
      try { localStorage.setItem(EDIT_GUIDE_KEY, '1'); } catch {}
      guideCard?.classList.add('hidden');
    });

    window.addEventListener('keydown', (e) => {
      if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === 'e') {
        e.preventDefault();
        if (!authenticated) window.location.href = guessStudioUrl();
        else applyEditMode(!editOn);
      } else if (editOn && (e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's') {
        e.preventDefault();
        saveAndPublishAll();
      } else if (editOn && e.key === 'Escape') {
        applyEditMode(false);
      }
    });

    getAuthStatus()
      .then((data) => {
        if (data?.authenticated) {
          authenticated = true;
          if (bannerStudioLink) bannerStudioLink.href = guessStudioUrl();
          headerEditSlot?.classList.remove('hidden');
          headerEditBtn?.classList.remove('hidden');
          mobileEditBtn?.classList.remove('hidden');
          if (options?.toggleImmediately) applyEditMode(true);
        } else if (options?.toggleImmediately) {
          window.location.href = guessStudioUrl();
        }
      })
      .catch(() => {});
  }
}
