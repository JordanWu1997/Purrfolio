import { attachVoiceController } from './voiceInput';
import { attachFieldAiButton } from './aiFieldHelper';
import { runTextAssist, type TextAssistAction } from './textAssist';
import { ChangeHistory } from './changeTracker';
import { enqueueOfflineSpark, flushOfflineSparkQueue, getOfflineSparkQueue } from './offlineSparks';
import { getAuthStatus } from './authStatus';

let mounted = false;
export function mountQuickSpark(initialText?: string | null, openImmediately = false): void {
  if (mounted) {
    if (openImmediately) window.dispatchEvent(new CustomEvent('quick-spark:open', { detail: { text: initialText ?? undefined } }));
    return;
  }
  mounted = true;

  const modal = document.getElementById('quick-spark-modal');
  const closeBtn = document.getElementById('qs-close-btn');
  const input = document.getElementById('qs-input') as HTMLTextAreaElement | null;
  const customTags = document.getElementById('qs-custom-tags') as HTMLInputElement | null;
  const saveBtn = document.getElementById('qs-save-btn') as HTMLButtonElement | null;
  const statusBox = document.getElementById('qs-status');
  const statusText = document.getElementById('qs-status-text');
  const micBtn = document.getElementById('qs-mic-btn') as HTMLButtonElement | null;
  const voiceLangBtn = document.getElementById('qs-voice-lang') as HTMLButtonElement | null;
  const tagBtns = document.querySelectorAll<HTMLButtonElement>('[data-qs-tag]');
  const headerSparkBtn = document.getElementById('header-spark-btn');
  const mobileSparkBtn = document.getElementById('mobile-spark-btn');
  const mobileNav = document.getElementById('mobile-nav');
  const mobileMenuToggle = document.getElementById('mobile-menu-toggle');

  const selectedTags = new Set<string>();
  let qsAuthed = false;
  const VOICE_KEY = 'floating_agent_voice_lang';
  const qsAssistBar = document.getElementById('qs-draft-assist');
  const qsAssistUndo = document.getElementById('qs-assist-undo') as HTMLButtonElement | null;
  const qsAssistRetry = document.getElementById('qs-assist-retry') as HTMLButtonElement | null;
  const qsAssistMsg = document.getElementById('qs-assist-msg');
  const qsAssistBtns = document.querySelectorAll<HTMLButtonElement>('[data-qs-assist]');
  const qsHistory = new ChangeHistory<string>(20, (s) => s);
  qsHistory.reset('');
  let qsLastFailedAct: TextAssistAction | null = null;
  let qsAssistBusy = false;

  function syncQsAssistBar() {
    if (!qsAssistBar || !input) return;
    const hasText = input.value.trim().length >= 8;
    qsAssistBar.classList.toggle('hidden', !hasText);
    qsAssistBar.classList.toggle('flex', hasText);
    if (!hasText) {
      qsHistory.reset('');
      qsLastFailedAct = null;
      qsAssistUndo?.classList.add('hidden');
      qsAssistRetry?.classList.add('hidden');
      if (qsAssistMsg) qsAssistMsg.textContent = '';
    } else if (qsAssistUndo) {
      const n = qsHistory.undoCount();
      qsAssistUndo.classList.toggle('hidden', n === 0);
      qsAssistUndo.textContent = n > 1 ? `↩ Undo (${n})` : '↩ Undo';
    }
  }
  input?.addEventListener('input', () => {
    qsHistory.push(input.value, 'Typing', 1200);
    syncQsAssistBar();
  });

  async function runQsAssist(act: TextAssistAction) {
    if (qsAssistBusy || !input) return;
    if (qsVoice.isListening()) qsVoice.stop();
    const raw = input.value.trim();
    if (!raw) return;
    qsAssistBusy = true;
    qsAssistBtns.forEach((b) => (b.disabled = true));
    qsAssistRetry?.classList.add('hidden');
    if (qsAssistMsg) qsAssistMsg.textContent = act === 'summarize' ? '✨ Summarizing…' : '✓ Fixing typos…';
    const res = await runTextAssist(act, raw);
    qsAssistBusy = false;
    qsAssistBtns.forEach((b) => (b.disabled = false));
    if (res.ok) {
      qsLastFailedAct = null;
      qsHistory.push(input.value, 'Before AI', 0);
      input.value = res.text;
      qsHistory.push(res.text, act, 0);
      if (qsAssistMsg) qsAssistMsg.textContent = act === 'summarize' ? '✓ Summarized' : '✓ Typos fixed';
    } else {
      qsLastFailedAct = act;
      qsAssistRetry?.classList.remove('hidden');
      if (qsAssistMsg) qsAssistMsg.textContent = res.error || 'AI offline';
    }
    syncQsAssistBar();
  }

  qsAssistBtns.forEach((btn) => {
    btn.addEventListener('click', () => runQsAssist((btn.dataset.qsAssist || 'fix_typos') as TextAssistAction));
  });
  qsAssistRetry?.addEventListener('click', () => {
    if (qsLastFailedAct) runQsAssist(qsLastFailedAct);
  });

  qsAssistUndo?.addEventListener('click', () => {
    const prev = qsHistory.undo();
    if (prev && input) {
      input.value = prev.state;
      if (qsAssistMsg) qsAssistMsg.textContent = 'Restored';
      syncQsAssistBar();
    }
  });

  function showQsNotice(msg: string, isErr = false) {
    if (!statusBox || !statusText) return;
    statusBox.classList.remove(
      'hidden',
      'border-[var(--ok)]/35',
      'bg-[var(--ok-tint)]',
      'text-[var(--ok)]',
      'border-red-500/40',
      'bg-red-500/10',
      'text-red-500'
    );
    if (isErr) {
      statusBox.classList.add('border-red-500/40', 'bg-red-500/10', 'text-red-500');
    } else {
      statusBox.classList.add('border-[var(--ok)]/35', 'bg-[var(--ok-tint)]', 'text-[var(--ok)]');
    }
    statusText.textContent = msg;
  }

  const qsVoice = attachVoiceController({
    micBtn,
    input,
    langBtn: voiceLangBtn,
    storageKey: VOICE_KEY,
    onStatus: (msg, o) => showQsNotice(msg, Boolean(o?.isError || o?.isLong)),
    onTranscriptUpdate: syncQsAssistBar,
    onStateChange: ({ listening }) => {
      syncQsAssistBar();
      if (!listening && input && input.value.trim().length >= 8 && qsAssistMsg) {
        qsAssistMsg.textContent = 'Tap ✓ Fix Typos or ✨ Summarize';
      }
    },
  });

  tagBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const t = btn.dataset.qsTag || '';
      if (!t) return;
      if (selectedTags.has(t)) selectedTags.delete(t);
      else selectedTags.add(t);
      const on = selectedTags.has(t);
      btn.classList.toggle('is-active', on);
      btn.setAttribute('aria-pressed', String(on));
    });
  });

  function openQuickSpark(prefill?: string) {
    if (!modal) return;
    mobileNav?.classList.add('hidden');
    mobileMenuToggle?.setAttribute('aria-expanded', 'false');
    modal.classList.remove('hidden');
    modal.classList.add('flex');
    statusBox?.classList.add('hidden');
    if (prefill && input && !input.value.trim()) input.value = prefill;
    syncQsAssistBar();
    setTimeout(() => input?.focus(), 30);
  }

  function closeQuickSpark() {
    if (!modal) return;
    modal.classList.add('hidden');
    modal.classList.remove('flex');
    if (qsVoice.isListening()) qsVoice.stop();
  }

  async function submitSpark() {
    if (qsVoice.isListening()) qsVoice.stop();
    const text = (input?.value || '').trim();
    if (!text) {
      input?.focus();
      return;
    }
    const extra = (customTags?.value || '')
      .split(',')
      .map((s) => s.trim().replace(/^#+/, ''))
      .filter(Boolean);
    const tags = Array.from(new Set([...selectedTags, ...extra]));

    if (saveBtn) saveBtn.disabled = true;
    const sparkPayload = {
      text,
      tags,
      pagePath: window.location.pathname,
      pageTitle: document.title.slice(0, 120),
    };
    const clearForm = () => {
      if (input) input.value = '';
      qsHistory.reset('');
      syncQsAssistBar();
      if (customTags) customTags.value = '';
      selectedTags.clear();
      tagBtns.forEach((b) => { b.classList.remove('is-active'); b.setAttribute('aria-pressed', 'false'); });
    };
    const queueOffline = () => {
      enqueueOfflineSpark(sparkPayload);
      clearForm();
      const qLen = getOfflineSparkQueue().length;
      if (statusBox && statusText) {
        statusBox.classList.remove('hidden', 'border-red-500/40', 'bg-red-500/10', 'text-red-500');
        statusBox.classList.add('border-[var(--accent-soft)]', 'bg-[var(--accent-tint)]', 'text-[var(--ink)]');
        statusText.textContent = `⏳ Saved offline (${qLen} queued) — will auto-sync when online!`;
      }
      setTimeout(() => closeQuickSpark(), 1200);
    };

    if (typeof navigator !== 'undefined' && navigator.onLine === false) {
      queueOffline();
      if (saveBtn) saveBtn.disabled = false;
      return;
    }

    try {
      const res = await fetch('/api/edit/sparks', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(sparkPayload),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (statusBox && statusText) {
          statusBox.classList.remove('hidden', 'border-[var(--ok)]/35', 'bg-[var(--ok-tint)]', 'text-[var(--ok)]');
          statusBox.classList.add('border-red-500/40', 'bg-red-500/10', 'text-red-500');
          statusText.textContent = data.error || 'Could not save spark.';
        }
        return;
      }
      clearForm();

      if (statusBox && statusText) {
        statusBox.classList.remove('hidden', 'border-red-500/40', 'bg-red-500/10', 'text-red-500');
        statusBox.classList.add('border-[var(--ok)]/35', 'bg-[var(--ok-tint)]', 'text-[var(--ok)]');
        statusText.textContent = 'Saved to Sparks Inbox ✓';
      }
      window.dispatchEvent(new CustomEvent('sparks:updated', { detail: { spark: data.spark } }));
      setTimeout(() => closeQuickSpark(), 900);
    } catch {
      queueOffline();
    } finally {
      if (saveBtn) saveBtn.disabled = false;
    }
  }

  closeBtn?.addEventListener('click', closeQuickSpark);
  modal?.addEventListener('click', (e) => { if (e.target === modal) closeQuickSpark(); });
  saveBtn?.addEventListener('click', submitSpark);
  document.getElementById('qs-draft-note-btn')?.addEventListener('click', () => {
    if (qsVoice.isListening()) qsVoice.stop();
    const raw = (input?.value || '').trim();
    if (!raw) {
      showQsNotice('Tap/hold 🎤 to speak (or type thoughts first), then tap 💎 Crystallize.', true);
      input?.focus();
      return;
    }
    const tags = Array.from(selectedTags);
    const taggedRaw = tags.length ? `${raw}\n\n[Tags: ${tags.join(', ')}]` : raw;
    const inferredType = tags.includes('movie')
      ? 'movie'
      : tags.includes('book')
      ? 'book'
      : tags.includes('dev')
      ? 'engineering'
      : tags.includes('diary')
      ? 'diary'
      : 'auto';
    if (input) input.value = '';
    qsHistory.reset('');
    syncQsAssistBar();
    closeQuickSpark();
    window.dispatchEvent(
      new CustomEvent('floating-agent:open', {
        detail: { mode: 'crystallize', crystallizeText: taggedRaw, noteType: inferredType },
      })
    );
  });
  input?.addEventListener('keydown', (e) => {
    if (e.isComposing || (e as any).keyCode === 229) return;
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault();
      submitSpark();
    } else if (e.key === 'Escape') {
      if (qsVoice.isListening()) qsVoice.stop();
      else closeQuickSpark();
    }
  });

  const qsAiBtn = document.getElementById('qs-ai-btn') as HTMLButtonElement | null;
  const qsAiHost = document.getElementById('qs-ai-host');
  attachFieldAiButton({
    aiBtn: qsAiBtn,
    input,
    hostEl: qsAiHost,
    fieldLabel: 'Quick Spark',
    generateHint: 'Draft a crisp, memorable short spark/note thought.',
    allowImage: true,
    onApply: () => syncQsAssistBar(),
    onStatus: (m) => showQsNotice(m),
  });

  headerSparkBtn?.addEventListener('click', () => openQuickSpark());
  mobileSparkBtn?.addEventListener('click', () => openQuickSpark());
  window.addEventListener('quick-spark:open', (e: any) => openQuickSpark(e?.detail?.text));

  window.addEventListener('keydown', (e) => {
    if (qsAuthed && e.ctrlKey && e.shiftKey && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      openQuickSpark();
    }
  });

  getAuthStatus()
    .then((s) => {
      if (s?.authenticated) {
        qsAuthed = true;
        headerSparkBtn?.classList.remove('hidden');
        mobileSparkBtn?.classList.remove('hidden');
        // Ensure outer header slot is revealed even if InlineEditor runs on /studio/
        document.getElementById('header-edit-slot')?.classList.remove('hidden');
        flushOfflineSparkQueue().catch(() => {});
        if (openImmediately || new URLSearchParams(window.location.search).get('open') === 'spark') {
          openQuickSpark(initialText ?? undefined);
          try {
            const u = new URL(window.location.href);
            u.searchParams.delete('open');
            history.replaceState({}, '', u.pathname + u.search + u.hash);
          } catch {}
        }
      }
    })
    .catch(() => {});

  window.addEventListener('online', () => {
    if (qsAuthed) flushOfflineSparkQueue().catch(() => {});
  });
}
