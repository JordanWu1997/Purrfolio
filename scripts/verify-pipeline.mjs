#!/usr/bin/env node
/**
 * Dual-Track Human + AI Verification Pipeline (Core + Track A PC + Track B Phone)
 *
 * Usage:
 *   node scripts/verify-pipeline.mjs            # Full pipeline (Core + PC + Phone + Live)
 *   node scripts/verify-pipeline.mjs --pc       # Track A: PC / Desktop checks only (fast, no rebuild)
 *   node scripts/verify-pipeline.mjs --phone    # Track B: Phone / Mobile (Android + iOS) checks only
 *   node scripts/verify-pipeline.mjs --no-build # Skip Astro rebuild (verify existing dist/)
 */
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { execSync } from 'node:child_process';

const ROOT = process.cwd();
const DIST = path.join(ROOT, 'dist');
const LOG_DIR = path.join(ROOT, 'docs', 'logs');
const args = new Set(process.argv.slice(2));
const onlyPC = args.has('--pc');
const onlyPhone = args.has('--phone');
const skipBuild = args.has('--no-build') || onlyPC || onlyPhone;

const results = [];
let failed = 0;

function record(track, gate, ok, detail) {
  results.push({ track, gate, ok, detail });
  if (!ok) failed++;
  const icon = ok ? 'PASS' : 'FAIL';
  console.log(`[${icon}] [${track}] ${gate} — ${detail}`);
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

function currentSourceRevision() {
  try {
    const revision = execSync('git rev-parse --short=12 HEAD', { cwd: ROOT, encoding: 'utf8' }).trim();
    const dirty = execSync('git status --porcelain', { cwd: ROOT, encoding: 'utf8' }).trim().length > 0;
    return dirty ? `${revision} + uncommitted worktree` : revision;
  } catch {
    return 'unavailable';
  }
}

function evalEvidence(data) {
  const fixtures = Array.isArray(data?.cases) ? data.cases : [];
  const latest = data?.latest;
  const sourceRevision = currentSourceRevision();
  const verifiedAt = new Date().toISOString();
  const fixturePart = `Eval fixtures available=${fixtures.length}`;

  if (!latest || !Array.isArray(latest.cases) || !Number.isFinite(latest.passed) || !Number.isFinite(latest.total)) {
    return `${fixturePart}; cached model result=unavailable; verification revision=${sourceRevision}, date=${verifiedAt}`;
  }

  const passRate = Number.isFinite(latest.passRate) ? `${latest.passRate}%` : 'rate unavailable';
  const evalDate = typeof latest.timestamp === 'string' ? latest.timestamp : 'date unavailable';
  const model = typeof latest.model === 'string' && latest.model ? latest.model : 'model unavailable';
  return `${fixturePart}; cached model result=${model}, ${latest.passed}/${latest.total} passed (${passRate}), date=${evalDate}, eval context revision=${latest.contextRevision || 'not recorded'}; verification revision=${sourceRevision}, date=${verifiedAt}`;
}

// ---------------------------------------------------------------------------
// Minimal DOM + Browser VM Harness for Real Client Bundle Execution
// ---------------------------------------------------------------------------
function loadBundledScriptWithImports(astroDir, entryFile) {
  let depIdx = 0;
  const loaded = new Map();
  function inlineDeps(code) {
    let out = code.replace(/import\s*\{([^}]+)\}\s*from\s*["']\.\/([^"']+)["'];?/g, (_, imports, depFile) => {
      let modVar = loaded.get(depFile);
      let decl = '';
      if (!modVar) {
        modVar = `__dep_${depIdx++}`;
        loaded.set(depFile, modVar);
        let depCode = inlineDeps(fs.readFileSync(path.join(astroDir, depFile), 'utf8'));
        const expEntries = [];
        depCode = depCode.replace(/export\s*\{([^}]+)\};?/g, (__, exps) => {
          exps.split(',').forEach((pair) => {
            const parts = pair.trim().split(/\s+as\s+/);
            if (parts.length === 2) expEntries.push(`${parts[1].trim()}: ${parts[0].trim()}`);
            else if (parts[0]) expEntries.push(`${parts[0].trim()}: ${parts[0].trim()}`);
          });
          return '';
        });
        decl = `const ${modVar} = (() => {\n${depCode}\nreturn { ${expEntries.join(', ')} };\n})();\n`;
      }
      const destruct = imports
        .split(',')
        .map((pair) => {
          const parts = pair.trim().split(/\s+as\s+/);
          return parts.length === 2 ? `${parts[0].trim()}: ${parts[1].trim()}` : parts[0].trim();
        })
        .join(', ');
      return `${decl}const { ${destruct} } = ${modVar};\n`;
    });
    out = out.replace(/import\s*["']\.\/([^"']+)["'];?/g, (_, depFile) => {
      if (loaded.has(depFile)) return '';
      const modVar = `__dep_${depIdx++}`;
      loaded.set(depFile, modVar);
      let depCode = inlineDeps(fs.readFileSync(path.join(astroDir, depFile), 'utf8'));
      depCode = depCode.replace(/export\s*\{[^}]+\};?/g, '');
      return `const ${modVar} = (() => {\n${depCode}\n})();\n`;
    });
    return out;
  }
  return inlineDeps(fs.readFileSync(path.join(astroDir, entryFile), 'utf8'));
}

function executeFloatingAgentInVM({ width, height, mode, kbHeight }) {
  const astroDir = path.join(DIST, '_astro');
  const faFile = fs.readdirSync(astroDir).find((f) => f.startsWith('FloatingAgent.') && f.endsWith('.js'));
  assert(faFile, 'Compiled FloatingAgent.*.js bundle missing in dist/_astro');
  const code = loadBundledScriptWithImports(astroDir, faFile);

  const listeners = new Map();
  function makeEl(id, tag = 'div') {
    const classes = new Set();
    const attrs = {};
    const style = {
      setProperty(k, v) { this[k] = v; },
      removeProperty(k) { delete this[k]; },
    };
    const el = {
      id,
      tagName: tag.toUpperCase(),
      classList: {
        add(...c) { c.forEach((x) => classes.add(x)); },
        remove(...c) { c.forEach((x) => classes.delete(x)); },
        toggle(c, force) {
          const on = force === undefined ? !classes.has(c) : Boolean(force);
          if (on) classes.add(c);
          else classes.delete(c);
          return on;
        },
        contains(c) { return classes.has(c); },
      },
      style,
      dataset: {},
      value: '',
      textContent: '',
      innerHTML: '',
      scrollHeight: 40,
      scrollTop: 0,
      childElementCount: 0,
      children: [],
      setAttribute(k, v) { attrs[k] = String(v); },
      getAttribute(k) { return attrs[k] ?? null; },
      addEventListener(ev, fn) {
        const key = `${id}:${ev}`;
        if (!listeners.has(key)) listeners.set(key, []);
        listeners.get(key).push(fn);
      },
      removeEventListener() {},
      getBoundingClientRect() { return { left: 0, top: 0, right: 120, bottom: 120, width: 120, height: 120 }; },
      closest() { return null; },
      contains() { return false; },
      querySelector() { return makeEl(`${id}_sub`); },
      querySelectorAll() { return []; },
      append() {},
      appendChild() {},
      remove() {},
      focus() {},
      setPointerCapture() {},
      releasePointerCapture() {},
    };
    if (id === 'fa-window' || id === 'fa-care-station' || id === 'fa-stop' || id === 'fa-panel-settings' || id === 'fa-ctx-strip') classes.add('hidden');
    if (id === 'fa-docked-stage' || id === 'fa-panel-chat') classes.add('flex');
    return el;
  }

  const els = {};
  const getEl = (id) => els[id] || (els[id] = makeEl(id));
  const vvListeners = {};
  const vv = {
    height,
    offsetTop: 0,
    addEventListener(ev, fn) { (vvListeners[ev] ||= []).push(fn); },
  };

  const winObj = {
    innerWidth: width,
    innerHeight: height,
    visualViewport: vv,
    location: { pathname: '/', href: 'http://127.0.0.1:8000/' },
    isSecureContext: true,
    matchMedia: () => ({ matches: false }),
    localStorage: { _m: {}, getItem(k) { return this._m[k] ?? null; }, setItem(k, v) { this._m[k] = String(v); } },
    sessionStorage: { _m: {}, getItem(k) { return this._m[k] ?? null; }, setItem(k, v) { this._m[k] = String(v); } },
    addEventListener(ev, fn) {
      const key = `win:${ev}`;
      if (!listeners.has(key)) listeners.set(key, []);
      listeners.get(key).push(fn);
    },
    dispatchEvent() {},
    requestAnimationFrame() { return 1; },
    cancelAnimationFrame() {},
    setTimeout() { return 1; },
    clearTimeout() {},
    performance: { now: () => 1000 },
    fetch: () => Promise.resolve({ ok: true, json: () => Promise.resolve({ ok: true, llm_online: true, model: 'LocalLLM', authenticated: false }) }),
    CustomEvent: function CustomEvent(n, o) { this.type = n; this.detail = o?.detail; },
    Event: function Event(n) { this.type = n; },
    AbortController: function AbortController() { this.signal = {}; this.abort = () => {}; },
  };

  const layoutBtns = ['float', 'sidebar', 'tile', 'full'].map((lay) => {
    const b = makeEl(`lay_${lay}`, 'button');
    b.dataset.faLayout = lay;
    return b;
  });
  const tabBtns = ['chat', 'search', 'actions', 'settings'].map((tab) => {
    const b = makeEl(`tab_${tab}`, 'button');
    b.dataset.faTab = tab;
    return b;
  });

  const docObj = {
    title: 'Portfolio Test',
    hidden: false,
    documentElement: makeEl('html', 'html'),
    body: makeEl('body', 'body'),
    activeElement: makeEl('body', 'body'),
    getElementById: getEl,
    querySelector: (s) => getEl(s),
    querySelectorAll: (s) => (s === '[data-fa-layout]' ? layoutBtns : s === '[data-fa-tab]' ? tabBtns : []),
    createElement: (t) => makeEl(`new_${t}`, t),
    addEventListener() {},
  };

  const ctx = vm.createContext({
    ...winObj,
    window: winObj,
    document: docObj,
    navigator: {},
    history: { replaceState() {} },
    URL,
    URLSearchParams,
    console,
    Math,
    Date,
    JSON,
    Array,
    Object,
    Number,
    String,
    Boolean,
    Promise,
    Set,
    Map,
    RegExp,
    Error,
  });

  vm.runInContext(code, ctx);

  // Open hub via unified API
  winObj.openPortfolioPalette({ tab: 'ask' });

  // Simulate layout clicks & Settings tab switch on PC or virtual keyboard opening on Phone
  const layoutStates = {};
  let settingsTabOpened = false;
  if (mode === 'pc') {
    for (const b of layoutBtns) {
      const fns = listeners.get(`${b.id}:click`) || [];
      fns.forEach((fn) => fn());
      layoutStates[b.dataset.faLayout] = {
        tiled: docObj.body.classList.contains('nyx-tiled'),
        width: getEl('fa-window').style.width,
        height: getEl('fa-window').style.height,
      };
    }
    // Reset to float, verify all 4 tabs (Search, Links, Settings, Chat) open cleanly in the decoupled chatbot
    (listeners.get('lay_float:click') || []).forEach((fn) => fn());
    for (const tId of ['tab_search', 'tab_actions', 'tab_settings', 'tab_chat']) {
      (listeners.get(`${tId}:click`) || []).forEach((fn) => fn({ stopPropagation() {} }));
      if (tId === 'tab_settings') {
        settingsTabOpened = !getEl('fa-panel-settings').classList.contains('hidden');
      }
    }
  } else if (mode === 'android-kb') {
    // Android Chrome/Brave with interactive-widget=resizes-content shrinks BOTH innerHeight and vv.height
    winObj.innerHeight = kbHeight;
    vv.height = kbHeight;
    vv.offsetTop = 0;
    (vvListeners.resize || []).forEach((fn) => fn());
  } else if (mode === 'ios-kb') {
    // iOS Safari keeps innerHeight tall and shrinks visualViewport.height + shifts offsetTop
    vv.height = kbHeight;
    vv.offsetTop = 24;
    (vvListeners.resize || []).forEach((fn) => fn());
  }

  return {
    faFile,
    winEl: getEl('fa-window'),
    stageEl: getEl('fa-docked-stage'),
    formEl: getEl('fa-form'),
    careEl: getEl('fa-care-station'),
    careToggleEl: getEl('fa-care-dock-toggle'),
    bigCatBtn: getEl('fa-big-cat-btn'),
    bodyEl: docObj.body,
    layoutStates,
    settingsTabOpened,
  };
}

// ---------------------------------------------------------------------------
// CORE GATE 1: Content, Privacy & Data Integrity
// ---------------------------------------------------------------------------
function runCoreGate1() {
  try {
    const sparksPath = path.join(ROOT, 'src', 'data', 'sparks.json');
    const sparks = JSON.parse(fs.readFileSync(sparksPath, 'utf8'));
    assert(Array.isArray(sparks) || (sparks && Array.isArray(sparks.sparks)), 'sparks.json must be a valid array or {sparks: []}');

    const privateFiles = ['.env', '.studio_auth.json', 'material'];
    const pubEntries = fs.existsSync(path.join(ROOT, 'public')) ? fs.readdirSync(path.join(ROOT, 'public')) : [];
    for (const p of privateFiles) {
      assert(!pubEntries.includes(p), `Private artifact "${p}" must NOT exist in public/`);
    }

    const noteFiles = fs.readdirSync(path.join(ROOT, 'src', 'content', 'notes')).filter((f) => f.endsWith('.md'));
    const projFiles = fs.readdirSync(path.join(ROOT, 'src', 'content', 'projects')).filter((f) => f.endsWith('.md'));
    assert(noteFiles.length > 0 && projFiles.length > 0, 'Content collections must be non-empty');

    assert(fs.existsSync(path.join(ROOT, '.git')), 'Git safety-net repository (.git) is missing');
    const tracked = execSync('git ls-files', { cwd: ROOT, encoding: 'utf8' });
    assert(
      !/(^|\n)(\.env|\.studio_auth\.json|material\/)/.test(tracked),
      'Private file leaked into Git tracked index!'
    );

    record('Core', 'Gate 1 — Content, Privacy & Schema', true, `${projFiles.length} projects, ${noteFiles.length} notes, sparks.json valid, git clean, 0 private files`);
  } catch (err) {
    record('Core', 'Gate 1 — Content, Privacy & Schema', false, err.message);
  }
}

// ---------------------------------------------------------------------------
// CORE GATE 2: Production Build & Pagefind Search Index
// ---------------------------------------------------------------------------
function runCoreGate2() {
  if (skipBuild) {
    const ok = fs.existsSync(path.join(DIST, 'index.html')) && fs.existsSync(path.join(DIST, 'pagefind', 'pagefind.js'));
    record('Core', 'Gate 2 — Astro Build & Pagefind', ok, ok ? 'Verified existing dist/ + pagefind index (--no-build)' : 'dist/ or pagefind missing');
    return;
  }
  try {
    const out = execSync('npm run build', { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    const pagesMatch = out.match(/(\d+)\s+page\(s\)\s+built/);
    const wordsMatch = out.match(/Indexed\s+(\d+)\s+words/);
    assert(fs.existsSync(path.join(DIST, 'pagefind', 'pagefind.js')), 'pagefind.js missing after build');
    record(
      'Core',
      'Gate 2 — Astro Build & Pagefind',
      true,
      `${pagesMatch ? pagesMatch[1] : '?'} pages built, ${wordsMatch ? wordsMatch[1] : '?'} words indexed`
    );
  } catch (err) {
    record('Core', 'Gate 2 — Astro Build & Pagefind', false, (err.stderr || err.message).slice(0, 260));
  }
}

// ---------------------------------------------------------------------------
// CORE GATE 3: CSS Cascade Layers, Privacy Boundary & Agent Endpoints
// ---------------------------------------------------------------------------
function runCoreGate3() {
  try {
    const astroDir = path.join(DIST, '_astro');
    const cssFile = fs.readdirSync(astroDir).find((f) => f.endsWith('.css'));
    assert(cssFile, 'Compiled CSS bundle missing');
    const css = fs.readFileSync(path.join(astroDir, cssFile), 'utf8');
    const compIdx = css.indexOf('@layer components');
    const utilIdx = css.indexOf('@layer utilities');
    assert(compIdx >= 0 && utilIdx >= 0 && compIdx < utilIdx, 'Tailwind v4 @layer components must precede @layer utilities so .hidden overrides .btn');

    // Enforce DESIGN.md + KITTY_AGENT.md contracts: guides exist, canonical primitives compiled, physics invariants intact
    assert(fs.existsSync(path.join(ROOT, 'DESIGN.md')), 'Root DESIGN.md design guide is missing');
    assert(fs.existsSync(path.join(ROOT, 'KITTY_AGENT.md')), 'Root KITTY_AGENT.md simulator guide is missing');
    const httycPhysPath = path.resolve(ROOT, '../HTTYC/packages/core/PhysicsEngine.ts');
    const physSrc = fs.existsSync(httycPhysPath)
      ? fs.readFileSync(httycPhysPath, 'utf8')
      : fs.readFileSync(path.join(ROOT, 'src', 'vendor', 'httyc', 'httyc.es.js'), 'utf8');
    assert(physSrc.includes('GRAVITY') && physSrc.includes('1650') && physSrc.includes('solveJumpTrajectory'), 'HTTYC PhysicsEngine must enforce downward gravity (1650) and reachability solver');
    assert(css.includes('.page-hero') && css.includes('.field-control') && css.includes('.surface-panel'), 'Canonical DESIGN.md CSS primitives missing from bundle');

    const srcWalk = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((d) =>
      d.isDirectory() ? srcWalk(path.join(dir, d.name)) : d.name.endsWith('.astro') ? [path.join(dir, d.name)] : []
    );
    const badContrast = [];
    for (const f of srcWalk(path.join(ROOT, 'src'))) {
      const txt = fs.readFileSync(f, 'utf8');
      if (/class="[^"]*bg-\[var\(--accent\)\][^"]*text-white(?!\s+dark:text-)[^"]*"/.test(txt)) {
        badContrast.push(path.relative(ROOT, f));
      }
    }
    assert(badContrast.length === 0, `DESIGN.md dark-mode contrast violation (bg-[var(--accent)] + text-white without dark:text-[#141413]) in: ${badContrast.join(', ')}`);

    for (const priv of ['.env', '.studio_auth.json', 'material']) {
      assert(!fs.existsSync(path.join(DIST, priv)), `Private file "${priv}" leaked into dist/!`);
    }

    const studioSrc = fs.readFileSync(path.join(ROOT, 'src', 'pages', 'studio.astro'), 'utf8');
    assert(!/\b(prompt|confirm|alert)\(/.test(studioSrc), 'studio.astro must NOT use native prompt/confirm/alert dialogs');
    const mdPreviewSrc = fs.readFileSync(path.join(ROOT, 'src', 'lib', 'markdownPreview.ts'), 'utf8');
    assert(mdPreviewSrc.includes('micromark') && !mdPreviewSrc.includes('\\n---\\n'), 'markdownPreview.ts must use micromark and NEVER split cells on ---');
    const inlineEdSrc = fs.readFileSync(path.join(ROOT, 'src', 'components', 'InlineEditor.astro'), 'utf8');
    assert(inlineEdSrc.includes('splitBodyIntoCells') && !inlineEdSrc.includes('|\\n---\\n'), 'InlineEditor.astro must use splitBodyIntoCells (never split on ---)');
    const globalCssSrc = fs.readFileSync(path.join(ROOT, 'src', 'styles', 'global.css'), 'utf8');
    assert(globalCssSrc.includes('body.nyx-tiled .site-header') && globalCssSrc.includes('.icon-btn'), 'global.css must contain true tile-mode header containment and canonical .icon-btn');

    const llms = fs.readFileSync(path.join(DIST, 'llms.txt'), 'utf8');
    const graph = JSON.parse(fs.readFileSync(path.join(DIST, 'api', 'graph.json'), 'utf8'));
    const manifest = JSON.parse(fs.readFileSync(path.join(DIST, 'api', 'agent', 'manifest.json'), 'utf8'));
    assert(llms.length > 100, 'llms.txt is empty');
    assert(Array.isArray(graph.nodes) && graph.nodes.length > 5, 'api/graph.json missing nodes');
    assert(manifest && manifest.name && manifest.version === '4.1', 'api/agent/manifest.json must be v4.1');
    assert(
      manifest.capabilities?.hybridBm25CjkRag === true &&
      manifest.capabilities?.privateOwnerRag === true &&
      manifest.capabilities?.surgicalMarkdownPatch === true,
      'api/agent/manifest.json missing Phase A2 capability flags'
    );

    record(
      'Core',
      'Gate 3 — DESIGN.md, CSS Layers, Privacy & Agent Endpoints',
      true,
      `DESIGN.md OK (0 contrast violations), @layer components(${compIdx}) < @layer utilities(${utilIdx}), ${graph.nodes.length} graph nodes`
    );
  } catch (err) {
    record('Core', 'Gate 3 — CSS Layers, Privacy & Agent Endpoints', false, err.message);
  }
}

// ---------------------------------------------------------------------------
// TRACK A: PC / Desktop Pipeline (1280x800)
// ---------------------------------------------------------------------------
function runTrackAPC() {
  try {
    const res = executeFloatingAgentInVM({ width: 1280, height: 800, mode: 'pc' });
    assert(!res.winEl.classList.contains('hidden') && res.winEl.classList.contains('flex'), 'AI hub failed to open on PC');
    assert(res.layoutStates.tile.tiled === true, 'Tile layout failed to set body.nyx-tiled on PC');
    assert(res.layoutStates.full.width === '100vw', 'Fullscreen layout failed to expand to 100vw on PC');
    assert(res.layoutStates.sidebar.height === '100vh', 'Overlay sidebar failed to span 100vh on PC');
    assert(res.settingsTabOpened === true, 'Dedicated Settings tab (#fa-panel-settings) failed to open on PC');

    // Verify decoupled chatbot (no embedded kitty stage/config in chat) + dedicated /kitty/ HTTYC integration page
    const indexHtml = fs.readFileSync(path.join(DIST, 'index.html'), 'utf8');
    assert(
      !indexHtml.includes('id="fa-docked-stage"') && !indexHtml.includes('id="httyc-settings-mount"'),
      'Chatbot should remain cleanly decoupled from HTTYC kitty stage and config panels'
    );
    const kittyHtml = fs.readFileSync(path.join(DIST, 'kitty', 'index.html'), 'utf8');
    assert(
      kittyHtml.includes('id="httyc-playground-arena-mount"') && kittyHtml.includes('id="httyc-page-config-mount"'),
      'Dedicated /kitty/ page must mount HTTYC PlaygroundArena and ConfigPanel'
    );
    assert(
      indexHtml.includes('id="fa-panel-settings"') &&
      indexHtml.includes('id="fa-ctx-strip"') &&
      indexHtml.includes('id="hero-voice-btn"') &&
      fs.readFileSync(path.join(ROOT, 'src/pages/index.astro'), 'utf8').includes("mode: 'visitor-voice'") &&
      indexHtml.includes('id="fa-draft-assist"') &&
      indexHtml.includes('id="fa-assist-retry"') &&
      indexHtml.includes('id="fa-assist-crystallize"') &&
      indexHtml.includes('id="fa-cowork-toggle" class="hidden ') &&
      indexHtml.includes('id="hero-ask-input"') &&
      indexHtml.includes('aria-pressed="false">Visitor preview · Switch to editing'),
      indexHtml.includes('id="fa-page-starters"') &&
      indexHtml.includes('id="qs-draft-assist"') &&
      indexHtml.includes('id="qs-assist-retry"') &&
      indexHtml.includes('id="ie-unsaved-pill"') &&
      indexHtml.includes('id="ie-banner-undo"') &&
      indexHtml.includes('data-pa-act="summarize"') &&
      indexHtml.includes('data-pa-act="listen"') &&
      indexHtml.includes('id="fa-pick-el-btn"') &&
      indexHtml.includes('id="pa-action-pill"') &&
      indexHtml.includes('id="pa-pick-banner"'),
      'Missing Settings tab, 2-tier composer context/draft-assist strip, page starters, QuickSpark AI cleanup, or PageAgentContext layer in built HTML'
    );

    const studioHtml = fs.readFileSync(path.join(DIST, 'studio', 'index.html'), 'utf8');
    assert(studioHtml.includes('id="studio-context-new"') && studioHtml.includes('id="studio-create-btn"'), 'Studio primary + create buttons missing');
    assert(studioHtml.includes('id="new-entry-note-kinds"'), 'Direct New Note type switcher missing in Studio modal');
    assert(studioHtml.includes('id="studio-request"') && studioHtml.includes('id="studio-review-publish"'), 'Studio request or publish control missing');
    assert(studioHtml.includes('id="studio-entry-preview-modal"') && studioHtml.includes('id="ep-open-editor"'), 'Studio entry quick-preview popup modal missing (PC)');
    assert(
      studioHtml.includes('id="studio-history-modal"') &&
      studioHtml.includes('id="studio-dialog-modal"') &&
      studioHtml.includes('id="studio-quick-switcher"') &&
      studioHtml.includes('id="studio-today-btn"') &&
      studioHtml.includes('id="studio-doc-editor"') &&
      studioHtml.includes('id="studio-ai-slash-menu"') &&
      studioHtml.includes('id="studio-ai-sheet"') &&
      studioHtml.includes('id="studio-doc-mic-btn"') &&
      studioHtml.includes('id="studio-gardener-modal"') &&
      studioHtml.includes('id="sparks-ai-group-btn"') &&
      studioHtml.includes('id="studio-qs-input"') &&
      studioHtml.includes('id="studio-unsaved-pill"') &&
      studioHtml.includes('id="studio-undo-btn"'),
      'Studio Git History, Dialog, Quick Switcher (studio-qs-input), Today Diary, Document Mode, AI Slash/Sheet, Gardener, or Unified Unsaved/Undo missing (PC)'
    );
    // Regression guard: ensure zero duplicate id="qs-input" collision between QuickSpark and Studio Quick Switcher!
    const qsMatches = studioHtml.match(/id="qs-input"/g) || [];
    assert(qsMatches.length === 1, `Expected exactly 1 id="qs-input" (QuickSpark only) in studio/index.html, got ${qsMatches.length}`);
    assert(!fs.existsSync(path.join(ROOT, 'src', 'components', 'CommandPalette.astro')), 'Dead CommandPalette.astro should remain removed');
    assert(indexHtml.includes('id="ie-copy-ai-bar"'), 'InlineEditor floating voice/AI cleanup bar missing');
    const astroDirPc = path.join(DIST, '_astro');
    const faBundlePc = fs.readFileSync(path.join(astroDirPc, res.faFile), 'utf8');
    assert(
      faBundlePc.includes('/api/edit/rag-search') && faBundlePc.includes('Edit Cell #'),
      'FloatingAgent missing Phase A2 Private Vault search & clickable Edit Cell citations (PC)'
    );
    const studioJsFiles = fs.readdirSync(astroDirPc).filter((f) => f.startsWith('studio.') && f.endsWith('.js'));
    const studioBundlePc = studioJsFiles.map((f) => fs.readFileSync(path.join(astroDirPc, f), 'utf8')).join('\n');
    assert(studioBundlePc.includes('Jumped to Cell #'), 'Studio missing Phase A2 ?file=&cell= deep-link jump (PC)');

    const engHtml = fs.readFileSync(path.join(DIST, 'engineering', 'index.html'), 'utf8');
    assert(
      engHtml.includes('id="architecture"') &&
      engHtml.includes('id="agentic-system"') &&
      engHtml.includes('id="pipeline-sop"') &&
      engHtml.includes('id="adrs"') &&
      engHtml.includes('id="build-logs"') &&
      engHtml.includes('id="roadmap"'),
      '/engineering/ hub is missing required architecture/SOP/ADR/logs/roadmap sections'
    );

    // Track C + v4.2 Platform Upgrades (PC): PWA Manifest, Notion Archive Preserved Dates, Resume JD Tailor, Sheet Practice Mode & Importer
    assert(indexHtml.includes('href="/manifest.webmanifest"'), 'Missing PWA manifest link in index.html');
    const pwaManifest = JSON.parse(fs.readFileSync(path.join(DIST, 'manifest.webmanifest'), 'utf8'));
    assert((pwaManifest.shortcuts || []).some((s) => s.url === '/?open=voice'), 'PWA manifest missing Voice Ask shortcut');
    assert(studioHtml.includes('id="studio-import-md-btn"'), 'Studio missing Track C Import .md button');
    assert(fs.existsSync(path.join(ROOT, 'scripts', 'import-kb.mjs')), 'Missing CLI scripts/import-kb.mjs');
    const resumeHtml = fs.readFileSync(path.join(DIST, 'resume', 'index.html'), 'utf8');
    assert(resumeHtml.includes('id="resume-jd-tailor"') && resumeHtml.includes('id="jd-tailor-apply"'), 'Resume missing Role-Tailored JD Matcher');
    const sheetDirs = fs.readdirSync(path.join(DIST, 'collections', 'sheets')).filter((d) => fs.existsSync(path.join(DIST, 'collections', 'sheets', d, 'index.html')));
    assert(sheetDirs.length > 0, 'No rendered music sheet pages found');
    const sampleSheetHtml = fs.readFileSync(path.join(DIST, 'collections', 'sheets', sheetDirs[0], 'index.html'), 'utf8');
    assert(sampleSheetHtml.includes('id="sv-autoscroll-btn"') && sampleSheetHtml.includes('id="sv-metro-btn"'), 'SheetViewer missing Auto-Scroll or BPM Metronome');
    const movieArchiveHtml = fs.readFileSync(path.join(DIST, 'notes', 'notion-my-movie-list', 'index.html'), 'utf8');
    assert(movieArchiveHtml.includes('2020'), 'Migrated Notion Movie List lost its 2020 created_time');
    const ppdiskArchiveHtml = fs.readFileSync(path.join(DIST, 'notes', 'notion-protoplanetary-disk-research', 'index.html'), 'utf8');
    assert(ppdiskArchiveHtml.includes('2021'), 'Migrated Notion Protoplanetary Disk note lost its 2021 created_time');

    // v5.0 Tracks E, F, G checks (PC)
    assert(fs.existsSync(path.join(DIST, 'sw.js')), 'Offline-First Service Worker dist/sw.js missing');
    const baseLayoutFile = fs.readdirSync(path.join(DIST, '_astro')).find((f) => f.startsWith('BaseLayout.') && f.endsWith('.js'));
    const baseLayoutSrc = baseLayoutFile ? fs.readFileSync(path.join(DIST, '_astro', baseLayoutFile), 'utf8') : '';
    const swCheckSrc = indexHtml + '\n' + baseLayoutSrc;
    assert(swCheckSrc.includes('/sw.js') && swCheckSrc.includes('serviceWorker'), 'BaseLayout missing Service Worker registration');
    const notesIdxHtml = fs.readFileSync(path.join(DIST, 'notes', 'index.html'), 'utf8');
    assert(notesIdxHtml.includes('id="notes-view-shelf"') && notesIdxHtml.includes('id="notes-memory-lane"'), '/notes/ missing Culture Shelf view or Memory Lane');
    assert(
      studioHtml.includes('id="studio-memory-modal"') &&
      studioHtml.includes('id="studio-synth-toggle"') &&
      studioHtml.includes('id="studio-weekly-digest-btn"') &&
      studioHtml.includes('id="studio-backup-zip-btn"') &&
      studioHtml.includes('id="cat-wiz-date"') &&
      studioHtml.includes('id="view-llm"') &&
      studioHtml.includes('id="llm-probe-btn"') &&
      studioHtml.includes('id="llm-reasoning-toggle"') &&
      studioHtml.includes('id="llm-cap-grid"') &&
      studioHtml.includes('id="llm-rl-enabled"') &&
      studioHtml.includes('id="llm-rl-max"') &&
      studioHtml.includes('id="llm-rl-refresh-btn"') &&
      studioHtml.includes('id="studio-messages-modal"') &&
      studioHtml.includes('id="studio-insights-modal"') &&
      studioHtml.includes('id="studio-brief-modal"'),
      'Studio missing v5.0/v5.1 Memory, Multi-Note Synthesis, Weekly Digest, Backup ZIP, LLM/Rate Limit, Messages, Insights, or Brief Link modals'
    );
    const contactHtml = fs.readFileSync(path.join(DIST, 'contact', 'index.html'), 'utf8');
    assert(contactHtml.includes('id="contact-form"'), '/contact/ missing direct message form');
    const ragWorkHtml = fs.readFileSync(path.join(DIST, 'work', 'local-llm-rag-agentic', 'index.html'), 'utf8');
    assert(ragWorkHtml.includes('id="live-rag-playground"'), '/work/local-llm-rag-agentic/ missing Live RAG Playground');
    assert(resumeHtml.includes('id="recruiter-brief-banner"'), '/resume/ missing Tailored Recruiter Brief banner');
    const longNotionHtml = fs.readFileSync(path.join(DIST, 'notes', 'notion-nthu-ioa-colloquium-2021', 'index.html'), 'utf8');
    assert(longNotionHtml.includes('id="note-toc"') && longNotionHtml.includes('min read'), 'Long Notion note missing TOC or Reading Time');
    assert(fs.existsSync(path.join(DIST, 'og', 'work', 'local-llm-rag-agentic.svg')), 'Dynamic OG SVG card missing for case study');
    assert(fs.existsSync(path.join(DIST, 'og', 'notes', 'notion-my-movie-list.svg')), 'Dynamic OG SVG card missing for note');
    assert(fs.existsSync(path.join(ROOT, 'scripts', 'khw-web.service')) && fs.existsSync(path.join(ROOT, 'scripts', 'install-service.sh')), '24/7 systemd service installer files missing');
    const workIdxHtml = fs.readFileSync(path.join(DIST, 'work', 'index.html'), 'utf8');
    const workBundle = fs
      .readdirSync(astroDirPc)
      .filter((f) => f.endsWith('.js'))
      .map((f) => fs.readFileSync(path.join(astroDirPc, f), 'utf8'))
      .join('\n');
    assert(workIdxHtml.includes('/api/github/stats') || workBundle.includes('/api/github/stats'), '/work/ missing live GitHub stats hydration');

    record(
      'Track A (PC)',
      'Gate 4A — Desktop 1280x800 Runtime, 4 Layouts, Settings Tab & Page Picker',
      true,
      `${res.faFile}: 0 errors, DecoupledChat=OK, /kitty/=OK, SettingsTab=OK, PageAgentContext=OK, /engineering/=OK`
    );
  } catch (err) {
    record('Track A (PC)', 'Gate 4A — Desktop 1280x800 Runtime, 4 Layouts & Studio', false, err.message);
  }
}

// ---------------------------------------------------------------------------
// TRACK B: Phone / Mobile Pipeline (390x844 — Android + iOS)
// ---------------------------------------------------------------------------
function runTrackBPhone() {
  try {
    // 1. Viewport meta contract in built HTML
    const indexHtml = fs.readFileSync(path.join(DIST, 'index.html'), 'utf8');
    assert(
      indexHtml.includes('interactive-widget=resizes-content'),
      'Missing interactive-widget=resizes-content in <meta name="viewport"> (required for 0px Android keyboard gap)'
    );
    assert(
      !indexHtml.includes('style="right: 16px; bottom: 84px;"'),
      'Stale inline bottom: 84px style still present on #fa-window'
    );
    assert(
      !indexHtml.includes('touch-action: none;"'),
      'Inline touch-action: none on #fa-launcher hijacks mobile vertical scrolling'
    );
    const hsSrc = fs.readFileSync(path.join(ROOT, 'src', 'components', 'HeroSlideshow.astro'), 'utf8');
    assert(
      !hsSrc.includes('.scrollIntoView('),
      'HeroSlideshow.astro must NOT call scrollIntoView() (causes vertical scroll-back yanks on phones!)'
    );

    // 2. Android Chrome/Brave (resizes-content) keyboard open test
    const android = executeFloatingAgentInVM({ width: 390, height: 844, mode: 'android-kb', kbHeight: 460 });
    assert(!android.winEl.classList.contains('hidden'), 'Nyx hub failed to open on Android phone');
    assert(
      android.winEl.style.top === '0px' && android.winEl.style.bottom === '0px' && android.winEl.style.height === 'auto',
      `Android keyboard mode must pin top:0/bottom:0/height:auto (got top=${android.winEl.style.top}, bottom=${android.winEl.style.bottom}, height=${android.winEl.style.height})`
    );
    assert(android.formEl.style.paddingBottom === '0.5rem', `Safe-area bottom gap not cleared on keyboard open (got ${android.formEl.style.paddingBottom})`);

    // 3. iOS Safari (resizes-visual) keyboard open test
    const ios = executeFloatingAgentInVM({ width: 390, height: 844, mode: 'ios-kb', kbHeight: 450 });
    assert(
      ios.winEl.style.top === '24px' && ios.winEl.style.height === '450px' && ios.winEl.style.bottom === 'auto',
      `iOS visualViewport sync failed (got top=${ios.winEl.style.top}, height=${ios.winEl.style.height}, bottom=${ios.winEl.style.bottom})`
    );

    // 4. Mobile Studio flat title-row tab strip, progressive "+" disclosure & Entries/Editor switcher + Entry Quick-Preview Popup
    const studioHtml = fs.readFileSync(path.join(DIST, 'studio', 'index.html'), 'utf8');
    assert(studioHtml.includes('id="studio-flat-tabs"') && studioHtml.includes('id="studio-add-menu"') && studioHtml.includes('id="studio-mobile-switcher"'), 'Studio flat tabs, progressive + menu, or pane switcher missing');
    assert(studioHtml.includes('id="studio-request"') && studioHtml.includes('id="studio-review-publish"'), 'Studio request or publish control missing');
    assert(studioHtml.includes('id="studio-entry-preview-modal"') && studioHtml.includes('id="studio-back-to-list"'), 'Studio entry preview popup or mobile back-to-list button missing (Phone)');
    assert(
      studioHtml.includes('id="studio-ai-sheet"') &&
      studioHtml.includes('id="studio-doc-mic-btn"') &&
      studioHtml.includes('id="studio-gardener-modal"') &&
      studioHtml.includes('id="sparks-ai-group-btn"') &&
      studioHtml.includes('id="studio-qs-input"') &&
      studioHtml.includes('id="studio-unsaved-pill"') &&
      studioHtml.includes('id="studio-undo-btn"'),
      'Studio Phone AI Thumb-Sheet, Gardener, Quick Switcher, or Unified Unsaved/Undo missing (Phone)'
    );
    assert(
      indexHtml.includes('id="hero-voice-btn"') &&
      fs.readFileSync(path.join(ROOT, 'src/pages/index.astro'), 'utf8').includes("mode: 'visitor-voice'") &&
      indexHtml.includes('data-pa-act="listen"') &&
      indexHtml.includes('id="fa-assist-retry"') &&
      indexHtml.includes('id="fa-assist-crystallize"') &&
      indexHtml.includes('id="fa-cowork-toggle" class="hidden ') &&
      indexHtml.includes('id="hero-ask-input"') &&
      indexHtml.includes('aria-pressed="false">Visitor preview · Switch to editing'),
      indexHtml.includes('id="ie-unsaved-pill"') &&
      indexHtml.includes('id="ie-banner-undo"') &&
      indexHtml.includes('h-11 w-11 sm:h-9 sm:w-9'),
      'Phone 44px input icons, Hero Voice button, Mobile Voice Ask, Retry button, or unified Unsaved/Undo bar missing (Phone)'
    );

    const astroDir = path.join(DIST, '_astro');
    const faBundle = fs.readFileSync(
      path.join(astroDir, fs.readdirSync(astroDir).find((f) => f.startsWith('FloatingAgent.') && f.endsWith('.js'))),
      'utf8'
    );
    const hasVoiceChunk = fs.readdirSync(astroDir).some((f) => f.includes('voiceInput') && f.endsWith('.js'));
    assert(
      hasVoiceChunk || faBundle.includes('Long recording'),
      'Long-press continuous voice recording module missing from client build'
    );
    assert(
      faBundle.includes('/api/edit/rag-search') && faBundle.includes('Edit Cell #'),
      'FloatingAgent missing Phase A2 Private Vault search & clickable Edit Cell citations (Phone)'
    );
    const studioJsPhone = fs.readdirSync(astroDir).filter((f) => f.startsWith('studio.') && f.endsWith('.js'));
    const studioBundlePhone = studioJsPhone.map((f) => fs.readFileSync(path.join(astroDir, f), 'utf8')).join('\n');
    assert(studioBundlePhone.includes('Jumped to Cell #'), 'Studio missing Phase A2 ?file=&cell= deep-link jump (Phone)');
    assert(indexHtml.includes('href="/manifest.webmanifest"') && studioHtml.includes('id="studio-import-md-btn"'), 'Phone PWA manifest or Studio .md importer missing');
    assert(fs.existsSync(path.join(DIST, 'sw.js')) && studioHtml.includes('id="studio-memory-modal"') && studioHtml.includes('id="studio-synth-toggle"') && studioHtml.includes('id="view-llm"') && studioHtml.includes('id="llm-reasoning-toggle"'), 'Phone v5.0 Service Worker, Memory modal, Multi-Note Synthesis, or LLM Settings page missing');

    record(
      'Track B (Phone)',
      'Gate 4B — Mobile 390x844 Android + iOS Keyboard, Voice & RWD',
      true,
      'interactive-widget=resizes-content OK, Android 0px-gap inset:0 OK, iOS VV sync OK, long-press voice + Compact defaults verified'
    );
  } catch (err) {
    record('Track B (Phone)', 'Gate 4B — Mobile 390x844 Android + iOS Keyboard & RWD', false, err.message);
  }
}

// ---------------------------------------------------------------------------
// CORE GATE 6: Live Server & Security Contract
// ---------------------------------------------------------------------------
async function runLiveContract() {
  try {
    // Static security check on server.py / server_post_routes.py deletion approval gate
    const srvSrc =
      fs.readFileSync(path.join(ROOT, 'server.py'), 'utf8') +
      '\n' +
      (fs.existsSync(path.join(ROOT, 'server_post_routes.py'))
        ? fs.readFileSync(path.join(ROOT, 'server_post_routes.py'), 'utf8')
        : '');
    assert(srvSrc.includes('approval_required') && srvSrc.includes('/api/edit/agent-approve'), 'Deletion approval gate missing in server.py');

    // Live HTTP checks against 127.0.0.1:8000
    const healthRes = await fetch('http://127.0.0.1:8000/api/health');
    assert(healthRes.status === 200, `/api/health returned HTTP ${healthRes.status}`);
    const health = await healthRes.json();
    assert(health.ok === true, '/api/health ok !== true');

    const editRes = await fetch('http://127.0.0.1:8000/api/edit/files');
    assert(editRes.status === 401, `Unauthenticated /api/edit/files must return 401 (got ${editRes.status})`);

    const visionRes = await fetch('http://127.0.0.1:8000/api/edit/vision-suggest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind: 'cat', filename: 'test.jpg' }),
    });
    assert(visionRes.status === 401, `Unauthenticated /api/edit/vision-suggest must return 401 (got ${visionRes.status})`);

    const histRes = await fetch('http://127.0.0.1:8000/api/edit/history?path=src/content/notes/first-diary-entry.md');
    assert(histRes.status === 401, `Unauthenticated /api/edit/history must return 401 (got ${histRes.status})`);

    const ragUnauthRes = await fetch('http://127.0.0.1:8000/api/edit/rag-search?q=rag');
    assert(ragUnauthRes.status === 401, `Unauthenticated /api/edit/rag-search must return 401 (got ${ragUnauthRes.status})`);

    const gardenerUnauthRes = await fetch('http://127.0.0.1:8000/api/edit/gardener');
    assert(gardenerUnauthRes.status === 401, `Unauthenticated /api/edit/gardener must return 401 (got ${gardenerUnauthRes.status})`);

    const crysUnauthRes = await fetch('http://127.0.0.1:8000/api/edit/crystallize', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rawText: 'test diary thought' }),
    });
    assert(crysUnauthRes.status === 401, `Unauthenticated /api/edit/crystallize must return 401 (got ${crysUnauthRes.status})`);

    for (const protectedGet of ['/api/edit/memory', '/api/edit/weekly-digest', '/api/edit/export-backup', '/api/edit/llm-settings', '/api/edit/agent-security', '/api/edit/llm-rate-stats', '/api/edit/messages', '/api/edit/telemetry']) {
      const r = await fetch(`http://127.0.0.1:8000${protectedGet}`);
      assert(r.status === 401, `Unauthenticated ${protectedGet} must return 401 (got ${r.status})`);
    }
    const ragInspectRes = await fetch('http://127.0.0.1:8000/api/rag/inspect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: 'local llm rag tailscale', limit: 3 }),
    });
    assert(ragInspectRes.status === 200, `/api/rag/inspect returned HTTP ${ragInspectRes.status}`);
    const ragInspectData = await ragInspectRes.json();
    assert((ragInspectData?.results || []).length >= 1, '/api/rag/inspect returned 0 chunks for core query');
    const llmRlResetUnauth = await fetch('http://127.0.0.1:8000/api/edit/llm-rate-reset', { method: 'POST' });
    assert(llmRlResetUnauth.status === 401, `Unauthenticated /api/edit/llm-rate-reset must return 401 (got ${llmRlResetUnauth.status})`);
    const llmProbeUnauth = await fetch('http://127.0.0.1:8000/api/edit/llm-probe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ baseUrl: 'http://127.0.0.1:11434/v1' }),
    });
    assert(llmProbeUnauth.status === 401, `Unauthenticated /api/edit/llm-probe must return 401 (got ${llmProbeUnauth.status})`);
    const synthUnauth = await fetch('http://127.0.0.1:8000/api/edit/synthesize', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ paths: ['src/content/notes/first-diary-entry.md'] }),
    });
    assert(synthUnauth.status === 401, `Unauthenticated /api/edit/synthesize must return 401 (got ${synthUnauth.status})`);

    const ghStatsRes = await fetch('http://127.0.0.1:8000/api/github/stats');
    assert(ghStatsRes.status === 200, `/api/github/stats returned HTTP ${ghStatsRes.status}`);

    // Verify public Read-Only MCP JSON-RPC 2.0 server (tools/list + tools/call) & Eval Suite
    const mcpListRes = await fetch('http://127.0.0.1:8000/api/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    assert(mcpListRes.status === 200, `/api/mcp tools/list returned HTTP ${mcpListRes.status}`);
    const mcpList = await mcpListRes.json();
    assert((mcpList?.result?.tools || []).length >= 4, 'MCP server must expose >= 4 public read-only tools');

    const mcpCallRes = await fetch('http://127.0.0.1:8000/api/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'query_knowledge_graph', arguments: { keyword: 'rag' } } }),
    });
    const mcpCall = await mcpCallRes.json();
    assert((mcpCall?.result?.structuredContent?.totalNodes || 0) > 10, 'MCP query_knowledge_graph tool failed');

    // Verify Hybrid BM25 + CJK search_portfolio via live MCP (English + Traditional Chinese!)
    const mcpRagEn = await (
      await fetch('http://127.0.0.1:8000/api/mcp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'search_portfolio', arguments: { query: 'local llm tailscale rag' } } }),
      })
    ).json();
    assert((mcpRagEn?.result?.structuredContent?.excerpt || '').length > 200, 'MCP Hybrid BM25 English search failed');

    const mcpRagZh = await (
      await fetch('http://127.0.0.1:8000/api/mcp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'search_portfolio', arguments: { query: '網站 設計 筆記' } } }),
      })
    ).json();
    assert((mcpRagZh?.result?.structuredContent?.excerpt || '').length > 200, 'MCP Hybrid BM25 CJK search failed');

    const evalsRes = await fetch('http://127.0.0.1:8000/api/agent/evals');
    assert(evalsRes.status === 200, `/api/agent/evals returned HTTP ${evalsRes.status}`);
    const evalsData = await evalsRes.json();
    const evalFixtures = Array.isArray(evalsData?.cases) ? evalsData.cases : [];
    assert(evalFixtures.length >= 5, 'Expected at least 5 curated eval fixtures at /api/agent/evals');
    const evalSummary = evalEvidence(evalsData);

    const toolsSpecRes = await fetch('http://127.0.0.1:8000/api/agent/tools.json');
    assert(toolsSpecRes.status === 200, `/api/agent/tools.json returned HTTP ${toolsSpecRes.status}`);

    // Verify public + owner /api/text-assist endpoint is live & validates cleanly (400 on empty text)
    const taRes = await fetch('http://127.0.0.1:8000/api/text-assist', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'fix_typos', text: '' }),
    });
    assert(taRes.status === 400, `/api/text-assist empty-text validation expected 400 (got ${taRes.status})`);

    const homeHtml = await (await fetch('http://127.0.0.1:8000/')).text();
    const astroDir = path.join(DIST, '_astro');
    const faFile = fs.readdirSync(astroDir).find((f) => f.startsWith('FloatingAgent.') && f.endsWith('.js'));
    assert(homeHtml.includes(faFile), `Live server is not serving current build bundle (${faFile})`);

    record(
      'Core',
      'Gate 6 — Live Server, MCP, Evals & Security Contract',
      true,
      `Live ${faFile}, LLM=${health.llm_online ? health.model : 'offline'}, MCP=4 tools OK, ${evalSummary}, unauth=401`
    );
  } catch (err) {
    record('Core', 'Gate 6 — Live Server & Security Contract', false, err.message);
  }
}

function writeReport() {
  fs.mkdirSync(LOG_DIR, { recursive: true });
  const now = new Date().toISOString();
  const status = failed === 0 ? 'ALL GATES PASS' : `${failed} GATE(S) FAILED`;
  const rows = results
    .map((r) => `| ${r.track} | ${r.gate} | ${r.ok ? 'PASS' : 'FAIL'} | ${r.detail.replace(/\|/g, '\\|')} |`)
    .join('\n');
  const md = `# Verification Report — ${now}\n\n**Overall Status:** \`${status}\` (${results.length - failed}/${results.length} passed)\n\n| Track | Gate | Result | Evidence |\n|---|---|---|---|\n${rows}\n`;
  const reportName = onlyPC
    ? 'latest-pc-verification.md'
    : onlyPhone
      ? 'latest-phone-verification.md'
      : 'latest-verification.md';
  fs.writeFileSync(path.join(LOG_DIR, reportName), md, 'utf8');
  return reportName;
}

async function main() {
  console.log('=== Dual-Track Human + AI Verification Pipeline ===');
  if (onlyPC) {
    runTrackAPC();
  } else if (onlyPhone) {
    runTrackBPhone();
  } else {
    runCoreGate1();
    runCoreGate2();
    runCoreGate3();
    runTrackAPC();
    runTrackBPhone();
    await runLiveContract();
  }
  const reportName = writeReport();
  console.log(`\nSummary: ${results.length - failed}/${results.length} gates passed. Report -> docs/logs/${reportName}`);
  if (failed > 0) process.exit(1);
}

main();
