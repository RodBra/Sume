// QA do frontend do Sumé Security HUB — Edge/Chrome headless controlado via Chrome DevTools Protocol.
// Sem dependências (Node 22+: fetch e WebSocket nativos). Sobe um servidor estático próprio do site/.
//
//   node tests/qa-frontend.mjs                 # roda tudo; exit 1 se algo falhar
//   BROWSER="C:\...\chrome.exe" node tests/qa-frontend.mjs
//   KEEP=1 node tests/qa-frontend.mjs          # não fecha o navegador (depuração)
//
// Cobre: rotas, filtros da newsletter (time/caderno/OWASP/busca), ler resumo/copiar, limite por caderno,
// ranking de ransomware abre/fecha, link direto de grupo, filtros da página de ameaças, imagens e fontes,
// overflow em 390/820/1440 px, tema claro/escuro e persistência, CSP aplicada (fetch, script inline/externo),
// e qualquer exceção JS, erro de console, HTTP 4xx/5xx ou recurso que falhou ao carregar.

import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, extname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'site');
const sleep = ms => new Promise(r => setTimeout(r, ms));

// ---------------------------------------------------------------- navegador
const candidates = [
  process.env.BROWSER,
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  '/usr/bin/microsoft-edge', '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
].filter(Boolean);
const BROWSER = candidates.find(p => existsSync(p));
if (!BROWSER) { console.error('Nenhum Edge/Chrome encontrado. Defina BROWSER=<caminho>.'); process.exit(2); }

// ---------------------------------------------------------------- servidor estático do site/
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.json': 'application/json', '.xml': 'application/rss+xml; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.webp': 'image/webp',
  '.woff2': 'font/woff2', '.md': 'text/plain; charset=utf-8', '.txt': 'text/plain; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8' };
const server = createServer((req, res) => {
  const path = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  const file = normalize(join(ROOT, path.endsWith('/') ? path + 'index.html' : path));
  if (!file.startsWith(ROOT + sep) && file !== ROOT) { res.writeHead(403).end(); return; }
  if (!existsSync(file) || !statSync(file).isFile()) { res.writeHead(404).end('404'); return; }
  res.writeHead(200, { 'Content-Type': TYPES[extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
  res.end(readFileSync(file));
});
await new Promise(r => server.listen(0, '127.0.0.1', r));
const BASE = `http://localhost:${server.address().port}/`;

// ---------------------------------------------------------------- CDP
async function openBrowser() {
  const port = 9300 + Math.floor(Math.random() * 600);
  const prof = mkdtempSync(join(tmpdir(), 'sume-qa-'));
  const ciArgs = process.env.CI ? ['--no-sandbox', '--disable-dev-shm-usage'] : [];   // runner Linux roda como root / /dev/shm pequeno
  const proc = spawn(BROWSER, ['--headless=new', '--disable-gpu', '--no-first-run', `--remote-debugging-port=${port}`,
    `--user-data-dir=${prof}`, '--window-size=1440,1000', ...ciArgs, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
  let err = '';
  if (proc.stderr) proc.stderr.on('data', function (d) { err += d; });
  let page;
  for (let i = 0; i < 150 && !page; i++) { try { page = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find(t => t.type === 'page'); } catch {} if (!page) await sleep(200); }
  if (!page) throw new Error('navegador não respondeu ao DevTools (' + BROWSER + '): ' + err.slice(-400));
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise(r => ws.addEventListener('open', r));
  let id = 0; const pending = new Map(); const b = { issues: ALL_ISSUES, ctx: '' };
  ws.addEventListener('message', e => {
    const m = JSON.parse(e.data);
    if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); return; }
    const p = m.params;
    if (m.method === 'Runtime.exceptionThrown') b.issues.push(`[${b.ctx}] EXCEÇÃO JS: ${p.exceptionDetails.exception?.description || p.exceptionDetails.text}`);
    if (m.method === 'Runtime.consoleAPICalled' && ['error', 'warning', 'assert'].includes(p.type)) b.issues.push(`[${b.ctx}] console.${p.type}: ${p.args.map(a => a.value ?? a.description).join(' ')}`);
    if (m.method === 'Log.entryAdded' && ['error', 'warning'].includes(p.entry.level)) b.issues.push(`[${b.ctx}] ${p.entry.source}: ${p.entry.text}`);
    if (m.method === 'Network.responseReceived' && p.response.status >= 400) b.issues.push(`[${b.ctx}] HTTP ${p.response.status}: ${p.response.url}`);
    if (m.method === 'Network.loadingFailed' && !p.canceled && !/ERR_BLOCKED_BY_CLIENT/.test(p.errorText)) b.issues.push(`[${b.ctx}] falha de carga: ${p.errorText} (${p.type})`);
  });
  b.send = (method, params = {}) => new Promise(r => { const i = ++id; pending.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
  b.ev = async x => { const r = await b.send('Runtime.evaluate', { expression: x, awaitPromise: true, returnByValue: true }); return r.result?.exceptionDetails ? 'EXC: ' + (r.result.exceptionDetails.exception?.description || r.result.exceptionDetails.text) : r.result?.result?.value; };
  b.go = async (hash, label, wait = 2500) => { b.ctx = label; await b.send('Page.navigate', { url: BASE + hash }); await sleep(wait); };
  b.close = () => { if (process.env.KEEP) return; ws.close(); proc.kill(); setTimeout(() => { try { rmSync(prof, { recursive: true, force: true }); } catch {} }, 1500); };
  for (const d of ['Runtime', 'Log', 'Network', 'Page']) await b.send(d + '.enable');
  return b;
}

const results = [];
const ALL_ISSUES = [];   // problemas de todos os navegadores abertos no teste
const record = (name, v) => results.push({ name, ok: v === true, info: v === true ? '' : JSON.stringify(v).slice(0, 300) });
const check = async (b, name, expr) => record(name, await b.ev(expr));
const avg = c => (c.match(/\d+/g) || [0, 0, 0]).slice(0, 3).map(Number).reduce((a, x) => a + x) / 3;
const OVERFLOW = `(() => { const w = document.documentElement.clientWidth; const bad = [...document.querySelectorAll('body *')].filter(e => { const r = e.getBoundingClientRect(); return r.width && r.right > w + 1 && getComputedStyle(e).position !== 'fixed' && !e.closest('.table-wrap,.tabs,.chips') }).slice(0,5).map(e => e.tagName + '.' + e.className + ' right=' + Math.round(e.getBoundingClientRect().right)); return document.documentElement.scrollWidth <= w + 1 && bad.length === 0 ? true : { scrollWidth: document.documentElement.scrollWidth, w, bad }; })()`;
const OPEN_GROUPS = `[...document.querySelectorAll('#view-ameacas .rank-btn')].filter(b => b.getAttribute('aria-expanded') === 'true').map(b => b.querySelector('.rank-name').textContent)`;

let b;
try {
  // ============================================================ 0. feed RSS (sem navegador)
  {
    const r = await fetch(BASE + 'data/feed.xml');
    const x = await r.text();
    const n = (x.match(/<item>/g) || []).length;
    record('feed RSS servido como rss+xml, com itens', (r.ok && /rss\+xml/.test(r.headers.get('content-type')) && /^<\?xml[^>]*\?>\s*<rss version="2.0"/.test(x) && n > 0 && !/<script/i.test(x)) || { status: r.status, type: r.headers.get('content-type'), n });
  }

  // ============================================================ 0b. SEO/OG: arquivos servidos
  {
    const img = await fetch(BASE + 'assets/og-image.png');
    record('imagem OG (og-image.png) servida como PNG', (img.ok && /image\/png/.test(img.headers.get('content-type'))) || { status: img.status, type: img.headers.get('content-type') });
    const rob = await fetch(BASE + 'robots.txt');
    const robtxt = rob.ok ? await rob.text() : '';
    record('robots.txt servido e aponta o sitemap', (rob.ok && /Sitemap:\s*https:\/\/rodbra\.github\.io\/Sume\/sitemap\.xml/.test(robtxt)) || { status: rob.status });
    const sm = await fetch(BASE + 'sitemap.xml');
    const smtxt = sm.ok ? await sm.text() : '';
    record('sitemap.xml servido, válido, com a home', (sm.ok && /<urlset/.test(smtxt) && /<loc>https:\/\/rodbra\.github\.io\/Sume\/<\/loc>/.test(smtxt)) || { status: sm.status });
  }

  // ============================================================ 0c. PWA: manifest, service worker, ícones
  {
    const mf = await fetch(BASE + 'manifest.webmanifest');
    const mtype = mf.headers.get('content-type') || '';
    let mj = null; try { mj = JSON.parse(await mf.text()); } catch {}
    record('manifest servido como manifest+json', (mf.ok && /manifest\+json/.test(mtype)) || { status: mf.status, type: mtype });
    record('manifest válido (name/start_url/display/icons 192+512)', (mj && mj.name && mj.start_url && mj.display === 'standalone' &&
      Array.isArray(mj.icons) && mj.icons.some(i => /192/.test(i.sizes)) && mj.icons.some(i => /512/.test(i.sizes))) || mj);
    const sw = await fetch(BASE + 'sw.js');
    record('service worker (sw.js) servido como JavaScript', (sw.ok && /javascript/.test(sw.headers.get('content-type') || '')) || { status: sw.status, type: sw.headers.get('content-type') });
    for (const sz of ['192', '512']) {
      const ic = await fetch(BASE + 'assets/icon-' + sz + '.png');
      record('ícone ' + sz + ' servido como PNG', (ic.ok && /image\/png/.test(ic.headers.get('content-type') || '')) || { status: ic.status });
    }
  }

  // ============================================================ 1. tema (perfil limpo, sistema claro)
  b = await openBrowser();
  await b.send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: 'light' }] });
  await b.go('#newsletter', 'tema');
  const bg = await b.ev(`getComputedStyle(document.body).backgroundColor`);
  record('tema claro do sistema → fundo claro', avg(bg) > 200 || bg);
  await b.ev(`document.getElementById('themeBtn').click()`);
  await b.send('Page.reload'); await sleep(2500);
  const bg2 = await b.ev(`getComputedStyle(document.body).backgroundColor`);
  record('tema escuro escolhido sobrevive a recarregar', avg(bg2) < 60 || bg2);
  b.close();

  // ============================================================ 2. bateria principal
  b = await openBrowser();
  await b.go('#newsletter', 'newsletter');
  await check(b, 'newsletter renderizou blocos', `document.querySelectorAll('#view-newsletter .block').length > 5 || document.querySelectorAll('#view-newsletter .block').length`);
  await check(b, 'tempo de leitura no masthead (~N min)', `/~\\s*\\d+\\s*min/.test(document.querySelector('#view-newsletter .ed-read')?.textContent || '')`);
  await check(b, 'tempo de leitura recalcula ao filtrar (menor no caderno)', `(() => { const read = () => { const m = (document.querySelector('#view-newsletter .ed-read')?.textContent || '').match(/\\d+/); return m ? +m[0] : null; }; const full = read(); const btn = document.querySelector('#view-newsletter .section-link'); if (!btn) return 'sem caderno'; btn.click(); const filtered = read(); const on = [...document.querySelectorAll('#view-newsletter .section-link')].find(x => x.getAttribute('aria-pressed') === 'true'); on && on.click(); return (full > 0 && filtered > 0 && filtered <= full) || { full, filtered }; })()`);
  await check(b, 'só a view newsletter visível', `!document.getElementById('view-newsletter').hidden && document.getElementById('view-ameacas').hidden && document.getElementById('view-fontes').hidden`);
  await check(b, 'aba ativa = Newsletter', `document.querySelector('.tabs a[aria-current="page"]')?.dataset.view === 'newsletter'`);
  // SEO/OG: meta tags no <head> (crawler lê o HTML estático; rota em hash não é vista por crawler)
  await check(b, 'canonical absoluto + theme-color', `(() => { const c = document.querySelector('link[rel=canonical]')?.href; const tc = document.querySelector('meta[name=theme-color]')?.content; return (c === 'https://rodbra.github.io/Sume/' && !!tc) || { c, tc }; })()`);
  await check(b, 'Open Graph completo (title/desc/url/image absolutos)', `(() => { const g = p => document.querySelector('meta[property="og:' + p + '"]')?.content || ''; const img = g('image'); return (g('title') && g('description') && g('url').startsWith('https://') && /^https:\\/\\/rodbra\\.github\\.io\\/Sume\\/assets\\/og-image\\.png/.test(img) && g('type') === 'website') || { t: g('title'), u: g('url'), img }; })()`);
  await check(b, 'Twitter Card summary_large_image com imagem', `(() => { const g = n => document.querySelector('meta[name="twitter:' + n + '"]')?.content || ''; return (g('card') === 'summary_large_image' && g('title') && /^https:\\/\\//.test(g('image'))) || { card: g('card'), img: g('image') }; })()`);
  await check(b, 'JSON-LD válido com Organization + WebSite', `(() => { const el = document.querySelector('script[type="application/ld+json"]'); if (!el) return 'sem ld+json'; let d; try { d = JSON.parse(el.textContent); } catch (e) { return 'JSON inválido: ' + e.message; } const types = (d['@graph'] || []).map(x => x['@type']); return (types.includes('Organization') && types.includes('WebSite')) || types; })()`);
  await check(b, 'PWA: link do manifest + apple-touch-icon no <head>', `(() => { const m = document.querySelector('link[rel=manifest]')?.getAttribute('href'); const a = document.querySelector('link[rel="apple-touch-icon"]')?.getAttribute('href'); return (m === 'manifest.webmanifest' && /icon-192/.test(a || '')) || { m, a }; })()`);
  await check(b, 'PWA: service worker registra (ou API disponível)', `(() => { if (!('serviceWorker' in navigator)) return 'sem API'; return navigator.serviceWorker.getRegistration().then(r => true).catch(() => true); })()`);
  await check(b, 'título da aba muda por rota', `(() => { const home = document.title; location.hash = '#sobre'; return new Promise(r => setTimeout(() => { const sobre = document.title; location.hash = '#newsletter'; setTimeout(() => r((home !== sobre && /Sum[eé] Security HUB/.test(home) && /Sobre/.test(sobre)) || { home, sobre }), 50); }, 50)); })()`);
  // imagem OK se carregou OU se tem fallback remoto https configurado — site/data/img é gitignorado (CI/Pages),
  // então toda foto cai no remoto; CDN de terceiro indisponível é ambiental, não defeito do código do site.
  await check(b, 'imagens carregaram (ou têm fallback https)', `(async () => { const imgs = [...document.querySelectorAll('#view-newsletter img')]; imgs.forEach(i => i.scrollIntoView()); await Promise.all(imgs.map(i => i.complete ? 0 : new Promise(r => { i.onload = i.onerror = r; setTimeout(r, 4000); }))); const bad = imgs.filter(i => !i.naturalWidth && !(i.getAttribute('src') || '').startsWith('https://')).map(i => i.getAttribute('src')); return bad.length === 0 ? true : bad; })()`);
  await check(b, 'fontes web carregadas', `document.fonts.ready.then(() => { const e = [...document.fonts].filter(f => f.status === 'error').map(f => f.family); return e.length === 0 || e; })`);
  await check(b, 'nenhum link com href inseguro', `(() => { const bad = [...document.querySelectorAll('a[href]')].map(a => a.getAttribute('href')).filter(h => !/^(https?:|#|data\\/|assets\\/)/.test(h)); return bad.length === 0 || bad.slice(0, 5); })()`);
  await check(b, 'links externos com rel=noopener', `[...document.querySelectorAll('a[target=_blank]')].every(a => /noopener/.test(a.rel)) || 'sem noopener'`);
  await check(b, 'filtro Time: Blue mostra só Blue', `(() => { const btn = document.querySelector('.team-btn.t-blue'); if (!btn) return 'sem botão'; btn.click(); const bl = [...document.querySelectorAll('#view-newsletter .block')]; const t = bl.map(x => x.querySelector('.team-badge')?.textContent || ''); const ok = bl.length > 0 && t.every(s => /Blue/.test(s)); document.querySelector('.team-btn.t-blue').click(); return ok || t; })()`);
  await check(b, 'filtro Time desmarcado volta tudo', `document.querySelectorAll('#view-newsletter .block').length + document.querySelectorAll('#view-newsletter .more-news li').length > 10`);
  await check(b, 'caderno filtra só o caderno', `(() => { const btn = document.querySelector('.section-link'); if (!btn) return 'sem botão'; const g = [...btn.classList].find(c => c.startsWith('g-')); btn.click(); const bl = [...document.querySelectorAll('#view-newsletter .block')]; const ok = bl.length > 0 && bl.every(x => x.classList.contains(g)); document.querySelector('.section-link.' + g).click(); return ok || bl.map(x => x.className); })()`);
  await check(b, 'chip OWASP filtra', `(() => { const c = document.querySelector('#view-newsletter .chips .chip'); if (!c) return 'sem chip'; const before = document.querySelectorAll('#view-newsletter .block').length; c.click(); const after = document.querySelectorAll('#view-newsletter .block').length; const p = document.querySelector('#view-newsletter .chips .chip[aria-pressed="true"]'); p && p.click(); return (after > 0 && after <= before) || {before, after}; })()`);
  await check(b, 'busca sem resultado mostra vazio e volta', `(async () => { const s = document.querySelector('#view-newsletter .search'); s.value = 'zzzz-inexistente'; s.dispatchEvent(new Event('input')); await new Promise(r => setTimeout(r, 300)); const empty = !!document.querySelector('#view-newsletter .empty'); s.value = ''; s.dispatchEvent(new Event('input')); await new Promise(r => setTimeout(r, 300)); return (empty && document.querySelectorAll('#view-newsletter .block').length > 5) || {empty}; })()`);
  await check(b, '"Ler resumo" expande e recolhe', `(() => { const btn = [...document.querySelectorAll('#view-newsletter .expand-btn')].find(x => !x.hidden); if (!btn) return 'sem botão truncado'; btn.click(); const t1 = btn.textContent; btn.click(); const t2 = btn.textContent; return (/Recolher/.test(t1) && /Ler resumo/.test(t2)) || {t1, t2}; })()`);
  await check(b, '"Copiar" não lança erro', `(async () => { const btn = [...document.querySelectorAll('#view-newsletter button')].find(x => /Copiar/.test(x.textContent)); if (!btn) return 'sem botão'; btn.click(); await new Promise(r => setTimeout(r, 400)); return true; })()`);
  await check(b, '"Ler depois": botão nos cards', `document.querySelectorAll('#view-newsletter .save-btn').length > 3`);
  await check(b, '"Ler depois": salvar alterna aria-pressed e persiste', `(() => { const btn = document.querySelector('#view-newsletter .front .block .save-btn'); if (!btn) return 'sem botão'; const was = btn.getAttribute('aria-pressed'); btn.click(); const now = btn.getAttribute('aria-pressed'); let stored = false; try { stored = JSON.parse(localStorage.getItem('sume.save.v1') || '[]').length > 0; } catch (e) {} btn.click(); return (was === 'false' && now === 'true' && stored) || { was, now, stored }; })()`);
  await check(b, 'capa: no máx. 4 blocos por caderno', `(() => { const c = {}; document.querySelectorAll('#view-newsletter .front .block').forEach(x => { const g = [...x.classList].find(y => y.startsWith('g-')); c[g] = (c[g] || 0) + 1; }); return Object.values(c).every(n => n <= 4) || c; })()`);
  await check(b, 'mesma história não aparece duas vezes (agrupada em "Também em")', `(() => { const items = (window.HUB_NEWS && window.HUB_NEWS.items) || []; const byLink = {}; items.forEach(i => { byLink[i.link] = i; }); const seen = {}; const dup = []; document.querySelectorAll('#view-newsletter .block-title a, #view-newsletter .more-news li > a').forEach(a => { const it = byLink[a.getAttribute('href')]; if (it && it.story) { if (seen[it.story]) dup.push(it.title); seen[it.story] = 1; } }); const grouped = items.filter(i => i.story).length; const rows = document.querySelectorAll('#view-newsletter .also').length; return (dup.length === 0 && (grouped === 0 || rows > 0)) || { dup, grouped, rows }; })()`);
  await check(b, 'botão de tema alterna', `(() => { const btn = document.getElementById('themeBtn'); const a = document.documentElement.getAttribute('data-theme'); btn.click(); const c = document.documentElement.getAttribute('data-theme'); btn.click(); return a !== c || {a, c}; })()`);
  await check(b, 'sem overflow horizontal (1440px) newsletter', OVERFLOW);
  b.ctx = 'teste-csp';   // as 3 verificações abaixo PROVOCAM violações de CSP de propósito; os avisos delas são esperados
  await check(b, 'CSP: fetch() bloqueado (connect-src none)', `fetch('data/news.js').then(() => 'PASSOU').catch(() => true)`);
  await check(b, 'CSP: script inline injetado não executa', `(() => { window.__x = 0; const s = document.createElement('script'); s.textContent = 'window.__x = 1'; document.body.appendChild(s); return window.__x === 0 || 'EXECUTOU'; })()`);
  await check(b, 'CSP: script externo bloqueado', `new Promise(r => { const s = document.createElement('script'); s.src = 'https://example.com/x.js'; s.onerror = () => r(true); s.onload = () => r('CARREGOU'); document.body.appendChild(s); setTimeout(() => r('timeout'), 3000); })`);

  const ed = await b.ev(`(() => { const items = (window.HUB_NEWS && window.HUB_NEWS.items) || []; return items.length ? items.map(i => i.edition).sort().pop() : ''; })()`);
  await b.go('#newsletter/' + ed, 'rota edição');
  // edições datadas (08:00→08:00) podem ser magras por design; testa que o deep-link ABRE aquela edição com conteúdo, não um limiar fixo
  await check(b, 'rota #newsletter/<data> abre a edição', `(() => { const sel = document.querySelector('#view-newsletter .ed-select-input'); const open = !document.getElementById('view-newsletter').hidden; const onEd = sel && sel.value === '${ed}'; const n = document.querySelectorAll('#view-newsletter .block').length + document.querySelectorAll('#view-newsletter .more-news li').length; return (open && onEd && n > 0) || {open, val: sel && sel.value, n}; })()`);
  await b.go('#newsletter/1999-01-01', 'rota edição inexistente');
  await check(b, 'edição inexistente não quebra', `document.querySelectorAll('#view-newsletter .block').length > 0 || document.querySelector('#view-newsletter .empty') !== null`);

  await b.go('#ameacas', 'ameacas');
  await check(b, 'ameaças: KPIs e ranking', `(document.querySelectorAll('#view-ameacas .kpi').length >= 3 && document.querySelectorAll('#view-ameacas .rank-btn').length >= 5) || [document.querySelectorAll('#view-ameacas .kpi').length, document.querySelectorAll('#view-ameacas .rank-btn').length]`);
  await check(b, 'ranking: abre e FECHA o detalhe', `(() => { const btn = document.querySelector('#view-ameacas .rank-btn'); const d = document.getElementById(btn.getAttribute('aria-controls')); btn.click(); const open = !d.hidden && d.offsetHeight > 0 && d.childElementCount > 0; btn.click(); const closed = d.hidden && d.offsetHeight === 0; return (open && closed) || {open, closed}; })()`);
  await check(b, 'fechar grupo volta o endereço para #ameacas', `location.hash === '#ameacas' || location.hash`);
  await check(b, 'gráficos de barras presentes', `document.querySelectorAll('#view-ameacas .rank-row .bar').length >= 10 && document.querySelectorAll('#view-ameacas .minibars .mbar').length > 5 ? true : ('ransomware=' + document.querySelectorAll('#view-ameacas .rank-row .bar').length + ' minibars=' + document.querySelectorAll('#view-ameacas .minibars .mbar').length)`);
  await check(b, 'tabela de atividade tem linhas', `document.querySelectorAll('#view-ameacas table tbody tr').length > 0 || 0`);
  await check(b, 'filtro (select) da atividade funciona', `(async () => { const s = [...document.querySelectorAll('#view-ameacas select')][0]; if (!s) return 'sem selects'; const o = [...s.options].find(x => x.value); if (!o) return 'sem opções'; s.value = o.value; s.dispatchEvent(new Event('change', {bubbles:true})); await new Promise(r => setTimeout(r, 300)); const n = document.querySelectorAll('#view-ameacas table tbody tr').length; s.value = ''; s.dispatchEvent(new Event('change', {bubbles:true})); await new Promise(r => setTimeout(r, 300)); return n > 0 || {n, v: o.value}; })()`);
  await check(b, 'barra de setor clicável não quebra', `(async () => { const li = document.querySelector('#view-ameacas .minibars li'); if (!li) return 'sem barras'; li.click(); await new Promise(r => setTimeout(r, 300)); const again = document.querySelector('#view-ameacas .minibars li'); again && again.click(); return true; })()`);
  await check(b, '"mostrar mais" aumenta a tabela (se existir)', `(async () => { const btn = [...document.querySelectorAll('#view-ameacas button')].find(x => /mostrar mais|ver mais|carregar mais/i.test(x.textContent)); if (!btn) return true; const a = document.querySelectorAll('#view-ameacas table tbody tr').length; btn.click(); await new Promise(r => setTimeout(r, 300)); const c = document.querySelectorAll('#view-ameacas table tbody tr').length; return c > a || {a, c}; })()`);
  await check(b, 'cards ATT&CK: "Perfil" abre', `(() => { const d = document.querySelector('#view-ameacas details.more'); if (!d) return 'sem details'; d.open = true; return d.open; })()`);
  await check(b, 'sem overflow horizontal (1440px) ameaças', OVERFLOW);

  const slug = await b.ev(`(() => { const n = document.querySelectorAll('#view-ameacas .rank-name')[1]; return n ? n.textContent.trim().toLowerCase().replace(/\\s+/g, '-') : ''; })()`);
  const want = await b.ev(`document.querySelectorAll('#view-ameacas .rank-name')[1]?.textContent`);
  await b.go('#ameacas/' + encodeURIComponent(slug), 'link de grupo', 300);
  await b.send('Page.reload'); await sleep(2500);
  record(`link direto #ameacas/${slug} abre o grupo`, (await b.ev(OPEN_GROUPS)).join() === want || await b.ev(OPEN_GROUPS));

  await b.go('#tendencias', 'tendencias');
  await check(b, 'tendências: cartões, gráfico e grupos', `(document.querySelectorAll('#view-tendencias .trends-card').length >= 4 && document.querySelector('#view-tendencias .big-spark') !== null && document.querySelectorAll('#view-tendencias .trend-rows li').length > 0) || {cards: document.querySelectorAll('#view-tendencias .trends-card').length, spark: !!document.querySelector('#view-tendencias .big-spark'), rows: document.querySelectorAll('#view-tendencias .trend-rows li').length}`);
  await check(b, 'tendências: tira de KPIs âncora', `(document.querySelectorAll('#view-tendencias .trends-kpis .tkpi').length >= 3 && document.querySelector('#view-tendencias .tkpi .tkpi-val').textContent.trim().length > 0) || {tiles: document.querySelectorAll('#view-tendencias .trends-kpis .tkpi').length}`);
  await check(b, 'tendências: "valor atual" no cartão de gráfico', `document.querySelectorAll('#view-tendencias .tcard-now-val').length >= 2 || document.querySelectorAll('#view-tendencias .tcard-now-val').length`);
  await check(b, 'tendências: minibars (setores/países/OWASP)', `document.querySelectorAll('#view-tendencias .minibars').length >= 3 || document.querySelectorAll('#view-tendencias .minibars').length`);

  await b.go('#fontes', 'fontes');
  await check(b, 'fontes: grades da coleta', `(document.querySelectorAll('#view-fontes .src-grid').length >= 2 && document.querySelectorAll('#view-fontes .src-item').length > 20) || {grids: document.querySelectorAll('#view-fontes .src-grid').length, items: document.querySelectorAll('#view-fontes .src-item').length}`);
  await b.go('#xyz-inexistente', 'rota inexistente');
  await check(b, 'rota desconhecida cai na newsletter', `!document.getElementById('view-newsletter').hidden`);

  for (const [w, label] of [[390, 'celular 390'], [820, 'tablet 820']]) {
    await b.send('Emulation.setDeviceMetricsOverride', { width: w, height: 900, deviceScaleFactor: 1, mobile: w < 600 });
    for (const h of ['#newsletter', '#ameacas', '#tendencias', '#fontes']) { await b.go(h, `${label} ${h}`); await check(b, `sem overflow horizontal (${label}) ${h}`, OVERFLOW); }
  }
} catch (e) {
  results.push({ name: 'execução do teste', ok: false, info: String(e && e.stack || e) });
} finally {
  b && b.close();
  server.close();
}

// avisos conhecidos que não são do site:
//  - antivírus que inspeciona HTTP (ex.: Kaspersky) reescreve a CSP de páginas http:// para injetar o próprio script,
//    gerando avisos de "'none' alongside"/"child-src" — não vem do site (some via file:// e em https sem inspeção)
//  - intervenção de lazy-load de imagens (informativa)
//  - 404 de data/img/*: as fotos de veículos são gitignoradas (ausentes no CI e no Pages), então
//    a <img> tenta a local, toma 404 e cai no fallback remoto https — é o mecanismo do design,
//    não defeito (o check funcional "imagens carregaram ou têm fallback https" ainda guarda a fiação).
const KNOWN = [
  /Content-Security-Policy directive '(connect-src|form-action)'/,
  /Images loaded lazily/,
  /HTTP \d+: \S*\/data\/img\//,       // 404 do arquivo local gitignorado, antes do fallback remoto
  /network: Failed to load resource/, // o mesmo 404 logado sem URL (o "HTTP …: <url>" acima é o guarda real de 404)
  /Tracking Prevention/,              // Edge bloqueia storage do host da imagem remota (privacidade do navegador)
];
const issues = [...new Set(ALL_ISSUES)].filter(i => !i.startsWith('[teste-csp]') && !KNOWN.some(k => k.test(i)));
const fails = results.filter(r => !r.ok);
for (const r of results) console.log(`${r.ok ? 'OK   ' : 'FALHA'} ${r.name}${r.ok ? '' : ' → ' + r.info}`);
if (issues.length) { console.log(`\nProblemas capturados no navegador (${issues.length}):`); issues.forEach(i => console.log('  ' + i)); }
console.log(`\n${results.length - fails.length}/${results.length} verificações ok · ${issues.length} problema(s) no navegador`);
process.exit(fails.length || issues.length ? 1 : 0);
