/* Sumé Security HUB — service worker (PWA/offline).
   Precache no install: shell completo (parseado do index) + fontes + dados.
   Estratégia por requisição:
   - navegação (index.html): network-first → fallback ao index em cache (offline).
   - imutáveis (CSS/JS versionados ?v=, fontes, ícones): cache-first (não re-baixa a cada load).
   - dados que mudam (data/*.js, feed.xml): stale-while-revalidate (serve cache na hora, atualiza em 2º plano).
   - cross-origin (imagens de CDN): não intercepta (passa à rede; degrada offline, há fallback no app).
   O SW roda em contexto próprio (não é regido pelo connect-src 'none' do <meta> da página).
   Cache versionado — bumpar CACHE invalida o antigo no activate. */
'use strict';

var CACHE = 'sume-cache-v1';
var CORE = ['./', 'manifest.webmanifest', 'assets/icon-192.png', 'assets/icon-512.png', 'assets/logo.svg'];
// fontes (nomes estáveis, referenciadas via url() no fonts.css — não aparecem no HTML)
var FONTS = ['assets/fonts/inter-latin.woff2', 'assets/fonts/inter-latin-ext.woff2', 'assets/fonts/space-grotesk-latin.woff2', 'assets/fonts/space-grotesk-latin-ext.woff2'];

// Precache no install: parseia o index p/ pegar CSS/JS versionados (?v=) + dados (data/*.js),
// garantindo o shell completo no cache do SW (a memory cache do navegador às vezes serve
// subrecursos sem passar pelo fetch handler, então runtime caching sozinho não basta).
self.addEventListener('install', function (e) {
  e.waitUntil((function () {
    return caches.open(CACHE).then(function (c) {
      return c.addAll(CORE).then(function () {
        return fetch('./', { cache: 'no-store' }).then(function (r) { return r.text(); }).then(function (html) {
          var urls = {}, re = /(?:href|src)="([^"]+)"/g, m;
          while ((m = re.exec(html))) { if (/^(assets\/|data\/)/.test(m[1])) urls[m[1]] = 1; }
          FONTS.forEach(function (f) { urls[f] = 1; });
          // c.add individual (allSettled) p/ um 404/offline não derrubar o lote todo
          return Promise.all(Object.keys(urls).map(function (u) { return c.add(u).catch(function () {}); }));
        }).catch(function () {});
      });
    }).then(function () { return self.skipWaiting(); });
  })());
});

self.addEventListener('activate', function (e) {
  e.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(keys.map(function (k) { return k === CACHE ? null : caches.delete(k); }));
    }).then(function () { return self.clients.claim(); })
  );
});

// recursos imutáveis: versionados (?v=) ou com extensão estável → cache-first, sem revalidar (não re-baixa a cada load)
function isImmutable(url) {
  return /[?&]v=/.test(url.search) || /\.(woff2|svg|png|ico|webmanifest)$/.test(url.pathname);
}
// same-origin já garantido (cross-origin retorna antes); subrecursos <script>/<link> vêm como no-cors,
// então não dá p/ exigir type 'basic' — basta status 200 (respostas cross-origin opacas teriam status 0).
function cachePut(req, res) {
  if (res && res.status === 200) { var copy = res.clone(); caches.open(CACHE).then(function (c) { c.put(req, copy); }); }
  return res;
}

self.addEventListener('fetch', function (e) {
  var req = e.request;
  if (req.method !== 'GET') return;
  var url = new URL(req.url);
  if (url.origin !== self.location.origin) return; // cross-origin: deixa a rede/navegador cuidar

  // Navegação (index): rede primeiro (fresco online), cai no index em cache offline.
  if (req.mode === 'navigate') {
    e.respondWith(
      fetch(req).then(function (res) { caches.open(CACHE).then(function (c) { c.put('./', res.clone()); }); return res; })
        .catch(function () { return caches.match('./').then(function (m) { return m || caches.match(req); }); })
    );
    return;
  }

  // Imutáveis (CSS/JS ?v=, fontes, ícones): cache-first — serve do cache, só busca se faltar.
  if (isImmutable(url)) {
    e.respondWith(caches.match(req).then(function (m) { return m || fetch(req).then(function (res) { return cachePut(req, res); }); }));
    return;
  }

  // Dados que mudam (data/*.js, feed.xml): stale-while-revalidate — serve cache na hora, atualiza em 2º plano.
  e.respondWith(
    caches.open(CACHE).then(function (c) {
      return c.match(req).then(function (cached) {
        var net = fetch(req).then(function (res) { if (res && res.status === 200) c.put(req, res.clone()); return res; }).catch(function () { return cached; });
        return cached || net;
      });
    })
  );
});
