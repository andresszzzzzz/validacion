'use strict';
// Servidor mínimo para el Validador de planeación.
// - Pide una contraseña compartida antes de mostrar la página y el archivo de ambientes.
// - No guarda planeaciones: se siguen leyendo en el navegador de cada líder.
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const PORT = process.env.PORT || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
const APP_PASSWORD = process.env.APP_PASSWORD || '';
const SESSION_SECRET = process.env.SESSION_SECRET || '';
const SESSION_HOURS = Number(process.env.SESSION_HOURS) || 8;
const COOKIE = 'vp_session';

// Fallar cerrado: sin secretos válidos el servidor no arranca.
if (APP_PASSWORD.length < 10 || SESSION_SECRET.length < 32) {
  console.error('Faltan APP_PASSWORD (mín. 10 caracteres) o SESSION_SECRET (mín. 32 caracteres) en las variables de entorno.');
  process.exit(1);
}

const sha256 = (s) => crypto.createHash('sha256').update(s).digest();
const PASS_DIGEST = sha256(APP_PASSWORD);
// La firma incluye la contraseña: si se cambia APP_PASSWORD, todas las sesiones anteriores dejan de valer.
const sign = (exp) => crypto.createHmac('sha256', SESSION_SECRET).update(`${exp}|${PASS_DIGEST.toString('hex')}`).digest('hex');

function makeToken() {
  const exp = Date.now() + SESSION_HOURS * 3600 * 1000;
  return `${exp}.${sign(exp)}`;
}
function validToken(tok) {
  if (typeof tok !== 'string' || !/^\d{10,16}\.[a-f0-9]{64}$/.test(tok)) return false;
  const [exp, sig] = tok.split('.');
  if (Number(exp) < Date.now()) return false;
  const a = Buffer.from(sig, 'hex'), b = Buffer.from(sign(exp), 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function readCookie(req, name) {
  const raw = req.headers.cookie || '';
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return null;
}
const isAuth = (req) => validToken(readCookie(req, COOKIE));
const cookieOpts = { httpOnly: true, secure: IS_PROD, sameSite: 'lax', path: '/' };

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1); // Render está detrás de un proxy: necesario para cookies secure y rate limit por IP

app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: true,
    directives: {
      'default-src': ["'self'"],
      'script-src': ["'self'", "'unsafe-inline'", 'https://cdnjs.cloudflare.com'],
      'style-src': ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      'font-src': ["'self'", 'https://fonts.gstatic.com'],
      'connect-src': ["'self'", 'https://date.nager.at'],
      'img-src': ["'self'", 'data:', 'blob:'],
      'form-action': ["'self'"],
      'frame-ancestors': ["'none'"],
      'upgrade-insecure-requests': IS_PROD ? [] : null
    }
  },
  hsts: IS_PROD,
  // 'same-origin' para que el navegador envíe el Origin real en el formulario (con 'no-referrer' llega como null)
  referrerPolicy: { policy: 'same-origin' }
}));

// Salud para Render (no expone nada)
app.get('/health', (req, res) => res.type('text').send('ok'));

// ---------- Login ----------
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, limit: 5, standardHeaders: 'draft-7', legacyHeaders: false,
  skipSuccessfulRequests: true,
  handler: (req, res) => res.status(429).type('html').send(loginPage('Demasiados intentos. Espera 15 minutos e inténtalo de nuevo.'))
});

function loginPage(msg) {
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  return `<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ingresar · Validador de planeación</title><meta name="robots" content="noindex">
<link href="https://fonts.googleapis.com/css2?family=Work+Sans:wght@400;600;700;800&display=swap" rel="stylesheet">
<style>:root{color-scheme:light dark;--bg:light-dark(#f4f6f2,#0f140e);--panel:light-dark(#fff,#182016);--ink:light-dark(#1b1f1a,#eef2ec);--mut:light-dark(#5c6658,#a9b4a4);--line:light-dark(#dfe6da,#2c3829);--title:light-dark(#1d5a0c,#8fd46a)}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--ink);font:15px/1.5 'Work Sans',Arial,sans-serif;padding:16px}
.card{position:relative;overflow:hidden;width:min(420px,100%);background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:40px 28px 28px;text-align:center}
.card::before{content:'';position:absolute;inset:0 0 auto;height:10px;background:linear-gradient(90deg,#1d5a0c,#39a900,#1d5a0c)}
h1{margin:8px 0 4px;font-size:24px;font-weight:800;color:var(--title)}p{margin:0 0 20px;color:var(--mut);font-size:14px}
label{display:block;text-align:left;font-size:12.5px;font-weight:700;margin-bottom:7px}
input{width:100%;min-height:46px;padding:0 12px;border-radius:8px;border:1px solid var(--line);background:var(--panel);color:var(--ink);font:16px 'Work Sans',Arial,sans-serif}
button{width:100%;margin-top:16px;min-height:46px;border:0;border-radius:8px;background:#1d5a0c;color:#fff;font:600 15px 'Work Sans',Arial,sans-serif;cursor:pointer}
input:focus-visible,button:focus-visible{outline:3px solid #39a900;outline-offset:2px}.err{color:light-dark(#c62828,#ef6b6b);font-weight:600;margin:0 0 14px}</style></head>
<body><form class="card" method="post" action="/login">
<svg width="48" height="48" viewBox="0 0 52 52" aria-hidden="true"><rect x="6" y="10" width="40" height="36" rx="6" fill="none" stroke="#39a900" stroke-width="3.5"/><path d="M6 20h40" stroke="#39a900" stroke-width="3.5"/><path d="M16 5v10M36 5v10" stroke="#39a900" stroke-width="3.5" stroke-linecap="round"/><path d="M17 32l6 6 12-12" fill="none" stroke="#1d5a0c" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/></svg>
<h1>Validador de Planeación</h1><p>Acceso para líderes de ficha. Pide la contraseña a la coordinación.</p>
${msg ? `<p class="err" role="alert">${esc(msg)}</p>` : ''}
<label for="password">Contraseña</label><input id="password" name="password" type="password" autocomplete="current-password" required maxlength="200" autofocus>
<button type="submit">Ingresar</button></form></body></html>`;
}

app.get('/login', (req, res) => {
  if (isAuth(req)) return res.redirect(303, '/');
  res.set('Cache-Control', 'no-store').type('html').send(loginPage(''));
});

// Protección CSRF básica: los POST deben venir de este mismo sitio
function sameOrigin(req, res, next) {
  const origin = req.get('origin');
  if (origin) {
    try { if (new URL(origin).host !== req.get('host')) return res.status(403).send('Origen no permitido'); }
    catch { return res.status(403).send('Origen no permitido'); }
  }
  next();
}

app.post('/login', loginLimiter, sameOrigin, express.urlencoded({ extended: false, limit: '2kb' }), (req, res) => {
  const pass = typeof req.body?.password === 'string' ? req.body.password : '';
  const ok = pass.length > 0 && pass.length <= 200 && crypto.timingSafeEqual(sha256(pass), PASS_DIGEST);
  if (!ok) return res.status(401).set('Cache-Control', 'no-store').type('html').send(loginPage('Contraseña incorrecta.'));
  res.cookie(COOKIE, makeToken(), { ...cookieOpts, maxAge: SESSION_HOURS * 3600 * 1000 });
  res.redirect(303, '/');
});

app.post('/logout', sameOrigin, (req, res) => {
  res.clearCookie(COOKIE, cookieOpts);
  res.redirect(303, '/login');
});

// ---------- Todo lo demás requiere sesión ----------
app.use((req, res, next) => {
  if (isAuth(req)) return next();
  if (req.method === 'GET' && !req.path.startsWith('/config/') && req.accepts(['html', 'json']) === 'html') return res.redirect(303, '/login');
  return res.status(401).json({ error: 'No autenticado' });
});

// Archivo de ambientes por defecto: solo los nombres permitidos, sin caché
const CONFIG_DIR = path.join(__dirname, 'config');
const ALLOWED = new Set(['ambientes.xls', 'ambientes.xlsx']);
app.get('/config/:file', (req, res) => {
  if (!ALLOWED.has(req.params.file)) return res.status(404).end();
  res.set('Cache-Control', 'no-store');
  res.sendFile(req.params.file, { root: CONFIG_DIR, dotfiles: 'deny' }, (err) => { if (err && !res.headersSent) res.status(404).end(); });
});

app.use(express.static(path.join(__dirname, 'public'), {
  index: 'index.html', dotfiles: 'deny',
  setHeaders: (res) => res.set('Cache-Control', 'no-cache')
}));

app.use((req, res) => res.status(404).type('text').send('No encontrado'));

// Errores: mensaje genérico, detalle solo en logs
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).type('text').send('Error interno');
});

app.listen(PORT, () => console.log(`Validador escuchando en el puerto ${PORT}`));
