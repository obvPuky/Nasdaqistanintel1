import http from 'node:http';
import crypto from 'node:crypto';
import { promisify } from 'node:util';
import { DatabaseSync } from 'node:sqlite';
import { mkdir, readFile, writeFile, chmod } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const scryptAsync = promisify(crypto.scrypt);
const APP_DIR = path.dirname(fileURLToPath(import.meta.url));
const PRIVACY_VERSION = '2026-07-19';
const SESSION_SECONDS = 7 * 24 * 60 * 60;
const LOGIN_WINDOW_MS = 60 * 60 * 1000;
const LOGIN_LIMIT = 10;
const IP_LOGIN_LIMIT = 50;
const BODY_LIMIT = 16 * 1024;
const SCRYPT_OPTIONS = { N: 131072, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };

function requiredMasterKey(env) {
  const raw = String(env.APP_MASTER_KEY || '');
  const key = Buffer.from(raw, 'base64');
  if (!raw || key.length !== 32 || key.toString('base64').replace(/=+$/, '') !== raw.replace(/=+$/, '')) {
    throw new Error('APP_MASTER_KEY must be a valid base64-encoded 32-byte random key. See SECURE_SETUP.md.');
  }
  return key;
}

async function loadMasterKey(env) {
  if (env.APP_MASTER_KEY) return requiredMasterKey(env);
  if (env.NODE_ENV === 'production') throw new Error('APP_MASTER_KEY is required in production. See SECURE_SETUP.md.');
  const keyPath = path.resolve(APP_DIR, env.DEV_MASTER_KEY_PATH || 'data/development-master.key');
  await mkdir(path.dirname(keyPath), { recursive: true });
  try {
    const saved = (await readFile(keyPath, 'utf8')).trim();
    return requiredMasterKey({ APP_MASTER_KEY: saved });
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    const generated = crypto.randomBytes(32).toString('base64');
    try { await writeFile(keyPath, `${generated}\n`, { encoding: 'utf8', mode: 0o600, flag: 'wx' }); }
    catch (writeError) {
      if (writeError.code === 'EEXIST') return requiredMasterKey({ APP_MASTER_KEY: (await readFile(keyPath, 'utf8')).trim() });
      throw writeError;
    }
    await chmod(keyPath, 0o600).catch(() => {});
    console.warn(`Created a local development master key at ${keyPath}. Configure APP_MASTER_KEY in production.`);
    return Buffer.from(generated, 'base64');
  }
}

function deriveKey(master, purpose) {
  return Buffer.from(crypto.hkdfSync('sha256', master, Buffer.from('nasdaq-market-app-v1'), Buffer.from(purpose), 32));
}

function b64url(bytes) { return Buffer.from(bytes).toString('base64url'); }
function hashToken(value) { return crypto.createHash('sha256').update(value).digest('hex'); }
function hmac(key, value) { return crypto.createHmac('sha256', key).update(value).digest('hex'); }

function normalizeEmail(value) { return String(value || '').trim().toLowerCase(); }
function validEmail(value) { return value.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value); }
function validPassword(value) { return typeof value === 'string' && value.length >= 12 && value.length <= 128; }

function encryptEmail(email, key) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from('nasdaq-email-v1'));
  const encrypted = Buffer.concat([cipher.update(email, 'utf8'), cipher.final()]);
  return { cipher: encrypted.toString('base64'), iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64') };
}

function decryptEmail(row, key) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(row.email_iv, 'base64'));
  decipher.setAAD(Buffer.from('nasdaq-email-v1'));
  decipher.setAuthTag(Buffer.from(row.email_tag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(row.email_cipher, 'base64')), decipher.final()]).toString('utf8');
}

async function passwordHash(password, salt, pepperKey) {
  const peppered = crypto.createHmac('sha256', pepperKey).update(password, 'utf8').digest();
  return Buffer.from(await scryptAsync(peppered, salt, 64, SCRYPT_OPTIONS));
}

async function makePasswordRecord(password, pepperKey) {
  const salt = crypto.randomBytes(16);
  const hash = await passwordHash(password, salt, pepperKey);
  return { hash: hash.toString('base64'), salt: salt.toString('base64'), scheme: 'scrypt-n131072-r8-p1-v1' };
}

async function passwordMatches(password, row, pepperKey) {
  const actual = await passwordHash(password, Buffer.from(row.password_salt, 'base64'), pepperKey);
  const expected = Buffer.from(row.password_hash, 'base64');
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

function parseCookies(header = '') {
  const cookies = {};
  for (const part of String(header).split(';')) {
    const index = part.indexOf('=');
    if (index < 1) continue;
    try { cookies[decodeURIComponent(part.slice(0, index).trim())] = decodeURIComponent(part.slice(index + 1).trim()); } catch {}
  }
  return cookies;
}

function requestIp(req, trustProxy) {
  const forwarded = trustProxy ? String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() : '';
  return forwarded || req.socket.remoteAddress || 'unknown';
}

function sendJson(res, status, body, extraHeaders = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(payload), 'Cache-Control': 'no-store', ...extraHeaders });
  res.end(payload);
}

function sendHtml(res, status, html) {
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': Buffer.byteLength(html), 'Cache-Control': 'no-store' });
  res.end(html);
}

function redirect(res, location) { res.writeHead(302, { Location: location, 'Cache-Control': 'no-store' }); res.end(); }

async function readJson(req) {
  const contentType = String(req.headers['content-type'] || '');
  if (!contentType.toLowerCase().startsWith('application/json')) throw Object.assign(new Error('Content-Type must be application/json.'), { status: 415 });
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > BODY_LIMIT) throw Object.assign(new Error('Request body is too large.'), { status: 413 });
    chunks.push(chunk);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); }
  catch { throw Object.assign(new Error('Request body must be valid JSON.'), { status: 400 }); }
}

function initializeDatabase(db) {
  db.exec(`
    PRAGMA foreign_keys = ON;
    PRAGMA journal_mode = WAL;
    PRAGMA secure_delete = ON;
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY,
      email_lookup TEXT UNIQUE NOT NULL,
      email_cipher TEXT NOT NULL,
      email_iv TEXT NOT NULL,
      email_tag TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      password_salt TEXT NOT NULL,
      password_scheme TEXT NOT NULL,
      privacy_version TEXT NOT NULL,
      privacy_accepted_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      last_login_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      csrf_hash TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS sessions_user_id ON sessions(user_id);
    CREATE INDEX IF NOT EXISTS sessions_expires_at ON sessions(expires_at);
    CREATE TABLE IF NOT EXISTS login_attempts (
      id INTEGER PRIMARY KEY,
      account_key TEXT NOT NULL,
      ip_key TEXT NOT NULL,
      attempted_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS attempts_account_time ON login_attempts(account_key, attempted_at);
    CREATE INDEX IF NOT EXISTS attempts_ip_time ON login_attempts(ip_key, attempted_at);
  `);
}

function securityHeaders(env) {
  const production = env.NODE_ENV === 'production';
  return {
    'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' https://www.alphavantage.co; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
    ...(production ? { 'Strict-Transport-Security': 'max-age=31536000; includeSubDomains' } : {})
  };
}

function normalizeVixPayload(payload) {
  let candidates = [];
  if (Array.isArray(payload?.data)) {
    candidates = payload.data.map(row => [row.date ?? row.timestamp ?? row.time, row]);
  } else if (payload && typeof payload === 'object') {
    const seriesKey = Object.keys(payload).find(key => /time series|weekly/i.test(key) && payload[key] && typeof payload[key] === 'object');
    if (seriesKey) candidates = Object.entries(payload[seriesKey]);
  }
  const number = (values, name, position) => Number(values?.[name] ?? values?.[`${position}. ${name}`] ?? values?.[position]);
  return candidates.map(([time, values]) => {
    const parsed = new Date(time);
    return { time: Number.isFinite(parsed.getTime()) ? parsed.toISOString() : '', open: number(values, 'open', 1), high: number(values, 'high', 2), low: number(values, 'low', 3), close: number(values, 'close', 4) };
  }).filter(row => row.time && [row.open, row.high, row.low, row.close].every(Number.isFinite)).sort((a, b) => a.time.localeCompare(b.time)).slice(-2000);
}

function normalizeIntradayPayload(payload) {
  if (!payload || typeof payload !== 'object') return [];
  const seriesKey = Object.keys(payload).find(key => /^time series/i.test(key));
  if (!seriesKey || !payload[seriesKey]) return [];
  return Object.entries(payload[seriesKey]).map(([time, values]) => {
    const normalizedTime = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(time) ? `${time.replace(' ', 'T')}-05:00` : time;
    const parsed = new Date(normalizedTime);
    return {
      time: Number.isFinite(parsed.getTime()) ? parsed.toISOString() : '',
      open: Number(values?.['1. open'] ?? values?.open),
      high: Number(values?.['2. high'] ?? values?.high),
      low: Number(values?.['3. low'] ?? values?.low),
      close: Number(values?.['4. close'] ?? values?.close),
      volume: Number(values?.['5. volume'] ?? values?.volume ?? 0)
    };
  }).filter(row => row.time && [row.open, row.high, row.low, row.close, row.volume].every(Number.isFinite)).sort((a, b) => a.time.localeCompare(b.time));
}

const COMPANY_ALIASES = {
  AAPL: ['AAPL', 'Apple'], MSFT: ['MSFT', 'Microsoft'], NVDA: ['NVDA', 'Nvidia'], AMZN: ['AMZN', 'Amazon'], META: ['META', 'Meta Platforms', 'Facebook'],
  GOOGL: ['GOOGL', 'Alphabet', 'Google'], GOOG: ['GOOG', 'Alphabet', 'Google'], AVGO: ['AVGO', 'Broadcom'], TSLA: ['TSLA', 'Tesla'], COST: ['COST', 'Costco'],
  NFLX: ['NFLX', 'Netflix'], AMD: ['AMD', 'Advanced Micro Devices'], ADBE: ['ADBE', 'Adobe'], QCOM: ['QCOM', 'Qualcomm'], INTC: ['INTC', 'Intel'],
  CSCO: ['CSCO', 'Cisco'], MU: ['MU', 'Micron'], PANW: ['PANW', 'Palo Alto Networks'], CRWD: ['CRWD', 'CrowdStrike']
};

function gdeltArticle(item, tickers) {
  const title = String(item?.title || 'Untitled market article');
  const haystack = ` ${title} `.toLowerCase();
  const rawDate = String(item?.seendate || item?.date || '');
  const publishedAt = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z?$/.test(rawDate) ? rawDate.replace(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z?$/, '$1-$2-$3T$4:$5:$6Z') : rawDate || new Date().toISOString();
  const tickerSentiment = tickers.filter(ticker => (COMPANY_ALIASES[ticker] || [ticker]).some(alias => new RegExp(`(^|[^a-z0-9])${alias.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').toLowerCase()}([^a-z0-9]|$)`).test(haystack))).map(ticker => ({ ticker, relevance_score: '0.75', ticker_sentiment_score: '0' }));
  return {
    title,
    summary: `News coverage indexed by GDELT${item?.sourcecountry ? ` from ${item.sourcecountry}` : ''}. Open the source for the full article.`,
    source: String(item?.domain || 'GDELT source'),
    source_domain: String(item?.domain || ''),
    url: String(item?.url || ''),
    time_published: publishedAt,
    overall_sentiment_score: null,
    ticker_sentiment: tickerSentiment,
    topics: []
  };
}

function decodeXml(value = '') {
  const named = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };
  return String(value).replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1').replace(/&#(x?[0-9a-f]+);/gi, (_, code) => String.fromCodePoint(parseInt(code.replace(/^x/i, ''), /^x/i.test(code) ? 16 : 10))).replace(/&([a-z]+);/gi, (match, name) => named[name.toLowerCase()] ?? match).replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
}

function rssTag(item, tag) {
  const escaped = tag.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return decodeXml(item.match(new RegExp(`<${escaped}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${escaped}>`, 'i'))?.[1] || '');
}

function parseRss(xml, fallbackSource, tickers) {
  return [...String(xml).matchAll(/<item(?:\s[^>]*)?>([\s\S]*?)<\/item>/gi)].map(match => {
    const item = match[1];
    const title = rssTag(item, 'title') || 'Untitled market article';
    const link = rssTag(item, 'link') || rssTag(item, 'guid');
    const description = rssTag(item, 'description');
    const source = rssTag(item, 'source') || rssTag(item, 'dc:creator') || fallbackSource;
    const published = rssTag(item, 'pubDate') || rssTag(item, 'dc:date') || new Date().toISOString();
    const normalized = gdeltArticle({ title, url: link, domain: source, seendate: published }, tickers);
    normalized.summary = description || `Market coverage from ${source}. Open the source for the full article.`;
    normalized.source = source;
    return normalized;
  }).filter(article => /^https?:\/\//i.test(article.url));
}

export async function createAppServer({ env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const master = await loadMasterKey(env);
  const emailEncryptionKey = deriveKey(master, 'email-encryption');
  const emailIndexKey = deriveKey(master, 'email-index');
  const passwordPepperKey = deriveKey(master, 'password-pepper');
  const ipIndexKey = deriveKey(master, 'ip-index');
  const csrfKey = deriveKey(master, 'csrf-token');
  const production = env.NODE_ENV === 'production';
  const trustProxy = String(env.TRUST_PROXY || '').toLowerCase() === 'true';
  const inferredOrigin = env.RENDER_EXTERNAL_HOSTNAME ? `https://${env.RENDER_EXTERNAL_HOSTNAME}` : `http://localhost:${env.PORT || 4173}`;
  const publicOrigin = String(env.PUBLIC_ORIGIN || inferredOrigin).replace(/\/$/, '');
  if (production && !publicOrigin.startsWith('https://')) throw new Error('PUBLIC_ORIGIN must use HTTPS in production.');
  const databasePath = path.resolve(APP_DIR, env.DATABASE_PATH || 'data/secure-market.sqlite');
  await mkdir(path.dirname(databasePath), { recursive: true });
  const db = new DatabaseSync(databasePath);
  initializeDatabase(db);
  await chmod(databasePath, 0o600).catch(() => {});

  const statements = {
    userByLookup: db.prepare('SELECT * FROM users WHERE email_lookup = ?'),
    userById: db.prepare('SELECT * FROM users WHERE id = ?'),
    insertUser: db.prepare('INSERT INTO users (email_lookup,email_cipher,email_iv,email_tag,password_hash,password_salt,password_scheme,privacy_version,privacy_accepted_at,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)'),
    updateLastLogin: db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?'),
    insertSession: db.prepare('INSERT INTO sessions (token_hash,user_id,csrf_hash,created_at,expires_at) VALUES (?,?,?,?,?)'),
    sessionByHash: db.prepare('SELECT sessions.*, users.email_cipher, users.email_iv, users.email_tag, users.privacy_version FROM sessions JOIN users ON users.id=sessions.user_id WHERE token_hash=? AND expires_at>?'),
    deleteSession: db.prepare('DELETE FROM sessions WHERE token_hash=?'),
    deleteExpiredSessions: db.prepare('DELETE FROM sessions WHERE expires_at<=?'),
    deleteOldAttempts: db.prepare('DELETE FROM login_attempts WHERE attempted_at<?'),
    insertAttempt: db.prepare('INSERT INTO login_attempts (account_key,ip_key,attempted_at) VALUES (?,?,?)'),
    countAccountAttempts: db.prepare('SELECT COUNT(*) AS count, MIN(attempted_at) AS oldest FROM login_attempts WHERE account_key=? AND attempted_at>=?'),
    countIpAttempts: db.prepare('SELECT COUNT(*) AS count, MIN(attempted_at) AS oldest FROM login_attempts WHERE ip_key=? AND attempted_at>=?'),
    clearAccountAttempts: db.prepare('DELETE FROM login_attempts WHERE account_key=?')
  };

  const dummySalt = crypto.randomBytes(16);
  const cookieName = production ? '__Host-nasdaq_session' : 'nasdaq_session';
  let vixCache = null;
  const newsCache = new Map();
  const marketCache = new Map();

  function sessionCookie(token, maxAge = SESSION_SECONDS) {
    return `${cookieName}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${production ? '; Secure' : ''}`;
  }

  function requireSameOrigin(req) {
    const origin = String(req.headers.origin || '');
    if ((production && !origin) || (origin && origin !== publicOrigin)) throw Object.assign(new Error('Request origin is not allowed.'), { status: 403 });
  }

  function getSession(req) {
    const raw = parseCookies(req.headers.cookie)[cookieName];
    if (!raw) return null;
    return { raw, row: statements.sessionByHash.get(hashToken(raw), Date.now()) || null };
  }

  function createSession(userId) {
    const token = b64url(crypto.randomBytes(32));
    const csrfToken = crypto.createHmac('sha256', csrfKey).update(token).digest('base64url');
    const now = Date.now();
    statements.insertSession.run(hashToken(token), userId, hashToken(csrfToken), now, now + SESSION_SECONDS * 1000);
    return { token, csrfToken };
  }

  function requireSession(req, res) {
    const session = getSession(req);
    if (!session?.row) { sendJson(res, 401, { error: 'Authentication required.' }); return null; }
    return session;
  }

  function requireCsrf(req, session) {
    const supplied = String(req.headers['x-csrf-token'] || '');
    const actual = Buffer.from(hashToken(supplied));
    const expected = Buffer.from(session.row.csrf_hash);
    if (!supplied || actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) throw Object.assign(new Error('Invalid security token.'), { status: 403 });
  }

  async function vixData() {
    if (vixCache && Date.now() - vixCache.loadedAt < 6 * 60 * 60 * 1000) return { ...vixCache, cached: true };
    const key = String(env.ALPHAVANTAGE_INDEX_KEY || 'demo');
    const params = new URLSearchParams({ function: 'INDEX_DATA', symbol: 'VIX', interval: 'weekly', apikey: key });
    let response;
    try { response = await fetchImpl(`https://www.alphavantage.co/query?${params}`, { signal: AbortSignal.timeout(15000) }); }
    catch { throw Object.assign(new Error('The VIX provider could not be reached.'), { status: 502 }); }
    if (!response.ok) throw Object.assign(new Error(`The VIX provider returned HTTP ${response.status}.`), { status: 502 });
    const payload = await response.json();
    if (payload?.Information || payload?.Note || payload?.['Error Message']) throw Object.assign(new Error('Alpha Vantage did not return VIX history. INDEX_DATA is a premium endpoint and may require an eligible API key.'), { status: 502 });
    const rows = normalizeVixPayload(payload);
    if (rows.length < 2) throw Object.assign(new Error('Alpha Vantage returned no usable weekly VIX history.'), { status: 502 });
    vixCache = { rows, loadedAt: Date.now(), provider: 'Alpha Vantage', symbol: 'VIX', interval: 'weekly', cached: false };
    return vixCache;
  }

  async function fetchProviderJson(url, label) {
    let response;
    try { response = await fetchImpl(url, { signal: AbortSignal.timeout(15000), headers: { 'User-Agent': 'NASDAQ-Market-Brief/1.0' } }); }
    catch { throw Object.assign(new Error(`${label} could not be reached.`), { status: 502 }); }
    if (!response.ok) throw Object.assign(new Error(`${label} returned HTTP ${response.status}.`), { status: 502 });
    try { return await response.json(); }
    catch { throw Object.assign(new Error(`${label} returned an invalid response.`), { status: 502 }); }
  }

  async function fetchProviderText(url, label) {
    let response;
    try { response = await fetchImpl(url, { signal: AbortSignal.timeout(15000), headers: { 'User-Agent': 'Mozilla/5.0 NASDAQ-Market-Brief/1.0' } }); }
    catch { throw Object.assign(new Error(`${label} could not be reached.`), { status: 502 }); }
    if (!response.ok) throw Object.assign(new Error(`${label} returned HTTP ${response.status}.`), { status: 502 });
    return response.text();
  }

  async function newsData(searchParams) {
    const from = String(searchParams.get('time_from') || '').slice(0, 20);
    const to = String(searchParams.get('time_to') || '').slice(0, 20);
    const limit = Math.min(250, Math.max(10, Number(searchParams.get('limit')) || 100));
    const tickers = [...new Set(String(searchParams.get('tickers') || '').toUpperCase().split(',').filter(ticker => /^[A-Z][A-Z0-9.-]{0,9}$/.test(ticker)))].slice(0, 30);
    const cacheKey = JSON.stringify({ from, to, limit, tickers });
    const cached = newsCache.get(cacheKey);
    if (cached && Date.now() - cached.loadedAt < 10 * 60 * 1000) return { ...cached, cached: true };

    const alphaKey = String(env.ALPHAVANTAGE_NEWS_KEY || '').trim();
    if (alphaKey) {
      try {
        const params = new URLSearchParams({ function: 'NEWS_SENTIMENT', sort: 'LATEST', limit: String(Math.min(1000, limit)), apikey: alphaKey });
        if (/^\d{8}T\d{4,6}$/.test(from)) params.set('time_from', from);
        if (/^\d{8}T\d{4,6}$/.test(to)) params.set('time_to', to);
        const payload = await fetchProviderJson(`https://www.alphavantage.co/query?${params}`, 'Alpha Vantage news');
        if (Array.isArray(payload?.feed) && !payload.Information && !payload.Note && !payload['Error Message']) {
          const result = { feed: payload.feed.slice(0, limit), provider: 'Alpha Vantage', loadedAt: Date.now(), cached: false };
          newsCache.set(cacheKey, result);
          return result;
        }
      } catch (error) { console.warn(`Alpha Vantage news fallback: ${error.message}`); }
    }

    const terms = ['NASDAQ', '"Nasdaq 100"', ...tickers.slice(0, 14)];
    const datePart = value => /^\d{8}T/.test(value) ? `${value.slice(0, 4)}-${value.slice(4, 6)}-${value.slice(6, 8)}` : '';
    const googleQuery = `(${terms.join(' OR ')})${datePart(from) ? ` after:${datePart(from)}` : ''}${datePart(to) ? ` before:${datePart(to)}` : ''}`;
    const googleParams = new URLSearchParams({ q: googleQuery, hl: 'en-US', gl: 'US', ceid: 'US:en' });
    const rssRequests = await Promise.allSettled([
      fetchProviderText(`https://news.google.com/rss/search?${googleParams}`, 'Google News RSS'),
      fetchProviderText('https://www.nasdaq.com/feed/rssoutbound?category=Markets', 'Nasdaq Markets RSS')
    ]);
    let feed = [];
    if (rssRequests[0].status === 'fulfilled') feed.push(...parseRss(rssRequests[0].value, 'Google News', tickers));
    if (rssRequests[1].status === 'fulfilled') feed.push(...parseRss(rssRequests[1].value, 'Nasdaq', tickers));
    feed = [...new Map(feed.map(article => [article.url || `${article.title}|${article.time_published}`, article])).values()].sort((a, b) => new Date(b.time_published) - new Date(a.time_published)).slice(0, limit);
    if (feed.length) {
      const result = { feed, provider: 'Public RSS keyless feed', loadedAt: Date.now(), cached: false, coverageNote: 'Public RSS coverage is broad but not exhaustive.' };
      newsCache.set(cacheKey, result);
      return result;
    }

    const query = `(${terms.join(' OR ')}) sourcelang:english`;
    const gdeltParams = new URLSearchParams({ query, mode: 'artlist', maxrecords: String(limit), sort: 'datedesc', format: 'json' });
    const gdeltTime = value => /^\d{8}T\d{4,6}$/.test(value) ? value.replace('T', '').padEnd(14, '0') : '';
    if (gdeltTime(from)) gdeltParams.set('startdatetime', gdeltTime(from));
    if (gdeltTime(to)) gdeltParams.set('enddatetime', gdeltTime(to));
    const payload = await fetchProviderJson(`https://api.gdeltproject.org/api/v2/doc/doc?${gdeltParams}`, 'GDELT news');
    feed = Array.isArray(payload?.articles) ? payload.articles.map(item => gdeltArticle(item, tickers)) : [];
    const result = { feed, provider: 'GDELT keyless fallback', loadedAt: Date.now(), cached: false, coverageNote: 'GDELT coverage is broad but not exhaustive and its searchable historical window is limited.' };
    newsCache.set(cacheKey, result);
    return result;
  }

  async function marketData(searchParams) {
    const symbol = String(searchParams.get('symbol') || '').trim().toUpperCase();
    const interval = String(searchParams.get('interval') || '5min');
    const month = String(searchParams.get('month') || '');
    if (!/^[A-Z][A-Z0-9.-]{0,9}$/.test(symbol)) throw Object.assign(new Error('Invalid market symbol.'), { status: 400 });
    if (!['1min', '5min', '15min', '30min', '60min'].includes(interval)) throw Object.assign(new Error('Invalid market interval.'), { status: 400 });
    if (!/^\d{4}-\d{2}$/.test(month)) throw Object.assign(new Error('Invalid market month.'), { status: 400 });
    const cacheKey = `${symbol}|${interval}|${month}`;
    const cached = marketCache.get(cacheKey);
    if (cached && Date.now() - cached.loadedAt < 6 * 60 * 60 * 1000) return { ...cached, cached: true };
    const key = String(env.ALPHAVANTAGE_MARKET_KEY || 'demo');
    const params = new URLSearchParams({ function: 'TIME_SERIES_INTRADAY', symbol, interval, month, outputsize: 'full', apikey: key });
    const payload = await fetchProviderJson(`https://www.alphavantage.co/query?${params}`, 'Alpha Vantage market data');
    if (payload?.Information || payload?.Note || payload?.['Error Message']) throw Object.assign(new Error('Alpha Vantage did not return intraday history. This historical endpoint may require an eligible server-side key.'), { status: 502 });
    const rows = normalizeIntradayPayload(payload);
    if (rows.length < 2) throw Object.assign(new Error('Alpha Vantage returned no usable intraday bars.'), { status: 502 });
    const result = { rows, symbol, interval, month, provider: 'Alpha Vantage', loadedAt: Date.now(), cached: false };
    marketCache.set(cacheKey, result);
    return result;
  }

  const dashboardHtml = await readFile(path.join(APP_DIR, 'nasdaq-daily-brief.html'), 'utf8');
  const loginHtml = await readFile(path.join(APP_DIR, 'login.html'), 'utf8');
  const privacyTemplate = await readFile(path.join(APP_DIR, 'privacy.html'), 'utf8');
  const headers = securityHeaders(env);

  const server = http.createServer(async (req, res) => {
    Object.entries(headers).forEach(([name, value]) => res.setHeader(name, value));
    const url = new URL(req.url || '/', publicOrigin);
    try {
      statements.deleteExpiredSessions.run(Date.now());
      if (req.method === 'GET' && url.pathname === '/health') return sendJson(res, 200, { ok: true, service: 'nasdaqistan-intel' });
      if (req.method === 'GET' && url.pathname === '/') return redirect(res, getSession(req)?.row ? '/app' : '/login');
      if (req.method === 'GET' && url.pathname === '/login') return getSession(req)?.row ? redirect(res, '/app') : sendHtml(res, 200, loginHtml);
      if (req.method === 'GET' && url.pathname === '/app') {
        if (!getSession(req)?.row) return redirect(res, '/login');
        return sendHtml(res, 200, dashboardHtml);
      }
      if (req.method === 'GET' && url.pathname === '/privacy') {
        const values = {
          OPERATOR_NAME: env.SITE_OPERATOR_NAME || '[REPLACE WITH LEGAL OPERATOR NAME]',
          PRIVACY_CONTACT: env.PRIVACY_CONTACT_EMAIL || '[REPLACE WITH PRIVACY CONTACT]',
          HOSTING_PROVIDER: env.HOSTING_PROVIDER || '[REPLACE WITH HOSTING PROVIDER AND REGION]',
          PUBLIC_ORIGIN: publicOrigin,
          PRIVACY_VERSION,
          LEGAL_BASIS: env.LEGAL_BASIS || '[REPLACE AFTER LEGAL REVIEW]'
        };
        const html = privacyTemplate.replace(/\{\{([A-Z_]+)\}\}/g, (_, key) => String(values[key] ?? ''));
        return sendHtml(res, 200, html);
      }
      if (req.method === 'GET' && url.pathname === '/api/me') {
        const session = requireSession(req, res); if (!session) return;
        const csrfToken = crypto.createHmac('sha256', csrfKey).update(session.raw).digest('base64url');
        return sendJson(res, 200, { email: decryptEmail(session.row, emailEncryptionKey), csrfToken, privacyVersion: session.row.privacy_version, sessionExpiresAt: new Date(session.row.expires_at).toISOString() });
      }
      if (req.method === 'POST' && url.pathname === '/api/register') {
        requireSameOrigin(req);
        const body = await readJson(req);
        const email = normalizeEmail(body.email);
        if (!validEmail(email)) return sendJson(res, 400, { error: 'Enter a valid email address.' });
        if (!validPassword(body.password)) return sendJson(res, 400, { error: 'Password must contain 12 to 128 characters.' });
        if (body.acceptedPrivacy !== true) return sendJson(res, 400, { error: 'You must accept the privacy policy to register.' });
        const lookup = hmac(emailIndexKey, email);
        if (statements.userByLookup.get(lookup)) return sendJson(res, 409, { error: 'An account with this email already exists.' });
        const encrypted = encryptEmail(email, emailEncryptionKey);
        const password = await makePasswordRecord(body.password, passwordPepperKey);
        const now = Date.now();
        let result;
        try { result = statements.insertUser.run(lookup, encrypted.cipher, encrypted.iv, encrypted.tag, password.hash, password.salt, password.scheme, PRIVACY_VERSION, now, now); }
        catch (error) { if (/constraint|unique/i.test(`${error.code || ''} ${error.message || ''}`)) return sendJson(res, 409, { error: 'An account with this email already exists.' }); throw error; }
        const session = createSession(Number(result.lastInsertRowid));
        return sendJson(res, 201, { email, csrfToken: session.csrfToken, privacyVersion: PRIVACY_VERSION }, { 'Set-Cookie': sessionCookie(session.token) });
      }
      if (req.method === 'POST' && url.pathname === '/api/login') {
        requireSameOrigin(req);
        const body = await readJson(req);
        const email = normalizeEmail(body.email);
        const accountKey = hmac(emailIndexKey, email);
        const ipKey = hmac(ipIndexKey, requestIp(req, trustProxy));
        const cutoff = Date.now() - LOGIN_WINDOW_MS;
        statements.deleteOldAttempts.run(cutoff);
        const accountAttempts = statements.countAccountAttempts.get(accountKey, cutoff);
        const ipAttempts = statements.countIpAttempts.get(ipKey, cutoff);
        const limited = accountAttempts.count >= LOGIN_LIMIT ? accountAttempts : (ipAttempts.count >= IP_LOGIN_LIMIT ? ipAttempts : null);
        if (limited) {
          const retryAfter = Math.max(1, Math.ceil((Number(limited.oldest) + LOGIN_WINDOW_MS - Date.now()) / 1000));
          return sendJson(res, 429, { error: 'Too many failed login attempts. Try again later.', retryAfter }, { 'Retry-After': String(retryAfter) });
        }
        const user = validEmail(email) ? statements.userByLookup.get(accountKey) : null;
        const matches = user ? await passwordMatches(String(body.password || ''), user, passwordPepperKey) : (await passwordHash(String(body.password || ''), dummySalt, passwordPepperKey), false);
        if (!user || !matches) {
          statements.insertAttempt.run(accountKey, ipKey, Date.now());
          return sendJson(res, 401, { error: 'Email or password is incorrect.' });
        }
        statements.clearAccountAttempts.run(accountKey);
        statements.updateLastLogin.run(Date.now(), user.id);
        const session = createSession(user.id);
        return sendJson(res, 200, { email, csrfToken: session.csrfToken, privacyVersion: user.privacy_version }, { 'Set-Cookie': sessionCookie(session.token) });
      }
      if (req.method === 'POST' && url.pathname === '/api/logout') {
        requireSameOrigin(req);
        const session = requireSession(req, res); if (!session) return;
        requireCsrf(req, session);
        statements.deleteSession.run(hashToken(session.raw));
        return sendJson(res, 200, { ok: true }, { 'Set-Cookie': sessionCookie('', 0) });
      }
      if (req.method === 'GET' && url.pathname === '/api/vix') {
        if (!requireSession(req, res)) return;
        return sendJson(res, 200, await vixData());
      }
      if (url.pathname === '/api/news' && req.method !== 'GET') {
        if (!requireSession(req, res)) return;
        return sendJson(res, 405, { error: 'The provider news feed is read-only. User submissions are not accepted.' }, { Allow: 'GET' });
      }
      if (req.method === 'GET' && url.pathname === '/api/news') {
        if (!requireSession(req, res)) return;
        return sendJson(res, 200, await newsData(url.searchParams));
      }
      if (req.method === 'GET' && url.pathname === '/api/market') {
        if (!requireSession(req, res)) return;
        return sendJson(res, 200, await marketData(url.searchParams));
      }
      return sendJson(res, 404, { error: 'Not found.' });
    } catch (error) {
      console.error('Request failed:', error.message);
      return sendJson(res, Number(error.status) || 500, { error: Number(error.status) ? error.message : 'Internal server error.' });
    }
  });

  return { server, db, databasePath, close: () => new Promise((resolve, reject) => server.close(error => { try { db.close(); } catch {} error ? reject(error) : resolve(); })) };
}

if (process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url) {
  const app = await createAppServer();
  const port = Number(process.env.PORT || 4173);
  app.server.listen(port, () => console.log(`NasdaqistanIntel listening on ${process.env.PUBLIC_ORIGIN || `http://localhost:${port}`}`));
}
