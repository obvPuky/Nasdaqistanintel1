import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createAppServer } from './server.mjs';

function assert(condition, message) { if (!condition) throw new Error(message); }

for (const file of ['login.html', 'nasdaq-daily-brief.html', 'privacy.html']) {
  const html = await fs.readFile(new URL(file, import.meta.url), 'utf8');
  const ids = [...html.matchAll(/\bid="([^"]+)"/g)].map(match => match[1]);
  const duplicates = [...new Set(ids.filter((id, index) => ids.indexOf(id) !== index))];
  assert(!duplicates.length, `${file} contains duplicate IDs: ${duplicates.join(', ')}`);
  for (const match of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) new Function(match[1]);
}
const dashboardHtml = await fs.readFile(new URL('nasdaq-daily-brief.html', import.meta.url), 'utf8');
assert(dashboardHtml.includes('NasdaqistanIntel'), 'NasdaqistanIntel brand is missing from the dashboard.');
for (const blockedId of ['importButton','importDialog','importText','analyzeImportButton']) assert(!dashboardHtml.includes(`id="${blockedId}"`), `User-news control remains: ${blockedId}`);

const testDirectory = await fs.mkdtemp(path.join(os.tmpdir(), 'nasdaq-market-test-'));
const env = {
  NODE_ENV: 'development',
  PUBLIC_ORIGIN: 'http://localhost:4173',
  APP_MASTER_KEY: crypto.randomBytes(32).toString('base64'),
  DATABASE_PATH: path.join(testDirectory, 'test.sqlite'),
  SITE_OPERATOR_NAME: 'Test Operator',
  PRIVACY_CONTACT_EMAIL: 'privacy@example.test',
  HOSTING_PROVIDER: 'Test Host',
  LEGAL_BASIS: 'Test basis'
};

let gdeltCalls = 0;
let rssCalls = 0;
const providerFetch = async url => {
  const request = String(url);
  if (request.includes('news.google.com/rss/search')) {
    rssCalls += 1;
    return { ok: true, status: 200, async text() { return `<?xml version="1.0"?><rss><channel><item><title>Nvidia and Microsoft lift Nasdaq technology shares</title><link>https://example.com/market-1</link><pubDate>Sun, 19 Jul 2026 12:00:00 GMT</pubDate><source>Fixture News</source><description>Technology shares strengthen.</description></item><item><title>Apple supplier outlook raises new risk questions</title><link>https://example.com/market-2</link><pubDate>Sun, 19 Jul 2026 11:00:00 GMT</pubDate><source>Fixture News</source><description>Supply-chain uncertainty increases.</description></item></channel></rss>`; } };
  }
  if (request.includes('nasdaq.com/feed/rssoutbound')) {
    rssCalls += 1;
    return { ok: true, status: 200, async text() { return '<?xml version="1.0"?><rss><channel></channel></rss>'; } };
  }
  if (request.includes('api.gdeltproject.org')) {
    gdeltCalls += 1;
    return { ok: true, status: 200, async json() { return { articles: [
      { title: 'Nvidia and Microsoft lift Nasdaq technology shares', url: 'https://example.com/market-1', domain: 'example.com', seendate: '20260719T120000Z', sourcecountry: 'United States' },
      { title: 'Apple supplier outlook raises new risk questions', url: 'https://example.com/market-2', domain: 'example.com', seendate: '20260719T110000Z', sourcecountry: 'United States' }
    ] }; } };
  }
  if (request.includes('TIME_SERIES_INTRADAY')) return { ok: true, status: 200, async json() { return { 'Time Series (5min)': {
    '2009-01-02 09:30:00': { '1. open': '84.50', '2. high': '84.80', '3. low': '84.20', '4. close': '84.70', '5. volume': '1000' },
    '2009-01-02 09:35:00': { '1. open': '84.70', '2. high': '85.10', '3. low': '84.60', '4. close': '85.00', '5. volume': '1200' }
  } }; } };
  if (request.includes('INDEX_DATA')) return { ok: true, status: 200, async json() { return { data: [
    { date: '2026-07-03', open: '18.3', high: '20.1', low: '17.9', close: '19.7' },
    { date: '2026-07-10', open: '19.6', high: '21.5', low: '18.7', close: '20.3' }
  ] }; } };
  throw new Error(`Unexpected provider request: ${request}`);
};

const app = await createAppServer({ env, fetchImpl: providerFetch });
await new Promise(resolve => app.server.listen(0, '127.0.0.1', resolve));
const base = `http://127.0.0.1:${app.server.address().port}`;

async function request(route, { method = 'GET', body, cookie } = {}) {
  const headers = {};
  if (body) { headers['Content-Type'] = 'application/json'; headers.Origin = env.PUBLIC_ORIGIN; }
  if (cookie) headers.Cookie = cookie;
  const response = await fetch(`${base}${route}`, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const data = await response.json();
  return { response, data };
}

try {
  const health = await request('/health');
  assert(health.response.status === 200 && health.data.ok && health.data.service === 'nasdaqistan-intel', 'Health check failed.');
  const registration = await request('/api/register', { method: 'POST', body: { email: 'test@example.com', password: 'correct horse battery staple', acceptedPrivacy: true } });
  assert(registration.response.status === 201, `Registration failed: ${JSON.stringify(registration.data)}`);
  const cookie = registration.response.headers.get('set-cookie').split(';')[0];
  const news = await request('/api/news?time_from=20260718T0000&limit=50&tickers=NVDA,MSFT,AAPL', { cookie });
  assert(news.response.status === 200 && news.data.provider === 'Public RSS keyless feed' && news.data.feed.length === 2 && rssCalls === 2 && gdeltCalls === 0, 'Keyless news endpoint failed.');
  const rejectedNewsPost = await request('/api/news', { method: 'POST', body: { title: 'Untrusted headline' }, cookie });
  assert(rejectedNewsPost.response.status === 405 && rejectedNewsPost.response.headers.get('allow') === 'GET', 'News endpoint did not reject user submissions.');
  const market = await request('/api/market?symbol=IBM&interval=5min&month=2009-01', { cookie });
  assert(market.response.status === 200 && market.data.rows.length === 2, 'Server-managed market endpoint failed.');
  const vix = await request('/api/vix', { cookie });
  assert(vix.response.status === 200 && vix.data.rows.length === 2, 'Server-managed VIX endpoint failed.');
  console.log(JSON.stringify({ status: 'passed', brand: 'NasdaqistanIntel', keylessNews: true, providerOnlyNews: true, visitorKeys: false, authentication: true, marketProxy: true, vixProxy: true }));
} finally {
  await app.close();
  await fs.rm(testDirectory, { recursive: true, force: true });
}
