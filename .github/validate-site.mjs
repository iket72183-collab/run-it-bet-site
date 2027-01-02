#!/usr/bin/env node
/**
 * Checks a built copy of the public static site before it can go live.
 *
 *   node scripts/validate-site.mjs <site-dir> [--origin https://www.runitbet.com]
 *
 * Run twice on every publication: by scripts/publish-static.mjs before it commits (nothing is
 * pushed if this fails), and by the site repo's own CI on every pushed commit (Render deploys only
 * after that check passes). The site repo keeps a byte-identical copy at .github/validate-site.mjs,
 * synchronized by the publisher, so this file must stay self-contained: Node built-ins only, no imports from this repo.
 *
 * It fails closed on: a missing expected file; any file outside the known public layout (so .env,
 * keys, databases, source maps, logs or source code can't ride along); credential-shaped text or
 * internal addresses; public JSON that doesn't match its shape or still carries private fields; an
 * outbound link that isn't https on an allowed host; and executable scripts the CSP would block.
 */
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const DEFAULT_ORIGIN = 'https://www.runitbet.com';

const STATIC_PAGES = ['agents', 'how-we-pick', 'legal', 'responsible-gaming', 'settings'];
const REQUIRED = ['index.html', '404.html', 'robots.txt', 'sitemap.xml', 'llms.txt', 'favicon.svg', '.build-commit',
  'api/board.json', 'api/agent/today.json', ...STATIC_PAGES.map((p) => `${p}/index.html`)];

const FEATURE_FILE = /^api\/feature\/(\d{4}-\d{2}-\d{2})-([0-9a-f]{16})\.webp$/;
// Every path the publisher may produce. Anything else is rejected, whatever it contains.
const ALLOWED_PATHS = [
  /^(index|404)\.html$/,
  /^(robots\.txt|sitemap\.xml|llms\.txt|\.nojekyll|\.build-commit)$/,
  /^[A-Za-z0-9._-]+\.(svg|png|jpe?g|webp|ico)$/, // top-level images from public/
  new RegExp(`^(${STATIC_PAGES.join('|')})/index\\.html$`),
  /^assets\/[A-Za-z0-9._-]+\.(js|css|svg|png|jpe?g|webp|woff2?)$/,
  /^share\/[A-Za-z0-9._-]+\.(png|jpe?g|webp)$/,
  /^(?:pick|clip)\/[A-Za-z0-9._-]+\/index\.html$/,
  /^api\/(board|snapshots|live|audio|feature)\.json$/,
  FEATURE_FILE,
  /^audio\/[A-Za-z0-9._-]+\.mp3$/, // "Listen" recordings (scripts/publish-audio.mjs)
  /^api\/agent\/today\.json$/,
  /^api\/archive\/[A-Za-z0-9._-]+\.json$/,
  /^\.github\/(validate-site\.mjs|dependabot\.yml|workflows\/[A-Za-z0-9._-]+\.ya?ml)$/,
];
// Clearer messages for the files this exists to stop.
const FORBIDDEN_NAMES = /(^|\/)(\.env(\..*)?|.*\.(pem|key|p8|p12|sqlite|sqlite-wal|sqlite-shm|db|map|log|bak)|id_rsa.*|\.DS_Store|node_modules|\.npmrc|package(-lock)?\.json)$/i;

const LEAK_PATTERNS = [
  [/\bhf_[A-Za-z0-9]{30,}\b/, 'Hugging Face token'],
  [/\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b/, 'GitHub token'],
  [/\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}\b/, 'API secret key'],
  [/\bAKIA[0-9A-Z]{16}\b/, 'AWS access key'],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/, 'Slack token'],
  [/-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/, 'private key'],
  [/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, 'JWT'],
  [/\b(?:HF_TOKEN|TYPESAFE_API_KEY|OPENAI_API_KEY|ODDS_API_KEY)\s*[:=]\s*['"]?[A-Za-z0-9_-]{8,}/, 'provider credential assignment'],
  [/\.ts\.net\b/, 'Tailscale address'],
  [/\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b/, 'private network address'],
  [/(?:127\.0\.0\.1|localhost):\d{2,5}/, 'local server address'],
  [/\/Users\/[A-Za-z0-9._-]+\//, 'local file path'],
];

// Where public data may link. rulesUrl and kalshiUrl are narrower (see src/lib/safeLinks.js).
const RULES_HOSTS = new Set(['assets.kalshi.com', 'kalshi.com']);
const MARKET_HOSTS = new Set(['kalshi.com']);
const DATA_LINK_HOSTS = new Set(['kalshi.com', 'assets.kalshi.com']);
// Only a pick's own `polymarket.url`, and the link its page draws from it.
const POLYMARKET_HOSTS = new Set(['polymarket.com']);
// Hosts the HTML shell may reference (fonts, structured data, footer links).
const HTML_LINK_HOSTS = new Set(['fonts.googleapis.com', 'fonts.gstatic.com', 'bdttalentgroup.com', 'x.com', 'schema.org', 'help.kalshi.com', 'robinhood.com', 'www.ncpgambling.org', 'www.gamblersanonymous.org', 'gam-anon.org']);
// Public JSON must never carry these (server/publicJson.js strips them).
const PRIVATE_KEYS = new Set(['lateRun', 'model', 'host', 'usage', 'trackRecord', 'trackRecords', 'worstMiss', 'worstMissPct', 'rating', 'judge', 'screen', 'wordCheck', 'factCheck']);

const TEXT_EXT = /\.(html|json|js|mjs|css|svg|txt|xml|md|ya?ml)$|^\.build-commit$|^\.nojekyll$/;

function walk(dir, rel = '') {
  const out = [];
  for (const entry of fs.readdirSync(path.join(dir, rel), { withFileTypes: true })) {
    const name = rel ? `${rel}/${entry.name}` : entry.name;
    if (name === '.git') continue;
    if (entry.isSymbolicLink()) out.push({ name, symlink: true });
    else if (entry.isDirectory()) out.push(...walk(dir, name));
    else out.push({ name });
  }
  return out;
}

/** Same rule as src/lib/safeLinks.js: absolute https, no credentials or port, exact host. */
export function safeLink(value, hosts) {
  if (typeof value !== 'string' || value.length > 2048) return false;
  // eslint-disable-next-line no-control-regex -- control characters are what this rejects
  if (value !== value.trim() || /[\s\\<>"'`\u0000-\u001f\u007f]/.test(value)) return false;
  if (!/^https:\/\/[^/]/i.test(value)) return false;
  let url;
  try { url = new URL(value); } catch { return false; }
  return url.protocol === 'https:' && !url.username && !url.password && !url.port && hosts.has(url.hostname);
}

// Text such as "No: 80° or below" is not a URL. A compact scheme payload is, and known network or
// executable schemes remain URL-like even when whitespace is inserted after the colon.
function looksLikeLink(value) {
  const match = String(value).trim().match(/^([a-z][a-z0-9+.-]*):(.*)$/is);
  if (!match) return false;
  if (/^(?:https?|ftp|file|data|javascript|vbscript)$/i.test(match[1])) return true;
  return !/^\s/.test(match[2]);
}

const isObject = (v) => v && typeof v === 'object' && !Array.isArray(v);
const DAY = /^\d{4}-\d{2}-\d{2}$/;

function checkJsonValue(value, where, ctx, errors, key = null) {
  if (Array.isArray(value)) { value.forEach((v, i) => checkJsonValue(v, `${where}[${i}]`, ctx, errors)); return; }
  if (isObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      if (PRIVATE_KEYS.has(k)) errors.push(`${where}.${k}: private field in public data`);
      checkJsonValue(v, `${where}.${k}`, ctx, errors, k);
    }
    return;
  }
  if (typeof value !== 'string') return;
  if (/minimax|\bglm-?\d/i.test(value)) errors.push(`${where}: names the internal model`);
  if (key === 'method' && value !== 'ai' && /m\d|gpt|claude|llama|qwen|glm/i.test(value)) errors.push(`${where}: internal method name "${value}"`);
  if (key === 'rulesUrl') { if (!safeLink(value, RULES_HOSTS)) errors.push(`${where}: unsafe rules link ${JSON.stringify(value.slice(0, 120))}`); return; }
  if (key === 'url' && where.endsWith('.polymarket.url')) { if (!safeLink(value, POLYMARKET_HOSTS)) errors.push(`${where}: unsafe Polymarket link ${JSON.stringify(value.slice(0, 120))}`); return; }
  if (key === 'kalshiUrl' || key === 'url') { if (!safeLink(value, MARKET_HOSTS) && !safeLink(value, ctx.selfHosts)) errors.push(`${where}: unsafe market link ${JSON.stringify(value.slice(0, 120))}`); return; }
  // Other fields may contain prose. Only a value that actually looks like a URI is a link.
  if (!looksLikeLink(value)) return;
  if (!safeLink(value, new Set([...DATA_LINK_HOSTS, ...ctx.selfHosts]))) errors.push(`${where}: unsafe link ${JSON.stringify(value.slice(0, 120))}`);
}

// api/audio.json: the "Listen" recordings (scripts/publish-audio.mjs). Each entry names its own small file.
const MAX_AUDIO_BYTES = 2 * 1024 * 1024;
function checkAudio(manifest, dir, ctx, errors) {
  const f = 'api/audio.json';
  if (!isObject(manifest) || Number.isNaN(Date.parse(manifest.updatedAt)) || !isObject(manifest.files)) return errors.push(`${f}: expected { updatedAt, files }`);
  for (const [id, entry] of Object.entries(manifest.files)) {
    const where = `${f}.files.${id}`;
    if (!/^[A-Za-z0-9._-]{1,200}$/.test(id)) { errors.push(`${where}: unsafe pick id`); continue; }
    if (!isObject(entry)) { errors.push(`${where}: not an object`); continue; }
    const rel = `audio/${id}.mp3`;
    if (entry.src !== `/${rel}`) errors.push(`${where}.src: must be /${rel}`);
    else if (!ctx.files.has(rel)) errors.push(`${where}.src: ${rel} is missing`);
    else if (fs.statSync(path.join(dir, rel)).size > MAX_AUDIO_BYTES) errors.push(`${rel}: larger than 2 MB`);
    if (!Number.isInteger(entry.seconds) || entry.seconds < 1 || entry.seconds > 300) errors.push(`${where}.seconds: must be 1-300`);
    const extra = Object.keys(entry).filter((k) => !['src', 'seconds'].includes(k));
    if (extra.length) errors.push(`${where}: unexpected ${extra.join(', ')}`);
  }
}

// The daily encoder produces a single opaque VP8 key frame. Disallow metadata,
// animation, additional chunks and trailing bytes in the public image.
function checkFeatureImage(dir, name, hash, errors) {
  const file = path.join(dir, name);
  const stat = fs.lstatSync(file);
  if (!stat.isFile() || stat.size > 900_000) return errors.push(`${name}: expected a regular file up to 900000 bytes`);
  const bytes = fs.readFileSync(file);
  if (createHash('sha256').update(bytes).digest('hex').slice(0, 16) !== hash) {
    errors.push(`${name}: SHA-256 prefix differs from file name`);
  }
  if (bytes.length < 32 || bytes.toString('latin1', 0, 4) !== 'RIFF' || bytes.readUInt32LE(4) !== bytes.length - 8 ||
      bytes.toString('latin1', 8, 16) !== 'WEBPVP8 ') {
    return errors.push(`${name}: expected a standalone VP8 WebP`);
  }
  const length = bytes.readUInt32LE(16);
  // The VP8 frame tag packs frame type, version, visibility and first partition size.
  // Require a visible key frame (bit 0 clear, bit 4 set) with version 0–3.
  const tag = bytes.readUIntLE(20, 3);
  const partition = tag >>> 5;
  if (20 + length + (length & 1) !== bytes.length || ((length & 1) && bytes.at(-1) !== 0) ||
      (tag & 0x19) !== 0x10 || !partition || partition >= length - 10 || bytes.readUIntBE(23, 3) !== 0x9d012a ||
      bytes.readUInt16LE(26) !== 1664 || bytes.readUInt16LE(28) !== 640) {
    errors.push(`${name}: expected one 1664x640 VP8 key frame`);
  }
}

// Past editions remain valid while a newer board waits for its illustration.
// Never open a manifest-provided path. Match against the site's inventory.
function checkFeature(manifest, unlisted, errors) {
  if (!isObject(manifest) || Object.keys(manifest).length !== 1 || !isObject(manifest.days)) {
    return errors.push('api/feature.json: expected only { days }');
  }
  for (const [day, entry] of Object.entries(manifest.days)) {
    const where = `api/feature.json.days.${day}`;
    if (!DAY.test(day) || !Number.isFinite(Date.parse(day)) || new Date(day).toISOString().slice(0, 10) !== day) {
      errors.push(`${where}: invalid calendar day`);
      continue;
    }
    if (!isObject(entry) || Object.keys(entry).some((key) => !['id', 'src', 'accent'].includes(key))) {
      errors.push(`${where}: expected only { id, src, accent }`);
      continue;
    }
    if (typeof entry.id !== 'string' || !/^[A-Za-z0-9._-]{1,200}$/.test(entry.id) || entry.id === '.' || entry.id === '..') {
      errors.push(`${where}: unsafe pick id`);
    }
    if (typeof entry.accent !== 'string' || !/^#[0-9a-f]{6}$/.test(entry.accent)) errors.push(`${where}: invalid accent`);
    if (typeof entry.src !== 'string' || !entry.src.startsWith('/') || FEATURE_FILE.exec(entry.src.slice(1))?.[1] !== day) {
      errors.push(`${where}: invalid feature source`);
    } else if (!unlisted.delete(entry.src.slice(1))) {
      errors.push(`${where}: ${entry.src} is missing`);
    }
  }
}

function checkPick(p, where, errors) {
  if (!isObject(p)) return errors.push(`${where}: pick is not an object`);
  if (typeof p.id !== 'string' || !p.id || p.id.length > 200) errors.push(`${where}.id: missing or invalid`);
}

function checkBoard(board, errors) {
  if (!isObject(board)) return errors.push('api/board.json: not an object');
  for (const section of ['sports', 'kalshi']) {
    const s = board[section];
    if (s == null) continue;
    if (!isObject(s)) { errors.push(`api/board.json.${section}: not an object`); continue; }
    if (s.day != null && !DAY.test(String(s.day))) errors.push(`api/board.json.${section}.day: not YYYY-MM-DD`);
    for (const list of ['picks', 'latePicks']) {
      if (s[list] == null) continue;
      if (!Array.isArray(s[list])) { errors.push(`api/board.json.${section}.${list}: not a list`); continue; }
      s[list].forEach((p, i) => checkPick(p, `api/board.json.${section}.${list}[${i}]`, errors));
    }
  }
}

function checkFeed(feed, ctx, errors) {
  const f = 'api/agent/today.json';
  if (!isObject(feed)) return errors.push(`${f}: not an object`);
  if (feed.feed !== 'run-it-bet/agent-feed') errors.push(`${f}.feed: expected "run-it-bet/agent-feed"`);
  if (feed.version !== 1) errors.push(`${f}.version: expected 1`);
  if (feed.day != null && !DAY.test(String(feed.day))) errors.push(`${f}.day: not YYYY-MM-DD`);
  for (const list of ['picks', 'sportsPicks']) if (feed[list] != null && !Array.isArray(feed[list])) errors.push(`${f}.${list}: not a list`);
  if (!isObject(feed.links)) errors.push(`${f}.links: missing`);
  else for (const [k, v] of Object.entries(feed.links)) if (!safeLink(v, ctx.selfHosts)) errors.push(`${f}.links.${k}: must point at ${ctx.origin}`);
  for (const p of [...(feed.picks || []), ...(feed.sportsPicks || [])]) {
    if (p?.detailsUrl != null && !safeLink(p.detailsUrl, ctx.selfHosts)) errors.push(`${f}: detailsUrl must point at ${ctx.origin}`);
  }
}

// api/live.json: the intraday market check and optional final scores for published picks.
function checkLive(live, errors) {
  const f = 'api/live.json';
  if (!isObject(live) || !DAY.test(String(live.day)) || Number.isNaN(Date.parse(live.checkedAt)) || !isObject(live.picks)) return errors.push(`${f}: expected { day, checkedAt, picks }`);
  if (live.finalScores !== undefined) {
    if (!isObject(live.finalScores)) return errors.push(`${f}: invalid finalScores`);
    for (const [id, score] of Object.entries(live.finalScores)) {
      if (!isObject(score) || !/^\d+$/.test(String(score.gameId))
        || ![score.teamScore, score.oppScore].every(n => Number.isSafeInteger(n) && n >= 0)
        || ![score.team, score.opp, score.detail].every(s => typeof s === 'string' && s.length > 0 && s.length <= 80)
        || Object.keys(score).some(k => !['gameId', 'team', 'opp', 'teamScore', 'oppScore', 'detail'].includes(k))) {
        errors.push(`${f}.finalScores.${id}: invalid final score`);
      }
    }
  }
  for (const [id, p] of Object.entries(live.picks)) {
    const where = `${f}.picks.${id}`;
    if (!isObject(p)) { errors.push(`${where}: not an object`); continue; }
    if (!/^[A-Z0-9][A-Z0-9._-]{2,80}$/.test(String(p.ticker))) errors.push(`${where}.ticker: not a Kalshi ticker`);
    if (p.side !== 'Yes' && p.side !== 'No') errors.push(`${where}.side: must be Yes or No`);
    if (!Number.isInteger(p.cents) || p.cents < 0 || p.cents > 100) errors.push(`${where}.cents: must be 0-100`);
    if (!['winning', 'losing', null].includes(p.decided)) errors.push(`${where}.decided: must be winning, losing or null`);
    if (typeof p.settled !== 'boolean') errors.push(`${where}.settled: must be true or false`);
    const extra = Object.keys(p).filter((k) => !['ticker', 'side', 'cents', 'decided', 'settled'].includes(k));
    if (extra.length) errors.push(`${where}: unexpected ${extra.join(', ')}`);
  }
}

function checkSnapshots(record, errors) {
  const f = 'api/snapshots.json';
  if (!isObject(record) || !DAY.test(String(record.day)) || !isObject(record.slots)) return errors.push(`${f}: expected { day, slots }`);
  for (const [slot, v] of Object.entries(record.slots)) {
    if (!['08:30', '09:30'].includes(slot)) errors.push(`${f}: unknown slot ${slot}`);
    if (!isObject(v) || Number.isNaN(Date.parse(v.publishedAt))) errors.push(`${f}.${slot}.publishedAt: not a time`);
  }
}

function checkHtml(rel, html, ctx, errors) {
  for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const attrs = m[1];
    const src = attrs.match(/\bsrc="([^"]*)"/i)?.[1];
    if (/type="application\/ld\+json"/i.test(attrs)) {
      try { JSON.parse(m[2]); } catch { errors.push(`${rel}: JSON-LD block is not valid JSON`); }
      continue;
    }
    if (!src) { errors.push(`${rel}: inline script (blocked by the CSP; move it into the bundle)`); continue; }
    if (!src.startsWith('/assets/')) errors.push(`${rel}: script from ${src} (only /assets/ is allowed)`);
    else if (!ctx.files.has(src.slice(1).split(/[?#]/)[0])) errors.push(`${rel}: script ${src} is missing`);
  }
  for (const m of html.matchAll(/<link\b[^>]*rel="stylesheet"[^>]*href="([^"]*)"/gi)) {
    const href = m[1];
    if (href.startsWith('/assets/') && !ctx.files.has(href.slice(1).split(/[?#]/)[0])) errors.push(`${rel}: stylesheet ${href} is missing`);
  }
  if (/\son[a-z]+\s*=/i.test(html.replace(/<script\b[\s\S]*?<\/script>/gi, ''))) errors.push(`${rel}: inline event handler attribute`);
  for (const m of html.matchAll(/\b(href|src)="([a-z][a-z0-9+.-]*:[^"]*)"/gi)) {
    const link = m[2].replace(/&amp;/g, '&');
    // These are the 96px decorative images produced by teamLogoUrl.
    if (m[1] === 'src' && /^https:\/\/a\.espncdn\.com\/combiner\/i\?img=\/i\/teamlogos\/(?:nba|nfl|nhl|mlb)\/500-dark\/[a-z0-9]{2,5}\.png&w=96&h=96$/.test(link)) continue;
    if (/^(mailto|tel):/i.test(link)) continue;
    if (m[1] === 'href' && rel.startsWith('pick/') && safeLink(link, POLYMARKET_HOSTS)) continue;
    if (!safeLink(link, new Set([...HTML_LINK_HOSTS, ...DATA_LINK_HOSTS, ...ctx.selfHosts]))) errors.push(`${rel}: unsafe link ${JSON.stringify(link.slice(0, 120))}`);
  }
  // Some metadata values are URLs (og:url/image); ordinary title/description text can also contain
  // a colon. Validate only content values that actually look like links.
  for (const m of html.matchAll(/<meta\b[^>]*\bcontent="([^"]*)"[^>]*>/gi)) {
    const link = m[1].replace(/&amp;/g, '&');
    if (looksLikeLink(link) && !safeLink(link, new Set([...HTML_LINK_HOSTS, ...DATA_LINK_HOSTS, ...ctx.selfHosts]))) errors.push(`${rel}: unsafe link ${JSON.stringify(link.slice(0, 120))}`);
  }
}

// Independent checks against the public JSON catch a missing generation step or a stale copied page.
// Kept self-contained so exactly the same validator can run in the public artifact repository.
function checkPublishedHtml(dir, ctx, errors) {
  const read = (rel) => ctx.files.has(rel) ? fs.readFileSync(path.join(dir, rel), 'utf8') : '';
  for (const rel of ['404.html', 'settings/index.html']) {
    if (!read(rel).includes('<meta name="robots" content="noindex, follow"')) errors.push(`${rel}: expected noindex, follow`);
  }
  const notFound = read('404.html');
  if (/<link\b[^>]*\brel="canonical"/.test(notFound)) errors.push('404.html: must not have a canonical');
  for (const tag of ['<title>Page not found — Run It Bet</title>', '<meta property="og:title" content="Page not found — Run It Bet"', '<meta name="twitter:title" content="Page not found — Run It Bet"']) {
    if (!notFound.includes(tag)) errors.push('404.html: expected page-not-found title');
  }
  const listed = new Set();
  for (const [, url] of read('sitemap.xml').matchAll(/<loc>([^<]+)<\/loc>/g)) {
    if (!url.startsWith(`${ctx.origin}/`)) { errors.push(`sitemap.xml: unexpected origin ${url}`); continue; }
    const route = url.slice(ctx.origin.length);
    if (listed.has(route)) errors.push(`sitemap.xml: duplicate URL ${url}`);
    listed.add(route);
    if (!route.endsWith('/') || /[?#]/.test(route)) errors.push(`sitemap.xml: noncanonical URL ${url}`);
    if (/^\/(settings|clip|404(?:\.html)?)(?:\/|$)/.test(route)) errors.push(`sitemap.xml: noindex URL ${url}`);
    const page = read(`${route.slice(1)}index.html`);
    if (!page.includes('<meta name="robots" content="index, follow"')) errors.push(`${url}: sitemap page must be index, follow`);
  }
  for (const route of ['/', ...STATIC_PAGES.filter(page => page !== 'settings').map(page => `/${page}/`)]) {
    if (!listed.has(route)) errors.push(`${route}: missing from sitemap`);
  }
  const escape = (v) => String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  let board, feed;
  try { board = JSON.parse(read('api/board.json')); feed = JSON.parse(read('api/agent/today.json')); }
  catch { return; } // The JSON checks already report malformed files.
  if (!board?.snapshot?.id || !feed?.day || JSON.stringify(board.snapshot) !== JSON.stringify(feed.snapshot)) {
    errors.push('HTML publication: missing or mismatched snapshot');
    return;
  }
  const body = (rel) => read(rel).match(/<!--published-html:start-->([\s\S]*?)<!--published-html:end-->/)?.[1] || '';
  for (const rel of ['index.html', 'agents/index.html']) {
    const html = body(rel);
    if (!html.includes(`data-snapshot-id="${escape(board.snapshot.id)}"`) || !html.includes(`datetime="${escape(feed.day)}"`)
        || !html.includes(`datetime="${escape(board.snapshot.sitePublishedAt)}"`)) errors.push(`${rel}: missing or stale published HTML`);
  }
  for (const [page, heading] of [['how-we-pick', 'How It Works'], ['legal', 'Legal Terms &amp; Privacy'], ['responsible-gaming', 'Responsible Gaming']]) {
    if (!body(`${page}/index.html`).includes(heading)) errors.push(`${page}/index.html: missing readable page content`);
  }
  const current = [board.sports?.picks, board.kalshi?.picks, board.kalshi?.latePicks].flatMap((p) => Array.isArray(p) ? p : []).filter((p) => !p.priceOnly);
  const picks = new Map();
  for (const rel of ctx.files) if (/^api\/archive\/.*\.json$/.test(rel)) {
    try { const p = JSON.parse(read(rel)); picks.set(p.id, p); } catch { /* already reported */ }
  }
  current.forEach((p) => picks.set(p.id, p));
  // The AI's % and "edge" are never public, not even in JSON that people don't see (2026-11-07).
  const feedPicks = [feed.picks, feed.sportsPicks].flatMap((p) => Array.isArray(p) ? p : []);
  for (const p of [...picks.values(), ...feedPicks]) {
    const hidden = 'aiChance' in p || 'edge' in p
      || (p.reasoning || []).some((line) => /^Our AI's estimate:|the edge below uses/.test(line))
      || (p.stats || []).some(([label]) => ['Our AI\'s estimate', 'Edge after Kalshi fee'].includes(label));
    if (hidden) errors.push(`${p.id || p.pickId}: public JSON still has the AI estimate or edge`);
  }
  const safeId = (id) => typeof id === 'string' && id.length <= 200 && id !== '.' && id !== '..' && /^[A-Za-z0-9._-]+$/.test(id);
  // Without its own file, a pick's page goes blank the day it leaves the board.
  for (const p of current) if (safeId(p.id) && !ctx.files.has(`api/archive/${p.id}.json`)) errors.push(`api/archive/${p.id}.json: missing for a current pick`);
  const expectedCurrent = current.map((p) => p.id).sort();
  const actualCurrent = [...body('index.html').matchAll(/data-pick-id="([^"]+)"/g)].map((m) => m[1]).sort();
  if (JSON.stringify(expectedCurrent) !== JSON.stringify(actualCurrent)) errors.push('index.html: published pick set differs from board');
  for (const pick of picks.values()) {
    if (!safeId(pick.id)) continue; // Legacy unsafe IDs never had static pages.
    const route = `/pick/${encodeURIComponent(pick.id)}/`;
    const rel = `${route.slice(1)}index.html`;
    const html = body(rel);
    if (!html.includes(`data-pick-id="${escape(pick.id)}"`)) errors.push(`${rel}: missing published pick HTML`);
    if (/Our AI&#39;s estimate|Edge after/.test(html)) errors.push(`${rel}: shows the hidden AI estimate or edge`);
    // Same rule as src/lib/pickDisplay.js; this file runs alone in the site repo, so it can't import it.
    const reasoning = (pick.reasoning || []).filter((line) => !/^Our AI's estimate:/.test(line)).map((line) => line.replace(/; the edge below uses that price\.$/, '.'));
    const stats = (pick.stats || []).filter(([label]) => !['Our AI\'s estimate', 'Edge after Kalshi fee'].includes(label));
    for (const text of [pick.pick, pick.why, ...reasoning, ...stats.flat()]) {
      if (text != null && !html.includes(escape(text))) errors.push(`${rel}: published explanation or statistic differs from JSON`);
    }
    // The quick read (2026-12-13): every point and check in the JSON is on the page, with its source.
    const q = pick.quickRead && typeof pick.quickRead === 'object' ? pick.quickRead : null;
    for (const point of [...(Array.isArray(q?.caseFor) ? q.caseFor : []), ...(Array.isArray(q?.caseAgainst) ? q.caseAgainst : [])]) {
      if (!html.includes(escape(String(point?.text))) || !html.includes(escape(String(point?.sourceLabel)))) errors.push(`${rel}: quick read differs from JSON`);
    }
    // Trial 2026-12-13: the AI's % may appear inside the quick read only, as a whole 1-99, and on the page.
    if (q && 'aiChance' in q && !(Number.isInteger(q.aiChance) && q.aiChance >= 1 && q.aiChance <= 99 && html.includes(`Our AI says ${q.aiChance}%`))) errors.push(`${rel}: quick read AI % invalid or missing from the page`);
    for (const c of Array.isArray(q?.checks) ? q.checks : []) {
      if (!html.includes(escape(String(c?.value)))) errors.push(`${rel}: quick read check differs from JSON`);
    }
    const values = [Number.isFinite(pick.confidence) ? `${pick.confidence}%` : null,
      Number.isFinite(pick.kind === 'kalshi' ? pick.lockedPrice : pick.kalshiAsk) ? `${pick.kind === 'kalshi' ? pick.lockedPrice : pick.kalshiAsk}¢` : null, pick.odds];
    for (const value of values) if (value != null && !html.includes(escape(value))) errors.push(`${rel}: publication price or probability differs from JSON`);
    for (const value of Object.values(pick.times || {})) if (value && !html.includes(`datetime="${escape(value)}"`)) errors.push(`${rel}: recorded timestamp differs from JSON`);
    if (!listed.has(route)) errors.push(`${rel}: missing from sitemap`);
    if (!ctx.files.has(`clip/${pick.id}/index.html`)) errors.push(`${rel}: missing legacy clip redirect`);
    const page = read(rel);
    const schemas = [...page.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].flatMap((m) => { try { return [JSON.parse(m[1])]; } catch { return []; } });
    if (!schemas.some((s) => s['@type'] === 'Article' && s.url === `${ctx.origin}${route}`
        && s.articleBody === [pick.why, ...(pick.reasoning || [])].filter(Boolean).join('\n'))) errors.push(`${rel}: article schema differs from published analysis`);
  }
  for (const rel of ctx.files) if (rel.endsWith('.html')) {
    const html = read(rel);
    const clipId = rel.match(/^clip\/([^/]+)\/index\.html$/)?.[1];
    if (clipId) {
      // A redirect is not an app shell. Verify it against the public pick
      // and its page, independently of the generator and the local server.
      const target = `/pick/${clipId}/`;
      if (!safeId(clipId) || !picks.has(clipId) || !ctx.files.has(`pick/${clipId}/index.html`)
          || !html.includes(`<meta http-equiv="refresh" content="0;url=${target}">`)
          || (html.match(/http-equiv/gi) || []).length !== 1 || /<script\b/i.test(html)
          || !html.includes('<meta name="robots" content="noindex, follow">')
          || !html.includes(`<link rel="canonical" href="${ctx.origin}${target}">`)
          || !html.includes(`<a href="${target}">`)) errors.push(`${rel}: invalid legacy clip redirect`);
      continue;
    }
    if (rel.endsWith('index.html')) {
      const url = ctx.origin + '/' + rel.slice(0, -'index.html'.length);
      if ((html.match(/rel="canonical"/g) || []).length !== 1 || !html.includes(`<link rel="canonical" href="${url}"`)
          || !html.includes(`<meta property="og:url" content="${url}"`)) errors.push(`${rel}: canonical or Open Graph URL mismatch`);
    }
    const decode = value => value?.replace(/&#39;/g, "'").replace(/&quot;/g, '"').replace(/&gt;/g, '>').replace(/&lt;/g, '<').replace(/&amp;/g, '&');
    // Presentation data may omit unused fields, but cannot invent or alter a public value.
    const subset = (small, large) => {
      if (Array.isArray(small)) return Array.isArray(large) && small.length === large.length && small.every((value, i) => subset(value, large[i]));
      if (small && typeof small === 'object') return large && typeof large === 'object' && Object.entries(small).every(([key, value]) => subset(value, large[key]));
      return small === large;
    };
    const embedded = html.match(/<template id="published-board">([\s\S]*?)<\/template>/)?.[1];
    try {
      const data = JSON.parse(decode(embedded));
      if (!subset(data, board) || JSON.stringify(data.snapshot) !== JSON.stringify(board.snapshot)
          || !['sports', 'kalshi'].every(key => Array.isArray(data[key]?.picks) && data[key].picks.length === (board[key]?.picks || []).length)) errors.push(`${rel}: embedded publication differs from board JSON`);
      checkJsonValue(data, `${rel} embedded board`, ctx, errors);
      const id = rel.match(/^pick\/([^/]+)\/index\.html$/)?.[1];
      if (id && picks.has(id)) {
        const pick = JSON.parse(decode(html.match(/<template id="published-pick">([\s\S]*?)<\/template>/)?.[1]));
        if (pick.id !== id || !subset(pick, picks.get(id))) errors.push(`${rel}: embedded pick differs from public receipt`);
        checkJsonValue(pick, `${rel} embedded pick`, ctx, errors);
      }
    } catch { errors.push(`${rel}: missing or invalid embedded publication`); }
    for (const [, href] of html.matchAll(/href="([^"]+)"/g)) {
      const local = href.startsWith(ctx.origin + '/') ? href.slice(ctx.origin.length) : href;
      if (!local.startsWith('/')) continue;
      const route = local.split(/[?#]/, 1)[0];
      if (/^\/clip(?:\/|$)|\/index\.html$/.test(route) || (!route.endsWith('/') && ctx.files.has(route.slice(1) + '/index.html'))) {
        errors.push(`${rel}: noncanonical internal link ${href}`);
      }
      const target = route.slice(1) + (route.endsWith('/') ? 'index.html' : '');
      if (!ctx.files.has(target)) errors.push(`${rel}: missing internal link ${href}`);
    }
  }
}

/** llms.txt may only link to this site, and every link must be a file in this artifact. */
function checkLlmsTxt(text, ctx, errors) {
  if (!/^# Run It Bet\n\n> .+\n/.test(text)) errors.push('llms.txt: expected a "# Run It Bet" title and a one-line summary');
  const links = [...text.matchAll(/\]\(([^)\s]+)\)/g)].map((m) => m[1]);
  if (!links.length) errors.push('llms.txt: no links');
  for (const url of links) {
    if (!url.startsWith(`${ctx.origin}/`)) { errors.push(`llms.txt: link ${url} is not on ${ctx.origin}`); continue; }
    const target = url.slice(ctx.origin.length + 1).replace(/[?#].*$/, '');
    if (!ctx.files.has(target.endsWith('/') ? `${target}index.html` : target)) errors.push(`llms.txt: link ${url} has no file`);
  }
}

/** Every problem found in `dir`, as human-readable strings. An empty list means it may go live. */
export function validateSite(dir, { origin = DEFAULT_ORIGIN, requirePublishedHtml = true } = {}) {
  const errors = [];
  const originHost = new URL(origin).hostname;
  const ctx = { origin, selfHosts: new Set([originHost]), files: new Set() };
  const unlistedFeatures = new Set();
  const entries = walk(dir);
  for (const e of entries) ctx.files.add(e.name);

  for (const { name, symlink } of entries) {
    if (symlink) { errors.push(`${name}: symbolic link`); continue; }
    if (FORBIDDEN_NAMES.test(name)) { errors.push(`${name}: internal or secret-bearing file must not be published`); continue; }
    if (!ALLOWED_PATHS.some((re) => re.test(name))) errors.push(`${name}: not part of the public site layout`);
    const feature = FEATURE_FILE.exec(name);
    if (feature) {
      unlistedFeatures.add(name);
      checkFeatureImage(dir, name, feature[2], errors);
    }
  }
  for (const name of REQUIRED) if (!ctx.files.has(name)) errors.push(`${name}: missing`);

  for (const { name, symlink } of entries) {
    if (symlink || !TEXT_EXT.test(path.basename(name)) || name.startsWith('.github/')) continue;
    const text = fs.readFileSync(path.join(dir, name), 'utf8');
    for (const [re, what] of LEAK_PATTERNS) if (re.test(text)) errors.push(`${name}: contains a ${what}`);
    if (name.endsWith('.json')) {
      let data;
      try { data = JSON.parse(text); } catch { errors.push(`${name}: not valid JSON`); continue; }
      if (name === 'api/feature.json') {
        const before = errors.length;
        checkFeature(data, unlistedFeatures, errors);
        if (errors.length !== before) continue;
      }
      checkJsonValue(data, name, ctx, errors);
      if (name === 'api/board.json') checkBoard(data, errors);
      else if (name === 'api/agent/today.json') checkFeed(data, ctx, errors);
      else if (name === 'api/snapshots.json') checkSnapshots(data, errors);
      else if (name === 'api/live.json') checkLive(data, errors);
      else if (name === 'api/audio.json') checkAudio(data, dir, ctx, errors);
      else if (name.startsWith('api/archive/')) checkPick(data, name, errors);
    } else if (name.endsWith('.html')) {
      checkHtml(name, text, ctx, errors);
    } else if (name === 'llms.txt') {
      checkLlmsTxt(text, ctx, errors);
    }
  }

  for (const name of unlistedFeatures) errors.push(`${name}: missing from api/feature.json`);
  if (ctx.files.has('.build-commit')) {
    const stamp = fs.readFileSync(path.join(dir, '.build-commit'), 'utf8').trim();
    // Informational only (which source commit built this, and for which address); never a credential.
    if (!/^[0-9a-f]{40} https:\/\/[A-Za-z0-9.-]+$/.test(stamp)) errors.push('.build-commit: expected "<40-hex commit> <https origin>"');
  }
  if (requirePublishedHtml) checkPublishedHtml(dir, ctx, errors);
  return errors;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const i = args.indexOf('--origin');
  const origin = i >= 0 ? args[i + 1] : DEFAULT_ORIGIN;
  const dir = args.find((a, j) => !a.startsWith('--') && args[j - 1] !== '--origin');
  if (!dir) { console.error('usage: validate-site.mjs <site-dir> [--origin https://www.runitbet.com]'); process.exit(2); }
  const errors = validateSite(path.resolve(dir), { origin });
  if (errors.length) {
    console.error(`Site validation FAILED (${errors.length}):`);
    for (const e of errors) console.error(`  - ${e}`);
    process.exit(1);
  }
  console.log(`Site validation passed: ${path.resolve(dir)} (${origin}).`);
}
