'use strict';

// Environment variables (set on Render / host):
// SUPABASE_URL, SUPABASE_SERVICE_KEY, ADMIN_PASS, PORT
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const { createClient } = require('@supabase/supabase-js');

const PORT = Number(process.env.PORT) || 3000;
const RAW_SUPA_URL = (process.env.SUPABASE_URL || '').trim();
const RAW_SUPA_KEY = (process.env.SUPABASE_SERVICE_KEY || '').trim();
const RAW_ADMIN_PASS = (process.env.ADMIN_PASS || '').trim();

const HAS_SUPABASE =
  Boolean(RAW_SUPA_URL && RAW_SUPA_KEY) &&
  !RAW_SUPA_URL.includes('YOUR-PROJECT') &&
  !RAW_SUPA_KEY.includes('your-service-role-key');

const HAS_ADMIN_PASS_ENV =
  Boolean(RAW_ADMIN_PASS) && RAW_ADMIN_PASS !== 'change-me-to-a-long-random-password';

const db = HAS_SUPABASE
  ? createClient(RAW_SUPA_URL, RAW_SUPA_KEY, {
      auth: { persistSession: false, autoRefreshToken: false },
    })
  : null;

const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const CODE_RE = /^[A-Z0-9]{8}$/;
const NUM_RE = /^[0-9]{2}$/;
const HR_KEY_RE = /^([AB])([0-9])$/i;
const HR_NUM_RE = /^([0-9])\1\1$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_NUMS_PER_ROUND = 49;
const HR_RATE_PER_10 = 95;

const DATA_DIR = path.join(__dirname, '.data');
const DATA_FILE = path.join(DATA_DIR, 'mk-king-db.json');

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function must(result) {
  if (result.error) {
    console.error('[db]', result.error.message || result.error);
    throw new HttpError(500, 'Database error');
  }
  return result.data;
}

const sha256hex = (v) => crypto.createHash('sha256').update(String(v)).digest('hex');

function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  const dk = crypto.scryptSync(String(pw), salt, 64).toString('hex');
  return `${salt}:${dk}`;
}

function verifyHashedPassword(pw, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, expectedHex] = stored.split(':');
  const got = crypto.scryptSync(String(pw), salt, 64);
  const exp = Buffer.from(expectedHex, 'hex');
  return got.length === exp.length && crypto.timingSafeEqual(got, exp);
}

// Per-key async mutex so wallet / round settlement cannot race
const locks = new Map();
function withLock(key, fn) {
  const prev = locks.get(key) || Promise.resolve();
  const next = prev.then(fn, fn);
  locks.set(key, next.catch(() => {}));
  return next.finally(() => {
    if (locks.get(key) === next) locks.delete(key);
  });
}

function createLimiter(windowMs, max) {
  const hits = new Map();
  setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits) if (v.reset <= now) hits.delete(k);
  }, windowMs).unref();
  return {
    blocked(key) {
      const e = hits.get(key);
      return Boolean(e && e.reset > Date.now() && e.count >= max);
    },
    fail(key) {
      const now = Date.now();
      let e = hits.get(key);
      if (!e || e.reset <= now) {
        e = { count: 0, reset: now + windowMs };
        hits.set(key, e);
      }
      e.count += 1;
    },
    clear(key) {
      hits.delete(key);
    },
  };
}

const adminLimiter = createLimiter(15 * 60 * 1000, 12);
const authLimiter = createLimiter(10 * 60 * 1000, 40);
const genLimiter = createLimiter(60 * 60 * 1000, 3);

function normDeviceId(value) {
  const s = String(value || '').trim().replace(/[^a-zA-Z0-9_-]/g, '');
  return s.length >= 8 && s.length <= 64 ? s : '';
}

function text(value, max, field, required = false) {
  if (value === undefined || value === null) value = '';
  if (typeof value !== 'string' && typeof value !== 'number') throw new HttpError(400, `${field} must be text`);
  const s = String(value).trim();
  if (required && !s) throw new HttpError(400, `${field} is required`);
  if (s.length > max) throw new HttpError(400, `${field} is too long (max ${max})`);
  return s;
}

function intVal(value, min, max, field) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new HttpError(400, `${field} must be a whole number (${min}-${max})`);
  }
  return n;
}

function link(value, field, required = false) {
  const s = text(value, 500, field, required);
  if (!s) return '';
  let u;
  try {
    u = new URL(s);
  } catch {
    throw new HttpError(400, `${field} must be a valid https:// or tg:// URL`);
  }
  if (!['https:', 'http:', 'tg:'].includes(u.protocol)) {
    throw new HttpError(400, `${field} must start with https://, http:// or tg://`);
  }
  return u.toString();
}

function imageInput(value, field) {
  if (value === undefined || value === null) return '';
  if (typeof value !== 'string') throw new HttpError(400, `${field} must be text`);
  const s = value.trim();
  if (!s) return '';
  if (/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(s)) {
    if (s.length > 480000) throw new HttpError(400, `${field} image too large (max ~350KB)`);
    return s;
  }
  return link(s, field, false);
}

function normCode(raw) {
  const s = String(raw || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  return CODE_RE.test(s) ? s : null;
}

function generateLoginCode() {
  let out = '';
  for (let i = 0; i < 8; i++) out += CODE_ALPHABET[crypto.randomInt(CODE_ALPHABET.length)];
  return out;
}

function normNum(raw) {
  const s = String(raw ?? '').trim();
  if (/^\d$/.test(s)) return '0' + s;
  if (NUM_RE.test(s)) return s;
  return null;
}

function parseHrLocName(locName) {
  const m = String(locName || '').match(/^(.*)\s·\sHR\s([AB])$/);
  return m ? { baseLocationName: m[1], side: m[2] } : null;
}

function formatBetForClient(b) {
  const hr = parseHrLocName(b.location_name);
  if (!hr) {
    return { ...b, betType: 'jodi', baseLocationName: b.location_name };
  }
  const d = String(b.num || '00').slice(-1);
  return {
    ...b,
    betType: 'hr',
    hrSide: hr.side,
    hrDigit: d,
    hrNum: d.repeat(3),
    baseLocationName: hr.baseLocationName,
  };
}

const IST_OFFSET_MS = 5.5 * 3600 * 1000;

function parseCloseTimeMinutesIST(raw) {
  const s = String(raw || '').trim();
  const m = s.match(/^(\d{1,2})(?:[:.](\d{2}))?(?:[:.]\d{2})?\s*(A\.?M\.?|P\.?M\.?)?$/i);
  if (!m) return null;
  let hh = Number(m[1]);
  const mm = m[2] !== undefined ? Number(m[2]) : 0;
  const apRaw = m[3] ? m[3].replace(/\./g, '').toUpperCase() : null;
  if (mm < 0 || mm > 59) return null;
  if (apRaw) {
    if (hh < 1 || hh > 12) return null;
    if (apRaw === 'AM') hh = hh === 12 ? 0 : hh;
    else hh = hh === 12 ? 12 : hh + 12;
  } else if (hh < 0 || hh > 23) {
    return null;
  }
  return { hh, mm };
}

function computeNextCloseAtIST(closeTimeStr, preferFuture = true) {
  const parsed = parseCloseTimeMinutesIST(closeTimeStr);
  if (!parsed) return null;
  const nowMs = Date.now();
  const nowIst = new Date(nowMs + IST_OFFSET_MS);
  let targetUtcMs = Date.UTC(
    nowIst.getUTCFullYear(),
    nowIst.getUTCMonth(),
    nowIst.getUTCDate(),
    parsed.hh,
    parsed.mm,
    0,
    0,
  ) - IST_OFFSET_MS;
  if (preferFuture && targetUtcMs <= nowMs) {
    targetUtcMs += 24 * 3600 * 1000;
  }
  return new Date(targetUtcMs).toISOString();
}

const DEFAULT_LOC_HEADER_TEXT = 'JODI RATE: 10 KA 950 · HR RATE: 100 KA 950';

function extractAdminHashMeta(rawBtns) {
  if (!Array.isArray(rawBtns)) return '';
  const f = rawBtns.find((x) => x && typeof x === 'object' && typeof x.__ksj_admin_hash === 'string');
  return f ? f.__ksj_admin_hash : '';
}

function extractLocUiMeta(rawBtns) {
  if (!Array.isArray(rawBtns)) {
    return { headerText: DEFAULT_LOC_HEADER_TEXT, bannerEnabled: false, bannerImage: '', bannerLink: '' };
  }
  const f = rawBtns.find((x) => x && typeof x === 'object' && x.__ksj_loc_ui && typeof x.__ksj_loc_ui === 'object');
  const ui = f ? f.__ksj_loc_ui : {};
  return {
    headerText: String(ui.headerText || '').trim() || DEFAULT_LOC_HEADER_TEXT,
    bannerEnabled: Boolean(ui.bannerEnabled),
    bannerImage: String(ui.bannerImage || ''),
    bannerLink: String(ui.bannerLink || ''),
  };
}

function cleanActionButtons(rawBtns) {
  if (!Array.isArray(rawBtns)) return [];
  return rawBtns
    .filter((x) => x && typeof x === 'object' && !x.__ksj_admin_hash && !x.__ksj_loc_ui && x.label && x.url)
    .map((x) => ({ label: String(x.label), url: String(x.url) }));
}

function buildStoredActionButtons(cleanBtns, curHash, locUi) {
  const out = [...cleanBtns];
  if (curHash) out.push({ __ksj_admin_hash: curHash });
  if (locUi) out.push({ __ksj_loc_ui: locUi });
  return out;
}

function normalizeSettings(s) {
  const locUi = extractLocUiMeta(s?.action_buttons);
  if (!s) {
    return {
      id: 1,
      telegram_username: '',
      telegram_link: 'https://t.me/',
      help_link: 'https://t.me/',
      default_win_rate: 950,
      min_withdraw: 100,
      ad_enabled: false,
      ad_text: '',
      ad_image: '',
      ad_link: '',
      locations_header_text: locUi.headerText,
      locations_banner_enabled: locUi.bannerEnabled,
      locations_banner_image: locUi.bannerImage,
      locations_banner_link: locUi.bannerLink,
      action_buttons: [],
    };
  }
  return {
    id: 1,
    telegram_username: s.telegram_username || '',
    telegram_link: s.telegram_link || 'https://t.me/',
    help_link: s.help_link || s.telegram_link || 'https://t.me/',
    default_win_rate: Number(s.default_win_rate) || 950,
    min_withdraw: Number(s.min_withdraw) || 100,
    ad_enabled: Boolean(s.ad_enabled),
    ad_text: s.ad_text || '',
    ad_image: s.ad_image || '',
    ad_link: s.ad_link || '',
    locations_header_text: locUi.headerText,
    locations_banner_enabled: locUi.bannerEnabled,
    locations_banner_image: locUi.bannerImage,
    locations_banner_link: locUi.bannerLink,
    action_buttons: cleanActionButtons(s.action_buttons),
  };
}

function createInitialLocalDb() {
  const now = new Date().toISOString();
  const sampleLocs = [
    { name: 'FARIDABAD', close_time: '2:32 PM', result_window: '2:33 PM - 3:33 PM', card_theme: 1 },
    { name: 'GHAZIABAD', close_time: '4:45 PM', result_window: '4:50 PM - 5:45 PM', card_theme: 2 },
    { name: 'GALI', close_time: '8:30 PM', result_window: '8:35 PM - 9:30 PM', card_theme: 3 },
    { name: 'DISAWAR', close_time: '11:30 PM', result_window: '11:35 PM - 12:30 AM', card_theme: 4 },
    { name: 'ROYAL GOLD', close_time: '6:15 PM', result_window: '6:20 PM - 7:15 PM', card_theme: 5 },
    { name: 'EMERALD CLUB', close_time: '9:45 PM', result_window: '9:50 PM - 10:45 PM', card_theme: 6 },
  ];
  return {
    settings: {
      id: 1,
      telegram_username: '',
      telegram_link: 'https://t.me/',
      help_link: 'https://t.me/',
      default_win_rate: 950,
      min_withdraw: 100,
      ad_enabled: false,
      ad_text: 'Instant Coin Deposit & Fast UPI Withdrawal',
      ad_image: '',
      ad_link: 'https://t.me/',
      action_buttons: [],
      updated_at: now,
    },
    users: [],
    locations: sampleLocs.map((l, idx) => ({
      id: crypto.randomUUID(),
      sort_order: idx + 1,
      name: l.name,
      close_time: l.close_time,
      close_at: computeNextCloseAtIST(l.close_time, true),
      result_window: l.result_window,
      win_rate_per_10: 950,
      card_theme: l.card_theme,
      status: 'open',
      round_id: `r_${Date.now()}_${idx + 1}`,
      winner_number: '',
      is_active: true,
      result_at: null,
      created_at: now,
      updated_at: now,
    })),
    bets: [],
    ledger: [],
    withdrawals: [],
    results: [],
  };
}

function readLocalDb() {
  try {
    if (!fs.existsSync(DATA_FILE)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
      const init = createInitialLocalDb();
      fs.writeFileSync(DATA_FILE, JSON.stringify(init, null, 2), 'utf8');
      return init;
    }
    return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  } catch {
    return createInitialLocalDb();
  }
}

function writeLocalDb(data) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2), 'utf8');
}

async function getRawSettingsRow() {
  if (db) {
    const res = await db.from('coins_settings').select('*').eq('id', 1).maybeSingle();
    return must(res);
  }
  return readLocalDb().settings;
}

async function isLocationOpen(loc) {
  if (!loc || !loc.is_active || loc.status !== 'open') return false;
  if (loc.close_at) {
    const t = Date.parse(loc.close_at);
    if (!Number.isNaN(t) && Date.now() >= t) return false;
  }
  return true;
}

function getLocationClosedReason(loc) {
  if (!loc || !loc.is_active) return 'This location is currently unavailable';
  if (loc.status === 'result') return 'Result already declared for this round';
  if (loc.status === 'closed') return 'This location is manually closed by Admin';
  if (loc.close_at) {
    const t = Date.parse(loc.close_at);
    if (!Number.isNaN(t) && Date.now() >= t) return 'Close time is over! Betting is auto-closed for this location.';
  }
  return null;
}

async function serializeLocationsForUser(locs, userCode = null, preloadedBets = null) {
  const userRoundCounts = new Map();
  if (userCode) {
    let bets = preloadedBets;
    if (!bets) {
      if (db) {
        bets = must(
          await db.from('coins_bets').select('location_id, location_name, round_id, num').eq('login_code', userCode).eq('status', 'pending'),
        ) || [];
      } else {
        bets = readLocalDb().bets.filter((b) => b.login_code === userCode);
      }
    }
    for (const b of bets) {
      if (parseHrLocName(b.location_name)) continue;
      const key = `${b.location_id}:${b.round_id}`;
      if (!userRoundCounts.has(key)) userRoundCounts.set(key, new Set());
      userRoundCounts.get(key).add(b.num);
    }
  }
  const out = [];
  for (const l of locs) {
    const open = await isLocationOpen(l);
    const usedSet = userRoundCounts.get(`${l.id}:${l.round_id}`);
    out.push({
      ...l,
      isOpen: open,
      autoCloseEnabled: Boolean(l.close_at),
      effectiveStatus: l.status === 'result' ? 'result' : open ? 'open' : 'closed',
      usedNumbersCount: usedSet ? usedSet.size : 0,
      maxNumbers: MAX_NUMS_PER_ROUND,
      hrRatePer10: HR_RATE_PER_10,
    });
  }
  return out;
}

function publicSettingsPayload(s) {
  const n = normalizeSettings(s);
  return {
    telegramUsername: n.telegram_username,
    telegramLink: n.telegram_link,
    helpLink: n.help_link,
    defaultWinRate: n.default_win_rate,
    minWithdraw: n.min_withdraw,
    ad: n.ad_enabled && (n.ad_text || n.ad_image) ? { text: n.ad_text, image: n.ad_image, link: n.ad_link } : null,
    locationsHeaderText: n.locations_header_text || DEFAULT_LOC_HEADER_TEXT,
    locationsBanner: n.locations_banner_enabled && n.locations_banner_image
      ? { image: n.locations_banner_image, link: n.locations_banner_link }
      : null,
    actionButtons: n.action_buttons,
  };
}

function sanitizeUser(u) {
  return {
    loginCode: u.login_code,
    coins: Number(u.coins) || 0,
    totalAdded: Number(u.total_added) || 0,
    totalStaked: Number(u.total_staked) || 0,
    totalWon: Number(u.total_won) || 0,
    totalWithdrawn: Number(u.total_withdrawn) || 0,
    isBlocked: Boolean(u.is_blocked),
    createdAt: u.created_at,
  };
}

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({ limit: '2mb' }));

app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'X-Frame-Options': 'SAMEORIGIN',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  });
  if (req.secure) res.set('Strict-Transport-Security', 'max-age=63072000');
  next();
});

app.use('/api', (req, res, next) => {
  res.set({
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Admin-Pass',
  });
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// ───────────────────── REAL-TIME SSE STREAM HUB ─────────────────────
const userStreams = new Map(); // login_code -> Set<res>
const adminStreams = new Set(); // Set<res>
const liveVersions = { user: 1, admin: 1 };

function sseWrite(res, eventName, payload) {
  try {
    res.write(`event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`);
  } catch {}
}

function emitUserSync(payload = {}, targetCode = null) {
  liveVersions.user += 1;
  const msg = { v: liveVersions.user, ts: Date.now(), ...payload };
  if (targetCode) {
    const set = userStreams.get(targetCode);
    if (set) for (const res of set) sseWrite(res, 'sync', msg);
    return;
  }
  for (const set of userStreams.values()) {
    for (const res of set) sseWrite(res, 'sync', msg);
  }
}

function emitAdminSync(payload = {}) {
  liveVersions.admin += 1;
  const msg = { v: liveVersions.admin, ts: Date.now(), ...payload };
  for (const res of adminStreams) sseWrite(res, 'sync', msg);
}

setInterval(() => {
  for (const set of userStreams.values()) {
    for (const res of set) {
      try { res.write(': ping\n\n'); } catch {}
    }
  }
  for (const res of adminStreams) {
    try { res.write(': ping\n\n'); } catch {}
  }
}, 25000).unref();

const autoClosedNotified = new Set();
setInterval(async () => {
  try {
    const locs = db
      ? (await db.from('coins_locations').select('id, round_id, status, is_active, close_at').eq('is_active', true).eq('status', 'open')).data || []
      : readLocalDb().locations.filter((l) => l.is_active && l.status === 'open');
    const now = Date.now();
    for (const l of locs) {
      if (!l.close_at) continue;
      const t = Date.parse(l.close_at);
      if (Number.isNaN(t) || now < t) continue;
      const key = `${l.id}:${l.round_id}:${l.close_at}`;
      if (autoClosedNotified.has(key)) continue;
      autoClosedNotified.add(key);
      if (autoClosedNotified.size > 500) autoClosedNotified.clear();
      emitUserSync({ type: 'location_auto_closed', locationId: l.id });
      emitAdminSync({ type: 'location_auto_closed', locationId: l.id });
    }
  } catch {}
}, 4000).unref();

// ───────────────────── PUBLIC & AUTH ─────────────────────
app.get('/api/public/config', wrap(async (_req, res) => {
  const s = await getRawSettingsRow();
  res.json(publicSettingsPayload(s));
}));

app.post('/api/auth/generate', wrap(async (req, res) => {
  const deviceId = normDeviceId(req.body?.deviceId);
  const ipKey = `gen:${req.ip}`;

  if (db) {
    if (deviceId) {
      const ex = await db.from('coins_users').select('login_code').eq('device_id', deviceId).maybeSingle();
      if (!ex.error && ex.data) {
        return res.json({ loginCode: ex.data.login_code, existing: true });
      }
      if (ex.error && ex.error.code !== '42703') must(ex);
    }

    if (genLimiter.blocked(ipKey)) throw new HttpError(429, 'Account ID already created on this network. Use your existing ID.');
    genLimiter.fail(ipKey);

    for (let i = 0; i < 6; i++) {
      const code = generateLoginCode();
      const row = deviceId ? { login_code: code, device_id: deviceId } : { login_code: code };
      let r = await db.from('coins_users').insert(row).select('login_code').single();
      if (r.error && r.error.code === '42703' && deviceId) {
        r = await db.from('coins_users').insert({ login_code: code }).select('login_code').single();
      }
      if (!r.error) {
        emitAdminSync({ type: 'user_created', loginCode: r.data.login_code });
        return res.status(201).json({ loginCode: r.data.login_code, existing: false });
      }
      if (r.error.code === '23505' && deviceId) {
        const again = await db.from('coins_users').select('login_code').eq('device_id', deviceId).maybeSingle();
        if (!again.error && again.data) return res.json({ loginCode: again.data.login_code, existing: true });
        continue;
      }
      if (r.error.code !== '23505') must(r);
    }
    throw new HttpError(500, 'Could not generate login code');
  }

  const store = readLocalDb();
  if (deviceId) {
    const found = store.users.find((u) => u.device_id === deviceId);
    if (found) return res.json({ loginCode: found.login_code, existing: true });
  }
  if (genLimiter.blocked(ipKey)) throw new HttpError(429, 'Account ID already created on this network. Use your existing ID.');
  genLimiter.fail(ipKey);

  const existing = new Set(store.users.map((u) => u.login_code));
  let code = '';
  for (let i = 0; i < 10; i++) {
    const c = generateLoginCode();
    if (!existing.has(c)) {
      code = c;
      break;
    }
  }
  if (!code) throw new HttpError(500, 'Could not generate login code');
  const now = new Date().toISOString();
  store.users.unshift({
    login_code: code,
    coins: 0,
    total_added: 0,
    total_staked: 0,
    total_won: 0,
    total_withdrawn: 0,
    is_blocked: false,
    note: '',
    device_id: deviceId || null,
    session_token_hash: null,
    last_login_at: null,
    created_at: now,
    updated_at: now,
  });
  writeLocalDb(store);
  emitAdminSync({ type: 'user_created', loginCode: code });
  res.status(201).json({ loginCode: code, existing: false });
}));

async function buildUserSnapshot(userRow) {
  const code = userRow.login_code;
  if (db) {
    const [rawSettings, locs, bets, ledger, withdrawals, results] = await Promise.all([
      getRawSettingsRow(),
      db.from('coins_locations').select('*').eq('is_active', true).order('sort_order').order('created_at'),
      db.from('coins_bets').select('*').eq('login_code', code).order('created_at', { ascending: false }).limit(500),
      db.from('coins_ledger').select('*').eq('login_code', code).order('created_at', { ascending: false }).limit(120),
      db.from('coins_withdrawals').select('*').eq('login_code', code).order('created_at', { ascending: false }).limit(80),
      db.from('coins_results').select('*').order('declared_at', { ascending: false }).limit(100),
    ]);
    const betList = must(bets) || [];
    return {
      serverNow: new Date().toISOString(),
      user: sanitizeUser(userRow),
      settings: publicSettingsPayload(rawSettings),
      locations: await serializeLocationsForUser(must(locs) || [], code, betList),
      bets: betList.slice(0, 500).map(formatBetForClient),
      ledger: must(ledger) || [],
      withdrawals: must(withdrawals) || [],
      results: must(results) || [],
    };
  }
  const store = readLocalDb();
  const locs = store.locations.filter((l) => l.is_active).sort((a, b) => a.sort_order - b.sort_order);
  const userBets = store.bets.filter((b) => b.login_code === code);
  return {
    serverNow: new Date().toISOString(),
    user: sanitizeUser(userRow),
    settings: publicSettingsPayload(store.settings),
    locations: await serializeLocationsForUser(locs, code, userBets),
    bets: userBets.slice(0, 500).map(formatBetForClient),
    ledger: store.ledger.filter((l) => l.login_code === code).slice(0, 120),
    withdrawals: store.withdrawals.filter((w) => w.login_code === code).slice(0, 80),
    results: store.results.slice(0, 100),
  };
}

app.post('/api/auth/login', wrap(async (req, res) => {
  const ipKey = `login:${req.ip}`;
  if (authLimiter.blocked(ipKey)) throw new HttpError(429, 'Too many login attempts. Try again shortly.');

  const code = normCode(req.body?.loginCode);
  if (!code) {
    authLimiter.fail(ipKey);
    throw new HttpError(400, 'Enter valid 8-character Login Code');
  }

  const token = crypto.randomBytes(32).toString('base64url');
  const tokenHash = sha256hex(token);
  const now = new Date().toISOString();

  let user;
  if (db) {
    const found = must(await db.from('coins_users').select('*').eq('login_code', code).maybeSingle());
    if (!found) {
      authLimiter.fail(ipKey);
      throw new HttpError(404, 'Login code not found. Generate a new code first.');
    }
    if (found.is_blocked) throw new HttpError(403, 'Account blocked. Contact admin on Telegram.');
    user = must(
      await db
        .from('coins_users')
        .update({ session_token_hash: tokenHash, last_login_at: now })
        .eq('login_code', code)
        .select('*')
        .single(),
    );
  } else {
    const store = readLocalDb();
    const found = store.users.find((u) => u.login_code === code);
    if (!found) {
      authLimiter.fail(ipKey);
      throw new HttpError(404, 'Login code not found. Generate a new code first.');
    }
    if (found.is_blocked) throw new HttpError(403, 'Account blocked. Contact admin on Telegram.');
    found.session_token_hash = tokenHash;
    found.last_login_at = now;
    found.updated_at = now;
    writeLocalDb(store);
    user = found;
  }

  authLimiter.clear(ipKey);
  const snapshot = await buildUserSnapshot(user);
  res.json({ token, ...snapshot });
}));

app.post('/api/auth/logout', wrap(async (req, res) => {
  const auth = req.get('authorization') || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  if (token && token.length <= 120) {
    const tokenHash = sha256hex(token);
    if (db) {
      await db.from('coins_users').update({ session_token_hash: null }).eq('session_token_hash', tokenHash);
    } else {
      const store = readLocalDb();
      const u = store.users.find((x) => x.session_token_hash === tokenHash);
      if (u) { u.session_token_hash = null; writeLocalDb(store); }
    }
  }
  res.json({ ok: true });
}));

async function requireUser(req, _res, next) {
  const auth = req.get('authorization') || '';
  const queryTok = typeof req.query.token === 'string' ? req.query.token.trim() : '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : queryTok;
  if (!token || token.length > 120) return next(new HttpError(401, 'Please login with your 8-character code.'));
  const tokenHash = sha256hex(token);

  let user;
  if (db) {
    user = must(await db.from('coins_users').select('*').eq('session_token_hash', tokenHash).maybeSingle());
  } else {
    user = readLocalDb().users.find((u) => u.session_token_hash === tokenHash) || null;
  }
  if (!user) return next(new HttpError(401, 'Session expired. Please login again.'));
  if (user.is_blocked) return next(new HttpError(403, 'Account blocked. Contact admin.'));
  req.user = user;
  next();
}

// ───────────────────── USER WALLET, BETS, WITHDRAW & LIVE STREAM ─────────────────────
app.get('/api/live-version', wrap(requireUser), (_req, res) => {
  res.json({ version: liveVersions.user });
});

app.get('/api/stream', wrap(requireUser), (req, res) => {
  res.set({
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache, no-transform',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no',
  });
  if (typeof res.flushHeaders === 'function') res.flushHeaders();

  const code = req.user.login_code;
  if (!userStreams.has(code)) userStreams.set(code, new Set());
  const set = userStreams.get(code);
  set.add(res);

  sseWrite(res, 'ready', { v: liveVersions.user, ts: Date.now() });

  req.on('close', () => {
    set.delete(res);
    if (!set.size) userStreams.delete(code);
  });
});

app.get('/api/me', wrap(requireUser), wrap(async (req, res) => {
  res.json(await buildUserSnapshot(req.user));
}));

app.post('/api/locations/:id/bet', wrap(requireUser), wrap(async (req, res) => {
  const locId = String(req.params.id || '');
  if (!UUID_RE.test(locId)) throw new HttpError(400, 'Invalid location');
  const rawPicks = Array.isArray(req.body?.picks) ? req.body.picks : [];
  if (!rawPicks.length || rawPicks.length > MAX_NUMS_PER_ROUND + 20) {
    throw new HttpError(400, `Choose between 1 and ${MAX_NUMS_PER_ROUND} numbers (plus optional HR A/B)`);
  }

  // Separate normal 00-99 Jodi picks and HR (000-999 A/B) picks
  const jodiPickMap = new Map();
  const hrPickMap = new Map();
  for (const item of rawPicks) {
    const isHr =
      item?.type === 'hr' ||
      item?.betType === 'hr' ||
      Boolean(item?.hrSide) ||
      Boolean(item?.side) ||
      HR_KEY_RE.test(String(item?.key || ''));

    if (isHr) {
      let side = '';
      let digit = '';
      if (HR_KEY_RE.test(String(item?.key || ''))) {
        const m = String(item.key).match(HR_KEY_RE);
        side = m[1].toUpperCase();
        digit = m[2];
      } else {
        side = String(item?.hrSide || item?.side || '').trim().toUpperCase();
        const rawD = String(item?.hrDigit ?? item?.num ?? '').trim();
        if (HR_NUM_RE.test(rawD)) digit = rawD[0];
        else if (/^[0-9]$/.test(rawD)) digit = rawD;
        else if (/^0[0-9]$/.test(rawD)) digit = rawD[1];
      }
      if (!['A', 'B'].includes(side) || !/^[0-9]$/.test(digit)) {
        throw new HttpError(400, 'HR bet must select 000-999 with A or B');
      }
      const stake = intVal(item?.stake, 1, 1000000, `Stake for ${digit.repeat(3)} ${side}`);
      const k = `${side}:${digit}`;
      hrPickMap.set(k, (hrPickMap.get(k) || 0) + stake);
    } else {
      const n = normNum(item?.num);
      if (!n) throw new HttpError(400, 'Each number must be 00 to 99');
      const stake = intVal(item?.stake, 1, 1000000, `Stake for ${n}`);
      jodiPickMap.set(n, (jodiPickMap.get(n) || 0) + stake);
    }
  }
  const totalCost =
    [...jodiPickMap.values()].reduce((s, v) => s + v, 0) +
    [...hrPickMap.values()].reduce((s, v) => s + v, 0);
  if (totalCost <= 0) throw new HttpError(400, 'Total bet coins must be positive');

  const buildNote = (locName) => {
    const parts = [];
    if (jodiPickMap.size) parts.push(`${jodiPickMap.size} num`);
    if (hrPickMap.size) parts.push(`${hrPickMap.size} HR`);
    return `${locName} · ${parts.join(' + ')} (${totalCost} coins)`;
  };

  const code = req.user.login_code;
  const result = await withLock(`user:${code}`, async () => {
    if (db) {
      const [locRes, userRes] = await Promise.all([
        db.from('coins_locations').select('*').eq('id', locId).maybeSingle(),
        db.from('coins_users').select('*').eq('login_code', code).single(),
      ]);
      const loc = must(locRes);
      const user = must(userRes);
      if (!loc || !(await isLocationOpen(loc))) {
        throw new HttpError(400, getLocationClosedReason(loc) || 'This location is currently closed for betting');
      }
      const existingBets = must(
        await db.from('coins_bets').select('num, location_name').eq('login_code', code).eq('location_id', loc.id).eq('round_id', loc.round_id),
      ) || [];
      const existingJodiNums = new Set(existingBets.filter((b) => !parseHrLocName(b.location_name)).map((b) => b.num));
      const unionNums = new Set(existingJodiNums);
      for (const n of jodiPickMap.keys()) unionNums.add(n);
      if (unionNums.size > MAX_NUMS_PER_ROUND) {
        throw new HttpError(400, `Maximum ${MAX_NUMS_PER_ROUND} numbers allowed per location open (you have ${existingJodiNums.size} already placed)`);
      }
      const curCoins = Number(user.coins) || 0;
      if (curCoins < totalCost) throw new HttpError(400, `Not enough coins. Balance: ${curCoins}, Needed: ${totalCost}`);

      const newBalance = curCoins - totalCost;
      const updUser = must(
        await db
          .from('coins_users')
          .update({ coins: newBalance, total_staked: (Number(user.total_staked) || 0) + totalCost })
          .eq('login_code', code)
          .eq('coins', curCoins)
          .select('*')
          .maybeSingle(),
      );
      if (!updUser) throw new HttpError(409, 'Wallet changed, please try again');

      const betRows = [
        ...[...jodiPickMap.entries()].map(([num, stake]) => ({
          login_code: code,
          location_id: loc.id,
          location_name: loc.name,
          round_id: loc.round_id,
          num,
          stake,
          win_rate_per_10: loc.win_rate_per_10,
          status: 'pending',
          payout: 0,
        })),
        ...[...hrPickMap.entries()].map(([k, stake]) => {
          const [side, digit] = k.split(':');
          return {
            login_code: code,
            location_id: loc.id,
            location_name: `${loc.name} · HR ${side}`,
            round_id: loc.round_id,
            num: `0${digit}`,
            stake,
            win_rate_per_10: HR_RATE_PER_10,
            status: 'pending',
            payout: 0,
          };
        }),
      ];
      const insertedBets = must(await db.from('coins_bets').insert(betRows).select('*'));
      must(
        await db.from('coins_ledger').insert({
          login_code: code,
          kind: 'bet',
          amount: -totalCost,
          balance_after: newBalance,
          note: buildNote(loc.name),
        }),
      );
      return { user: sanitizeUser(updUser), bets: insertedBets.map(formatBetForClient), usedCount: unionNums.size };
    }

    const store = readLocalDb();
    const loc = store.locations.find((l) => l.id === locId);
    const user = store.users.find((u) => u.login_code === code);
    if (!loc || !(await isLocationOpen(loc))) {
      throw new HttpError(400, getLocationClosedReason(loc) || 'This location is currently closed for betting');
    }
    if (!user) throw new HttpError(404, 'User not found');

    const existingNums = new Set(
      store.bets
        .filter((b) => b.login_code === code && b.location_id === loc.id && b.round_id === loc.round_id && !parseHrLocName(b.location_name))
        .map((b) => b.num),
    );
    const unionNums = new Set(existingNums);
    for (const n of jodiPickMap.keys()) unionNums.add(n);
    if (unionNums.size > MAX_NUMS_PER_ROUND) {
      throw new HttpError(400, `Maximum ${MAX_NUMS_PER_ROUND} numbers allowed per location open (already placed: ${existingNums.size})`);
    }
    if (user.coins < totalCost) throw new HttpError(400, `Not enough coins. Balance: ${user.coins}, Needed: ${totalCost}`);

    const now = new Date().toISOString();
    user.coins -= totalCost;
    user.total_staked = (Number(user.total_staked) || 0) + totalCost;
    user.updated_at = now;

    const created = [];
    for (const [num, stake] of jodiPickMap.entries()) {
      const row = {
        id: crypto.randomUUID(),
        login_code: code,
        location_id: loc.id,
        location_name: loc.name,
        round_id: loc.round_id,
        num,
        stake,
        win_rate_per_10: loc.win_rate_per_10,
        status: 'pending',
        payout: 0,
        created_at: now,
      };
      store.bets.unshift(row);
      created.push(row);
    }
    for (const [k, stake] of hrPickMap.entries()) {
      const [side, digit] = k.split(':');
      const row = {
        id: crypto.randomUUID(),
        login_code: code,
        location_id: loc.id,
        location_name: `${loc.name} · HR ${side}`,
        round_id: loc.round_id,
        num: `0${digit}`,
        stake,
        win_rate_per_10: HR_RATE_PER_10,
        status: 'pending',
        payout: 0,
        created_at: now,
      };
      store.bets.unshift(row);
      created.push(row);
    }
    store.ledger.unshift({
      id: crypto.randomUUID(),
      login_code: code,
      kind: 'bet',
      amount: -totalCost,
      balance_after: user.coins,
      note: buildNote(loc.name),
      created_at: now,
    });
    writeLocalDb(store);
    return { user: sanitizeUser(user), bets: created.map(formatBetForClient), usedCount: unionNums.size };
  });

  emitAdminSync({ type: 'bet_placed', loginCode: code, locationId: locId });
  emitUserSync({ type: 'bet_placed', locationId: locId }, code);
  res.status(201).json(result);
}));

app.post('/api/withdraw', wrap(requireUser), wrap(async (req, res) => {
  const code = req.user.login_code;
  const upi = text(req.body?.upi, 120, 'UPI ID or UPI Number', true);
  if (upi.length < 4) throw new HttpError(400, 'Enter valid UPI ID or 10-digit UPI number');
  const holderName = text(req.body?.holderName, 80, 'Account holder name');
  const settings = normalizeSettings(await getRawSettingsRow());
  const amount = intVal(req.body?.amount, settings.min_withdraw, 10000000, 'Withdraw amount');

  const out = await withLock(`user:${code}`, async () => {
    if (db) {
      const user = must(await db.from('coins_users').select('*').eq('login_code', code).single());
      const curCoins = Number(user.coins) || 0;
      if (curCoins < amount) throw new HttpError(400, `Insufficient coins. Available: ${curCoins}`);
      const newBal = curCoins - amount;
      const updUser = must(
        await db.from('coins_users').update({ coins: newBal }).eq('login_code', code).eq('coins', curCoins).select('*').maybeSingle(),
      );
      if (!updUser) throw new HttpError(409, 'Wallet changed, try again');
      const withdrawal = must(
        await db
          .from('coins_withdrawals')
          .insert({ login_code: code, amount, upi, holder_name: holderName, status: 'pending' })
          .select('*')
          .single(),
      );
      must(
        await db.from('coins_ledger').insert({
          login_code: code,
          kind: 'withdraw_hold',
          amount: -amount,
          balance_after: newBal,
          note: `Withdraw request (${upi})`,
        }),
      );
      return { user: sanitizeUser(updUser), withdrawal };
    }

    const store = readLocalDb();
    const user = store.users.find((u) => u.login_code === code);
    if (!user) throw new HttpError(404, 'User not found');
    if (user.coins < amount) throw new HttpError(400, `Insufficient coins. Available: ${user.coins}`);
    const now = new Date().toISOString();
    user.coins -= amount;
    user.updated_at = now;
    const withdrawal = {
      id: crypto.randomUUID(),
      login_code: code,
      amount,
      upi,
      holder_name: holderName,
      status: 'pending',
      admin_note: '',
      created_at: now,
      updated_at: now,
    };
    store.withdrawals.unshift(withdrawal);
    store.ledger.unshift({
      id: crypto.randomUUID(),
      login_code: code,
      kind: 'withdraw_hold',
      amount: -amount,
      balance_after: user.coins,
      note: `Withdraw request (${upi})`,
      created_at: now,
    });
    writeLocalDb(store);
    return { user: sanitizeUser(user), withdrawal };
  });

  emitAdminSync({ type: 'withdraw_created', loginCode: code });
  emitUserSync({ type: 'withdraw_created' }, code);
  res.status(201).json(out);
}));

// ───────────────────── ADMIN AUTH ─────────────────────
async function verifyAdminSecret(given) {
  if (!given) return false;
  if (HAS_ADMIN_PASS_ENV) {
    const a = crypto.createHash('sha256').update(String(given)).digest();
    const b = crypto.createHash('sha256').update(RAW_ADMIN_PASS).digest();
    return crypto.timingSafeEqual(a, b);
  }
  const s = await getRawSettingsRow();
  const storedHash = extractAdminHashMeta(s?.action_buttons);
  return verifyHashedPassword(given, storedHash);
}

app.get('/api/admin/auth-status', wrap(async (_req, res) => {
  const s = await getRawSettingsRow();
  const storedHash = extractAdminHashMeta(s?.action_buttons);
  res.json({
    passwordRequired: true,
    needsBootstrap: !HAS_ADMIN_PASS_ENV && !storedHash,
    storageMode: HAS_SUPABASE ? 'supabase' : 'local',
  });
}));

app.post('/api/admin/claim-pass', wrap(async (req, res) => {
  if (HAS_ADMIN_PASS_ENV) throw new HttpError(409, 'Admin password is already set by server environment');
  const pw = text(req.body?.password, 80, 'Password', true);
  if (pw.length < 4) throw new HttpError(400, 'Password must be at least 4 characters');

  await withLock('admin-claim', async () => {
    const s = await getRawSettingsRow();
    if (extractAdminHashMeta(s?.action_buttons)) {
      throw new HttpError(409, 'Admin password already set');
    }
    const hashed = hashPassword(pw);
    const cleaned = cleanActionButtons(s?.action_buttons);
    const curLocUi = extractLocUiMeta(s?.action_buttons);
    const nextBtns = buildStoredActionButtons(cleaned, hashed, curLocUi);
    if (db) {
      must(await db.from('coins_settings').upsert({ id: 1, action_buttons: nextBtns }).select('id').single());
    } else {
      const store = readLocalDb();
      store.settings.action_buttons = nextBtns;
      store.settings.updated_at = new Date().toISOString();
      writeLocalDb(store);
    }
  });
  res.json({ ok: true });
}));

app.use('/api/admin', wrap(async (req, res, next) => {
  const key = `admin:${req.ip}`;
  if (adminLimiter.blocked(key)) return res.status(429).json({ error: 'Too many failed attempts. Wait 15 minutes.' });
  const queryPass = typeof req.query.pass === 'string' ? req.query.pass : '';
  const given = req.get('x-admin-pass') || queryPass;
  const ok = await verifyAdminSecret(given);
  if (!ok) {
    adminLimiter.fail(key);
    return res.status(401).json({ error: 'Invalid admin password' });
  }
  adminLimiter.clear(key);
  next();
}));

app.post('/api/admin/login', (_req, res) => res.json({ ok: true }));

app.get('/api/admin/live-version', (_req, res) => {
  res.json({ version: liveVersions.admin });
});

app.get('/api/admin/stream', (req, res) => {
  res.set({
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache, no-transform',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no',
  });
  if (typeof res.flushHeaders === 'function') res.flushHeaders();
  adminStreams.add(res);
  sseWrite(res, 'ready', { v: liveVersions.admin, ts: Date.now() });
  req.on('close', () => {
    adminStreams.delete(res);
  });
});

// ───────────────────── ADMIN DATA ─────────────────────
app.get('/api/admin/overview', wrap(async (_req, res) => {
  if (db) {
    const [users, locs, withdrawals, bets, results] = await Promise.all([
      db.from('coins_users').select('coins, total_added, total_won, total_withdrawn'),
      db.from('coins_locations').select('id, status, is_active'),
      db.from('coins_withdrawals').select('amount, status'),
      db.from('coins_bets').select('stake, status'),
      db.from('coins_results').select('*').order('declared_at', { ascending: false }).limit(20),
    ]);
    const uList = must(users) || [];
    const lList = must(locs) || [];
    const wList = must(withdrawals) || [];
    const bList = must(bets) || [];
    return res.json({
      stats: {
        usersCount: uList.length,
        totalWalletCoins: uList.reduce((s, u) => s + (Number(u.coins) || 0), 0),
        totalAdded: uList.reduce((s, u) => s + (Number(u.total_added) || 0), 0),
        totalWon: uList.reduce((s, u) => s + (Number(u.total_won) || 0), 0),
        totalPaid: uList.reduce((s, u) => s + (Number(u.total_withdrawn) || 0), 0),
        openLocations: lList.filter((l) => l.is_active && l.status === 'open').length,
        totalLocations: lList.length,
        pendingWithdrawalsCount: wList.filter((w) => w.status === 'pending').length,
        pendingWithdrawalsSum: wList.filter((w) => w.status === 'pending').reduce((s, w) => s + (Number(w.amount) || 0), 0),
        totalBetsCount: bList.length,
        totalBetsCoins: bList.reduce((s, b) => s + (Number(b.stake) || 0), 0),
      },
      results: must(results) || [],
    });
  }
  const store = readLocalDb();
  return res.json({
    stats: {
      usersCount: store.users.length,
      totalWalletCoins: store.users.reduce((s, u) => s + (Number(u.coins) || 0), 0),
      totalAdded: store.users.reduce((s, u) => s + (Number(u.total_added) || 0), 0),
      totalWon: store.users.reduce((s, u) => s + (Number(u.total_won) || 0), 0),
      totalPaid: store.users.reduce((s, u) => s + (Number(u.total_withdrawn) || 0), 0),
      openLocations: store.locations.filter((l) => l.is_active && l.status === 'open').length,
      totalLocations: store.locations.length,
      pendingWithdrawalsCount: store.withdrawals.filter((w) => w.status === 'pending').length,
      pendingWithdrawalsSum: store.withdrawals.filter((w) => w.status === 'pending').reduce((s, w) => s + (Number(w.amount) || 0), 0),
      totalBetsCount: store.bets.length,
      totalBetsCoins: store.bets.reduce((s, b) => s + (Number(b.stake) || 0), 0),
    },
    results: store.results.slice(0, 20),
  });
}));

app.get('/api/admin/settings', wrap(async (_req, res) => {
  res.json({ settings: normalizeSettings(await getRawSettingsRow()) });
}));

app.put('/api/admin/settings', wrap(async (req, res) => {
  const b = req.body || {};
  const tgUsername = text(b.telegram_username, 60, 'Telegram username').replace(/^@+/, '');
  const tgLink = link(b.telegram_link, 'Telegram link') || (tgUsername ? `https://t.me/${tgUsername}` : 'https://t.me/');
  const helpLink = link(b.help_link, 'Help Telegram link') || tgLink;
  const defaultWinRate = intVal(b.default_win_rate ?? 950, 10, 100000, 'Winner price per 10.into');
  const minWithdraw = intVal(b.min_withdraw ?? 100, 1, 1000000, 'Min withdraw coins');
  const adEnabled = Boolean(b.ad_enabled);
  const adText = text(b.ad_text, 160, 'Ad text');
  const adImage = imageInput(b.ad_image, 'Ad image');
  const adLink = link(b.ad_link, 'Ad link');
  const btnsRaw = Array.isArray(b.action_buttons) ? b.action_buttons : [];
  if (btnsRaw.length > 6) throw new HttpError(400, 'Max 6 action buttons');
  const cleanBtns = btnsRaw.map((btn, i) => ({
    label: text(btn?.label, 40, `Button ${i + 1} label`, true),
    url: link(btn?.url, `Button ${i + 1} URL`, true),
  }));

  const curRaw = await getRawSettingsRow();
  const curHash = extractAdminHashMeta(curRaw?.action_buttons);
  const curLocUi = extractLocUiMeta(curRaw?.action_buttons);
  const nextLocUi = {
    headerText: b.locations_header_text !== undefined
      ? (text(b.locations_header_text, 120, 'Locations header text') || DEFAULT_LOC_HEADER_TEXT)
      : curLocUi.headerText,
    bannerEnabled: b.locations_banner_enabled !== undefined ? Boolean(b.locations_banner_enabled) : curLocUi.bannerEnabled,
    bannerImage: b.locations_banner_image !== undefined ? imageInput(b.locations_banner_image, 'Location banner image') : curLocUi.bannerImage,
    bannerLink: b.locations_banner_link !== undefined ? link(b.locations_banner_link, 'Location banner link') : curLocUi.bannerLink,
  };
  const storedBtns = buildStoredActionButtons(cleanBtns, curHash, nextLocUi);

  const update = {
    telegram_username: tgUsername,
    telegram_link: tgLink,
    help_link: helpLink,
    default_win_rate: defaultWinRate,
    min_withdraw: minWithdraw,
    ad_enabled: adEnabled,
    ad_text: adText,
    ad_image: adImage,
    ad_link: adLink,
    action_buttons: storedBtns,
  };

  if (db) {
    const saved = must(await db.from('coins_settings').upsert({ id: 1, ...update }).select('*').single());
    emitUserSync({ type: 'settings_updated' });
    emitAdminSync({ type: 'settings_updated' });
    return res.json({ settings: normalizeSettings(saved) });
  }
  const store = readLocalDb();
  store.settings = { id: 1, ...update, updated_at: new Date().toISOString() };
  writeLocalDb(store);
  emitUserSync({ type: 'settings_updated' });
  emitAdminSync({ type: 'settings_updated' });
  res.json({ settings: normalizeSettings(store.settings) });
}));

app.put('/api/admin/locations-ui', wrap(async (req, res) => {
  const b = req.body || {};
  const headerText = text(b.locations_header_text, 120, 'Locations header text') || DEFAULT_LOC_HEADER_TEXT;
  const bannerEnabled = Boolean(b.locations_banner_enabled);
  const bannerImage = imageInput(b.locations_banner_image, 'Location banner image');
  const bannerLink = link(b.locations_banner_link, 'Location banner link');

  const curRaw = await getRawSettingsRow();
  const curHash = extractAdminHashMeta(curRaw?.action_buttons);
  const cleanBtns = cleanActionButtons(curRaw?.action_buttons);
  const storedBtns = buildStoredActionButtons(cleanBtns, curHash, {
    headerText,
    bannerEnabled,
    bannerImage,
    bannerLink,
  });

  if (db) {
    const saved = must(await db.from('coins_settings').upsert({ id: 1, action_buttons: storedBtns }).select('*').single());
    emitUserSync({ type: 'settings_updated' });
    emitAdminSync({ type: 'settings_updated' });
    return res.json({ settings: normalizeSettings(saved) });
  }
  const store = readLocalDb();
  store.settings.action_buttons = storedBtns;
  store.settings.updated_at = new Date().toISOString();
  writeLocalDb(store);
  emitUserSync({ type: 'settings_updated' });
  emitAdminSync({ type: 'settings_updated' });
  res.json({ settings: normalizeSettings(store.settings) });
}));

app.get('/api/admin/locations', wrap(async (_req, res) => {
  const locs = db
    ? must(await db.from('coins_locations').select('*').order('sort_order').order('created_at')) || []
    : [...readLocalDb().locations].sort((a, b) => a.sort_order - b.sort_order);

  const bets = db
    ? must(await db.from('coins_bets').select('location_id, round_id, stake')) || []
    : readLocalDb().bets;

  const pool = new Map();
  for (const b of bets) {
    const k = `${b.location_id}:${b.round_id}`;
    const cur = pool.get(k) || { bets: 0, coins: 0 };
    cur.bets += 1;
    cur.coins += Number(b.stake) || 0;
    pool.set(k, cur);
  }
  res.json({
    serverNow: new Date().toISOString(),
    locations: locs.map((l) => {
      const openNow = Boolean(l.is_active && l.status === 'open' && (!l.close_at || Date.parse(l.close_at) > Date.now()));
      return {
        ...l,
        isOpen: openNow,
        autoCloseEnabled: Boolean(l.close_at),
        effectiveStatus: l.status === 'result' ? 'result' : openNow ? 'open' : 'closed',
        roundBets: (pool.get(`${l.id}:${l.round_id}`) || {}).bets || 0,
        roundCoins: (pool.get(`${l.id}:${l.round_id}`) || {}).coins || 0,
      };
    }),
  });
}));

app.post('/api/admin/locations', wrap(async (req, res) => {
  const b = req.body || {};
  const name = text(b.name, 80, 'Location name', true);
  const close_time = text(b.close_time, 30, 'Close time') || '2:32 PM';
  const result_window = text(b.result_window, 50, 'Result window') || '2:33 PM - 3:33 PM';
  const win_rate_per_10 = intVal(b.win_rate_per_10 ?? 950, 10, 100000, 'Win rate per 10.into');
  const card_theme = intVal(b.card_theme ?? 1, 1, 6, 'Card color theme');
  const sort_order = intVal(b.sort_order ?? 1, 1, 999, 'Sort order');
  const autoCloseFlag = b.auto_close !== false;
  let close_at = null;
  if (b.close_at && !Number.isNaN(Date.parse(b.close_at))) {
    close_at = new Date(b.close_at).toISOString();
  } else if (autoCloseFlag) {
    close_at = computeNextCloseAtIST(close_time, true);
    if (!close_at) throw new HttpError(400, 'Enter valid Close Time like "2:32 PM" or "14:32" for Auto-Close, or turn Auto-Close OFF');
  }
  const round_id = `r_${Date.now()}`;

  if (db) {
    const location = must(
      await db
        .from('coins_locations')
        .insert({ name, close_time, close_at, result_window, win_rate_per_10, card_theme, sort_order, round_id, status: 'open' })
        .select('*')
        .single(),
    );
    emitUserSync({ type: 'location_added', locationId: location.id });
    emitAdminSync({ type: 'location_added', locationId: location.id });
    return res.status(201).json({ location });
  }
  const store = readLocalDb();
  const now = new Date().toISOString();
  const location = {
    id: crypto.randomUUID(),
    sort_order,
    name,
    close_time,
    close_at,
    result_window,
    win_rate_per_10,
    card_theme,
    status: 'open',
    round_id,
    winner_number: '',
    is_active: true,
    result_at: null,
    created_at: now,
    updated_at: now,
  };
  store.locations.push(location);
  writeLocalDb(store);
  emitUserSync({ type: 'location_added', locationId: location.id });
  emitAdminSync({ type: 'location_added', locationId: location.id });
  res.status(201).json({ location });
}));

app.put('/api/admin/locations/:id', wrap(async (req, res) => {
  const id = String(req.params.id || '');
  if (!UUID_RE.test(id)) throw new HttpError(400, 'Invalid id');
  const b = req.body || {};

  const curLoc = db
    ? must(await db.from('coins_locations').select('*').eq('id', id).maybeSingle())
    : readLocalDb().locations.find((l) => l.id === id);
  if (!curLoc) throw new HttpError(404, 'Location not found');

  const update = {};
  if (b.name !== undefined) update.name = text(b.name, 80, 'Location name', true);
  if (b.close_time !== undefined) update.close_time = text(b.close_time, 30, 'Close time');
  if (b.result_window !== undefined) update.result_window = text(b.result_window, 50, 'Result window');
  if (b.win_rate_per_10 !== undefined) update.win_rate_per_10 = intVal(b.win_rate_per_10, 10, 100000, 'Win rate');
  if (b.card_theme !== undefined) update.card_theme = intVal(b.card_theme, 1, 6, 'Card color');
  if (b.sort_order !== undefined) update.sort_order = intVal(b.sort_order, 1, 999, 'Sort order');
  if (b.status !== undefined) {
    if (!['open', 'closed', 'result'].includes(b.status)) throw new HttpError(400, 'Invalid status');
    update.status = b.status;
  }
  if (b.is_active !== undefined) update.is_active = Boolean(b.is_active);

  const effectiveCloseTime = update.close_time !== undefined ? update.close_time : curLoc.close_time;
  if (b.close_at === null || b.auto_close === false) {
    update.close_at = null;
  } else if (b.close_at !== undefined) {
    if (Number.isNaN(Date.parse(b.close_at))) throw new HttpError(400, 'Invalid close_at date');
    update.close_at = new Date(b.close_at).toISOString();
  } else if (b.auto_close === true || (b.close_time !== undefined && curLoc.close_at !== null)) {
    const nextCloseAt = computeNextCloseAtIST(effectiveCloseTime, true);
    if (!nextCloseAt) throw new HttpError(400, 'Enter valid Close Time like "2:32 PM" or "14:32" to enable Auto-Close');
    update.close_at = nextCloseAt;
  }

  if (!Object.keys(update).length) throw new HttpError(400, 'Nothing to update');

  if (db) {
    const location = must(await db.from('coins_locations').update(update).eq('id', id).select('*').maybeSingle());
    if (!location) throw new HttpError(404, 'Location not found');
    emitUserSync({ type: 'location_updated', locationId: id });
    emitAdminSync({ type: 'location_updated', locationId: id });
    return res.json({ location });
  }
  const store = readLocalDb();
  const loc = store.locations.find((l) => l.id === id);
  if (!loc) throw new HttpError(404, 'Location not found');
  Object.assign(loc, update, { updated_at: new Date().toISOString() });
  writeLocalDb(store);
  emitUserSync({ type: 'location_updated', locationId: id });
  emitAdminSync({ type: 'location_updated', locationId: id });
  res.json({ location: loc });
}));

app.delete('/api/admin/locations/:id', wrap(async (req, res) => {
  const id = String(req.params.id || '');
  if (!UUID_RE.test(id)) throw new HttpError(400, 'Invalid id');
  if (db) {
    must(await db.from('coins_locations').delete().eq('id', id));
    emitUserSync({ type: 'location_deleted', locationId: id });
    emitAdminSync({ type: 'location_deleted', locationId: id });
    return res.json({ ok: true });
  }
  const store = readLocalDb();
  store.locations = store.locations.filter((l) => l.id !== id);
  writeLocalDb(store);
  emitUserSync({ type: 'location_deleted', locationId: id });
  emitAdminSync({ type: 'location_deleted', locationId: id });
  res.json({ ok: true });
}));

app.post('/api/admin/locations/:id/declare-winner', wrap(async (req, res) => {
  const id = String(req.params.id || '');
  if (!UUID_RE.test(id)) throw new HttpError(400, 'Invalid location');
  const winNum = normNum(req.body?.winnerNumber);
  if (!winNum) throw new HttpError(400, 'Winner number must be 00 to 99');

  const summary = await withLock(`settle:${id}`, async () => {
    const now = new Date().toISOString();
    if (db) {
      const loc = must(await db.from('coins_locations').select('*').eq('id', id).maybeSingle());
      if (!loc) throw new HttpError(404, 'Location not found');
      if (loc.status === 'result') throw new HttpError(409, 'Result already declared for this round. Start a new round first.');

      must(
        await db
          .from('coins_locations')
          .update({ status: 'result', winner_number: winNum, result_at: now })
          .eq('id', id),
      );

      const bets = must(
        await db.from('coins_bets').select('*').eq('location_id', id).eq('round_id', loc.round_id).eq('status', 'pending'),
      ) || [];

      const winA = winNum[0];
      const winB = winNum[1];

      let totalStaked = 0;
      let totalPayout = 0;
      let winnersCount = 0;
      const payoutsByUser = new Map();
      const loseIds = [];
      const winOps = [];

      for (const b of bets) {
        totalStaked += Number(b.stake) || 0;
        const hr = parseHrLocName(b.location_name);
        const digit = String(b.num || '00').slice(-1);
        const isWin = hr
          ? (hr.side === 'A' ? winA === digit : winB === digit)
          : (b.num === winNum);

        if (isWin) {
          const rate = Number(b.win_rate_per_10) || (hr ? HR_RATE_PER_10 : loc.win_rate_per_10);
          const payout = Math.floor(((Number(b.stake) || 0) * rate) / 10);
          totalPayout += payout;
          winnersCount += 1;
          winOps.push(db.from('coins_bets').update({ status: 'won', payout }).eq('id', b.id));
          const prev = payoutsByUser.get(b.login_code) || { credit: 0, hasHr: false, hasJodi: false };
          prev.credit += payout;
          if (hr) prev.hasHr = true;
          else prev.hasJodi = true;
          payoutsByUser.set(b.login_code, prev);
        } else {
          loseIds.push(b.id);
        }
      }

      if (loseIds.length) {
        for (let i = 0; i < loseIds.length; i += 200) {
          must(await db.from('coins_bets').update({ status: 'lost', payout: 0 }).in('id', loseIds.slice(i, i + 200)));
        }
      }
      if (winOps.length) {
        const winRes = await Promise.all(winOps);
        for (const r of winRes) must(r);
      }

      await Promise.all([...payoutsByUser.entries()].map(([uCode, info]) =>
        withLock(`user:${uCode}`, async () => {
          const u = must(await db.from('coins_users').select('*').eq('login_code', uCode).single());
          const newBal = (Number(u.coins) || 0) + info.credit;
          const newWon = (Number(u.total_won) || 0) + info.credit;
          must(await db.from('coins_users').update({ coins: newBal, total_won: newWon }).eq('login_code', uCode));
          const winTag = info.hasHr && info.hasJodi ? `Winner #${winNum} (+HR)` : info.hasHr ? `HR Winner #${winNum}` : `Winner #${winNum}`;
          must(
            await db.from('coins_ledger').insert({
              login_code: uCode,
              kind: 'win',
              amount: info.credit,
              balance_after: newBal,
              note: `${loc.name} ${winTag} (+${info.credit} coins)`,
            }),
          );
        }),
      ));

      must(
        await db.from('coins_results').insert({
          location_id: loc.id,
          location_name: loc.name,
          round_id: loc.round_id,
          winner_number: winNum,
          total_bets: bets.length,
          total_staked: totalStaked,
          total_payout: totalPayout,
          declared_at: now,
        }),
      );
      return { winnerNumber: winNum, totalBets: bets.length, winnersCount, totalStaked, totalPayout };
    }

    const store = readLocalDb();
    const loc = store.locations.find((l) => l.id === id);
    if (!loc) throw new HttpError(404, 'Location not found');
    if (loc.status === 'result') throw new HttpError(409, 'Result already declared for this round. Start a new round first.');

    loc.status = 'result';
    loc.winner_number = winNum;
    loc.result_at = now;
    loc.updated_at = now;

    const roundBets = store.bets.filter((b) => b.location_id === id && b.round_id === loc.round_id && b.status === 'pending');
    const winA = winNum[0];
    const winB = winNum[1];
    let totalStaked = 0;
    let totalPayout = 0;
    let winnersCount = 0;
    const payoutsByUser = new Map();

    for (const b of roundBets) {
      totalStaked += Number(b.stake) || 0;
      const hr = parseHrLocName(b.location_name);
      const digit = String(b.num || '00').slice(-1);
      const isWin = hr
        ? (hr.side === 'A' ? winA === digit : winB === digit)
        : (b.num === winNum);

      if (isWin) {
        const rate = Number(b.win_rate_per_10) || (hr ? HR_RATE_PER_10 : loc.win_rate_per_10);
        const payout = Math.floor(((Number(b.stake) || 0) * rate) / 10);
        b.status = 'won';
        b.payout = payout;
        totalPayout += payout;
        winnersCount += 1;
        const prev = payoutsByUser.get(b.login_code) || { credit: 0, hasHr: false, hasJodi: false };
        prev.credit += payout;
        if (hr) prev.hasHr = true;
        else prev.hasJodi = true;
        payoutsByUser.set(b.login_code, prev);
      } else {
        b.status = 'lost';
        b.payout = 0;
      }
    }

    for (const [uCode, info] of payoutsByUser.entries()) {
      const u = store.users.find((x) => x.login_code === uCode);
      if (!u) continue;
      u.coins = (Number(u.coins) || 0) + info.credit;
      u.total_won = (Number(u.total_won) || 0) + info.credit;
      u.updated_at = now;
      const winTag = info.hasHr && info.hasJodi ? `Winner #${winNum} (+HR)` : info.hasHr ? `HR Winner #${winNum}` : `Winner #${winNum}`;
      store.ledger.unshift({
        id: crypto.randomUUID(),
        login_code: uCode,
        kind: 'win',
        amount: info.credit,
        balance_after: u.coins,
        note: `${loc.name} ${winTag} (+${info.credit} coins)`,
        created_at: now,
      });
    }

    store.results.unshift({
      id: crypto.randomUUID(),
      location_id: loc.id,
      location_name: loc.name,
      round_id: loc.round_id,
      winner_number: winNum,
      total_bets: roundBets.length,
      total_staked: totalStaked,
      total_payout: totalPayout,
      declared_at: now,
    });
    writeLocalDb(store);
    return { winnerNumber: winNum, totalBets: roundBets.length, winnersCount, totalStaked, totalPayout };
  });

  emitUserSync({ type: 'result_declared', locationId: id, winnerNumber: winNum });
  emitAdminSync({ type: 'result_declared', locationId: id, winnerNumber: winNum });
  res.json(summary);
}));

app.post('/api/admin/locations/:id/new-round', wrap(async (req, res) => {
  const id = String(req.params.id || '');
  if (!UUID_RE.test(id)) throw new HttpError(400, 'Invalid location');

  const curLoc = db
    ? must(await db.from('coins_locations').select('*').eq('id', id).maybeSingle())
    : readLocalDb().locations.find((l) => l.id === id);
  if (!curLoc) throw new HttpError(404, 'Location not found');

  const nextRound = `r_${Date.now()}_${crypto.randomInt(1000, 9999)}`;
  const closeTime = req.body?.close_time !== undefined ? text(req.body.close_time, 30, 'Close time') : undefined;
  const resultWin = req.body?.result_window !== undefined ? text(req.body.result_window, 50, 'Result window') : undefined;
  const effectiveCloseTime = closeTime || curLoc.close_time;
  const wantAutoClose = req.body?.auto_close !== undefined ? Boolean(req.body.auto_close) : Boolean(curLoc.close_at);
  const nextCloseAt = wantAutoClose ? computeNextCloseAtIST(effectiveCloseTime, true) : null;

  const update = { status: 'open', winner_number: '', round_id: nextRound, result_at: null, close_at: nextCloseAt };
  if (closeTime) update.close_time = closeTime;
  if (resultWin) update.result_window = resultWin;

  if (db) {
    const location = must(await db.from('coins_locations').update(update).eq('id', id).select('*').maybeSingle());
    if (!location) throw new HttpError(404, 'Location not found');
    emitUserSync({ type: 'new_round', locationId: id });
    emitAdminSync({ type: 'new_round', locationId: id });
    return res.json({ location });
  }
  const store = readLocalDb();
  const loc = store.locations.find((l) => l.id === id);
  if (!loc) throw new HttpError(404, 'Location not found');
  Object.assign(loc, update, { updated_at: new Date().toISOString() });
  writeLocalDb(store);
  emitUserSync({ type: 'new_round', locationId: id });
  emitAdminSync({ type: 'new_round', locationId: id });
  res.json({ location: loc });
}));

app.get('/api/admin/users', wrap(async (req, res) => {
  const rawQ = String(req.query.q || '').trim().slice(0, 60);
  const cleanQ = rawQ.replace(/[^a-zA-Z0-9@_ .-]/g, '');
  if (db) {
    let query = db.from('coins_users').select('login_code, coins, total_added, total_staked, total_won, total_withdrawn, is_blocked, note, last_login_at, created_at').order('created_at', { ascending: false }).limit(300);
    if (cleanQ) query = query.or(`login_code.ilike.%${cleanQ}%,note.ilike.%${cleanQ}%`);
    return res.json({ users: must(await query) || [] });
  }
  const low = cleanQ.toLowerCase();
  const users = readLocalDb().users
    .filter((u) => !low || u.login_code.toLowerCase().includes(low) || String(u.note || '').toLowerCase().includes(low))
    .slice(0, 300)
    .map(({ session_token_hash: _drop, ...rest }) => rest);
  res.json({ users });
}));

app.get('/api/admin/users/:code', wrap(async (req, res) => {
  const code = normCode(req.params.code);
  if (!code) throw new HttpError(400, 'Invalid login code');
  if (db) {
    const user = must(await db.from('coins_users').select('login_code, coins, total_added, total_staked, total_won, total_withdrawn, is_blocked, note, last_login_at, created_at').eq('login_code', code).maybeSingle());
    if (!user) throw new HttpError(404, 'User not found');
    const [bets, ledger, withdrawals] = await Promise.all([
      db.from('coins_bets').select('*').eq('login_code', code).order('created_at', { ascending: false }).limit(120),
      db.from('coins_ledger').select('*').eq('login_code', code).order('created_at', { ascending: false }).limit(80),
      db.from('coins_withdrawals').select('*').eq('login_code', code).order('created_at', { ascending: false }).limit(50),
    ]);
    return res.json({ user, bets: (must(bets) || []).map(formatBetForClient), ledger: must(ledger) || [], withdrawals: must(withdrawals) || [] });
  }
  const store = readLocalDb();
  const user = store.users.find((u) => u.login_code === code);
  if (!user) throw new HttpError(404, 'User not found');
  const { session_token_hash: _drop, ...safeUser } = user;
  res.json({
    user: safeUser,
    bets: store.bets.filter((b) => b.login_code === code).slice(0, 120).map(formatBetForClient),
    ledger: store.ledger.filter((l) => l.login_code === code).slice(0, 80),
    withdrawals: store.withdrawals.filter((w) => w.login_code === code).slice(0, 50),
  });
}));

app.post('/api/admin/users/:code/coins', wrap(async (req, res) => {
  const code = normCode(req.params.code);
  if (!code) throw new HttpError(400, 'Invalid login code');
  const action = req.body?.action === 'deduct' ? 'deduct' : 'add';
  const amount = intVal(req.body?.amount, 1, 10000000, 'Coins amount');
  const note = text(req.body?.note, 120, 'Note') || (action === 'add' ? 'Added by Admin (Telegram)' : 'Deducted by Admin');

  const out = await withLock(`user:${code}`, async () => {
    const now = new Date().toISOString();
    if (db) {
      const u = must(await db.from('coins_users').select('*').eq('login_code', code).maybeSingle());
      if (!u) throw new HttpError(404, 'User login code not found');
      const curCoins = Number(u.coins) || 0;
      if (action === 'deduct' && curCoins < amount) throw new HttpError(400, `User only has ${curCoins} coins`);
      const nextCoins = action === 'add' ? curCoins + amount : curCoins - amount;
      const nextAdded = action === 'add' ? (Number(u.total_added) || 0) + amount : Number(u.total_added) || 0;
      const upd = must(
        await db.from('coins_users').update({ coins: nextCoins, total_added: nextAdded }).eq('login_code', code).select('*').single(),
      );
      must(
        await db.from('coins_ledger').insert({
          login_code: code,
          kind: action === 'add' ? 'admin_add' : 'admin_deduct',
          amount: action === 'add' ? amount : -amount,
          balance_after: nextCoins,
          note,
        }),
      );
      return sanitizeUser(upd);
    }

    const store = readLocalDb();
    const u = store.users.find((x) => x.login_code === code);
    if (!u) throw new HttpError(404, 'User login code not found');
    if (action === 'deduct' && u.coins < amount) throw new HttpError(400, `User only has ${u.coins} coins`);
    u.coins = action === 'add' ? u.coins + amount : u.coins - amount;
    if (action === 'add') u.total_added = (Number(u.total_added) || 0) + amount;
    u.updated_at = now;
    store.ledger.unshift({
      id: crypto.randomUUID(),
      login_code: code,
      kind: action === 'add' ? 'admin_add' : 'admin_deduct',
      amount: action === 'add' ? amount : -amount,
      balance_after: u.coins,
      note,
      created_at: now,
    });
    writeLocalDb(store);
    return sanitizeUser(u);
  });

  emitUserSync({ type: 'wallet_updated' }, code);
  emitAdminSync({ type: 'wallet_updated', loginCode: code });
  res.json({ user: out });
}));

app.post('/api/admin/users/:code/block', wrap(async (req, res) => {
  const code = normCode(req.params.code);
  if (!code) throw new HttpError(400, 'Invalid login code');
  const blocked = Boolean(req.body?.blocked);
  if (db) {
    const upd = must(
      await db
        .from('coins_users')
        .update({ is_blocked: blocked, ...(blocked ? { session_token_hash: null } : {}) })
        .eq('login_code', code)
        .select('*')
        .maybeSingle(),
    );
    if (!upd) throw new HttpError(404, 'User not found');
    emitUserSync({ type: 'account_status', blocked }, code);
    emitAdminSync({ type: 'user_blocked', loginCode: code });
    return res.json({ user: sanitizeUser(upd) });
  }
  const store = readLocalDb();
  const u = store.users.find((x) => x.login_code === code);
  if (!u) throw new HttpError(404, 'User not found');
  u.is_blocked = blocked;
  if (blocked) u.session_token_hash = null;
  u.updated_at = new Date().toISOString();
  writeLocalDb(store);
  emitUserSync({ type: 'account_status', blocked }, code);
  emitAdminSync({ type: 'user_blocked', loginCode: code });
  res.json({ user: sanitizeUser(u) });
}));

app.post('/api/admin/users/:code/note', wrap(async (req, res) => {
  const code = normCode(req.params.code);
  if (!code) throw new HttpError(400, 'Invalid login code');
  const note = text(req.body?.note, 160, 'User label/note');
  if (db) {
    const upd = must(
      await db.from('coins_users').update({ note }).eq('login_code', code).select('*').maybeSingle(),
    );
    if (!upd) throw new HttpError(404, 'User not found');
    emitAdminSync({ type: 'user_note', loginCode: code });
    return res.json({ user: { ...sanitizeUser(upd), note: upd.note || '' } });
  }
  const store = readLocalDb();
  const u = store.users.find((x) => x.login_code === code);
  if (!u) throw new HttpError(404, 'User not found');
  u.note = note;
  u.updated_at = new Date().toISOString();
  writeLocalDb(store);
  emitAdminSync({ type: 'user_note', loginCode: code });
  res.json({ user: { ...sanitizeUser(u), note } });
}));

app.get('/api/admin/withdrawals', wrap(async (req, res) => {
  const statusFilter = ['pending', 'paid', 'rejected'].includes(req.query.status) ? req.query.status : null;
  if (db) {
    let q = db.from('coins_withdrawals').select('*').order('created_at', { ascending: false }).limit(500);
    if (statusFilter) q = q.eq('status', statusFilter);
    const list = must(await q) || [];
    const codes = [...new Set(list.map((w) => w.login_code))];
    const uMap = new Map();
    if (codes.length) {
      const uRows = must(await db.from('coins_users').select('login_code, coins, total_added, total_staked, total_won, total_withdrawn, is_blocked, note').in('login_code', codes)) || [];
      for (const u of uRows) uMap.set(u.login_code, u);
    }
    return res.json({ withdrawals: list.map((w) => ({ ...w, userAudit: uMap.get(w.login_code) || null })) });
  }
  const store = readLocalDb();
  const uMap = new Map(store.users.map((u) => [u.login_code, u]));
  const list = store.withdrawals
    .filter((w) => !statusFilter || w.status === statusFilter)
    .map((w) => {
      const u = uMap.get(w.login_code);
      return {
        ...w,
        userAudit: u
          ? {
              login_code: u.login_code,
              coins: u.coins,
              total_added: u.total_added,
              total_staked: u.total_staked,
              total_won: u.total_won,
              total_withdrawn: u.total_withdrawn,
              is_blocked: u.is_blocked,
              note: u.note || '',
            }
          : null,
      };
    });
  res.json({ withdrawals: list });
}));

app.post('/api/admin/withdrawals/:id/resolve', wrap(async (req, res) => {
  const id = String(req.params.id || '');
  if (!UUID_RE.test(id)) throw new HttpError(400, 'Invalid withdrawal id');
  const action = req.body?.action === 'reject' ? 'reject' : 'paid';
  const note = text(req.body?.note, 160, 'Admin note');

  const result = await withLock(`wd:${id}`, async () => {
    const now = new Date().toISOString();
    if (db) {
      const w = must(await db.from('coins_withdrawals').select('*').eq('id', id).maybeSingle());
      if (!w) throw new HttpError(404, 'Withdrawal not found');
      if (w.status !== 'pending') throw new HttpError(409, `Already marked as ${w.status}`);

      return withLock(`user:${w.login_code}`, async () => {
        const u = must(await db.from('coins_users').select('*').eq('login_code', w.login_code).single());
        if (action === 'paid') {
          must(await db.from('coins_users').update({ total_withdrawn: (Number(u.total_withdrawn) || 0) + Number(w.amount) }).eq('login_code', w.login_code));
          const updated = must(await db.from('coins_withdrawals').update({ status: 'paid', admin_note: note || 'Paid via UPI' }).eq('id', id).select('*').single());
          return updated;
        }
        const nextCoins = (Number(u.coins) || 0) + Number(w.amount);
        must(await db.from('coins_users').update({ coins: nextCoins }).eq('login_code', w.login_code));
        must(
          await db.from('coins_ledger').insert({
            login_code: w.login_code,
            kind: 'withdraw_refund',
            amount: Number(w.amount),
            balance_after: nextCoins,
            note: `Withdraw rejected & refunded${note ? `: ${note}` : ''}`,
          }),
        );
        return must(await db.from('coins_withdrawals').update({ status: 'rejected', admin_note: note || 'Rejected & refunded' }).eq('id', id).select('*').single());
      });
    }

    const store = readLocalDb();
    const w = store.withdrawals.find((x) => x.id === id);
    if (!w) throw new HttpError(404, 'Withdrawal not found');
    if (w.status !== 'pending') throw new HttpError(409, `Already marked as ${w.status}`);
    const u = store.users.find((x) => x.login_code === w.login_code);
    if (!u) throw new HttpError(404, 'User not found');

    if (action === 'paid') {
      w.status = 'paid';
      w.admin_note = note || 'Paid via UPI';
      w.updated_at = now;
      u.total_withdrawn = (Number(u.total_withdrawn) || 0) + Number(w.amount);
      u.updated_at = now;
    } else {
      w.status = 'rejected';
      w.admin_note = note || 'Rejected & refunded';
      w.updated_at = now;
      u.coins = (Number(u.coins) || 0) + Number(w.amount);
      u.updated_at = now;
      store.ledger.unshift({
        id: crypto.randomUUID(),
        login_code: w.login_code,
        kind: 'withdraw_refund',
        amount: Number(w.amount),
        balance_after: u.coins,
        note: `Withdraw rejected & refunded${note ? `: ${note}` : ''}`,
        created_at: now,
      });
    }
    writeLocalDb(store);
    return w;
  });

  emitUserSync({ type: 'withdrawal_resolved', status: result.status }, result.login_code);
  emitAdminSync({ type: 'withdrawal_resolved', id });
  res.json({ withdrawal: result });
}));

app.use('/api', (_req, res) => res.status(404).json({ error: 'Not found' }));

const PUBLIC_DIR = path.join(__dirname, 'public');
const HAS_PUBLIC_INDEX = fs.existsSync(path.join(PUBLIC_DIR, 'index.html'));

app.get('/health', (_req, res) => {
  res.json({ ok: true, service: 'mk.king API', storage: HAS_SUPABASE ? 'supabase' : 'local-json' });
});

if (fs.existsSync(PUBLIC_DIR)) {
  app.use(express.static(PUBLIC_DIR, {
    extensions: ['html'],
    setHeaders(res, file) {
      if (/\.(html|json)$/.test(file) || file.endsWith('sw.js')) res.set('Cache-Control', 'no-cache');
      else res.set('Cache-Control', 'public, max-age=604800');
    },
  }));
}

app.get(['/admin', '/admin.html'], (_req, res, next) => {
  const adminFile = path.join(PUBLIC_DIR, 'admin.html');
  if (fs.existsSync(adminFile)) return res.sendFile(adminFile);
  return next();
});

app.use((req, res, next) => {
  if (req.method === 'GET') {
    if (HAS_PUBLIC_INDEX && req.accepts('html')) {
      return res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
    }
    if (req.path === '/') {
      return res.json({ ok: true, service: 'mk.king API', storage: HAS_SUPABASE ? 'supabase' : 'local-json' });
    }
  }
  next();
});

app.use((err, _req, res, _next) => {
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Invalid JSON body' });
  const status = err.status || 500;
  if (status >= 500) console.error(err);
  res.status(status).json({ error: status >= 500 ? 'Server error' : err.message });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`mk.king running -> http://localhost:${PORT} (storage: ${HAS_SUPABASE ? 'supabase' : 'local-json'})`);
});
