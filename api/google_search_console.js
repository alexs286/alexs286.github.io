'use strict';
const admin = require('firebase-admin');
const ALLOWED_ORIGINS = new Set([
    'https://creatorweb.cc',
    'https://www.creatorweb.cc'
]);
const MAX_RATE_LIMIT_ENTRIES = 5000;
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_REQUESTS = 40;
const rateLimits = new Map();
if (!admin.apps.length) {
    const rawServiceAccount = process.env.FIREBASE_SERVICE_ACCOUNT_WORK;
    if (!rawServiceAccount) {
        throw new Error('Missing FIREBASE_SERVICE_ACCOUNT_WORK');
    }
    let serviceAccount;
    try {
        serviceAccount = typeof rawServiceAccount === 'string'
            ? JSON.parse(rawServiceAccount)
            : rawServiceAccount;
    } catch (_error) {
        throw new Error('FIREBASE_SERVICE_ACCOUNT_WORK non contiene un JSON valido');
    }
    if (
        !serviceAccount ||
        typeof serviceAccount !== 'object' ||
        typeof serviceAccount.client_email !== 'string' ||
        typeof serviceAccount.private_key !== 'string'
    ) {
        throw new Error('FIREBASE_SERVICE_ACCOUNT_WORK incompleto');
    }
    admin.initializeApp({
        credential: admin.credential.cert(serviceAccount)
    });
}
const db = admin.firestore();
function httpError(status, message) {
    const error = new Error(message);
    error.status = status;
    return error;
}
function sendJson(res, status, body) {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    return res.status(status).json(body);
}
function isPlainObject(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
}
function setCors(req, res) {
    const origin = typeof req.headers?.origin === 'string' ? req.headers.origin : '';
    if (ALLOWED_ORIGINS.has(origin)) {
        res.setHeader('Access-Control-Allow-Origin', origin);
    }
    res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    res.setHeader('Access-Control-Max-Age', '86400');
    res.setHeader('Vary', 'Origin');
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
}
function getClientIp(req) {
    const candidates = [
        req.headers?.['cf-connecting-ip'],
        req.headers?.['x-real-ip'],
        typeof req.headers?.['x-forwarded-for'] === 'string'
            ? req.headers['x-forwarded-for'].split(',').pop()?.trim()
            : '',
        req.socket?.remoteAddress
    ];
    for (const raw of candidates) {
        if (typeof raw !== 'string') continue;
        const cleaned = raw.trim().replace(/^::ffff:/i, '');
        if (/^[a-f0-9:.]+$/i.test(cleaned) && cleaned.length <= 45) {
            return cleaned;
        }
    }
    return 'unknown';
}
function checkRateLimit(req) {
    const ip = getClientIp(req);
    const now = Date.now();
    const current = rateLimits.get(ip) || { count: 0, startedAt: now };
    if (now - current.startedAt >= RATE_LIMIT_WINDOW_MS) {
        current.count = 0;
        current.startedAt = now;
    }
    current.count += 1;
    rateLimits.set(ip, current);
    if (rateLimits.size > MAX_RATE_LIMIT_ENTRIES) {
        for (const [key, item] of rateLimits.entries()) {
            if (now - item.startedAt >= RATE_LIMIT_WINDOW_MS) {
                rateLimits.delete(key);
            }
        }
        while (rateLimits.size > MAX_RATE_LIMIT_ENTRIES) {
            const oldestKey = rateLimits.keys().next().value;
            if (!oldestKey) break;
            rateLimits.delete(oldestKey);
        }
    }
    return current.count > RATE_LIMIT_MAX_REQUESTS;
}
async function requireCustomer(req) {
    const authHeader = typeof req.headers?.authorization === 'string'
        ? req.headers.authorization
        : '';
    if (authHeader.length > 4200) {
        throw httpError(401, 'Autenticazione richiesta. Accedi nuovamente.');
    }
    const match = authHeader.match(/^Bearer\s+([A-Za-z0-9\-_.]+)$/);
    if (!match || match[1].length < 20 || match[1].length > 4096) {
        throw httpError(401, 'Autenticazione richiesta. Accedi nuovamente.');
    }
    let decoded;
    try {
        decoded = await admin.auth().verifyIdToken(match[1], true);
    } catch (_error) {
        throw httpError(401, 'Sessione non valida o scaduta.');
    }
    if (
        !decoded ||
        typeof decoded.uid !== 'string' ||
        !decoded.uid ||
        decoded.firebase?.sign_in_provider === 'anonymous'
    ) {
        throw httpError(403, 'Sessione non autorizzata.');
    }
    const profileSnapshot = await db.collection('utenti_dashboard').doc(decoded.uid).get();
    if (!profileSnapshot.exists) {
        throw httpError(404, 'Profilo non trovato. Contatta l’amministratore.');
    }
    const profile = isPlainObject(profileSnapshot.data()) ? profileSnapshot.data() : {};
    const account = isPlainObject(profile.account) ? profile.account : {};
    if (account.disabled === true || account.suspended === true) {
        throw httpError(403, 'Account sospeso. Contatta l’amministratore.');
    }
    if (account.must_change_password === true) {
        throw httpError(403, 'Prima di accedere alla dashboard devi modificare la password temporanea.');
    }
    const statsMode = typeof profile.stats_access_mode === 'string'
        ? profile.stats_access_mode
        : 'automatico';
    const pagamenti = isPlainObject(profile.pagamenti) ? profile.pagamenti : {};
    const progetto = isPlainObject(pagamenti.progetto) ? pagamenti.progetto : {};
    const statsPhase = Number(progetto.fase ?? 0);
    const statsUnlocked = statsMode === 'mostra' || (
        statsMode !== 'nascondi' &&
        Number.isFinite(statsPhase) &&
        statsPhase >= 3
    );
    if (!statsUnlocked) {
        throw httpError(403, 'L’accesso alle statistiche non è attualmente abilitato per questo account.');
    }
    return { uid: decoded.uid, profile };
}
function queryValue(req, key) {
    const value = req.query?.[key];
    if (Array.isArray(value)) {
        return typeof value[0] === 'string' ? value[0].slice(0, 64) : '';
    }
    return typeof value === 'string' ? value.slice(0, 64) : '';
}
function isValidDateOnly(value) {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) {
        return false;
    }
    const [year, month, day] = value.split('-').map(Number);
    const date = new Date(Date.UTC(year, month - 1, day));
    return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}
function shiftDate(value, amount) {
    const [year, month, day] = value.split('-').map(Number);
    const date = new Date(Date.UTC(year, month - 1, day + amount));
    return date.toISOString().slice(0, 10);
}
function getLosAngelesDate() {
    const parts = new Intl.DateTimeFormat('en-US', {
        timeZone: 'America/Los_Angeles',
        year: 'numeric',
        month: '2-digit',
        day: '2-digit'
    }).formatToParts(new Date());
    const values = Object.fromEntries(parts.map(part => [part.type, part.value]));
    return `${values.year}-${values.month}-${values.day}`;
}
function getDateRange(req) {
    const allowedRanges = new Set(['24h', '7d', '30d', '90d', 'custom']);
    const rawRange = queryValue(req, 'range') || '7d';
    if (!allowedRanges.has(rawRange)) {
        throw httpError(400, 'Intervallo temporale non valido.');
    }
    const today = getLosAngelesDate();
    if (rawRange === '24h') {
        return {
            mode: 'hourly',
            startDate: shiftDate(today, -1),
            endDate: today,
            dataState: 'HOURLY_ALL'
        };
    }
    const latestFinalDate = shiftDate(today, -3);
    let startDate;
    let endDate = latestFinalDate;
    if (rawRange === 'custom') {
        const requestedStart = queryValue(req, 'from');
        const requestedEnd = queryValue(req, 'to');
        if (!isValidDateOnly(requestedStart) || !isValidDateOnly(requestedEnd)) {
            throw httpError(400, 'Seleziona un intervallo personalizzato con date valide.');
        }
        if (requestedStart > requestedEnd) {
            throw httpError(400, 'La data iniziale non può essere successiva alla data finale.');
        }
        startDate = requestedStart;
        endDate = requestedEnd > latestFinalDate ? latestFinalDate : requestedEnd;
        if (startDate > endDate) {
            throw httpError(400, 'Il periodo selezionato non contiene ancora dati definitivi di Search Console.');
        }
    } else {
        const daysByRange = { '7d': 7, '30d': 30, '90d': 90 };
        const days = daysByRange[rawRange] || 7;
        startDate = shiftDate(endDate, -(days - 1));
    }
    if (startDate < shiftDate(latestFinalDate, -480)) {
        throw httpError(400, 'Search Console conserva i dati di rendimento per un periodo limitato. Seleziona date più recenti.');
    }
    return {
        mode: 'daily',
        startDate,
        endDate,
        dataState: 'final',
        requestedRange: rawRange
    };
}
function normalizeSearchConsoleProperty(rawValue) {
    if (typeof rawValue !== 'string') return '';
    const trimmed = rawValue.trim();
    if (!trimmed || trimmed.length > 255 || /[\r\n\t\0]/.test(trimmed)) return '';
    if (/^sc-domain:/i.test(trimmed)) {
        const domain = trimmed.slice('sc-domain:'.length).trim().toLowerCase().replace(/^www\./, '');
        if (!domain.includes('.') || domain.length > 253 || !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(domain)) {
            return '';
        }
        return `sc-domain:${domain}`;
    }
    try {
        const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
        const parsed = new URL(candidate);
        if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return '';
        const hostname = parsed.hostname.toLowerCase().replace(/^www\./, '');
        if (!hostname.includes('.') || !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(hostname)) {
            return '';
        }
        return `sc-domain:${hostname}`;
    } catch (_error) {
        return '';
    }
}
function getPropertyFromProfile(profile) {
    const rawSite = profile.url_sito ?? profile.sito_web ?? profile.sito ?? '';
    return normalizeSearchConsoleProperty(rawSite);
}
async function fetchGoogleJson(url, options, failureMessage) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10_000);
    let response;
    try {
        response = await fetch(url, {
            ...options,
            redirect: 'error',
            signal: controller.signal
        });
    } catch (_error) {
        clearTimeout(timeout);
        throw httpError(502, failureMessage);
    }
    clearTimeout(timeout);
    let data = {};
    try {
        const text = await response.text();
        if (text && text.length <= 2_000_000) {
            const parsed = JSON.parse(text);
            if (isPlainObject(parsed)) data = parsed;
        }
    } catch (_error) {
        data = {};
    }
    if (!response.ok) {
        const errorObj = isPlainObject(data.error) ? data.error : {};
        const googleMessage = typeof errorObj.message === 'string'
            ? errorObj.message.toLowerCase()
            : '';
        if (response.status === 401 || googleMessage.includes('invalid_grant')) {
            throw httpError(409, 'Il refresh token Google non è più valido. Rinnova l’autorizzazione OAuth e salva il nuovo token.');
        }
        if (response.status === 403) {
            throw httpError(403, 'L’account Google collegato non ha accesso alla proprietà Search Console oppure manca il permesso webmasters.readonly.');
        }
        if (response.status === 404) {
            throw httpError(404, 'La proprietà Search Console indicata non è stata trovata o non è accessibile all’account Google collegato.');
        }
        throw httpError(502, failureMessage);
    }
    return data;
}
async function getGoogleAccessToken(config) {
    const body = new URLSearchParams({
        client_id: String(config.google_client_id).trim(),
        client_secret: String(config.google_client_secret).trim(),
        refresh_token: String(config.google_refresh_token).trim(),
        grant_type: 'refresh_token'
    });
    const result = await fetchGoogleJson(
        'https://oauth2.googleapis.com/token',
        {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded',
                'Accept': 'application/json'
            },
            body: body.toString()
        },
        'Non è stato possibile ottenere un token di accesso Google.'
    );
    if (typeof result.access_token !== 'string' || !result.access_token.trim()) {
        throw httpError(502, 'Google non ha restituito un token di accesso valido.');
    }
    return result.access_token.trim();
}
function safeNumber(value) {
    const num = Number(value);
    return Number.isFinite(num) ? num : 0;
}
function safeString(value, maxLen = 512) {
    if (typeof value !== 'string') return '';
    return value.replace(/[\0\r\n]/g, '').slice(0, maxLen);
}
async function querySearchConsole(accessToken, property, period, dimensions, rowLimit = 25000) {
    const endpoint = `https://www.googleapis.com/webmasters/v3/sites/${encodeURIComponent(property)}/searchAnalytics/query`;
    const body = {
        startDate: period.startDate,
        endDate: period.endDate,
        type: 'web',
        dataState: period.dataState,
        rowLimit
    };
    if (Array.isArray(dimensions) && dimensions.length) {
        body.dimensions = dimensions;
    }
    const result = await fetchGoogleJson(
        endpoint,
        {
            method: 'POST',
            headers: {
                Authorization: `Bearer ${accessToken}`,
                'Content-Type': 'application/json',
                'Accept': 'application/json'
            },
            body: JSON.stringify(body)
        },
        'Non è stato possibile recuperare i dati da Google Search Console.'
    );
    return Array.isArray(result.rows) ? result.rows : [];
}
function normalizeMetricRow(row, label) {
    const safeRow = isPlainObject(row) ? row : {};
    const keys = Array.isArray(safeRow.keys) ? safeRow.keys : [];
    return {
        [label]: safeString(keys[0] ?? ''),
        clicks: safeNumber(safeRow.clicks),
        impressions: safeNumber(safeRow.impressions),
        ctr: safeNumber(safeRow.ctr),
        position: safeNumber(safeRow.position)
    };
}
function buildDailySeries(rows, startDate, endDate) {
    const byDate = new Map();
    for (const row of rows) {
        if (!isPlainObject(row) || !Array.isArray(row.keys)) continue;
        const key = safeString(row.keys[0] ?? '', 10);
        if (isValidDateOnly(key)) {
            byDate.set(key, row);
        }
    }
    const series = [];
    for (let date = startDate; date <= endDate; date = shiftDate(date, 1)) {
        const row = isPlainObject(byDate.get(date)) ? byDate.get(date) : {};
        series.push({
            date,
            clicks: safeNumber(row.clicks),
            impressions: safeNumber(row.impressions),
            ctr: safeNumber(row.ctr),
            position: safeNumber(row.position)
        });
    }
    return series;
}
function aggregateHourlySeries(rows) {
    const now = Date.now();
    const cutoff = now - 24 * 60 * 60 * 1000;
    const series = rows
        .map(row => {
            const safeRow = isPlainObject(row) ? row : {};
            const keys = Array.isArray(safeRow.keys) ? safeRow.keys : [];
            return {
                date: safeString(keys[0] ?? '', 64),
                clicks: safeNumber(safeRow.clicks),
                impressions: safeNumber(safeRow.impressions),
                ctr: safeNumber(safeRow.ctr),
                position: safeNumber(safeRow.position)
            };
        })
        .filter(row => {
            const timestamp = Date.parse(row.date);
            return Number.isFinite(timestamp) && timestamp >= cutoff && timestamp <= now;
        })
        .sort((a, b) => Date.parse(a.date) - Date.parse(b.date));
    const clicks = series.reduce((sum, row) => sum + row.clicks, 0);
    const impressions = series.reduce((sum, row) => sum + row.impressions, 0);
    const weightedPosition = impressions > 0
        ? series.reduce((sum, row) => sum + row.position * row.impressions, 0) / impressions
        : 0;
    return {
        series,
        summary: {
            clicks,
            impressions,
            ctr: impressions > 0 ? clicks / impressions : 0,
            position: weightedPosition
        }
    };
}
function summaryFromRows(rows) {
    const row = Array.isArray(rows) && isPlainObject(rows[0]) ? rows[0] : {};
    return {
        clicks: safeNumber(row.clicks),
        impressions: safeNumber(row.impressions),
        ctr: safeNumber(row.ctr),
        position: safeNumber(row.position)
    };
}
module.exports = async function handler(req, res) {
    setCors(req, res);
    const origin = typeof req.headers?.origin === 'string' ? req.headers.origin : '';
    if (origin && !ALLOWED_ORIGINS.has(origin)) {
        return sendJson(res, 403, { error: 'Origin non autorizzata.' });
    }
    if (req.method === 'OPTIONS') {
        res.setHeader('X-Content-Type-Options', 'nosniff');
        return res.status(204).end();
    }
    if (req.method !== 'GET') {
        res.setHeader('Allow', 'GET, OPTIONS');
        return sendJson(res, 405, { error: 'Metodo non consentito.' });
    }
    if (checkRateLimit(req)) {
        res.setHeader('Retry-After', '60');
        return sendJson(res, 429, { error: 'Troppe richieste. Riprova tra un minuto.' });
    }
    try {
        const { uid, profile } = await requireCustomer(req);
        const privateSnapshot = await db.collection('users').doc(uid).get();
        const privateData = privateSnapshot.exists && isPlainObject(privateSnapshot.data())
            ? privateSnapshot.data()
            : {};
        const config = isPlainObject(privateData.google_search_console)
            ? privateData.google_search_console
            : {};
        const property = normalizeSearchConsoleProperty(config.search_console_property) ||
            getPropertyFromProfile(profile);
        if (
            typeof config.google_client_id !== 'string' || !config.google_client_id.trim() ||
            typeof config.google_client_secret !== 'string' || !config.google_client_secret.trim() ||
            typeof config.google_refresh_token !== 'string' || !config.google_refresh_token.trim() ||
            !property
        ) {
            throw httpError(409, 'Google Search Console non è ancora configurata per questo account. Contatta l’amministratore.');
        }
        const period = getDateRange(req);
        const accessToken = await getGoogleAccessToken(config);
        let summary;
        let series;
        let topQueries = [];
        let topPages = [];
        if (period.mode === 'hourly') {
            const hourlyRows = await querySearchConsole(accessToken, property, period, ['HOUR'], 1000);
            const aggregate = aggregateHourlySeries(hourlyRows);
            summary = aggregate.summary;
            series = aggregate.series;
        } else {
            const [summaryRows, dateRows, queryRows, pageRows] = await Promise.all([
                querySearchConsole(accessToken, property, period, [], 1),
                querySearchConsole(accessToken, property, period, ['date'], 1000),
                querySearchConsole(accessToken, property, period, ['query'], 10),
                querySearchConsole(accessToken, property, period, ['page'], 10)
            ]);
            summary = summaryFromRows(summaryRows);
            series = buildDailySeries(dateRows, period.startDate, period.endDate);
            topQueries = queryRows.map(row => normalizeMetricRow(row, 'query'));
            topPages = pageRows.map(row => normalizeMetricRow(row, 'page'));
        }
        const note = period.mode === 'hourly'
            ? 'Dati orari delle ultime 24 ore. Le ore più recenti possono contenere dati parziali.'
            : `Dati giornalieri definitivi fino al ${period.endDate}. Search Console rende normalmente disponibili i dati con 2-3 giorni di ritardo.`;
        return sendJson(res, 200, {
            property,
            period: {
                mode: period.mode,
                start_date: period.startDate,
                end_date: period.endDate
            },
            summary,
            series,
            top_queries: topQueries,
            top_pages: topPages,
            note,
            updated_at: new Date().toISOString()
        });
    } catch (error) {
        const status = Number.isInteger(error?.status) && error.status >= 400 && error.status < 600
            ? error.status
            : 500;
        return sendJson(res, status, {
            error: status < 500 && typeof error?.message === 'string' && error.message
                ? error.message
                : 'Errore interno durante il recupero delle statistiche Google Search Console.'
        });
    }
};
