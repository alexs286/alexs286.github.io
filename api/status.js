const admin = require('firebase-admin');
const net = require('node:net');
const { Redis } = require('@upstash/redis');
const { Ratelimit } = require('@upstash/ratelimit');
const ALLOWED_ORIGIN = 'https://www.creatorweb.cc';
const MAX_REQUESTS_PER_MINUTE = 20;
const WINDOW = '1 m';
const MAX_TEXT_LENGTH = 256;
const MAX_URL_LENGTH = 2048;
let dbPromise = null;
let limiter = null;
let redisPromise = null;
const getRedisLimiter = () => {
    if (limiter) return limiter;
    if (redisPromise) return redisPromise;
    redisPromise = Promise.resolve().then(() => {
        if (!process.env.UPSTASH_REDIS_REST_URL ||
            !process.env.UPSTASH_REDIS_REST_TOKEN) {
            throw new Error('Redis configuration unavailable');
        }
        const redis = new Redis({
            url: process.env.UPSTASH_REDIS_REST_URL,
            token: process.env.UPSTASH_REDIS_REST_TOKEN
        });
        limiter = new Ratelimit({
            redis,
            limiter: Ratelimit.slidingWindow(
                MAX_REQUESTS_PER_MINUTE,
                WINDOW
            ),
            prefix: 'creatorweb:api:status',
            analytics: false
        });
        return limiter;
    }).catch((error) => {
        redisPromise = null;
        throw error;
    });
    return redisPromise;
};
const getDb = async () => {
    if (dbPromise) return dbPromise;
    dbPromise = Promise.resolve().then(() => {
        if (!admin.apps.length) {
            const rawCredentials = process.env.FIREBASE_SERVICE_ACCOUNT_WORK;
            if (!rawCredentials) {
                throw new Error('Firebase configuration unavailable');
            }
            const credentials = JSON.parse(rawCredentials);
            if (
                !credentials.project_id ||
                !credentials.client_email ||
                !credentials.private_key
            ) {
                throw new Error('Invalid Firebase credentials');
            }
            credentials.private_key = credentials.private_key.replace(
                /\\n/g,
                '\n'
            );
            admin.initializeApp({
                credential: admin.credential.cert(credentials)
            });
        }
        return admin.firestore();
    }).catch((error) => {
        dbPromise = null;
        throw error;
    });
    return dbPromise;
};
const sanitizeText = (value, maxLength = MAX_TEXT_LENGTH) => {
    if (typeof value !== 'string') return '';
    return value
        .replace(/[\u0000-\u001F\u007F]/g, '')
        .trim()
        .slice(0, maxLength);
};
const sanitizeUrl = (value) => {
    if (
        typeof value !== 'string' ||
        value.length > MAX_URL_LENGTH
    ) {
        return null;
    }
    try {
        const url = new URL(value.trim());
        if (
            url.protocol !== 'https:' ||
            !url.hostname ||
            url.username ||
            url.password ||
            url.port && url.port !== '443'
        ) {
            return null;
        }
        const hostname = url.hostname.toLowerCase();
        if (
            net.isIP(hostname) ||
            hostname === 'localhost' ||
            hostname.endsWith('.localhost') ||
            hostname.endsWith('.local') ||
            hostname.endsWith('.internal') ||
            hostname.endsWith('.test')
        ) {
            return null;
        }
        url.hash = '';
        return url.toString();
    } catch {
        return null;
    }
};
const extractClientIp = (req) => {
    let ip = req.socket?.remoteAddress || '';
    if (process.env.TRUST_PROXY === 'true') {
        const forwarded = req.headers['x-forwarded-for'];
        if (typeof forwarded === 'string') {
            const candidate = forwarded.split(',')[0].trim();
            if (net.isIP(candidate)) {
                ip = candidate;
            }
        }
    }
    if (ip.startsWith('::ffff:')) {
        ip = ip.substring(7);
    }
    return net.isIP(ip) ? ip : 'unknown';
};
const setSecurityHeaders = (req, res) => {
    const origin = req.headers.origin;
    res.setHeader('Vary', 'Origin');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    if (origin === ALLOWED_ORIGIN) {
        res.setHeader('Access-Control-Allow-Origin', ALLOWED_ORIGIN);
        res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
        res.setHeader('Access-Control-Max-Age', '600');
    }
};
export default async function handler(req, res) {
    setSecurityHeaders(req, res);
    const origin = req.headers.origin;
    if (origin && origin !== ALLOWED_ORIGIN) {
        return res.status(403).json({
            error: 'Origine non autorizzata'
        });
    }
    if (req.method === 'OPTIONS') {
        return res.status(204).end();
    }
    if (req.method !== 'GET') {
        res.setHeader('Allow', 'GET, OPTIONS');
        return res.status(405).json({
            error: 'Metodo non consentito'
        });
    }
    try {
        const clientIp = extractClientIp(req);
        if (clientIp === 'unknown') {
            return res.status(403).json({
                error: 'Richiesta non autorizzata'
            });
        }
        const rateLimiter = await getRedisLimiter();
        const { success } = await rateLimiter.limit(clientIp);
        if (!success) {
            res.setHeader('Retry-After', '60');
            return res.status(429).json({
                error: 'Troppe richieste. Riprova tra 1 minuto.'
            });
        }
        const db = await getDb();
        const statusRef = db
            .collection('stato del servizio')
            .doc('current_status');
        const doc = await statusRef.get();
        if (!doc.exists) {
            return res.status(404).json({
                error: 'Dato non trovato nel database'
            });
        }
        const rawData = doc.data() || {};
        const response = {
            stato: sanitizeText(rawData.stato, 128),
            titolo_personalizzato: sanitizeText(rawData.titolo_personalizzato, 100),
            messaggio: sanitizeText(rawData.messaggio, 1000),
            link_responsabilita: sanitizeUrl(rawData.link_responsabilita)
        };
        return res.status(200).json(response);
    } catch {
        return res.status(503).json({
            error: 'Servizio temporaneamente non disponibile'
        });
    }
}
