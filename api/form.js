const admin = require('firebase-admin');
const ALLOWED_ORIGINS = new Set([
    'https://creatorweb.cc',
    'https://www.creatorweb.cc'
]);

async function notifyAdmin(subject, text) {
    const apiKey = process.env.RESEND_API_KEY;
    const from = process.env.RESEND_FROM_EMAIL;
    const to = process.env.ADMIN_NOTIFICATION_EMAIL;
    if (!apiKey || !from || !to) return;
    try {
        const response = await fetch('https://api.resend.com/emails', {
            method: 'POST',
            headers: {
                Authorization: `Bearer ${apiKey}`,
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ from, to: [to], subject, text })
        });
        if (!response.ok) console.error('Notifica email non inviata:', response.status);
    } catch (error) {
        console.error('Notifica email non inviata:', error.message);
    }
}

function getFirestoreDb() {
    if (admin.apps.length) {
        return admin.firestore();
    }
    const rawServiceAccount = process.env.FIREBASE_SERVICE_ACCOUNT_WORK;
    if (!rawServiceAccount) {
        throw new Error('Missing FIREBASE_SERVICE_ACCOUNT_WORK environment variable.');
    }
    let serviceAccount;
    if (typeof rawServiceAccount === 'string') {
        try {
            serviceAccount = JSON.parse(rawServiceAccount);
        } catch (e) {
            throw new Error('Invalid JSON format in FIREBASE_SERVICE_ACCOUNT_WORK');
        }
    } else {
        serviceAccount = rawServiceAccount;
    }
    if (serviceAccount.private_key && typeof serviceAccount.private_key === 'string') {
        serviceAccount.private_key = serviceAccount.private_key.replace(/\\n/g, '\n');
    }
    admin.initializeApp({
        credential: admin.credential.cert(serviceAccount)
    });
    return admin.firestore();
}
async function checkPromoCode(db, rawCode) {
    const code = String(rawCode || '').trim().toUpperCase();
    if (!code) {
        return {
            valid: false,
            status: 'none'
        };
    }
    if (!/^[A-Z0-9_-]{1,50}$/.test(code)) {
        return {
            valid: false,
            status: 'not_found'
        };
    }
    const snapshot = await db
        .collection('codici_promozionali')
        .where('codice', '==', code)
        .limit(1)
        .get();
    if (snapshot.empty) {
        return {
            valid: false,
            status: 'not_found'
        };
    }
    const promo = snapshot.docs[0].data();
    if (promo.valido !== true) {
        return {
            valid: false,
            status: 'expired'
        };
    }
    const expiry = promo.data_scadenza;
    let expiryDate = null;
    if (expiry && typeof expiry.toDate === 'function') {
        expiryDate = expiry.toDate();
    } else if (expiry instanceof Date) {
        expiryDate = expiry;
    } else if (
        typeof expiry === 'string' &&
        /^\d{4}-\d{2}-\d{2}$/.test(expiry)
    ) {
        const [year, month, day] = expiry.split('-').map(Number);
        expiryDate = new Date(Date.UTC(
            year,
            month - 1,
            day,
            23, 59, 59,
            999
        ));
    } else if (typeof expiry === 'string') {
        const parsed = new Date(expiry);
        if (!Number.isNaN(parsed.getTime())) {
            expiryDate = parsed;
        }
    }
    if (!expiryDate || Number.isNaN(expiryDate.getTime())) {
        return {
            valid: false,
            status: 'expired'
        };
    }
    if (Date.now() > expiryDate.getTime()) {
        return {
            valid: false,
            status: 'expired'
        };
    }
    return {
        valid: true,
        status: 'valid'
    };
}
export default async function handler(req, res) {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    const origin = req.headers.origin;
    if (origin) {
        if (ALLOWED_ORIGINS.has(origin)) {
            res.setHeader('Access-Control-Allow-Origin', origin);
        } else {
            return res.status(403).json({
                error: 'Origin non autorizzata'
            });
        }
    } else {
        res.setHeader('Access-Control-Allow-Origin', 'https://www.creatorweb.cc');
    }
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('Access-Control-Max-Age', '86400');
    res.setHeader('Vary', 'Origin');
    res.setHeader('Cache-Control', 'no-store, max-age=0');
    if (req.method === 'OPTIONS') {
        return res.status(204).end();
    }
    let db;
    try {
        db = getFirestoreDb();
    } catch (dbError) {
        return res.status(500).json({
            error: 'Database uninitialized'
        });
    }
    try {
        if (req.method === 'GET') {
            const statusSnapshot = await db
                .collection('stato del servizio')
                .doc('current_status')
                .get();
            const statusData = statusSnapshot.exists
                ? statusSnapshot.data()
                : {};
            return res.status(200).json({
                blocked: statusData.limite_clienti_attivo === true
            });
        }
        if (
            req.method === 'POST' &&
            req.body?.action === 'validate_promo'
        ) {
            const code = req.body?.code;
            if (typeof code !== 'string' || code.length > 50) {
                return res.status(400).json({
                    error: 'Codice promozionale non valido.'
                });
            }
            const result = await checkPromoCode(db, code);
            return res.status(200).json({
                valid: result.valid,
                status: result.status
            });
        }
        if (req.method === 'POST') {
        let content = req.body?.content;
        if (typeof content !== 'string' || !content.trim()) {
            return res.status(400).json({
                error: 'Invalid content format'
            });
        }
        let submittedData;
        try {
            submittedData = JSON.parse(content);
            if (
                !submittedData ||
                typeof submittedData !== 'object' ||
                Array.isArray(submittedData)
            ) {
                throw new Error('Invalid payload');
            }
        } catch (_) {
            return res.status(400).json({
                error: 'Invalid JSON content'
            });
        }
        const promoResult = await checkPromoCode(
            db,
            submittedData.codice_promozionale
        );
        submittedData.verifica_codice_promozionale = promoResult.status;
        submittedData.codice_promozionale_valido = promoResult.valid;
        content = JSON.stringify(submittedData);
            if (content.length > 50000) {
                return res.status(413).json({
                    error: 'Payload limits exceeded'
                });
            }
            const statusSnapshot = await db
                .collection('stato del servizio')
                .doc('current_status')
                .get();
            const statusData = statusSnapshot.exists
                ? statusSnapshot.data()
                : {};
            if (statusData.limite_clienti_attivo === true) {
                return res.status(503).json({
                    success: false,
                    code: 'REQUESTS_DISABLED',
                    error: 'Le nuove richieste sono temporaneamente sospese.'
                });
            }
            const collectionRef = db.collection('richieste_preventivo');
            const newDoc = await collectionRef.add({
                content: content.trim(),
                timestamp: admin.firestore.FieldValue.serverTimestamp()
            });
            await notifyAdmin(
                'Nuova richiesta di preventivo CreatorWeb',
                [
                    `Email: ${String(submittedData.email || '-').slice(0, 254)}`,
                    `Telefono: ${String(submittedData.telefono || '-').slice(0, 50)}`,
                    `Attività: ${String(submittedData.tipo_attivita || '-').slice(0, 200)}`,
                    '',
                    'Apri la pagina privata: https://creatorweb.cc/paginaprivata'
                ].join('\n')
            );
            return res.status(200).json({
                id: newDoc.id,
                success: true
            });
        }
        res.setHeader('Allow', ['GET', 'POST', 'OPTIONS']);
        return res.status(405).json({
            error: 'Method Not Allowed'
        });
    } catch (error) {
        return res.status(500).json({
            error: 'Errore durante la gestione della richiesta.'
        });
    }
}