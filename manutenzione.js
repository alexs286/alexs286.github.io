(() => {
    'use strict';
    const MAINTENANCE_CONFIG = {
        enabled: false, 
        bypassHash: '095eaa09cd36d1f1e7a963c9ad618edab13f466882c9027ab81ffc18b0eb727e',
        statusUrl: '/statodelservizio',
        storageKey: 'creatorweb_maintenance_bypass_v1'
    };
    if (!MAINTENANCE_CONFIG.enabled) return;
    async function sha256Hex(text) {
        if (window.crypto && window.crypto.subtle) {
            const data = new TextEncoder().encode(String(text));
            const hashBuffer = await window.crypto.subtle.digest('SHA-256', data);
            return [...new Uint8Array(hashBuffer)]
                .map(b => b.toString(16).padStart(2, '0'))
                .join('');
        }
        let h1 = 0xdeadbeef;
        let h2 = 0x41c6ce57;
        const str = String(text);
        for (let i = 0; i < str.length; i++) {
            const ch = str.charCodeAt(i);
            h1 = Math.imul(h1 ^ ch, 2654435761);
            h2 = Math.imul(h2 ^ ch, 1597334677);
        }
        h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
        h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
        return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16);
    }
    function hasValidBypass() {
        try {
            return sessionStorage.getItem(MAINTENANCE_CONFIG.storageKey) === 'granted';
        } catch (_) {
            return false;
        }
    }
    function setBypass(granted) {
        try {
            if (granted) {
                sessionStorage.setItem(MAINTENANCE_CONFIG.storageKey, 'granted');
            } else {
                sessionStorage.removeItem(MAINTENANCE_CONFIG.storageKey);
            }
        } catch (_) {}
    }
    if (hasValidBypass()) return;
    const STYLE_ID = 'cw-maintenance-styles';
    const OVERLAY_ID = 'cw-maintenance-overlay';
    const MODAL_ID = 'cw-maintenance-modal';
    function injectStyles() {
        if (document.getElementById(STYLE_ID)) return;
        const style = document.createElement('style');
        style.id = STYLE_ID;
        style.textContent = `
            html.cw-maintenance-lock,
            body.cw-maintenance-lock {
                overflow: hidden !important;
                height: 100% !important;
            }
            #${OVERLAY_ID} {
                position: fixed;
                inset: 0;
                z-index: 9999999;
                display: flex;
                align-items: center;
                justify-content: center;
                padding: 24px;
                font-family: Inter, -apple-system, BlinkMacSystemFont, sans-serif;
                color: #f7f8ff;
                background: linear-gradient(180deg, #050816, #090f24);
                overflow-y: auto;
            }
            #${OVERLAY_ID}::before {
                content: "";
                position: fixed;
                inset: 0;
                pointer-events: none;
                background:
                    radial-gradient(circle at 20% 20%, rgba(0, 194, 255, 0.14), transparent 32%),
                    radial-gradient(circle at 80% 80%, rgba(255, 78, 205, 0.12), transparent 30%),
                    radial-gradient(circle at center, rgba(123, 97, 255, 0.18), transparent 45%);
            }
            .cw-maint-card {
                position: relative;
                z-index: 1;
                width: 100%;
                max-width: 540px;
                padding: 36px 32px;
                border-radius: 24px;
                background: rgba(255, 255, 255, 0.045);
                border: 1px solid rgba(255, 255, 255, 0.1);
                backdrop-filter: blur(20px);
                -webkit-backdrop-filter: blur(20px);
                box-shadow: 0 25px 60px rgba(0, 0, 0, 0.55);
                text-align: center;
            }
            .cw-maint-badge {
                display: inline-flex;
                align-items: center;
                gap: 8px;
                padding: 7px 14px;
                margin-bottom: 20px;
                border-radius: 999px;
                font-size: 0.82rem;
                font-weight: 700;
                color: #ccd0ff;
                background: rgba(123, 97, 255, 0.16);
                border: 1px solid rgba(123, 97, 255, 0.45);
            }
            .cw-maint-dot {
                width: 8px;
                height: 8px;
                border-radius: 50%;
                background: #00c2ff;
                box-shadow: 0 0 10px #00c2ff;
            }
            .cw-maint-title {
                font-size: clamp(1.65rem, 3.5vw, 2.2rem);
                font-weight: 900;
                line-height: 1.2;
                margin-bottom: 14px;
                background: linear-gradient(90deg, #7b61ff, #00c2ff, #ff4ecd);
                -webkit-background-clip: text;
                -webkit-text-fill-color: transparent;
            }
            .cw-maint-text {
                color: #c0c5d8;
                font-size: 1rem;
                line-height: 1.65;
                margin-bottom: 28px;
            }
            .cw-maint-btn {
                display: inline-flex;
                align-items: center;
                justify-content: center;
                padding: 13px 24px;
                border-radius: 16px;
                font-size: 0.92rem;
                font-weight: 700;
                text-decoration: none;
                color: #fff;
                background: linear-gradient(90deg, #7b61ff, #00c2ff);
                box-shadow: 0 15px 35px rgba(123, 97, 255, 0.35);
                border: none;
                cursor: pointer;
                transition: transform 0.25s ease, box-shadow 0.25s ease;
            }
            .cw-maint-btn:hover {
                transform: translateY(-2px);
                box-shadow: 0 20px 40px rgba(123, 97, 255, 0.5);
            }
            .cw-maint-secret-trigger {
                position: fixed;
                right: 10px;
                bottom: 10px;
                z-index: 10000000;
                width: 22px;
                height: 22px;
                padding: 0;
                border: none;
                border-radius: 8px;
                background: transparent;
                color: rgba(255, 255, 255, 0.08);
                font-size: 11px;
                line-height: 1;
                cursor: default;
                opacity: 0.12;
                transition: opacity 0.2s ease, color 0.2s ease;
            }
            .cw-maint-secret-trigger:hover,
            .cw-maint-secret-trigger:focus-visible {
                opacity: 0.75;
                color: #9eafff;
                cursor: pointer;
                outline: none;
            }
            #${MODAL_ID} {
                position: fixed;
                inset: 0;
                z-index: 10000001;
                display: none;
                align-items: center;
                justify-content: center;
                padding: 20px;
                background: rgba(5, 8, 22, 0.82);
                backdrop-filter: blur(14px);
                -webkit-backdrop-filter: blur(14px);
            }
            #${MODAL_ID}.open {
                display: flex;
            }
            .cw-maint-modal-box {
                width: 100%;
                max-width: 390px;
                padding: 28px;
                border-radius: 22px;
                background: #090e1f;
                border: 1px solid rgba(255, 255, 255, 0.12);
                box-shadow: 0 25px 55px rgba(0, 0, 0, 0.65);
                text-align: left;
            }
            .cw-maint-modal-box h3 {
                font-size: 1.2rem;
                margin-bottom: 8px;
                color: #fff;
            }
            .cw-maint-modal-box p {
                font-size: 0.88rem;
                color: #aeb7d1;
                margin-bottom: 16px;
                line-height: 1.5;
            }
            .cw-maint-input {
                width: 100%;
                padding: 12px 14px;
                margin-bottom: 10px;
                border-radius: 12px;
                border: 1px solid rgba(255, 255, 255, 0.14);
                background: rgba(255, 255, 255, 0.05);
                color: #fff;
                font-family: inherit;
                font-size: 0.92rem;
                outline: none;
            }
            .cw-maint-input:focus {
                border-color: #7b61ff;
            }
            .cw-maint-error {
                min-height: 18px;
                font-size: 0.82rem;
                color: #ff9dac;
                margin-bottom: 12px;
            }
            .cw-maint-modal-actions {
                display: flex;
                gap: 10px;
                justify-content: flex-end;
            }
            .cw-maint-btn-secondary {
                padding: 10px 16px;
                border-radius: 12px;
                border: 1px solid rgba(255, 255, 255, 0.12);
                background: rgba(255, 255, 255, 0.06);
                color: #d6daea;
                font-size: 0.86rem;
                font-weight: 600;
                cursor: pointer;
            }
            .cw-maint-btn-secondary:hover {
                background: rgba(255, 255, 255, 0.12);
            }
            .cw-maint-btn-confirm {
                padding: 10px 18px;
                border-radius: 12px;
                border: none;
                background: linear-gradient(90deg, #7b61ff, #00c2ff);
                color: #fff;
                font-size: 0.86rem;
                font-weight: 700;
                cursor: pointer;
            }
        `;
        document.head.appendChild(style);
    }
    function unlockPage() {
        setBypass(true);
        document.getElementById(OVERLAY_ID)?.remove();
        document.getElementById(MODAL_ID)?.remove();
        document.documentElement.classList.remove('cw-maintenance-lock');
        document.body.classList.remove('cw-maintenance-lock');
    }
    function renderMaintenance() {
        if (document.getElementById(OVERLAY_ID)) return;
        injectStyles();
        document.documentElement.classList.add('cw-maintenance-lock');
        document.body.classList.add('cw-maintenance-lock');
        const overlay = document.createElement('div');
        overlay.id = OVERLAY_ID;
        overlay.setAttribute('role', 'dialog');
        overlay.setAttribute('aria-modal', 'true');
        overlay.setAttribute('aria-labelledby', 'cw-maint-title');
        overlay.innerHTML = `
            <div class="cw-maint-card">
                <div class="cw-maint-badge">
                    <span class="cw-maint-dot" aria-hidden="true"></span>
                    <span>Manutenzione tecnica</span>
                </div>
                <h1 id="cw-maint-title" class="cw-maint-title">Pagina in manutenzione</h1>
                <p class="cw-maint-text">
                    Questa pagina è attualmente in manutenzione tecnica, consulta lo stato tecnico del sito per ulteriori informazioni
                </p>
                <a href="${MAINTENANCE_CONFIG.statusUrl}" class="cw-maint-btn">
                    Consulta lo stato tecnico
                </a>
            </div>
            <button
                type="button"
                class="cw-maint-secret-trigger"
                id="cw-maint-secret-btn"
                aria-label="Accesso manutenzione"
                title=""
            >·</button>
        `;
        const modal = document.createElement('div');
        modal.id = MODAL_ID;
        modal.setAttribute('role', 'dialog');
        modal.setAttribute('aria-modal', 'true');
        modal.setAttribute('aria-labelledby', 'cw-maint-modal-title');
        modal.innerHTML = `
            <div class="cw-maint-modal-box">
                <h3 id="cw-maint-modal-title">Accesso staff</h3>
                <p>Inserisci la password per rimuovere temporaneamente il blocco di manutenzione su questa sessione.</p>
                <form id="cw-maint-form">
                    <input
                        type="password"
                        id="cw-maint-password-input"
                        class="cw-maint-input"
                        placeholder="Password di manutenzione"
                        autocomplete="off"
                    >
                    <div id="cw-maint-error" class="cw-maint-error" role="alert"></div>
                    <div class="cw-maint-modal-actions">
                        <button type="button" id="cw-maint-cancel" class="cw-maint-btn-secondary">Annulla</button>
                        <button type="submit" class="cw-maint-btn-confirm">Sblocca</button>
                    </div>
                </form>
            </div>
        `;
        document.body.append(overlay, modal);
        const secretBtn = document.getElementById('cw-maint-secret-btn');
        const passwordInput = document.getElementById('cw-maint-password-input');
        const errorBox = document.getElementById('cw-maint-error');
        const form = document.getElementById('cw-maint-form');
        const cancelBtn = document.getElementById('cw-maint-cancel');
        const openModal = () => {
            errorBox.textContent = '';
            passwordInput.value = '';
            modal.classList.add('open');
            window.setTimeout(() => passwordInput.focus(), 30);
        };
        const closeModal = () => {
            modal.classList.remove('open');
            errorBox.textContent = '';
            passwordInput.value = '';
        };
        secretBtn?.addEventListener('click', openModal);
        cancelBtn?.addEventListener('click', closeModal);
        modal.addEventListener('click', (e) => {
            if (e.target === modal) closeModal();
        });
        form?.addEventListener('submit', async (e) => {
            e.preventDefault();
            const expectedHash = String(MAINTENANCE_CONFIG.bypassHash || '').trim().toLowerCase();
            if (!expectedHash || expectedHash === 'inserisci_qui_lo_sha256_della_tua_password') {
                errorBox.textContent = 'Hash della password non configurato.';
                return;
            }
            const enteredHash = await sha256Hex(passwordInput.value);
            if (enteredHash === expectedHash) {
                unlockPage();
            } else {
                errorBox.textContent = 'Password non valida.';
                passwordInput.select();
            }
        });
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape' && modal.classList.contains('open')) {
                closeModal();
                return;
            }
            if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === 'm') {
                e.preventDefault();
                openModal();
            }
        });
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', renderMaintenance, { once: true });
    } else {
        renderMaintenance();
    }
})();
