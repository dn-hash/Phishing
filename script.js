/**
 * Phishing Detection System
 * Analyzes URLs for potential phishing indicators
 */

// ============================================
// Configuration
// ============================================
const CONFIG = {
    // Keywords that are suspicious in hostname only
    hostnameKeywords: [
        'login', 'signin', 'sign-in', 'verify', 'verification', 'secure',
        'update', 'confirm', 'password', 'banking', 'wallet',
        'authenticate', 'validate', 'suspend', 'unusual', 'activity',
        'limited', 'expire', 'urgent', 'immediately', 'account-verify'
    ],
    // Keywords that are suspicious in path/query (less severe)
    pathKeywords: [
        'verify-account', 'confirm-identity', 'reset-password',
        'suspended', 'unlock-account'
    ],
    // Known brand names often targeted
    targetedBrands: [
        'google', 'facebook', 'apple', 'microsoft', 'amazon', 'paypal',
        'netflix', 'instagram', 'twitter', 'linkedin', 'dropbox', 'adobe',
        'spotify', 'steam', 'chase', 'wellsfargo', 'bankofamerica',
        'youtube', 'tiktok', 'line', 'truemoney', 'kasikorn', 'krungthai'
    ],
    // Common typosquatting patterns
    typoPatterns: [
        { original: 'o', fake: '0' },
        { original: 'l', fake: '1' },
        { original: 'i', fake: '1' },
        { original: 'e', fake: '3' },
        { original: 'a', fake: '4' },
        { original: 's', fake: '5' },
        { original: 'g', fake: '9' }
    ],
    // Suspicious TLDs often used in phishing
    suspiciousTLDs: [
        'xyz', 'top', 'club', 'online', 'site', 'website', 'space',
        'info', 'click', 'link', 'work', 'tk', 'ml', 'ga', 'cf', 'gq',
        'pw', 'cc', 'su', 'to', 'ws'
    ],
    // Trusted TLDs (lower risk)
    trustedTLDs: ['com', 'org', 'net', 'edu', 'gov', 'co', 'io', 'ac', 'go'],
    // Known safe domains
    safeDomains: [
        'google.com', 'google.co.th', 'google.co.uk',
        'facebook.com', 'microsoft.com', 'apple.com',
        'amazon.com', 'youtube.com', 'github.com',
        'wikipedia.org', 'mozilla.org', 'stackoverflow.com',
        'paypal.com', 'twitter.com', 'instagram.com',
        'linkedin.com', 'netflix.com', 'spotify.com',
        'line.me', 'kasikornbank.com', 'ktb.co.th',
        'scb.co.th', 'bangkokbank.com', 'krungthai.com'
    ],
    // URL Shortener services
    urlShorteners: [
        'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
        'short.link', 'buff.ly', 'rebrand.ly', 'cutt.ly',
        'tiny.cc', 'is.gd', 'v.gd', 'shorturl.at', 'rb.gy'
    ]
};

// ============================================
// DOM Elements
// ============================================
const elements = {
    urlInput: document.getElementById('url-input'),
    scanBtn: document.getElementById('scan-btn'),
    clearBtn: document.getElementById('clear-btn'),
    resultSection: document.getElementById('result-section'),
    meterCircle: document.getElementById('meter-circle'),
    scoreValue: document.getElementById('score-value'),
    riskBadge: document.getElementById('risk-badge'),
    analyzedUrl: document.getElementById('analyzed-url'),
    findingsList: document.getElementById('findings-list'),
    exampleBtns: document.querySelectorAll('.example-btn'),
    historyList: document.getElementById('history-list'),
    historySection: document.getElementById('history-section')
};

// ============================================
// Event Listeners
// ============================================
elements.scanBtn.addEventListener('click', handleScan);
elements.urlInput.addEventListener('keypress', (e) => {
    if (e.key === 'Enter') handleScan();
});
elements.urlInput.addEventListener('input', () => {
    // Reset border color on new input
    elements.urlInput.style.borderColor = '';
});
elements.clearBtn.addEventListener('click', handleClear);
elements.exampleBtns.forEach(btn => {
    btn.addEventListener('click', () => {
        elements.urlInput.value = btn.dataset.url;
        handleScan();
    });
});

// ============================================
// Main Functions
// ============================================
async function handleScan() {
    const url = elements.urlInput.value.trim();
    if (!url) {
        shakeInput();
        return;
    }

    // Validate that it looks like a URL before proceeding
    if (!isLikelyUrl(url)) {
        shakeInput('ข้อความนี้ไม่ใช่ URL ที่ถูกต้อง');
        return;
    }

    // Add loading state
    elements.scanBtn.classList.add('loading');
    elements.scanBtn.disabled = true;

    // Simulate processing delay for better UX
    await sleep(800);

    // Analyze the URL
    const result = analyzeUrl(url);

    // Display results
    displayResults(result);

    // Save to history
    saveToHistory(result);
    renderHistory();

    // Remove loading state
    elements.scanBtn.classList.remove('loading');
    elements.scanBtn.disabled = false;
}

function handleClear() {
    elements.urlInput.value = '';
    elements.resultSection.classList.add('hidden');
    elements.urlInput.focus();
}

function isLikelyUrl(str) {
    // Check if string looks like a URL (has a dot and no spaces)
    if (str.includes(' ')) return false;
    // Accept with or without protocol
    const withProtocol = str.startsWith('http://') || str.startsWith('https://') || str.startsWith('ftp://');
    if (withProtocol) return true;
    // Accept domain-like patterns: something.tld
    return /^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+/.test(str);
}

function analyzeUrl(url) {
    const findings = [];
    let riskScore = 0;

    // Normalize URL
    let normalizedUrl = url.toLowerCase();
    if (!normalizedUrl.startsWith('http://') && !normalizedUrl.startsWith('https://')) {
        normalizedUrl = 'https://' + normalizedUrl;
    }

    let parsedUrl;
    try {
        parsedUrl = new URL(normalizedUrl);
    } catch (e) {
        return {
            url: url,
            score: 0,
            level: 'safe',
            findings: [{
                type: 'negative',
                icon: '❌',
                text: 'URL ไม่ถูกต้อง - ไม่สามารถวิเคราะห์ได้'
            }]
        };
    }

    const hostname = parsedUrl.hostname;
    const pathname = parsedUrl.pathname;
    const searchParams = parsedUrl.search;
    const fullUrl = parsedUrl.href;

    // ========================================
    // Check 0: Known Safe Domains (early exit bonus)
    // ========================================
    const isKnownSafe = CONFIG.safeDomains.some(
        domain => hostname === domain || hostname.endsWith('.' + domain)
    );
    if (isKnownSafe) {
        riskScore -= 30;
        findings.unshift({
            type: 'positive',
            icon: '🏢',
            text: 'เป็นโดเมนที่รู้จักและน่าเชื่อถือ'
        });
    }

    // ========================================
    // Check 1: HTTPS
    // ========================================
    if (parsedUrl.protocol === 'https:') {
        findings.push({
            type: 'positive',
            icon: '🔒',
            text: 'ใช้ HTTPS - การเชื่อมต่อเข้ารหัส'
        });
    } else {
        riskScore += 15;
        findings.push({
            type: 'negative',
            icon: '🔓',
            text: 'ไม่ใช้ HTTPS - การเชื่อมต่อไม่ปลอดภัย'
        });
    }

    // ========================================
    // Check 2: IP Address instead of domain
    // ========================================
    const ipPattern = /^(\d{1,3}\.){3}\d{1,3}$/;
    if (ipPattern.test(hostname)) {
        riskScore += 30;
        findings.push({
            type: 'negative',
            icon: '🔢',
            text: 'ใช้ IP Address แทนชื่อโดเมน - พฤติกรรมน่าสงสัย'
        });
    }

    // ========================================
    // Check 3: URL Shortener
    // ========================================
    const isShortener = CONFIG.urlShorteners.some(
        s => hostname === s || hostname.endsWith('.' + s)
    );
    if (isShortener) {
        riskScore += 20;
        findings.push({
            type: 'warning',
            icon: '🔗',
            text: `ใช้ URL Shortener (${hostname}) - ไม่สามารถเห็น URL จริงได้`
        });
    }

    // ========================================
    // Check 4: Suspicious TLD
    // ========================================
    const tld = hostname.split('.').pop();
    if (CONFIG.suspiciousTLDs.includes(tld)) {
        riskScore += 20;
        findings.push({
            type: 'warning',
            icon: '🌐',
            text: `ใช้ TLD ที่มีความเสี่ยง (.${tld}) - มักพบในฟิชชิ่ง`
        });
    } else if (CONFIG.trustedTLDs.includes(tld)) {
        findings.push({
            type: 'positive',
            icon: '✅',
            text: `ใช้ TLD ที่น่าเชื่อถือ (.${tld})`
        });
    }

    // ========================================
    // Check 5: Too many subdomains
    // ========================================
    const parts = hostname.split('.');
    const subdomainCount = parts.length - 2;
    if (subdomainCount > 2) {
        riskScore += 15;
        findings.push({
            type: 'warning',
            icon: '📊',
            text: `มี subdomain มากเกินไป (${subdomainCount} ระดับ) - อาจใช้ซ่อน domain จริง`
        });
    }

    // ========================================
    // Check 6: URL length
    // ========================================
    if (fullUrl.length > 100) {
        riskScore += 10;
        findings.push({
            type: 'warning',
            icon: '📏',
            text: `URL ยาวผิดปกติ (${fullUrl.length} ตัวอักษร)`
        });
    }

    // ========================================
    // Check 7: Suspicious keywords (hostname only — NOT full URL)
    // ========================================
    const foundHostnameKeywords = CONFIG.hostnameKeywords.filter(kw => hostname.includes(kw));
    if (foundHostnameKeywords.length > 0) {
        riskScore += Math.min(foundHostnameKeywords.length * 10, 30);
        findings.push({
            type: 'warning',
            icon: '⚠️',
            text: `พบคำน่าสงสัยในชื่อโดเมน: ${foundHostnameKeywords.join(', ')}`
        });
    }

    // Check path-level keywords (lower score)
    const pathToCheck = (pathname + searchParams).toLowerCase();
    const foundPathKeywords = CONFIG.pathKeywords.filter(kw => pathToCheck.includes(kw));
    if (foundPathKeywords.length > 0 && !isKnownSafe) {
        riskScore += Math.min(foundPathKeywords.length * 5, 15);
        findings.push({
            type: 'warning',
            icon: '📂',
            text: `พบคำน่าสงสัยใน path: ${foundPathKeywords.join(', ')}`
        });
    }

    // ========================================
    // Check 8: Typosquatting (fixed — no duplicates)
    // ========================================
    const typosquatResults = checkTyposquatting(hostname);
    if (typosquatResults.length > 0 && !isKnownSafe) {
        riskScore += 35;
        // Show only the most relevant finding per brand
        const uniqueBrands = [...new Map(typosquatResults.map(r => [r.brand, r])).values()];
        uniqueBrands.forEach(r => {
            findings.push({
                type: 'negative',
                icon: '🎭',
                text: `Typosquatting: อาจเลียนแบบ "${r.brand}" (พบ: ${r.found})`
            });
        });
    }

    // ========================================
    // Check 9: Special characters in URL
    // ========================================
    const suspiciousChars = ['@'];
    const foundSuspicious = suspiciousChars.filter(c => pathname.includes(c) || parsedUrl.username);
    if (foundSuspicious.length > 0 || parsedUrl.username) {
        riskScore += 25;
        findings.push({
            type: 'negative',
            icon: '🔣',
            text: 'มีตัวอักษร "@" ใน URL — อาจใช้หลอก redirect ปลายทาง'
        });
    }

    // ========================================
    // Check 10: Dash abuse in domain
    // ========================================
    const dashCount = (hostname.match(/-/g) || []).length;
    if (dashCount > 2) {
        riskScore += 15;
        findings.push({
            type: 'warning',
            icon: '➖',
            text: `มีเครื่องหมาย "-" มากเกินไปในโดเมน (${dashCount} ตัว)`
        });
    }

    // ========================================
    // Finalize score
    // ========================================
    riskScore = Math.min(100, Math.max(0, riskScore));

    let level;
    if (riskScore <= 10) level = 'safe';
    else if (riskScore <= 30) level = 'low';
    else if (riskScore <= 50) level = 'medium';
    else if (riskScore <= 75) level = 'high';
    else level = 'danger';

    return {
        url: fullUrl,
        score: riskScore,
        level: level,
        findings: findings
    };
}

function checkTyposquatting(hostname) {
    const results = [];
    const seenBrands = new Set();

    CONFIG.targetedBrands.forEach(brand => {
        if (seenBrands.has(brand)) return;

        // 1. Check for character-substitution typos
        let foundTypo = false;
        for (const pattern of CONFIG.typoPatterns) {
            const typoVersion = brand.replace(new RegExp(pattern.original, 'g'), pattern.fake);
            if (typoVersion !== brand && hostname.includes(typoVersion) && !hostname.includes(brand)) {
                results.push({ brand, found: typoVersion });
                seenBrands.add(brand);
                foundTypo = true;
                break;
            }
        }

        if (foundTypo) return;

        // 2. Check if brand appears in hostname but isn't the legitimate domain
        if (hostname.includes(brand)) {
            const legitimateDomains = [
                brand + '.com',
                brand + '.co.th',
                brand + '.co',
                brand + '.org',
                brand + '.net',
                brand + '.io'
            ];
            const isLegitimate = legitimateDomains.some(
                legit => hostname === legit || hostname.endsWith('.' + legit)
            );
            if (!isLegitimate) {
                results.push({ brand, found: `ใช้ชื่อ "${brand}" ใน domain ที่ไม่ใช่เจ้าของจริง` });
                seenBrands.add(brand);
            }
        }
    });

    return results;
}

// ============================================
// Display Functions
// ============================================
function displayResults(result) {
    elements.resultSection.classList.remove('hidden');
    elements.resultSection.scrollIntoView({ behavior: 'smooth', block: 'center' });
    elements.analyzedUrl.textContent = result.url;
    animateScore(result.score);
    updateMeterColor(result.level, result.score);
    updateRiskBadge(result.level);
    displayFindings(result.findings);
}

function animateScore(targetScore) {
    let currentScore = 0;
    const duration = 1000;
    const startTime = performance.now();

    function update(currentTime) {
        const elapsed = currentTime - startTime;
        const progress = Math.min(elapsed / duration, 1);
        const easeOut = 1 - Math.pow(1 - progress, 3);
        currentScore = Math.round(targetScore * easeOut);
        elements.scoreValue.textContent = currentScore;
        if (progress < 1) requestAnimationFrame(update);
    }
    requestAnimationFrame(update);
}

function updateMeterColor(level, score) {
    const colors = {
        safe: '#10b981',
        low: '#22c55e',
        medium: '#f59e0b',
        high: '#f97316',
        danger: '#ef4444'
    };
    const offset = 534 - (534 * score / 100);
    elements.meterCircle.style.stroke = colors[level];
    elements.meterCircle.style.strokeDashoffset = offset;
    elements.scoreValue.style.color = colors[level];
}

function updateRiskBadge(level) {
    const badges = {
        safe: { icon: '✅', text: 'ปลอดภัย' },
        low: { icon: '🟢', text: 'เสี่ยงต่ำ' },
        medium: { icon: '🟡', text: 'เสี่ยงปานกลาง' },
        high: { icon: '🟠', text: 'เสี่ยงสูง' },
        danger: { icon: '🔴', text: 'อันตราย!' }
    };
    const badge = badges[level];
    elements.riskBadge.className = 'risk-badge ' + level;
    elements.riskBadge.innerHTML = `
        <span class="badge-icon">${badge.icon}</span>
        <span class="badge-text">${badge.text}</span>
    `;
}

function displayFindings(findings) {
    elements.findingsList.innerHTML = '';
    findings.forEach((finding, index) => {
        const item = document.createElement('div');
        item.className = `finding-item ${finding.type}`;
        item.style.animationDelay = `${index * 80}ms`;
        item.innerHTML = `
            <span class="finding-icon">${finding.icon}</span>
            <span class="finding-text">${finding.text}</span>
        `;
        elements.findingsList.appendChild(item);
    });
}

// ============================================
// History Functions
// ============================================
const HISTORY_KEY = 'phishing_scan_history';
const MAX_HISTORY = 10;

function loadHistory() {
    try {
        return JSON.parse(localStorage.getItem(HISTORY_KEY)) || [];
    } catch {
        return [];
    }
}

function saveToHistory(result) {
    const history = loadHistory();
    const entry = {
        url: result.url,
        score: result.score,
        level: result.level,
        time: new Date().toISOString()
    };
    // Avoid duplicate consecutive entries
    if (history.length > 0 && history[0].url === entry.url) return;
    history.unshift(entry);
    if (history.length > MAX_HISTORY) history.pop();
    localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
}

function renderHistory() {
    const history = loadHistory();
    if (history.length === 0) {
        elements.historySection.classList.add('hidden');
        return;
    }
    elements.historySection.classList.remove('hidden');
    elements.historyList.innerHTML = '';

    history.forEach(entry => {
        const levelIcons = { safe: '✅', low: '🟢', medium: '🟡', high: '🟠', danger: '🔴' };
        const time = new Date(entry.time).toLocaleString('th-TH', {
            hour: '2-digit', minute: '2-digit', day: 'numeric', month: 'short'
        });
        const item = document.createElement('div');
        item.className = 'history-item';
        item.innerHTML = `
            <span class="history-icon">${levelIcons[entry.level] || '❓'}</span>
            <div class="history-details">
                <span class="history-url" title="${entry.url}">${entry.url}</span>
                <span class="history-meta">คะแนน: <strong>${entry.score}</strong> · ${time}</span>
            </div>
            <button class="history-rescan" aria-label="สแกนซ้ำ ${entry.url}" data-url="${entry.url}">↻</button>
        `;
        item.querySelector('.history-rescan').addEventListener('click', () => {
            elements.urlInput.value = entry.url;
            handleScan();
        });
        elements.historyList.appendChild(item);
    });
}

function clearHistory() {
    localStorage.removeItem(HISTORY_KEY);
    renderHistory();
}

// ============================================
// Utility Functions
// ============================================
function sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

function shakeInput(message = '') {
    elements.urlInput.style.animation = 'none';
    elements.urlInput.offsetHeight; // reflow
    elements.urlInput.style.animation = 'shake 0.5s ease';
    elements.urlInput.style.borderColor = 'var(--risk-danger)';

    if (message) {
        let errEl = document.getElementById('url-error');
        if (!errEl) {
            errEl = document.createElement('p');
            errEl.id = 'url-error';
            errEl.className = 'url-error-msg';
            elements.urlInput.parentNode.insertAdjacentElement('afterend', errEl);
        }
        errEl.textContent = '⚠️ ' + message;
        setTimeout(() => { if (errEl) errEl.remove(); }, 3000);
    }

    setTimeout(() => {
        elements.urlInput.style.animation = '';
        elements.urlInput.style.borderColor = '';
    }, 500);
}

// Add shake animation dynamically
const style = document.createElement('style');
style.textContent = `
    @keyframes shake {
        0%, 100% { transform: translateX(0); }
        20%, 60% { transform: translateX(-5px); }
        40%, 80% { transform: translateX(5px); }
    }
`;
document.head.appendChild(style);

// ============================================
// Initialize
// ============================================
renderHistory();
