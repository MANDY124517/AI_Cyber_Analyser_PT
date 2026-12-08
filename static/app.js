// CyberTriage Enterprise Security Operations Console Application Logic

// Session state & promise deduplication for Email OTP login prompts
let currentAuthSession = {
    authenticated: false,
    actor: null,
    auth_method: null,
    expires_at: null,
    email_provider: 'auto',
    session_ttl_minutes: 30,
    allow_api_token_fallback: true
};
let pendingAuthPromise = null;

// Send HttpOnly session cookies (or optional dev API token fallback) on /api/* endpoints
const _nativeFetch = window.fetch.bind(window);
window.fetch = async function (resource, init = {}) {
    const url = typeof resource === 'string' ? resource : (resource && resource.url) || '';
    if (url.startsWith('/api/')) {
        const headers = new Headers(init.headers || {});
        const fallbackToken = localStorage.getItem('cybertriage_api_token') || '';
        if (fallbackToken && !headers.has('Authorization') && !headers.has('X-API-Key')) {
            headers.set('Authorization', `Bearer ${fallbackToken}`);
        }
        const fetchOpts = {
            ...init,
            headers,
            credentials: init.credentials || 'same-origin'
        };
        let resp = await _nativeFetch(resource, fetchOpts);
        if (resp.status === 401 && !url.startsWith('/api/auth/')) {
            const authed = await requestInteractiveAuth();
            if (authed) {
                const retryHeaders = new Headers(init.headers || {});
                const updatedFallback = localStorage.getItem('cybertriage_api_token') || '';
                if (updatedFallback && !retryHeaders.has('Authorization') && !retryHeaders.has('X-API-Key')) {
                    retryHeaders.set('Authorization', `Bearer ${updatedFallback}`);
                }
                resp = await _nativeFetch(resource, {
                    ...init,
                    headers: retryHeaders,
                    credentials: init.credentials || 'same-origin'
                });
            }
        }
        return resp;
    }
    return _nativeFetch(resource, init);
};

let allFindings = [];
let selectedFindingId = null;
let currentFilters = {
    search: '',
    severity: 'ALL',
    category: 'ALL',
    nlMatchedIds: null,
    nlFilterAST: null
};

// DOM Elements: Metrics Ribbon
const valTotalFindings = document.getElementById('val-total-findings');
const valCritHigh = document.getElementById('val-crit-high');
const valCritPct = document.getElementById('val-crit-pct');
const valAnalyzedCount = document.getElementById('val-analyzed-count');
const valAvgConfidence = document.getElementById('val-avg-confidence');
const valPatchesCount = document.getElementById('val-patches-count');
const engineStatusDot = document.getElementById('engine-status-dot');
const engineStatusText = document.getElementById('engine-status-text');

// DOM Elements: Findings Queue
const findingsListEl = document.getElementById('findings-list');
const queueCountText = document.getElementById('queue-count-text');
const filterSearchEl = document.getElementById('filter-search');
const btnClearSearch = document.getElementById('btn-clear-search');
const filterCategoryEl = document.getElementById('filter-category');
const sevFilterBtns = document.querySelectorAll('.sev-filter-btn');
const btnClearQueue = document.getElementById('btn-clear-queue');

// DOM Elements: Inspector Pane
const inspectorEmptyEl = document.getElementById('inspector-empty');
const inspectorContentEl = document.getElementById('inspector-content');

const inspBadgeSev = document.getElementById('insp-badge-sev');
const inspBadgeId = document.getElementById('insp-badge-id');
const inspBadgeCat = document.getElementById('insp-badge-cat');
const inspBadgeCve = document.getElementById('insp-badge-cve');
const inspBadgeCvss = document.getElementById('insp-badge-cvss');
const inspBadgeEpss = document.getElementById('insp-badge-epss');
const inspBadgeKev = document.getElementById('insp-badge-kev');
const inspBadgeSsvc = document.getElementById('insp-badge-ssvc');
const inspStatusTag = document.getElementById('insp-status-tag');
const inspTitle = document.getElementById('insp-title');
const inspAsset = document.getElementById('insp-asset');
const inspEndpoint = document.getElementById('insp-endpoint');
const inspTool = document.getElementById('insp-tool');

const inspSla = document.getElementById('insp-sla');
const inspSsvcVal = document.getElementById('insp-ssvc-val');
const inspCompositeScore = document.getElementById('insp-composite-score');
const inspPrioRationale = document.getElementById('insp-prio-rationale');

const inspExecSummary = document.getElementById('insp-exec-summary');
const inspBizImpact = document.getElementById('insp-biz-impact');
const inspBlastRadius = document.getElementById('insp-blast-radius');
const inspPriority = document.getElementById('insp-priority');
const inspEffort = document.getElementById('insp-effort');
const inspConfidencePill = document.getElementById('insp-confidence-pill');

const inspDevExplanation = document.getElementById('insp-dev-explanation');
const inspRemImmediate = document.getElementById('insp-rem-immediate');
const inspRemPermanent = document.getElementById('insp-rem-permanent');
const inspCodePatch = document.getElementById('insp-code-patch');
const inspRemVerification = document.getElementById('insp-rem-verification');

const inspExplanation = document.getElementById('insp-explanation');
const inspTechImpact = document.getElementById('insp-tech-impact');
const inspEvidenceInterpretation = document.getElementById('insp-evidence-interpretation');
const inspRawEvidence = document.getElementById('insp-raw-evidence');

const inspConfBar = document.getElementById('insp-conf-bar');
const inspConfScoreText = document.getElementById('insp-conf-score-text');
const inspConfRatingText = document.getElementById('insp-conf-rating-text');
const inspConfReasoning = document.getElementById('insp-conf-reasoning');
const inspOwasp = document.getElementById('insp-owasp');
const inspMitre = document.getElementById('insp-mitre');
const inspModel = document.getElementById('insp-model');

// Action Buttons
const btnAnalyzeCurrent = document.getElementById('btn-analyze-current');
const btnAnalyzeText = document.getElementById('btn-analyze-text');
const btnBatchAnalyze = document.getElementById('btn-batch-analyze');
const btnBatchText = document.getElementById('btn-batch-text');
const btnCopyPatch = document.getElementById('btn-copy-patch');
const btnCopyText = document.getElementById('btn-copy-text');
const btnCopyTelemetry = document.getElementById('btn-copy-telemetry');

// Modals
const importModal = document.getElementById('import-modal');
const btnOpenImport = document.getElementById('btn-open-import');
const btnCloseImport = document.getElementById('btn-close-import');
const btnCancelImport = document.getElementById('btn-cancel-import');
const importFindingsForm = document.getElementById('import-findings-form');

const sandboxModal = document.getElementById('sandbox-modal');
const btnOpenSandbox = document.getElementById('btn-open-sandbox');
const btnCloseSandbox = document.getElementById('btn-close-sandbox');
const btnCancelSandbox = document.getElementById('btn-cancel-sandbox');
const customFindingForm = document.getElementById('custom-finding-form');

const exportModal = document.getElementById('export-modal');
const btnExportMenu = document.getElementById('btn-export-menu');
const btnCloseExport = document.getElementById('btn-close-export');

const logsModal = document.getElementById('logs-modal');
const btnOpenLogs = document.getElementById('btn-open-logs');
const btnCloseLogs = document.getElementById('btn-close-logs');
const btnRefreshLogs = document.getElementById('btn-refresh-logs');
const logsContent = document.getElementById('logs-content');

const tosModal = document.getElementById('tos-modal');
const btnOpenTos = document.getElementById('btn-open-tos');
const btnCloseTos = document.getElementById('btn-close-tos');

const privacyModal = document.getElementById('privacy-modal');
const btnOpenPrivacy = document.getElementById('btn-open-privacy');
const btnClosePrivacy = document.getElementById('btn-close-privacy');

// Correlation Elements
const correlationModal = document.getElementById('correlation-modal');
const btnOpenCorrelation = document.getElementById('btn-open-correlation');
const btnCloseCorrelation = document.getElementById('btn-close-correlation');
const btnRunFastCluster = document.getElementById('btn-run-fast-cluster');
const btnRunAiCluster = document.getElementById('btn-run-ai-cluster');
const btnRunAiClusterText = document.getElementById('btn-run-ai-cluster-text');
const corrStatRaw = document.getElementById('corr-stat-raw');
const corrStatClusters = document.getElementById('corr-stat-clusters');
const corrStatReduction = document.getElementById('corr-stat-reduction');
const corrClustersContainer = document.getElementById('corr-clusters-container');

// Inspector Correlation Tab Elements
const inspClusterTypeBadge = document.getElementById('insp-cluster-type-badge');
const inspClusterTitle = document.getElementById('insp-cluster-title');
const inspClusterUnifiedFix = document.getElementById('insp-cluster-unified-fix');
const inspClusterMechanism = document.getElementById('insp-cluster-mechanism');
const inspClusterBlastRadius = document.getElementById('insp-cluster-blast-radius');
const inspClusterMembersList = document.getElementById('insp-cluster-members-list');

let cachedCorrelationReport = null;

// Milestone 2: Attack Paths Elements
const attackPathsModal = document.getElementById('attack-paths-modal');
const btnOpenAttackPaths = document.getElementById('btn-open-attack-paths');
const btnCloseAttackPaths = document.getElementById('btn-close-attack-paths');
const btnRunFastPaths = document.getElementById('btn-run-fast-paths');
const btnRunAiPaths = document.getElementById('btn-run-ai-paths');
const btnRunAiPathsText = document.getElementById('btn-run-ai-paths-text');
const pathsStatTotal = document.getElementById('paths-stat-total');
const pathsStatCritical = document.getElementById('paths-stat-critical');
const pathsStatChokepoints = document.getElementById('paths-stat-chokepoints');
const attackPathsContainer = document.getElementById('attack-paths-container');

// Inspector Attack Paths Tab Elements
const inspPathCountBadge = document.getElementById('insp-path-count-badge');
const inspPathStatusText = document.getElementById('insp-path-status-text');
const inspPathsList = document.getElementById('insp-paths-list');

let cachedAttackPathsReport = null;

// Milestone 3: NL-to-Filter Query Elements
const nlQueryInput = document.getElementById('nl-query-input');
const btnNlQuerySubmit = document.getElementById('btn-nl-query-submit');
const btnNlQueryText = document.getElementById('btn-nl-query-text');
const presetChips = document.querySelectorAll('.preset-chip');
const nlFilterBanner = document.getElementById('nl-filter-banner');
const nlBannerLatency = document.getElementById('nl-banner-latency');
const nlBannerInterpretation = document.getElementById('nl-banner-interpretation');
const nlBannerPills = document.getElementById('nl-banner-pills');
const btnClearNlFilter = document.getElementById('btn-clear-nl-filter');
let nlQuerySeq = 0;

const queryGuideModal = document.getElementById('query-guide-modal');
const btnOpenQueryGuide = document.getElementById('btn-open-query-guide');
const btnCloseQueryGuide = document.getElementById('btn-close-query-guide');
const sampleQueryBtns = document.querySelectorAll('.sample-query-btn');

// Milestone 4: Next-Check Advisory Scanner Elements
const nextChecksModal = document.getElementById('next-checks-modal');
const btnOpenNextChecks = document.getElementById('btn-open-next-checks');
const btnCloseNextChecks = document.getElementById('btn-close-next-checks');
const btnRunBatchNc = document.getElementById('btn-run-batch-nc');
const btnRunBatchNcText = document.getElementById('btn-run-batch-nc-text');
const btnNcFilterAll = document.getElementById('btn-nc-filter-all');
const btnNcFilterSafe = document.getElementById('btn-nc-filter-safe');
const ncStatTotal = document.getElementById('nc-stat-total');
const ncStatSafe = document.getElementById('nc-stat-safe');
const ncStatIntrusive = document.getElementById('nc-stat-intrusive');
const nextChecksContainer = document.getElementById('next-checks-container');

// Inspector Next Checks Tab Elements
const inspNcSafeBadge = document.getElementById('insp-nc-safe-badge');
const inspNcLowBadge = document.getElementById('insp-nc-low-badge');
const inspNcIntrusiveBadge = document.getElementById('insp-nc-intrusive-badge');
const inspNcRationale = document.getElementById('insp-nc-rationale');
const inspNextChecksList = document.getElementById('insp-next-checks-list');

let cachedBatchNextChecksReport = null;
let cachedFindingNextCheckPlans = {};
let currentNextChecksSafeFilter = false;

// Tabs
const tabNavBtns = document.querySelectorAll('.tab-nav-btn');
const tabContentPanels = document.querySelectorAll('.tab-content-panel');

// INITIALIZATION
document.addEventListener('DOMContentLoaded', async () => {
    setupEventListeners();
    setupAuthModalListeners();
    await initAuthenticatedSession();
});

// EMAIL OTP & SESSION AUTHENTICATION UI CONTROLLER
const authModal = document.getElementById('auth-modal');
const btnAuthSession = document.getElementById('btn-auth-session');
const sessionAuthLabel = document.getElementById('session-auth-label');
const btnCloseAuth = document.getElementById('btn-close-auth');
const authProviderNote = document.getElementById('auth-provider-note');
const authStatusBanner = document.getElementById('auth-status-banner');
const authStepEmail = document.getElementById('auth-step-email');
const authEmailInput = document.getElementById('auth-email-input');
const btnRequestOtp = document.getElementById('btn-request-otp');
const authStepOtp = document.getElementById('auth-step-otp');
const authOtpEmailDisplay = document.getElementById('auth-otp-email-display');
const authOtpInput = document.getElementById('auth-otp-input');
const btnVerifyOtp = document.getElementById('btn-verify-otp');
const btnResendOtp = document.getElementById('btn-resend-otp');
const btnChangeEmail = document.getElementById('btn-change-email');
const authStepApiKey = document.getElementById('auth-step-apikey');
const authApiKeyInput = document.getElementById('auth-apikey-input');
const authActiveFooter = document.getElementById('auth-active-footer');
const authActiveMeta = document.getElementById('auth-active-meta');
const btnAuthLogout = document.getElementById('btn-auth-logout');
const authModeSwitchRow = document.getElementById('auth-mode-switch-row');
const btnToggleApiKeyMode = document.getElementById('btn-toggle-apikey-mode');

let authResendTimer = null;
let authPendingResolver = null;
let authApiKeyMode = false;

function showAuthBanner(message, type = '') {
    if (!authStatusBanner) return;
    if (!message) {
        authStatusBanner.style.display = 'none';
        authStatusBanner.textContent = '';
        authStatusBanner.className = 'auth-status-banner';
        return;
    }
    authStatusBanner.style.display = 'block';
    authStatusBanner.textContent = message;
    authStatusBanner.className = `auth-status-banner${type ? ' ' + type : ''}`;
}

function updateSessionAuthPill() {
    if (!btnAuthSession || !sessionAuthLabel) return;
    if (currentAuthSession && currentAuthSession.authenticated) {
        btnAuthSession.classList.add('authenticated');
        sessionAuthLabel.textContent = currentAuthSession.actor
            ? `${currentAuthSession.actor} · Session active`
            : 'Session active';
    } else {
        btnAuthSession.classList.remove('authenticated');
        sessionAuthLabel.textContent = 'Verify session';
    }
}

function resetAuthStepsToEmail() {
    authApiKeyMode = false;
    if (authStepEmail) authStepEmail.style.display = 'flex';
    if (authStepOtp) authStepOtp.style.display = 'none';
    if (authStepApiKey) authStepApiKey.style.display = 'none';
    if (btnToggleApiKeyMode) btnToggleApiKeyMode.textContent = 'Use API token instead';
    if (authOtpInput) authOtpInput.value = '';
}

function startResendCooldown(seconds) {
    if (authResendTimer) clearInterval(authResendTimer);
    if (!btnResendOtp) return;
    let remaining = Math.max(0, Number(seconds) || 0);
    if (remaining <= 0) {
        btnResendOtp.disabled = false;
        btnResendOtp.textContent = 'Resend code';
        return;
    }
    btnResendOtp.disabled = true;
    btnResendOtp.textContent = `Resend in ${remaining}s`;
    authResendTimer = setInterval(() => {
        remaining -= 1;
        if (remaining <= 0) {
            clearInterval(authResendTimer);
            authResendTimer = null;
            btnResendOtp.disabled = false;
            btnResendOtp.textContent = 'Resend code';
        } else {
            btnResendOtp.textContent = `Resend in ${remaining}s`;
        }
    }, 1000);
}

async function refreshAuthSessionStatus() {
    try {
        const resp = await _nativeFetch('/api/auth/session', {
            headers: localStorage.getItem('cybertriage_api_token')
                ? { 'Authorization': `Bearer ${localStorage.getItem('cybertriage_api_token')}` }
                : {},
            credentials: 'same-origin'
        });
        if (resp.ok) {
            currentAuthSession = await resp.json();
        }
    } catch (_) {
        // Preserve previous state on transient failure
    }
    updateSessionAuthPill();
    if (authProviderNote && currentAuthSession) {
        const providerLabel = currentAuthSession.email_provider === 'console'
            ? 'local console fallback (check server logs for OTP)'
            : `${currentAuthSession.email_provider} email delivery`;
        authProviderNote.textContent = `Every session verifies via a fresh single-use 6-digit code (${providerLabel}, ${currentAuthSession.session_ttl_minutes || 30}m TTL).`;
    }
    if (authModeSwitchRow && currentAuthSession) {
        authModeSwitchRow.style.display = currentAuthSession.allow_api_token_fallback ? 'block' : 'none';
    }
    return currentAuthSession;
}

function openAuthModal(prefillMessage = '') {
    if (!authModal) return;
    showAuthBanner(prefillMessage, '');
    const savedEmail = localStorage.getItem('cybertriage_last_email') || '';
    if (authEmailInput && savedEmail && !authEmailInput.value) {
        authEmailInput.value = savedEmail;
    }
    resetAuthStepsToEmail();
    if (authActiveFooter && authActiveMeta) {
        if (currentAuthSession && currentAuthSession.authenticated) {
            authActiveFooter.style.display = 'flex';
            const expText = currentAuthSession.expires_at
                ? ` · expires ${new Date(currentAuthSession.expires_at).toLocaleTimeString()}`
                : '';
            authActiveMeta.textContent = `Signed in: ${currentAuthSession.actor}${expText}`;
        } else {
            authActiveFooter.style.display = 'none';
        }
    }
    openModal(authModal);
    if (authEmailInput) {
        setTimeout(() => authEmailInput.focus(), 40);
    }
}

function closeAuthModalAndResolve(authed) {
    closeModal(authModal);
    if (authPendingResolver) {
        const resolveFn = authPendingResolver;
        authPendingResolver = null;
        pendingAuthPromise = null;
        resolveFn(Boolean(authed));
    }
}

function requestInteractiveAuth() {
    if (pendingAuthPromise) return pendingAuthPromise;
    pendingAuthPromise = new Promise((resolve) => {
        authPendingResolver = resolve;
        openAuthModal('Session authentication required. Request a single-use code to continue.');
    });
    return pendingAuthPromise;
}

async function initAuthenticatedSession() {
    const info = await refreshAuthSessionStatus();
    if (info && info.authenticated) {
        await fetchFindings();
    } else {
        setEngineStatus('idle', 'Verification required');
        if (findingsListEl) {
            findingsListEl.innerHTML = `
                <div style="padding: 18px; color: var(--text-secondary); font-size: 12px; text-align: center; display: flex; flex-direction: column; gap: 10px; align-items: center;">
                    <span>Sign in with an email verification OTP to start this session.</span>
                    <button class="btn btn-primary btn-xs" type="button" onclick="openAuthModal()">Verify Session via Email</button>
                </div>
            `;
        }
        openAuthModal();
    }
}

function setupAuthModalListeners() {
    if (btnAuthSession) {
        btnAuthSession.addEventListener('click', async () => {
            await refreshAuthSessionStatus();
            openAuthModal();
        });
    }
    if (btnCloseAuth) {
        btnCloseAuth.addEventListener('click', () => closeAuthModalAndResolve(false));
    }
    if (btnToggleApiKeyMode) {
        btnToggleApiKeyMode.addEventListener('click', () => {
            authApiKeyMode = !authApiKeyMode;
            showAuthBanner('');
            if (authApiKeyMode) {
                authStepEmail.style.display = 'none';
                authStepOtp.style.display = 'none';
                authStepApiKey.style.display = 'flex';
                btnToggleApiKeyMode.textContent = 'Use Email OTP verification instead';
                if (authApiKeyInput) authApiKeyInput.focus();
            } else {
                resetAuthStepsToEmail();
                if (authEmailInput) authEmailInput.focus();
            }
        });
    }
    if (btnChangeEmail) {
        btnChangeEmail.addEventListener('click', () => {
            showAuthBanner('');
            resetAuthStepsToEmail();
            if (authEmailInput) authEmailInput.focus();
        });
    }

    async function handleOtpRequest(emailVal) {
        const cleanEmail = (emailVal || '').trim();
        if (!cleanEmail) return;
        showAuthBanner('Sending verification code...', '');
        if (btnRequestOtp) btnRequestOtp.disabled = true;
        if (btnResendOtp) btnResendOtp.disabled = true;
        try {
            const resp = await _nativeFetch('/api/auth/request-token', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ email: cleanEmail }),
                credentials: 'same-origin'
            });
            const data = await resp.json().catch(() => ({}));
            if (!resp.ok) {
                showAuthBanner(data.detail || 'Could not send verification code.', 'error');
                return;
            }
            localStorage.setItem('cybertriage_last_email', cleanEmail);
            authStepEmail.style.display = 'none';
            authStepApiKey.style.display = 'none';
            authStepOtp.style.display = 'flex';
            if (authOtpEmailDisplay) authOtpEmailDisplay.textContent = cleanEmail;
            if (data.provider === 'console') {
                if (data.fallback_used) {
                    showAuthBanner(
                        `Email delivery failed (${data.detail || 'provider unavailable'}). Check SMTP/API credentials in .env or read the code in logs/server.log.`,
                        'error'
                    );
                } else {
                    showAuthBanner(
                        'No SMTP / Resend / SendGrid keys configured in .env — no email sent. Configure .env or read the 6-digit code in server terminal / logs/server.log.',
                        ''
                    );
                }
            } else {
                showAuthBanner(`A new 6-digit code was sent via ${data.provider}. Check your inbox.`, 'success');
            }
            startResendCooldown(data.cooldown_seconds || 30);
            if (authOtpInput) {
                authOtpInput.value = '';
                authOtpInput.focus();
            }
        } catch (err) {
            showAuthBanner('Network error while requesting verification code.', 'error');
        } finally {
            if (btnRequestOtp) btnRequestOtp.disabled = false;
        }
    }

    if (authStepEmail) {
        authStepEmail.addEventListener('submit', async (e) => {
            e.preventDefault();
            await handleOtpRequest(authEmailInput.value);
        });
    }
    if (btnResendOtp) {
        btnResendOtp.addEventListener('click', async () => {
            await handleOtpRequest(authEmailInput.value);
        });
    }
    if (authStepOtp) {
        authStepOtp.addEventListener('submit', async (e) => {
            e.preventDefault();
            const cleanEmail = (authEmailInput.value || '').trim();
            const cleanCode = (authOtpInput.value || '').trim();
            if (!cleanCode) return;
            if (btnVerifyOtp) btnVerifyOtp.disabled = true;
            showAuthBanner('Verifying code...', '');
            try {
                const resp = await _nativeFetch('/api/auth/verify-token', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email: cleanEmail, code: cleanCode }),
                    credentials: 'same-origin'
                });
                const data = await resp.json().catch(() => ({}));
                if (!resp.ok) {
                    showAuthBanner(data.detail || 'Invalid or expired verification code.', 'error');
                    return;
                }
                localStorage.removeItem('cybertriage_api_token');
                await refreshAuthSessionStatus();
                setEngineStatus('idle', 'Pipeline ready');
                const shouldReloadFindings = !pendingAuthPromise;
                closeAuthModalAndResolve(true);
                if (shouldReloadFindings) {
                    await fetchFindings();
                }
            } catch (err) {
                showAuthBanner('Verification request failed.', 'error');
            } finally {
                if (btnVerifyOtp) btnVerifyOtp.disabled = false;
            }
        });
    }
    if (authStepApiKey) {
        authStepApiKey.addEventListener('submit', async (e) => {
            e.preventDefault();
            const tokenVal = (authApiKeyInput.value || '').trim();
            if (!tokenVal) return;
            localStorage.setItem('cybertriage_api_token', tokenVal);
            const info = await refreshAuthSessionStatus();
            if (info && info.authenticated) {
                if (authApiKeyInput) authApiKeyInput.value = '';
                setEngineStatus('idle', 'Pipeline ready');
                const shouldReloadFindings = !pendingAuthPromise;
                closeAuthModalAndResolve(true);
                if (shouldReloadFindings) {
                    await fetchFindings();
                }
            } else {
                localStorage.removeItem('cybertriage_api_token');
                showAuthBanner('Invalid API token.', 'error');
            }
        });
    }
    if (btnAuthLogout) {
        btnAuthLogout.addEventListener('click', async () => {
            localStorage.removeItem('cybertriage_api_token');
            await _nativeFetch('/api/auth/logout', { method: 'POST', credentials: 'same-origin' });
            allFindings = [];
            selectedFindingId = null;
            await refreshAuthSessionStatus();
            setEngineStatus('idle', 'Signed out');
            if (inspectorContentEl) inspectorContentEl.style.display = 'none';
            if (inspectorEmptyEl) inspectorEmptyEl.style.display = 'flex';
            if (findingsListEl) {
                findingsListEl.innerHTML = `
                    <div style="padding: 18px; color: var(--text-secondary); font-size: 12px; text-align: center; display: flex; flex-direction: column; gap: 10px; align-items: center;">
                        <span>Signed out. Request a new email OTP to begin a new session.</span>
                        <button class="btn btn-primary btn-xs" type="button" onclick="openAuthModal()">Verify Session via Email</button>
                    </div>
                `;
            }
            openAuthModal('Signed out. Enter your email to receive a new verification code.');
        });
    }
}

function setupEventListeners() {
    // Search input
    filterSearchEl.addEventListener('input', (e) => {
        currentFilters.search = e.target.value.toLowerCase().trim();
        btnClearSearch.style.display = currentFilters.search ? 'block' : 'none';
        renderFindingsList();
    });

    btnClearSearch.addEventListener('click', () => {
        filterSearchEl.value = '';
        currentFilters.search = '';
        btnClearSearch.style.display = 'none';
        filterSearchEl.focus();
        renderFindingsList();
    });

    // Keyboard shortcut '/' to search
    document.addEventListener('keydown', (e) => {
        if (e.key === '/' && document.activeElement !== filterSearchEl && !['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement.tagName)) {
            e.preventDefault();
            filterSearchEl.focus();
            filterSearchEl.select();
        } else if (e.key === 'Escape') {
            closeAllModals();
        }
    });

    // Category filter
    filterCategoryEl.addEventListener('change', (e) => {
        currentFilters.category = e.target.value;
        renderFindingsList();
    });

    // Severity pills
    sevFilterBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            sevFilterBtns.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            currentFilters.severity = btn.dataset.sev;
            renderFindingsList();
        });
    });

    // Clear Queue
    btnClearQueue.addEventListener('click', async () => {
        if (allFindings.length === 0) return;
        if (!confirm('Clear all findings from the active queue?')) return;
        try {
            await fetch('/api/findings', { method: 'DELETE' });
            allFindings = [];
            selectedFindingId = null;
            cachedCorrelationReport = null;
            cachedAttackPathsReport = null;
            cachedFindingNextCheckPlans = {};
            updateMetrics();
            renderFindingsList();
            inspectorContentEl.style.display = 'none';
            inspectorEmptyEl.style.display = 'flex';
        } catch (err) {
            console.error(err);
            alert('Failed to clear findings.');
        }
    });



    // Tab Switching
    tabNavBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            tabNavBtns.forEach(b => {
                b.classList.remove('active');
                b.setAttribute('aria-selected', 'false');
            });
            tabContentPanels.forEach(p => p.classList.remove('active'));

            btn.classList.add('active');
            btn.setAttribute('aria-selected', 'true');
            const targetPane = document.getElementById(btn.dataset.tab);
            if (targetPane) targetPane.classList.add('active');
        });
    });

    // Analyze Single Finding
    btnAnalyzeCurrent.addEventListener('click', async () => {
        if (!selectedFindingId) return;
        setEngineStatus('busy', `Analyzing ${selectedFindingId}...`);
        btnAnalyzeCurrent.disabled = true;
        btnAnalyzeText.textContent = 'Analyzing...';

        try {
            const resp = await fetch(`/api/analyze/${selectedFindingId}`, { method: 'POST' });
            if (!resp.ok) throw new Error('Analysis pipeline execution failed');
            const enriched = await resp.json();

            // Update in local state
            const idx = allFindings.findIndex(f => f.finding.id === selectedFindingId);
            if (idx !== -1) allFindings[idx] = enriched;

            updateMetrics();
            renderFindingsList();
            renderInspector(enriched);
            setEngineStatus('idle', 'Pipeline: Ready');
        } catch (err) {
            console.error(err);
            setEngineStatus('error', 'Analysis Error');
            alert(`Analysis execution failed for ${selectedFindingId}. Check server logs.`);
        } finally {
            btnAnalyzeCurrent.disabled = false;
            btnAnalyzeText.textContent = 'Re-Analyze Finding';
        }
    });

    // Batch Analyze All
    btnBatchAnalyze.addEventListener('click', async () => {
        if (btnBatchAnalyze.disabled || allFindings.length === 0) return;
        btnBatchAnalyze.disabled = true;
        btnBatchText.textContent = 'Processing Batch...';
        setEngineStatus('busy', 'Running batch analysis...');

        try {
            const resp = await fetch('/api/analyze-all', { method: 'POST' });
            if (!resp.ok) throw new Error('Batch analysis failed');
            const report = await resp.json();
            allFindings = report.findings;

            updateMetrics();
            renderFindingsList();

            if (selectedFindingId) {
                const updated = allFindings.find(f => f.finding.id === selectedFindingId);
                if (updated) renderInspector(updated);
            }
            setEngineStatus('idle', 'Batch Complete (100% Analyzed)');
        } catch (err) {
            console.error(err);
            setEngineStatus('error', 'Batch Execution Failed');
            alert('Batch analysis request failed.');
        } finally {
            btnBatchAnalyze.disabled = false;
            btnBatchText.textContent = 'Batch Triage All';
        }
    });

    // Copy Patch
    btnCopyPatch.addEventListener('click', () => {
        const text = inspCodePatch.textContent;
        navigator.clipboard.writeText(text).then(() => {
            btnCopyText.textContent = 'Copied';
            setTimeout(() => { btnCopyText.textContent = 'Copy Patch'; }, 2000);
        });
    });

    // Copy Telemetry
    btnCopyTelemetry.addEventListener('click', () => {
        const text = inspRawEvidence.textContent;
        navigator.clipboard.writeText(text).then(() => {
            btnCopyTelemetry.textContent = 'Copied JSON';
            setTimeout(() => { btnCopyTelemetry.textContent = 'Copy JSON'; }, 2000);
        });
    });

    // Import Findings JSON Form
    importFindingsForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const submitBtn = document.getElementById('btn-submit-import');
        submitBtn.disabled = true;
        submitBtn.textContent = 'Ingesting...';

        const rawJson = document.getElementById('import-json-text').value.trim();
        let parsedList = [];
        try {
            const parsed = JSON.parse(rawJson);
            parsedList = Array.isArray(parsed) ? parsed : [parsed];
        } catch (err) {
            alert('Invalid JSON: ' + err.message);
            submitBtn.disabled = false;
            submitBtn.textContent = 'Ingest Findings';
            return;
        }

        try {
            const resp = await fetch('/api/findings/import', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(parsedList)
            });
            if (!resp.ok) throw new Error('Failed to import findings');
            const data = await resp.json();
            
            cachedCorrelationReport = null;
            cachedAttackPathsReport = null;
            cachedFindingNextCheckPlans = {};
            importModal.style.display = 'none';
            importFindingsForm.reset();
            await fetchFindings();
        } catch (err) {
            console.error(err);
            alert('Import failed: ' + err.message);
        } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = 'Ingest Findings';
        }
    });

    // Custom Finding Form
    customFindingForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const submitBtn = document.getElementById('btn-submit-sandbox');
        submitBtn.disabled = true;
        submitBtn.textContent = 'Processing...';

        let parsedEvidence = {};
        const rawText = document.getElementById('cust-evidence').value.trim();
        try {
            parsedEvidence = JSON.parse(rawText);
        } catch (_) {
            parsedEvidence = { raw_payload: rawText };
        }

        const payload = {
            title: document.getElementById('cust-title').value.trim(),
            category: document.getElementById('cust-category').value.trim(),
            severity: document.getElementById('cust-severity').value,
            asset: document.getElementById('cust-asset').value.trim(),
            endpoint: document.getElementById('cust-endpoint').value.trim() || null,
            cve_id: document.getElementById('cust-cve').value.trim() || null,
            evidence: parsedEvidence
        };

        try {
            const resp = await fetch('/api/analyze-custom', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            if (!resp.ok) throw new Error('Custom finding submission failed');
            const enriched = await resp.json();

            allFindings.unshift(enriched);
            selectedFindingId = enriched.finding.id;
            cachedCorrelationReport = null;
            cachedAttackPathsReport = null;
            cachedFindingNextCheckPlans = {};

            sandboxModal.style.display = 'none';
            customFindingForm.reset();

            updateMetrics();
            renderFindingsList();
            renderInspector(enriched);
        } catch (err) {
            console.error(err);
            alert('Custom finding analysis failed. Check server logs.');
        } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = 'Run Triage';
        }
    });

    // Modal Triggers
    btnOpenImport.addEventListener('click', () => openModal(importModal));
    btnCloseImport.addEventListener('click', () => closeModal(importModal));
    btnCancelImport.addEventListener('click', () => closeModal(importModal));

    btnOpenSandbox.addEventListener('click', () => openModal(sandboxModal));
    btnCloseSandbox.addEventListener('click', () => closeModal(sandboxModal));
    btnCancelSandbox.addEventListener('click', () => closeModal(sandboxModal));

    btnExportMenu.addEventListener('click', () => openModal(exportModal));
    btnCloseExport.addEventListener('click', () => closeModal(exportModal));

    btnOpenLogs.addEventListener('click', () => {
        openModal(logsModal);
        fetchLogs();
    });
    btnCloseLogs.addEventListener('click', () => closeModal(logsModal));
    btnRefreshLogs.addEventListener('click', fetchLogs);

    btnOpenTos.addEventListener('click', () => openModal(tosModal));
    btnCloseTos.addEventListener('click', () => closeModal(tosModal));

    btnOpenPrivacy.addEventListener('click', () => openModal(privacyModal));
    btnClosePrivacy.addEventListener('click', () => closeModal(privacyModal));

    // Correlation Modal Events
    if (btnOpenCorrelation) {
        btnOpenCorrelation.addEventListener('click', () => {
            openModal(correlationModal);
            if (!cachedCorrelationReport) {
                runCorrelation(false);
            } else {
                renderCorrelationModal(cachedCorrelationReport);
            }
        });
    }
    if (btnCloseCorrelation) {
        btnCloseCorrelation.addEventListener('click', () => closeModal(correlationModal));
    }
    if (btnRunFastCluster) {
        btnRunFastCluster.addEventListener('click', () => runCorrelation(false));
    }
    if (btnRunAiCluster) {
        btnRunAiCluster.addEventListener('click', () => runCorrelation(true));
    }

    // Milestone 2: Attack Paths Modal Events
    if (btnOpenAttackPaths) {
        btnOpenAttackPaths.addEventListener('click', () => {
            openModal(attackPathsModal);
            if (!cachedAttackPathsReport) {
                runAttackPaths(false);
            } else {
                renderAttackPathsModal(cachedAttackPathsReport);
            }
        });
    }
    if (btnCloseAttackPaths) {
        btnCloseAttackPaths.addEventListener('click', () => closeModal(attackPathsModal));
    }
    if (btnRunFastPaths) {
        btnRunFastPaths.addEventListener('click', () => runAttackPaths(false));
    }
    if (btnRunAiPaths) {
        btnRunAiPaths.addEventListener('click', () => runAttackPaths(true));
    }

    // Milestone 4: Next-Check Verification Modal Events
    if (btnOpenNextChecks) {
        btnOpenNextChecks.addEventListener('click', () => {
            openModal(nextChecksModal);
            fetchBatchNextChecks(currentNextChecksSafeFilter);
        });
    }
    if (btnCloseNextChecks) {
        btnCloseNextChecks.addEventListener('click', () => closeModal(nextChecksModal));
    }
    if (btnRunBatchNc) {
        btnRunBatchNc.addEventListener('click', () => fetchBatchNextChecks(currentNextChecksSafeFilter));
    }
    if (btnNcFilterAll) {
        btnNcFilterAll.addEventListener('click', () => {
            currentNextChecksSafeFilter = false;
            fetchBatchNextChecks(false);
        });
    }
    if (btnNcFilterSafe) {
        btnNcFilterSafe.addEventListener('click', () => {
            currentNextChecksSafeFilter = true;
            fetchBatchNextChecks(true);
        });
    }

    // Milestone 3: NL-to-Filter Query Events
    if (nlQueryInput) {
        nlQueryInput.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') {
                e.preventDefault();
                executeNLQuery(nlQueryInput.value);
            }
        });
    }

    if (btnNlQuerySubmit) {
        btnNlQuerySubmit.addEventListener('click', () => {
            if (nlQueryInput) executeNLQuery(nlQueryInput.value);
        });
    }

    presetChips.forEach(chip => {
        chip.addEventListener('click', () => {
            const query = chip.dataset.query;
            if (nlQueryInput) nlQueryInput.value = query;
            executeNLQuery(query);
        });
    });

    if (btnClearNlFilter) {
        btnClearNlFilter.addEventListener('click', () => {
            clearNLQueryFilter();
        });
    }

    // NL Query Guide Modal Events
    if (btnOpenQueryGuide) {
        btnOpenQueryGuide.addEventListener('click', () => openModal(queryGuideModal));
    }
    if (btnCloseQueryGuide) {
        btnCloseQueryGuide.addEventListener('click', () => closeModal(queryGuideModal));
    }

    sampleQueryBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            const query = btn.dataset.query;
            closeModal(queryGuideModal);
            if (nlQueryInput) nlQueryInput.value = query;
            executeNLQuery(query);
        });
    });

    // Close on backdrop click
    [importModal, sandboxModal, exportModal, logsModal, tosModal, privacyModal, correlationModal, attackPathsModal, queryGuideModal].forEach(modal => {
        if (modal) {
            modal.addEventListener('click', (e) => {
                if (e.target === modal) closeModal(modal);
            });
        }
    });
}

function openModal(modal) {
    if (modal) modal.style.display = 'flex';
}

function closeModal(modal) {
    if (modal) modal.style.display = 'none';
}

function closeAllModals() {
    [importModal, sandboxModal, exportModal, logsModal, tosModal, privacyModal, correlationModal, attackPathsModal, queryGuideModal, nextChecksModal, authModal].forEach(m => {
        if (m) m.style.display = 'none';
    });
    if (authPendingResolver) {
        const resolveFn = authPendingResolver;
        authPendingResolver = null;
        pendingAuthPromise = null;
        resolveFn(false);
    }
}

function setEngineStatus(state, message) {
    engineStatusDot.className = `status-dot ${state}`;
    engineStatusText.textContent = message;
}

// FETCH FINDINGS
async function fetchFindings() {
    try {
        const resp = await fetch('/api/findings');
        if (resp.status === 401) {
            findingsListEl.innerHTML = `
                <div style="padding: 18px; color: var(--text-secondary); font-size: 12px; text-align: center; display: flex; flex-direction: column; gap: 10px; align-items: center;">
                    <span>Session verification required.</span>
                    <button class="btn btn-primary btn-xs" type="button" onclick="openAuthModal()">Verify Session via Email</button>
                </div>
            `;
            setEngineStatus('idle', 'Verification required');
            return;
        }
        if (!resp.ok) throw new Error('Failed to fetch findings');
        const rawList = await resp.json();
        // Strict deduplication by ID
        const seenMap = new Map();
        rawList.forEach(item => {
            if (item && item.finding && item.finding.id) {
                seenMap.set(item.finding.id, item);
            }
        });
        allFindings = Array.from(seenMap.values());

        updateMetrics();
        renderFindingsList();

        if (allFindings.length > 0) {
            if (!selectedFindingId || !allFindings.some(f => f.finding.id === selectedFindingId)) {
                selectFinding(allFindings[0].finding.id);
            }
        } else {
            selectedFindingId = null;
            inspectorContentEl.style.display = 'none';
            inspectorEmptyEl.style.display = 'flex';
        }
    } catch (err) {
        console.error(err);
        findingsListEl.innerHTML = `
            <div style="padding: 16px; color: var(--sev-critical-text); font-size: 11px; text-align: center;">
                Unable to load findings. Ensure FastAPI server is listening on port 8000.
            </div>
        `;
        setEngineStatus('error', 'Server Unreachable');
    }
}

// FETCH LOGS
async function fetchLogs() {
    logsContent.textContent = 'Fetching latest server logs...';
    try {
        const resp = await fetch('/api/logs?limit=150');
        if (!resp.ok) throw new Error('Failed to retrieve logs');
        const data = await resp.json();
        if (data.logs && data.logs.length > 0) {
            logsContent.textContent = data.logs.join('\n');
            logsContent.scrollTop = logsContent.scrollHeight;
        } else {
            logsContent.textContent = 'No server log entries recorded yet.';
        }
    } catch (err) {
        logsContent.textContent = 'Failed to load logs: ' + err.message;
    }
}

// UPDATE METRICS RIBBON
function updateMetrics() {
    const total = allFindings.length;
    const critHigh = allFindings.filter(f => ['CRITICAL', 'HIGH'].includes(f.finding.severity.toUpperCase())).length;
    const analyzed = allFindings.filter(f => f.analysis !== null).length;
    const patches = allFindings.filter(f => f.analysis && f.analysis.recommended_remediation && f.analysis.recommended_remediation.code_sample_patch).length;

    let confSum = 0;
    let confCount = 0;
    allFindings.forEach(f => {
        if (f.analysis && f.analysis.confidence_score !== undefined) {
            confSum += f.analysis.confidence_score;
            confCount++;
        }
    });

    const avgConf = confCount > 0 ? (confSum / confCount * 100).toFixed(1) : '--';
    const critPct = total > 0 ? Math.round((critHigh / total) * 100) : 0;

    valTotalFindings.textContent = total;
    valCritHigh.textContent = critHigh;
    valCritPct.textContent = `${critPct}% of total`;
    valAnalyzedCount.textContent = `${analyzed} / ${total}`;
    valAvgConfidence.textContent = avgConf !== '--' ? `${avgConf}%` : '--%';
    valPatchesCount.textContent = patches;
}

// RENDER FINDINGS LIST
function renderFindingsList() {
    if (allFindings.length === 0) {
        queueCountText.textContent = 'Queue is empty (0 findings)';
        findingsListEl.innerHTML = `
            <div style="padding: 24px 16px; color: var(--text-muted); font-size: 11.5px; text-align: center; display: flex; flex-direction: column; gap: 8px; align-items: center;">
                <p>No active security findings in queue.</p>
                <div style="display: flex; gap: 6px;">
                    <button class="btn btn-secondary btn-xs" onclick="document.getElementById('btn-open-import').click()">Import JSON</button>
                    <button class="btn btn-secondary btn-xs" onclick="document.getElementById('btn-open-sandbox').click()">Custom Finding</button>
                </div>
            </div>
        `;
        return;
    }

    const filtered = allFindings.filter(item => {
        const f = item.finding;
        const sevMatch = currentFilters.severity === 'ALL' || f.severity.toUpperCase() === currentFilters.severity;
        const catMatch = currentFilters.category === 'ALL' || f.category.toLowerCase().includes(currentFilters.category.toLowerCase());

        const q = currentFilters.search;
        const searchMatch = !q ||
            f.id.toLowerCase().includes(q) ||
            f.title.toLowerCase().includes(q) ||
            f.asset.toLowerCase().includes(q) ||
            (f.cve_id && f.cve_id.toLowerCase().includes(q)) ||
            (f.endpoint && f.endpoint.toLowerCase().includes(q));

        const nlMatch = currentFilters.nlMatchedIds === null || currentFilters.nlMatchedIds.includes(f.id);

        return sevMatch && catMatch && searchMatch && nlMatch;
    });

    if (currentFilters.nlMatchedIds !== null && Array.isArray(currentFilters.nlMatchedIds)) {
        filtered.sort((a, b) => {
            const idxA = currentFilters.nlMatchedIds.indexOf(a.finding.id);
            const idxB = currentFilters.nlMatchedIds.indexOf(b.finding.id);
            return (idxA >= 0 ? idxA : 999999) - (idxB >= 0 ? idxB : 999999);
        });
    }

    if (currentFilters.nlMatchedIds !== null) {
        queueCountText.textContent = `Showing ${filtered.length} findings (NL filtered: ${currentFilters.nlMatchedIds.length} matched)`;
    } else {
        queueCountText.textContent = `Showing ${filtered.length} of ${allFindings.length} findings`;
    }

    if (filtered.length === 0) {
        const emptyMsg = allFindings.length === 0
            ? 'No findings loaded. Use Actions &rarr; Import JSON or Custom finding to start.'
            : 'No findings match the applied filter criteria.';
        findingsListEl.innerHTML = `
            <div style="padding: 24px 16px; color: var(--text-muted); font-size: 11.5px; text-align: center;">
                ${emptyMsg}
            </div>
        `;
        return;
    }

    // Deduplicate to guarantee clean rendering
    const seenIds = new Set();
    const uniqueFiltered = [];
    filtered.forEach(item => {
        if (!item || !item.finding || !item.finding.id) return;
        if (!seenIds.has(item.finding.id)) {
            seenIds.add(item.finding.id);
            uniqueFiltered.push(item);
        }
    });

    findingsListEl.innerHTML = '';
    uniqueFiltered.forEach(item => {
        const f = item.finding;
        const a = item.analysis;
        const sevLower = f.severity.toLowerCase();

        const card = document.createElement('div');
        card.className = `finding-card ${f.id === selectedFindingId ? 'active' : ''}`;
        card.id = `card-${f.id}`;
        card.onclick = () => selectFinding(f.id);

        const statusTag = a
            ? `<span class="status-indicator-tag status-analyzed">Triage Complete (${Math.round(a.confidence_score * 100)}%)</span>`
            : `<span class="status-indicator-tag status-pending">Pending AI</span>`;

        let miniIntelBadges = '';
        if (item.threat_intel && item.threat_intel.cisa_kev_listed) {
            miniIntelBadges += `<span class="badge badge-kev">KEV</span>`;
        }
        if (item.threat_intel && item.threat_intel.epss_score !== null && item.threat_intel.epss_score !== undefined) {
            miniIntelBadges += `<span class="badge badge-epss">${(item.threat_intel.epss_score * 100).toFixed(0)}% EPSS</span>`;
        }

        card.innerHTML = `
            <div class="card-top-row">
                <div style="display: flex; align-items: center; gap: 5px;">
                    <span class="badge badge-${sevLower}">${escapeHtml(f.severity)}</span>
                    <span class="card-id-tag">${escapeHtml(f.id)}</span>
                    ${miniIntelBadges}
                </div>
                ${statusTag}
            </div>
            <div class="card-title">${escapeHtml(f.title)}</div>
            <div class="card-footer-meta">
                <div class="card-asset">
                    <span class="icon"><svg viewBox="0 0 24 24"><rect x="2" y="2" width="20" height="8" rx="2" ry="2"></rect><rect x="2" y="14" width="20" height="8" rx="2" ry="2"></rect><line x1="6" y1="6" x2="6.01" y2="6"></line><line x1="6" y1="18" x2="6.01" y2="18"></line></svg></span>
                    <span>${escapeHtml(f.asset)}</span>
                </div>
                <span>${escapeHtml(f.category)}</span>
            </div>
        `;

        findingsListEl.appendChild(card);
    });
}

// SELECT FINDING
function selectFinding(id) {
    selectedFindingId = id;

    // Highlight active card
    document.querySelectorAll('.finding-card').forEach(c => c.classList.remove('active'));
    const activeCard = document.getElementById(`card-${id}`);
    if (activeCard) activeCard.classList.add('active');

    const item = allFindings.find(f => f.finding.id === id);
    if (!item) return;

    renderInspector(item);
}

// RENDER INSPECTOR DETAILS
function renderInspector(item) {
    inspectorEmptyEl.style.display = 'none';
    inspectorContentEl.style.display = 'flex';

    const f = item.finding;
    const a = item.analysis;
    const sevLower = f.severity.toLowerCase();

    // Header Badges
    inspBadgeSev.className = `badge badge-${sevLower}`;
    inspBadgeSev.textContent = f.severity;
    inspBadgeId.textContent = f.id;
    inspBadgeCat.textContent = f.category;

    if (f.cve_id) {
        inspBadgeCve.style.display = 'inline-flex';
        inspBadgeCve.textContent = f.cve_id;
    } else {
        inspBadgeCve.style.display = 'none';
    }

    if (f.cvss_score) {
        inspBadgeCvss.style.display = 'inline-flex';
        inspBadgeCvss.textContent = `CVSS ${f.cvss_score}`;
    } else {
        inspBadgeCvss.style.display = 'none';
    }

    // Threat Intel (EPSS & CISA KEV & SSVC)
    const intel = item.threat_intel;
    const prio = item.prioritization;

    const epssVal = (intel && intel.epss_score !== null && intel.epss_score !== undefined) 
        ? intel.epss_score 
        : (a && a.epss_score !== null && a.epss_score !== undefined ? a.epss_score : null);

    const bEpss = document.getElementById('insp-badge-epss');
    if (bEpss) {
        if (epssVal !== null && epssVal !== undefined) {
            bEpss.style.display = 'inline-flex';
            bEpss.textContent = `EPSS ${(epssVal * 100).toFixed(1)}%`;
        } else {
            bEpss.style.display = 'none';
        }
    }

    const isKev = (intel && intel.cisa_kev_listed) || (a && a.cisa_kev_listed);
    const bKev = document.getElementById('insp-badge-kev');
    if (bKev) {
        if (isKev) {
            bKev.style.display = 'inline-flex';
            bKev.textContent = 'CISA KEV Listed';
        } else {
            bKev.style.display = 'none';
        }
    }

    const ssvcVal = (prio && prio.ssvc_decision) || (a && a.ssvc_decision);
    const bSsvc = document.getElementById('insp-badge-ssvc');
    if (bSsvc) {
        if (ssvcVal) {
            bSsvc.style.display = 'inline-flex';
            bSsvc.textContent = `SSVC: ${ssvcVal}`;
        } else {
            bSsvc.style.display = 'none';
        }
    }

    // Operational Triage & Risk Matrix Metrics
    const slaVal = (prio && prio.remediation_sla_hours) || (a && a.remediation_sla_hours);
    const elSla = document.getElementById('insp-sla');
    if (elSla) {
        elSla.textContent = slaVal ? `${slaVal}h SLA` : 'Pending';
    }

    const elSsvc = document.getElementById('insp-ssvc-val');
    if (elSsvc) {
        elSsvc.textContent = ssvcVal || 'Pending';
    }

    const compScore = (prio && prio.composite_risk_score !== undefined && prio.composite_risk_score !== null) 
        ? prio.composite_risk_score 
        : (a && a.composite_risk_score !== undefined && a.composite_risk_score !== null ? a.composite_risk_score : null);
    const elComp = document.getElementById('insp-composite-score');
    if (elComp) {
        elComp.textContent = compScore !== null ? `${Math.round(compScore)}/100` : 'Pending';
    }

    const rationale = (prio && prio.decision_rationale) || (a && a.prioritization_rationale);
    const elRationale = document.getElementById('insp-prio-rationale');
    if (elRationale) {
        elRationale.textContent = rationale || 'Deterministic SSVC & live EPSS/KEV evaluation.';
    }

    if (a) {
        inspStatusTag.className = 'status-indicator-tag status-analyzed';
        inspStatusTag.textContent = 'Analysis Complete';
        btnAnalyzeText.textContent = 'Re-Analyze Finding';
    } else {
        inspStatusTag.className = 'status-indicator-tag status-pending';
        inspStatusTag.textContent = 'Analysis Pending';
        btnAnalyzeText.textContent = 'Run AI Analysis';
    }

    inspTitle.textContent = f.title;
    inspAsset.textContent = f.asset;
    inspEndpoint.textContent = f.endpoint || f.component || 'N/A';
    inspTool.textContent = f.discovery_tool || 'Automated Telemetry';

    // Raw Telemetry JSON
    inspRawEvidence.textContent = JSON.stringify(f.evidence, null, 2);

    if (a) {
        // 1. Executive View
        let execSummaryText = formatText(a.executive_summary);
        if (execSummaryText.startsWith('Security analysis generated:')) {
            execSummaryText = execSummaryText.replace(/^Security analysis generated:\s*/, '');
        }
        if (execSummaryText.startsWith('java') || execSummaryText.startsWith('public ') || execSummaryText.startsWith('class ') || execSummaryText.startsWith('def ')) {
            if (!a.recommended_remediation || !a.recommended_remediation.code_sample_patch) {
                inspCodePatch.textContent = execSummaryText;
            }
            execSummaryText = `Executive Triage: High-impact vulnerability identified on ${f.asset} (${f.endpoint || f.component || 'Target endpoint'}). Immediate tenant isolation and authorization controls must be enforced to prevent customer data exposure and comply with regulatory security baselines.`;
        }
        inspExecSummary.textContent = execSummaryText;
        inspBizImpact.textContent = formatText(a.impact.business_impact);
        inspBlastRadius.textContent = formatText(a.impact.blast_radius);
        inspPriority.textContent = a.suggested_priority;
        inspEffort.textContent = a.remediation_effort;
        inspConfidencePill.textContent = `${Math.round(a.confidence_score * 100)}% (${a.confidence_rating})`;

        // 2. Developer View
        inspDevExplanation.textContent = formatText(a.developer_oriented_explanation);
        inspRemImmediate.textContent = formatText(a.recommended_remediation.immediate_mitigation);
        inspRemPermanent.textContent = formatText(a.recommended_remediation.permanent_fix);
        inspCodePatch.textContent = formatText(a.recommended_remediation.code_sample_patch) || '# No code patch specified for this finding';
        inspRemVerification.textContent = formatText(a.recommended_remediation.verification_steps);

        // 3. Technical View
        inspExplanation.textContent = formatText(a.explanation);
        inspTechImpact.textContent = formatText(a.impact.technical_impact);
        inspEvidenceInterpretation.textContent = formatText(a.evidence_interpretation);

        // 5. Confidence & Taxonomy
        const pct = Math.round(a.confidence_score * 100);
        inspConfBar.style.width = `${pct}%`;
        inspConfScoreText.textContent = `${pct}% Confidence Score`;
        inspConfRatingText.textContent = `Rating: ${a.confidence_rating}`;
        inspConfReasoning.textContent = formatText(a.confidence_reasoning);
        inspOwasp.textContent = a.owasp_category || 'N/A';
        inspModel.textContent = a.model_used || 'ai-cyber-analyzer-v1';

        inspMitre.innerHTML = '';
        if (a.mitre_tactics_techniques && a.mitre_tactics_techniques.length > 0) {
            a.mitre_tactics_techniques.forEach(t => {
                const tag = document.createElement('span');
                tag.className = 'taxonomy-pill';
                tag.textContent = t;
                inspMitre.appendChild(tag);
            });
        } else {
            inspMitre.innerHTML = '<span class="taxonomy-pill">N/A</span>';
        }
    } else {
        // Reset to pending
        inspExecSummary.textContent = 'Analysis narrative has not been run for this finding. Click "Run AI Analysis" above to execute deep triage.';
        inspBizImpact.textContent = 'Pending AI evaluation...';
        inspBlastRadius.textContent = 'Pending AI evaluation...';
        inspPriority.textContent = (prio && prio.priority_tier) ? prio.priority_tier : 'Pending';
        inspEffort.textContent = 'Calculated upon AI triage';
        inspConfidencePill.textContent = (prio && prio.ssvc_decision) ? `Threat Intel: ${prio.ssvc_decision}` : 'Pending';

        inspDevExplanation.textContent = 'Pending analysis...';
        inspRemImmediate.textContent = 'Pending analysis...';
        inspRemPermanent.textContent = 'Pending analysis...';
        inspCodePatch.textContent = '# Click "Run AI Analysis" to generate actionable code patch';
        inspRemVerification.textContent = 'Pending analysis...';

        inspExplanation.textContent = 'Pending analysis...';
        inspTechImpact.textContent = 'Pending analysis...';
        inspEvidenceInterpretation.textContent = 'Pending analysis...';

        inspConfBar.style.width = '0%';
        inspConfScoreText.textContent = '0% Confidence Score';
        inspConfRatingText.textContent = 'Rating: PENDING';
        inspConfReasoning.textContent = 'Pending analysis...';
        inspOwasp.textContent = 'Pending';
        inspMitre.innerHTML = '<span class="taxonomy-pill">Pending</span>';
        inspModel.textContent = 'ai-cyber-analyzer-v1';
    }

    // Populate Milestone 1 Correlation tab
    updateFindingClusterTab(f.id);

    // Populate Milestone 2 Attack Path tab
    updateFindingAttackPathTab(f.id);

    // Populate Milestone 4 Next-Checks tab
    updateFindingNextChecksTab(f.id);
}

function formatText(str) {
    if (!str) return '';
    let s = String(str).trim();
    // Decode literal string escape sequences if present
    if (s.includes('\\n')) s = s.replace(/\\n/g, '\n');
    if (s.includes('\\t')) s = s.replace(/\\t/g, '\t');
    if (s.includes('\\"')) s = s.replace(/\\"/g, '"');
    if (s.includes("\\'")) s = s.replace(/\\'/g, "'");
    // Strip leading language identifiers like 'java\n' from prose fields
    if (s.startsWith("java\n") || s.startsWith("bash\n") || s.startsWith("python\n") || s.startsWith("json\n")) {
        s = s.substring(s.indexOf('\n') + 1).trim();
    }
    return s;
}

function escapeHtml(text) {
    if (text === null || text === undefined) return '';
    return String(text)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}

function escapeFormattedHtml(str) {
    return escapeHtml(formatText(str));
}

// ============================================================================
// Phase 3 / Milestone 1: Finding Correlation & Deduplication UI Logic
// ============================================================================

async function runCorrelation(withNarratives = false) {
    if (btnRunAiCluster && withNarratives) {
        btnRunAiCluster.disabled = true;
        if (btnRunAiClusterText) btnRunAiClusterText.textContent = 'Analyzing Root Causes...';
    }
    if (btnRunFastCluster && !withNarratives) {
        btnRunFastCluster.disabled = true;
        btnRunFastCluster.textContent = 'Clustering...';
    }

    try {
        const endpoint = withNarratives ? '/api/correlation/cluster-with-narrative' : '/api/correlation/cluster';
        const resp = await fetch(endpoint, { method: 'POST' });
        if (!resp.ok) throw new Error('Correlation failed');
        const report = await resp.json();
        cachedCorrelationReport = report;
        renderCorrelationModal(report);

        if (selectedFindingId) {
            updateFindingClusterTab(selectedFindingId);
        }
    } catch (err) {
        console.error('Correlation error:', err);
        alert('Failed to run finding correlation. Check server logs.');
    } finally {
        if (btnRunAiCluster) {
            btnRunAiCluster.disabled = false;
            if (btnRunAiClusterText) btnRunAiClusterText.textContent = 'Cluster with narratives';
        }
        if (btnRunFastCluster) {
            btnRunFastCluster.disabled = false;
            btnRunFastCluster.textContent = 'Fast clustering';
        }
    }
}

function renderCorrelationModal(report) {
    if (!report) return;
    if (corrStatRaw) corrStatRaw.textContent = report.total_raw_findings;
    if (corrStatClusters) corrStatClusters.textContent = report.total_clusters;
    if (corrStatReduction) corrStatReduction.textContent = `${report.noise_reduction_percentage}%`;

    if (!corrClustersContainer) return;
    corrClustersContainer.innerHTML = '';

    if (!report.clusters || report.clusters.length === 0) {
        corrClustersContainer.innerHTML = '<p style="color: var(--text-muted); font-size: 12px;">No clusters found.</p>';
        return;
    }

    report.clusters.forEach(cl => {
        const card = document.createElement('div');
        card.style.cssText = 'background: var(--surface-raised); border: 1px solid var(--hairline); border-radius: var(--radius-card); padding: 14px; display: flex; flex-direction: column; gap: 8px; transition: border-color 140ms ease-out;';
        card.addEventListener('mouseenter', () => card.style.borderColor = 'var(--hairline-strong)');
        card.addEventListener('mouseleave', () => card.style.borderColor = 'var(--hairline)');

        const sevBadgeClass = cl.max_severity === 'CRITICAL' ? 'badge-critical' : (cl.max_severity === 'HIGH' ? 'badge-high' : 'badge-medium');
        const cveTag = cl.cve_id ? `<span class="taxonomy-pill">${escapeHtml(cl.cve_id)}</span>` : '';
        const compTag = cl.affected_component ? `<span class="taxonomy-pill">${escapeHtml(cl.affected_component)}</span>` : '';

        let narrativeHtml = '';
        if (cl.narrative) {
            narrativeHtml = `
                <div style="background: var(--surface-card); border: 1px solid var(--hairline); padding: 12px; border-radius: var(--radius-control); margin-top: 4px;">
                    <div style="font-size: 11px; font-weight: 500; color: var(--text-muted); margin-bottom: 4px;">Unified remediation strategy</div>
                    <div style="font-size: 12.5px; color: var(--text-primary); line-height: 1.5;">${escapeHtml(cl.narrative.unified_remediation_strategy)}</div>
                    <div style="font-size: 11px; color: var(--text-muted); margin-top: 6px;">Root cause: ${escapeHtml(cl.narrative.root_cause_summary)}</div>
                </div>
            `;
        }

        const assetsChips = cl.affected_assets.map(a => `<span class="taxonomy-pill" style="font-size: 10px;">${escapeHtml(a)}</span>`).join(' ');

        card.innerHTML = `
            <div style="display: flex; justify-content: space-between; align-items: flex-start; gap: 8px;">
                <div>
                    <span style="font-family: var(--font-mono); font-size: 12px; color: var(--text-muted); margin-right: 6px;">[${escapeHtml(cl.cluster_id)}]</span>
                    <span style="font-weight: 500; color: var(--text-primary); font-size: 13px;">${escapeHtml(cl.title)}</span>
                </div>
                <div style="display: flex; gap: 6px; align-items: center;">
                    <span class="badge ${escapeHtml(sevBadgeClass)}">${escapeHtml(cl.max_severity)}</span>
                    <span class="badge badge-info">${escapeHtml((cl.root_cause_type || '').replace(/_/g, ' '))}</span>
                </div>
            </div>
            <div style="display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin-top: 2px;">
                ${cveTag}
                ${compTag}
                <span style="font-size: 11px; color: var(--text-muted); font-family: var(--font-mono);">${cl.total_findings} finding(s) across ${cl.affected_assets.length} asset(s)</span>
            </div>
            <div style="display: flex; flex-wrap: wrap; gap: 4px; margin-top: 2px;">
                ${assetsChips}
            </div>
            ${narrativeHtml}
        `;

        const constituentRow = document.createElement('div');
        constituentRow.style.cssText = 'display: flex; align-items: center; gap: 6px; margin-top: 6px; padding-top: 6px; border-top: 1px solid var(--hairline); flex-wrap: wrap;';
        const constLabel = document.createElement('span');
        constLabel.style.cssText = 'font-size: 11px; color: var(--text-muted);';
        constLabel.textContent = 'Constituent findings:';
        constituentRow.appendChild(constLabel);

        cl.finding_ids.forEach(fid => {
            const btn = document.createElement('button');
            btn.className = 'btn btn-secondary btn-xs';
            btn.style.cssText = 'padding: 2px 8px; font-size: 10px;';
            btn.textContent = fid;
            btn.addEventListener('click', () => navigateToFinding(fid));
            constituentRow.appendChild(btn);
        });
        card.appendChild(constituentRow);

        corrClustersContainer.appendChild(card);
    });
}

function navigateToFinding(findingId) {
    if (correlationModal) closeModal(correlationModal);
    const item = allFindings.find(f => f.finding.id === findingId);
    if (item) {
        selectedFindingId = findingId;
        renderFindingsList();
        renderInspector(item);
    }
}

async function updateFindingClusterTab(findingId) {
    if (!inspClusterTitle) return;

    if (!cachedCorrelationReport) {
        try {
            const resp = await fetch('/api/correlation/clusters');
            if (resp.ok) {
                cachedCorrelationReport = await resp.json();
            }
        } catch (e) {}
    }

    if (findingId !== selectedFindingId) return;

    if (!cachedCorrelationReport || !cachedCorrelationReport.clusters) {
        if (inspClusterTypeBadge) inspClusterTypeBadge.textContent = 'PENDING';
        inspClusterTitle.textContent = 'Cluster analysis pending. Click "Root-Cause Clusters" in header to evaluate.';
        if (inspClusterUnifiedFix) inspClusterUnifiedFix.textContent = 'Awaiting correlation pipeline evaluation.';
        if (inspClusterMechanism) inspClusterMechanism.textContent = 'Awaiting correlation pipeline evaluation.';
        if (inspClusterBlastRadius) inspClusterBlastRadius.textContent = 'Awaiting correlation pipeline evaluation.';
        if (inspClusterMembersList) inspClusterMembersList.innerHTML = '<p style="color: var(--text-muted); font-size: 11.5px;">Pending correlation evaluation.</p>';
        return;
    }

    const cluster = cachedCorrelationReport.clusters.find(cl => cl.finding_ids.includes(findingId));
    if (!cluster) {
        inspClusterTitle.textContent = 'This finding is unique and not correlated with other fleet findings.';
        if (inspClusterTypeBadge) inspClusterTypeBadge.textContent = 'ISOLATED';
        if (inspClusterUnifiedFix) inspClusterUnifiedFix.textContent = 'Apply standard individual remediation for this finding.';
        if (inspClusterMechanism) inspClusterMechanism.textContent = 'No shared fleet dependency detected.';
        if (inspClusterBlastRadius) inspClusterBlastRadius.textContent = 'Localized to the affected asset.';
        if (inspClusterMembersList) inspClusterMembersList.innerHTML = '<p style="color: var(--text-muted); font-size: 11.5px;">No other findings linked.</p>';
        return;
    }

    if (inspClusterTypeBadge) {
        inspClusterTypeBadge.textContent = cluster.root_cause_type.replace(/_/g, ' ');
    }
    if (inspClusterTitle) {
        inspClusterTitle.textContent = `[${cluster.cluster_id}] ${cluster.title}`;
    }

    if (cluster.narrative) {
        if (inspClusterUnifiedFix) inspClusterUnifiedFix.textContent = formatText(cluster.narrative.unified_remediation_strategy);
        if (inspClusterMechanism) inspClusterMechanism.textContent = formatText(cluster.narrative.shared_mechanism);
        if (inspClusterBlastRadius) inspClusterBlastRadius.textContent = formatText(cluster.narrative.blast_radius_summary);
    } else {
        if (inspClusterUnifiedFix) inspClusterUnifiedFix.textContent = 'Unified fix strategy pending AI narrative generation. Click "Root-Cause Clusters" in header to generate.';
        if (inspClusterMechanism) inspClusterMechanism.textContent = `Shared ${cluster.affected_component || cluster.cve_id || 'category'} across ${cluster.affected_assets.length} assets.`;
        if (inspClusterBlastRadius) inspClusterBlastRadius.textContent = `Affects ${cluster.affected_assets.join(', ')}.`;
    }

    if (inspClusterMembersList) {
        inspClusterMembersList.innerHTML = '';
        cluster.finding_ids.forEach(fid => {
            const btn = document.createElement('button');
            btn.className = `btn btn-xs ${fid === findingId ? 'btn-primary' : 'btn-secondary'}`;
            btn.style.cssText = 'padding: 4px 10px; font-size: 11px; text-align: left; justify-content: flex-start;';
            btn.textContent = `${fid} ${fid === findingId ? '(Current Finding)' : ''}`;
            btn.addEventListener('click', () => navigateToFinding(fid));
            inspClusterMembersList.appendChild(btn);
        });
    }
}


// ============================================================================
// Milestone 2: Attack-Path Chaining & Lateral Movement UI Logic
// ============================================================================

async function runAttackPaths(withNarratives = false) {
    if (btnRunAiPaths && withNarratives) {
        btnRunAiPaths.disabled = true;
        if (btnRunAiPathsText) btnRunAiPathsText.textContent = 'Generating Narratives...';
    }
    if (btnRunFastPaths && !withNarratives) {
        btnRunFastPaths.disabled = true;
    }

    try {
        const resp = await fetch(`/api/attack-paths/generate?narrative=${withNarratives}`, { method: 'POST' });
        if (!resp.ok) throw new Error('Attack path analysis failed');
        const report = await resp.json();
        cachedAttackPathsReport = report;
        renderAttackPathsModal(report);

        if (selectedFindingId) {
            updateFindingAttackPathTab(selectedFindingId);
        }
    } catch (err) {
        console.error('Attack path error:', err);
        alert('Failed to evaluate attack paths. Check server logs.');
    } finally {
        if (btnRunAiPaths) {
            btnRunAiPaths.disabled = false;
            if (btnRunAiPathsText) btnRunAiPathsText.textContent = 'Analyze with narratives';
        }
        if (btnRunFastPaths) {
            btnRunFastPaths.disabled = false;
        }
    }
}

function renderAttackPathsModal(report) {
    if (!report) return;
    if (pathsStatTotal) pathsStatTotal.textContent = report.total_paths_identified;
    if (pathsStatCritical) pathsStatCritical.textContent = report.critical_paths_count;
    if (pathsStatChokepoints) pathsStatChokepoints.textContent = (report.key_choke_points || []).length;

    if (!attackPathsContainer) return;
    attackPathsContainer.innerHTML = '';

    if (!report.paths || report.paths.length === 0) {
        attackPathsContainer.innerHTML = '<p style="color: var(--text-muted); font-size: 12px;">No multi-hop attack paths identified across current findings.</p>';
        return;
    }

    report.paths.forEach(p => {
        const card = document.createElement('div');
        card.className = 'path-card';

        // Header Row
        const headerRow = document.createElement('div');
        headerRow.className = 'path-header-row';

        const titleGroup = document.createElement('div');
        titleGroup.className = 'path-title-group';

        const idSpan = document.createElement('span');
        idSpan.className = 'path-id-tag';
        idSpan.textContent = p.path_id;

        const titleH = document.createElement('span');
        titleH.className = 'path-title';
        titleH.textContent = p.title;

        const targetSpan = document.createElement('span');
        targetSpan.className = 'path-crown-target';
        targetSpan.textContent = `Target Crown Jewel: ${p.target_crown_jewel}`;

        titleGroup.appendChild(idSpan);
        titleGroup.appendChild(titleH);
        titleGroup.appendChild(targetSpan);

        const scoreBadge = document.createElement('span');
        scoreBadge.className = 'metric-badge badge-critical';
        scoreBadge.style.fontFamily = 'var(--font-mono)';
        scoreBadge.textContent = `Risk: ${p.composite_path_score.toFixed(1)} / 100`;

        headerRow.appendChild(titleGroup);
        headerRow.appendChild(scoreBadge);
        card.appendChild(headerRow);

        // Choke Point Box
        const chokeBox = document.createElement('div');
        chokeBox.className = 'choke-point-box';
        chokeBox.innerHTML = `
            <div class="choke-point-label">
                <span class="icon" style="width: 14px; height: 14px;">
                    <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"></circle><line x1="22" y1="12" x2="18" y2="12"></line><line x1="6" y1="12" x2="2" y2="12"></line><line x1="12" y1="6" x2="12" y2="2"></line><line x1="12" y1="22" x2="12" y2="18"></line></svg>
                </span>
                Deterministic Choke Point: ${escapeHtml(p.choke_point_finding_id)} on ${escapeHtml(p.choke_point_asset)}
            </div>
            <div class="choke-point-desc">${escapeFormattedHtml(p.choke_point_rationale)}</div>
        `;
        card.appendChild(chokeBox);

        // Hop Timeline
        const timeline = document.createElement('div');
        timeline.className = 'hop-timeline';

        (p.hops || []).forEach((h, idx) => {
            const pill = document.createElement('div');
            const isChoke = h.finding_id === p.choke_point_finding_id;
            pill.className = `hop-step-pill ${isChoke ? 'is-choke' : ''}`;
            pill.title = `Click to inspect ${h.finding_id} on ${h.asset}`;
            pill.innerHTML = `
                <span class="hop-number">#${escapeHtml(h.step_number)}</span>
                <span class="hop-fid">${escapeHtml(h.finding_id)}</span>
                <span class="hop-stage-badge">${escapeHtml(h.stage)}</span>
                <span style="font-size: 10px; color: var(--text-muted); font-family: var(--font-mono);">${escapeHtml(h.mitre_technique_id)}</span>
            `;
            pill.addEventListener('click', () => {
                if (attackPathsModal) closeModal(attackPathsModal);
                navigateToFinding(h.finding_id);
            });
            timeline.appendChild(pill);

            if (idx < p.hops.length - 1) {
                const arr = document.createElement('span');
                arr.className = 'hop-arrow-connector';
                arr.textContent = '──►';
                timeline.appendChild(arr);
            }
        });
        card.appendChild(timeline);

        // Narrative Box (if present)
        if (p.narrative) {
            const narrBox = document.createElement('div');
            narrBox.className = 'narrative-box';

            const scenarioP = document.createElement('p');
            scenarioP.className = 'narrative-scenario';
            scenarioP.innerHTML = `<strong>Adversary Scenario:</strong> ${escapeFormattedHtml(p.narrative.executive_scenario)}`;
            narrBox.appendChild(scenarioP);

            if (p.narrative.step_by_step_walkthrough && p.narrative.step_by_step_walkthrough.length > 0) {
                const list = document.createElement('ol');
                list.className = 'narrative-walkthrough-list';
                p.narrative.step_by_step_walkthrough.forEach(step => {
                    const li = document.createElement('li');
                    li.textContent = formatText(step);
                    list.appendChild(li);
                });
                narrBox.appendChild(list);
            }

            if (p.narrative.detection_guidance) {
                const detBox = document.createElement('div');
                detBox.className = 'narrative-detection-box';
                detBox.textContent = formatText(p.narrative.detection_guidance);
                narrBox.appendChild(detBox);
            }

            card.appendChild(narrBox);
        }

        attackPathsContainer.appendChild(card);
    });
}

async function updateFindingAttackPathTab(findingId) {
    if (!inspPathStatusText || !inspPathsList) return;

    if (!cachedAttackPathsReport) {
        try {
            const resp = await fetch('/api/attack-paths');
            if (resp.ok) {
                cachedAttackPathsReport = await resp.json();
            }
        } catch (e) {}
    }

    if (findingId !== selectedFindingId) return;

    if (!cachedAttackPathsReport || !cachedAttackPathsReport.paths) {
        if (inspPathCountBadge) inspPathCountBadge.textContent = '0 Paths';
        inspPathStatusText.textContent = 'Attack path analysis not yet evaluated. Click "Attack paths" in the header to run.';
        inspPathsList.innerHTML = '';
        return;
    }

    const linkedPaths = cachedAttackPathsReport.paths.filter(p =>
        (p.hops || []).some(h => h.finding_id === findingId)
    );

    if (inspPathCountBadge) {
        inspPathCountBadge.textContent = `${linkedPaths.length} Path${linkedPaths.length === 1 ? '' : 's'}`;
    }

    if (linkedPaths.length === 0) {
        inspPathStatusText.textContent = 'This finding is currently isolated and does not bridge into active multi-hop attack paths.';
        inspPathsList.innerHTML = '<p style="color: var(--text-muted); font-size: 11.5px;">No adversary kill chains traversing this asset.</p>';
        return;
    }

    inspPathStatusText.textContent = `Finding participates in ${linkedPaths.length} multi-hop kill chain scenario${linkedPaths.length === 1 ? '' : 's'}.`;
    inspPathsList.innerHTML = '';

    linkedPaths.forEach(p => {
        const item = document.createElement('div');
        item.style.cssText = 'background: var(--surface-card); border: 1px solid var(--hairline); border-radius: var(--radius-control); padding: 12px; display: flex; flex-direction: column; gap: 8px;';

        const isChoke = p.choke_point_finding_id === findingId;
        const isEntry = p.initial_access_finding_id === findingId;
        const roleBadge = isChoke
            ? '<span class="metric-badge badge-critical">CRITICAL CHOKE POINT</span>'
            : (isEntry ? '<span class="metric-badge badge-p1">INITIAL ACCESS INGRESS</span>' : '<span class="metric-badge badge-p2">LATERAL PIVOT</span>');

        item.innerHTML = `
            <div style="display: flex; justify-content: space-between; align-items: center;">
                <span style="font-family: var(--font-mono); font-size: 11px; font-weight: 600; color: var(--accent);">${escapeHtml(p.path_id)}</span>
                ${roleBadge}
            </div>
            <div style="font-size: 12.5px; font-weight: 500; color: var(--text-primary);">${escapeHtml(p.title)}</div>
            <div style="font-size: 11px; color: var(--text-muted);">Target: <span style="font-family: var(--font-mono); color: var(--text-secondary);">${escapeHtml(p.target_crown_jewel)}</span></div>
            <div style="font-size: 11px; color: var(--text-secondary); background: var(--surface-deep); padding: 6px 8px; border-radius: 4px; border-left: 2px solid ${isChoke ? 'var(--sev-crit-text)' : 'var(--accent)'};">
                ${isChoke ? '<strong>Severing this finding permanently breaks the entire attack chain!</strong> ' : ''}${escapeFormattedHtml(p.choke_point_rationale)}
            </div>
        `;

        const viewBtn = document.createElement('button');
        viewBtn.className = 'btn btn-secondary btn-xs';
        viewBtn.style.alignSelf = 'flex-start';
        viewBtn.innerHTML = `
            <span class="icon"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"></circle><line x1="22" y1="12" x2="18" y2="12"></line><line x1="6" y1="12" x2="2" y2="12"></line><line x1="12" y1="6" x2="12" y2="2"></line><line x1="12" y1="22" x2="12" y2="18"></line></svg></span>
            View full chain in modal
        `;
        viewBtn.addEventListener('click', () => {
            openModal(attackPathsModal);
            if (!cachedAttackPathsReport) {
                runAttackPaths(false);
            } else {
                renderAttackPathsModal(cachedAttackPathsReport);
            }
        });
        item.appendChild(viewBtn);

        inspPathsList.appendChild(item);
    });
}

// ============================================================================
// Phase 6 / Milestone 4: Next-Check Advisory Scanner Suggester UI Logic
// ============================================================================
async function updateFindingNextChecksTab(findingId) {
    if (!inspNextChecksList) return;

    let plan = cachedFindingNextCheckPlans[findingId];
    if (!plan) {
        try {
            inspNextChecksList.innerHTML = '<p style="color: var(--text-muted); font-size: 11.5px;">Formulating tailored verification checks...</p>';
            const resp = await fetch(`/api/next-checks/plan/${findingId}?use_ai=false`, { method: 'POST' });
            if (resp.ok) {
                plan = await resp.json();
                cachedFindingNextCheckPlans[findingId] = plan;
            }
        } catch (e) {
            console.error('Failed to load next-check plan:', e);
        }
    }

    if (findingId !== selectedFindingId) return;

    if (!plan || !plan.suggestions || plan.suggestions.length === 0) {
        if (inspNcSafeBadge) inspNcSafeBadge.textContent = '0 Safe';
        if (inspNcLowBadge) inspNcLowBadge.textContent = '0 Low-impact';
        if (inspNcIntrusiveBadge) inspNcIntrusiveBadge.textContent = '0 Auth req';
        if (inspNcRationale) inspNcRationale.textContent = 'No specific verification checks match this finding telemetry.';
        inspNextChecksList.innerHTML = '<p style="color: var(--text-muted); font-size: 11.5px;">No active verification suggestions.</p>';
        return;
    }

    if (inspNcSafeBadge) inspNcSafeBadge.textContent = `${plan.safe_checks_count} Safe`;
    if (inspNcLowBadge) inspNcLowBadge.textContent = `${plan.low_impact_count} Low-impact`;
    if (inspNcIntrusiveBadge) inspNcIntrusiveBadge.textContent = `${plan.intrusive_checks_count} Auth req`;
    if (inspNcRationale) inspNcRationale.textContent = plan.executive_rationale;

    inspNextChecksList.innerHTML = '';
    plan.suggestions.forEach(s => {
        const card = createNextCheckCard(s);
        inspNextChecksList.appendChild(card);
    });
}

function createNextCheckCard(s) {
    const card = document.createElement('div');
    card.className = 'nc-card';

    let safetyClass = 'nc-badge-safe';
    let safetyLabel = 'SAFE (READ-ONLY)';
    if (s.safety_rating === 'LOW_IMPACT_PROBE') {
        safetyClass = 'nc-badge-low';
        safetyLabel = 'LOW IMPACT PROBE';
    } else if (s.safety_rating === 'POTENTIALLY_INTRUSIVE') {
        safetyClass = 'nc-badge-intrusive';
        safetyLabel = 'POTENTIALLY INTRUSIVE';
    }

    const authBadge = s.authorization_required
        ? '<span class="nc-badge nc-badge-auth">AUTH REQUIRED</span>'
        : '<span class="nc-badge nc-badge-safe">NO AUTH REQ</span>';

    const mitreTag = s.mitre_technique_id
        ? `<span class="nc-badge nc-badge-type">${escapeHtml(s.mitre_technique_id)}</span>`
        : '';

    card.innerHTML = `
        <div class="nc-card-header">
            <div class="nc-title-block">
                <span class="nc-check-id">${escapeHtml(s.check_id)} &bull; ${escapeHtml(s.recommended_tool)}</span>
                <span class="nc-check-title">${escapeHtml(s.title)}</span>
            </div>
            <div class="nc-badges-row">
                <span class="nc-badge ${safetyClass}">${safetyLabel}</span>
                ${authBadge}
                <span class="nc-badge nc-badge-type">${escapeHtml(s.test_type)}</span>
                ${mitreTag}
            </div>
        </div>
        <div class="nc-rationale-text">${escapeFormattedHtml(s.rationale)}</div>
        <div class="nc-command-container">
            <code class="nc-command-text">${escapeHtml(s.command_template)}</code>
            <button class="nc-copy-btn" title="Copy command to clipboard">
                <span class="icon"><svg viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg></span>
                <span>Copy</span>
            </button>
        </div>
        <div class="nc-indicators-grid">
            <div class="nc-indicator-box nc-indicator-pos">
                <span class="nc-indicator-label">EXPECTED POSITIVE SIGNAL (CONFIRMS RISK):</span>
                <span>${escapeFormattedHtml(s.expected_positive_indicator)}</span>
            </div>
            <div class="nc-indicator-box nc-indicator-neg">
                <span class="nc-indicator-label">EXPECTED NEGATIVE SIGNAL (DEFENSE WORKING):</span>
                <span>${escapeFormattedHtml(s.expected_negative_indicator)}</span>
            </div>
        </div>
    `;

    const copyBtn = card.querySelector('.nc-copy-btn');
    if (copyBtn) {
        copyBtn.addEventListener('click', () => {
            navigator.clipboard.writeText(s.command_template);
            const btnSpan = copyBtn.querySelector('span:last-child');
            if (btnSpan) {
                const oldText = btnSpan.textContent;
                btnSpan.textContent = 'Copied!';
                setTimeout(() => { btnSpan.textContent = oldText; }, 1500);
            }
        });
    }

    return card;
}

async function fetchBatchNextChecks(safeOnly = false) {
    if (!nextChecksContainer) return;
    nextChecksContainer.innerHTML = '<p style="color: var(--text-muted); font-size: 12px;">Compiling global verification playbook across all findings...</p>';
    if (btnRunBatchNcText) btnRunBatchNcText.textContent = 'Compiling...';

    try {
        const resp = await fetch(`/api/next-checks/batch?safe_only=${safeOnly}`, { method: 'POST' });
        if (!resp.ok) throw new Error('Batch verification planning failed');
        const report = await resp.json();
        cachedBatchNextChecksReport = report;

        if (ncStatTotal) ncStatTotal.textContent = report.total_checks_generated;
        if (ncStatSafe) ncStatSafe.textContent = report.safe_read_only_count;
        if (ncStatIntrusive) ncStatIntrusive.textContent = report.intrusive_count;

        renderNextChecksModal(report);
    } catch (e) {
        console.error(e);
        nextChecksContainer.innerHTML = `<p style="color: var(--status-critical-text); font-size: 12px;">Failed to compile next-check playbooks: ${escapeHtml(e.message)}</p>`;
    } finally {
        if (btnRunBatchNcText) btnRunBatchNcText.textContent = 'Refresh playbooks';
    }
}

function renderNextChecksModal(report) {
    if (!nextChecksContainer) return;
    nextChecksContainer.innerHTML = '';

    if (!report || !report.plans || report.plans.length === 0) {
        nextChecksContainer.innerHTML = '<p style="color: var(--text-muted); font-size: 12px;">No active verification playbooks generated.</p>';
        return;
    }

    report.plans.forEach(p => {
        if (p.suggestions.length === 0) return;

        const groupEl = document.createElement('div');
        groupEl.style.cssText = 'background: var(--surface-card); border: 1px solid var(--hairline); border-radius: var(--radius-card); padding: 16px; display: flex; flex-direction: column; gap: 12px;';

        groupEl.innerHTML = `
            <div style="display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--hairline); padding-bottom: 8px;">
                <div>
                    <span style="font-family: var(--font-mono); font-size: 11px; font-weight: 600; color: var(--accent);">${escapeHtml(p.finding_id)}</span>
                    <span style="font-weight: 500; font-size: 13px; color: var(--text-primary); margin-left: 8px;">${escapeHtml(p.finding_title)}</span>
                </div>
                <div style="display: flex; gap: 6px;">
                    <span class="badge badge-${escapeHtml((p.finding_severity || '').toLowerCase())}">${escapeHtml(p.finding_severity)}</span>
                    <span style="font-family: var(--font-mono); font-size: 11px; color: var(--text-muted);">${escapeHtml(p.asset)}</span>
                </div>
            </div>
            <div style="font-size: 11.5px; color: var(--text-secondary); line-height: 1.4;">${escapeFormattedHtml(p.executive_rationale)}</div>
            <div class="checks-list" style="display: flex; flex-direction: column; gap: 8px;"></div>
        `;

        const checksList = groupEl.querySelector('.checks-list');
        p.suggestions.forEach(s => {
            const card = createNextCheckCard(s);
            checksList.appendChild(card);
        });

        nextChecksContainer.appendChild(groupEl);
    });
}

// ============================================================================
// Phase 5 / Milestone 3: Natural Language Query Engine (NL-to-Filter) UI Logic
// ============================================================================
async function executeNLQuery(queryString) {
    if (!queryString || !queryString.trim()) {
        clearNLQueryFilter();
        return;
    }

    const seq = ++nlQuerySeq;
    const query = queryString.trim();
    setEngineStatus('busy', `Compiling query: "${query}"...`);
    if (btnNlQuerySubmit) {
        btnNlQuerySubmit.disabled = true;
        if (btnNlQueryText) btnNlQueryText.textContent = '...';
    }

    try {
        const resp = await fetch('/api/query/natural-language', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ query: query })
        });

        if (!resp.ok) {
            const errData = await resp.json().catch(() => ({}));
            throw new Error(errData.detail || 'Query execution failed');
        }

        const result = await resp.json();
        if (seq !== nlQuerySeq) return; // Stale query response discarded

        // Update active filter state
        currentFilters.nlMatchedIds = result.matched_finding_ids || [];
        currentFilters.nlFilterAST = result.compiled_filter;

        // Render AST banner
        if (nlFilterBanner) {
            nlFilterBanner.style.display = 'flex';
            if (nlBannerLatency) nlBannerLatency.textContent = `${result.execution_time_ms.toFixed(2)}ms`;
            if (nlBannerInterpretation) nlBannerInterpretation.textContent = result.interpretation || 'Filter evaluated.';

            if (nlBannerPills) {
                nlBannerPills.innerHTML = '';
                const clauses = (result.compiled_filter && result.compiled_filter.clauses) || [];
                if (clauses.length === 0) {
                    nlBannerPills.innerHTML = `<span class="ast-pill"><span class="ast-field">MATCH_ALL</span></span>`;
                } else {
                    clauses.forEach(c => {
                        const pill = document.createElement('span');
                        pill.className = 'ast-pill';
                        pill.innerHTML = `
                            <span class="ast-field">${escapeHtml(c.field)}</span>
                            <span class="ast-op">${escapeHtml(c.operator)}</span>
                            <span class="ast-val">${escapeHtml(JSON.stringify(c.value))}</span>
                        `;
                        nlBannerPills.appendChild(pill);
                    });
                }
            }
        }

        renderFindingsList();

        // If the current selection is not in the filtered findings, auto-select the first match
        if (currentFilters.nlMatchedIds.length > 0) {
            if (!selectedFindingId || !currentFilters.nlMatchedIds.includes(selectedFindingId)) {
                selectFinding(currentFilters.nlMatchedIds[0]);
            }
        }

        setEngineStatus('idle', `Query matched ${result.total_matched} findings`);
    } catch (err) {
        console.error('NL Query Error:', err);
        setEngineStatus('error', 'Query compilation error');
        alert(`Natural language query failed: ${err.message}`);
    } finally {
        if (btnNlQuerySubmit) {
            btnNlQuerySubmit.disabled = false;
            if (btnNlQueryText) btnNlQueryText.textContent = 'Query';
        }
    }
}

function clearNLQueryFilter() {
    nlQuerySeq++;
    currentFilters.nlMatchedIds = null;
    currentFilters.nlFilterAST = null;
    if (nlFilterBanner) nlFilterBanner.style.display = 'none';
    if (nlQueryInput) nlQueryInput.value = '';
    renderFindingsList();
    setEngineStatus('idle', 'Pipeline ready');
}

// =============================================================================
// MILESTONE 5: HUMAN-IN-THE-LOOP SIGN-OFF & ENTERPRISE DISPATCH
// =============================================================================
const signoffModal = document.getElementById('signoff-modal');
const btnOpenSignoff = document.getElementById('btn-open-signoff');
const btnCloseSignoff = document.getElementById('btn-close-signoff');
const signoffFilterState = document.getElementById('signoff-filter-state');
const signoffItemsContainer = document.getElementById('signoff-items-container');
const btnVerifyAudit = document.getElementById('btn-verify-audit');
const btnRefreshSignoff = document.getElementById('btn-refresh-signoff');

if (btnOpenSignoff && signoffModal) {
    btnOpenSignoff.addEventListener('click', () => {
        signoffModal.style.display = 'flex';
        loadSignoffItems(signoffFilterState ? signoffFilterState.value : 'PENDING_REVIEW');
    });
}

if (btnCloseSignoff && signoffModal) {
    btnCloseSignoff.addEventListener('click', () => {
        signoffModal.style.display = 'none';
    });
}

if (signoffFilterState) {
    signoffFilterState.addEventListener('change', () => {
        loadSignoffItems(signoffFilterState.value);
    });
}

if (btnRefreshSignoff) {
    btnRefreshSignoff.addEventListener('click', () => {
        loadSignoffItems(signoffFilterState ? signoffFilterState.value : '');
    });
}

if (btnVerifyAudit) {
    btnVerifyAudit.addEventListener('click', async () => {
        try {
            const resp = await fetch('/api/advisory/signoff/audit-trail');
            const data = await resp.json();
            if (data.integrity_verified) {
                alert(`Cryptographic Audit Trail Verified.\nTotal Chained Events: ${data.total_events}\nSHA-256 Hash Chain: Valid`);
            } else {
                alert(`Audit Trail Tampering Detected!\nReason: ${data.integrity_error}`);
            }
        } catch (e) {
            alert(`Audit verification failed: ${e.message}`);
        }
    });
}

async function loadSignoffItems(stateFilter = 'PENDING_REVIEW') {
    if (!signoffItemsContainer) return;
    signoffItemsContainer.innerHTML = '<p style="color: var(--text-muted); font-size: 12px;">Loading review records...</p>';

    try {
        const url = stateFilter ? `/api/advisory/signoff/items?state=${encodeURIComponent(stateFilter)}` : '/api/advisory/signoff/items';
        const resp = await fetch(url);
        if (!resp.ok) throw new Error('Failed to fetch signoff items');
        const data = await resp.json();

        renderSignoffItems(data.items || []);
    } catch (e) {
        signoffItemsContainer.innerHTML = `<p style="color: var(--status-critical-text); font-size: 12px;">Error: ${escapeHtml(e.message)}</p>`;
    }
}

function renderSignoffItems(items) {
    if (!signoffItemsContainer) return;
    signoffItemsContainer.innerHTML = '';

    if (!items || items.length === 0) {
        signoffItemsContainer.innerHTML = '<p style="color: var(--text-muted); font-size: 12px;">No signoff items matching current filter.</p>';
        return;
    }

    items.forEach(item => {
        const card = document.createElement('div');
        card.style.cssText = 'background: var(--surface-card); border: 1px solid var(--hairline); border-radius: var(--radius-card); padding: 14px; display: flex; flex-direction: column; gap: 10px;';

        const stateColorMap = {
            'APPROVED': 'var(--status-low-text)',
            'PENDING_REVIEW': 'var(--status-medium-text)',
            'REJECTED': 'var(--status-critical-text)',
            'DISPATCHED': 'var(--color-brand)',
            'DRAFT': 'var(--text-muted)'
        };
        const stateColor = stateColorMap[item.current_state] || 'var(--text-muted)';
        const editRatioStr = item.edit_distance_ratio !== null ? (item.edit_distance_ratio * 100).toFixed(0) + '%' : '100% (Verbatim)';
        const effectiveText = item.human_edited_remediation || item.ai_original_remediation || '';
        const canEdit = item.current_state === 'PENDING_REVIEW' || item.current_state === 'DRAFT';

        const receipts = Array.isArray(item.dispatch_receipts) ? item.dispatch_receipts : [];
        const receiptsHtml = receipts.length > 0 ? `
            <div style="display: flex; flex-direction: column; gap: 4px; padding: 8px; background: var(--surface-code); border-radius: 4px; font-size: 11px;">
                <strong style="color: var(--text-secondary);">Dispatch receipts:</strong>
                ${receipts.map(rc => {
                    const safeUrl = (rc.url && /^(https?:\/\/|file:\/\/\/)/.test(rc.url)) ? escapeHtml(rc.url) : '';
                    const branchInfo = rc.response_metadata && rc.response_metadata.branch_name
                        ? ` &bull; branch: <code>${escapeHtml(rc.response_metadata.branch_name)}</code>`
                        : '';
                    return `
                        <div style="color: var(--text-secondary);">
                            <span>[${escapeHtml(rc.target)}]</span>
                            <strong>${escapeHtml(rc.external_id)}</strong>
                            <span>(${escapeHtml(rc.status)})</span>${branchInfo}
                            ${safeUrl ? ` &mdash; <a href="${safeUrl}" target="_blank" rel="noopener noreferrer" style="color: var(--accent);">Open reference</a>` : ''}
                        </div>
                    `;
                }).join('')}
            </div>
        ` : '';

        card.innerHTML = `
            <div style="display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--hairline); padding-bottom: 8px;">
                <div style="display: flex; align-items: center; gap: 8px;">
                    <span style="font-family: var(--font-mono); font-size: 11px; font-weight: 600; color: var(--accent);">${escapeHtml(item.item_id)}</span>
                    <span style="font-size: 12px; color: var(--text-muted); text-transform: uppercase;">[${escapeHtml(item.item_type)}]</span>
                    <span style="font-weight: 500; font-size: 13px; color: var(--text-primary);">${escapeHtml(item.title)}</span>
                </div>
                <div style="display: flex; gap: 8px; align-items: center;">
                    <span class="badge badge-${escapeHtml(item.severity.toLowerCase())}">${escapeHtml(item.severity)}</span>
                    <span style="font-family: var(--font-mono); font-size: 11px; font-weight: 600; color: ${stateColor}; border: 1px solid ${stateColor}; padding: 2px 6px; border-radius: 4px;">${escapeHtml(item.current_state)}</span>
                </div>
            </div>

            <div style="font-size: 11.5px; color: var(--text-secondary);">
                <div><strong>${canEdit ? 'Review & Edit Remediation Proposal:' : 'Effective Remediation:'}</strong></div>
                ${canEdit
                    ? `<textarea class="form-control signoff-edit-textarea" rows="5" style="width: 100%; background: var(--surface-code); color: var(--text-primary); border: 1px solid var(--hairline); border-radius: 4px; font-family: var(--font-mono); font-size: 11px; margin-top: 4px; padding: 8px; resize: vertical;">${escapeHtml(effectiveText)}</textarea>`
                    : `<pre style="background: var(--surface-code); padding: 8px; border-radius: 4px; font-size: 11px; margin-top: 4px; white-space: pre-wrap;">${escapeHtml(effectiveText)}</pre>`
                }
            </div>

            ${receiptsHtml}

            <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; font-size: 11px; color: var(--text-muted); padding-top: 6px;">
                <div>
                    Analyst: <strong>${escapeHtml(item.analyst_id || 'Unassigned')}</strong> &bull; Edit alignment: <strong>${escapeHtml(editRatioStr)}</strong>
                    ${item.rejection_reason ? ` &bull; Rejection: <strong>${escapeHtml(item.rejection_reason)}</strong>` : ''}
                </div>
                <div style="display: flex; gap: 6px; flex-wrap: wrap; align-items: center;">
                    ${item.current_state === 'DRAFT' ? `
                        <button class="btn btn-secondary btn-xs btn-act-submit">Submit for review</button>
                        <button class="btn btn-secondary btn-xs btn-act-reject" style="color: var(--status-critical-text);">Reject</button>
                    ` : ''}
                    ${item.current_state === 'PENDING_REVIEW' ? `
                        <button class="btn btn-secondary btn-xs btn-act-approve" style="color: var(--status-low-text);">Approve</button>
                        <button class="btn btn-secondary btn-xs btn-act-reject" style="color: var(--status-critical-text);">Reject</button>
                    ` : ''}
                    ${item.current_state === 'REJECTED' ? `
                        <button class="btn btn-secondary btn-xs btn-act-reopen">Reopen for review</button>
                    ` : ''}
                    ${item.current_state === 'APPROVED' ? `
                        <select class="form-control dispatch-target-select" style="width: 140px; font-size: 11px; padding: 3px 6px;">
                            <option value="JIRA">Jira</option>
                            <option value="GITHUB_PR">GitHub PR</option>
                            <option value="GITHUB_ISSUE">GitHub Issue</option>
                            <option value="SERVICENOW">ServiceNow</option>
                            <option value="MOCK_EXPORT">Mock Export</option>
                        </select>
                        <input type="text" class="form-control dispatch-scope-input" placeholder="Repo org/repo or Jira key" style="width: 165px; font-size: 11px; padding: 3px 6px;" />
                        <label style="display: inline-flex; align-items: center; gap: 4px; font-size: 11px; cursor: pointer;">
                            <input type="checkbox" class="dispatch-dryrun-check" checked /> Dry-run
                        </label>
                        <button class="btn btn-primary btn-xs btn-act-dispatch">Dispatch</button>
                        <button class="btn btn-secondary btn-xs btn-act-reopen">Revoke approval</button>
                    ` : ''}
                    ${item.current_state === 'DISPATCHED' ? `
                        <span style="color: var(--status-low-text); font-weight: 500;">Dispatched (${receipts.length} receipt(s))</span>
                    ` : ''}
                </div>
            </div>
        `;

        const btnSubmit = card.querySelector('.btn-act-submit');
        if (btnSubmit) {
            btnSubmit.addEventListener('click', async () => {
                const analyst = prompt('Enter analyst email/handle:', item.analyst_id || 'lead-analyst@corp.internal');
                if (!analyst) return;
                try {
                    const resp = await fetch(`/api/advisory/signoff/${encodeURIComponent(item.item_id)}/transition`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            target_state: 'PENDING_REVIEW',
                            analyst_id: analyst
                        })
                    });
                    if (!resp.ok) {
                        const err = await resp.json();
                        throw new Error(err.detail || 'Submission failed');
                    }
                    loadSignoffItems(signoffFilterState ? signoffFilterState.value : '');
                } catch (e) {
                    alert(`Submission failed: ${e.message}`);
                }
            });
        }

        const btnApprove = card.querySelector('.btn-act-approve');
        if (btnApprove) {
            btnApprove.addEventListener('click', async () => {
                const analyst = prompt('Enter your analyst email/handle for sign-off:', item.analyst_id || 'lead-analyst@corp.internal');
                if (!analyst) return;
                const notes = prompt('Enter triage notes (optional):', 'Verified against production build');
                const textarea = card.querySelector('.signoff-edit-textarea');
                const editedText = textarea ? textarea.value : null;
                const payload = {
                    target_state: 'APPROVED',
                    analyst_id: analyst,
                    notes: notes || undefined
                };
                if (editedText !== null && editedText.trim() && editedText.trim() !== (item.ai_original_remediation || '').trim()) {
                    payload.edited_remediation = editedText;
                }
                try {
                    const resp = await fetch(`/api/advisory/signoff/${encodeURIComponent(item.item_id)}/transition`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify(payload)
                    });
                    if (!resp.ok) {
                        const err = await resp.json();
                        throw new Error(err.detail || 'Approval failed');
                    }
                    loadSignoffItems(signoffFilterState ? signoffFilterState.value : '');
                } catch (e) {
                    alert(`Approval failed: ${e.message}`);
                }
            });
        }

        const btnReject = card.querySelector('.btn-act-reject');
        if (btnReject) {
            btnReject.addEventListener('click', async () => {
                const analyst = prompt('Enter your analyst email/handle:', item.analyst_id || 'lead-analyst@corp.internal');
                if (!analyst) return;
                const reason = prompt('Rejection Reason (FALSE_POSITIVE, DUPLICATE_REPORT, COMPENSATING_CONTROL_ACTIVE, RISK_ACCEPTED, OUT_OF_SCOPE, OTHER):', 'FALSE_POSITIVE');
                if (!reason) return;
                const notes = prompt('Enter justification notes:', 'Confirmed false positive');
                try {
                    const resp = await fetch(`/api/advisory/signoff/${encodeURIComponent(item.item_id)}/transition`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            target_state: 'REJECTED',
                            analyst_id: analyst,
                            rejection_reason: reason.trim().toUpperCase(),
                            notes: notes || undefined
                        })
                    });
                    if (!resp.ok) {
                        const err = await resp.json();
                        throw new Error(err.detail || 'Rejection failed');
                    }
                    loadSignoffItems(signoffFilterState ? signoffFilterState.value : '');
                } catch (e) {
                    alert(`Rejection failed: ${e.message}`);
                }
            });
        }

        const btnReopen = card.querySelector('.btn-act-reopen');
        if (btnReopen) {
            btnReopen.addEventListener('click', async () => {
                const analyst = prompt('Enter your analyst email/handle:', item.analyst_id || 'lead-analyst@corp.internal');
                if (!analyst) return;
                const notes = prompt('Reason for returning item to review queue (optional):', 'Re-evaluating proposal');
                try {
                    const resp = await fetch(`/api/advisory/signoff/${encodeURIComponent(item.item_id)}/transition`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            target_state: 'PENDING_REVIEW',
                            analyst_id: analyst,
                            notes: notes || undefined
                        })
                    });
                    if (!resp.ok) {
                        const err = await resp.json();
                        throw new Error(err.detail || 'Reopen failed');
                    }
                    loadSignoffItems(signoffFilterState ? signoffFilterState.value : '');
                } catch (e) {
                    alert(`Reopen failed: ${e.message}`);
                }
            });
        }

        const btnDispatch = card.querySelector('.btn-act-dispatch');
        if (btnDispatch) {
            btnDispatch.addEventListener('click', async () => {
                const targetSelect = card.querySelector('.dispatch-target-select');
                const scopeInput = card.querySelector('.dispatch-scope-input');
                const dryRunCheck = card.querySelector('.dispatch-dryrun-check');
                const target = targetSelect ? targetSelect.value : 'JIRA';
                const scopeVal = scopeInput ? scopeInput.value.trim() : '';
                const dryRun = dryRunCheck ? dryRunCheck.checked : false;

                const bodyPayload = {
                    item_id: item.item_id,
                    target,
                    analyst_id: item.analyst_id || 'lead-analyst@corp.internal',
                    dry_run: dryRun
                };
                if (scopeVal) {
                    if (target === 'GITHUB_PR' || target === 'GITHUB_ISSUE') {
                        bodyPayload.repo = scopeVal;
                    } else if (target === 'JIRA') {
                        bodyPayload.project_key = scopeVal;
                    }
                }

                try {
                    const resp = await fetch('/api/advisory/dispatch', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify(bodyPayload)
                    });
                    if (!resp.ok) {
                        const err = await resp.json();
                        throw new Error(err.detail || 'Dispatch failed');
                    }
                    const receipt = await resp.json();
                    const branchSummary = receipt.response_metadata && receipt.response_metadata.branch_name
                        ? `\nBranch: ${receipt.response_metadata.branch_name}`
                        : '';
                    alert(`Dispatched to ${receipt.target}\nExternal Ref: ${receipt.external_id}\nStatus: ${receipt.status}${branchSummary}`);
                    loadSignoffItems(signoffFilterState ? signoffFilterState.value : '');
                } catch (e) {
                    alert(`Dispatch failed: ${e.message}`);
                }
            });
        }

        signoffItemsContainer.appendChild(card);
    });
}

// =============================================================================
// MILESTONE 6: SUPERVISED FP CLASSIFIER & POSTURE DRIFT ANALYTICS
// =============================================================================
const analyticsModal = document.getElementById('analytics-modal');
const btnOpenAnalytics = document.getElementById('btn-open-analytics');
const btnCloseAnalytics = document.getElementById('btn-close-analytics');
const btnTrainFp = document.getElementById('btn-train-fp');
const btnCaptureSnapshot = document.getElementById('btn-capture-snapshot');
const btnRefreshAnalytics = document.getElementById('btn-refresh-analytics');
const analyticsModelBadge = document.getElementById('analytics-model-badge');
const analyticsDriftSummary = document.getElementById('analytics-drift-summary');
const analyticsFpContainer = document.getElementById('analytics-fp-container');

if (btnOpenAnalytics && analyticsModal) {
    btnOpenAnalytics.addEventListener('click', () => {
        analyticsModal.style.display = 'flex';
        loadAnalyticsDashboard();
    });
}

if (btnCloseAnalytics && analyticsModal) {
    btnCloseAnalytics.addEventListener('click', () => {
        analyticsModal.style.display = 'none';
    });
}

if (btnRefreshAnalytics) {
    btnRefreshAnalytics.addEventListener('click', () => loadAnalyticsDashboard());
}

if (btnTrainFp) {
    btnTrainFp.addEventListener('click', async () => {
        try {
            const resp = await fetch('/api/analytics/fp-classifier/train', { method: 'POST' });
            if (!resp.ok) throw new Error('Training request failed');
            const metrics = await resp.json();
            alert(`FP classifier updated.\nSamples: ${metrics.samples_total} | Accuracy: ${(metrics.accuracy * 100).toFixed(1)}% | F1: ${metrics.f1_score}`);
            loadAnalyticsDashboard();
        } catch (e) {
            alert(`Training failed: ${e.message}`);
        }
    });
}

if (btnCaptureSnapshot) {
    btnCaptureSnapshot.addEventListener('click', async () => {
        const label = prompt('Optional release/scan label for snapshot:', 'release-check');
        try {
            const resp = await fetch('/api/analytics/posture-drift/snapshot', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ label: label || undefined })
            });
            if (!resp.ok) throw new Error('Snapshot capture failed');
            const snap = await resp.json();
            alert(`Captured snapshot ${snap.snapshot_id} (findings: ${snap.total_findings}, mean risk: ${snap.mean_composite_risk})`);
            loadAnalyticsDashboard();
        } catch (e) {
            alert(`Snapshot failed: ${e.message}`);
        }
    });
}

async function loadAnalyticsDashboard() {
    if (!analyticsDriftSummary || !analyticsFpContainer) return;
    analyticsFpContainer.innerHTML = '<p style="color: var(--text-muted); font-size: 12px;">Computing posture drift and FP scores...</p>';

    try {
        const [statusResp, driftResp, predResp] = await Promise.all([
            fetch('/api/analytics/fp-classifier/status'),
            fetch('/api/analytics/posture-drift'),
            fetch('/api/analytics/fp-classifier/predict', { method: 'POST' })
        ]);
        if (!statusResp.ok || !driftResp.ok || !predResp.ok) {
            throw new Error('Failed to load analytics telemetry');
        }
        const status = await statusResp.json();
        const drift = await driftResp.json();
        const predData = await predResp.json();

        if (analyticsModelBadge) {
            const modeTag = status.used_cold_start_prior ? 'Cold-start prior' : `Trained (${status.metrics.samples_total} samples)`;
            analyticsModelBadge.textContent = `Model: ${status.model_version} | Mode: ${modeTag}`;
        }

        const mttrText = drift.mttr && drift.mttr.overall_mttr_hours !== null
            ? `${drift.mttr.overall_mttr_hours}h`
            : 'N/A';

        analyticsDriftSummary.innerHTML = `
            <div style="background: var(--surface-card); border: 1px solid var(--hairline); border-radius: var(--radius-card); padding: 10px;">
                <div style="font-size: 11px; color: var(--text-muted);">Posture direction</div>
                <div style="font-family: var(--font-mono); font-size: 15px; font-weight: 600; margin-top: 4px;">${escapeHtml(drift.drift_direction)}</div>
                <div style="font-size: 11px; color: var(--text-secondary); margin-top: 2px;">Net delta: ${drift.net_finding_delta >= 0 ? '+' : ''}${drift.net_finding_delta}</div>
            </div>
            <div style="background: var(--surface-card); border: 1px solid var(--hairline); border-radius: var(--radius-card); padding: 10px;">
                <div style="font-size: 11px; color: var(--text-muted);">Mean risk delta</div>
                <div style="font-family: var(--font-mono); font-size: 15px; font-weight: 600; margin-top: 4px;">${drift.mean_risk_delta >= 0 ? '+' : ''}${drift.mean_risk_delta}</div>
                <div style="font-size: 11px; color: var(--text-secondary); margin-top: 2px;">Resolved: ${drift.resolved_ids.length} | New: ${drift.newly_introduced_ids.length}</div>
            </div>
            <div style="background: var(--surface-card); border: 1px solid var(--hairline); border-radius: var(--radius-card); padding: 10px;">
                <div style="font-size: 11px; color: var(--text-muted);">Overall MTTR</div>
                <div style="font-family: var(--font-mono); font-size: 15px; font-weight: 600; margin-top: 4px;">${escapeHtml(mttrText)}</div>
                <div style="font-size: 11px; color: var(--text-secondary); margin-top: 2px;">Approved/Dispatched: ${drift.mttr ? drift.mttr.resolved_or_dispatched_count : 0}</div>
            </div>
            <div style="background: var(--surface-card); border: 1px solid var(--hairline); border-radius: var(--radius-card); padding: 10px;">
                <div style="font-size: 11px; color: var(--text-muted);">Noise suppression</div>
                <div style="font-family: var(--font-mono); font-size: 15px; font-weight: 600; margin-top: 4px;">${drift.noise_suppression_rate}%</div>
                <div style="font-size: 11px; color: var(--text-secondary); margin-top: 2px;">Saved: ~${drift.estimated_analyst_hours_saved} hrs</div>
            </div>
        `;

        const preds = predData.predictions || [];
        if (preds.length === 0) {
            analyticsFpContainer.innerHTML = '<p style="color: var(--text-muted); font-size: 12px;">No findings to score.</p>';
            return;
        }

        analyticsFpContainer.innerHTML = '';
        const summaryNote = document.createElement('p');
        summaryNote.style.cssText = 'font-size: 11.5px; color: var(--text-secondary); margin: 0 0 6px 0;';
        summaryNote.textContent = drift.executive_summary || '';
        analyticsFpContainer.appendChild(summaryNote);

        preds.forEach(p => {
            const row = document.createElement('div');
            row.style.cssText = 'background: var(--surface-card); border: 1px solid var(--hairline); border-radius: var(--radius-card); padding: 10px 12px; display: flex; justify-content: space-between; align-items: center; gap: 12px;';
            const pct = (p.false_positive_probability * 100).toFixed(1);
            const reasonStr = (p.top_reasons || [])
                .slice(0, 3)
                .map(r => `${r.feature_name} (${r.contribution >= 0 ? '+' : ''}${r.contribution})`)
                .join(', ');
            row.innerHTML = `
                <div style="display: flex; flex-direction: column; gap: 3px; min-width: 0;">
                    <div style="display: flex; align-items: center; gap: 8px;">
                        <span style="font-family: var(--font-mono); font-size: 11px; font-weight: 600; color: var(--accent);">${escapeHtml(p.finding_id)}</span>
                        <span style="font-size: 11.5px; font-weight: 500; color: var(--text-primary);">${escapeHtml(p.predicted_label)}</span>
                        <span style="font-size: 11px; color: var(--text-muted);">(${escapeHtml(p.recommendation)})</span>
                    </div>
                    <div style="font-size: 11px; color: var(--text-secondary); white-space: nowrap; overflow: hidden; text-overflow: ellipsis;">Drivers: ${escapeHtml(reasonStr || 'Domain baseline')}</div>
                </div>
                <div style="font-family: var(--font-mono); font-size: 12px; font-weight: 600; white-space: nowrap;">FP ${escapeHtml(pct)}%</div>
            `;
            analyticsFpContainer.appendChild(row);
        });
    } catch (e) {
        analyticsFpContainer.innerHTML = `<p style="color: var(--status-critical-text); font-size: 12px;">Error: ${escapeHtml(e.message)}</p>`;
    }
}

// =============================================================================
// TOP ACTION BAR DROPDOWN MENUS
// =============================================================================
(function initTopDropdowns() {
    const dropdowns = Array.from(document.querySelectorAll('.top-dropdown'));
    if (dropdowns.length === 0) return;

    function closeAllDropdowns(exceptDropdown = null) {
        dropdowns.forEach(dd => {
            if (dd === exceptDropdown) return;
            const trigger = dd.querySelector('.top-dropdown-trigger');
            const menu = dd.querySelector('.top-dropdown-menu');
            if (trigger) trigger.setAttribute('aria-expanded', 'false');
            if (menu) menu.hidden = true;
        });
    }

    function positionMenu(trigger, menu) {
        const rect = trigger.getBoundingClientRect();
        const menuWidth = Math.max(menu.offsetWidth || 204, 204);
        const rightAlignedLeft = rect.right - menuWidth;
        const clampedLeft = Math.max(12, Math.min(rightAlignedLeft, window.innerWidth - menuWidth - 12));
        menu.style.top = `${Math.round(rect.bottom + 6)}px`;
        menu.style.left = `${Math.round(clampedLeft)}px`;
    }

    dropdowns.forEach(dd => {
        const trigger = dd.querySelector('.top-dropdown-trigger');
        const menu = dd.querySelector('.top-dropdown-menu');
        if (!trigger || !menu) return;

        trigger.addEventListener('click', (ev) => {
            ev.stopPropagation();
            const isOpen = trigger.getAttribute('aria-expanded') === 'true';
            closeAllDropdowns();
            if (!isOpen) {
                trigger.setAttribute('aria-expanded', 'true');
                menu.hidden = false;
                positionMenu(trigger, menu);
            }
        });

        menu.querySelectorAll('.top-dropdown-item').forEach(item => {
            item.addEventListener('click', () => {
                closeAllDropdowns();
            });
        });
    });

    document.addEventListener('click', (ev) => {
        if (!ev.target.closest('.top-dropdown')) {
            closeAllDropdowns();
        }
    });

    document.addEventListener('keydown', (ev) => {
        if (ev.key === 'Escape') {
            closeAllDropdowns();
        }
    });

    window.addEventListener('resize', () => closeAllDropdowns());
})();



