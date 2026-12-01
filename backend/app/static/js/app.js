// SecureAPK Frontend Logic

// -- State
let currentMode = null; // 'single' or 'multi'
let currentApkId = null;
let currentMultiReportId = null;
let multiFiles = []; // Array of File objects
let uploadedApkIds = [];
let singleFile = null;
let activeVisNetwork = null;
let lastMultiGraphData = null;

// -- Theme Management (Light / Dark)
const SUN_ICON = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5"></circle><line x1="12" y1="1" x2="12" y2="3"></line><line x1="12" y1="21" x2="12" y2="23"></line><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"></line><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"></line><line x1="1" y1="12" x2="3" y2="12"></line><line x1="21" y1="12" x2="23" y2="12"></line><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"></line><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"></line></svg>`;
const MOON_ICON = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path></svg>`;

function applyTheme(theme) {
    const isDark = theme === 'dark';
    document.documentElement.setAttribute('data-theme', isDark ? 'dark' : 'light');
    localStorage.setItem('secureapk-theme', isDark ? 'dark' : 'light');
    const iconEl = document.getElementById('theme-icon');
    const labelEl = document.getElementById('theme-label');
    if (iconEl) iconEl.innerHTML = isDark ? SUN_ICON : MOON_ICON;
    if (labelEl) labelEl.textContent = isDark ? 'Light' : 'Dark';
    if (lastMultiGraphData && document.getElementById('icc-graph-container')) {
        const showAll = document.getElementById('toggle-show-all-nodes')?.checked || false;
        renderVisGraph(lastMultiGraphData, showAll);
    }
}

(function initTheme() {
    const saved = localStorage.getItem('secureapk-theme');
    applyTheme(saved === 'dark' ? 'dark' : 'light');
    const toggleBtn = document.getElementById('theme-toggle');
    if (toggleBtn) {
        toggleBtn.addEventListener('click', () => {
            const current = document.documentElement.getAttribute('data-theme');
            applyTheme(current === 'dark' ? 'light' : 'dark');
        });
    }
})();

// -- DOM Elements
const views = {
    landing: document.getElementById('view-landing'),
    uploadSingle: document.getElementById('view-upload-single'),
    uploadMulti: document.getElementById('view-upload-multi'),
    status: document.getElementById('view-status'),
    dashSingle: document.getElementById('view-dashboard-single'),
    dashMulti: document.getElementById('view-dashboard-multi')
};

// -- Utility
function escapeHtml(value) {
    if (value === null || value === undefined) return '';
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function setScanProgress(percent) {
    const clamped = Math.max(0, Math.min(100, Math.round(Number(percent) || 0)));
    document.getElementById('status-progress-bar').style.width = clamped + '%';
    const pctEl = document.getElementById('status-percent');
    if (pctEl) pctEl.textContent = clamped + '%';
}

function resetPipelineUI() {
    setScanProgress(0);
    document.getElementById('status-progress-bar').style.background = '';
    document.getElementById('status-job-id').textContent = 'Initializing...';
    document.getElementById('status-text').textContent = 'Inspecting file safely...';
    const errEl = document.getElementById('status-error');
    errEl.textContent = '';
    errEl.classList.remove('alert', 'alert-error');
    errEl.classList.add('hidden');
    const actEl = document.getElementById('status-actions');
    if (actEl) actEl.classList.add('hidden');
    document.querySelectorAll('.step').forEach((el, idx) => {
        el.classList.remove('step-active', 'step-done');
        const badge = el.querySelector('.badge');
        if (idx === 0) {
            el.classList.add('step-active');
            if (badge) badge.textContent = '✓';
        } else if (badge) {
            badge.textContent = '○';
        }
    });
}

function resetAllUploads() {
    singleFile = null;
    multiFiles = [];
    uploadedApkIds = [];
    currentApkId = null;
    currentMultiReportId = null;
    lastMultiGraphData = null;
    document.getElementById('apk-file-single').value = '';
    document.getElementById('file-name-single').textContent = 'No file selected';
    document.getElementById('btn-analyze-single').disabled = true;
    document.getElementById('apk-file-multi').value = '';
    updateMultiFileList();
    clearError('upload-feedback-single');
    clearError('upload-feedback-multi');
    resetPipelineUI();
}

// -- Navigation
function switchView(viewId) {
    Object.values(views).forEach(v => v.classList.remove('active'));
    document.getElementById(viewId).classList.add('active');
}

document.querySelectorAll('.btn-back').forEach(btn => {
    btn.addEventListener('click', (e) => {
        resetAllUploads();
        switchView(e.target.dataset.target);
        currentMode = null;
    });
});

document.querySelectorAll('.btn-new-analysis').forEach(btn => {
    btn.addEventListener('click', () => {
        resetAllUploads();
        currentMode = null;
        switchView('view-landing');
    });
});

document.getElementById('mode-single').addEventListener('click', () => {
    resetAllUploads();
    currentMode = 'single';
    switchView('view-upload-single');
});

document.getElementById('mode-multi').addEventListener('click', () => {
    resetAllUploads();
    currentMode = 'multi';
    switchView('view-upload-multi');
});

function showError(elementId, msg) {
    const el = document.getElementById(elementId);
    el.textContent = msg;
    el.classList.add('alert', 'alert-error');
    el.classList.remove('hidden');
}

function clearError(elementId) {
    const el = document.getElementById(elementId);
    el.textContent = '';
    el.classList.remove('alert', 'alert-error');
    el.classList.add('hidden');
}

// ============================================================================
// SINGLE APK UPLOAD
// ============================================================================
const fileInputSingle = document.getElementById('apk-file-single');
const btnBrowseSingle = document.getElementById('btn-browse-single');
const dropZoneSingle = document.getElementById('drop-zone-single');
const fileNameSingle = document.getElementById('file-name-single');
const btnAnalyzeSingle = document.getElementById('btn-analyze-single');

btnBrowseSingle.addEventListener('click', () => fileInputSingle.click());

fileInputSingle.addEventListener('change', (e) => {
    if (e.target.files.length > 0) {
        singleFile = e.target.files[0];
        fileNameSingle.textContent = singleFile.name;
        btnAnalyzeSingle.disabled = false;
        clearError('upload-feedback-single');
    }
});

dropZoneSingle.addEventListener('dragover', (e) => { e.preventDefault(); dropZoneSingle.classList.add('dragover'); });
dropZoneSingle.addEventListener('dragleave', () => dropZoneSingle.classList.remove('dragover'));
dropZoneSingle.addEventListener('drop', (e) => {
    e.preventDefault();
    dropZoneSingle.classList.remove('dragover');
    if (e.dataTransfer.files.length > 0) {
        const candidate = e.dataTransfer.files[0];
        if (!candidate.name.toLowerCase().endsWith('.apk')) {
            showError('upload-feedback-single', 'Only .apk files allowed.');
            return;
        }
        singleFile = candidate;
        fileNameSingle.textContent = singleFile.name;
        btnAnalyzeSingle.disabled = false;
        clearError('upload-feedback-single');
    }
});

btnAnalyzeSingle.addEventListener('click', async () => {
    if (!singleFile) return;
    btnAnalyzeSingle.disabled = true;
    resetPipelineUI();
    switchView('view-status');

    try {
        updateStatusPipeline('upload', 'Uploading APK...');
        setScanProgress(10);
        const formData = new FormData();
        formData.append('file', singleFile);

        const uploadRes = await fetch('/api/v1/upload', {
            method: 'POST',
            body: formData
        });

        if (!uploadRes.ok) {
            const err = await uploadRes.json();
            throw new Error(err.detail || 'Upload failed');
        }

        const uploadData = await uploadRes.json();
        currentApkId = uploadData.filename.replace(/\.apk$/i, '');

        updateStatusPipeline('extract', 'Starting scan...');
        setScanProgress(15);
        const jobRes = await fetch('/api/v1/jobs', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ apk_id: currentApkId })
        });

        if (!jobRes.ok) throw new Error('Failed to start analysis job');
        const jobData = await jobRes.json();

        pollSingleJob(jobData.job_id);
    } catch (err) {
        btnAnalyzeSingle.disabled = false;
        showStatusError(err.message);
    }
});

function pollSingleJob(jobId) {
    const interval = setInterval(async () => {
        try {
            const res = await fetch(`/api/v1/jobs/${jobId}`);
            if (!res.ok) throw new Error('Failed to poll job status');
            const job = await res.json();

            setScanProgress(job.progress);
            document.getElementById('status-job-id').textContent = jobId;

            if (job.progress >= 20) updateStatusPipeline('manifest', 'Checking manifest...');
            if (job.progress >= 50) updateStatusPipeline('components', 'Inspecting permissions & code...');
            if (job.progress >= 80) updateStatusPipeline('security', 'Calculating risk score...');

            if (job.status === 'completed') {
                clearInterval(interval);
                fetchSingleResultsAndRender();
            } else if (job.status === 'failed') {
                clearInterval(interval);
                btnAnalyzeSingle.disabled = false;
                showStatusError(job.error || 'Analysis failed');
            }
        } catch (e) {
            clearInterval(interval);
            btnAnalyzeSingle.disabled = false;
            showStatusError(e.message);
        }
    }, 1000);
}

async function fetchSingleResultsAndRender() {
    try {
        updateStatusPipeline('report', 'Generating Dashboard...');
        const res = await fetch(`/api/v1/apk/${currentApkId}`);
        if (!res.ok) throw new Error('Failed to fetch results');
        const data = await res.json();

        renderSingleDashboard(data);
        btnAnalyzeSingle.disabled = false;
        switchView('view-dashboard-single');
    } catch (e) {
        btnAnalyzeSingle.disabled = false;
        showStatusError(e.message);
    }
}

// ============================================================================
// MULTI APK UPLOAD
// ============================================================================
const fileInputMulti = document.getElementById('apk-file-multi');
const btnBrowseMulti = document.getElementById('btn-browse-multi');
const dropZoneMulti = document.getElementById('drop-zone-multi');
const multiFileList = document.getElementById('multi-file-list');
const btnAnalyzeMulti = document.getElementById('btn-analyze-multi');

btnBrowseMulti.addEventListener('click', () => fileInputMulti.click());

function updateMultiFileList() {
    multiFileList.innerHTML = '';
    multiFiles.forEach((f, i) => {
        const div = document.createElement('div');
        div.className = 'file-item';
        div.innerHTML = `<span>${escapeHtml(f.name)} (${(f.size / 1024 / 1024).toFixed(2)} MB)</span>
                         <button type="button" onclick="removeMultiFile(${i})">Remove</button>`;
        multiFileList.appendChild(div);
    });
    btnAnalyzeMulti.disabled = multiFiles.length < 2;
    if (multiFiles.length === 1) {
        showError('upload-feedback-multi', 'Select at least 2 APKs to analyze cross-application ICC chains.');
    } else {
        clearError('upload-feedback-multi');
    }
}

window.removeMultiFile = function(index) {
    multiFiles.splice(index, 1);
    updateMultiFileList();
};

function addMultiFiles(fileList) {
    let skippedDuplicate = false;
    for (const f of fileList) {
        if (!f.name.toLowerCase().endsWith('.apk')) continue;
        const exists = multiFiles.some(
            existing => existing.name === f.name && existing.size === f.size && existing.lastModified === f.lastModified
        );
        if (exists) {
            skippedDuplicate = true;
            continue;
        }
        multiFiles.push(f);
    }
    updateMultiFileList();
    if (skippedDuplicate && multiFiles.length >= 2) {
        showError('upload-feedback-multi', 'Duplicate APK skipped — each APK in Multi-APK mode must be distinct.');
    }
}

fileInputMulti.addEventListener('change', (e) => {
    addMultiFiles(e.target.files);
    fileInputMulti.value = '';
});

dropZoneMulti.addEventListener('dragover', (e) => { e.preventDefault(); dropZoneMulti.classList.add('dragover'); });
dropZoneMulti.addEventListener('dragleave', () => dropZoneMulti.classList.remove('dragover'));
dropZoneMulti.addEventListener('drop', (e) => {
    e.preventDefault();
    dropZoneMulti.classList.remove('dragover');
    addMultiFiles(e.dataTransfer.files);
});

btnAnalyzeMulti.addEventListener('click', async () => {
    if (multiFiles.length === 0) return;
    btnAnalyzeMulti.disabled = true;
    resetPipelineUI();
    switchView('view-status');

    try {
        uploadedApkIds = [];

        for (let i = 0; i < multiFiles.length; i++) {
            updateStatusPipeline('upload', `Uploading file ${i + 1} of ${multiFiles.length}...`);
            setScanProgress(Math.round(((i + 0.5) / multiFiles.length) * 35));
            const formData = new FormData();
            formData.append('file', multiFiles[i]);

            const res = await fetch('/api/v1/upload', { method: 'POST', body: formData });
            if (!res.ok) throw new Error(`Upload failed for ${multiFiles[i].name}`);
            const data = await res.json();
            uploadedApkIds.push(data.filename.replace(/\.apk$/i, ''));
            setScanProgress(Math.round(((i + 1) / multiFiles.length) * 35));
        }

        document.getElementById('status-job-id').textContent = `Multi-APK (${uploadedApkIds.length} APKs)`;
        updateStatusPipeline('icc', 'Checking cross-app links & privilege paths...');
        setScanProgress(60);

        const multiRes = await fetch('/api/v1/research/multi-apk', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ apk_ids: uploadedApkIds })
        });

        if (!multiRes.ok) {
            const errBody = await multiRes.json().catch(() => ({}));
            throw new Error(errBody.detail || 'Multi-APK Analysis failed');
        }
        const multiData = await multiRes.json();

        currentMultiReportId = multiData.report_id;
        updateStatusPipeline('report', 'Building dashboard...');
        setScanProgress(100);

        renderMultiDashboard(multiData);
        btnAnalyzeMulti.disabled = false;
        switchView('view-dashboard-multi');
    } catch (e) {
        btnAnalyzeMulti.disabled = false;
        showStatusError(e.message);
    }
});

// ============================================================================
// UI HELPERS & DASHBOARD RENDERING
// ============================================================================
function updateStatusPipeline(stepId, text) {
    document.getElementById('status-text').textContent = text;
    document.querySelectorAll('.step').forEach(el => el.classList.remove('step-active'));

    const curr = document.getElementById('step-' + stepId);
    if (curr) {
        curr.classList.add('step-active');
        let sibling = curr.previousElementSibling;
        while (sibling) {
            sibling.classList.add('step-done');
            const badge = sibling.querySelector('.badge');
            if (badge) badge.textContent = '✓';
            sibling = sibling.previousElementSibling;
        }
    }
}

function showStatusError(msg) {
    document.getElementById('status-text').textContent = 'Analysis failed';
    const el = document.getElementById('status-error');
    el.textContent = msg;
    el.classList.add('alert', 'alert-error');
    el.classList.remove('hidden');
    const actEl = document.getElementById('status-actions');
    if (actEl) actEl.classList.remove('hidden');
    document.getElementById('status-progress-bar').style.background = 'var(--status-danger)';
}

function createDashboardStructure(containerId, sectionsInfo, onTabSwitch) {
    const container = document.getElementById(containerId);
    container.innerHTML = '';

    const tpl = document.getElementById('tpl-dashboard-content').content.cloneNode(true);
    const navList = tpl.querySelector('.nav-list-dynamic');
    const contentArea = tpl.querySelector('.content-area-dynamic');

    sectionsInfo.forEach((sec, idx) => {
        const li = document.createElement('li');
        const a = document.createElement('a');
        a.href = '#';
        a.textContent = sec.title;
        a.dataset.target = `${containerId}-${sec.id}`;
        a.dataset.sectionId = sec.id;
        if (idx === 0) a.classList.add('active');

        a.addEventListener('click', (e) => {
            e.preventDefault();
            navList.querySelectorAll('a').forEach(link => link.classList.remove('active'));
            a.classList.add('active');
            contentArea.querySelectorAll('.content-section').forEach(s => s.classList.remove('active'));
            document.getElementById(a.dataset.target).classList.add('active');
            if (onTabSwitch) onTabSwitch(sec.id);
        });
        li.appendChild(a);
        navList.appendChild(li);

        const div = document.createElement('div');
        div.id = `${containerId}-${sec.id}`;
        div.className = 'content-section';
        if (idx === 0) div.classList.add('active');
        div.innerHTML = `<h2>${escapeHtml(sec.title)}</h2><div class="sec-body mt-3"></div>`;
        contentArea.appendChild(div);
    });

    container.appendChild(tpl);
    return (id) => document.getElementById(`${containerId}-${id}`).querySelector('.sec-body');
}

function getRiskClass(scoreOrLabel) {
    if (scoreOrLabel === 'N/A' || scoreOrLabel === undefined || scoreOrLabel === null) return '';
    if (typeof scoreOrLabel === 'string') {
        const upper = scoreOrLabel.toUpperCase();
        if (upper === 'CRITICAL' || upper === 'HIGH') return 'risk-high';
        if (upper === 'MEDIUM') return 'risk-medium';
        if (upper === 'LOW' || upper === 'INFO') return 'risk-low';
    }
    const num = Number(scoreOrLabel);
    if (Number.isNaN(num)) return '';
    if (num >= 5) return 'risk-high';
    if (num >= 2) return 'risk-medium';
    return 'risk-low';
}

function renderSingleDashboard(data) {
    const getSec = createDashboardStructure('dashboard-layout-single', [
        { id: 'exec', title: 'Overview' },
        { id: 'permissions', title: 'Permissions' },
        { id: 'manifest', title: 'App Info' },
        { id: 'icc', title: 'Components' },
        { id: 'privacy', title: 'Technical' }
    ]);

    const risk = data.risk_assessment || {};
    const summary = data.plain_summary || {};
    const riskScore = summary.score !== undefined ? summary.score : (risk.overall_score !== undefined ? risk.overall_score : 'N/A');
    const severityLabel = summary.severity_label || risk.severity_label || 'Unknown';
    const verdict = summary.verdict || (Number(riskScore) >= 5 ? 'NOT RECOMMENDED' : 'SAFE TO INSTALL');
    const verdictLevel = summary.verdict_level || (Number(riskScore) >= 5 ? 'high' : (Number(riskScore) >= 2.5 ? 'caution' : 'safe'));
    const verdictHeadline = summary.verdict_headline || 'Static inspection completed without running the app.';
    const reasons = summary.reasons || [];
    const safetyChecks = summary.safety_checks || [];
    const factors = risk.factors || [];

    const perms = (data.permissions || {}).permissions || [];
    const permItems = summary.permission_items || perms.map(p => ({
        name: p.name,
        short_name: (p.name || '').split('.').pop(),
        protection_level: p.protection_level,
        risk: p.risk,
        plain_meaning: ''
    }));
    const comps = data.components || {};
    const allComps = [
        ...(comps.activities || []),
        ...(comps.services || []),
        ...(comps.receivers || []),
        ...(comps.providers || [])
    ];
    const sdks = (data.sdk_findings || {}).findings || [];
    const privFindings = (data.privacy_findings || {}).findings || [];
    const secSignals = (data.security_findings || {}).signals || [];
    const codeIccEvidence = (data.code_icc || {}).evidence || [];

    const reasonsHtml = reasons.length === 0
        ? '<p class="text-muted mt-2">No specific risk reasons recorded.</p>'
        : `<ul class="reason-list">${reasons.map(r => `<li>${escapeHtml(r)}</li>`).join('')}</ul>`;

    const checksHtml = safetyChecks.length === 0
        ? ''
        : `
            <div class="card">
                <h3>Access Summary</h3>
                <div class="grid-3 mt-2">
                    ${safetyChecks.map(c => `
                        <div class="card" style="margin-bottom: 0; padding: 14px;">
                            <div class="text-muted text-small">${escapeHtml(c.label)}</div>
                            <div class="mt-1">
                                <span class="badge badge-${c.safe ? 'safe' : 'warning'}">${escapeHtml(c.status)}</span>
                            </div>
                        </div>
                    `).join('')}
                </div>
            </div>
        `;

    getSec('exec').innerHTML = `
        <div class="verdict-banner verdict-${escapeHtml(verdictLevel)}">
            <div>
                <div class="verdict-title">${escapeHtml(verdict)}</div>
                <div>${escapeHtml(verdictHeadline)}</div>
            </div>
            <div class="metric-card" style="min-width: 150px;">
                <div class="text-muted text-small">Risk Score</div>
                <div class="metric-value ${getRiskClass(severityLabel)}" style="font-size: 2.3rem; margin: 4px 0;">${escapeHtml(riskScore)} / 10</div>
                <div class="text-small">${escapeHtml(severityLabel)} RISK</div>
            </div>
        </div>
        <div class="card">
            <h3>Key Findings</h3>
            ${reasonsHtml}
        </div>
        ${checksHtml}
        <div class="grid-4">
            <div class="card metric-card"><h4>Security</h4><div class="metric-value-sm">${escapeHtml(risk.security_score ?? 0)}</div></div>
            <div class="card metric-card"><h4>Privacy</h4><div class="metric-value-sm">${escapeHtml(risk.privacy_score ?? 0)}</div></div>
            <div class="card metric-card"><h4>Exposure</h4><div class="metric-value-sm">${escapeHtml(risk.exposure_score ?? 0)}</div></div>
            <div class="card metric-card"><h4>Privilege</h4><div class="metric-value-sm">${escapeHtml(risk.privilege_score ?? 0)}</div></div>
        </div>
    `;

    const manifest = data.manifest || {};
    getSec('manifest').innerHTML = `
        <div class="card">
            <table class="data-table">
                <tr><th>Package</th><td>${escapeHtml(manifest.package || 'N/A')}</td></tr>
                <tr><th>Version</th><td>${escapeHtml(manifest.version_name || 'N/A')} (${escapeHtml(manifest.version_code || 'N/A')})</td></tr>
                <tr><th>Min Android SDK</th><td>${escapeHtml(manifest.min_sdk || 'N/A')}</td></tr>
                <tr><th>Target Android SDK</th><td>${escapeHtml(manifest.target_sdk || 'N/A')}</td></tr>
                <tr><th>Shared User ID</th><td>${escapeHtml(manifest.shared_user_id || 'None')}</td></tr>
            </table>
        </div>
    `;

    const permsHtml = permItems.length === 0 ? '<p class="text-muted">This app does not request any permissions.</p>' : `
        <table class="data-table">
            <thead><tr><th>Permission</th><th>What It Means</th><th>Level</th><th>Risk</th></tr></thead>
            <tbody>
                ${permItems.map(p => `<tr>
                    <td><strong>${escapeHtml(p.short_name || p.name)}</strong><div class="text-small text-muted">${escapeHtml(p.name)}</div></td>
                    <td>${escapeHtml(p.plain_meaning || 'Standard app permission.')}</td>
                    <td><span class="badge badge-${String(p.protection_level).toLowerCase() === 'dangerous' ? 'danger' : 'safe'}">${escapeHtml(p.protection_level)}</span></td>
                    <td>${escapeHtml(p.risk)}</td>
                </tr>`).join('')}
            </tbody>
        </table>
    `;
    getSec('permissions').innerHTML = `<div class="card">${permsHtml}</div>`;

    const activities = (comps.activities || []).length;
    const services = (comps.services || []).length;
    const receivers = (comps.receivers || []).length;
    const providers = (comps.providers || []).length;

    const compTable = allComps.length === 0 ? '<p class="text-muted mt-2">No components declared.</p>' : `
        <table class="data-table mt-2">
            <thead><tr><th>Type</th><th>Name</th><th>Exported</th><th>Permission</th></tr></thead>
            <tbody>
                ${allComps.map(c => `<tr>
                    <td>${escapeHtml(c.component_type)}</td>
                    <td>${escapeHtml(c.name)}</td>
                    <td><span class="badge badge-${c.exported === 'true' ? 'warning' : 'safe'}">${escapeHtml(c.exported)}</span></td>
                    <td>${escapeHtml(c.permission || 'None')}</td>
                </tr>`).join('')}
            </tbody>
        </table>
    `;

    const entryPoints = ((data.manifest_icc || data.icc_surface || {}).entry_points) || [];
    const entryPointsHtml = entryPoints.length === 0 ? '<p class="text-muted mt-2">No manifest ICC entry points detected.</p>' : `
        <table class="data-table mt-2">
            <thead><tr><th>Component</th><th>Type</th><th>Label</th><th>Intent Actions</th></tr></thead>
            <tbody>
                ${entryPoints.map(ep => {
                    const actions = (ep.intent_filters || []).flatMap(f => f.actions || []);
                    return `<tr>
                        <td>${escapeHtml(ep.component_name)}</td>
                        <td>${escapeHtml(ep.component_type)}</td>
                        <td>${escapeHtml(ep.label)}</td>
                        <td>${escapeHtml(actions.length ? actions.join(', ') : 'None')}</td>
                    </tr>`;
                }).join('')}
            </tbody>
        </table>
    `;

    const codeIccHtml = codeIccEvidence.length === 0 ? '<p class="text-muted mt-2">No code-level ICC calls detected in DEX.</p>' : `
        <table class="data-table mt-2">
            <thead><tr><th>Operation</th><th>Source Component</th><th>Resolution</th><th>Target / Action</th></tr></thead>
            <tbody>
                ${codeIccEvidence.slice(0, 100).map(ev => `<tr>
                    <td>${escapeHtml(ev.operation)}</td>
                    <td>${escapeHtml(ev.source_component || ev.source_class)}</td>
                    <td>${escapeHtml(ev.target_resolution)}</td>
                    <td>${escapeHtml(ev.target_component || ev.target_package || ev.intent_action || 'Unresolved')}</td>
                </tr>`).join('')}
            </tbody>
        </table>
    `;

    getSec('icc').innerHTML = `
        <div class="alert alert-warning">Single APK mode shows intra-app ICC only. Use Multi-APK mode for cross-app analysis.</div>
        <div class="card">
            <h3>Components (${allComps.length})</h3>
            <p class="text-muted mt-1">Activities: ${activities} | Services: ${services} | Receivers: ${receivers} | Providers: ${providers}</p>
            ${compTable}
        </div>
        <div class="card">
            <h3>Manifest ICC Entry Points (${entryPoints.length})</h3>
            ${entryPointsHtml}
        </div>
        <div class="card">
            <h3>DEX Code-Level ICC Calls (${codeIccEvidence.length})</h3>
            ${codeIccHtml}
        </div>
    `;

    const exportedCount = allComps.filter(c => String(c.exported).toLowerCase() === 'true').length;
    const sdkTable = sdks.length === 0 ? '<p class="text-muted mt-2">No known third-party SDK signatures detected.</p>' : `
        <table class="data-table mt-2">
            <thead><tr><th>SDK Name</th><th>Namespace</th><th>Signature</th><th>Confidence</th></tr></thead>
            <tbody>
                ${sdks.map(s => `<tr>
                    <td>${escapeHtml(s.sdk_name)}</td>
                    <td>${escapeHtml(s.namespace)}</td>
                    <td><code>${escapeHtml(s.matched_signature)}</code></td>
                    <td>${escapeHtml(s.confidence)}</td>
                </tr>`).join('')}
            </tbody>
        </table>
    `;

    const privTable = privFindings.length === 0 ? '<p class="text-muted mt-2">No privacy findings detected.</p>' : `
        <table class="data-table mt-2">
            <thead><tr><th>ID</th><th>Category</th><th>Signal</th><th>Evidence</th><th>Confidence</th></tr></thead>
            <tbody>
                ${privFindings.map(p => `<tr>
                    <td>${escapeHtml(p.finding_id)}</td>
                    <td>${escapeHtml(p.category)}</td>
                    <td>${escapeHtml(p.signal)}</td>
                    <td>${escapeHtml(p.evidence)}</td>
                    <td>${escapeHtml(p.confidence)}</td>
                </tr>`).join('')}
            </tbody>
        </table>
    `;

    const secTable = secSignals.length === 0 ? '<p class="text-muted mt-2">No security signals detected.</p>' : `
        <table class="data-table mt-2">
            <thead><tr><th>ID</th><th>Category</th><th>Signal</th><th>Evidence</th><th>Confidence</th></tr></thead>
            <tbody>
                ${secSignals.map(s => `<tr>
                    <td>${escapeHtml(s.signal_id)}</td>
                    <td>${escapeHtml(s.category)}</td>
                    <td>${escapeHtml(s.signal)}</td>
                    <td>${escapeHtml(s.evidence)}</td>
                    <td>${escapeHtml(s.confidence)}</td>
                </tr>`).join('')}
            </tbody>
        </table>
    `;

    getSec('privacy').innerHTML = `
        <div class="card">
            <h3>Third-Party SDKs Detected (${sdks.length})</h3>
            ${sdkTable}
        </div>
        <div class="card">
            <h3>Privacy Findings (${privFindings.length})</h3>
            ${privTable}
        </div>
        <div class="card">
            <h3>Security Signals (${secSignals.length}) — Exported Components: ${exportedCount}</h3>
            ${secTable}
        </div>
    `;

    document.getElementById('btn-report-single').onclick = () => {
        window.open(`/api/v1/apk/${currentApkId}/report`, '_blank');
    };
}

function renderMultiDashboard(data) {
    let graphRendered = false;
    const getSec = createDashboardStructure(
        'dashboard-layout-multi',
        [
            { id: 'exec', title: 'Overview' },
            { id: 'graph', title: 'App Graph' },
            { id: 'chains', title: 'Intent Chains' },
            { id: 'escalation', title: 'Privilege Risks' }
        ],
        (secId) => {
            if (secId === 'graph') {
                if (!graphRendered) {
                    renderVisGraph(data.graph);
                    graphRendered = true;
                } else if (activeVisNetwork) {
                    activeVisNetwork.redraw();
                    activeVisNetwork.fit();
                }
            }
        }
    );

    const apps = data.applications || [];
    const graph = data.graph || {};
    const chains = data.chains || [];
    const candidates = data.privilege_candidates || [];
    const summary = data.plain_summary || {};
    const edges = graph.edges || [];
    const nodes = Array.isArray(graph.nodes) ? graph.nodes : Object.values(graph.nodes || {});

    const multiVerdict = summary.verdict || (candidates.length > 0 ? 'CROSS-APP RISK DETECTED' : 'NO CROSS-APP MISUSE DETECTED');
    const multiLevel = summary.verdict_level || (candidates.length > 0 ? 'high' : 'safe');
    const multiHeadline = summary.verdict_headline || 'Cross-application static ICC inspection completed.';
    const multiReasons = summary.reasons || [];
    const multiReasonsHtml = multiReasons.length === 0
        ? ''
        : `<div class="card"><h3>Key Takeaways</h3><ul class="reason-list">${multiReasons.map(r => `<li>${escapeHtml(r)}</li>`).join('')}</ul></div>`;

    getSec('exec').innerHTML = `
        <div class="verdict-banner verdict-${escapeHtml(multiLevel)}">
            <div>
                <div class="verdict-title">${escapeHtml(multiVerdict)}</div>
                <div>${escapeHtml(multiHeadline)}</div>
            </div>
            <div class="metric-card" style="min-width: 160px;">
                <div class="text-muted text-small">Highest App Risk</div>
                <div class="metric-value ${getRiskClass(summary.highest_app_risk ?? 0)}" style="font-size: 2.1rem; margin: 4px 0;">${escapeHtml(summary.highest_app_risk ?? 0)} / 10</div>
                <div class="text-small">${candidates.length} Escalation Path${candidates.length === 1 ? '' : 's'}</div>
            </div>
        </div>
        ${multiReasonsHtml}
        <div class="grid-4">
            <div class="card metric-card"><h4>Analyzed APKs</h4><div class="metric-value-sm">${apps.length}</div></div>
            <div class="card metric-card"><h4>Component Nodes</h4><div class="metric-value-sm">${graph.nodes_count ?? nodes.length}</div></div>
            <div class="card metric-card"><h4>Cross-App Edges</h4><div class="metric-value-sm">${graph.cross_app_edges_count ?? edges.filter(e => e.is_cross_app).length}</div></div>
            <div class="card metric-card"><h4>Escalation Candidates</h4><div class="metric-value-sm ${candidates.length > 0 ? 'risk-high' : 'risk-low'}">${candidates.length}</div></div>
        </div>
        <div class="card">
            <h3>Analyzed Apps (${apps.length})</h3>
            <table class="data-table mt-2">
                <thead><tr><th>#</th><th>Package Name</th><th>Components</th><th>Permissions</th><th>Risk (/10)</th><th>Severity</th></tr></thead>
                <tbody>
                    ${apps.map((a, idx) => `<tr>
                        <td>${idx + 1}</td>
                        <td>${escapeHtml(a.package_name)}</td>
                        <td>${escapeHtml(a.components_count ?? 'N/A')}</td>
                        <td>${escapeHtml(a.permissions_count ?? 'N/A')}</td>
                        <td class="${getRiskClass(a.severity_label || a.risk_score)}">${escapeHtml(a.risk_score)} / 10</td>
                        <td>${escapeHtml(a.severity_label || 'N/A')}</td>
                    </tr>`).join('')}
                </tbody>
            </table>
        </div>
    `;

    const edgesTable = edges.length === 0 ? '<p class="text-muted mt-2">No static DEX ICC edges matched between components.</p>' : `
        <table class="data-table mt-2">
            <thead><tr><th>Source</th><th>Target</th><th>Action / Match</th><th>Cross-App</th></tr></thead>
            <tbody>
                ${edges.slice(0, 50).map(e => `<tr>
                    <td>${escapeHtml(e.source)}</td>
                    <td>${escapeHtml(e.target)}</td>
                    <td>${escapeHtml(e.intent_action || e.manifest_matching_evidence || 'Explicit')}</td>
                    <td><span class="badge badge-${e.is_cross_app ? 'warning' : 'safe'}">${e.is_cross_app ? 'Yes' : 'Intra-App'}</span></td>
                </tr>`).join('')}
            </tbody>
        </table>
    `;

    const hasDisconnected = nodes.length > 0 && edges.length > 0 && (() => {
        const connected = new Set();
        edges.forEach(e => { connected.add(e.source); connected.add(e.target); });
        return nodes.some(n => !connected.has(n.id));
    })();

    getSec('graph').innerHTML = `
        <div class="card">
            <div class="flex-between" style="flex-wrap: wrap; gap: 10px;">
                <p class="text-muted">Nodes: ${nodes.length} | Edges: ${edges.length} | Cross-App: ${graph.cross_app_edges_count ?? edges.filter(e => e.is_cross_app).length} | External / System Intents: ${graph.unresolved_outbound_count ?? 0}</p>
                ${hasDisconnected ? `
                    <label class="text-small" style="display: inline-flex; align-items: center; gap: 6px; cursor: pointer;">
                        <input type="checkbox" id="toggle-show-all-nodes">
                        <span>Show all ${nodes.length} components</span>
                    </label>
                ` : ''}
            </div>
            <div class="graph-legend">
                <span class="legend-item"><span class="legend-swatch" style="background: var(--accent-blue);"></span> Boxes = App components (colored per app)</span>
                <span class="legend-item"><span class="legend-swatch" style="background: var(--status-warn);"></span> Amber arrow = Cross-app call</span>
                <span class="legend-item">${edges.length === 0 ? 'No cross-app links found — components grouped by app' : 'Use the bottom controls to pan, zoom, or reset view'}</span>
            </div>
        </div>
        <div id="icc-graph-container"></div>
        <div class="card mt-3">
            <h3>Static ICC Edges (${edges.length})</h3>
            ${edgesTable}
        </div>
    `;

    const showAllToggle = document.getElementById('toggle-show-all-nodes');
    if (showAllToggle) {
        showAllToggle.addEventListener('change', () => {
            renderVisGraph(data.graph, showAllToggle.checked);
        });
    }

    const chainsHtml = chains.length === 0
        ? '<div class="card"><p class="text-muted">No ICC chains discovered across the uploaded APKs.</p></div>'
        : chains.map((c, i) => {
            const hops = c.hops || c.packages || c.apps || [];
            return `
                <div class="card mt-2">
                    <h4>Chain #${i + 1} (Order ${escapeHtml(c.order)})</h4>
                    <p class="mt-2 text-emphasis">${hops.map(escapeHtml).join(' &rarr; ')}</p>
                </div>
            `;
        }).join('');
    getSec('chains').innerHTML = chainsHtml;

    const candHtml = candidates.length === 0
        ? '<div class="card"><p class="text-muted">No structural privilege escalation candidates found.</p></div>'
        : candidates.map(c => {
            const candId = c.candidate_id || c.id || '';
            const srcApp = c.source_package || c.source_app || 'N/A';
            const tgtPkg = c.target_privileged_package || c.target_app || 'N/A';
            const tgtComp = c.target_privileged_component || c.target_component || 'N/A';
            const elevPerms = (c.relevant_requested_permissions || []).join(', ') || 'None listed';
            return `
                <div class="card mt-2">
                    <h4>Candidate ID: ${escapeHtml(candId)}</h4>
                    <table class="data-table mt-2">
                        <tr><th>Source App</th><td>${escapeHtml(srcApp)}</td></tr>
                        <tr><th>Target Package</th><td>${escapeHtml(tgtPkg)}</td></tr>
                        <tr><th>Target Component</th><td>${escapeHtml(tgtComp)}</td></tr>
                        <tr><th>Elevated Permissions</th><td>${escapeHtml(elevPerms)}</td></tr>
                        <tr><th>Reasoning</th><td>${escapeHtml(c.reasoning)}</td></tr>
                        <tr><th>Limitations</th><td>${escapeHtml(c.uncertainty_limitations || 'Static evidence only')}</td></tr>
                    </table>
                </div>
            `;
        }).join('');

    getSec('escalation').innerHTML = `
        <div class="alert alert-warning">
            These represent static structural capabilities that could potentially be abused to escalate privileges. They are not confirmed runtime exploits.
        </div>
        ${candHtml}
    `;

    document.getElementById('btn-report-multi').onclick = () => {
        window.open(`/api/v1/research/multi-apk/${currentMultiReportId}/report`, '_blank');
    };
}

function renderVisGraph(graphData, showAllNodes = false) {
    const container = document.getElementById('icc-graph-container');
    if (!container || !graphData || !window.vis) return;
    lastMultiGraphData = graphData;
    const isDark = document.documentElement.getAttribute('data-theme') === 'dark';

    if (activeVisNetwork) {
        activeVisNetwork.destroy();
        activeVisNetwork = null;
    }

    const allNodes = Array.isArray(graphData.nodes)
        ? graphData.nodes
        : Object.values(graphData.nodes || {});
    const rawEdges = graphData.edges || [];

    if (allNodes.length === 0) {
        container.innerHTML = '<div style="padding: 24px; color: var(--text-muted);">No component nodes available to visualize.</div>';
        return;
    }

    const connectedIds = new Set();
    rawEdges.forEach(e => {
        const s = e.source || (e.source_node && e.source_node.id);
        const t = e.target || (e.target_node && e.target_node.id);
        if (s) connectedIds.add(s);
        if (t) connectedIds.add(t);
    });

    const hasEdges = rawEdges.length > 0;
    const visibleNodes = (hasEdges && !showAllNodes && connectedIds.size > 0)
        ? allNodes.filter(n => connectedIds.has(n.id))
        : allNodes;

    const palette = isDark
        ? [
            { bg: '#0369a1', border: '#38bdf8', font: '#f8fafc' },
            { bg: '#4338ca', border: '#818cf8', font: '#f8fafc' },
            { bg: '#047857', border: '#34d399', font: '#f8fafc' },
            { bg: '#b45309', border: '#fbbf24', font: '#f8fafc' }
        ]
        : [
            { bg: '#e0f2fe', border: '#0284c7', font: '#0f172a' },
            { bg: '#eef2ff', border: '#4f46e5', font: '#0f172a' },
            { bg: '#ecfdf5', border: '#059669', font: '#0f172a' },
            { bg: '#fffbeb', border: '#d97706', font: '#0f172a' }
        ];

    const pkgColorMap = {};
    const pkgOrder = [];
    const pkgRowCounter = {};
    let colorIdx = 0;

    // Assign deterministic BFS levels when edges exist (safe even with cycles)
    const nodeLevels = {};
    if (hasEdges) {
        const incomingCount = {};
        const adj = {};
        visibleNodes.forEach(n => { incomingCount[n.id] = 0; adj[n.id] = []; });
        rawEdges.forEach(e => {
            const s = e.source || (e.source_node && e.source_node.id);
            const t = e.target || (e.target_node && e.target_node.id);
            if (s && t && s !== t && adj[s] && incomingCount[t] !== undefined) {
                adj[s].push(t);
                incomingCount[t] += 1;
            }
        });
        const queue = [];
        visibleNodes.forEach(n => {
            if (incomingCount[n.id] === 0) {
                nodeLevels[n.id] = 0;
                queue.push(n.id);
            }
        });
        if (queue.length === 0 && visibleNodes.length > 0) {
            nodeLevels[visibleNodes[0].id] = 0;
            queue.push(visibleNodes[0].id);
        }
        while (queue.length > 0) {
            const cur = queue.shift();
            const nextLvl = (nodeLevels[cur] || 0) + 1;
            for (const nxt of (adj[cur] || [])) {
                if (nodeLevels[nxt] === undefined) {
                    nodeLevels[nxt] = nextLvl;
                    queue.push(nxt);
                }
            }
        }
    }

    const nodes = new vis.DataSet(visibleNodes.map(n => {
        const pkg = n.package || 'unknown';
        if (!pkgColorMap[pkg]) {
            pkgColorMap[pkg] = palette[colorIdx % palette.length];
            pkgOrder.push(pkg);
            pkgRowCounter[pkg] = 0;
            colorIdx++;
        }
        const pkgCol = pkgOrder.indexOf(pkg);
        const row = pkgRowCounter[pkg]++;
        const scheme = pkgColorMap[pkg];
        const compShort = (n.component_name || '').split('.').pop() || n.id;
        const compType = n.component_type ? `[${n.component_type}] ` : '';

        const nodeCfg = {
            id: n.id,
            label: `${pkg}\n${compType}${compShort}`,
            title: `Package: ${pkg}\nComponent: ${n.component_name || ''}\nType: ${n.component_type || ''}\nExported: ${n.exported || 'unknown'}`,
            color: {
                background: scheme.bg,
                border: scheme.border,
                highlight: { background: scheme.bg, border: scheme.border }
            },
            font: { color: scheme.font, size: 13, face: 'Inter, Segoe UI, sans-serif', bold: false },
            shape: 'box',
            margin: 12,
            borderWidth: 2
        };

        if (hasEdges) {
            nodeCfg.level = nodeLevels[n.id] !== undefined ? nodeLevels[n.id] : 0;
        } else {
            nodeCfg.x = pkgCol * 320;
            nodeCfg.y = row * 85;
            nodeCfg.fixed = { x: false, y: false };
        }
        return nodeCfg;
    }));

    // Deduplicate identical visual edges and shorten overly long labels
    const seenEdgeKeys = new Set();
    const edgeItems = [];
    rawEdges.forEach(e => {
        const fromId = e.source || (e.source_node && e.source_node.id);
        const toId = e.target || (e.target_node && e.target_node.id);
        const rawLabel = e.intent_action || e.manifest_matching_evidence || '';
        const fullLabel = rawLabel.replace(/^Matched action:\s*/i, '');
        const key = `${fromId}->${toId}:${fullLabel}`;
        if (seenEdgeKeys.has(key)) return;
        seenEdgeKeys.add(key);

        const shortLabel = fullLabel.length > 34 ? `${fullLabel.slice(0, 31)}...` : fullLabel;
        edgeItems.push({
            from: fromId,
            to: toId,
            label: shortLabel,
            title: fullLabel || 'ICC Call',
            arrows: { to: { enabled: true, scaleFactor: 1.1 } },
            width: e.is_cross_app ? 2.6 : 1.6,
            color: { color: e.is_cross_app ? (isDark ? '#fbbf24' : '#d97706') : '#64748b' },
            font: {
                color: isDark ? '#f8fafc' : '#0f172a',
                size: 12,
                align: 'top',
                vadjust: -10,
                background: isDark ? '#0f172a' : '#ffffff',
                strokeWidth: 0
            }
        });
    });

    const edges = new vis.DataSet(edgeItems);
    const options = {
        layout: hasEdges
            ? {
                hierarchical: {
                    enabled: true,
                    direction: 'LR',
                    sortMethod: 'hubsize',
                    levelSeparation: 440,
                    nodeSpacing: 150,
                    treeSpacing: 180
                }
            }
            : { improvedLayout: false },
        edges: {
            smooth: { enabled: true, type: 'curvedCW', roundness: 0.08 }
        },
        physics: { enabled: false },
        interaction: {
            hover: true,
            navigationButtons: true,
            zoomView: false,
            dragView: false,
            dragNodes: true,
            keyboard: false
        }
    };

    activeVisNetwork = new vis.Network(container, { nodes, edges }, options);
    setTimeout(() => {
        if (activeVisNetwork) {
            activeVisNetwork.redraw();
            activeVisNetwork.fit({ animation: false });
        }
    }, 60);
}
