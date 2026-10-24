/**
 * Argus Dashboard Client-Side Telemetry & Polling Script
 */

let currentTab = 'alerts';
let pollInterval = null;
let searchTimeout = null;
let loadedAlerts = [];
let selectedAlertId = null;
let lastActiveElement = null;
const sessionChecklist = {};

// Escape HTML utility to prevent XSS
function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}

function formatDate(isoStr) {
    if (!isoStr) return '-';
    try {
        const d = new Date(isoStr);
        return d.toISOString().replace('T', ' ').substring(0, 19);
    } catch (e) {
        return isoStr;
    }
}

function switchTab(tabId) {
    currentTab = tabId;
    document.querySelectorAll('.tab-button').forEach(btn => btn.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(content => content.classList.remove('active'));

    const activeBtn = document.getElementById(`tab-btn-${tabId}`);
    const activeContent = document.getElementById(`tab-${tabId}`);
    if (activeBtn) activeBtn.classList.add('active');
    if (activeContent) activeContent.classList.add('active');

    if (tabId === 'history') {
        loadHistory();
    }
}

function updateClock() {
    const clockEl = document.getElementById('live-clock');
    if (clockEl) {
        const now = new Date();
        clockEl.innerText = now.toUTCString().replace('GMT', 'UTC');
    }
}

function updateHealthUI(data) {
    if (!data) return;
    const statusText = document.getElementById('monitor-status-text');
    const statusDot = document.getElementById('status-dot');
    const ifaceText = document.getElementById('hdr-iface');
    const uptimeText = document.getElementById('hdr-uptime');
    const banner = document.getElementById('system-banner');
    const bannerMsg = document.getElementById('banner-message');

    const statusPill = document.getElementById('monitor-status-pill');

    if (statusText) statusText.innerText = data.status || 'RUNNING';
    if (ifaceText) ifaceText.innerText = data.interface || 'auto';

    if (uptimeText && typeof data.uptime_seconds === 'number') {
        uptimeText.innerText = `${Math.round(data.uptime_seconds)}s`;
    }

    if (data.status === 'RUNNING') {
        if (statusPill) {
            statusPill.style.backgroundColor = 'var(--status-green-bg)';
            statusPill.style.borderColor = 'var(--status-green-border)';
            statusPill.style.color = 'var(--status-green)';
        }
        if (statusDot) {
            statusDot.style.backgroundColor = 'var(--status-green)';
            statusDot.style.boxShadow = 'none';
        }
        if (banner) banner.classList.add('hidden');
    } else if (data.status === 'ERROR') {
        if (statusPill) {
            statusPill.style.backgroundColor = 'var(--status-red-bg)';
            statusPill.style.borderColor = 'var(--status-red-border)';
            statusPill.style.color = 'var(--status-red)';
        }
        if (statusDot) {
            statusDot.style.backgroundColor = 'var(--status-red)';
            statusDot.style.boxShadow = 'none';
        }
        if (banner && bannerMsg) {
            bannerMsg.innerText = data.sniffer_error || 'Capture error or permission failure';
            banner.classList.remove('hidden');
        }
    } else {
        if (statusPill) {
            statusPill.style.backgroundColor = 'var(--bg-surface-subtle)';
            statusPill.style.borderColor = 'var(--border-subtle)';
            statusPill.style.color = 'var(--text-secondary)';
        }
        if (statusDot) {
            statusDot.style.backgroundColor = 'var(--text-disabled)';
            statusDot.style.boxShadow = 'none';
        }
    }
}

function updateStatsUI(statsData) {
    if (!statsData) return;
    const db = statsData.database || {};
    const met = statsData.metrics || {};

    const elBindings = document.getElementById('kpi-bindings-count');
    const elTabBindings = document.getElementById('tab-count-bindings');
    if (elBindings) elBindings.innerText = db.total_bindings || 0;
    if (elTabBindings) elTabBindings.innerText = db.total_bindings || 0;

    const elAlerts = document.getElementById('kpi-alerts-total');
    const elTabAlerts = document.getElementById('tab-count-alerts');
    if (elAlerts) elAlerts.innerText = db.total_alerts || 0;
    if (elTabAlerts) elTabAlerts.innerText = db.total_alerts || 0;

    const sev = db.alerts_by_severity || {};
    const elCrit = document.getElementById('kpi-alerts-critical');
    const elHigh = document.getElementById('kpi-alerts-high');
    if (elCrit) elCrit.innerText = `${sev.CRITICAL || 0} CRIT`;
    if (elHigh) elHigh.innerText = `${sev.HIGH || 0} HIGH`;

    const elParsed = document.getElementById('kpi-packets-parsed');
    const elCaptured = document.getElementById('kpi-packets-captured');
    const elMalformed = document.getElementById('kpi-malformed-count');
    if (elParsed) elParsed.innerText = met.packets_parsed || 0;
    if (elCaptured) elCaptured.innerText = met.packets_captured || 0;
    if (elMalformed) elMalformed.innerText = met.malformed_packets || 0;

    const elQueueDepth = document.getElementById('kpi-queue-depth');
    const elQueueDrops = document.getElementById('kpi-queue-drops');
    if (elQueueDepth) elQueueDepth.innerText = met.current_queue_depth || 0;
    if (elQueueDrops) elQueueDrops.innerText = met.queue_drops || 0;
}

function renderAlertsTable(items) {
    const tbody = document.getElementById('alerts-table-body');
    const emptyState = document.getElementById('alerts-empty-state');
    const table = document.getElementById('alerts-table');
    if (!tbody) return;

    loadedAlerts = items || [];

    if (!items || items.length === 0) {
        tbody.innerHTML = '';
        if (table) table.classList.add('hidden');
        if (emptyState) emptyState.classList.remove('hidden');
        if (selectedAlertId !== null) {
            updateGuidanceDrawerOnRefresh();
        }
        return;
    }

    if (table) table.classList.remove('hidden');
    if (emptyState) emptyState.classList.add('hidden');

    tbody.innerHTML = items.map(a => {
        const isSelected = selectedAlertId !== null && a.id === selectedAlertId;
        const rowClass = isSelected ? 'selected-alert-row' : '';
        return `
        <tr class="${rowClass}" id="alert-row-${escapeHtml(a.id)}">
            <td>${formatDate(a.timestamp)}</td>
            <td><span class="sev-badge sev-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span></td>
            <td><strong>${escapeHtml(a.alert_type)}</strong></td>
            <td class="ip-cell">${escapeHtml(a.ip_address || '-')}</td>
            <td class="mac-cell">${escapeHtml(a.mac_address || '-')}</td>
            <td>${escapeHtml(a.description)}</td>
            <td class="text-right"><strong>${a.occurrence_count || 1}</strong></td>
            <td class="text-center">
                <button class="btn-guidance ${isSelected ? 'active' : ''}" id="btn-guidance-${escapeHtml(a.id)}" onclick="openAlertGuidance(${escapeHtml(JSON.stringify(a.id))}, this)" title="View recommended actions and investigative guidance" aria-label="View guidance for alert ${escapeHtml(a.id)}">
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                        <circle cx="12" cy="12" r="10"/>
                        <line x1="12" y1="16" x2="12" y2="12"/>
                        <line x1="12" y1="8" x2="12.01" y2="8"/>
                    </svg>
                    <span>Guidance</span>
                </button>
            </td>
        </tr>
    `;
    }).join('');

    if (selectedAlertId !== null) {
        updateGuidanceDrawerOnRefresh();
    }
}

function openAlertGuidance(alertId, triggerEl) {
    selectedAlertId = alertId;
    lastActiveElement = triggerEl || document.activeElement;

    // Highlight row and button in table
    document.querySelectorAll('#alerts-table-body tr').forEach(tr => tr.classList.remove('selected-alert-row'));
    document.querySelectorAll('.btn-guidance').forEach(btn => btn.classList.remove('active'));
    const row = document.getElementById(`alert-row-${alertId}`);
    const btn = document.getElementById(`btn-guidance-${alertId}`);
    if (row) row.classList.add('selected-alert-row');
    if (btn) btn.classList.add('active');

    const alert = loadedAlerts.find(a => a.id === alertId);
    const drawer = document.getElementById('guidance-drawer');
    const backdrop = document.getElementById('guidance-drawer-backdrop');

    if (!alert) {
        if (drawer) {
            renderMissingAlertDrawer();
            drawer.classList.remove('hidden');
            drawer.setAttribute('aria-hidden', 'false');
        }
        if (backdrop) backdrop.classList.remove('hidden');
        return;
    }

    renderAlertGuidanceDrawer(alert, loadedAlerts);

    if (drawer) {
        drawer.classList.remove('hidden');
        drawer.setAttribute('aria-hidden', 'false');
    }
    if (backdrop) backdrop.classList.remove('hidden');
    document.body.classList.add('drawer-open');

    const closeBtn = document.getElementById('drawer-close-btn');
    if (closeBtn) closeBtn.focus();
}

function closeAlertGuidance() {
    selectedAlertId = null;
    const drawer = document.getElementById('guidance-drawer');
    const backdrop = document.getElementById('guidance-drawer-backdrop');
    if (drawer) {
        drawer.classList.add('hidden');
        drawer.setAttribute('aria-hidden', 'true');
    }
    if (backdrop) backdrop.classList.add('hidden');
    document.body.classList.remove('drawer-open');

    document.querySelectorAll('#alerts-table-body tr').forEach(tr => tr.classList.remove('selected-alert-row'));
    document.querySelectorAll('.btn-guidance').forEach(btn => btn.classList.remove('active'));

    if (lastActiveElement && typeof lastActiveElement.focus === 'function') {
        lastActiveElement.focus();
    }
}

function updateGuidanceDrawerOnRefresh() {
    if (selectedAlertId === null) return;
    const alert = loadedAlerts.find(a => a.id === selectedAlertId);
    if (alert) {
        renderAlertGuidanceDrawer(alert, loadedAlerts);
    } else {
        renderMissingAlertDrawer();
    }
}

function renderMissingAlertDrawer() {
    const content = document.getElementById('drawer-content');
    if (!content) return;
    content.innerHTML = `
        <div class="drawer-notice-box">
            <div class="notice-icon">
                <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <circle cx="12" cy="12" r="10"/>
                    <line x1="12" y1="8" x2="12" y2="12"/>
                    <line x1="12" y1="16" x2="12.01" y2="16"/>
                </svg>
            </div>
            <h4>Alert Not in Current View</h4>
            <p>This alert is no longer present in the active filtered view or has been purged by database retention.</p>
            <button class="btn-primary" onclick="closeAlertGuidance()">Close Guidance Panel</button>
        </div>
    `;
}

function toggleChecklistItem(alertId, index, isChecked) {
    if (!sessionChecklist[alertId]) {
        sessionChecklist[alertId] = new Set();
    }
    if (isChecked) {
        sessionChecklist[alertId].add(index);
    } else {
        sessionChecklist[alertId].delete(index);
    }
}

function renderAlertGuidanceDrawer(alert, allAlerts) {
    if (!window.ArgusRecommendations || typeof window.ArgusRecommendations.getAlertRecommendation !== 'function') {
        console.error('ArgusRecommendations module is not loaded.');
        return;
    }

    const rec = window.ArgusRecommendations.getAlertRecommendation(alert, allAlerts);

    // Update Header Badges
    const sevBadge = document.getElementById('drawer-severity-badge');
    const typeBadge = document.getElementById('drawer-type-badge');
    if (sevBadge) {
        sevBadge.className = `sev-badge sev-${escapeHtml(rec.severity)}`;
        sevBadge.innerText = rec.severity;
    }
    if (typeBadge) {
        typeBadge.className = `badge-tag ${rec.severity === 'CRITICAL' ? 'tag-critical' : 'tag-high'}`;
        typeBadge.innerText = rec.alertType;
    }

    const content = document.getElementById('drawer-content');
    if (!content) return;

    const checkedSet = sessionChecklist[alert.id] || new Set();

    // Comparison Card
    const comp = rec.comparison;
    const comparisonHtml = `
        <div class="comparison-card">
            <div class="comp-item">
                <span class="comp-label">TARGET IP</span>
                <span class="comp-val ip-cell">${escapeHtml(comp.targetIp)}</span>
            </div>
            <div class="comp-item">
                <span class="comp-label">CLAIMED MAC</span>
                <span class="comp-val mac-cell">${escapeHtml(comp.claimedMac)}</span>
            </div>
            <div class="comp-item">
                <span class="comp-label">${comp.isGateway ? 'EXPECTED GATEWAY MAC' : 'PREVIOUS KNOWN MAC'}</span>
                <span class="comp-val mac-cell ${comp.previousMac ? '' : 'text-muted'}">${escapeHtml(comp.previousMac || 'Not recorded / First observation')}</span>
            </div>
            <div class="comp-item">
                <span class="comp-label">TIMESTAMP (UTC)</span>
                <span class="comp-val">${formatDate(alert.timestamp)}</span>
            </div>
            <div class="comp-item">
                <span class="comp-label">OCCURRENCES</span>
                <span class="comp-val"><strong>${alert.occurrence_count || 1}</strong></span>
            </div>
            <div class="comp-item">
                <span class="comp-label">DETECTION RULE</span>
                <span class="comp-val"><code>${escapeHtml(comp.ruleId || 'ARGUS-INSPECTOR')}</code></span>
            </div>
        </div>
    `;

    // Related Alerts section
    let relatedHtml = '';
    if (rec.relatedAlerts && rec.relatedAlerts.length > 0) {
        relatedHtml = `
            <div class="guidance-section">
                <h4 class="section-title">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/></svg>
                    Cross-Alert Correlation (${rec.relatedAlerts.length} Related)
                </h4>
                <div class="related-alerts-list">
                    ${rec.relatedAlerts.map(rel => `
                        <div class="related-alert-card" onclick="openAlertGuidance(${escapeHtml(JSON.stringify(rel.id))}, this)">
                            <div class="related-header">
                                <span class="sev-badge sev-${escapeHtml(rel.severity)}">${escapeHtml(rel.severity)}</span>
                                <strong>${escapeHtml(rel.alert_type)}</strong>
                                <span class="text-muted">${formatDate(rel.timestamp)}</span>
                            </div>
                            <div class="related-reason">${escapeHtml(rel.explanation)}</div>
                        </div>
                    `).join('')}
                </div>
            </div>
        `;
    } else {
        relatedHtml = `
            <div class="guidance-section">
                <h4 class="section-title">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/></svg>
                    Cross-Alert Correlation
                </h4>
                <div class="empty-correlation">No related alerts sharing IP, MAC, or close time window found in current loaded dataset.</div>
            </div>
        `;
    }

    // Default standard checklist items
    const checklistItems = [
        `Confirm MAC ownership in DHCP lease history or asset management database`,
        `Inspect switch MAC address table to verify physical port and VLAN location`,
        `Check for authorized router failover, hypervisor vMotion, or planned maintenance`,
        `Review concurrent ARGUS alerts and system pipeline health`,
        `Preserve alert evidence before making any network configuration modifications`
    ];

    content.innerHTML = `
        <!-- Suggested Response Directive Banner -->
        <div class="suggested-banner sev-${escapeHtml(rec.severity)}">
            <div class="suggested-icon">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                    <line x1="12" y1="8" x2="12" y2="12"/>
                    <line x1="12" y1="16" x2="12.01" y2="16"/>
                </svg>
            </div>
            <div class="suggested-content">
                <span class="suggested-kicker">OPERATIONAL RESPONSE DIRECTIVE</span>
                <h4 class="suggested-headline">${escapeHtml(rec.summary)}</h4>
            </div>
        </div>

        <!-- Telemetry Comparison Card -->
        ${comparisonHtml}

        <!-- 1. What this means -->
        <div class="guidance-section">
            <h4 class="section-title">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
                What This Alert Means
            </h4>
            <p class="section-text">${escapeHtml(rec.meaning)}</p>
        </div>

        <!-- 2. Risk Assessment -->
        <div class="guidance-section">
            <h4 class="section-title">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
                Risk Assessment
            </h4>
            <p class="section-text">${escapeHtml(rec.risk)}</p>
        </div>

        <!-- 3. Recommended Next Steps -->
        <div class="guidance-section">
            <h4 class="section-title">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="9 11 12 14 22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg>
                Recommended Next Steps
            </h4>
            <ol class="steps-list">
                ${rec.steps.map(step => `<li>${escapeHtml(step)}</li>`).join('')}
            </ol>
        </div>

        <!-- 4. How to Verify -->
        <div class="guidance-section">
            <h4 class="section-title">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
                How to Verify Legitimate Behavior
            </h4>
            <ul class="verify-list">
                ${rec.verification.map(v => `<li>${escapeHtml(v)}</li>`).join('')}
            </ul>
        </div>

        <!-- 5. What to Avoid -->
        <div class="guidance-section avoid-section">
            <div class="callout-box avoid-box">
                <div class="callout-header">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>
                    <strong>Actions to Avoid (Safety Warning)</strong>
                </div>
                <ul class="callout-list">
                    ${rec.avoid.map(a => `<li>${escapeHtml(a)}</li>`).join('')}
                </ul>
            </div>
        </div>

        <!-- 6. When to Escalate -->
        <div class="guidance-section">
            <div class="callout-box escalate-box">
                <div class="callout-header">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="18 15 12 9 6 15"/></svg>
                    <strong>Escalation Criteria</strong>
                </div>
                <p class="callout-text">${escapeHtml(rec.escalateWhen)}</p>
            </div>
        </div>

        <!-- 7. Cross Alert Correlation -->
        ${relatedHtml}

        <!-- 8. Evidence & Forensic Records to Preserve -->
        <div class="guidance-section">
            <h4 class="section-title">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="18" rx="2" ry="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/></svg>
                Evidence to Preserve
            </h4>
            <ul class="verify-list">
                ${rec.evidenceToPreserve.map(e => `<li>${escapeHtml(e)}</li>`).join('')}
            </ul>
        </div>

        <!-- 9. Operational Caveats / Uncertainty -->
        <div class="guidance-section">
            <div class="callout-box caveat-box">
                <div class="callout-header">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
                    <strong>Operational Caveats &amp; Uncertainty</strong>
                </div>
                <p class="callout-text">${escapeHtml(rec.caveat)}</p>
            </div>
        </div>

        <!-- 10. Administrator Investigation Checklist (Session State) -->
        <div class="guidance-section">
            <h4 class="section-title">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg>
                Investigation Checklist
                <span class="checklist-badge">Session Only</span>
            </h4>
            <div class="checklist-container">
                ${checklistItems.map((item, idx) => `
                    <label class="checklist-label">
                        <input type="checkbox" class="checklist-checkbox" ${checkedSet.has(idx) ? 'checked' : ''} onchange="toggleChecklistItem(${escapeHtml(JSON.stringify(alert.id))}, ${idx}, this.checked)">
                        <span class="checklist-text">${escapeHtml(item)}</span>
                    </label>
                `).join('')}
            </div>
            <span class="checklist-note">Checklist selections are preserved in local browser session for this alert.</span>
        </div>

        <!-- 11. Before Taking Action Reminder -->
        <div class="guidance-section">
            <div class="callout-box caution-box">
                <div class="callout-header">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
                    <strong>Before Taking Action Reminder</strong>
                </div>
                <p class="callout-text">
                    Always confirm device identity against trusted network records before blocking, isolating, or disabling any physical switch port.
                    ARGUS provides purely passive situational awareness and will never inject packets or execute commands on your network.
                </p>
            </div>
        </div>
    `;
}

function renderBindingsTable(items) {
    const tbody = document.getElementById('bindings-table-body');
    const emptyState = document.getElementById('bindings-empty-state');
    const table = document.getElementById('bindings-table');
    if (!tbody) return;

    if (!items || items.length === 0) {
        tbody.innerHTML = '';
        if (table) table.classList.add('hidden');
        if (emptyState) emptyState.classList.remove('hidden');
        return;
    }

    if (table) table.classList.remove('hidden');
    if (emptyState) emptyState.classList.add('hidden');

    tbody.innerHTML = items.map(b => `
        <tr>
            <td class="ip-cell">${escapeHtml(b.ip_address)}</td>
            <td class="mac-cell">${escapeHtml(b.mac_address)}</td>
            <td>
                ${b.is_trusted 
                    ? '<span class="trust-badge-yes">TRUSTED</span>' 
                    : '<span class="trust-badge-no">Observed</span>'}
            </td>
            <td>${formatDate(b.first_seen)}</td>
            <td>${formatDate(b.last_seen)}</td>
            <td>${b.observation_count || 1}</td>
        </tr>
    `).join('');
}

async function loadHistory() {
    try {
        const typeFilterEl = document.getElementById('filter-history-type');
        const typeFilter = typeFilterEl ? typeFilterEl.value : '';
        let url = '/api/v1/history?limit=100';
        if (typeFilter) url += `&type=${encodeURIComponent(typeFilter)}`;

        const res = await fetch(url);
        if (!res.ok) return;
        const data = await res.json();

        const tbody = document.getElementById('history-table-body');
        const emptyState = document.getElementById('history-empty-state');
        const table = document.getElementById('history-table');

        if (!data.items || data.items.length === 0) {
            tbody.innerHTML = '';
            if (table) table.classList.add('hidden');
            if (emptyState) emptyState.classList.remove('hidden');
            return;
        }

        if (table) table.classList.remove('hidden');
        if (emptyState) emptyState.classList.add('hidden');

        tbody.innerHTML = data.items.map(h => `
            <tr>
                <td>#${h.id}</td>
                <td>${formatDate(h.timestamp)}</td>
                <td>
                    <span class="badge-tag ${h.change_type === 'CONFLICT' ? 'tag-critical' : 'tag-high'}">
                        ${escapeHtml(h.change_type)}
                    </span>
                </td>
                <td class="ip-cell">${escapeHtml(h.ip_address)}</td>
                <td class="mac-cell">${escapeHtml(h.old_mac_address || 'None (New)')}</td>
                <td class="mac-cell">${escapeHtml(h.new_mac_address)}</td>
                <td>${escapeHtml(h.notes || '-')}</td>
            </tr>
        `).join('');
    } catch (err) {
        console.error('Failed to load history:', err);
    }
}

async function loadAlerts() {
    try {
        const typeFilter = document.getElementById('filter-alert-type').value;
        const sevFilter = document.getElementById('filter-alert-severity').value;

        let url = '/api/v1/alerts?limit=50';
        if (typeFilter) url += `&type=${encodeURIComponent(typeFilter)}`;
        if (sevFilter) url += `&severity=${encodeURIComponent(sevFilter)}`;

        const res = await fetch(url);
        if (!res.ok) return;
        const data = await res.json();
        renderAlertsTable(data.items);
    } catch (err) {
        console.error('Failed to load alerts:', err);
    }
}

function handleBindingsSearch(event) {
    clearTimeout(searchTimeout);
    searchTimeout = setTimeout(() => {
        refreshAll();
    }, 250);
}

async function refreshAll() {
    try {
        const searchInput = document.getElementById('bindings-search-input');
        const search = searchInput ? searchInput.value.trim() : '';

        let url = '/api/v1/telemetry';
        if (search) url += `?search=${encodeURIComponent(search)}`;

        const res = await fetch(url);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();

        updateHealthUI(data.health);
        updateStatsUI(data.stats);

        const typeFilterEl = document.getElementById('filter-alert-type');
        const sevFilterEl = document.getElementById('filter-alert-severity');
        const typeFilter = typeFilterEl ? typeFilterEl.value : '';
        const sevFilter = sevFilterEl ? sevFilterEl.value : '';

        if (!typeFilter && !sevFilter && data.alerts) {
            renderAlertsTable(data.alerts.items);
        } else {
            loadAlerts();
        }

        if (data.bindings) {
            renderBindingsTable(data.bindings.items);
        }

        if (currentTab === 'history') {
            loadHistory();
        }
    } catch (err) {
        // Fallback to individual calls
        loadAlerts();
    }
}

document.addEventListener('DOMContentLoaded', () => {
    updateClock();
    setInterval(updateClock, 1000);

    const btnRefresh = document.getElementById('btn-refresh');
    if (btnRefresh) {
        btnRefresh.addEventListener('click', () => {
            const icon = btnRefresh.querySelector('.sync-icon');
            if (icon) {
                icon.classList.add('rotating');
                setTimeout(() => icon.classList.remove('rotating'), 800);
            }
            refreshAll();
        });
    }

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && selectedAlertId !== null) {
            closeAlertGuidance();
        }
    });

    refreshAll();
    // Poll telemetry every 2.5 seconds in a single lightweight round-trip
    pollInterval = setInterval(refreshAll, 2500);
});
