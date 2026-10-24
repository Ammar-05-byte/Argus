/**
 * Argus Dashboard Client-Side Telemetry & Polling Script
 */

let currentTab = 'alerts';
let pollInterval = null;
let searchTimeout = null;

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

    if (!items || items.length === 0) {
        tbody.innerHTML = '';
        if (table) table.classList.add('hidden');
        if (emptyState) emptyState.classList.remove('hidden');
        return;
    }

    if (table) table.classList.remove('hidden');
    if (emptyState) emptyState.classList.add('hidden');

    tbody.innerHTML = items.map(a => `
        <tr>
            <td>${formatDate(a.timestamp)}</td>
            <td><span class="sev-badge sev-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span></td>
            <td><strong>${escapeHtml(a.alert_type)}</strong></td>
            <td class="ip-cell">${escapeHtml(a.ip_address || '-')}</td>
            <td class="mac-cell">${escapeHtml(a.mac_address || '-')}</td>
            <td>${escapeHtml(a.description)}</td>
            <td><strong>${a.occurrence_count || 1}</strong></td>
        </tr>
    `).join('');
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

    refreshAll();
    // Poll telemetry every 2.5 seconds in a single lightweight round-trip
    pollInterval = setInterval(refreshAll, 2500);
});
