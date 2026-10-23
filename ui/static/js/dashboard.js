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

async function loadHealth() {
    try {
        const res = await fetch('/api/v1/health');
        if (!res.ok) throw new Error(`Health status HTTP ${res.status}`);
        const data = await res.json();

        const statusPill = document.getElementById('monitor-status-pill');
        const statusText = document.getElementById('monitor-status-text');
        const statusDot = document.getElementById('status-dot');
        const ifaceText = document.getElementById('hdr-iface');
        const uptimeText = document.getElementById('hdr-uptime');
        const banner = document.getElementById('system-banner');
        const bannerMsg = document.getElementById('banner-message');

        if (statusText) statusText.innerText = data.status;
        if (ifaceText) ifaceText.innerText = data.interface || 'auto';

        if (data.metrics && uptimeText) {
            const uptime = Math.round(data.metrics.uptime_seconds || 0);
            uptimeText.innerText = `${uptime}s`;
        }

        if (data.status === 'RUNNING') {
            if (statusDot) {
                statusDot.style.backgroundColor = 'var(--accent-emerald)';
                statusDot.style.boxShadow = '0 0 8px var(--accent-emerald)';
            }
            if (banner) banner.classList.add('hidden');
        } else if (data.status === 'ERROR') {
            if (statusDot) {
                statusDot.style.backgroundColor = 'var(--accent-rose)';
                statusDot.style.boxShadow = '0 0 8px var(--accent-rose)';
            }
            if (banner && bannerMsg) {
                bannerMsg.innerText = data.sniffer_error || 'Capture error or permission failure';
                banner.classList.remove('hidden');
            }
        } else {
            if (statusDot) {
                statusDot.style.backgroundColor = 'var(--text-muted)';
                statusDot.style.boxShadow = 'none';
            }
        }
    } catch (err) {
        console.error('Failed to load health:', err);
    }
}

async function loadStats() {
    try {
        const res = await fetch('/api/v1/stats');
        if (!res.ok) return;
        const data = await res.json();

        const db = data.database || {};
        const met = data.metrics || {};

        document.getElementById('kpi-bindings-count').innerText = db.total_bindings || 0;
        document.getElementById('tab-count-bindings').innerText = db.total_bindings || 0;

        document.getElementById('kpi-alerts-total').innerText = db.total_alerts || 0;
        document.getElementById('tab-count-alerts').innerText = db.total_alerts || 0;

        const sev = db.alerts_by_severity || {};
        document.getElementById('kpi-alerts-critical').innerText = `${sev.CRITICAL || 0} CRIT`;
        document.getElementById('kpi-alerts-high').innerText = `${sev.HIGH || 0} HIGH`;

        document.getElementById('kpi-packets-parsed').innerText = met.packets_parsed || 0;
        document.getElementById('kpi-packets-captured').innerText = met.packets_captured || 0;
        document.getElementById('kpi-malformed-count').innerText = met.malformed_packets || 0;

        document.getElementById('kpi-queue-depth').innerText = met.current_queue_depth || 0;
        document.getElementById('kpi-queue-drops').innerText = met.queue_drops || 0;
    } catch (err) {
        console.error('Failed to load stats:', err);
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

        const tbody = document.getElementById('alerts-table-body');
        const emptyState = document.getElementById('alerts-empty-state');
        const table = document.getElementById('alerts-table');

        if (!data.items || data.items.length === 0) {
            tbody.innerHTML = '';
            table.classList.add('hidden');
            emptyState.classList.remove('hidden');
            return;
        }

        table.classList.remove('hidden');
        emptyState.classList.add('hidden');

        tbody.innerHTML = data.items.map(a => `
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
    } catch (err) {
        console.error('Failed to load alerts:', err);
    }
}

async function loadBindings() {
    try {
        const searchInput = document.getElementById('bindings-search-input');
        const search = searchInput ? searchInput.value.trim() : '';

        let url = '/api/v1/bindings?limit=100';
        if (search) url += `&search=${encodeURIComponent(search)}`;

        const res = await fetch(url);
        if (!res.ok) return;
        const data = await res.json();

        const tbody = document.getElementById('bindings-table-body');
        const emptyState = document.getElementById('bindings-empty-state');
        const table = document.getElementById('bindings-table');

        if (!data.items || data.items.length === 0) {
            tbody.innerHTML = '';
            table.classList.add('hidden');
            emptyState.classList.remove('hidden');
            return;
        }

        table.classList.remove('hidden');
        emptyState.classList.add('hidden');

        tbody.innerHTML = data.items.map(b => `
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
    } catch (err) {
        console.error('Failed to load bindings:', err);
    }
}

async function loadHistory() {
    try {
        const typeFilter = document.getElementById('filter-history-type').value;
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
            table.classList.add('hidden');
            emptyState.classList.remove('hidden');
            return;
        }

        table.classList.remove('hidden');
        emptyState.classList.add('hidden');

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

function handleBindingsSearch(event) {
    clearTimeout(searchTimeout);
    searchTimeout = setTimeout(() => {
        loadBindings();
    }, 300);
}

async function refreshAll() {
    await Promise.all([
        loadHealth(),
        loadStats(),
        loadAlerts(),
        loadBindings(),
        (currentTab === 'history' ? loadHistory() : Promise.resolve())
    ]);
}

document.addEventListener('DOMContentLoaded', () => {
    updateClock();
    setInterval(updateClock, 1000);

    const btnRefresh = document.getElementById('btn-refresh');
    if (btnRefresh) {
        btnRefresh.addEventListener('click', () => {
            refreshAll();
        });
    }

    refreshAll();
    // Poll telemetry every 2 seconds
    pollInterval = setInterval(refreshAll, 2000);
});
