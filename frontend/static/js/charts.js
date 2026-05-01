// Dashboard and session page dynamic content

function fetchJson(path) {
    return fetch(path)
        .then(response => {
            if (!response.ok) {
                throw new Error(`API error ${response.status} when fetching ${path}`);
            }
            return response.json();
        });
}

function formatDuration(start, end) {
    if (!start || !end) return '-';
    const startDate = new Date(start);
    const endDate = new Date(end);
    const diff = Math.max(0, endDate - startDate);
    const minutes = Math.floor(diff / 60000);
    const seconds = Math.floor((diff % 60000) / 1000);
    return `${minutes}m ${seconds}s`;
}

function formatRiskClass(level) {
    if (!level) return '';
    return `risk-${level.toLowerCase()}`;
}

function renderStats(stats) {
    document.getElementById('total-attacks').textContent = stats.total_attacks ?? '-';
    document.getElementById('unique-ips').textContent = stats.unique_ips ?? '-';
    document.getElementById('total-sessions').textContent = stats.total_sessions ?? '-';
    document.getElementById('avg-risk').textContent = stats.avg_risk_score ?? '-';
    document.getElementById('successful-logins').textContent = stats.successful_logins ?? '0';
    document.getElementById('failed-logins').textContent = stats.failed_logins ?? '0';
}

function renderSessionSummary(stats) {
    document.getElementById('summary-total-sessions').textContent = stats.total_sessions ?? '-';
    document.getElementById('summary-high-risk').textContent = stats.risk_distribution?.High ?? '0';
    document.getElementById('summary-medium-risk').textContent = stats.risk_distribution?.Medium ?? '0';
    document.getElementById('summary-low-risk').textContent = stats.risk_distribution?.Low ?? '0';
}

function renderChart(canvasId, labels, data, backgroundColors, chartLabel, type = 'doughnut') {
    const ctx = document.getElementById(canvasId);
    if (!ctx || typeof Chart === 'undefined') return;

    return new Chart(ctx, {
        type,
        data: {
            labels,
            datasets: [{
                label: chartLabel,
                data,
                backgroundColor: backgroundColors,
                borderColor: '#0f1419',
                borderWidth: 2,
            }],
        },
        options: {
            responsive: true,
            scales: type === 'bar' ? {
                x: { ticks: { color: '#e0e0e0' }, grid: { color: 'rgba(255,255,255,0.08)' } },
                y: { ticks: { color: '#e0e0e0' }, grid: { color: 'rgba(255,255,255,0.08)' }, beginAtZero: true }
            } : {},
            plugins: {
                legend: {
                    position: type === 'bar' ? 'top' : 'bottom',
                    labels: { color: '#e0e0e0' },
                },
                title: {
                    display: false,
                },
            },
        },
    });
}

function renderAttackDistribution(distribution) {
    const labels = Object.keys(distribution);
    const data = labels.map(label => distribution[label]);
    const colors = ['#ff6b35', '#00d4ff', '#ffaa00', '#8b5cf6', '#22c55e', '#f97316', '#fb7185'];
    renderChart('attack-chart', labels, data, colors.slice(0, labels.length), 'Attack Distribution');
}

function renderRiskDistribution(distribution) {
    const labels = Object.keys(distribution);
    const data = labels.map(label => distribution[label]);
    const colors = labels.map(label => {
        if (label.toLowerCase() === 'high') return '#ff4444';
        if (label.toLowerCase() === 'medium') return '#ffaa00';
        return '#44ff44';
    });
    renderChart('risk-chart', labels, data, colors, 'Risk Distribution');
}

function renderTopAttackers(attackers) {
    const labels = attackers.map(entry => entry.src_ip);
    const data = attackers.map(entry => entry.count);
    const colors = attackers.map(() => '#00d4ff');
    renderChart('attacker-chart', labels, data, colors, 'Top Attackers', 'bar');
}

function renderTopSessions(sessions) {
    const container = document.getElementById('top-sessions-container');
    if (!container) return;

    container.innerHTML = '';
    sessions.forEach(session => {
        const attackTypes = Array.isArray(session.attack_types) ? session.attack_types.join(', ') : session.attack_types || '-';
        const card = document.createElement('div');
        card.className = 'session-card';
        card.innerHTML = `
            <div class="session-card-header">
                <span class="session-id">${session.session_id}</span>
                <span class="${formatRiskClass(session.risk_level)}">${session.risk_level}</span>
            </div>
            <div class="session-card-body">
                <p><strong>IP:</strong> ${session.src_ip || '-'}</p>
                <p><strong>Events:</strong> ${session.event_count ?? '-'}</p>
                <p><strong>Risk:</strong> ${session.risk_score ?? '0'}</p>
                <p><strong>Vector:</strong> ${attackTypes}</p>
            </div>
        `;
        container.appendChild(card);
    });
}

function renderAlerts(alerts) {
    const container = document.getElementById('alerts-container');
    if (!container) return;

    container.innerHTML = '';
    if (!alerts || alerts.length === 0) {
        const empty = document.createElement('li');
        empty.className = 'alert-empty';
        empty.textContent = 'No active alerts';
        container.appendChild(empty);
        return;
    }

    alerts.forEach(alert => {
        const item = document.createElement('li');
        item.className = alert.type === 'Risk Alert' ? 'alert-risk' : 'alert-incident';
        item.textContent = `${alert.type}: ${alert.message} (session ${alert.session_id})`;
        container.appendChild(item);
    });
}

function renderMultiStageIncidents(incidents) {
    const list = document.getElementById('multi-stage-list');
    if (!list) return;

    list.innerHTML = '';
    if (!incidents || incidents.length === 0) {
        list.innerHTML = '<p>No multi-stage attacks detected.</p>';
        return;
    }

    incidents.forEach(incident => {
        const card = document.createElement('div');
        card.className = 'incident-card';
        card.innerHTML = `
            <h5>Session: ${incident.session_id}</h5>
            <p>IP: ${incident.src_ip}</p>
            <p>Risk: ${incident.risk_score} (${incident.risk_level})</p>
            <p>Attack Types: ${Array.isArray(incident.attack_types) ? incident.attack_types.join(', ') : incident.attack_types}</p>
        `;
        list.appendChild(card);
    });
}

function renderDetailedAnalysis(data) {
    const attackDist = data.attack_distribution || {};
    document.getElementById('brute-force-rate').textContent = `${attackDist.Brute_Force || 0} attempts`;
    document.getElementById('priv-esc-attempts').textContent = `${attackDist.Privilege_Escalation || 0} attempts`;
    document.getElementById('malware-downloads').textContent = `${attackDist.Malware_Download || 0} downloads`;
    document.getElementById('recon-commands').textContent = `${attackDist.Reconnaissance || 0} commands`;
}

function renderBlacklist(list) {
    const tbody = document.querySelector('#blacklist-table tbody');
    if (!tbody) return;
    tbody.innerHTML = '';

    if (!list || list.length === 0) {
        tbody.innerHTML = '<tr><td colspan="4">No blocked attackers.</td></tr>';
        return;
    }

    list.forEach(item => {
        const row = document.createElement('tr');
        row.innerHTML = `
            <td>${item.ip}</td>
            <td>${item.reason}</td>
            <td>${item.risk_score ?? '-'}</td>
            <td>${item.timestamp || '-'}</td>
        `;
        tbody.appendChild(row);
    });
}

function renderTopCountries(countries) {
    const container = document.getElementById('top-countries-list');
    if (!container) return;

    if (!countries || countries.length === 0) {
        container.textContent = 'Top attacker regions not available.';
        return;
    }

    container.innerHTML = countries.map(entry => `<div class="info-item"><strong>${entry.country}</strong>: ${entry.count}</div>`).join('');
}

function renderRepeatOffenders(profiles) {
    const container = document.getElementById('repeat-offenders-list');
    if (!container) return;

    if (!profiles || profiles.length === 0) {
        container.textContent = 'No repeat offenders detected.';
        return;
    }

    container.innerHTML = profiles.slice(0, 5).map(profile => `
        <div class="info-item">
            <strong>${profile.ip}</strong> (${profile.country || 'Unknown'}) - ${profile.total_attacks} attacks
        </div>
    `).join('');
}

function renderLiveFeed(entries) {
    const tbody = document.querySelector('#live-feed-table tbody');
    if (!tbody) return;
    tbody.innerHTML = '';

    if (!entries || entries.length === 0) {
        tbody.innerHTML = '<tr><td colspan="4">No live events recorded.</td></tr>';
        return;
    }

    entries.forEach(entry => {
        const row = document.createElement('tr');
        row.innerHTML = `
            <td>${new Date(entry.timestamp).toLocaleString() || '-'}</td>
            <td>${entry.src_ip || '-'}</td>
            <td>${entry.eventid || '-'}</td>
            <td>${entry.attack_type || '-'}</td>
        `;
        tbody.appendChild(row);
    });
}

function loadAttackers() {
    fetchJson('/api/attackers')
        .then(data => {
            renderTopCountries(data.top_countries || []);
            renderRepeatOffenders(data.repeat_offenders || []);
        })
        .catch(error => console.error('Failed to load attacker profiles:', error));
}

function loadBlacklist() {
    fetchJson('/api/blacklist')
        .then(data => renderBlacklist(data.blacklist || []))
        .catch(error => console.error('Failed to load blacklist:', error));
}

function loadLiveFeed() {
    fetchJson('/api/live-feed')
        .then(data => renderLiveFeed(data.live_feed || []))
        .catch(error => console.error('Failed to load live feed:', error));
}

function renderSessionDetail(session) {
    const detailContainer = document.getElementById('session-detail');
    const eventsTableBody = document.querySelector('#session-events-table tbody');
    if (!detailContainer || !eventsTableBody) return;

    const attackTypes = Array.isArray(session.attack_types)
        ? session.attack_types.join(', ')
        : session.attack_types || '-';

    detailContainer.innerHTML = `
        <div class="detail-card">
            <div class="detail-header">
                <h3>Session ID: ${session.session_id}</h3>
                <span class="${formatRiskClass(session.risk_level)}">${session.risk_level}</span>
            </div>
            <div class="detail-grid">
                <div><strong>Attacker IP:</strong> ${session.src_ip || '-'}</div>
                <div><strong>Event Count:</strong> ${session.event_count ?? '-'}</div>
                <div><strong>Risk Score:</strong> ${session.risk_score ?? '-'}</div>
                <div><strong>Attack Types:</strong> ${attackTypes}</div>
                <div><strong>Start Time:</strong> ${session.start_time || '-'}</div>
                <div><strong>End Time:</strong> ${session.end_time || '-'}</div>
            </div>
        </div>
    `;

    const chainInfoContainer = document.getElementById('attack-chain-info');
    if (chainInfoContainer) {
        chainInfoContainer.innerHTML = '';
        if (session.attack_chain_type) {
            chainInfoContainer.innerHTML = `
                <div class="info-item"><strong>Chain Type:</strong> ${session.attack_chain_type}</div>
                <div class="info-item"><strong>Severity:</strong> ${session.attack_chain_severity || '-'}</div>
                <div class="info-item"><strong>Description:</strong> ${session.attack_chain_description || '-'}</div>
            `;
        } else {
            chainInfoContainer.innerHTML = '<div class="info-item">No attack chain detected for this session.</div>';
        }
    }

    eventsTableBody.innerHTML = '';
    session.events.forEach(event => {
        const row = document.createElement('tr');
        row.innerHTML = `
            <td>${event.event_sequence ?? '-'}</td>
            <td>${new Date(event.timestamp).toLocaleString() || '-'}</td>
            <td>${event.eventid || '-'}</td>
            <td>${event.command || '-'}</td>
            <td>${event.attack_type || '-'}</td>
            <td>${event.mitre_technique || '-'}</td>
            <td>${event.event_risk_score ?? 0}</td>
            <td>${event.username || '-'}</td>
        `;
        eventsTableBody.appendChild(row);
    });
}

function loadSessionDetail() {
    const detailContainer = document.getElementById('session-detail');
    if (!detailContainer) return;

    const path = window.location.pathname.split('/');
    const sessionId = path[path.length - 1];
    if (!sessionId) return;

    fetchJson(`/api/session/${encodeURIComponent(sessionId)}`)
        .then(data => {
            if (data.session && data.events) {
                // Attach events to session object for renderSessionDetail
                data.session.events = data.events;
                renderSessionDetail(data.session);
                return;
            }
            detailContainer.textContent = 'Session details not found.';
        })
        .catch(error => {
            console.error('Failed to load session details:', error);
            detailContainer.textContent = 'Unable to load session details.';
        });
}

function populateSessionsTable(sessions) {
    const tbody = document.querySelector('#sessions-table tbody');
    if (!tbody) return;

    tbody.innerHTML = '';
    sessions.forEach(session => {
        const row = document.createElement('tr');
        const duration = formatDuration(session.start_time, session.end_time);
        const attackTypes = Array.isArray(session.attack_types)
            ? session.attack_types.join(', ')
            : session.attack_types || '-';

        row.innerHTML = `
            <td><a href="/session/${session.session_id}">${session.session_id}</a></td>
            <td>${session.src_ip || '-'}</td>
            <td>${session.event_count ?? '-'}</td>
            <td class="${formatRiskClass(session.risk_level)}">${session.risk_level || '-'}</td>
            <td>${attackTypes}</td>
            <td>${duration}</td>
        `;
        tbody.appendChild(row);
    });
}

function loadStats() {
    fetchJson('/api/stats')
        .then(data => {
            if (document.getElementById('stats-container')) {
                renderStats(data);
                renderAttackDistribution(data.attack_distribution || {});
                renderRiskDistribution(data.risk_distribution || {});
                renderTopAttackers(data.top_attackers || []);
                renderTopSessions(data.top_sessions || []);
                renderAlerts(data.alerts || []);
                renderMultiStageIncidents(data.multi_stage_incidents || []);
                renderDetailedAnalysis(data);
                const multiStageCount = document.getElementById('multi-stage-count');
                if (multiStageCount) {
                    multiStageCount.textContent = (data.multi_stage_incidents || []).length;
                }
                loadBlacklist();
                loadAttackers();
                loadLiveFeed();
            }

            if (document.getElementById('session-summary')) {
                renderSessionSummary(data);
            }
        })
        .catch(error => {
            console.error('Failed to load stats:', error);
        });
}

function loadSessions() {
    if (!document.getElementById('sessions-table')) return;

    fetchJson('/api/sessions')
        .then(data => {
            populateSessionsTable(data.sessions || []);
        })
        .catch(error => {
            console.error('Failed to load sessions:', error);
        });
}

function initPage() {
    loadStats();
    loadSessions();
    loadSessionDetail();
    setInterval(() => {
        loadStats();
        loadLiveFeed();
    }, 5000);
}

document.addEventListener('DOMContentLoaded', initPage);
