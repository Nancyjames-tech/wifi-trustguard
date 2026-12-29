/* ==========================================================================
   Wi-Fi TrustGuard – Frontend JavaScript
   Complete 7-Module Mini-Project: live clock, scanner, security analysis,
   SQLite fingerprints, AI risk, alerts/advice, and Evil Twin indicators.
   ========================================================================== */

document.addEventListener("DOMContentLoaded", () => {
    const liveClock = document.getElementById("liveClock");
    const scanBtn = document.getElementById("scanBtn");
    const refreshBtn = document.getElementById("refreshBtn");
    const feedbackBox = document.getElementById("feedbackBox");
    const navItems = document.querySelectorAll(".nav-item");

    const networksTableBody = document.getElementById("networksTableBody");
    const networksCount = document.getElementById("networksCount");
    const openNetworksCount = document.getElementById("openNetworksCount");
    const suspiciousCount = document.getElementById("suspiciousCount");
    const highRiskCount = document.getElementById("highRiskCount");
    const lastScanText = document.getElementById("lastScanText");
    const interfaceText = document.getElementById("interfaceText");
    const scannerPanel = document.getElementById("scannerPanel");
    const analysisPanel = document.getElementById("analysisPanel");
    const fingerprintPanel = document.getElementById("fingerprintPanel");
    const riskPanel = document.getElementById("riskPanel");
    const alertsPanel = document.getElementById("alertsPanel");
    const evilTwinPanel = document.getElementById("evilTwinPanel");
    const securityBreakdownBody = document.getElementById("securityBreakdownBody");
    const duplicateSsidsBody = document.getElementById("duplicateSsidsBody");

    const fpTotalScans = document.getElementById("fpTotalScans");
    const fpUniqueBssids = document.getElementById("fpUniqueBssids");
    const fpTotalObservations = document.getElementById("fpTotalObservations");
    const fpUnexpectedCount = document.getElementById("fpUnexpectedCount");
    const fpComparisonBody = document.getElementById("fpComparisonBody");
    const fpTableBody = document.getElementById("fpTableBody");

    const riskLowCount = document.getElementById("riskLowCount");
    const riskMediumCount = document.getElementById("riskMediumCount");
    const riskHighCount = document.getElementById("riskHighCount");
    const riskPredictionsBody = document.getElementById("riskPredictionsBody");
    const riskSegLow = document.getElementById("riskSegLow");
    const riskSegMed = document.getElementById("riskSegMed");
    const riskSegHigh = document.getElementById("riskSegHigh");
    const riskDistText = document.getElementById("riskDistText");

    const alertHighCount = document.getElementById("alertHighCount");
    const alertCautionCount = document.getElementById("alertCautionCount");
    const alertInfoCount = document.getElementById("alertInfoCount");
    const alertTotalCount = document.getElementById("alertTotalCount");
    const alertsListBody = document.getElementById("alertsListBody");
    const scanHistoryBody = document.getElementById("scanHistoryBody");
    const historyRiskTotals = document.getElementById("historyRiskTotals");

    const etSuspiciousCount = document.getElementById("etSuspiciousCount");
    const etCautionCount = document.getElementById("etCautionCount");
    const etInfoCount = document.getElementById("etInfoCount");
    const etNoneCount = document.getElementById("etNoneCount");
    const evilTwinBody = document.getElementById("evilTwinBody");

    // Escape dynamic text (such as Wi-Fi SSIDs) before inserting into HTML
    function escapeHtml(value) {
        return String(value ?? "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    // 1. Display live local time in the header
    function updateClock() {
        const now = new Date();
        if (liveClock) {
            liveClock.textContent = now.toLocaleTimeString();
        }
    }
    updateClock();
    setInterval(updateClock, 1000);

    // Helper to display a status message in the dashboard
    function showFeedback(message, type = "info") {
        if (!feedbackBox) return;
        feedbackBox.textContent = message;
        feedbackBox.className = `feedback-box ${type}`;
    }

    // Helper to render signal bar class based on real percentage
    function getSignalClass(percent) {
        if (percent >= 70) return "signal-strong";
        if (percent >= 40) return "signal-medium";
        return "signal-weak";
    }

    // Render Module 4 indicator badges for one network
    function renderIndicatorBadges(indicators) {
        if (!indicators || indicators.length === 0) {
            return '<span class="indicator-badge ind-clear">No issues noted</span>';
        }
        const badges = indicators.map((ind) => {
            const sev = ["suspicious", "caution", "info"].includes(ind.severity)
                ? ind.severity
                : "info";
            return `<span class="indicator-badge ind-${sev}" title="${escapeHtml(ind.detail)}">${escapeHtml(ind.label)}</span>`;
        });
        return `<div class="indicator-list">${badges.join("")}</div>`;
    }

    // Render live Wi-Fi scan rows into the dashboard table
    function renderNetworks(networks) {
        if (!networksTableBody) return;

        if (!networks || networks.length === 0) {
            networksTableBody.innerHTML = `
                <tr class="empty-row">
                    <td colspan="7">
                        <div class="empty-state">
                            <p class="empty-title">No nearby Wi-Fi networks found</p>
                            <p class="empty-subtitle">
                                The Windows WLAN scan completed successfully, but reported 0 visible networks.
                                Click <strong>Refresh</strong> to scan again.
                            </p>
                        </div>
                    </td>
                </tr>
            `;
            return;
        }

        const rowsHtml = networks.map((net) => {
            const hiddenBadge = net.is_hidden
                ? ' <span class="tag-hidden">Hidden</span>'
                : "";

            let signalCellHtml = `<span>${escapeHtml(net.signal_display)}</span>`;
            if (typeof net.signal_percent === "number") {
                const clamped = Math.max(0, Math.min(100, net.signal_percent));
                const signalClass = getSignalClass(clamped);
                signalCellHtml = `
                    <div class="signal-cell">
                        <div class="signal-bar" aria-hidden="true">
                            <span class="signal-fill ${signalClass}" style="width: ${clamped}%;"></span>
                        </div>
                        <span>${escapeHtml(net.signal_display)}</span>
                    </div>
                `;
            }

            const tierHtml = net.security_tier
                ? `<div class="security-tier">${escapeHtml(net.security_tier)}</div>`
                : "";

            let riskCellHtml = '<span class="tag-pending">Unavailable</span>';
            if (net.risk && net.risk.level) {
                const lvl = String(net.risk.level).toLowerCase();
                const cls = ["low", "medium", "high"].includes(lvl) ? lvl : "low";
                const tooltip = (net.risk.reasons || []).join(" | ");
                riskCellHtml = `<span class="risk-badge risk-${cls}" title="${escapeHtml(tooltip)}">${escapeHtml(net.risk.level)} (${escapeHtml(net.risk.confidence_percent)}%)</span>`;
            }

            return `
                <tr>
                    <td><span class="ssid-name">${escapeHtml(net.display_ssid)}</span>${hiddenBadge}</td>
                    <td class="mono-text">${escapeHtml(net.bssid)}</td>
                    <td>${signalCellHtml}</td>
                    <td>
                        <div>${escapeHtml(net.encryption_display)}</div>
                        ${tierHtml}
                    </td>
                    <td>${escapeHtml(net.channel_display)}</td>
                    <td>${renderIndicatorBadges(net.indicators)}</td>
                    <td>${riskCellHtml}</td>
                </tr>
            `;
        });

        networksTableBody.innerHTML = rowsHtml.join("");
    }

    // Render Module 4 security breakdown and duplicate SSID comparison panels
    function renderAnalysis(analysis) {
        if (securityBreakdownBody) {
            if (analysis && analysis.security_breakdown && analysis.security_breakdown.length > 0) {
                const total = Math.max(1, Number(analysis.total_networks) || 1);
                const listItems = analysis.security_breakdown
                    .map((row) => {
                        const pct = Math.max(0, Math.min(100, (Number(row.count || 0) / total) * 100)).toFixed(1);
                        return `
                        <li class="breakdown-row">
                            <div class="breakdown-row-top">
                                <span class="breakdown-tier">${escapeHtml(row.tier)}</span>
                                <span class="breakdown-count">${escapeHtml(row.count)}</span>
                            </div>
                            <div class="breakdown-bar-track" aria-hidden="true">
                                <span class="breakdown-bar-fill" style="width: ${pct}%;"></span>
                            </div>
                        </li>
                    `;
                    })
                    .join("");
                securityBreakdownBody.innerHTML = `
                    <ul class="breakdown-list">${listItems}</ul>
                    <p class="analysis-footnote" id="analysisBreakdownMeta">
                        Suspicious: ${escapeHtml(analysis.suspicious_count)} &bull;
                        Caution: ${escapeHtml(analysis.caution_count)} &bull;
                        Info notes: ${escapeHtml(analysis.info_count)}
                    </p>
                    <p class="analysis-subnote">
                        Suspicious Indicators KPI counts only <strong>suspicious</strong> items.
                        Open/unsecured networks are tracked separately.
                    </p>
                `;
            } else {
                securityBreakdownBody.innerHTML =
                    '<p class="empty-subtitle">No networks available to compare encryption characteristics.</p>';
            }
        }

        if (duplicateSsidsBody) {
            if (analysis && analysis.duplicate_groups && analysis.duplicate_groups.length > 0) {
                const cards = analysis.duplicate_groups
                    .map((grp) => {
                        const sev = ["suspicious", "caution", "info"].includes(grp.severity)
                            ? grp.severity
                            : "info";
                        const bandsText =
                            grp.bands && grp.bands.length > 0
                                ? ` &bull; Bands: ${escapeHtml(grp.bands.join(", "))}`
                                : "";
                        const channelsText =
                            grp.channels && grp.channels.length > 0
                                ? ` &bull; Channels: ${escapeHtml(grp.channels.join(", "))}`
                                : "";
                        return `
                            <div class="duplicate-card dup-${sev}">
                                <div class="duplicate-top">
                                    <span class="ssid-name">${escapeHtml(grp.ssid)}</span>
                                    <span class="indicator-badge ind-${sev}">${escapeHtml(grp.ap_count)} APs</span>
                                </div>
                                <p class="duplicate-meta">
                                    Security: ${escapeHtml((grp.security_variants || []).join(", "))}${bandsText}${channelsText}
                                </p>
                                <p class="duplicate-assessment">${escapeHtml(grp.assessment)}</p>
                            </div>
                        `;
                    })
                    .join("");
                duplicateSsidsBody.innerHTML = `
                    <div class="duplicate-list">${cards}</div>
                    <p class="analysis-footnote">${escapeHtml(analysis.note)}</p>
                `;
            } else if (analysis) {
                duplicateSsidsBody.innerHTML = `
                    <p class="empty-subtitle">No duplicate SSIDs detected in the latest scan.</p>
                    <p class="analysis-footnote">${escapeHtml(analysis.note)}</p>
                `;
            }
        }
    }

    // Render Module 5 fingerprint comparison summary and stored AP table
    function renderFingerprintComparison(fpSummary) {
        if (!fpSummary) return;

        if (fpTotalScans) fpTotalScans.textContent = String(fpSummary.total_stored_scans ?? 0);
        if (fpUniqueBssids) fpUniqueBssids.textContent = String(fpSummary.unique_bssids ?? 0);
        if (fpTotalObservations) fpTotalObservations.textContent = String(fpSummary.total_stored_observations ?? 0);
        if (fpUnexpectedCount) fpUnexpectedCount.textContent = String(fpSummary.unexpected_change_count ?? 0);

        if (!fpComparisonBody) return;

        const pillsHtml = `
            <div class="fp-summary-pills">
                <span class="fp-badge fp-unexpected">Unexpected: ${escapeHtml(fpSummary.unexpected_change_count)}</span>
                <span class="fp-badge fp-info">Info / New BSSID: ${escapeHtml(fpSummary.info_change_count)}</span>
                <span class="fp-badge fp-normal">Normal (Signal/Ch): ${escapeHtml(fpSummary.normal_change_count)}</span>
                <span class="fp-badge fp-baseline">First Seen: ${escapeHtml(fpSummary.baseline_count)}</span>
                <span class="fp-badge fp-unchanged">Unchanged: ${escapeHtml(fpSummary.unchanged_count)}</span>
            </div>
        `;

        if (fpSummary.changes && fpSummary.changes.length > 0) {
            const cardsHtml = fpSummary.changes
                .map((ch) => {
                    const cat = ["unexpected", "info", "normal"].includes(ch.category)
                        ? ch.category
                        : "info";
                    const prevTime = ch.previous_scan_time
                        ? ` &bull; Prev: ${escapeHtml(ch.previous_scan_time)}`
                        : "";
                    return `
                        <div class="fp-change-card fp-cat-${cat}">
                            <div class="duplicate-top">
                                <span class="ssid-name">${escapeHtml(ch.ssid)} <span class="mono-text">(${escapeHtml(ch.bssid)})</span></span>
                                <span class="fp-badge fp-cat-badge-${cat}">${escapeHtml(ch.label)}</span>
                            </div>
                            <p class="duplicate-meta">
                                ${escapeHtml(ch.previous)} &rarr; ${escapeHtml(ch.current)}${prevTime}
                            </p>
                            <p class="duplicate-assessment">${escapeHtml(ch.detail)}</p>
                        </div>
                    `;
                })
                .join("");
            fpComparisonBody.innerHTML = `${pillsHtml}<div class="fp-change-list">${cardsHtml}</div>`;
        } else {
            fpComparisonBody.innerHTML = `
                ${pillsHtml}
                <p class="empty-subtitle fp-empty-inline">
                    No differences recorded for this scan (baseline saved or identical to previous observation).
                </p>
            `;
        }
    }

    async function refreshFingerprintsTable() {
        if (!fpTableBody) return;
        try {
            const response = await fetch("/api/fingerprints");
            if (!response.ok) return;
            const overview = await response.json();

            if (fpTotalScans) fpTotalScans.textContent = String(overview.total_stored_scans ?? 0);
            if (fpUniqueBssids) fpUniqueBssids.textContent = String(overview.unique_bssids ?? 0);
            if (fpTotalObservations) fpTotalObservations.textContent = String(overview.total_stored_observations ?? 0);

            if (historyRiskTotals && overview.history_risk_totals) {
                const rt = overview.history_risk_totals;
                historyRiskTotals.innerHTML =
                    `Cumulative ML totals (synthetic demo model): Low ${escapeHtml(rt.Low ?? 0)} &bull; Medium ${escapeHtml(rt.Medium ?? 0)} &bull; High ${escapeHtml(rt.High ?? 0)}`;
            }

            if (scanHistoryBody) {
                if (!overview.recent_scans || overview.recent_scans.length === 0) {
                    scanHistoryBody.innerHTML = `
                        <tr class="empty-row">
                            <td colspan="6">
                                <p class="empty-subtitle fp-empty-inline">No scan history stored yet.</p>
                            </td>
                        </tr>
                    `;
                } else {
                    scanHistoryBody.innerHTML = overview.recent_scans
                        .map(
                            (sc) => `
                            <tr>
                                <td>${escapeHtml(sc.id)}</td>
                                <td class="mono-text">${escapeHtml(sc.scan_time)}</td>
                                <td>${escapeHtml(sc.network_count)}</td>
                                <td>${escapeHtml(sc.open_count)}</td>
                                <td>${escapeHtml(sc.suspicious_count)}</td>
                                <td class="mono-text">${escapeHtml(sc.risk_low_count ?? 0)}/${escapeHtml(sc.risk_medium_count ?? 0)}/${escapeHtml(sc.risk_high_count ?? 0)}</td>
                            </tr>
                        `
                        )
                        .join("");
                }
            }

            if (!overview.fingerprints || overview.fingerprints.length === 0) {
                fpTableBody.innerHTML = `
                    <tr class="empty-row">
                        <td colspan="5">
                            <p class="empty-subtitle fp-empty-inline">No fingerprints stored in SQLite yet.</p>
                        </td>
                    </tr>
                `;
                return;
            }

            fpTableBody.innerHTML = overview.fingerprints
                .map(
                    (fp) => `
                    <tr>
                        <td><span class="ssid-name">${escapeHtml(fp.display_ssid)}</span></td>
                        <td class="mono-text">${escapeHtml(fp.bssid)}</td>
                        <td>${escapeHtml(fp.security_tier)}</td>
                        <td>${escapeHtml(fp.channel_display)}</td>
                        <td>${escapeHtml(fp.observation_count)}&times;</td>
                    </tr>
                `
                )
                .join("");
        } catch (err) {
            console.warn("Could not refresh fingerprints table:", err);
        }
    }

    // Render Module 6 AI risk summary & per-network reasons
    function renderRiskPredictions(networks, riskSummary) {
        if (riskSummary) {
            const low = Number(riskSummary.low_count ?? 0);
            const med = Number(riskSummary.medium_count ?? 0);
            const high = Number(riskSummary.high_count ?? 0);
            const total = low + med + high;

            if (riskLowCount) riskLowCount.textContent = String(low);
            if (riskMediumCount) riskMediumCount.textContent = String(med);
            if (riskHighCount) riskHighCount.textContent = String(high);
            if (highRiskCount) highRiskCount.textContent = String(high);

            if (total > 0) {
                const lp = (low / total) * 100;
                const mp = (med / total) * 100;
                const hp = (high / total) * 100;
                if (riskSegLow) riskSegLow.style.width = `${lp.toFixed(1)}%`;
                if (riskSegMed) riskSegMed.style.width = `${mp.toFixed(1)}%`;
                if (riskSegHigh) riskSegHigh.style.width = `${hp.toFixed(1)}%`;
                if (riskDistText) {
                    riskDistText.textContent = `Low ${Math.round(lp)}% • Medium ${Math.round(mp)}% • High ${Math.round(hp)}%`;
                }
            } else {
                if (riskSegLow) riskSegLow.style.width = "0%";
                if (riskSegMed) riskSegMed.style.width = "0%";
                if (riskSegHigh) riskSegHigh.style.width = "0%";
                if (riskDistText) riskDistText.textContent = "No classified networks in latest scan";
            }
        }

        if (!riskPredictionsBody) return;

        const withRisk = (networks || []).filter((n) => n && n.risk && n.risk.level);
        if (withRisk.length === 0) {
            riskPredictionsBody.innerHTML =
                '<p class="empty-subtitle fp-empty-inline">No classified networks in the latest scan.</p>';
            return;
        }

        const cardsHtml = withRisk
            .map((net) => {
                const lvl = String(net.risk.level).toLowerCase();
                const cls = ["low", "medium", "high"].includes(lvl) ? lvl : "low";
                const probs = net.risk.probabilities || {};
                const reasonsHtml = (net.risk.reasons || [])
                    .map((r) => `<li>${escapeHtml(r)}</li>`)
                    .join("");

                return `
                    <div class="risk-reason-card risk-border-${cls}">
                        <div class="duplicate-top">
                            <span class="ssid-name">${escapeHtml(net.display_ssid)} <span class="mono-text">(${escapeHtml(net.bssid)})</span></span>
                            <span class="risk-badge risk-${cls}">${escapeHtml(net.risk.level)} (${escapeHtml(net.risk.confidence_percent)}%)</span>
                        </div>
                        <p class="duplicate-meta">
                            Probabilities:
                            Low ${escapeHtml(probs.Low ?? 0)}% &bull;
                            Medium ${escapeHtml(probs.Medium ?? 0)}% &bull;
                            High ${escapeHtml(probs.High ?? 0)}%
                        </p>
                        <ul class="risk-reason-list">${reasonsHtml}</ul>
                    </div>
                `;
            })
            .join("");

        riskPredictionsBody.innerHTML = `<div class="fp-change-list">${cardsHtml}</div>`;
    }

    // Render Module 7 alerts and tailored recommendations
    function renderAlerts(alertsData) {
        if (!alertsData || !alertsData.summary) return;
        const s = alertsData.summary;

        if (alertHighCount) alertHighCount.textContent = String(s.high_risk_count ?? 0);
        if (alertCautionCount) alertCautionCount.textContent = String(s.caution_count ?? 0);
        if (alertInfoCount) alertInfoCount.textContent = String(s.info_count ?? 0);
        if (alertTotalCount) alertTotalCount.textContent = String(s.total_alerts ?? 0);

        if (!alertsListBody) return;

        const alerts = alertsData.alerts || [];
        if (alerts.length === 0) {
            alertsListBody.innerHTML =
                '<p class="empty-subtitle fp-empty-inline">No alerts generated for this scan.</p>';
            return;
        }

        const cardsHtml = alerts
            .map((a) => {
                const key = ["high", "caution", "info"].includes(a.severity_key)
                    ? a.severity_key
                    : "info";
                const synthTag = a.is_synthetic_ml
                    ? '<span class="badge badge-synthetic">Synthetic ML</span>'
                    : "";
                const bssidPart =
                    a.bssid && a.bssid !== "—"
                        ? ` (<span class="mono-text">${escapeHtml(a.bssid)}</span>)`
                        : "";
                return `
                    <div class="alert-card alert-border-${key}">
                        <div class="duplicate-top">
                            <span class="ssid-name">${escapeHtml(a.title)}</span>
                            <div class="alert-badges">
                                ${synthTag}
                                <span class="alert-badge alert-${key}">${escapeHtml(a.severity)}</span>
                            </div>
                        </div>
                        <p class="duplicate-meta">
                            Network: <strong>${escapeHtml(a.ssid)}</strong>${bssidPart}
                            &bull; ${escapeHtml(a.source)}
                            &bull; <em>${escapeHtml(a.status_note)}</em>
                        </p>
                        <p class="alert-reason"><strong>Why:</strong> ${escapeHtml(a.reason)}</p>
                        <p class="alert-rec"><strong>Recommendation:</strong> ${escapeHtml(a.recommendation)}</p>
                    </div>
                `;
            })
            .join("");

        alertsListBody.innerHTML = `<div class="fp-change-list">${cardsHtml}</div>`;
    }

    // Render Module 3 Potential Evil Twin indicator analysis
    function renderEvilTwin(evilTwinData) {
        if (!evilTwinData || !evilTwinData.summary) return;
        const s = evilTwinData.summary;

        if (etSuspiciousCount) etSuspiciousCount.textContent = String(s.suspicious_count ?? 0);
        if (etCautionCount) etCautionCount.textContent = String(s.caution_count ?? 0);
        if (etInfoCount) etInfoCount.textContent = String(s.info_count ?? 0);
        if (etNoneCount) etNoneCount.textContent = String(s.no_indicator_count ?? 0);

        if (!evilTwinBody) return;

        const items = evilTwinData.assessments || [];
        if (items.length === 0) {
            evilTwinBody.innerHTML =
                '<p class="empty-subtitle fp-empty-inline">No access points evaluated in the latest scan.</p>';
            return;
        }

        const cardsHtml = items
            .map((item) => {
                const key = ["suspicious", "caution", "info", "none"].includes(item.severity_key)
                    ? item.severity_key
                    : "none";
                const evidence = item.evidence || [];
                let evidenceHtml = "";
                if (evidence.length > 0) {
                    const badges = evidence
                        .map((ev) => {
                            const cat = ["suspicious", "caution", "info"].includes(ev.category)
                                ? ev.category
                                : "info";
                            return `<span class="indicator-badge ind-${cat}" title="${escapeHtml(ev.detail)}">${escapeHtml(ev.label)}</span>`;
                        })
                        .join("");
                    const list = evidence
                        .map(
                            (ev) =>
                                `<li><strong>${escapeHtml(ev.source)}:</strong> ${escapeHtml(ev.detail)}</li>`
                        )
                        .join("");
                    evidenceHtml = `
                        <div class="indicator-list" style="margin: 6px 0;">${badges}</div>
                        <ul class="risk-reason-list">${list}</ul>
                    `;
                }

                return `
                    <div class="et-card et-border-${key}">
                        <div class="duplicate-top">
                            <span class="ssid-name">${escapeHtml(item.ssid)} <span class="mono-text">(${escapeHtml(item.bssid)})</span></span>
                            <span class="et-badge et-${key}">${escapeHtml(item.severity)}</span>
                        </div>
                        <p class="duplicate-meta">
                            Security: ${escapeHtml(item.security_display)}
                            &bull; Indicators: ${escapeHtml(item.indicator_count)}
                            &bull; <em>Potential indicator review only</em>
                        </p>
                        ${evidenceHtml}
                        <p class="alert-reason"><strong>Assessment:</strong> ${escapeHtml(item.explanation)}</p>
                    </div>
                `;
            })
            .join("");

        evilTwinBody.innerHTML = `<div class="fp-change-list">${cardsHtml}</div>`;
    }

    // 2. Run a real Windows WLAN scan via POST /api/scan
    function setButtonLabel(button, label) {
        if (!button) return;
        const span = button.querySelector("span");
        if (span) {
            span.textContent = label;
        } else {
            button.textContent = label;
        }
    }

    async function runWifiScan(triggerLabel) {
        if (scanBtn) {
            scanBtn.disabled = true;
            scanBtn.classList.add("is-scanning");
            setButtonLabel(scanBtn, "Scanning...");
        }
        if (refreshBtn) {
            refreshBtn.disabled = true;
            refreshBtn.classList.add("is-scanning");
            setButtonLabel(refreshBtn, "Refreshing...");
        }
        if (networksTableBody) {
            networksTableBody.classList.add("is-loading");
        }

        showFeedback(
            `${triggerLabel}: Running Windows WLAN scan and security analysis...`,
            "info"
        );

        try {
            const response = await fetch("/api/scan", { method: "POST" });
            const data = await response.json();

            if (!response.ok || !data.success) {
                throw new Error(data.error || `HTTP ${response.status}`);
            }

            const analysis = data.analysis || {};
            const fpSummary = data.fingerprint_summary || null;
            const riskSummary = data.risk_summary || null;
            const alertsData = data.alerts_data || null;
            const evilTwinData = data.evil_twin_data || null;
            renderNetworks(data.networks);
            renderAnalysis(analysis);
            renderRiskPredictions(data.networks, riskSummary);
            if (alertsData) {
                renderAlerts(alertsData);
            }
            if (evilTwinData) {
                renderEvilTwin(evilTwinData);
            }
            if (fpSummary) {
                renderFingerprintComparison(fpSummary);
                await refreshFingerprintsTable();
            }

            if (networksCount) {
                networksCount.textContent = String(data.count);
            }
            if (openNetworksCount) {
                openNetworksCount.textContent = String(analysis.open_networks ?? 0);
            }
            if (suspiciousCount) {
                suspiciousCount.textContent = String(analysis.suspicious_indicators ?? 0);
            }
            if (lastScanText) {
                lastScanText.textContent = data.scan_time || "Just now";
            }
            if (interfaceText) {
                interfaceText.textContent = data.interface || "Unknown";
            }

            const noun = data.count === 1 ? "network" : "networks";
            const susp = analysis.suspicious_indicators ?? 0;
            const caut = analysis.caution_count ?? 0;
            const flagNote =
                susp > 0 || caut > 0
                    ? `${susp} suspicious, ${caut} caution indicator(s) found.`
                    : "No suspicious or caution indicators found.";
            showFeedback(
                `Scan complete: ${data.count} nearby ${noun} analyzed on "${data.interface || "Unknown"}" at ${data.scan_time}. ${flagNote}`,
                "success"
            );
        } catch (error) {
            showFeedback(`Wi-Fi scan error: ${error.message}`, "error");
        } finally {
            if (scanBtn) {
                scanBtn.disabled = false;
                scanBtn.classList.remove("is-scanning");
                setButtonLabel(scanBtn, "Scan Wi-Fi");
            }
            if (refreshBtn) {
                refreshBtn.disabled = false;
                refreshBtn.classList.remove("is-scanning");
                setButtonLabel(refreshBtn, "Refresh");
            }
            if (networksTableBody) {
                networksTableBody.classList.remove("is-loading");
            }
        }
    }

    if (scanBtn) {
        scanBtn.addEventListener("click", () => runWifiScan("Scan Wi-Fi"));
    }

    if (refreshBtn) {
        refreshBtn.addEventListener("click", () => runWifiScan("Refresh"));
    }

    // Helper to highlight currently selected sidebar item
    function selectNavModule(moduleNumber) {
        navItems.forEach((btn) => {
            btn.classList.toggle("is-selected", btn.dataset.moduleNumber === String(moduleNumber));
        });
    }

    // 3. Handle sidebar module navigation clicks
    navItems.forEach((button) => {
        button.addEventListener("click", () => {
            const number = button.dataset.moduleNumber;
            const name = button.dataset.moduleName;
            const status = button.dataset.moduleStatus;

            selectNavModule(number);

            if (status === "active") {
                if (number === "1") {
                    window.scrollTo({ top: 0, behavior: "smooth" });
                } else if (number === "2" && scannerPanel) {
                    scannerPanel.scrollIntoView({ behavior: "smooth", block: "start" });
                } else if (number === "3" && evilTwinPanel) {
                    evilTwinPanel.scrollIntoView({ behavior: "smooth", block: "start" });
                } else if (number === "4" && analysisPanel) {
                    analysisPanel.scrollIntoView({ behavior: "smooth", block: "start" });
                } else if (number === "5" && fingerprintPanel) {
                    fingerprintPanel.scrollIntoView({ behavior: "smooth", block: "start" });
                } else if (number === "6" && riskPanel) {
                    riskPanel.scrollIntoView({ behavior: "smooth", block: "start" });
                } else if (number === "7" && alertsPanel) {
                    alertsPanel.scrollIntoView({ behavior: "smooth", block: "start" });
                }
                showFeedback(
                    `Module ${number} (${name}) is active on this dashboard.`,
                    "info"
                );
            } else {
                showFeedback(
                    `Module ${number} (${name}) has not been implemented yet. Wait until we approve and build it in sequence.`,
                    "info"
                );
            }
        });
    });
});
