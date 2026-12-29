"""
Module 6: Alerts and Recommendations

Generates clear, human-readable alerts and practical Wi-Fi safety
recommendations using actual outputs from:
  - Module 3 (Wi-Fi Security Analysis)
  - Module 4 (SQLite Fingerprint Comparison)
  - Module 5 (Random Forest Risk Classification – synthetic demonstration data)

Important principles:
  - Warnings are indicators for review, NOT confirmed attacks.
  - No automatic attack recovery is performed.
  - The application cannot guarantee network safety.
  - Synthetic ML predictions remain explicitly labelled as demonstration results.
"""


ALERTS_DISCLAIMER = (
    "Alerts are warnings intended for manual review—NOT confirmed attacks. "
    "Wi-Fi TrustGuard does not perform automatic attack recovery and cannot guarantee network safety. "
    "Risk levels from Module 5 use a model trained on synthetic demonstration data."
)

GENERAL_SAFETY_TIPS = [
    "Verify exact network names (SSIDs) with the venue or owner before connecting.",
    "Disable auto-connect on public or untrusted Wi-Fi networks.",
    "Avoid banking, passwords, or sensitive logins on open/unsecured networks unless using a trusted VPN.",
    "Use WPA2-AES (CCMP) or WPA3 with a strong passphrase on routers you own or manage.",
]


def _make_alert(
    alert_id: int,
    severity: str,
    title: str,
    ssid: str,
    bssid: str,
    reason: str,
    recommendation: str,
    source: str,
    is_synthetic_ml: bool = False,
) -> dict:
    """Create a structured alert dictionary with consistent honesty flags."""
    severity_map = {
        "High Risk": "high",
        "Caution": "caution",
        "Info": "info",
    }
    return {
        "id": f"alert-{alert_id}",
        "severity": severity,
        "severity_key": severity_map.get(severity, "info"),
        "title": title,
        "ssid": ssid,
        "bssid": bssid,
        "reason": reason,
        "recommendation": recommendation,
        "source": source,
        "is_confirmed_attack": False,
        "is_synthetic_ml": is_synthetic_ml,
        "status_note": "Warning only — NOT a confirmed attack",
    }


def generate_alerts_and_recommendations(
    networks: list[dict],
    analysis: dict | None = None,
    fingerprint_summary: dict | None = None,
    risk_summary: dict | None = None,
) -> dict:
    """
    Generate alerts, explanations, and practical safety recommendations from
    actual scan analysis (M3), fingerprint comparisons (M4), and ML risk (M5).
    """
    alerts = []
    next_id = 1

    for net in networks or []:
        ssid = net.get("display_ssid") or net.get("ssid") or "Unknown"
        bssid = net.get("bssid") or "Unavailable"
        indicators = net.get("indicators") or []
        fp = net.get("fingerprint") or {}
        risk = net.get("risk") or {}

        has_specific_high = False
        has_specific_caution = False

        # 1. Alerts from Module 3 (Wi-Fi Security Analysis)
        for ind in indicators:
            code = ind.get("code")
            detail = ind.get("detail") or "Security characteristic worth reviewing."

            if code == "DUPLICATE_SECURITY_MISMATCH":
                has_specific_high = True
                alerts.append(
                    _make_alert(
                        next_id,
                        "High Risk",
                        "Duplicate SSID Security Mismatch",
                        ssid,
                        bssid,
                        f"Multiple access points share '{ssid}' with conflicting security levels. {detail}",
                        (
                            "Do not connect automatically. Confirm the legitimate access point and "
                            "encryption type with the network owner before entering credentials."
                        ),
                        "Module 3 – Security Analysis",
                    )
                )
                next_id += 1

            elif code == "OPEN_NETWORK":
                has_specific_caution = True
                alerts.append(
                    _make_alert(
                        next_id,
                        "Caution",
                        "Open / Unsecured Network",
                        ssid,
                        bssid,
                        "No link-layer Wi-Fi encryption was detected. Nearby devices could observe unencrypted traffic. This alone is not proof of an attack.",
                        (
                            "Avoid sensitive logins or transactions on this network. Prefer HTTPS-only sites, "
                            "a trusted VPN, or your mobile data connection."
                        ),
                        "Module 3 – Security Analysis",
                    )
                )
                next_id += 1

            elif code == "WEAK_ENCRYPTION":
                has_specific_caution = True
                alerts.append(
                    _make_alert(
                        next_id,
                        "Caution",
                        f"Weak / Legacy Encryption ({net.get('security_tier') or 'Legacy'})",
                        ssid,
                        bssid,
                        f"{detail} Weak encryption alone does not prove an attack is occurring.",
                        (
                            "If you manage this router, upgrade to WPA2-AES (CCMP) or WPA3. "
                            "Otherwise, limit sensitive activity and prefer a VPN."
                        ),
                        "Module 3 – Security Analysis",
                    )
                )
                next_id += 1

            elif code == "DUPLICATE_CIPHER_MISMATCH":
                has_specific_caution = True
                alerts.append(
                    _make_alert(
                        next_id,
                        "Caution",
                        "Duplicate SSID Cipher Mismatch",
                        ssid,
                        bssid,
                        detail,
                        (
                            "Check with the network administrator whether mixed cipher modes are intentional "
                            "(for legacy devices), and prefer connecting to a WPA2-CCMP or WPA3 AP."
                        ),
                        "Module 3 – Security Analysis",
                    )
                )
                next_id += 1

            elif code == "DUPLICATE_SSID_INFO":
                alerts.append(
                    _make_alert(
                        next_id,
                        "Info",
                        "Matching Duplicate SSID Detected",
                        ssid,
                        bssid,
                        detail,
                        (
                            "No action is required if this is a known mesh system, dual-band router, "
                            "or campus/office network. Keep normal verification habits on unfamiliar networks."
                        ),
                        "Module 3 – Security Analysis",
                    )
                )
                next_id += 1

            elif code == "HIDDEN_SSID":
                alerts.append(
                    _make_alert(
                        next_id,
                        "Info",
                        "Hidden SSID Network",
                        ssid,
                        bssid,
                        "This network hides its name from broadcast beacons. Hidden SSIDs are not proof of malicious activity.",
                        "Connect only if you know and trust the exact network owner and credentials.",
                        "Module 3 – Security Analysis",
                    )
                )
                next_id += 1

            elif code == "UNKNOWN_SECURITY":
                alerts.append(
                    _make_alert(
                        next_id,
                        "Info",
                        "Security Characteristics Unavailable",
                        ssid,
                        bssid,
                        "Windows WLAN scan output did not include complete authentication or encryption details for this AP.",
                        "Refresh the scan once or check Windows Wi-Fi settings directly before connecting.",
                        "Module 3 – Security Analysis",
                    )
                )
                next_id += 1

        # 2. Alerts from Module 4 (SQLite Fingerprint Comparison)
        fp_status = fp.get("status")
        fp_changes = fp.get("changes") or []
        if fp_status == "unexpected_change":
            has_specific_caution = True
            change_summary = "; ".join(
                f"{ch.get('label')}: {ch.get('previous')} → {ch.get('current')}"
                for ch in fp_changes
                if ch.get("category") == "unexpected"
            )
            alerts.append(
                _make_alert(
                    next_id,
                    "Caution",
                    "Unexpected Fingerprint Change",
                    ssid,
                    bssid,
                    (
                        f"Compared to previous SQLite observations, unexpected changes occurred "
                        f"({change_summary or fp.get('summary_text')}). "
                        f"A changed fingerprint does not automatically confirm an attack."
                    ),
                    (
                        "Verify whether the router owner renamed the network, reset settings, or changed "
                        "encryption. If unexpected, temporarily disconnect and forget the saved profile."
                    ),
                    "Module 4 – Fingerprint Comparison",
                )
            )
            next_id += 1

        elif fp_status == "info_change":
            info_summary = "; ".join(
                f"{ch.get('label')}: {ch.get('previous')} → {ch.get('current')}"
                for ch in fp_changes
                if ch.get("category") == "info"
            )
            alerts.append(
                _make_alert(
                    next_id,
                    "Info",
                    fp.get("status_label") or "Informational Fingerprint Change",
                    ssid,
                    bssid,
                    info_summary or fp.get("summary_text") or "Informational change recorded in SQLite.",
                    "Confirm if a new mesh node, extender, band change, or phone hotspot restart occurred.",
                    "Module 4 – Fingerprint Comparison",
                )
            )
            next_id += 1

        elif fp_status == "normal_change":
            normal_summary = "; ".join(
                f"{ch.get('label')}: {ch.get('previous')} → {ch.get('current')}"
                for ch in fp_changes
                if ch.get("category") == "normal"
            )
            alerts.append(
                _make_alert(
                    next_id,
                    "Info",
                    "Normal Signal or Channel Change",
                    ssid,
                    bssid,
                    (
                        f"Expected fluctuation observed ({normal_summary}). "
                        f"Signal and channel shifts are normal Wi-Fi behavior."
                    ),
                    "No security action required for routine signal strength or channel changes.",
                    "Module 4 – Fingerprint Comparison",
                )
            )
            next_id += 1

        # 3. Alerts from Module 5 (Random Forest – clearly labelled synthetic demo!)
        risk_level = risk.get("level")
        risk_conf = risk.get("confidence_percent")
        risk_reasons = "; ".join(risk.get("reasons") or [])

        if risk_level == "High":
            alerts.append(
                _make_alert(
                    next_id,
                    "High Risk",
                    "High Potential Risk (Synthetic Demo ML)",
                    ssid,
                    bssid,
                    (
                        f"The Random Forest model (trained on synthetic demonstration data) predicted "
                        f"High potential risk ({risk_conf}% confidence). Reasons: {risk_reasons}"
                    ),
                    (
                        "Avoid connecting until the network owner verifies its security settings and BSSID. "
                        "Treat this as an educational warning, not a confirmed attack."
                    ),
                    "Module 5 – Synthetic RF Model",
                    is_synthetic_ml=True,
                )
            )
            next_id += 1

        elif risk_level == "Medium" and not has_specific_caution and not has_specific_high:
            alerts.append(
                _make_alert(
                    next_id,
                    "Caution",
                    "Medium Potential Risk (Synthetic Demo ML)",
                    ssid,
                    bssid,
                    (
                        f"The Random Forest model (trained on synthetic demonstration data) predicted "
                        f"Medium potential risk ({risk_conf}% confidence). Reasons: {risk_reasons}"
                    ),
                    (
                        "Review encryption details and verify the access point before transmitting sensitive data."
                    ),
                    "Module 5 – Synthetic RF Model",
                    is_synthetic_ml=True,
                )
            )
            next_id += 1

    # If a scan ran cleanly and produced no High/Caution alerts, add an honest Info status card
    high_count = sum(1 for a in alerts if a["severity"] == "High Risk")
    caution_count = sum(1 for a in alerts if a["severity"] == "Caution")
    info_count = sum(1 for a in alerts if a["severity"] == "Info")

    if networks and high_count == 0 and caution_count == 0 and info_count == 0:
        alerts.append(
            _make_alert(
                next_id,
                "Info",
                "No Caution or High-Risk Warnings Found",
                f"{len(networks)} network(s)",
                "—",
                (
                    "Detected networks currently report standard/strong encryption with no "
                    "duplicate security mismatches or unexpected fingerprint changes."
                ),
                (
                    "Continue basic Wi-Fi hygiene (keep devices updated, verify unfamiliar hotspots). "
                    "No tool can guarantee complete network safety."
                ),
                "Modules 3–5 Summary",
            )
        )
        info_count += 1

    # Sort: High Risk -> Caution -> Info, then SSID
    order = {"high": 0, "caution": 1, "info": 2}
    alerts.sort(key=lambda a: (order.get(a["severity_key"], 3), a["ssid"].lower(), a["bssid"].lower()))

    return {
        "alerts": alerts,
        "summary": {
            "total_alerts": len(alerts),
            "high_risk_count": high_count,
            "caution_count": caution_count,
            "info_count": info_count,
            "risk_counts": {
                "Low": int((risk_summary or {}).get("low_count", 0)),
                "Medium": int((risk_summary or {}).get("medium_count", 0)),
                "High": int((risk_summary or {}).get("high_count", 0)),
            },
            "is_synthetic_ml_used": True,
            "synthetic_ml_note": (
                "Risk classifications come from Module 5's Random Forest trained on synthetic "
                "demonstration data and do NOT prove real-world attack detection."
            ),
            "general_tips": GENERAL_SAFETY_TIPS,
            "disclaimer": ALERTS_DISCLAIMER,
        },
    }
