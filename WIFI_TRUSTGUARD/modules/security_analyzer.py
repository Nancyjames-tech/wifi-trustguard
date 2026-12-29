"""
Module 4: Wi-Fi Security Analysis
(Internal dependency: runs after Module 2 scanning, feeds Module 3 Evil Twin,
Inspects real scanned Wi-Fi networks to:
  1. Identify open or unsecured networks.
  2. Identify duplicate SSIDs (multiple unique BSSIDs sharing a name).
  3. Compare available security characteristics across networks.
  4. Report cautious, human-readable suspicious indicators.

Important note:
  Duplicate SSIDs alone are NOT treated as confirmed attacks because
  mesh systems, dual-band routers, and campus/office repeaters routinely
  broadcast the same SSID on multiple BSSIDs.
"""

from collections import defaultdict


def classify_security_strength(authentication: str, encryption: str) -> tuple[str, bool, bool]:
    """
    Classify a network's authentication and encryption into a clear tier.

    Returns:
        (tier_label, is_open, is_weak)
    """
    auth = (authentication or "").strip().lower()
    enc = (encryption or "").strip().lower()

    if auth in ("", "unavailable") and enc in ("", "unavailable"):
        return ("Unknown", False, False)

    # Enhanced Open (OWE) provides opportunistic encryption, unlike plain Open
    if "owe" in auth:
        return ("Enhanced Open (OWE)", False, False)

    # Plain Open or no encryption
    if auth == "open" or enc == "none":
        if "wep" in enc:
            return ("Weak / Legacy (WEP)", False, True)
        return ("Open / Unsecured", True, True)

    # Legacy/weak protocols
    if "wep" in auth or "wep" in enc:
        return ("Weak / Legacy (WEP)", False, True)
    if "tkip" in enc:
        return ("Weak / Legacy (TKIP)", False, True)
    if auth in ("wpa-personal", "wpa-enterprise", "wpa"):
        return ("Weak / Legacy (WPA)", False, True)

    # Modern standards
    if "wpa3" in auth:
        return ("Strong (WPA3)", False, False)
    if "wpa2" in auth:
        return ("Standard (WPA2)", False, False)

    return ("Other", False, False)


def _normalize_ssid_key(ssid: str) -> str:
    """Normalize a non-empty SSID for duplicate comparison."""
    return (ssid or "").strip().lower()


def analyze_networks(networks: list[dict]) -> dict:
    """
    Analyze a list of network records produced by Module 2's Wi-Fi scanner.
    (Reused by Module 3 Evil Twin analysis, Module 6 ML risk, and Module 7 alerts.)
    Returns enriched network dictionaries along with summary statistics,
    encryption breakdown, and duplicate SSID comparisons.
    """
    # Group non-hidden SSIDs to detect multiple BSSIDs sharing the same name
    ssid_groups = defaultdict(list)
    for net in networks:
        if not net.get("is_hidden") and (net.get("ssid") or "").strip():
            ssid_groups[_normalize_ssid_key(net["ssid"])].append(net)

    # Build duplicate SSID analysis metadata
    duplicate_groups = []
    duplicate_group_map = {}

    for norm_key, group_nets in ssid_groups.items():
        unique_bssids = sorted(
            {
                n.get("bssid", "Unavailable")
                for n in group_nets
                if n.get("bssid") and n.get("bssid") != "Unavailable"
            }
        )
        # Only treat as duplicate SSID if 2+ unique BSSIDs share the name
        if len(unique_bssids) < 2:
            continue

        auth_variants = sorted({n.get("authentication", "Unavailable") for n in group_nets})
        enc_variants = sorted({n.get("encryption", "Unavailable") for n in group_nets})
        combo_variants = sorted({n.get("encryption_display", "Unavailable") for n in group_nets})
        bands = sorted({n.get("band", "Unavailable") for n in group_nets if n.get("band") != "Unavailable"})
        channels = sorted(
            {str(n["channel"]) for n in group_nets if n.get("channel") is not None},
            key=lambda c: int(c) if c.isdigit() else 9999,
        )

        # Check meaningful mismatches in security characteristics
        tier_variants = sorted(
            {classify_security_strength(n.get("authentication", ""), n.get("encryption", ""))[0] for n in group_nets}
        )
        has_security_mismatch = len(tier_variants) > 1 or len(auth_variants) > 1
        has_cipher_mismatch = len(enc_variants) > 1
        has_open_variant = any(
            classify_security_strength(n.get("authentication", ""), n.get("encryption", ""))[1]
            for n in group_nets
        )

        if has_open_variant and len(tier_variants) > 1:
            assessment = (
                "Suspicious difference: at least one AP with this SSID is Open/Unsecured while "
                "another uses encryption. Verify before connecting."
            )
            severity = "suspicious"
        elif has_security_mismatch:
            assessment = (
                "Security mismatch: APs sharing this SSID use different authentication/security levels. "
                "Review carefully (could be a misconfigured AP or an impersonation attempt)."
            )
            severity = "suspicious"
        elif has_cipher_mismatch:
            assessment = (
                "Encryption cipher mismatch: APs sharing this SSID report different ciphers. "
                "Verify if this is an intentional mixed-mode router configuration."
            )
            severity = "caution"
        else:
            assessment = (
                "Duplicate SSID with matching security settings. This alone is NOT a confirmed attack; "
                "dual-band routers, repeaters, and mesh networks commonly share an SSID."
            )
            severity = "info"

        group_info = {
            "ssid": group_nets[0].get("display_ssid") or group_nets[0].get("ssid"),
            "ap_count": len(unique_bssids),
            "unique_bssids": unique_bssids,
            "security_variants": combo_variants,
            "bands": bands,
            "channels": channels,
            "has_security_mismatch": has_security_mismatch,
            "has_cipher_mismatch": has_cipher_mismatch,
            "has_open_variant": has_open_variant,
            "severity": severity,
            "assessment": assessment,
        }
        duplicate_groups.append(group_info)
        duplicate_group_map[norm_key] = group_info

    # Sort duplicate groups with suspicious mismatches first
    severity_order = {"suspicious": 0, "caution": 1, "info": 2}
    duplicate_groups.sort(key=lambda g: (severity_order.get(g["severity"], 3), g["ssid"].lower()))

    # Analyze each individual network entry
    enriched_networks = []
    security_breakdown = defaultdict(int)
    open_count = 0
    weak_count = 0
    suspicious_indicator_total = 0
    caution_indicator_total = 0
    info_indicator_total = 0
    networks_with_suspicious_flags = 0
    networks_with_flags = 0

    for net in networks:
        item = dict(net)
        tier, is_open, is_weak = classify_security_strength(
            item.get("authentication", ""),
            item.get("encryption", ""),
        )
        security_breakdown[tier] += 1

        indicators = []

        if is_open:
            open_count += 1
            indicators.append(
                {
                    "code": "OPEN_NETWORK",
                    "label": "Open / Unsecured",
                    "severity": "caution",
                    "detail": (
                        "Network does not appear to use link-layer encryption; traffic may be exposed. "
                        "Marked as caution (not proof of an attack)."
                    ),
                }
            )
        elif is_weak:
            weak_count += 1
            indicators.append(
                {
                    "code": "WEAK_ENCRYPTION",
                    "label": tier,
                    "severity": "caution",
                    "detail": (
                        "Legacy or weak Wi-Fi security protocol detected; prefer WPA2-CCMP or WPA3. "
                        "Weak encryption alone does not prove an attack."
                    ),
                }
            )

        norm_key = _normalize_ssid_key(item.get("ssid", ""))
        dup_info = duplicate_group_map.get(norm_key) if not item.get("is_hidden") else None
        if dup_info:
            if dup_info["has_security_mismatch"]:
                indicators.append(
                    {
                        "code": "DUPLICATE_SECURITY_MISMATCH",
                        "label": "Duplicate SSID (Security Mismatch)",
                        "severity": "suspicious",
                        "detail": dup_info["assessment"],
                    }
                )
            elif dup_info["has_cipher_mismatch"]:
                indicators.append(
                    {
                        "code": "DUPLICATE_CIPHER_MISMATCH",
                        "label": "Duplicate SSID (Cipher Mismatch)",
                        "severity": "caution",
                        "detail": dup_info["assessment"],
                    }
                )
            else:
                indicators.append(
                    {
                        "code": "DUPLICATE_SSID_INFO",
                        "label": f"Duplicate SSID ({dup_info['ap_count']} APs)",
                        "severity": "info",
                        "detail": dup_info["assessment"],
                    }
                )

        if item.get("is_hidden"):
            indicators.append(
                {
                    "code": "HIDDEN_SSID",
                    "label": "Hidden SSID",
                    "severity": "info",
                    "detail": "Network does not broadcast its SSID. This alone is not proof of an attack.",
                }
            )

        if tier == "Unknown":
            indicators.append(
                {
                    "code": "UNKNOWN_SECURITY",
                    "label": "Security Unknown",
                    "severity": "info",
                    "detail": "Authentication/encryption information was unavailable in the Windows scan.",
                }
            )

        # Count indicators by severity
        has_suspicious_flag = False
        has_caution_flag = False
        for ind in indicators:
            if ind["severity"] == "suspicious":
                suspicious_indicator_total += 1
                has_suspicious_flag = True
            elif ind["severity"] == "caution":
                caution_indicator_total += 1
                has_caution_flag = True
            else:
                info_indicator_total += 1

        if has_suspicious_flag:
            networks_with_suspicious_flags += 1
        if has_suspicious_flag or has_caution_flag:
            networks_with_flags += 1

        item["security_tier"] = tier
        item["is_open"] = is_open
        item["is_weak"] = is_weak
        item["is_duplicate_ssid"] = dup_info is not None
        item["indicators"] = indicators
        item["indicator_count"] = len(indicators)
        item["has_suspicious_flag"] = has_suspicious_flag
        item["has_caution_flag"] = has_caution_flag
        enriched_networks.append(item)

    # Sort breakdown consistently
    tier_order = [
        "Strong (WPA3)",
        "Standard (WPA2)",
        "Enhanced Open (OWE)",
        "Weak / Legacy (WPA)",
        "Weak / Legacy (TKIP)",
        "Weak / Legacy (WEP)",
        "Open / Unsecured",
        "Other",
        "Unknown",
    ]
    ordered_breakdown = [
        {"tier": tier, "count": security_breakdown[tier]}
        for tier in tier_order
        if security_breakdown.get(tier, 0) > 0
    ]

    return {
        "networks": enriched_networks,
        "summary": {
            "total_networks": len(enriched_networks),
            "open_networks": open_count,
            "weak_networks": weak_count,
            "duplicate_ssid_groups_count": len(duplicate_groups),
            "suspicious_indicators": suspicious_indicator_total,
            "suspicious_count": suspicious_indicator_total,
            "caution_count": caution_indicator_total,
            "info_count": info_indicator_total,
            "networks_with_suspicious_flags": networks_with_suspicious_flags,
            "networks_with_flags": networks_with_flags,
            "security_breakdown": ordered_breakdown,
            "duplicate_groups": duplicate_groups,
            "note": (
                "Open and weak/legacy networks are labeled caution (not proof of an attack). "
                "Duplicate SSIDs alone are informational only; only security mismatches across "
                "duplicate SSIDs are counted as suspicious. Analysis cannot guarantee network safety."
            ),
        },
    }
