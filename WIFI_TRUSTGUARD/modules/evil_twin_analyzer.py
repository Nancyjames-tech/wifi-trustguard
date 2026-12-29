"""
Module 3: Potential Evil Twin Indicator Analysis

Reuses existing outputs from:
  - Module 4 (Wi-Fi Security Analysis): duplicate SSID groups & security/cipher mismatches
  - Module 5 (SQLite Fingerprint Storage & Comparison): new BSSID for known SSID
    and unexpected SSID/security/cipher changes on the same BSSID

Important honesty & safety principles:
  - Duplicate SSIDs, signal strength changes, channel changes, or a new BSSID alone
    are NOT proof of an Evil Twin attack.
  - Never outputs a definitive "Fake Wi-Fi" or "Genuine Wi-Fi" verdict.
  - Classifies observations cautiously as: "Info", "Caution", "Suspicious",
    or "No Indicators Noted".
  - Does not modify existing modules, SQLite history, or perform automatic blocking.
"""

EVIL_TWIN_DISCLAIMER = (
    "This module highlights potential Evil Twin indicators for manual review only. "
    "Duplicate SSIDs, signal fluctuations, channel changes, or a new BSSID alone do NOT "
    "confirm an attack. It cannot definitively label a network as 'Fake Wi-Fi' or 'Genuine Wi-Fi'."
)


def _normalize_ssid(ssid: str) -> str:
    """Normalize a non-empty SSID for matching against Module 4 duplicate groups."""
    return (ssid or "").strip().lower()


def _build_duplicate_group_lookup(analysis: dict | None) -> dict[str, dict]:
    """Map normalized SSID -> Module 4 duplicate group metadata."""
    lookup: dict[str, dict] = {}
    for group in (analysis or {}).get("duplicate_groups") or []:
        key = _normalize_ssid(group.get("ssid", ""))
        if key:
            lookup[key] = group
    return lookup


def analyze_evil_twin_indicators(
    networks: list[dict],
    analysis: dict | None = None,
) -> dict:
    """
    Evaluate scanned networks for potential Evil Twin indicator patterns by
    reusing Module 4 duplicate/security analysis and Module 5 fingerprint history.

    Note:
      Signal strength changes and channel changes are intentionally NOT counted
      as Evil Twin indicators.
    """
    dup_lookup = _build_duplicate_group_lookup(analysis)
    assessments = []

    counts = {
        "suspicious": 0,
        "caution": 0,
        "info": 0,
        "none": 0,
    }
    indicator_totals = {
        "same_ssid_diff_bssid": 0,
        "security_mismatch": 0,
        "cipher_mismatch": 0,
        "new_bssid_known_ssid": 0,
        "unexpected_fingerprint_change": 0,
    }
    seen_dup_ssids = set()

    for net in networks or []:
        ssid = net.get("display_ssid") or net.get("ssid") or "Unknown"
        raw_ssid = net.get("ssid") or ""
        bssid = net.get("bssid") or "Unavailable"
        is_hidden = bool(net.get("is_hidden"))
        security_display = net.get("encryption_display") or net.get("security_tier") or "Unavailable"

        fp = net.get("fingerprint") or {}
        fp_changes = fp.get("changes") or []

        evidence = []
        score = 0
        dup_group = dup_lookup.get(_normalize_ssid(raw_ssid)) if not is_hidden else None

        # 1. Same SSID, Different BSSID Analysis (reuses Module 4)
        if dup_group:
            if _normalize_ssid(raw_ssid) not in seen_dup_ssids:
                indicator_totals["same_ssid_diff_bssid"] += 1
                seen_dup_ssids.add(_normalize_ssid(raw_ssid))
            ap_count = dup_group.get("ap_count", 2)
            evidence.append(
                {
                    "code": "SAME_SSID_DIFF_BSSID",
                    "label": f"Same SSID, Different BSSID ({ap_count} APs)",
                    "source": "Module 4 – Security Analysis",
                    "category": "info",
                    "detail": (
                        f"{ap_count} unique BSSIDs broadcast '{ssid}'. "
                        "This alone is NOT malicious; dual-band routers, repeaters, and mesh networks "
                        "commonly share an SSID."
                    ),
                }
            )

            # 2. Security / Cipher Mismatch Analysis (reuses Module 4)
            if dup_group.get("has_security_mismatch"):
                score += 2
                indicator_totals["security_mismatch"] += 1
                variants = ", ".join(dup_group.get("security_variants") or [])
                evidence.append(
                    {
                        "code": "SECURITY_MISMATCH",
                        "label": "Security Mismatch (Same SSID)",
                        "source": "Module 4 – Security Analysis",
                        "category": "suspicious",
                        "detail": (
                            f"Access points sharing '{ssid}' report different security settings ({variants}). "
                            "This warrants verification before connecting."
                        ),
                    }
                )
            elif dup_group.get("has_cipher_mismatch"):
                score += 1
                indicator_totals["cipher_mismatch"] += 1
                variants = ", ".join(dup_group.get("security_variants") or [])
                evidence.append(
                    {
                        "code": "CIPHER_MISMATCH",
                        "label": "Cipher Mismatch (Same SSID)",
                        "source": "Module 4 – Security Analysis",
                        "category": "caution",
                        "detail": (
                            f"Access points sharing '{ssid}' report different encryption ciphers ({variants}). "
                            "Verify whether mixed-mode configuration is intentional."
                        ),
                    }
                )

        # 3. New BSSID Monitoring for Known SSID (reuses Module 5)
        new_bssid_changes = [
            ch for ch in fp_changes if ch.get("field") == "bssid" and ch.get("category") == "info"
        ]
        if new_bssid_changes:
            indicator_totals["new_bssid_known_ssid"] += 1
            ch = new_bssid_changes[0]
            evidence.append(
                {
                    "code": "NEW_BSSID_KNOWN_SSID",
                    "label": "New BSSID for Known SSID",
                    "source": "Module 5 – Fingerprint History",
                    "category": "info",
                    "detail": (
                        f"'{ssid}' was previously seen with {ch.get('previous')}, and now appeared on "
                        f"BSSID {bssid}. On its own this is informational (could be a mesh node, extender, "
                        "or phone hotspot restart)."
                    ),
                }
            )

        # 4. Unexpected Fingerprint Change Analysis on Same BSSID (reuses Module 5)
        # Note: normal signal fluctuations & channel changes are deliberately ignored.
        unexpected_fp_changes = [
            ch
            for ch in fp_changes
            if ch.get("category") == "unexpected"
            and ch.get("field") in ("ssid", "security_type", "encryption")
        ]
        if unexpected_fp_changes:
            indicator_totals["unexpected_fingerprint_change"] += len(unexpected_fp_changes)
            for ch in unexpected_fp_changes:
                score += 1
                evidence.append(
                    {
                        "code": f"UNEXPECTED_FP_{ch.get('field', 'CHANGE').upper()}",
                        "label": ch.get("label") or "Unexpected Fingerprint Change",
                        "source": "Module 5 – Fingerprint Comparison",
                        "category": "caution",
                        "detail": (
                            f"Same BSSID ({bssid}) changed {ch.get('label', 'characteristic').lower()}: "
                            f"{ch.get('previous')} → {ch.get('current')}. "
                            "May be an intentional router update or something worth reviewing."
                        ),
                    }
                )

        # 5. Combined Potential Evil Twin Assessment (no definitive Fake/Genuine verdict)
        if score >= 2:
            severity = "Suspicious"
            severity_key = "suspicious"
            counts["suspicious"] += 1
            explanation = (
                "Multiple or high-concern indicators were observed (such as a security mismatch "
                "across the same SSID or combined unexpected fingerprint changes). Verify this "
                "access point with the network owner before connecting. This is a warning, not a "
                "confirmed Evil Twin attack."
            )
        elif score == 1:
            severity = "Caution"
            severity_key = "caution"
            counts["caution"] += 1
            explanation = (
                "One unexpected characteristic or cipher mismatch was observed and warrants manual "
                "verification. This alone does not confirm an Evil Twin attack."
            )
        elif evidence:
            severity = "Info"
            severity_key = "info"
            counts["info"] += 1
            explanation = (
                "Only informational patterns were observed (such as matching duplicate SSIDs across "
                "bands/APs or a new BSSID without conflicting security). No strong Evil Twin indicator "
                "was detected, though safety cannot be guaranteed."
            )
        else:
            severity = "No Indicators Noted"
            severity_key = "none"
            counts["none"] += 1
            explanation = (
                "No duplicate SSID, new-BSSID-for-known-SSID, or unexpected fingerprint-change "
                "indicators were noted for this network in the latest scan. This does not guarantee "
                "the network is safe."
            )

        assessments.append(
            {
                "ssid": ssid,
                "bssid": bssid,
                "security_display": security_display,
                "severity": severity,
                "severity_key": severity_key,
                "indicator_count": len(evidence),
                "evidence": evidence,
                "explanation": explanation,
                "is_confirmed_attack": False,
            }
        )

    # Sort highest concern first
    order = {"suspicious": 0, "caution": 1, "info": 2, "none": 3}
    assessments.sort(key=lambda a: (order.get(a["severity_key"], 4), a["ssid"].lower(), a["bssid"].lower()))

    return {
        "assessments": assessments,
        "summary": {
            "total_evaluated": len(assessments),
            "suspicious_count": counts["suspicious"],
            "caution_count": counts["caution"],
            "info_count": counts["info"],
            "no_indicator_count": counts["none"],
            "indicator_totals": indicator_totals,
            "data_origin": "Derived from live scan + Module 4 & Module 5 outputs",
            "disclaimer": EVIL_TWIN_DISCLAIMER,
        },
    }
