"""
Module 5: Wi-Fi Fingerprint Storage and Comparison (SQLite)

Stores real scanned Wi-Fi access point observations in SQLite and compares
new scans against previous observations for each BSSID (and known SSIDs).

Important principles:
  - Normal signal fluctuations and channel changes are expected and treated
    as normal changes, NOT suspicious activity.
  - Unexpected changes (such as security type, encryption cipher, or SSID
    changes on the same BSSID) are highlighted for review, NOT automatically
    classified as attacks.
"""

from contextlib import closing
from pathlib import Path
import sqlite3

from config import DATA_DIR

DEFAULT_DB_PATH = DATA_DIR / "wifi_trustguard.db"


def _get_connection(db_path: Path | str) -> sqlite3.Connection:
    """Open a SQLite connection configured to return rows as dict-like objects."""
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: Path | str = DEFAULT_DB_PATH) -> None:
    """Create the SQLite database file and required tables if missing."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with closing(_get_connection(path)) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time TEXT NOT NULL,
                interface_name TEXT,
                network_count INTEGER NOT NULL DEFAULT 0,
                open_count INTEGER NOT NULL DEFAULT 0,
                suspicious_count INTEGER NOT NULL DEFAULT 0,
                caution_count INTEGER NOT NULL DEFAULT 0,
                info_count INTEGER NOT NULL DEFAULT 0,
                risk_low_count INTEGER NOT NULL DEFAULT 0,
                risk_medium_count INTEGER NOT NULL DEFAULT 0,
                risk_high_count INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        # Safe backward-compatible migration for existing SQLite databases
        existing_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(scans)").fetchall()
        }
        for col_name in ("risk_low_count", "risk_medium_count", "risk_high_count"):
            if col_name not in existing_cols:
                conn.execute(
                    f"ALTER TABLE scans ADD COLUMN {col_name} INTEGER NOT NULL DEFAULT 0"
                )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS observations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                ssid TEXT NOT NULL,
                display_ssid TEXT NOT NULL,
                is_hidden INTEGER NOT NULL DEFAULT 0,
                bssid TEXT NOT NULL,
                bssid_norm TEXT NOT NULL,
                signal_percent INTEGER,
                authentication TEXT,
                encryption TEXT,
                encryption_display TEXT,
                security_tier TEXT,
                channel INTEGER,
                band TEXT,
                radio_type TEXT,
                observed_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_obs_bssid_norm_id
            ON observations (bssid_norm, id DESC)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_obs_ssid_lower
            ON observations (LOWER(ssid))
            """
        )
        conn.commit()


def _normalize_bssid(bssid: str) -> str:
    return (bssid or "").strip().lower()


def _normalize_ssid(ssid: str) -> str:
    return (ssid or "").strip().lower()


def _clean_text(value: str | None) -> str:
    text = (value or "").strip()
    return text if text else "Unavailable"


def _fetch_latest_observations(conn: sqlite3.Connection) -> dict[str, dict]:
    """Return the most recent stored observation keyed by normalized BSSID."""
    rows = conn.execute(
        """
        SELECT o.*
        FROM observations o
        INNER JOIN (
            SELECT bssid_norm, MAX(id) AS max_id
            FROM observations
            WHERE bssid_norm != 'unavailable' AND bssid_norm != ''
            GROUP BY bssid_norm
        ) latest ON o.id = latest.max_id
        """
    ).fetchall()
    return {row["bssid_norm"]: dict(row) for row in rows}


def _fetch_known_bssids_by_ssid(conn: sqlite3.Connection) -> dict[str, set[str]]:
    """Return sets of previously observed normalized BSSIDs for each non-hidden SSID."""
    rows = conn.execute(
        """
        SELECT LOWER(ssid) AS ssid_norm, bssid_norm
        FROM observations
        WHERE is_hidden = 0 AND TRIM(ssid) != ''
          AND bssid_norm != 'unavailable' AND bssid_norm != ''
        GROUP BY LOWER(ssid), bssid_norm
        """
    ).fetchall()
    mapping: dict[str, set[str]] = {}
    for row in rows:
        mapping.setdefault(row["ssid_norm"], set()).add(row["bssid_norm"])
    return mapping


def _compare_single_network(
    net: dict,
    previous: dict | None,
    known_bssids_by_ssid: dict[str, set[str]],
) -> dict:
    """Compare one newly scanned network against previous SQLite observations."""
    bssid_norm = _normalize_bssid(net.get("bssid", ""))
    ssid_norm = _normalize_ssid(net.get("ssid", ""))
    is_hidden = bool(net.get("is_hidden"))
    changes = []

    if bssid_norm in ("", "unavailable"):
        return {
            "status": "baseline",
            "status_label": "No BSSID",
            "previous_scan_time": None,
            "changes": [
                {
                    "field": "bssid",
                    "label": "BSSID Unavailable",
                    "previous": "—",
                    "current": "Unavailable",
                    "category": "info",
                    "detail": "Cannot reliably match fingerprint history without a BSSID.",
                }
            ],
            "summary_text": "BSSID unavailable; stored as an observation without fingerprint matching.",
        }

    # Case 1: First time this BSSID is seen in SQLite
    if previous is None:
        if not is_hidden and ssid_norm and ssid_norm in known_bssids_by_ssid:
            known_count = len(known_bssids_by_ssid[ssid_norm])
            changes.append(
                {
                    "field": "bssid",
                    "label": "New BSSID for Known SSID",
                    "previous": f"{known_count} prior BSSID(s)",
                    "current": net.get("bssid"),
                    "category": "info",
                    "detail": (
                        "This SSID was previously seen with different BSSID(s). "
                        "This could be a legitimate mesh node, extender, phone hotspot restart, "
                        "or another AP worth verifying—not proof of an attack."
                    ),
                }
            )
            return {
                "status": "info_change",
                "status_label": "New BSSID (Known SSID)",
                "previous_scan_time": None,
                "changes": changes,
                "summary_text": f"New BSSID observed for previously seen SSID ({known_count} prior BSSID(s)).",
            }

        return {
            "status": "baseline",
            "status_label": "First Seen",
            "previous_scan_time": None,
            "changes": [],
            "summary_text": "Baseline fingerprint saved to SQLite for future comparisons.",
        }

    # Case 2: BSSID previously seen — compare characteristics carefully
    prev_auth = _clean_text(previous.get("authentication"))
    curr_auth = _clean_text(net.get("authentication"))
    prev_enc = _clean_text(previous.get("encryption"))
    curr_enc = _clean_text(net.get("encryption"))
    prev_tier = _clean_text(previous.get("security_tier"))
    curr_tier = _clean_text(net.get("security_tier"))
    prev_ssid = previous.get("display_ssid") or previous.get("ssid") or "Unavailable"
    curr_ssid = net.get("display_ssid") or net.get("ssid") or "Unavailable"
    prev_band = _clean_text(previous.get("band"))
    curr_band = _clean_text(net.get("band"))
    prev_channel = previous.get("channel")
    curr_channel = net.get("channel")
    prev_signal = previous.get("signal_percent")
    curr_signal = net.get("signal_percent")

    has_unexpected = False
    has_info = False
    has_normal = False

    # Unexpected changes (worth reviewing, NOT automatically called an attack)
    if prev_ssid != curr_ssid:
        has_unexpected = True
        changes.append(
            {
                "field": "ssid",
                "label": "SSID Changed",
                "previous": prev_ssid,
                "current": curr_ssid,
                "category": "unexpected",
                "detail": (
                    "The same BSSID is now broadcasting a different SSID. "
                    "May be a router rename/reconfiguration; not automatically an attack."
                ),
            }
        )

    if prev_auth != curr_auth or prev_tier != curr_tier:
        has_unexpected = True
        changes.append(
            {
                "field": "security_type",
                "label": "Security Type Changed",
                "previous": f"{prev_auth} [{prev_tier}]",
                "current": f"{curr_auth} [{curr_tier}]",
                "category": "unexpected",
                "detail": (
                    "Authentication/security level changed on this BSSID. "
                    "Verify if this was an intentional router update or downgrade; "
                    "a changed fingerprint alone does not confirm an attack."
                ),
            }
        )

    if prev_enc != curr_enc:
        has_unexpected = True
        changes.append(
            {
                "field": "encryption",
                "label": "Encryption Cipher Changed",
                "previous": prev_enc,
                "current": curr_enc,
                "category": "unexpected",
                "detail": (
                    "Reported encryption cipher changed on this BSSID. "
                    "Verify router settings if unexpected; not automatically classified as an attack."
                ),
            }
        )

    # Informational changes (band shift)
    if prev_band != curr_band and "Unavailable" not in (prev_band, curr_band):
        has_info = True
        changes.append(
            {
                "field": "band",
                "label": "Band Changed",
                "previous": prev_band,
                "current": curr_band,
                "category": "info",
                "detail": "Frequency band changed (can occur with band steering or AP reconfiguration).",
            }
        )

    # Normal expected changes (channel & signal fluctuations)
    if prev_channel is not None and curr_channel is not None and prev_channel != curr_channel:
        has_normal = True
        changes.append(
            {
                "field": "channel",
                "label": "Channel Changed (Normal)",
                "previous": f"Ch {prev_channel}",
                "current": f"Ch {curr_channel}",
                "category": "normal",
                "detail": "Routers commonly change channels automatically to avoid interference.",
            }
        )

    if prev_signal is not None and curr_signal is not None and prev_signal != curr_signal:
        has_normal = True
        delta = curr_signal - prev_signal
        sign = "+" if delta > 0 else ""
        changes.append(
            {
                "field": "signal",
                "label": "Signal Fluctuation (Normal)",
                "previous": f"{prev_signal}%",
                "current": f"{curr_signal}% ({sign}{delta}%)",
                "category": "normal",
                "detail": "Signal strength fluctuates naturally due to distance, obstacles, or interference.",
            }
        )

    if has_unexpected:
        status = "unexpected_change"
        status_label = "Unexpected Change"
        summary_text = "Unexpected SSID/security change observed vs. previous record (verify if expected)."
    elif has_info:
        status = "info_change"
        status_label = "Info Change"
        summary_text = "Informational band change observed; security and SSID remained consistent."
    elif has_normal:
        status = "normal_change"
        status_label = "Normal Change"
        summary_text = "Only normal signal or channel changes observed since the last scan."
    else:
        status = "unchanged"
        status_label = "Unchanged"
        summary_text = "Matches the previous recorded fingerprint."

    return {
        "status": status,
        "status_label": status_label,
        "previous_scan_time": previous.get("observed_at"),
        "changes": changes,
        "summary_text": summary_text,
    }


def compare_and_store_scan(
    scan_result: dict,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> dict:
    """
    Compare a completed scan (enriched by Module 4 security analysis) against prior SQLite
    observations, then save the new scan and all observations to SQLite.
    """
    init_db(db_path)

    scan_time = scan_result.get("scan_time") or ""
    interface_name = scan_result.get("interface")
    networks = scan_result.get("networks") or []
    analysis = scan_result.get("analysis") or {}

    with closing(_get_connection(db_path)) as conn:
        # 1. Read history BEFORE inserting the current scan
        latest_by_bssid = _fetch_latest_observations(conn)
        known_bssids_by_ssid = _fetch_known_bssids_by_ssid(conn)

        # 2. Compare each network in the new scan
        enriched_networks = []
        status_counts = {
            "baseline": 0,
            "unchanged": 0,
            "normal_change": 0,
            "info_change": 0,
            "unexpected_change": 0,
        }
        change_events = []

        for net in networks:
            item = dict(net)
            bssid_norm = _normalize_bssid(item.get("bssid", ""))
            previous = latest_by_bssid.get(bssid_norm) if bssid_norm else None

            comparison = _compare_single_network(item, previous, known_bssids_by_ssid)
            item["fingerprint"] = comparison
            enriched_networks.append(item)

            st = comparison["status"]
            if st in status_counts:
                status_counts[st] += 1

            for ch in comparison["changes"]:
                change_events.append(
                    {
                        "ssid": item.get("display_ssid") or item.get("ssid") or "Unknown",
                        "bssid": item.get("bssid") or "Unavailable",
                        "status": st,
                        "previous_scan_time": comparison["previous_scan_time"],
                        **ch,
                    }
                )

        # Sort change events: unexpected first, then info, then normal
        cat_order = {"unexpected": 0, "info": 1, "normal": 2}
        change_events.sort(
            key=lambda e: (cat_order.get(e["category"], 3), e["ssid"].lower(), e["bssid"].lower())
        )

        # 3. Persist the new scan + all observations
        cur = conn.execute(
            """
            INSERT INTO scans (
                scan_time, interface_name, network_count,
                open_count, suspicious_count, caution_count, info_count
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_time,
                interface_name,
                len(enriched_networks),
                int(analysis.get("open_networks", 0)),
                int(analysis.get("suspicious_indicators", 0)),
                int(analysis.get("caution_count", 0)),
                int(analysis.get("info_count", 0)),
            ),
        )
        scan_id = cur.lastrowid

        obs_rows = [
            (
                scan_id,
                net.get("ssid", ""),
                net.get("display_ssid") or net.get("ssid") or "Unknown",
                1 if net.get("is_hidden") else 0,
                net.get("bssid") or "Unavailable",
                _normalize_bssid(net.get("bssid", "")),
                net.get("signal_percent"),
                net.get("authentication"),
                net.get("encryption"),
                net.get("encryption_display"),
                net.get("security_tier"),
                net.get("channel"),
                net.get("band"),
                net.get("radio_type"),
                scan_time,
            )
            for net in enriched_networks
        ]
        conn.executemany(
            """
            INSERT INTO observations (
                scan_id, ssid, display_ssid, is_hidden, bssid, bssid_norm,
                signal_percent, authentication, encryption, encryption_display,
                security_tier, channel, band, radio_type, observed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            obs_rows,
        )
        conn.commit()

        total_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        total_observations = conn.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
        unique_bssids = conn.execute(
            """
            SELECT COUNT(DISTINCT bssid_norm)
            FROM observations
            WHERE bssid_norm != 'unavailable' AND bssid_norm != ''
            """
        ).fetchone()[0]

    return {
        "scan_id": scan_id,
        "networks": enriched_networks,
        "fingerprint_summary": {
            "scan_id": scan_id,
            "total_stored_scans": total_scans,
            "total_stored_observations": total_observations,
            "unique_bssids": unique_bssids,
            "baseline_count": status_counts["baseline"],
            "unchanged_count": status_counts["unchanged"],
            "normal_change_count": status_counts["normal_change"],
            "info_change_count": status_counts["info_change"],
            "unexpected_change_count": status_counts["unexpected_change"],
            "changes": change_events,
            "note": (
                "Signal fluctuations and channel changes are treated as normal behavior. "
                "Unexpected SSID/security changes are highlighted for review and are NOT "
                "automatically classified as attacks."
            ),
        },
    }


def update_scan_risk_summary(
    scan_id: int,
    risk_summary: dict,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> None:
    """Persist Module 6's basic Low/Medium/High counts onto a stored scan row."""
    init_db(db_path)
    with closing(_get_connection(db_path)) as conn:
        conn.execute(
            """
            UPDATE scans
            SET risk_low_count = ?, risk_medium_count = ?, risk_high_count = ?
            WHERE id = ?
            """,
            (
                int((risk_summary or {}).get("low_count", 0)),
                int((risk_summary or {}).get("medium_count", 0)),
                int((risk_summary or {}).get("high_count", 0)),
                int(scan_id),
            ),
        )
        conn.commit()


def get_fingerprint_overview(
    db_path: Path | str = DEFAULT_DB_PATH,
    limit_scans: int = 10,
    limit_fingerprints: int = 50,
) -> dict:
    """Return SQLite storage stats, recent scans, and known AP fingerprints."""
    init_db(db_path)

    with closing(_get_connection(db_path)) as conn:
        total_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        total_observations = conn.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
        unique_bssids = conn.execute(
            """
            SELECT COUNT(DISTINCT bssid_norm)
            FROM observations
            WHERE bssid_norm != 'unavailable' AND bssid_norm != ''
            """
        ).fetchone()[0]

        risk_totals_row = conn.execute(
            """
            SELECT
                COALESCE(SUM(risk_low_count), 0) AS total_low,
                COALESCE(SUM(risk_medium_count), 0) AS total_medium,
                COALESCE(SUM(risk_high_count), 0) AS total_high
            FROM scans
            """
        ).fetchone()

        recent_scans_rows = conn.execute(
            """
            SELECT id, scan_time, interface_name, network_count,
                   open_count, suspicious_count, caution_count, info_count,
                   risk_low_count, risk_medium_count, risk_high_count
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit_scans,),
        ).fetchall()

        fingerprint_rows = conn.execute(
            """
            SELECT
                o.bssid,
                o.display_ssid,
                o.is_hidden,
                o.authentication,
                o.encryption,
                o.encryption_display,
                o.security_tier,
                o.channel,
                o.band,
                o.signal_percent,
                stats.obs_count,
                stats.first_seen,
                stats.last_seen
            FROM observations o
            INNER JOIN (
                SELECT
                    bssid_norm,
                    MAX(id) AS max_id,
                    COUNT(*) AS obs_count,
                    MIN(observed_at) AS first_seen,
                    MAX(observed_at) AS last_seen
                FROM observations
                WHERE bssid_norm != 'unavailable' AND bssid_norm != ''
                GROUP BY bssid_norm
            ) stats ON o.id = stats.max_id
            ORDER BY stats.last_seen DESC, o.id DESC
            LIMIT ?
            """,
            (limit_fingerprints,),
        ).fetchall()

    fingerprints = []
    for row in fingerprint_rows:
        channel = row["channel"]
        band = row["band"] or "Unavailable"
        if channel is not None and band != "Unavailable":
            channel_display = f"{channel} ({band})"
        elif channel is not None:
            channel_display = str(channel)
        else:
            channel_display = "Unavailable"

        fingerprints.append(
            {
                "bssid": row["bssid"],
                "display_ssid": row["display_ssid"],
                "is_hidden": bool(row["is_hidden"]),
                "encryption_display": row["encryption_display"] or "Unavailable",
                "security_tier": row["security_tier"] or "Unknown",
                "channel_display": channel_display,
                "signal_display": f"{row['signal_percent']}%" if row["signal_percent"] is not None else "Unavailable",
                "observation_count": row["obs_count"],
                "first_seen": row["first_seen"],
                "last_seen": row["last_seen"],
            }
        )

    return {
        "total_stored_scans": total_scans,
        "total_stored_observations": total_observations,
        "unique_bssids": unique_bssids,
        "history_risk_totals": {
            "Low": int(risk_totals_row["total_low"]),
            "Medium": int(risk_totals_row["total_medium"]),
            "High": int(risk_totals_row["total_high"]),
        },
        "recent_scans": [dict(r) for r in recent_scans_rows],
        "fingerprints": fingerprints,
        "note": (
            "Stored locally in SQLite (data/wifi_trustguard.db). "
            "Signal fluctuations and channel changes are normal; changed fingerprints alone do not prove an attack. "
            "Historical risk counts reflect Module 6's synthetic demonstration model (pre-M6 scans show 0/0/0)."
        ),
    }
