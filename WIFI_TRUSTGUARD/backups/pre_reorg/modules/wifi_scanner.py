"""
Module 2: Nearby Wi-Fi Scanner
Uses the built-in Windows command `netsh wlan show networks mode=bssid`
to scan and parse real nearby Wi-Fi access points.

No fake or hardcoded network results are ever returned.
"""

from datetime import datetime
import re
import subprocess
import sys


_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _clean_value(value: str) -> str:
    """Trim whitespace around parsed netsh field values."""
    return value.strip()


def _parse_int(value: str):
    """Extract the first integer from a string (e.g., '99%' -> 99)."""
    match = re.search(r"\d+", value or "")
    return int(match.group(0)) if match else None


def _build_encryption_label(authentication: str, encryption: str) -> str:
    """Combine authentication and cipher encryption into a readable label."""
    auth = (authentication or "").strip()
    enc = (encryption or "").strip()

    if auth and enc:
        return f"{auth} ({enc})"
    if auth:
        return auth
    if enc:
        return enc
    return "Unavailable"


def _finalize_network_entry(current_ssid: dict, bssid_entry: dict | None) -> dict:
    """Build a normalized dictionary for a single access point (BSSID)."""
    raw_ssid = current_ssid.get("ssid", "")
    is_hidden = raw_ssid == ""
    authentication = current_ssid.get("authentication") or "Unavailable"
    encryption = current_ssid.get("encryption") or "Unavailable"
    network_type = current_ssid.get("network_type") or "Unavailable"

    if bssid_entry is None:
        return {
            "ssid": raw_ssid,
            "display_ssid": "Hidden Network" if is_hidden else raw_ssid,
            "is_hidden": is_hidden,
            "bssid": "Unavailable",
            "signal_percent": None,
            "signal_display": "Unavailable",
            "authentication": authentication,
            "encryption": encryption,
            "encryption_display": _build_encryption_label(authentication, encryption),
            "channel": None,
            "channel_display": "Unavailable",
            "band": "Unavailable",
            "radio_type": "Unavailable",
            "network_type": network_type,
        }

    signal_percent = bssid_entry.get("signal_percent")
    channel = bssid_entry.get("channel")
    band = bssid_entry.get("band") or "Unavailable"

    if channel is not None and band != "Unavailable":
        channel_display = f"{channel} ({band})"
    elif channel is not None:
        channel_display = str(channel)
    else:
        channel_display = "Unavailable"

    return {
        "ssid": raw_ssid,
        "display_ssid": "Hidden Network" if is_hidden else raw_ssid,
        "is_hidden": is_hidden,
        "bssid": bssid_entry.get("bssid") or "Unavailable",
        "signal_percent": signal_percent,
        "signal_display": f"{signal_percent}%" if signal_percent is not None else "Unavailable",
        "authentication": authentication,
        "encryption": encryption,
        "encryption_display": _build_encryption_label(authentication, encryption),
        "channel": channel,
        "channel_display": channel_display,
        "band": band,
        "radio_type": bssid_entry.get("radio_type") or "Unavailable",
        "network_type": network_type,
    }


def parse_netsh_output(raw_output: str) -> dict:
    """
    Parse raw output from `netsh wlan show networks mode=bssid`.
    Emits one network entry per BSSID so multi-AP SSIDs are preserved accurately.
    """
    interface_name = None
    networks = []

    current_ssid = None
    current_bssid = None

    def flush_current_bssid():
        nonlocal current_bssid
        if current_ssid is not None and current_bssid is not None:
            networks.append(_finalize_network_entry(current_ssid, current_bssid))
            current_ssid["has_bssid"] = True
            current_bssid = None

    def flush_current_ssid():
        nonlocal current_ssid
        flush_current_bssid()
        if current_ssid is not None and not current_ssid.get("has_bssid"):
            networks.append(_finalize_network_entry(current_ssid, None))
        current_ssid = None

    for raw_line in raw_output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        # Interface name : WiFi
        interface_match = re.match(r"^Interface\s+name\s*:\s*(.*)$", line, re.IGNORECASE)
        if interface_match:
            interface_name = _clean_value(interface_match.group(1)) or None
            continue

        # SSID 1 : MyNetwork (may be empty for hidden networks)
        ssid_match = re.match(r"^SSID\s+\d+\s*:\s*(.*)$", line, re.IGNORECASE)
        if ssid_match:
            flush_current_ssid()
            current_ssid = {
                "ssid": _clean_value(ssid_match.group(1)),
                "network_type": "",
                "authentication": "",
                "encryption": "",
                "has_bssid": False,
            }
            continue

        if current_ssid is None:
            continue

        # BSSID 1 : 52:1e:3a:1a:6d:52
        bssid_match = re.match(r"^BSSID\s+\d+\s*:\s*(.*)$", line, re.IGNORECASE)
        if bssid_match:
            flush_current_bssid()
            current_bssid = {
                "bssid": _clean_value(bssid_match.group(1)),
                "signal_percent": None,
                "radio_type": "",
                "band": "",
                "channel": None,
            }
            continue

        # Generic key : value parsing
        if ":" not in line:
            continue

        key, val = line.split(":", 1)
        key = key.strip().lower()
        val = _clean_value(val)

        if current_bssid is not None:
            if key == "signal":
                current_bssid["signal_percent"] = _parse_int(val)
            elif key == "radio type":
                current_bssid["radio_type"] = val
            elif key == "band":
                current_bssid["band"] = val
            elif key == "channel":
                current_bssid["channel"] = _parse_int(val)
        else:
            if key == "network type":
                current_ssid["network_type"] = val
            elif key == "authentication":
                current_ssid["authentication"] = val
            elif key == "encryption":
                current_ssid["encryption"] = val

    # Flush final SSID/BSSID block
    flush_current_ssid()

    # Sort strongest signal first, then by SSID name
    networks.sort(
        key=lambda item: (
            item["signal_percent"] is None,
            -(item["signal_percent"] or 0),
            item["display_ssid"].lower(),
            item["bssid"].lower(),
        )
    )

    return {
        "interface": interface_name,
        "networks": networks,
    }


def _friendly_error_message(details: str) -> str:
    """Turn common Windows netsh errors into beginner-friendly explanations."""
    lowered = details.lower()

    if "location" in lowered or "permission" in lowered:
        return (
            "Windows blocked Wi-Fi scanning because Location permission is disabled. "
            "Enable Location Services in Windows Settings > Privacy & security > Location "
            "and try scanning again."
        )
    if "no wireless interface" in lowered:
        return (
            "No Wi-Fi adapter was detected on this system. "
            "Make sure your wireless adapter is enabled and connected."
        )
    if "powered down" in lowered or "turned off" in lowered:
        return "Wi-Fi appears to be turned off. Enable Wi-Fi and scan again."
    if "not running" in lowered:
        return (
            "The Windows WLAN AutoConfig service (Wlansvc) is not running. "
            "Start it in Windows Services and try again."
        )
    if "not found" in lowered:
        return (
            "The 'netsh wlan' command is not available in this environment. "
            "Ensure you are running the Flask server directly in Windows with Wi-Fi enabled."
        )
    return f"Wi-Fi scan failed: {details.strip() or 'Unknown Windows WLAN error.'}"


def scan_wifi_networks(timeout: int = 15) -> dict:
    """
    Execute a live nearby Wi-Fi scan on Windows using `netsh wlan show networks mode=bssid`.
    Returns a JSON-serializable dictionary with real scan data or a clear error message.
    """
    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    source = "Windows WLAN (netsh wlan show networks mode=bssid)"

    if not sys.platform.startswith("win"):
        return {
            "success": False,
            "networks": [],
            "count": 0,
            "interface": None,
            "scan_time": scan_time,
            "source": source,
            "error": "This scanner uses Windows WLAN commands and requires Windows.",
        }

    try:
        completed = subprocess.run(
            ["netsh", "wlan", "show", "networks", "mode=bssid"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=_CREATE_NO_WINDOW,
        )
    except FileNotFoundError:
        return {
            "success": False,
            "networks": [],
            "count": 0,
            "interface": None,
            "scan_time": scan_time,
            "source": source,
            "error": "The 'netsh' utility was not found on this Windows system.",
        }
    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "networks": [],
            "count": 0,
            "interface": None,
            "scan_time": scan_time,
            "source": source,
            "error": f"The Wi-Fi scan timed out after {timeout} seconds. Please try again.",
        }
    except OSError as exc:
        return {
            "success": False,
            "networks": [],
            "count": 0,
            "interface": None,
            "scan_time": scan_time,
            "source": source,
            "error": f"Could not run the Windows Wi-Fi command: {exc}",
        }

    combined_output = "\n".join(
        part for part in (completed.stdout, completed.stderr) if part
    ).strip()

    if completed.returncode != 0:
        return {
            "success": False,
            "networks": [],
            "count": 0,
            "interface": None,
            "scan_time": scan_time,
            "source": source,
            "error": _friendly_error_message(combined_output),
        }

    parsed = parse_netsh_output(completed.stdout or "")
    networks = parsed["networks"]

    return {
        "success": True,
        "networks": networks,
        "count": len(networks),
        "interface": parsed["interface"],
        "scan_time": scan_time,
        "source": source,
        "error": None,
    }
