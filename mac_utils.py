# mac_utils.py
import subprocess
import re
import platform
import logging
from typing import Optional, Dict, List
from config import load_config

logger = logging.getLogger(__name__)

# In-memory cache for online lookups to avoid repeated failed queries
_ONLINE_VENDOR_CACHE = {}

# Vendor database using OUI in MAC24 format (e.g., B827EB)
VENDOR_MAP = {
    # Apple
    '000393': 'Apple', '000502': 'Apple', '000A27': 'Apple', '000A95': 'Apple',
    '000D93': 'Apple', '001124': 'Apple', '001451': 'Apple', '0016CB': 'Apple',
    '0017F2': 'Apple', '0019E3': 'Apple', '001B63': 'Apple', '001CB3': 'Apple',
    '001EC2': 'Apple', '001F5B': 'Apple', '001FF3': 'Apple', '0021E9': 'Apple',
    '002241': 'Apple', '002312': 'Apple', '002332': 'Apple', '00236C': 'Apple',
    '0023DF': 'Apple', '002436': 'Apple', '002500': 'Apple', '00254B': 'Apple',
    '002608': 'Apple', '00264A': 'Apple', '0026B0': 'Apple', '0026BB': 'Apple',
    '0026C7': 'Apple', '0026FB': 'Apple', '002709': 'Apple', '00273A': 'Apple',
    '002759': 'Apple', '002783': 'Apple', '002798': 'Apple', '0027AC': 'Apple',
    '0027DF': 'Apple', '002810': 'Apple', '002828': 'Apple', '002855': 'Apple',
    '002890': 'Apple', '002897': 'Apple', '0028F8': 'Apple', '002907': 'Apple',
    '00292C': 'Apple', '002B67': 'Apple', '002C25': 'Apple', '002E80': 'Apple',
    
    # Eero / Amazon
    '9C57BC': 'Eero, Inc. (Amazon)',
    'B4750E': 'Eero, Inc. (Amazon)',
    'BC4699': 'Eero, Inc. (Amazon)',

    # Raspberry Pi
    'B827EB': 'Raspberry Pi Foundation',
    'DCA632': 'Raspberry Pi Foundation',
    'E45F01': 'Raspberry Pi Foundation',

    # Ubiquiti
    '7483CA': 'Ubiquiti Networks',
    '802689': 'Ubiquiti Networks',
    'EC233D': 'Ubiquiti Networks',

    # TP-Link
    '509791': 'TP-Link',
    '94B40F': 'TP-Link',
    'A0F3C1': 'TP-Link',

    # Netgear
    '0014BF': 'Netgear',
    '00184D': 'Netgear',
    '3863BB': 'Netgear',

    # Google
    '181DEA': 'Google',
    '50642B': 'Google',
    '546009': 'Google',
    '8CF69B': 'Google',

    # Samsung
    '1081FC': 'Samsung',
    'F894C2': 'Samsung',

    # Sony
    '0015C5': 'Sony',
    '00216A': 'Sony',
    'B07B66': 'Sony',
}

# List of APIs in priority order
VENDOR_API_URLS = [
    "https://api.maclookup.app/v2/macs/{oui}",
    "https://api.macvendors.com/{oui}"
]

def get_vendor_category(vendor: str) -> Optional[str]:
    """
    Return high-level device category from vendor string.
    Useful in fingerprinting.
    """
    v = vendor.lower()
    if any(x in v for x in ['apple', 'iphone', 'ipad']):
        return 'Apple'
    if any(x in v for x in ['raspberry', 'raspberrypi']):
        return 'Raspberry Pi'
    if any(x in v for x in ['eero', 'amazon']):
        return 'Eero'
    if any(x in v for x in ['cisco', 'linksys']):
        return 'Router'
    if any(x in v for x in ['netgear', 'asus', 'tplink', 'dlink']):
        return 'Router'
    if any(x in v for x in ['ubiquiti', 'unifi', 'poe']):
        return 'Switch'
    if any(x in v for x in ['sony', 'axis', 'hikvision', 'dahua']):
        return 'Camera'
    if 'printer' in v or any(x in v for x in ['hp', 'canon', 'epson', 'brother']):
        return 'Printer'
    return None

def mac_vendor_lookup(mac: Optional[str], oui_map: Dict[str, str] = None) -> str:
    """
    Look up vendor from MAC address.
    Uses built-in VENDOR_MAP, then config, then online if enabled.
    """
    if not mac or not isinstance(mac, str):
        return "Unknown Vendor"

    mac = mac.strip()
    if not mac or mac.upper() in ["N/A", "NONE", ""]:
        return "Unknown Vendor"

    try:
        # Normalize MAC: remove non-hex, uppercase
        mac_clean = re.sub(r'[^A-Z0-9]', '', mac.upper())
        if len(mac_clean) < 6:
            return "Unknown Vendor"
        oui = mac_clean[:6]  # First 6 characters

        # 1. Check built-in map
        if oui in VENDOR_MAP:
            return VENDOR_MAP[oui]

        # 2. Check config map
        combined_map = {}
        if oui_map:
            combined_map.update(oui_map)
        # Normalize config keys if needed
        normalized_config = {re.sub(r'[^A-Z0-9]', '', k.upper())[:6]: v for k, v in combined_map.items()}
        if oui in normalized_config:
            return normalized_config[oui]

        # 3. Try online lookup
        online_vendor = _lookup_vendor_online(oui)
        if online_vendor:
            return online_vendor

        return "Unknown Vendor"

    except Exception as e:
        logger.debug(f"Vendor lookup error for {mac}: {e}")
        return "Unknown Vendor"

def _lookup_vendor_online(oui: str) -> Optional[str]:
    """
    Look up OUI using multiple APIs with caching.
    Returns vendor string or None.
    """
    clean_oui = oui.replace(':', '').replace('-', '').upper()[:6]

    # Check in-memory cache first
    if clean_oui in _ONLINE_VENDOR_CACHE:
        result = _ONLINE_VENDOR_CACHE[clean_oui]
        return None if result == "Unknown (cached)" else result

    import requests

    headers = {"User-Agent": "NetworkScanner/1.0"}
    for url_template in VENDOR_API_URLS:
        url = url_template.format(oui=clean_oui)
        try:
            response = requests.get(url, headers=headers, timeout=3)
            if response.status_code == 200:
                if "maclookup.app" in url:
                    # JSON response
                    try:
                        data = response.json()
                        vendor = data.get("vendor", "").strip()
                        if vendor and "not found" not in vendor.lower():
                            _ONLINE_VENDOR_CACHE[clean_oui] = vendor
                            return vendor
                    except:
                        pass
                else:
                    # Plain text
                    text = response.text.strip()
                    if text and "not found" not in text.lower():
                        _ONLINE_VENDOR_CACHE[clean_oui] = text
                        return text
        except Exception as e:
            logger.debug(f"Vendor API fail ({url}): {e}")
            continue  # Try next

    # Cache failure to avoid retrying
    _ONLINE_VENDOR_CACHE[clean_oui] = "Unknown (cached)"
    return None

def mac_for_ip(ip: str, do_ping: bool = True) -> Optional[str]:
    """
    Retrieve MAC using ARP table (supports Windows, Linux, macOS).
    """
    logger.debug(f"Fetching MAC for {ip}")
    if do_ping:
        from utils import ping_host_with_latency
        ping_host_with_latency(ip, timeout_ms=300)

    # Windows: use 'arp -a <ip>'
    if platform.system().lower() == "windows":
        try:
            output = subprocess.run(["arp", "-a", ip], capture_output=True, text=True, timeout=5)
            logger.debug(f"sPidWindows ARP raw output for {ip}:\n{output.stdout}")
            if output.returncode == 0:
                # Search for line containing the IP and a full MAC
                for line in output.stdout.splitlines():
                    # Match: IP, whitespace, full 6-part MAC (with : or -)
                    # Match: IP, whitespace, then exactly 6 hex pairs separated by : or -
                    match = re.search(rf"{re.escape(ip)}\s+([0-9A-F]{{2}}[:-][0-9A-F]{{2}}[:-][0-9A-F]{{2}}[:-][0-9A-F]{{2}}[:-][0-9A-F]{{2}}[:-][0-9A-F]{{2}})", line, re.IGNORECASE)
                    if match:
                        full_mac = match.group(1).replace("-", ":").upper()
                        logger.debug(f"rPidFound MAC via Windows ARP: {ip} -> {full_mac}")
                        return full_mac
        except Exception as e:
            logger.debug(f"rPidWindows ARP failed for {ip}: {e}")

    # Try Linux: /proc/net/arp
    try:
        with open('/proc/net/arp', 'r') as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) > 5 and parts[0] == ip and parts[3] != '00:00:00:00:00:00':
                    mac = parts[3]
                    logger.debug(f"rPidFound MAC via /proc/net/arp: {ip} -> {mac}")
                    return mac
    except Exception as e:
        logger.debug(f"Reading /proc/net/arp failed: {e}")

    # Try macOS / Unix: 'arp -n <ip>'
    try:
        result = subprocess.run(["arp", "-n", ip], capture_output=True, text=True, timeout=3)
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                # Match IP followed by MAC (after whitespace)
                match = re.search(rf"{re.escape(ip)}\s+[^\s]+\s+(([0-9A-F]{{2}}[:-]){5}[0-9A-F]{{2}})", line, re.IGNORECASE)
                if match:
                    full_mac = match.group(1).replace("-", ":").upper()
                    logger.debug(f"sPidFound MAC via arp -n: {ip} -> {full_mac}")
                    return full_mac
    except Exception as e:
        logger.debug(f"rPidARP lookup (macOS/unix) failed: {e}")

    # No MAC found
    logger.debug(f"rPidNo MAC found for {ip}")
    return None