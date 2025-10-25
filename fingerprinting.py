# fingerprinting.py
from typing import Dict, Optional

def detect_device_type(
    mac: str,
    ports: Dict[int, bool],
    ip: str,
    gateway_ip: Optional[str],
    hostname: Optional[str],
    os_info: Optional[str] = None,
    snmp_info: Optional[Dict] = None
) -> Dict[str, str]:
    """
    Detect device type using layered logic.
    Returns {"device_type": "...", "banner": "..."}
    """
    # Normalize
    mac = (mac or "").strip()
    ip = str(ip)
    hostname = (hostname or "").lower()
    open_ports = list(ports.keys()) if ports else []
    banner = ""
    device_type = None

    # ========================
    # 1. GATEWAY / ROUTER (Highest Priority)
    # ========================
    if ip == gateway_ip or ip.endswith(".1") or (ip.endswith(".254") and "router" in hostname):
        if 53 in open_ports or 80 in open_ports or 443 in open_ports:
            device_type = "Router/Gateway"
            banner = "Primary Network Gateway"
        elif any(p in open_ports for p in [22, 23, 161]):
            device_type = "Router/Gateway"
            banner = "Managed Network Device"

    # ========================
    # 2. NETWORK INFRASTRUCTURE
    # ========================
    if device_type is None and 161 in open_ports and any(p in open_ports for p in [22, 80, 443]):
        device_type = "Router/Switch"
        banner = "Managed (SNMP)"

    switch_kw = ['switch', 'sw-', 'arista', 'juniper', 'cisco', 'hp', 'dell']
    if device_type is None and any(k in hostname for k in switch_kw):
        device_type = "Network Switch"
        banner = "Managed Switch"

    ap_kw = ['ap-', 'access-point', 'wifi', 'wap', 'unifi', 'eero', 'mesh']
    if device_type is None and any(k in hostname for k in ap_kw):
        device_type = "WiFi Access Point"

    # ========================
    # 3. SPECIALIZED DEVICES
    # ========================
    camera_kw = ['camera', 'cam-', 'ipcam', 'dvr', 'nvr', 'sony', 'axis', 'hikvision']
    if device_type is None and any(k in hostname for k in camera_kw):
        device_type = "IP Camera/CCTV"
        banner = "Security Camera"

    printer_kw = ['printer', 'hp-', 'canon', 'epson', 'brother']
    if device_type is None and any(k in hostname for k in printer_kw):
        device_type = "Printer"

    # ========================
    # 4. OPERATING SYSTEM & HOST TYPE
    # ========================
    if device_type is None:
        mac_low = mac.lower()
        if 445 in open_ports or 3389 in open_ports or 'windows' in hostname:
            device_type = "Windows Host"
            banner = "File Sharing / RDP"
        elif 22 in open_ports and mac_low.startswith('b8:27:eb'):
            device_type = "Raspberry Pi"
        elif 22 in open_ports and not (80 in open_ports or 443 in open_ports):
            device_type = "Linux Host"
        elif 80 in open_ports or 443 in open_ports:
            device_type = "Server/Web Device"
            banner = "HTTP(S) Enabled"

    # ========================
    # 5. MOBILE & CONSUMER DEVICES
    # ========================
    mobile_kw = ['android', 'iphone', 'ipad', 'phone', 'tablet', 'mobile']
    if device_type is None and any(k in hostname for k in mobile_kw):
        device_type = "Mobile Device"
        if 'iphone' in hostname:
            banner = "Apple iPhone"
        elif 'ipad' in hostname:
            banner = "Apple iPad"
        elif 'android' in hostname:
            banner = "Android Device"

    # ========================
    # 6. MAC BASED (Vendor Fallback)
    # ========================
    if device_type is None and mac:
        v = mac.lower()
        if any(v.startswith(oui) for oui in ['9c:57:bc', 'b4:75:0e']):  # Eero
            device_type = "Router/Gateway"
        elif any(v.startswith(oui) for oui in ['b8:27:eb', 'dc:a6:32']):  # Pi
            device_type = "Raspberry Pi"
        elif any(v.startswith(oui) for oui in ['00:1b:63', '78:e3:de']):  # Apple
            device_type = "Apple Device"

    # ========================
    # 7. FINAL FALLBACK
    # ========================
    if device_type is None:
        if open_ports:
            device_type = "Network Device"
        else:
            device_type = "Host (Filtered)"

    banner = banner or f"{device_type} - Open ports: {open_ports}" if open_ports else "No services"
    return {"device_type": device_type, "banner": banner}
    
    #=========================
    # 8.  Audio FALLBACK
    #=========================
    
    if device_type is None and any(k in hostname for k in ['airpods', 'beats']):
        device_type = "Audio Device"
        banner = "Apple AirPods / Beats"

def detect_os(ports: dict, hostname: str = None, mac_vendor: str = None) -> str:
    """
    Best-guess OS based on clues.
    """
    h = (hostname or "").lower()
    v = (mac_vendor or "").lower()

    if 445 in ports or 3389 in ports:
        return "Windows"
    if any(k in h for k in ['iphone', 'ipad']) or 'apple' in v:
        return "iOS" if 'iphone' in h else "macOS" if 'ipad' in h else "Apple OS"
    if 'android' in h or 5555 in ports:
        return "Android"
    if 22 in ports and 'linux' in h:
        return "Linux"
    if 'raspberry' in h or 'pi' in h:
        return "Raspberry Pi OS"
    if any(k in v for k in ['cisco', 'ubiquiti', 'asus', 'netgear']):
        return "Embedded Linux"
    return "Unknown OS"