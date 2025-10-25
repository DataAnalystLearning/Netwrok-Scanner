import subprocess
import socket
import logging
import time
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Optional, Callable
from utils import ping_host_with_latency, resolve_hostname, parse_targets
from mac_utils import mac_for_ip, mac_vendor_lookup
from fingerprinting import detect_device_type
from config import load_config

import sys
import io

# Force UTF-8 output
#if hasattr(sys.stdout, 'reconfigure'):
#    sys.stdout.reconfigure(encoding='utf-8')
#else:
#    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
#    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8')

logger = logging.getLogger(__name__)

def tcp_ping(host: str, port: int = 80, timeout: float = 1.0) -> Optional[float]:
    """Measure TCP response time."""
    try:
        start = time.time()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((host, port))
        return (time.time() - start) * 1000
    except Exception:
        return None

class NetworkScanner:
    def __init__(self, targets: List[str], ports: List[int]):
        self.targets = parse_targets(targets)
        self.ports = ports
        self.config = load_config("config.json")
        self.scan_results: List[Dict] = []
        self.gateway_ip: Optional[str] = None
        self.max_workers = self.config.get("max_workers", 100)
        self.scan_timeout = self.config.get("scan_timeout", 0.5)
        self.udp_ports = self.config.get("udp_ports", [])
        self._cancel_event = threading.Event()
        self.gui_update_callback = None
        logger.info(f"Scanner initialized for {len(self.targets)} targets")

    def scan_tcp_ports(self, host: str, ports: List[int]) -> List[int]:
        open_ports = []
        for port in ports:
            if self._cancel_event.is_set():
                break
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(max(0.1, self.scan_timeout / 2))
                    if s.connect_ex((host, port)) == 0:
                        open_ports.append(port)
            except Exception:
                pass
        return open_ports

    def scan_udp_ports(self, host: str, ports: List[int]) -> List[int]:
        return []

    def scan_host_basic(self, host: str) -> Dict:
        """Optimized host scanning that preserves existing MACs"""
        logger.debug(f"Starting basic scan for {host}")

        # Try ping first with more generous timeout
        status, latency_ms = ping_host_with_latency(host, timeout_ms=self.config.get("ping_timeout_ms", 400))

        # Only try to get MAC if we haven't gotten one already
        mac = mac_for_ip(host, do_ping=False) or "N/A"

        # Only resolve hostname if host is up since it can be slow
        hostname = resolve_hostname(host) if status else None

        # Only scan ports if we got a successful ping and have ports to scan
        if status and self.ports:
            open_ports = self.scan_tcp_ports(host, self.ports) + self.scan_udp_ports(host, self.udp_ports)
            ports_dict = {p: True for p in open_ports}
        else:
            open_ports = []
            ports_dict = {}

        fp_result = detect_device_type(mac, ports_dict, host, self.gateway_ip, hostname, None)

        return {
            "ip": host,
            "status": "alive" if status else ( "found" if mac != "N/A" else "down"),
            "hostname": hostname,
            "mac": mac,
            "open_ports": open_ports,
            "device_type": fp_result["device_type"],
            "latency_ms": latency_ms,
            "banner": fp_result["banner"]
        }

    def mdns_discovery(self, callback: Callable[..., None]) -> List[str]:
        # === PHASE 1: Import only ===
        try:
            from zeroconf import ServiceBrowser, Zeroconf, DNSQuestion, DNSOutgoing, IPVersion
        except ImportError as e:
            logger.warning("sPidzeroconf not installed — mDNS disabled. Run: pip install zeroconf")
            logger.debug(f"sPidImportError details: {e}")
            return []

        # === PHASE 2: All runtime logic ===
        try:
            import socket
            import re
            import time

            mdns_hosts = []
            seen_ips = set()

            # Use IPv4 only
            zc = Zeroconf(ip_version=IPVersion.V4Only)
            logger.debug("sPidmDNS: Zeroconf started (IPv4 only)")

            class MDNSListener:
                def remove_service(self, zeroconf, type_, name):
                    pass

                def add_service(self, zeroconf, type_, name):
                    try:
                        type_clean = type_.strip()
                        name_clean = name.strip()

                        if not type_clean.endswith('.local.'):
                            return

                        info = zeroconf.get_service_info(type_clean, name_clean, timeout=1.5)
                        if not info or not info.addresses:
                            return

                        if len(info.addresses) == 0:
                            return
                        ip_bytes = info.addresses[0]
                        if len(ip_bytes) != 4:
                            return  # IPv4 only
                        ip = socket.inet_ntoa(ip_bytes)

                        if ip in seen_ips:
                            return

                        hostname_full = name_clean.split('.')[0]
                        hostname_clean = re.sub(r'^[0-9A-F]{12}@(.*?)$', r'\1', hostname_full)
                        hostname_display = re.sub(r'\d{3,}$', '', hostname_clean).strip()
                        if not hostname_display:
                            hostname_display = hostname_full

                        seen_ips.add(ip)
                        mdns_hosts.append(ip)

                        service_short = type_clean.rstrip('.').replace('._tcp.local', '').replace('._udp.local', '')
                        logger.info(f"sPidmDNS discovered: {ip} -> {hostname_display} ({service_short})")  # Use '->' instead of '→'
                        callback(
                            ip,
                            f"{hostname_display} (mDNS)",
                            None
                        )

                    except Exception as e:
                        logger.exception(f"sPidError in add_service for {name}: {e}")

            listener = MDNSListener()

            SERVICE_TYPES = [
                "_http._tcp.local.",
                "_https._tcp.local.",
                "_ssh._tcp.local.",
                "_smb._tcp.local.",
                "_afpovertcp._tcp.local.",
                "_ipp._tcp.local.",
                "_ipps._tcp.local.",
                "_printer._tcp.local.",
                "_rtsp._tcp.local.",
                "_airplay._tcp.local.",
                "_raop._tcp.local.",
                "_mediaremotetv._tcp.local.",
                "_googlecast._tcp.local.",
                "_sonos._tcp.local.",
                "_hap._tcp.local.",
                "_telnet._tcp.local.",
                "_device-info._tcp.local.",          # System info
                "_companion-link._tcp.local.",       # iPhone unlock, Handoff
                "_homekit._tcp.local.",              # Home app
                "_uscans._tcp.local.",               # AirPrint scanning
                "_touch-able._tcp.local.",           # Control Center
                "_apple-pairable._tcp.local."        # Bluetooth pairing
            ]

            # Start browsing
            browsers = []
            for stype in SERVICE_TYPES:
                try:
                    browser = ServiceBrowser(zc, stype, listener)
                    browsers.append(browser)
                    logger.debug(f"sPidStarted browser for {stype}")
                except Exception as e:
                    logger.debug(f"sPidFailed to start browser for {stype}: {e}")

            # Let it settle
            time.sleep(2)

            # 🔥 Send manual mDNS queries using raw DNS type/class
            for stype in SERVICE_TYPES:
                try:
                    out = DNSOutgoing()
                    out.add_question(DNSQuestion(stype, 12, 1))  # 12 = PTR, 1 = IN
                    zc.send(out)
                    logger.debug(f"sPidSent mDNS query for {stype}")
                except Exception as e:
                    logger.debug(f"sPidFailed to send mDNS query for {stype}: {e}")

            # Listen longer
            time.sleep(10)

            # Cleanup
            for browser in browsers:
                try:
                    browser.cancel()
                except:
                    pass
            try:
                zc.close()
            except:
                pass

            logger.info(f"sPidmDNS discovery completed. Found {len(mdns_hosts)} hosts")
            return mdns_hosts

        except Exception as e:
            logger.error(f"sPidmDNS runtime failure: {type(e).__name__}: {e}", exc_info=True)
            return []   
        
    def scan_network(self, progress_callback: Callable[[int, int, str], None], 
                    insert_callback: Callable[[str, Optional[str], Optional[float], Optional[str]], None], 
                    scan_type: str = "comprehensive", 
                    use_mdns: bool = False) -> List[str]:
        logger.info(f"Starting network scan: type={scan_type}, mDNS={use_mdns}, targets={len(self.targets)}")
        self._cancel_event.clear()

        alive_hosts = []
        self.scan_results = []
        self.gateway_ip = self.config.get("gateway_ip", None)
        total_hosts = len(self.targets)

        completed = { 'value': 0 }
        lock = threading.Lock()
        mac_addresses = {}  # Store MACs for later use

        def update_progress(message: str):
            with lock:
                completed['value'] += 1
                progress_callback(completed['value'], total_hosts, message)

        def process_host(host: str) -> bool:
            if self._cancel_event.is_set():
                return False
                
            hostname = None
            mac = "N/A"
            vendor_str = "Unknown Vendor"
            is_net_dev = any(host.endswith(s) for s in ['.1','.20','.254'])

            try:
                # Special handling for network devices like WAPs
                is_network_device = any(host.endswith(suffix) for suffix in ['.1', '.20', '.254', '.253'])

                if scan_type in ["ping", "comprehensive"]:
                    # Try ping first
                    status, latency_ms = ping_host_with_latency(host, timeout_ms=min(400 if is_network_device else 200, self.config.get("ping_timeout_ms", 300)))

                    if status:
                        alive_hosts.append(host)
                        mac = mac_addresses.get(host) or mac_for_ip(host, do_ping=False) or "N/A"
                        from mac_utils import mac_vendor_lookup
                        vendor_str = mac_vendor_lookup(mac, self.config.get("oui_map", {}))

                        logger.debug(f"MAC: {mac} -> Vendor: {vendor_str}")
                        logger.debug(f"mPidInserting to GUI: IP={host}, MAC={mac}")  # 🔥 ADD THIS

                        if not vendor_str or vendor_str == "Unknown Vendor":
                            vendor_str = "Unknown Vendor"
                        insert_callback(host, hostname, latency_ms, mac, vendor_str)
                        update_progress(f"Found alive host: {host}")
                        return True

                    # If it's likely a network device and ping failed, try MAC lookup
                    if is_network_device:
                        mac = mac_for_ip(host, do_ping=False)
                        if mac and mac != "N/A":
                            alive_hosts.append(host)
                            mac_addresses[host] = mac
                            insert_callback(host, None, None, mac)
                            update_progress(f"Found network device via MAC: {host}")
                            return True

                    update_progress(f"Host {host} is down")
                    return False

                elif scan_type == "arp":
                    mac = "N/A"
                    vendor_str = "Unknown Vendor"
                    try:
                        mac = mac_for_ip(host, do_ping=False)
                        if mac and mac != "N/A":
                            alive_hosts.append(host)
                            mac_addresses[host] = mac
                            try:
                                vendor_str = mac_vendor_lookup(mac, self.config.get("oui_map", {})) or "Unknown Vendor"
                            except:
                                vendor_str = "Unknown Vendor"
                            insert_callback(host, None, None, mac, vendor_str)
                            # ✅ Update progress
                            update_progress(f"ARP found: {host}")
                            return True
                        else:
                            update_progress(f"ARP: No MAC for {host}")
                            return False
                    except Exception as e:
                        logger.debug(f"ARP failed for {host}: {e}")
                        update_progress(f"ARP error: {host}")
                        return False

                elif scan_type == "network":
                    # Try every method for network devices
                    status = False
                    latency_ms = None
                    mac = mac_for_ip(host, do_ping=False)

                    # Try standard ping with longer timeout
                    status, latency_ms = ping_host_with_latency(host, timeout_ms=500)

                    # If ping fails, try TCP on common management ports
                    if not status:
                        for port in [80, 443, 8080, 8443, 23, 22]:
                            latency = tcp_ping(host, port, 1.0)
                            if latency:
                                status = True
                                latency_ms = latency
                                break

                    # If neither ping nor TCP worked but we have a MAC, consider it alive
                    if not status and mac and mac != "N/A":
                        status = True

                    if status:
                        alive_hosts.append(host)
                        insert_callback(host, None, latency_ms, mac)
                        update_progress(f"Network device found: {host}")
                        return True
                    else:
                        update_progress(f"No network device at {host}")
                        return False

            except Exception as e:
                logger.error(f"Error processing host {host}: {e}")
                update_progress(f"Error for {host}")
                return False

        # Skip mDNS for speed unless specifically requested
        if use_mdns and len(self.targets) > 1:
            logger.debug("Running mDNS discovery")
            mdns_hosts = self.mdns_discovery(
                lambda ip, hostname, latency: insert_callback(
                    ip=ip,
                    hostname=hostname,
                    latency_ms=latency,
                    mac="N/A",
                    manufacturer="mDNS Service"
                )
            )
                   
            alive_hosts.extend(mdns_hosts)
            if mdns_hosts:
                progress_callback(
                    min(10, total_hosts),
                    total_hosts,
                    f"mDNS found {len(mdns_hosts)} devices"
                )
                logger.info(f"mDNS discovered: {mdns_hosts}")
            else:
                progress_callback(
                    min(10, total_hosts),
                    total_hosts,
                    "mDNS: No devices found"
                )

        if scan_type != "mdns":
            logger.info(f"Starting scan with {self.max_workers} workers on {total_hosts} hosts")

            # Use smaller batch size and more workers for Network scan type to avoid timeouts
            if scan_type == "network":
                batch_size = max(10, min(50, total_hosts // 4))
                timeout_per_batch = 20  # Longer timeout for network scan
            else:
                batch_size = max(20, min(100, total_hosts // 2))
                timeout_per_batch = 10

            for i in range(0, total_hosts, batch_size):
                if self._cancel_event.is_set():
                    break

                batch = self.targets[i:i+batch_size]

                # Increase timeout and reduce concurrent futures for network scans
                max_workers = max(self.max_workers // 2, 10) if scan_type == "network" else self.max_workers

                with ThreadPoolExecutor(max_workers=max_workers) as executor:
                    futures = [executor.submit(process_host, host) for host in batch]

                    try:
                        for future in as_completed(futures, timeout=timeout_per_batch):
                            try:
                                future.result()
                            except Exception as e:
                                logger.error(f"Error processing future: {e}")
                    except TimeoutError:
                        logger.warning(f"Batch timeout with {len(futures)} futures, continuing...")
                        # Cancel any remaining futures and continue
                        for f in futures:
                            if not f.done():
                                f.cancel()

            # For comprehensive scan, collect MAC addresses for hosts that responded but don't have MACs yet
            if scan_type == "comprehensive" and alive_hosts and not self._cancel_event.is_set():
                logger.debug(f"Collecting MAC addresses for {len(alive_hosts)} hosts")
                # Use separate thread pool for MAC collection
                with ThreadPoolExecutor(max_workers=20) as executor:
                    futures = {}

                    for host in alive_hosts:
                        if host not in mac_addresses:  # Only if we don't already have MAC
                            futures[executor.submit(lambda h=host: (h, mac_for_ip(h, do_ping=False)))] = host

                    for future in as_completed(futures):
                        if self._cancel_event.is_set():
                            break
                        try:
                            host, mac = future.result()
                            if mac and mac != "N/A":
                                mac_addresses[host] = mac
                                # Update the treeview with the MAC address via callback
                                if self.gui_update_callback:
                                    self.gui_update_callback(host, mac)
                                logger.debug(f"Found MAC {mac} for host {host}")
                        except Exception as e:
                            logger.debug(f"MAC resolution failed: {e}")

        alive_hosts = list(set(alive_hosts))
        logger.info(f"Scan completed: {len(alive_hosts)} alive hosts")
        return alive_hosts

    def analyze_hosts(self, hosts: List[str], progress_callback: Callable) -> List[Dict]:
        logger.info(f"Analyzing {len(hosts)} hosts")
        self._cancel_event.clear()

        # Use existing data from previous scan
        existing_data = {r["ip"]: r for r in self.scan_results}
        self.scan_results = []
        total = len(hosts)

        # ✅ Define update_progress BEFORE any loop
        completed = {'value': 0}
        lock = threading.Lock()

        def update_progress(h):
            with lock:
                completed['value'] += 1
                progress_callback(completed['value'], total, f"Analyzed {h}")

        # ✅ Now loop through hosts
        for host in hosts:
            if self._cancel_event.is_set():
                break
            try:
                # Defaults
                mac = "N/A"
                hostname = None
                data = existing_data.get(host, {})
                mac = data.get("mac", "N/A")
                hostname = data.get("hostname", None) or resolve_hostname(host)

                if mac == "N/A":
                    mac = mac_for_ip(host) or "N/A"

                status, latency = ping_host_with_latency(host, timeout_ms=400)
                ports = self.scan_tcp_ports(host, self.ports) if status else []
                ports_dict = {p: True for p in ports}
                vendor_str = mac_vendor_lookup(mac, self.config.get("oui_map", {})) or "Unknown Vendor"

                fp = detect_device_type(mac, ports_dict, host, self.gateway_ip, hostname, None, data.get("_snmp_info"))
                result = {
                    "ip": host,
                    "hostname": hostname,
                    "mac": mac,
                    "manufacturer": vendor_str,
                    "open_ports": ports,
                    "device_type": fp["device_type"],
                    "latency_ms": latency,
                    "banner": fp["banner"]
                }
                self.scan_results.append(result)
                update_progress(host)

            except Exception as e:
                logger.error(f"Analyze error {host}: {e}")
                self.scan_results.append({
                    "ip": host,
                    "hostname": hostname or "Unknown",
                    "mac": "N/A",
                    "mac_vendor": "Unknown Vendor",
                    "open_ports": [],
                    "device_type": "Unknown",
                    "latency_ms": None,
                    "banner": None
                })
                update_progress(host)

        # ✅ After loop: deduplicate
        seen_ips = set()
        final_results = []
        for r in self.scan_results:
            ip = r.get("ip")
            if ip and ip not in seen_ips:
                final_results.append(r)
                seen_ips.add(ip)

        # ✅ Sort by IP address numerically
        def ip_key(ip_str):
            try:
                return tuple(int(part) for part in ip_str.split('.'))
            except:
                return (255, 255, 255, 255)  # last

        self.scan_results = sorted(final_results, key=lambda r: ip_key(r["ip"]))
        logger.info(f"Analysis completed: {len(self.scan_results)} unique results (sorted by IP)")
        return self.scan_results